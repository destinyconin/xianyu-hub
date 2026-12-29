use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};
use xh_delivery::{
    DeliveryEngine, DeliveryEngineConfig, DeliveryReconciler, DeliveryRepo, ReconcilerConfig,
};
use xh_domain::crypto::Crypto;
use xh_domain::secret::SecretString;
use xh_notifier::{NotifierHub, NotifierHubConfig};
use xh_protocol::web::WebProtocolFactory;
use xh_responder::{LlmClientConfig, ResponderConfig, ResponderEngine, ResponderRepo};
use xh_session_keeper::manual::ManualCookieRefresher;
use xh_session_keeper::sidecar::{HttpSidecarRefresher, SidecarClientConfig};
use xh_session_keeper::SessionRefresher;
use xh_storage::{DatabaseConfig, DbPool};
use xh_supervisor::{AccountRepo, AccountSupervisor, SupervisorConfig};
use xianyu_hub::api;
use xianyu_hub::api::auth::ensure_bootstrap_admin;
use xianyu_hub::api::state::AppState;
use xianyu_hub::config::AppConfig;
use xianyu_hub::desktop::{
    acquire_desktop_instance_lock, launch_desktop_window, probe_existing_desktop_instance,
    DesktopEnvManager, DesktopPaths, DynamicSessionRefresher, RemoteAuthClient,
};
use xianyu_hub::logging;

#[derive(Debug, Parser)]
#[command(name = "xianyu-hub", version, about = "闲鱼多账号自动化可视化管理平台")]
struct Cli {
    /// 配置文件路径（默认读取当前目录 config.toml，如存在）
    #[arg(short, long, global = true)]
    config: Option<PathBuf>,

    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// 启动中心服务端模式（VPS/Docker 部署）
    Serve,
    /// 启动桌面本地安装版模式（数据保存在本机，仅注册/登录连接中心认证服务器）
    Desktop {
        /// 中心注册认证服务器地址（默认 https://yubot.xxbot.org）
        #[arg(long)]
        auth_server: Option<String>,
        /// 本机数据与运行环境根目录（留空默认 %LOCALAPPDATA%\XianyuHub）
        #[arg(long)]
        data_dir: Option<String>,
        /// 本地监听端口（仅绑定 127.0.0.1，默认 18080，冲突时自动顺延）
        #[arg(long)]
        port: Option<u16>,
        /// 启动后不自动打开桌面应用窗口
        #[arg(long, default_value_t = false)]
        no_browser: bool,
    },
    /// 仅执行数据库迁移并退出
    Migrate,
    /// 校验配置与加密密钥后退出
    CheckConfig,
    /// 生成一个新的随机 32 字节 Base64 主密钥（用于 MASTER_KEY）
    GenerateKey,
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();

    let cmd = match cli.command {
        Some(c) => c,
        None => {
            // 在 Windows 上若直接双击 xianyu-hub.exe（未配置服务端环境变量与 config.toml），
            // 自动以桌面本地安装版模式启动，避免用户遇到缺少 MASTER_KEY 闪退。
            if should_default_to_desktop(&cli.config) {
                Command::Desktop {
                    auth_server: None,
                    data_dir: None,
                    port: None,
                    no_browser: false,
                }
            } else {
                Command::Serve
            }
        }
    };

    if matches!(cmd, Command::GenerateKey) {
        println!("{}", Crypto::generate_master_key());
        return Ok(());
    }

    let mut cfg = AppConfig::load(cli.config.as_deref())?;

    if let Command::Desktop {
        ref auth_server,
        ref data_dir,
        port,
        no_browser,
    } = cmd
    {
        cfg.desktop.enabled = true;
        if let Some(url) = auth_server.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            cfg.desktop.auth_server_url = url.to_owned();
        }
        if let Some(dir) = data_dir.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            cfg.desktop.data_dir = Some(dir.to_owned());
        }
        if let Some(p) = port {
            cfg.server.bind_addr = format!("127.0.0.1:{p}");
        } else if cfg.server.bind_addr == "127.0.0.1:8080" {
            cfg.server.bind_addr = "127.0.0.1:18080".to_owned();
        }
        if no_browser {
            cfg.desktop.auto_open_browser = false;
        }
        // 桌面版默认使用可读文本 info 日志，避免本地磁盘被 debug 日志快速写满
        cfg.logging.json = false;
        if std::env::var("RUST_LOG").is_err() && cfg.logging.filter == "info,xh_=debug,xianyu_hub=debug" {
            cfg.logging.filter = "info,xh_=info,xianyu_hub=info".to_owned();
        }
        cfg.validate()?;
    }

    logging::init(&cfg.logging);

    match cmd {
        Command::CheckConfig => {
            let crypto = if cfg.desktop.enabled {
                DesktopPaths::resolve(cfg.desktop.data_dir.as_deref()).load_or_create_crypto()?
            } else {
                cfg.load_crypto()?
            };
            info!(
                bind_addr = %cfg.server.bind_addr,
                db_url = %cfg.database.url,
                desktop_mode = cfg.desktop.enabled,
                master_key_id = crypto.key_id(),
                "configuration and master key validated"
            );
            Ok(())
        }
        Command::Migrate => {
            let mut db_cfg = cfg.database.clone();
            db_cfg.auto_migrate = true;
            let pool = DbPool::connect(&db_cfg).await?;
            pool.health_check().await?;
            info!(db_kind = ?pool.kind(), "database migrations up to date");
            pool.close().await;
            Ok(())
        }
        Command::Serve if cfg.desktop.enabled => run_desktop_with_dialog(cfg).await,
        Command::Serve => serve(cfg).await,
        Command::Desktop { .. } => run_desktop_with_dialog(cfg).await,
        Command::GenerateKey => unreachable!(),
    }
}

async fn run_desktop_with_dialog(cfg: AppConfig) -> Result<()> {
    let data_dir_opt = cfg.desktop.data_dir.clone();
    let allow_dialog = cfg.desktop.auto_open_browser;
    match serve_desktop(cfg).await {
        Ok(()) => Ok(()),
        Err(err) => {
            let paths = DesktopPaths::resolve(data_dir_opt.as_deref());
            let msg = format!("{err:#}");
            tracing::error!(error = %msg, "desktop local edition exited with error");
            #[cfg(windows)]
            if allow_dialog {
                show_windows_error_dialog(
                    "Xianyu Hub 启动异常",
                    &format!(
                        "桌面本地服务启动失败：{msg}\n\n日志文件：{}",
                        paths.logs_dir.join("desktop-server.log").display()
                    ),
                );
            }
            #[cfg(not(windows))]
            let _ = (paths, allow_dialog);
            Err(err)
        }
    }
}

#[cfg(windows)]
fn show_windows_error_dialog(title: &str, message: &str) {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    #[link(name = "user32")]
    extern "system" {
        fn MessageBoxW(
            hwnd: *mut core::ffi::c_void,
            text: *const u16,
            caption: *const u16,
            utype: u32,
        ) -> i32;
    }
    let to_wide = |s: &str| -> Vec<u16> {
        OsStr::new(s)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    };
    let w_text = to_wide(message);
    let w_title = to_wide(title);
    const MB_ICONERROR: u32 = 0x0000_0010;
    unsafe {
        MessageBoxW(
            core::ptr::null_mut(),
            w_text.as_ptr(),
            w_title.as_ptr(),
            MB_ICONERROR,
        );
    }
}

fn should_default_to_desktop(config_arg: &Option<PathBuf>) -> bool {
    if std::env::var("XIANYU_DESKTOP__ENABLED")
        .ok()
        .is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
    {
        return true;
    }
    #[cfg(windows)]
    {
        let has_server_env = std::env::var("MASTER_KEY").is_ok()
            || std::env::var("DATABASE_URL").is_ok()
            || std::env::var("XIANYU_SERVER__BIND_ADDR").is_ok();
        let has_config_file =
            config_arg.is_some() || std::path::Path::new("config.toml").exists();
        return !has_server_env && !has_config_file;
    }
    #[cfg(not(windows))]
    {
        let _ = config_arg;
        false
    }
}

async fn serve(cfg: AppConfig) -> Result<()> {
    let crypto = cfg.load_crypto()?;
    let pool = DbPool::connect(&cfg.database).await?;
    pool.health_check().await?;

    let env_opt = |name: &str| std::env::var(name).ok().filter(|s| !s.trim().is_empty());

    // 0. 首次启动引导管理员账号（users 表为空时自动创建）
    let boot_admin_user = env_opt(&cfg.server.admin_username_env).unwrap_or_else(|| "admin".to_owned());
    let boot_admin_pass = env_opt(&cfg.server.admin_password_env);
    if let Some(pass) = boot_admin_pass.as_deref() {
        match ensure_bootstrap_admin(&pool, &boot_admin_user, pass).await {
            Ok(Some(id)) => {
                info!(admin_id = id, username = %boot_admin_user, "bootstrapped initial admin user");
            }
            Ok(None) => {}
            Err(e) => {
                return Err(anyhow::anyhow!("failed bootstrapping admin user: {e}"));
            }
        }
    } else {
        warn!(
            env = %cfg.server.admin_password_env,
            "ADMIN_PASSWORD is not set; if users table is empty, no initial admin will be created"
        );
    }

    // 1. 会话保活 / 真实闲鱼扫码登录适配器（注入监管中心，支持 Session 过期时自动无感续期）
    let session_refresher: Arc<dyn SessionRefresher> = if cfg.sidecar.enabled {
        let token = env_opt(&cfg.sidecar.auth_token_env).map(SecretString::new);
        let sidecar = HttpSidecarRefresher::new(SidecarClientConfig {
            base_url: cfg.sidecar.base_url.clone(),
            auth_token: token,
            timeout_ms: cfg.sidecar.timeout_ms,
        })
        .context("failed to build sidecar refresher")?;
        info!(base_url = %cfg.sidecar.base_url, "sidecar session refresher enabled");
        Arc::new(sidecar)
    } else {
        Arc::new(ManualCookieRefresher)
    };

    // 2. 核心业务服务装配（含多渠道告警中枢与账号监管）
    let (delivery, responder, notifier, supervisor, reconciler, started_accounts) =
        build_core_services(&cfg, &pool, &crypto, Some(session_refresher.clone())).await?;

    let reconciler_cancel = CancellationToken::new();
    let reconciler_handle = reconciler.clone().spawn(reconciler_cancel.clone());
    let housekeeping_handle = spawn_db_housekeeping(pool.clone(), reconciler_cancel.clone());

    let admin_token = cfg.load_admin_token();

    let state = AppState::new(
        pool.clone(),
        crypto,
        delivery,
        responder,
        notifier,
        supervisor.clone(),
        reconciler,
        session_refresher,
        cfg.sidecar.enabled,
        admin_token,
        cfg.server.cookie_secure,
        cfg.server.session_ttl_hours,
    );
    let app = api::build_router(state, &cfg.server);

    let addr: SocketAddr = cfg
        .server
        .bind_addr
        .parse()
        .with_context(|| format!("invalid server.bind_addr: {}", cfg.server.bind_addr))?;
    let listener = TcpListener::bind(addr)
        .await
        .with_context(|| format!("failed binding {addr}"))?;

    info!(
        %addr,
        db_kind = ?pool.kind(),
        started_accounts,
        sidecar_enabled = cfg.sidecar.enabled,
        "xianyu-hub production server listening"
    );

    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await
        .context("http server exited with error")?;

    // 有序优雅停机
    info!("shutdown signal received; stopping reconciler");
    reconciler_cancel.cancel();
    let _ = reconciler_handle.await;
    let _ = housekeeping_handle.await;

    info!("draining in-flight deliveries and closing account websockets");
    supervisor.shutdown_all().await;

    info!("closing database pool");
    pool.close().await;
    info!("graceful shutdown complete");
    Ok(())
}

/// 桌面本地安装版主入口：
/// - 全部业务数据（SQLite WAL + 本地主密钥）均落盘于本机目录；
/// - 仅邀请码注册与账号认证经 HTTPS 接入中心服务器；
/// - 严禁监听公网地址，强制绑定 `127.0.0.1` 并自动开启单实例检测与桌面窗口拉起。
async fn serve_desktop(mut cfg: AppConfig) -> Result<()> {
    let custom_data_dir = cfg.desktop.data_dir.clone();
    let paths = DesktopPaths::resolve(custom_data_dir.as_deref());
    paths.ensure_dirs()?;

    // 1. OS 级单实例独占锁：若旧实例正在优雅退出中，在 3 秒内自动重试获取锁，避免退出后秒重启失败
    let mut instance_lock = acquire_desktop_instance_lock(&paths)?;
    if instance_lock.is_none() {
        info!("another desktop instance holds the single-instance lock; waiting for health or lock release");
        for _ in 0..15 {
            if let Some(existing_url) = probe_existing_desktop_instance(&paths).await {
                if cfg.desktop.auto_open_browser {
                    launch_desktop_window(&existing_url, &paths.data_dir, custom_data_dir.as_deref());
                }
                return Ok(());
            }
            if let Some(acquired) = acquire_desktop_instance_lock(&paths)? {
                instance_lock = Some(acquired);
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        }
    }
    let Some(_instance_lock) = instance_lock else {
        return Ok(());
    };

    // 2. 兜底检测：若已有健康实例在运行，直接唤起其窗口并退出
    if let Some(existing_url) = probe_existing_desktop_instance(&paths).await {
        info!(url = %existing_url, "detected existing desktop instance; opening window");
        if cfg.desktop.auto_open_browser {
            launch_desktop_window(&existing_url, &paths.data_dir, custom_data_dir.as_deref());
        }
        return Ok(());
    }

    let crypto = paths.load_or_create_crypto()?;
    let db_cfg = DatabaseConfig::sqlite_file(&paths.db_path);
    let pool = DbPool::connect(&db_cfg).await?;
    pool.health_check().await?;

    // 桌面版通过本机 HTTP 回环访问，必须关闭 Cookie Secure 属性并清空跨域白名单
    cfg.server.cookie_secure = false;
    cfg.server.cors_origins.clear();

    let auth_client = Arc::new(RemoteAuthClient::new(&cfg.desktop.auth_server_url)?);
    let dynamic_refresher = Arc::new(DynamicSessionRefresher::new(
        Arc::new(ManualCookieRefresher),
        false,
    ));
    let desktop_shutdown = CancellationToken::new();
    let desktop_env = Arc::new(DesktopEnvManager::new(
        paths.clone(),
        auth_client.clone(),
        cfg.desktop.sidecar_port,
        dynamic_refresher.clone(),
        desktop_shutdown.clone(),
    )?);

    let (delivery, responder, notifier, supervisor, reconciler, started_accounts) =
        build_core_services(&cfg, &pool, &crypto, Some(dynamic_refresher.clone())).await?;

    let reconciler_cancel = CancellationToken::new();
    let reconciler_handle = reconciler.clone().spawn(reconciler_cancel.clone());
    let housekeeping_handle = spawn_db_housekeeping(pool.clone(), reconciler_cancel.clone());

    // 后台尝试自动拉起已安装的本地扫码 Sidecar（未安装时不阻断主界面启动）
    let sidecar_boot_mgr = desktop_env.clone();
    tokio::spawn(async move {
        match sidecar_boot_mgr.try_start_sidecar().await {
            Ok(true) => info!("auto-started local desktop QR sidecar"),
            Ok(false) => info!("local QR sidecar dependencies not installed yet; available for one-click install in UI"),
            Err(e) => warn!(error = %e, "auto-starting local QR sidecar failed"),
        }
    });

    let state = AppState::new_with_dynamic_refresher(
        pool.clone(),
        crypto,
        delivery,
        responder,
        notifier,
        supervisor.clone(),
        reconciler,
        dynamic_refresher,
        None,
        false,
        cfg.server.session_ttl_hours,
    )
    .with_desktop(auth_client.clone(), Some(desktop_env.clone()));

    let app = api::build_router(state, &cfg.server);

    // 强制绑定 127.0.0.1（支持端口冲突自动顺延）
    let preferred_port = cfg
        .server
        .bind_addr
        .parse::<SocketAddr>()
        .map(|s| s.port())
        .unwrap_or(18080);
    let (listener, bound_addr) = bind_loopback_port(preferred_port).await?;
    let local_url = format!("http://127.0.0.1:{}", bound_addr.port());

    let _ = std::fs::write(&paths.port_file_path, bound_addr.port().to_string());

    info!(
        url = %local_url,
        auth_server = %auth_client.base_url(),
        data_dir = %paths.data_dir.display(),
        started_accounts,
        "xianyu-hub desktop local edition listening"
    );

    if cfg.desktop.auto_open_browser {
        let open_url = local_url.clone();
        let data_dir = paths.data_dir.clone();
        let custom_dir = custom_data_dir.clone();
        tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(350)).await;
            launch_desktop_window(&open_url, &data_dir, custom_dir.as_deref());
        });
    }

    let shutdown_token = desktop_shutdown.clone();
    axum::serve(listener, app)
        .with_graceful_shutdown(async move {
            tokio::select! {
                _ = shutdown_signal() => {}
                _ = shutdown_token.cancelled() => {}
            }
        })
        .await
        .context("desktop http server exited with error")?;

    info!("desktop shutdown initiated; stopping local sidecar and background tasks");
    // 立即移除端口文件，避免退出后短时间内重启误判旧实例仍存活
    let _ = std::fs::remove_file(&paths.port_file_path);
    desktop_env.stop_sidecar().await;

    reconciler_cancel.cancel();
    let _ = reconciler_handle.await;
    let _ = housekeeping_handle.await;

    supervisor.shutdown_all().await;
    pool.close().await;
    info!("desktop graceful shutdown complete");
    Ok(())
}

async fn bind_loopback_port(preferred: u16) -> Result<(TcpListener, SocketAddr)> {
    let start = if preferred == 0 { 18080 } else { preferred };
    for offset in 0..20u16 {
        let port = start.saturating_add(offset);
        let addr = SocketAddr::from(([127, 0, 0, 1], port));
        if let Ok(listener) = TcpListener::bind(addr).await {
            let bound = listener.local_addr()?;
            return Ok((listener, bound));
        }
    }
    let listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .context("failed binding any 127.0.0.1 ephemeral port")?;
    let bound = listener.local_addr()?;
    Ok((listener, bound))
}

async fn build_core_services(
    cfg: &AppConfig,
    pool: &DbPool,
    crypto: &Crypto,
    session_refresher: Option<Arc<dyn SessionRefresher>>,
) -> Result<(
    DeliveryEngine,
    ResponderEngine,
    NotifierHub,
    AccountSupervisor,
    DeliveryReconciler,
    usize,
)> {
    let env_opt = |name: &str| std::env::var(name).ok().filter(|s| !s.trim().is_empty());

    let bark = env_opt(&cfg.notifier.bark_url_env);
    let feishu = env_opt(&cfg.notifier.feishu_webhook_env);
    let dingtalk = env_opt(&cfg.notifier.dingtalk_webhook_env);
    let wecom = env_opt(&cfg.notifier.wecom_webhook_env);
    let generic = env_opt(&cfg.notifier.generic_webhook_env);
    let notifier = NotifierHub::from_urls(
        bark.as_deref(),
        feishu.as_deref(),
        dingtalk.as_deref(),
        wecom.as_deref(),
        generic.as_deref(),
        NotifierHubConfig {
            dedup_window_ms: (cfg.notifier.dedup_window_secs as i64) * 1_000,
            timeout_ms: cfg.notifier.timeout_ms,
        },
    )
    .with_db(pool.clone());
    info!(channels = ?notifier.channel_names(), "notifier hub initialized");

    let delivery_cfg = DeliveryEngineConfig {
        lease_ttl_ms: (cfg.delivery.lease_ttl_secs as i64) * 1_000,
        default_max_retries: i64::from(cfg.delivery.default_max_retries),
        external_default_timeout_ms: cfg.delivery.external_api_default_timeout_ms,
        ..Default::default()
    };
    let delivery = DeliveryEngine::new(DeliveryRepo::new(pool.clone(), crypto.clone()), delivery_cfg)
        .with_alert_sink(Arc::new(notifier.clone()));

    let llm_api_key = env_opt(&cfg.llm.api_key_env).map(SecretString::new);
    let responder_cfg = ResponderConfig {
        llm: LlmClientConfig {
            enabled: cfg.llm.enabled,
            base_url: cfg.llm.base_url.clone(),
            model: cfg.llm.model.clone(),
            api_key: llm_api_key,
            timeout_ms: cfg.llm.timeout_ms,
            max_tokens: cfg.llm.max_tokens,
            temperature: cfg.llm.temperature,
            max_rounds_per_session: i64::from(cfg.llm.max_rounds_per_session),
            context_messages: cfg.llm.context_messages,
            system_prompt_prefix: cfg.llm.system_prompt_prefix.clone(),
            ..Default::default()
        },
        default_reply: cfg.default_reply.clone(),
        dedup_cache_capacity: 10_000,
    };
    let responder =
        ResponderEngine::new(ResponderRepo::new(pool.clone()), responder_cfg).with_delivery(delivery.clone());

    let web_factory = Arc::new(WebProtocolFactory::goofish(cfg.protocol.clone()));

    let sup_cfg = SupervisorConfig {
        max_consecutive_errors: cfg.supervisor.max_consecutive_errors,
        reconnect_backoff: cfg.supervisor.reconnect_backoff.clone(),
        command_channel_size: cfg.supervisor.command_channel_size,
        shutdown_grace_ms: cfg.server.shutdown_grace_secs * 1_000,
    };
    let mut supervisor = AccountSupervisor::new(
        sup_cfg,
        web_factory,
        AccountRepo::new(pool.clone(), crypto.clone()),
        delivery.clone(),
        responder.clone(),
        notifier.clone(),
    );
    if let Some(refresher) = session_refresher {
        supervisor = supervisor.with_session_refresher(refresher);
    }
    let started_accounts = supervisor.load_and_start_all().await?;

    let reconciler = DeliveryReconciler::new(
        delivery.clone(),
        Arc::new(supervisor.clone()),
        ReconcilerConfig {
            reconcile_interval_ms: cfg.delivery.reconcile_interval_secs * 1_000,
            pending_poll_interval_ms: cfg.delivery.pending_order_poll_secs * 1_000,
            batch_size: 50,
        },
    );

    Ok((
        delivery,
        responder,
        notifier,
        supervisor,
        reconciler,
        started_accounts,
    ))
}

async fn shutdown_signal() {
    let ctrl_c = async {
        // 关键修复：Windows 下由无黑窗启动器（CREATE_NO_WINDOW / windows_subsystem="windows"）
        // 拉起的进程没有 Win32 控制台，`tokio::signal::ctrl_c()` 会立刻返回 Err。
        // 绝不可吞掉 Err 误判为收到 Ctrl+C，否则 axum 会在启动瞬间立即退出。
        if let Err(err) = tokio::signal::ctrl_c().await {
            tracing::debug!(
                error = %err,
                "ctrl_c signal handler unavailable in windowless process; waiting for explicit shutdown"
            );
            std::future::pending::<()>().await;
        }
    };

    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {}
        _ = terminate => {}
    }
}

/// 定期清理过期 / 已注销超过 7 天的 `user_sessions`，避免长期运行产生无效会话堆积。
fn spawn_db_housekeeping(pool: DbPool, cancel: CancellationToken) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let period = std::time::Duration::from_secs(6 * 3600);
        let mut tick = tokio::time::interval(period);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        loop {
            tokio::select! {
                biased;
                _ = cancel.cancelled() => break,
                _ = tick.tick() => {
                    let cutoff = xh_domain::time::now_ms() - 7 * 86_400_000;
                    let res = match &pool {
                        DbPool::Sqlite(p) => {
                            sqlx::query(
                                "DELETE FROM user_sessions \
                                 WHERE expires_at < ? OR (revoked_at IS NOT NULL AND revoked_at < ?)",
                            )
                            .bind(cutoff)
                            .bind(cutoff)
                            .execute(p)
                            .await
                            .map(|r| r.rows_affected())
                        }
                        DbPool::Postgres(p) => {
                            sqlx::query(
                                "DELETE FROM user_sessions \
                                 WHERE expires_at < $1 OR (revoked_at IS NOT NULL AND revoked_at < $2)",
                            )
                            .bind(cutoff)
                            .bind(cutoff)
                            .execute(p)
                            .await
                            .map(|r| r.rows_affected())
                        }
                    };
                    match res {
                        Ok(n) if n > 0 => info!(cleaned_sessions = n, "housekeeping purged stale user_sessions"),
                        Ok(_) => {}
                        Err(e) => warn!(error = %e, "housekeeping user_sessions cleanup failed"),
                    }
                }
            }
        }
    })
}
