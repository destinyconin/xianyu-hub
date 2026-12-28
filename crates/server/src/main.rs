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
use xh_protocol::mock::MockProtocolFactory;
use xh_protocol::web::WebProtocolFactory;
use xh_protocol::RouterProtocolFactory;
use xh_responder::{LlmClientConfig, ResponderConfig, ResponderEngine, ResponderRepo};
use xh_session_keeper::manual::ManualCookieRefresher;
use xh_session_keeper::sidecar::{HttpSidecarRefresher, SidecarClientConfig};
use xh_session_keeper::SessionRefresher;
use xh_storage::DbPool;
use xh_supervisor::{AccountRepo, AccountSupervisor, SupervisorConfig};
use xianyu_hub::api;
use xianyu_hub::api::state::AppState;
use xianyu_hub::config::AppConfig;
use xianyu_hub::logging;

#[derive(Debug, Parser)]
#[command(name = "xianyu-hub", version, about = "闲鱼多账号自动化管理工具")]
struct Cli {
    /// 配置文件路径（默认读取当前目录 config.toml，如存在）
    #[arg(short, long, global = true)]
    config: Option<PathBuf>,

    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// 启动主服务（默认子命令）
    Serve,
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
    let cmd = cli.command.unwrap_or(Command::Serve);

    if matches!(cmd, Command::GenerateKey) {
        println!("{}", Crypto::generate_master_key());
        return Ok(());
    }

    let cfg = AppConfig::load(cli.config.as_deref())?;
    logging::init(&cfg.logging);

    match cmd {
        Command::CheckConfig => {
            let crypto = cfg.load_crypto()?;
            info!(
                bind_addr = %cfg.server.bind_addr,
                db_url = %cfg.database.url,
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
        Command::Serve => serve(cfg).await,
        Command::GenerateKey => unreachable!(),
    }
}

async fn serve(cfg: AppConfig) -> Result<()> {
    let crypto = cfg.load_crypto()?;
    let pool = DbPool::connect(&cfg.database).await?;
    pool.health_check().await?;

    // 1. 多渠道告警中枢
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

    // 2. 自动卡密发货引擎
    let delivery_cfg = DeliveryEngineConfig {
        lease_ttl_ms: (cfg.delivery.lease_ttl_secs as i64) * 1_000,
        default_max_retries: i64::from(cfg.delivery.default_max_retries),
        external_default_timeout_ms: cfg.delivery.external_api_default_timeout_ms,
        ..Default::default()
    };
    let delivery = DeliveryEngine::new(DeliveryRepo::new(pool.clone(), crypto.clone()), delivery_cfg)
        .with_alert_sink(Arc::new(notifier.clone()));

    // 3. 分层智能回复引擎（OpenAI 兼容 LLM + 轻量 RAG）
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

    // 4. 协议路由工厂（Web 骨架 + Mock 调试共存）
    let mock_factory = MockProtocolFactory::new();
    let web_factory = WebProtocolFactory::skeleton(cfg.protocol.clone());
    let router_factory = Arc::new(RouterProtocolFactory::new(
        Arc::new(web_factory),
        Arc::new(mock_factory.clone()),
    ));

    // 5. 多账号 Actor 监管中心
    let sup_cfg = SupervisorConfig {
        max_consecutive_errors: cfg.supervisor.max_consecutive_errors,
        reconnect_backoff: cfg.supervisor.reconnect_backoff.clone(),
        command_channel_size: cfg.supervisor.command_channel_size,
        shutdown_grace_ms: cfg.server.shutdown_grace_secs * 1_000,
    };
    let supervisor = AccountSupervisor::new(
        sup_cfg,
        router_factory,
        AccountRepo::new(pool.clone(), crypto.clone()),
        delivery.clone(),
        responder.clone(),
        notifier.clone(),
    );
    let started_accounts = supervisor.load_and_start_all().await?;

    // 6. 后台补偿轮询器（Reconciler）
    let reconciler = DeliveryReconciler::new(
        delivery.clone(),
        Arc::new(supervisor.clone()),
        ReconcilerConfig {
            reconcile_interval_ms: cfg.delivery.reconcile_interval_secs * 1_000,
            pending_poll_interval_ms: cfg.delivery.pending_order_poll_secs * 1_000,
            batch_size: 50,
        },
    );
    let reconciler_cancel = CancellationToken::new();
    let reconciler_handle = reconciler.clone().spawn(reconciler_cancel.clone());

    // 7. 会话保活 / 扫码登录适配器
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

    let admin_token = cfg.load_admin_token();
    if admin_token.is_none() {
        warn!(
            env = %cfg.server.admin_token_env,
            "ADMIN_TOKEN is not set; admin API authentication is disabled (unsafe outside localhost)"
        );
    }

    let state = AppState::new(
        pool.clone(),
        crypto,
        delivery,
        responder,
        notifier,
        supervisor.clone(),
        reconciler,
        mock_factory,
        session_refresher,
        cfg.sidecar.enabled,
        admin_token,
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
        "xianyu-hub server listening"
    );

    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await
        .context("http server exited with error")?;

    // =========================================================================
    // 有序优雅停机：
    // 1. HTTP 已停止接入 -> 2. 停止补偿轮询 -> 3. 等待在途发货并断连 WS -> 4. 关闭数据库连接池
    // =========================================================================
    info!("shutdown signal received; stopping reconciler");
    reconciler_cancel.cancel();
    let _ = reconciler_handle.await;

    info!("draining in-flight deliveries and closing account websockets");
    supervisor.shutdown_all().await;

    info!("closing database pool");
    pool.close().await;
    info!("graceful shutdown complete");
    Ok(())
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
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
