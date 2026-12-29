//! 全局配置加载（优先级：环境变量 `XIANYU_*` > `config.toml` > 内置默认值）。
//!
//! 环境变量使用双下划线映射嵌套字段，例如：
//! - `XIANYU_SERVER__BIND_ADDR=0.0.0.0:8080`
//! - `XIANYU_DATABASE__URL=postgres://user:pass@127.0.0.1:5432/xianyu_hub`
//! - `XIANYU_LOGGING__JSON=false`
//!
//! 同时兼容常见顶层环境变量 `DATABASE_URL`、`RUST_LOG`。

use std::path::Path;

use anyhow::{bail, Context, Result};
use figment::providers::{Env, Format, Serialized, Toml};
use figment::Figment;
use serde::{Deserialize, Serialize};
use xh_domain::backoff::BackoffPolicy;
use xh_domain::crypto::Crypto;
use xh_domain::secret::SecretString;
use xh_protocol::web::WebClientConfig;
use xh_storage::DatabaseConfig;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct AppConfig {
    pub server: ServerConfig,
    pub database: DatabaseConfig,
    pub security: SecurityConfig,
    pub logging: LoggingConfig,
    pub protocol: WebClientConfig,
    pub supervisor: SupervisorConfig,
    pub delivery: DeliveryConfig,
    pub llm: LlmConfig,
    pub default_reply: xh_responder::DefaultReplyConfig,
    pub notifier: NotifierConfig,
    pub sidecar: SidecarConfig,
    pub desktop: DesktopConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ServerConfig {
    pub bind_addr: String,
    /// 可选运维自动化鉴权 Token 所在的环境变量名（非必填，Web 控制台使用账号密码会话登录）。
    pub admin_token_env: String,
    /// 首次启动自动创建的管理员用户名环境变量名。
    pub admin_username_env: String,
    /// 首次启动自动创建的管理员密码环境变量名。
    pub admin_password_env: String,
    /// 会话 Cookie 是否附加 Secure 属性（HTTPS 部署开启）。
    pub cookie_secure: bool,
    /// 会话有效期（小时），默认 168（7 天）。
    pub session_ttl_hours: u64,
    /// 允许跨域的前端 Origin 列表，空表示同源。
    pub cors_origins: Vec<String>,
    /// 可选静态前端 SPA 目录（存在时作为根路由 fallback 托管）。
    pub static_dir: Option<String>,
    /// 停机时等待在途发货事务完成的宽限秒数。
    pub shutdown_grace_secs: u64,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            bind_addr: "127.0.0.1:8080".to_owned(),
            admin_token_env: "ADMIN_TOKEN".to_owned(),
            admin_username_env: "ADMIN_USERNAME".to_owned(),
            admin_password_env: "ADMIN_PASSWORD".to_owned(),
            cookie_secure: true,
            session_ttl_hours: 168,
            cors_origins: Vec::new(),
            static_dir: None,
            shutdown_grace_secs: 30,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct SecurityConfig {
    /// 主加密密钥（32 字节 Base64 或 64 位 Hex）所在环境变量名。
    pub master_key_env: String,
    /// 密钥轮换时的旧密钥环境变量名（逗号分隔，仅用于解密）。
    pub fallback_keys_env: String,
}

impl Default for SecurityConfig {
    fn default() -> Self {
        Self {
            master_key_env: "MASTER_KEY".to_owned(),
            fallback_keys_env: "MASTER_KEY_FALLBACKS".to_owned(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct LoggingConfig {
    /// `tracing_subscriber::EnvFilter` 表达式（可被 `RUST_LOG` 覆盖）。
    pub filter: String,
    /// 是否输出结构化 JSON 日志。
    pub json: bool,
    /// 是否对每行日志自动正则脱敏。
    pub redact: bool,
}

impl Default for LoggingConfig {
    fn default() -> Self {
        Self {
            filter: "info,xh_=debug,xianyu_hub=debug".to_owned(),
            json: true,
            redact: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct SupervisorConfig {
    /// 连续接口/协议报错达到该阈值后自动触发风控熔断（RiskPaused）。
    pub max_consecutive_errors: u32,
    /// WS 断线指数退避重连策略。
    pub reconnect_backoff: BackoffPolicy,
    /// 账号指令队列容量。
    pub command_channel_size: usize,
}

impl Default for SupervisorConfig {
    fn default() -> Self {
        Self {
            max_consecutive_errors: 5,
            reconnect_backoff: BackoffPolicy::default(),
            command_channel_size: 64,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct DeliveryConfig {
    /// 补偿扫描间隔（秒）：扫描 KeyAllocated / DeliveryFailed / RetryPending。
    pub reconcile_interval_secs: u64,
    /// 定时主动拉取平台「待发货」订单间隔（秒），防止 WS 漏推。
    pub pending_order_poll_secs: u64,
    /// 处理租约有效期（秒），防止并发或进程崩溃导致订单永久锁死。
    pub lease_ttl_secs: u64,
    /// 默认最大自动重试次数，超限转人工介入并告警。
    pub default_max_retries: u32,
    /// 确认发货前单笔外部 API 取卡超时（毫秒）。
    pub external_api_default_timeout_ms: u64,
}

impl Default for DeliveryConfig {
    fn default() -> Self {
        Self {
            reconcile_interval_secs: 15,
            pending_order_poll_secs: 60,
            lease_ttl_secs: 60,
            default_max_retries: 5,
            external_api_default_timeout_ms: 8_000,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct LlmConfig {
    pub enabled: bool,
    /// OpenAI 兼容接口地址，例如 `https://api.openai.com/v1`。
    pub base_url: String,
    pub model: String,
    /// API Key 所在环境变量名（不直接明文写入配置文件）。
    pub api_key_env: String,
    pub timeout_ms: u64,
    pub max_tokens: u32,
    pub temperature: f32,
    /// 单会话最大 AI 回复轮次，防恶意刷 Token。
    pub max_rounds_per_session: u32,
    /// 组装最近 N 条聊天记录作为上下文。
    pub context_messages: usize,
    pub system_prompt_prefix: String,
}

impl Default for LlmConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            base_url: "https://api.openai.com/v1".to_owned(),
            model: "gpt-4o-mini".to_owned(),
            api_key_env: "LLM_API_KEY".to_owned(),
            timeout_ms: 15_000,
            max_tokens: 300,
            temperature: 0.4,
            max_rounds_per_session: 10,
            context_messages: 8,
            system_prompt_prefix: "你是一名专业、友善、回复简短的闲鱼虚拟商品客服，严禁编造商品说明之外的承诺。".to_owned(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct NotifierConfig {
    /// 告警去重抑制窗口（秒）：同一 `dedup_key` 在窗口内不重复推送。
    pub dedup_window_secs: u64,
    pub timeout_ms: u64,
    /// 各推送渠道对应的环境变量名（Webhook URL 含密钥，建议通过环境变量注入）。
    pub bark_url_env: String,
    pub feishu_webhook_env: String,
    pub dingtalk_webhook_env: String,
    pub wecom_webhook_env: String,
    pub generic_webhook_env: String,
}

impl Default for NotifierConfig {
    fn default() -> Self {
        Self {
            dedup_window_secs: 300,
            timeout_ms: 8_000,
            bark_url_env: "NOTIFY_BARK_URL".to_owned(),
            feishu_webhook_env: "NOTIFY_FEISHU_WEBHOOK".to_owned(),
            dingtalk_webhook_env: "NOTIFY_DINGTALK_WEBHOOK".to_owned(),
            wecom_webhook_env: "NOTIFY_WECOM_WEBHOOK".to_owned(),
            generic_webhook_env: "NOTIFY_GENERIC_WEBHOOK".to_owned(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct SidecarConfig {
    pub enabled: bool,
    pub base_url: String,
    pub auth_token_env: String,
    pub timeout_ms: u64,
}

impl Default for SidecarConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            base_url: "http://127.0.0.1:9100".to_owned(),
            auth_token_env: "SIDECAR_TOKEN".to_owned(),
            timeout_ms: 30_000,
        }
    }
}

/// 桌面本地安装版配置（数据全存本机，仅邀请码注册与账号认证连接中心服务器）。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct DesktopConfig {
    /// 是否启用桌面本地版模式。
    pub enabled: bool,
    /// 中心注册与认证服务器地址（生产环境强制 HTTPS，例如 `https://yubot.xxbot.org`）。
    pub auth_server_url: String,
    /// 仅开发/自动化集成测试允许指向 `http://127.0.0.1` 模拟中心服务器。
    pub allow_insecure_auth_url: bool,
    /// 本地数据与运行环境根目录（留空时 Windows 自动使用 `%LOCALAPPDATA%\XianyuHub`）。
    pub data_dir: Option<String>,
    /// 启动就绪后自动拉起桌面应用窗口（优先 Edge/Chrome App 模式，回退默认浏览器）。
    pub auto_open_browser: bool,
    /// 本地内置扫码 Sidecar 监听端口（仅绑定 127.0.0.1）。
    pub sidecar_port: u16,
}

impl Default for DesktopConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            auth_server_url: "https://yubot.xxbot.org".to_owned(),
            allow_insecure_auth_url: false,
            data_dir: None,
            auto_open_browser: true,
            sidecar_port: 19100,
        }
    }
}

impl AppConfig {
    /// 从可选 TOML 文件与环境变量加载配置。
    pub fn load(config_path: Option<&Path>) -> Result<Self> {
        let _ = dotenvy::dotenv();
        Self::load_inner(config_path, true)
    }

    /// 仅从指定 TOML 文件与内置默认值加载（不读取 `.env` 与进程环境变量，用于确定性单测）。
    pub fn load_from_file_only(config_path: &Path) -> Result<Self> {
        Self::load_inner(Some(config_path), false)
    }

    fn load_inner(config_path: Option<&Path>, include_env: bool) -> Result<Self> {
        let mut fig = Figment::from(Serialized::defaults(Self::default()));
        if let Some(path) = config_path {
            if path.exists() {
                fig = fig.merge(Toml::file(path));
            } else {
                bail!("config file not found: {}", path.display());
            }
        } else if Path::new("config.toml").exists() {
            fig = fig.merge(Toml::file("config.toml"));
        }

        if include_env {
            fig = fig.merge(Env::prefixed("XIANYU_").split("__"));
        }

        let mut cfg: Self = fig.extract().context("failed to load application config")?;

        // 兼容常见顶层环境变量覆盖
        if include_env {
            if let Ok(db_url) = std::env::var("DATABASE_URL") {
                if !db_url.trim().is_empty() {
                    cfg.database.url = db_url;
                }
            }
            if let Ok(rust_log) = std::env::var("RUST_LOG") {
                if !rust_log.trim().is_empty() {
                    cfg.logging.filter = rust_log;
                }
            }
        }

        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<()> {
        if self.database.url.trim().is_empty() {
            bail!("database.url must not be empty");
        }
        if self.supervisor.max_consecutive_errors == 0 {
            bail!("supervisor.max_consecutive_errors must be >= 1");
        }
        if self.delivery.lease_ttl_secs < 5 {
            bail!("delivery.lease_ttl_secs must be >= 5");
        }
        if self.sidecar.enabled && self.sidecar.base_url.trim().is_empty() {
            bail!("sidecar.base_url is required when sidecar.enabled = true");
        }
        if self.desktop.enabled {
            let parsed = url::Url::parse(self.desktop.auth_server_url.trim()).with_context(|| {
                format!(
                    "desktop.auth_server_url is not a valid URL: {}",
                    self.desktop.auth_server_url
                )
            })?;
            let host = parsed.host_str().unwrap_or("");
            if host.is_empty() {
                bail!("desktop.auth_server_url must contain a valid host");
            }
            let is_loopback = host.eq_ignore_ascii_case("localhost")
                || host == "127.0.0.1"
                || host == "::1"
                || host == "[::1]";
            match parsed.scheme() {
                "https" => {}
                "http" if self.desktop.allow_insecure_auth_url && is_loopback => {}
                _ => {
                    bail!(
                        "desktop.auth_server_url must use https:// (got {})",
                        self.desktop.auth_server_url
                    );
                }
            }
        }
        Ok(())
    }

    /// 按配置从环境变量加载主加密器（含可选旧密钥用于轮换解密）。
    pub fn load_crypto(&self) -> Result<Crypto> {
        let mut crypto = Crypto::from_env(&self.security.master_key_env)
            .with_context(|| format!("failed to load master key from env {}", self.security.master_key_env))?;
        if let Ok(raw) = std::env::var(&self.security.fallback_keys_env) {
            let keys: Vec<&str> = raw
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .collect();
            if !keys.is_empty() {
                crypto = crypto
                    .with_fallback_keys(keys)
                    .context("failed to parse fallback master keys")?;
            }
        }
        Ok(crypto)
    }

    /// 读取可选的管理后台 Token。
    pub fn load_admin_token(&self) -> Option<SecretString> {
        std::env::var(&self.server.admin_token_env)
            .ok()
            .filter(|s| !s.trim().is_empty())
            .map(SecretString::new)
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write;
    use tempfile::NamedTempFile;

    use super::*;

    #[test]
    fn defaults_are_valid() {
        let cfg = AppConfig::default();
        cfg.validate().unwrap();
        assert_eq!(cfg.server.bind_addr, "127.0.0.1:8080");
        assert!(cfg.logging.json);
        assert!(cfg.logging.redact);
    }

    #[test]
    fn loads_toml_override() {
        let mut f = NamedTempFile::new().unwrap();
        writeln!(
            f,
            r#"
[server]
bind_addr = "0.0.0.0:9090"

[supervisor]
max_consecutive_errors = 3

[delivery]
reconcile_interval_secs = 5
"#
        )
        .unwrap();

        let cfg = AppConfig::load_from_file_only(f.path()).unwrap();
        assert_eq!(cfg.server.bind_addr, "0.0.0.0:9090");
        assert_eq!(cfg.supervisor.max_consecutive_errors, 3);
        assert_eq!(cfg.delivery.reconcile_interval_secs, 5);
    }

    #[test]
    fn validation_catches_invalid_values() {
        let mut cfg = AppConfig::default();
        cfg.supervisor.max_consecutive_errors = 0;
        assert!(cfg.validate().is_err());

        let mut cfg2 = AppConfig::default();
        cfg2.sidecar.enabled = true;
        cfg2.sidecar.base_url.clear();
        assert!(cfg2.validate().is_err());
    }
}
