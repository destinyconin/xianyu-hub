//! # xh-session-keeper
//!
//! 登录态保活与扫码登录的抽象层，将无头浏览器（Patchright / Playwright Sidecar）
//! 与 Rust 主进程完全解耦：
//!
//! - [`SessionRefresher`] Trait：统一支持手动粘贴 Cookie、定时续期与外部 Sidecar 扫码登录；
//! - [`manual::ManualCookieRefresher`]：校验与规范化手动粘贴的 Cookie；
//! - [`sidecar::HttpSidecarRefresher`]：通过 HTTP JSON 调用外部轻量浏览器 Sidecar 获取二维码及续期。

pub mod manual;
pub mod sidecar;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use xh_domain::account::ProxyConfig;
use xh_domain::ids::{AccountId, XianyuUserId};
use xh_domain::secret::SecretString;
use xh_domain::time::TimestampMs;
use xh_protocol::AccountContext;

#[derive(Debug, Error)]
pub enum SessionError {
    #[error("invalid cookie format: {0}")]
    InvalidCookie(String),
    #[error("operation not supported by refresher `{0}`")]
    Unsupported(&'static str),
    #[error("sidecar request failed: {0}")]
    Transport(String),
    #[error("sidecar returned error (status {status}): {message}")]
    SidecarRejected { status: u16, message: String },
    #[error("login qr code expired")]
    QrExpired,
    #[error("invalid refresher configuration: {0}")]
    Config(String),
}

/// 续期 / 登录成功后返回的新凭据。
#[derive(Debug, Clone)]
pub struct RefreshOutcome {
    pub cookie: SecretString,
    pub xianyu_user_id: Option<XianyuUserId>,
    pub nick: Option<String>,
    pub expires_at_ms: Option<TimestampMs>,
}

/// 扫码登录二维码挑战。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QrCodeChallenge {
    pub session_token: String,
    /// PNG/WebP Base64（可选，供后台直接渲染）。
    pub qr_image_base64: Option<String>,
    /// 二维码原始链接（可选）。
    pub qr_url: Option<String>,
    pub expires_at_ms: TimestampMs,
}

/// 轮询扫码登录状态。
#[derive(Debug, Clone)]
pub enum QrPollStatus {
    Pending,
    Scanned,
    /// 异地/风控触发二次安全核验（如人脸核验二维码）。
    VerificationRequired {
        message: String,
        qr_image_base64: Option<String>,
        verify_url: Option<String>,
        expires_at_ms: Option<TimestampMs>,
    },
    Confirmed(RefreshOutcome),
    Expired,
    /// 明确取消或失败（附带可读原因）。
    Failed {
        reason: String,
    },
}

/// 登录态保活与续期抽象。
#[async_trait]
pub trait SessionRefresher: Send + Sync + 'static {
    fn kind(&self) -> &'static str;

    /// 尝试续期已有 Cookie（HTTP 轻量续期或通过 Sidecar 打开保活页刷新）。
    async fn refresh_cookie(&self, ctx: &AccountContext) -> Result<RefreshOutcome, SessionError>;

    /// 发起扫码登录，返回二维码信息。
    async fn start_qr_login(
        &self,
        account_id: AccountId,
        proxy: &ProxyConfig,
    ) -> Result<QrCodeChallenge, SessionError>;

    /// 轮询扫码结果。
    async fn poll_qr_login(&self, session_token: &str) -> Result<QrPollStatus, SessionError>;
}
