use thiserror::Error;
use xh_domain::account::RiskKind;

/// 协议层错误。刻意保持 `Clone`（不持有底层错误对象），便于 Mock 故障注入与跨任务传递。
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ProtocolError {
    /// 登录态失效（Cookie / Token 过期）。
    #[error("login session expired: {0}")]
    TokenExpired(String),
    /// 平台风控挑战（滑块、人脸、账号限制……）。
    #[error("risk control challenge ({kind}): {detail}")]
    RiskChallenge { kind: RiskKind, detail: String },
    /// 平台限流。
    #[error("rate limited by platform: {0}")]
    RateLimited(String),
    #[error("network error: {0}")]
    Network(String),
    #[error("timeout: {0}")]
    Timeout(String),
    /// 平台明确拒绝（业务错误码）。
    #[error("platform rejected request [{code}]: {message}")]
    Rejected { code: String, message: String },
    #[error("not found: {0}")]
    NotFound(String),
    #[error("decode error: {0}")]
    Decode(String),
    #[error("websocket not connected")]
    NotConnected,
    /// 协议细节尚未对接（TODO 插件点）。
    #[error("not implemented: {0}")]
    NotImplemented(&'static str),
    #[error("invalid configuration: {0}")]
    Config(String),
}

impl ProtocolError {
    /// 是否为「会话级致命错误」：必须立即熔断账号、断开 WS，并通知人工处理。
    pub fn is_session_fatal(&self) -> bool {
        matches!(self, Self::TokenExpired(_) | Self::RiskChallenge { .. })
    }

    /// 是否可以安全地自动重试（瞬时故障）。
    pub fn is_retryable(&self) -> bool {
        matches!(
            self,
            Self::Network(_) | Self::Timeout(_) | Self::RateLimited(_) | Self::NotConnected
        )
    }

    /// 对应的风控类型（用于熔断告警）。
    pub fn risk_kind(&self) -> Option<RiskKind> {
        match self {
            Self::TokenExpired(_) => Some(RiskKind::CookieExpired),
            Self::RiskChallenge { kind, .. } => Some(*kind),
            _ => None,
        }
    }
}

impl From<reqwest::Error> for ProtocolError {
    fn from(e: reqwest::Error) -> Self {
        // 注意：reqwest::Error 的 Display 可能包含 URL（含查询参数），日志层会统一脱敏。
        if e.is_timeout() {
            Self::Timeout(e.to_string())
        } else if e.is_decode() {
            Self::Decode(e.to_string())
        } else {
            Self::Network(e.to_string())
        }
    }
}

impl From<tokio_tungstenite::tungstenite::Error> for ProtocolError {
    fn from(e: tokio_tungstenite::tungstenite::Error) -> Self {
        Self::Network(format!("websocket: {e}"))
    }
}

impl From<serde_json::Error> for ProtocolError {
    fn from(e: serde_json::Error) -> Self {
        Self::Decode(e.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classification() {
        assert!(ProtocolError::TokenExpired("x".into()).is_session_fatal());
        assert!(ProtocolError::RiskChallenge {
            kind: RiskKind::SliderCaptcha,
            detail: String::new()
        }
        .is_session_fatal());
        assert!(!ProtocolError::Network("x".into()).is_session_fatal());
        assert!(ProtocolError::Timeout("x".into()).is_retryable());
        assert!(!ProtocolError::Rejected {
            code: "E".into(),
            message: "m".into()
        }
        .is_retryable());
        assert_eq!(
            ProtocolError::TokenExpired("x".into()).risk_kind(),
            Some(RiskKind::CookieExpired)
        );
    }
}
