//! 账号状态、协议类型、代理配置与风控分类。

use std::fmt;

use serde::{Deserialize, Serialize};
use url::Url;

use crate::error::DomainError;
use crate::secret::SecretString;

string_enum! {
    /// 账号运行状态（持久化到 `accounts.status`，并实时推送到后台）。
    pub enum AccountStatus {
        Offline => "offline",
        Connecting => "connecting",
        Online => "online",
        Reconnecting => "reconnecting",
        /// 管理员手动暂停。
        Paused => "paused",
        /// 风控熔断：已断开 WS，需人工处理后恢复。
        RiskPaused => "risk_paused",
        /// 账号被禁用（不会被自动拉起）。
        Disabled => "disabled",
    }
}

impl AccountStatus {
    /// 是否允许自动重连（风控 / 手动暂停 / 禁用 状态下必须人工介入）。
    pub fn allows_auto_reconnect(self) -> bool {
        matches!(self, Self::Offline | Self::Connecting | Self::Online | Self::Reconnecting)
    }
}

string_enum! {
    /// 协议实现类型。
    pub enum ProtocolKind {
        Web => "web",
        Mock => "mock",
    }
}

string_enum! {
    pub enum ProxyKind {
        Direct => "direct",
        Http => "http",
        Socks5 => "socks5",
    }
}

string_enum! {
    /// 风控 / 会话异常类型。
    pub enum RiskKind {
        CookieExpired => "cookie_expired",
        SliderCaptcha => "slider_captcha",
        FaceVerification => "face_verification",
        ConsecutiveErrors => "consecutive_errors",
        AccountRestricted => "account_restricted",
        Unknown => "unknown",
    }
}

impl RiskKind {
    /// 中文描述。
    pub fn label(self) -> &'static str {
        match self {
            Self::CookieExpired => "登录态失效",
            Self::SliderCaptcha => "触发滑块验证",
            Self::FaceVerification => "需要人脸核验",
            Self::ConsecutiveErrors => "接口连续报错",
            Self::AccountRestricted => "账号被限制",
            Self::Unknown => "未知风控",
        }
    }

    /// 告警中附带的建议处理动作。
    pub fn suggested_action(self) -> &'static str {
        match self {
            Self::CookieExpired => "请在后台重新扫码登录或粘贴新 Cookie，然后恢复账号",
            Self::SliderCaptcha => "请使用该账号常用设备/同代理 IP 打开闲鱼网页版完成滑块验证，再恢复账号",
            Self::FaceVerification => "请在闲鱼 App 内完成人脸核验，至少等待 30 分钟后再恢复账号",
            Self::ConsecutiveErrors => "请检查代理 IP 可用性与协议适配器日志，确认无误后恢复账号",
            Self::AccountRestricted => "请登录闲鱼 App 查看账号处罚详情，期间不要自动化操作",
            Self::Unknown => "请查看日志定位原因后手动恢复",
        }
    }
}

/// 代理配置。密码使用 [`SecretString`] 防止误打日志。
#[derive(Clone, PartialEq, Eq)]
pub struct ProxyConfig {
    pub kind: ProxyKind,
    pub host: String,
    pub port: u16,
    pub username: Option<String>,
    pub password: Option<SecretString>,
}

impl ProxyConfig {
    pub fn direct() -> Self {
        Self {
            kind: ProxyKind::Direct,
            host: String::new(),
            port: 0,
            username: None,
            password: None,
        }
    }

    pub fn is_direct(&self) -> bool {
        self.kind == ProxyKind::Direct
    }

    /// 解析代理 URL：`direct` / 空串 / `http://[user:pass@]host:port` / `socks5://...` / `socks5h://...`。
    pub fn parse(raw: &str) -> Result<Self, DomainError> {
        let raw = raw.trim();
        if raw.is_empty() || raw.eq_ignore_ascii_case("direct") {
            return Ok(Self::direct());
        }
        let url = Url::parse(raw).map_err(|e| DomainError::Validation(format!("invalid proxy url: {e}")))?;
        let kind = match url.scheme() {
            "http" | "https" => ProxyKind::Http,
            "socks5" | "socks5h" => ProxyKind::Socks5,
            other => {
                return Err(DomainError::Validation(format!(
                    "unsupported proxy scheme: {other}"
                )))
            }
        };
        let host = url
            .host_str()
            .ok_or_else(|| DomainError::Validation("proxy url missing host".into()))?
            .to_owned();
        let port = url
            .port_or_known_default()
            .ok_or_else(|| DomainError::Validation("proxy url missing port".into()))?;
        let username = (!url.username().is_empty()).then(|| percent_decode(url.username()));
        let password = url.password().map(|p| SecretString::new(percent_decode(p)));
        Ok(Self {
            kind,
            host,
            port,
            username,
            password,
        })
    }

    /// 生成供 reqwest 使用的代理 URL。SOCKS5 统一使用 `socks5h` 由代理端解析 DNS，防止 DNS 泄露真实出口。
    /// 返回值包含明文密码，**禁止打印**。
    pub fn to_url(&self) -> Option<String> {
        let scheme = match self.kind {
            ProxyKind::Direct => return None,
            ProxyKind::Http => "http",
            ProxyKind::Socks5 => "socks5h",
        };
        let mut url = Url::parse(&format!("{scheme}://{}:{}", self.host, self.port)).ok()?;
        if let Some(u) = &self.username {
            let _ = url.set_username(u);
            if let Some(p) = &self.password {
                let _ = url.set_password(Some(p.expose()));
            }
        }
        Some(url.to_string())
    }

    /// 可安全打印的描述。
    pub fn display_safe(&self) -> String {
        match self.kind {
            ProxyKind::Direct => "direct".to_owned(),
            _ => format!(
                "{}://{}{}:{}",
                self.kind,
                self.username.as_deref().map(|u| format!("{u}:***@")).unwrap_or_default(),
                self.host,
                self.port
            ),
        }
    }
}

impl fmt::Debug for ProxyConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.display_safe())
    }
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hi = (bytes[i + 1] as char).to_digit(16);
            let lo = (bytes[i + 2] as char).to_digit(16);
            if let (Some(hi), Some(lo)) = (hi, lo) {
                out.push((hi * 16 + lo) as u8);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// 拟人化延时区间（毫秒）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DelayRange {
    pub min_ms: u64,
    pub max_ms: u64,
}

impl DelayRange {
    pub fn new(min_ms: u64, max_ms: u64) -> Self {
        let (min_ms, max_ms) = if min_ms <= max_ms { (min_ms, max_ms) } else { (max_ms, min_ms) };
        Self { min_ms, max_ms }
    }

    /// 在区间内均匀取一个随机延时。
    pub fn sample(&self) -> std::time::Duration {
        use rand::Rng;
        let ms = if self.max_ms == self.min_ms {
            self.min_ms
        } else {
            rand::thread_rng().gen_range(self.min_ms..=self.max_ms)
        };
        std::time::Duration::from_millis(ms)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_direct() {
        assert!(ProxyConfig::parse("").unwrap().is_direct());
        assert!(ProxyConfig::parse("DIRECT").unwrap().is_direct());
        assert_eq!(ProxyConfig::direct().to_url(), None);
    }

    #[test]
    fn parse_socks5_with_auth() {
        let p = ProxyConfig::parse("socks5://alice:p%40ss@1.2.3.4:1080").unwrap();
        assert_eq!(p.kind, ProxyKind::Socks5);
        assert_eq!(p.host, "1.2.3.4");
        assert_eq!(p.port, 1080);
        assert_eq!(p.username.as_deref(), Some("alice"));
        assert_eq!(p.password.as_ref().unwrap().expose(), "p@ss");
        let url = p.to_url().unwrap();
        assert!(url.starts_with("socks5h://alice:"), "{url}");
        // Debug 输出不得包含密码
        let dbg = format!("{p:?}");
        assert!(!dbg.contains("p@ss") && !dbg.contains("p%40ss"), "{dbg}");
        assert!(dbg.contains("***"));
    }

    #[test]
    fn parse_http_default_port() {
        let p = ProxyConfig::parse("http://proxy.local").unwrap();
        assert_eq!(p.kind, ProxyKind::Http);
        assert_eq!(p.port, 80);
    }

    #[test]
    fn reject_unknown_scheme() {
        assert!(ProxyConfig::parse("ftp://x:1").is_err());
        assert!(ProxyConfig::parse("not a url").is_err());
    }

    #[test]
    fn delay_range_sampling() {
        let r = DelayRange::new(6000, 2000);
        assert_eq!(r.min_ms, 2000);
        for _ in 0..100 {
            let d = r.sample().as_millis() as u64;
            assert!((2000..=6000).contains(&d));
        }
        assert_eq!(DelayRange::new(5, 5).sample().as_millis(), 5);
    }

    #[test]
    fn risk_kind_has_suggestions() {
        for k in RiskKind::ALL {
            assert!(!k.label().is_empty());
            assert!(!k.suggested_action().is_empty());
        }
        assert!(!AccountStatus::RiskPaused.allows_auto_reconnect());
        assert!(AccountStatus::Reconnecting.allows_auto_reconnect());
    }
}
