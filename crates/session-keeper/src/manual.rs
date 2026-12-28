//! 手动粘贴 Cookie 校验与保活适配器。

use async_trait::async_trait;
use xh_domain::account::ProxyConfig;
use xh_domain::ids::{AccountId, XianyuUserId};
use xh_domain::secret::SecretString;
use xh_protocol::AccountContext;

use crate::{QrCodeChallenge, QrPollStatus, RefreshOutcome, SessionError, SessionRefresher};

/// 校验并规范化手动粘贴的 Cookie 字符串：
/// - 自动去除可能粘贴进来的 `Cookie:` 前缀与首尾空白；
/// - 拒绝换行符或控制字符（防止 HTTP 头注入）；
/// - 至少包含 1 个合法 `key=value` 对，并尝试提取 `unb` 字段作为 `xianyu_user_id`。
pub fn validate_and_normalize_cookie(
    raw: &str,
) -> Result<(SecretString, Option<XianyuUserId>), SessionError> {
    let trimmed = raw.trim();
    let stripped = trimmed
        .strip_prefix("Cookie:")
        .or_else(|| trimmed.strip_prefix("cookie:"))
        .unwrap_or(trimmed)
        .trim();

    if stripped.is_empty() {
        return Err(SessionError::InvalidCookie("cookie is empty".into()));
    }
    if stripped.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(SessionError::InvalidCookie(
            "cookie contains illegal control characters or newlines".into(),
        ));
    }

    let mut pairs = Vec::new();
    let mut user_id = None;
    for part in stripped.split(';') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        let Some((k, v)) = part.split_once('=') else {
            return Err(SessionError::InvalidCookie(format!(
                "segment missing `=`: {}",
                part.chars().take(16).collect::<String>()
            )));
        };
        let k = k.trim();
        let v = v.trim();
        if k.is_empty() {
            return Err(SessionError::InvalidCookie("empty cookie key".into()));
        }
        if k == "unb" && !v.is_empty() {
            user_id = Some(XianyuUserId::new(v));
        }
        pairs.push(format!("{k}={v}"));
    }

    if pairs.is_empty() {
        return Err(SessionError::InvalidCookie("no valid key=value pairs".into()));
    }

    Ok((SecretString::new(pairs.join("; ")), user_id))
}

/// 纯手动模式：不支持自动续期或扫码，仅作为默认兜底实现，引导管理员粘贴新 Cookie。
#[derive(Debug, Default, Clone, Copy)]
pub struct ManualCookieRefresher;

#[async_trait]
impl SessionRefresher for ManualCookieRefresher {
    fn kind(&self) -> &'static str {
        "manual"
    }

    async fn refresh_cookie(&self, ctx: &AccountContext) -> Result<RefreshOutcome, SessionError> {
        let (cookie, xianyu_user_id) = validate_and_normalize_cookie(ctx.cookie.expose())?;
        Ok(RefreshOutcome {
            cookie,
            xianyu_user_id: xianyu_user_id.or_else(|| ctx.xianyu_user_id.clone()),
            nick: None,
            expires_at_ms: None,
        })
    }

    async fn start_qr_login(
        &self,
        _account_id: AccountId,
        _proxy: &ProxyConfig,
    ) -> Result<QrCodeChallenge, SessionError> {
        Err(SessionError::Unsupported("manual"))
    }

    async fn poll_qr_login(&self, _session_token: &str) -> Result<QrPollStatus, SessionError> {
        Err(SessionError::Unsupported("manual"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_and_extracts_unb() {
        let (c, uid) =
            validate_and_normalize_cookie("  Cookie: cookie2=abc; unb=22008811; _tb_token_=xyz; ")
                .unwrap();
        assert_eq!(c.expose(), "cookie2=abc; unb=22008811; _tb_token_=xyz");
        assert_eq!(uid.unwrap().as_str(), "22008811");
    }

    #[test]
    fn rejects_invalid_cookies() {
        assert!(validate_and_normalize_cookie("").is_err());
        assert!(validate_and_normalize_cookie("a=1\r\nX-Injected: 1").is_err());
        assert!(validate_and_normalize_cookie("no_equals_sign").is_err());
        assert!(validate_and_normalize_cookie("=missing_key").is_err());
    }
}
