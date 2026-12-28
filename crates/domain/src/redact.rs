//! 日志脱敏：对 Cookie、Token、密码、代理凭据等敏感片段做正则遮蔽。
//! server 的 tracing writer 会对每一行日志调用 [`redact`]。

use std::borrow::Cow;
use std::sync::LazyLock;

use regex::Regex;

const MASK: &str = "***";

static RULES: LazyLock<Vec<(Regex, &'static str)>> = LazyLock::new(|| {
    let rule = |pattern: &str, replacement: &'static str| {
        (Regex::new(pattern).expect("valid redaction regex"), replacement)
    };
    vec![
        // JSON 字段："cookie": "...."（含转义引号）
        rule(
            r#"(?i)("(?:cookies?|set-cookie|authorization|token|access_?token|refresh_?token|api_?key|password|passwd|secret|secret_content|master_key|proxy_url|proxy_password)"\s*:\s*)"(?:[^"\\]|\\.)*""#,
            "${1}\"***\"",
        ),
        // HTTP 头风格：Cookie: xxx（一直遮蔽到行尾 / 引号）
        rule(
            r#"(?i)\b(cookie|set-cookie|authorization|proxy-authorization)(\s*[:=]\s*)[^\r\n"]+"#,
            "${1}${2}***",
        ),
        // key=value 风格（URL 查询串、Cookie 片段、结构化日志字段）
        rule(
            r#"(?i)\b(token|access_token|api_key|apikey|password|passwd|secret|master_key|_m_h5_tk|_m_h5_tk_enc|cookie2|sgcookie|unb)=([^\s&;,"']+)"#,
            "${1}=***",
        ),
        // URL 中的凭据：scheme://user:pass@host
        rule(
            r#"(?i)\b((?:https?|socks5h?|postgres(?:ql)?)://[^:@/\s]+:)([^@/\s]+)@"#,
            "${1}***@",
        ),
        // Bearer Token
        rule(r#"(?i)\b(bearer\s+)[a-z0-9._\-]{8,}"#, "${1}***"),
    ]
});

/// 返回脱敏后的文本；无敏感内容时零拷贝返回原文。
pub fn redact(input: &str) -> Cow<'_, str> {
    let mut out: Cow<'_, str> = Cow::Borrowed(input);
    for (re, rep) in RULES.iter() {
        if re.is_match(&out) {
            out = Cow::Owned(re.replace_all(&out, *rep).into_owned());
        }
    }
    out
}

/// 对短敏感值做部分遮蔽（如展示卡密前后各 2 位）。
pub fn mask_middle(value: &str, keep: usize) -> String {
    let chars: Vec<char> = value.chars().collect();
    if chars.len() <= keep * 2 {
        return MASK.to_owned();
    }
    let head: String = chars[..keep].iter().collect();
    let tail: String = chars[chars.len() - keep..].iter().collect();
    format!("{head}{MASK}{tail}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_json_fields() {
        let s = r#"{"cookie":"cookie2=abc; unb=1","name":"bob","api_key":"sk-123\"x"}"#;
        let r = redact(s);
        assert!(!r.contains("cookie2=abc"), "{r}");
        assert!(!r.contains("sk-123"), "{r}");
        assert!(r.contains(r#""name":"bob""#));
    }

    #[test]
    fn redacts_header_style() {
        let r = redact("request headers Cookie: cookie2=abc; _m_h5_tk=xyz_123\nnext line");
        assert!(!r.contains("abc") && !r.contains("xyz"), "{r}");
        assert!(r.contains("next line"));
    }

    #[test]
    fn redacts_query_and_cookie_pairs() {
        let r = redact("GET /api?token=abcdef&page=2 unb=2200000 _m_h5_tk=deadbeef_1");
        assert!(!r.contains("abcdef") && !r.contains("2200000") && !r.contains("deadbeef"), "{r}");
        assert!(r.contains("page=2"));
    }

    #[test]
    fn redacts_url_credentials() {
        let r = redact("proxy socks5://alice:s3cret@1.2.3.4:1080 db postgres://u:pw@db/x");
        assert!(!r.contains("s3cret") && !r.contains(":pw@"), "{r}");
        assert!(r.contains("socks5://alice:***@1.2.3.4:1080"), "{r}");
    }

    #[test]
    fn redacts_bearer() {
        let r = redact("Authorization header was bearer sk-abcdefghijklmnop");
        assert!(!r.contains("abcdefghijklmnop"), "{r}");
    }

    #[test]
    fn clean_text_is_borrowed() {
        assert!(matches!(redact("hello world"), Cow::Borrowed(_)));
    }

    #[test]
    fn mask_middle_works() {
        assert_eq!(mask_middle("ABCD-1234-XYZ", 2), "AB***YZ");
        assert_eq!(mask_middle("abc", 2), "***");
    }
}
