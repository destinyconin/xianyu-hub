//! 外部 Webhook / API 动态取卡客户端与通用 SSRF 防护。
//!
//! 安全与可靠性约定：
//! - 严禁访问回环、私网、云元数据（`169.254.169.254`）、链路本地、CGNAT 及内部容器主机名；
//! - 发起请求前解析并校验所有目标 IP，禁用 HTTP 重定向（防 302 跳转至内网），并通过
//!   `resolve_to_addrs` 固定已校验 IP 防止 DNS Rebinding；
//! - 携带 `X-Idempotency-Key: <order_id>` 与 `X-Timestamp: <unix_ms>`；
//! - 若配置了密钥（`external_api_secret`）：
//!   1. 请求头附加 `X-Signature: sha256=<HMAC-SHA256(secret, "{timestamp}.{body}")>`；
//!   2. 强制校验响应头 `X-Signature`，常量时间比对，防止伪造或中间人篡改卡密；
//! - 严格受 `timeout` 约束，避免外部平台慢响应拖垮主流程。

use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use url::Url;
use xh_domain::time::TimestampMs;

use crate::error::DeliveryError;

type HmacSha256 = Hmac<Sha256>;

const FORBIDDEN_HOST_SUFFIXES: &[&str] = &[".local", ".internal", ".localhost", ".lan", ".home.arpa"];

/// 判断给定 IP 是否属于禁止出站访问的内网、回环、云元数据或保留网段。
pub fn is_forbidden_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_documentation()
                || v4.is_multicast()
                || v4.is_unspecified()
                || (o[0] == 100 && (o[1] & 0xc0) == 64) // RFC 6598 CGNAT 100.64.0.0/10
                || (o[0] == 198 && (o[1] == 18 || o[1] == 19)) // 198.18.0.0/15 benchmark
                || o[0] >= 240 // 240.0.0.0/4 reserved
        }
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_forbidden_ip(IpAddr::V4(mapped));
            }
            let seg = v6.segments();
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (seg[0] & 0xfe00) == 0xfc00 // fc00::/7 Unique Local
                || (seg[0] & 0xffc0) == 0xfe80 // fe80::/10 Link-Local
                || (seg[0] & 0xffc0) == 0xfec0 // fec0::/10 Site-Local
                || (seg[0] == 0x2001 && seg[1] == 0x0db8) // 2001:db8::/32 Documentation
        }
    }
}

/// 校验主机名与端口指向可信公网地址，并返回解析出的合法 `SocketAddr` 列表（防 SSRF / DNS Rebinding）。
pub async fn validate_public_host_port(host: &str, port: u16) -> Result<Vec<SocketAddr>, String> {
    let cleaned = host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if cleaned.is_empty() {
        return Err("目标主机名不能为空".into());
    }
    if port == 0 {
        return Err("目标端口无效".into());
    }

    if let Ok(ip) = cleaned.parse::<IpAddr>() {
        if is_forbidden_ip(ip) {
            return Err("禁止访问内网、回环、链路本地或云元数据 IP 地址".into());
        }
        return Ok(vec![SocketAddr::new(ip, port)]);
    }

    // 拒绝单标签内部容器主机名（如 localhost / xianyu-sidecar / xboard-node）及常见私网后缀
    if !cleaned.contains('.') || FORBIDDEN_HOST_SUFFIXES.iter().any(|suf| cleaned.ends_with(suf)) {
        return Err("禁止访问内部主机名或局域网域名".into());
    }

    let lookup = tokio::time::timeout(
        Duration::from_secs(3),
        tokio::net::lookup_host((cleaned.as_str(), port)),
    )
    .await
    .map_err(|_| "目标域名 DNS 解析超时".to_owned())?
    .map_err(|e| format!("目标域名 DNS 解析失败: {e}"))?;

    let addrs: Vec<SocketAddr> = lookup.collect();
    if addrs.is_empty() {
        return Err("目标域名未解析到有效公网地址".into());
    }
    for addr in &addrs {
        if is_forbidden_ip(addr.ip()) {
            return Err("目标域名解析到了禁止访问的内网或保留地址".into());
        }
    }
    Ok(addrs)
}

/// 校验外部 HTTP(S) URL（禁止非 HTTP(S) 协议、禁止凭证注入、禁止内网与云元数据地址）。
pub async fn validate_public_url(
    raw_url: &str,
    require_https: bool,
) -> Result<(Url, String, Vec<SocketAddr>), String> {
    let parsed = Url::parse(raw_url.trim()).map_err(|e| format!("URL 格式无效: {e}"))?;
    match parsed.scheme() {
        "https" => {}
        "http" if !require_https => {}
        other => {
            return Err(if require_https {
                format!("仅允许 https:// 协议，收到 `{other}`")
            } else {
                format!("仅允许 http:// 或 https:// 协议，收到 `{other}`")
            });
        }
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| "URL 缺少有效主机名".to_owned())?
        .to_owned();
    let port = parsed
        .port_or_known_default()
        .ok_or_else(|| "URL 缺少有效端口".to_owned())?;
    let addrs = validate_public_host_port(&host, port).await?;
    Ok((parsed, host, addrs))
}

/// 安全拉取公网图片字节流（含 SSRF 校验、DNS Rebinding 防护、禁用 302 重定向、流式体积上限拦截防 OOM）。
pub async fn fetch_public_image_bytes(
    url: &str,
    timeout: Duration,
    max_bytes: usize,
    allow_private: bool,
) -> Result<Vec<u8>, String> {
    let cap = max_bytes.max(1024);
    let client = if allow_private {
        reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| format!("build image http client: {e}"))?
    } else {
        let (_parsed, host, mut addrs) = validate_public_url(url, false).await?;
        // 优先排列 IPv4 地址，避免无 IPv6 出口容器在图片源站双栈解析时连接超时
        addrs.sort_by_key(|a| if a.is_ipv4() { 0 } else { 1 });
        let mut builder = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none());
        let clean_host = host.trim_start_matches('[').trim_end_matches(']');
        if clean_host.parse::<IpAddr>().is_err() {
            builder = builder.resolve_to_addrs(clean_host, &addrs);
        }
        if addrs.iter().any(|a| a.is_ipv4()) {
            builder = builder.local_address(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED));
        }
        builder
            .build()
            .map_err(|e| format!("build pinned image client: {e}"))?
    };

    let mut resp = client
        .get(url.trim())
        .timeout(timeout)
        .send()
        .await
        .map_err(|e| format!("下载图片失败: {e}"))?;

    if !resp.status().is_success() {
        return Err(format!("下载图片返回 HTTP {}", resp.status().as_u16()));
    }
    if let Some(len) = resp.content_length() {
        if len > cap as u64 {
            return Err(format!("图片体积 ({len} B) 超过允许上限 ({cap} B)"));
        }
    }

    let mut buf = Vec::with_capacity(
        resp.content_length()
            .map(|l| (l as usize).min(cap))
            .unwrap_or(16 * 1024),
    );
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| format!("读取图片数据流失败: {e}"))?
    {
        if buf.len() + chunk.len() > cap {
            return Err(format!("图片体积超过允许上限 ({cap} B)"));
        }
        buf.extend_from_slice(&chunk);
    }
    if buf.is_empty() {
        return Err("图片内容为空".into());
    }
    Ok(buf)
}

#[derive(Debug, Clone, Serialize)]
pub struct ExternalFetchRequest<'a> {
    pub order_id: &'a str,
    pub account_id: i64,
    pub item_id: &'a str,
    pub sku_name: Option<&'a str>,
    pub quantity: i64,
    pub keys_per_unit: i64,
    pub count: usize,
    pub buyer_id: &'a str,
}

#[derive(Debug, Deserialize)]
struct ExternalFetchResponse {
    #[serde(default)]
    cards: Vec<String>,
    #[serde(default)]
    content: Option<String>,
}

#[derive(Clone, Debug)]
pub struct ExternalCardClient {
    http: reqwest::Client,
    allow_private: bool,
}

impl Default for ExternalCardClient {
    fn default() -> Self {
        Self::new()
    }
}

impl ExternalCardClient {
    pub fn new() -> Self {
        Self::with_allow_private(false)
    }

    pub fn with_allow_private(allow_private: bool) -> Self {
        let http = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .expect("build external card http client");
        Self {
            http,
            allow_private,
        }
    }

    /// 计算 `sha256=<hex>` 签名。
    pub fn compute_signature(secret: &str, timestamp: Option<&str>, body: &[u8]) -> String {
        let mut mac = <HmacSha256 as Mac>::new_from_slice(secret.as_bytes())
            .expect("HMAC accepts any key length");
        if let Some(ts) = timestamp {
            mac.update(ts.as_bytes());
            mac.update(b".");
        }
        mac.update(body);
        format!("sha256={}", hex::encode(mac.finalize().into_bytes()))
    }

    /// 常量时间校验响应签名。
    pub fn verify_signature(
        secret: &str,
        timestamp: Option<&str>,
        body: &[u8],
        provided_header: &str,
    ) -> Result<(), DeliveryError> {
        let provided = provided_header.trim();
        let hex_sig = provided
            .strip_prefix("sha256=")
            .or_else(|| provided.strip_prefix("SHA256="))
            .unwrap_or(provided);
        let provided_bytes = hex::decode(hex_sig)
            .map_err(|_| DeliveryError::ExternalSignatureInvalid("malformed hex signature".into()))?;

        let mut mac = <HmacSha256 as Mac>::new_from_slice(secret.as_bytes())
            .expect("HMAC accepts any key length");
        if let Some(ts) = timestamp {
            mac.update(ts.as_bytes());
            mac.update(b".");
        }
        mac.update(body);
        mac.verify_slice(&provided_bytes).map_err(|_| {
            DeliveryError::ExternalSignatureInvalid("HMAC digest mismatch".into())
        })
    }

    /// 发起外部取卡请求并返回卡密列表（已去空）。
    pub async fn fetch_cards(
        &self,
        url: &str,
        secret: Option<&str>,
        timeout: Duration,
        timestamp_ms: TimestampMs,
        payload: &ExternalFetchRequest<'_>,
    ) -> Result<Vec<String>, DeliveryError> {
        let client = if self.allow_private {
            self.http.clone()
        } else {
            let (_parsed, host, addrs) = validate_public_url(url, false)
                .await
                .map_err(DeliveryError::InvalidConfig)?;
            let mut builder = reqwest::Client::builder()
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none());
            // 绑定本次已校验的公网解析结果，杜绝请求瞬间的 DNS Rebinding
            let clean_host = host.trim_start_matches('[').trim_end_matches(']');
            if clean_host.parse::<IpAddr>().is_err() {
                builder = builder.resolve_to_addrs(clean_host, &addrs);
            }
            builder
                .build()
                .map_err(|e| DeliveryError::ExternalApi(format!("build pinned client: {e}")))?
        };

        let body_bytes = serde_json::to_vec(payload)
            .map_err(|e| DeliveryError::ExternalApi(format!("serialize request: {e}")))?;
        let ts_str = timestamp_ms.to_string();

        let mut req = client
            .post(url)
            .timeout(timeout)
            .header("Content-Type", "application/json")
            .header("X-Idempotency-Key", payload.order_id)
            .header("X-Timestamp", &ts_str);

        if let Some(sec) = secret.filter(|s| !s.is_empty()) {
            let sig = Self::compute_signature(sec, Some(&ts_str), &body_bytes);
            req = req.header("X-Signature", sig);
        }

        let resp = req.body(body_bytes).send().await.map_err(|e| {
            if e.is_timeout() {
                DeliveryError::ExternalApi(format!("request timed out after {}ms", timeout.as_millis()))
            } else {
                DeliveryError::ExternalApi(format!("http error: {e}"))
            }
        })?;

        let status = resp.status();
        let resp_sig = resp
            .headers()
            .get("x-signature")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let resp_ts = resp
            .headers()
            .get("x-timestamp")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let resp_bytes = resp
            .bytes()
            .await
            .map_err(|e| DeliveryError::ExternalApi(format!("read response body: {e}")))?;

        if !status.is_success() {
            let snippet = String::from_utf8_lossy(&resp_bytes);
            return Err(DeliveryError::ExternalApi(format!(
                "HTTP {}: {}",
                status.as_u16(),
                snippet.chars().take(200).collect::<String>()
            )));
        }

        if let Some(sec) = secret.filter(|s| !s.is_empty()) {
            let sig_hdr = resp_sig.as_deref().ok_or_else(|| {
                DeliveryError::ExternalSignatureInvalid("missing X-Signature response header".into())
            })?;
            Self::verify_signature(sec, resp_ts.as_deref(), &resp_bytes, sig_hdr)?;
        }

        let parsed: ExternalFetchResponse = serde_json::from_slice(&resp_bytes)
            .map_err(|e| DeliveryError::ExternalApi(format!("invalid JSON response: {e}")))?;

        let mut results: Vec<String> = parsed
            .cards
            .into_iter()
            .filter_map(|s| xh_domain::card::normalize_secret(&s))
            .collect();
        if results.is_empty() {
            if let Some(content) = parsed.content.and_then(|c| xh_domain::card::normalize_secret(&c)) {
                results.push(content);
            }
        }
        if results.is_empty() {
            return Err(DeliveryError::ExternalApi(
                "external API returned empty cards/content".into(),
            ));
        }

        Ok(results)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hmac_signature_roundtrip_and_tamper_detection() {
        let body = br#"{"cards":["K1"]}"#;
        let sig = ExternalCardClient::compute_signature("topsecret", Some("1700000"), body);
        ExternalCardClient::verify_signature("topsecret", Some("1700000"), body, &sig).unwrap();
        assert!(
            ExternalCardClient::verify_signature("topsecret", Some("1700001"), body, &sig).is_err()
        );
        assert!(
            ExternalCardClient::verify_signature("wrong", Some("1700000"), body, &sig).is_err()
        );
        assert!(
            ExternalCardClient::verify_signature("topsecret", Some("1700000"), br#"{"cards":["K2"]}"#, &sig)
                .is_err()
        );
    }

    #[tokio::test]
    async fn ssrf_guard_rejects_metadata_loopback_and_docker_hosts() {
        assert!(validate_public_url("http://169.254.169.254/opc/v2/instance/", false).await.is_err());
        assert!(validate_public_url("http://127.0.0.1:8080/healthz", false).await.is_err());
        assert!(validate_public_url("http://10.0.0.1/api", false).await.is_err());
        assert!(validate_public_url("http://172.18.0.2:9100/v1/qr/start", false).await.is_err());
        assert!(validate_public_url("http://[::1]:8080/", false).await.is_err());
        assert!(validate_public_url("http://[::ffff:169.254.169.254]/", false).await.is_err());
        assert!(validate_public_url("http://xianyu-sidecar:9100/healthz", false).await.is_err());
        assert!(validate_public_url("http://xboard-node:443/", false).await.is_err());
        assert!(validate_public_url("file:///etc/passwd", false).await.is_err());
        assert!(validate_public_host_port("1.1.1.1", 443).await.is_ok());
    }
}
