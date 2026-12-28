//! 外部 Webhook / API 动态取卡客户端。
//!
//! 安全与可靠性约定：
//! - 携带 `X-Idempotency-Key: <order_id>` 与 `X-Timestamp: <unix_ms>`；
//! - 若配置了密钥（`external_api_secret`）：
//!   1. 请求头附加 `X-Signature: sha256=<HMAC-SHA256(secret, "{timestamp}.{body}")>`；
//!   2. 强制校验响应头 `X-Signature`（使用响应的 `X-Timestamp` 若有，否则直接对响应体做 HMAC），
//!      常量时间比对，防止伪造或中间人篡改卡密；
//! - 严格受 `timeout` 约束，避免外部平台慢响应拖垮主流程。

use std::time::Duration;

use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use xh_domain::time::TimestampMs;

use crate::error::DeliveryError;

type HmacSha256 = Hmac<Sha256>;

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
}

impl Default for ExternalCardClient {
    fn default() -> Self {
        Self::new()
    }
}

impl ExternalCardClient {
    pub fn new() -> Self {
        let http = reqwest::Client::builder()
            .no_proxy()
            .build()
            .expect("build external card http client");
        Self { http }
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
        let body_bytes = serde_json::to_vec(payload)
            .map_err(|e| DeliveryError::ExternalApi(format!("serialize request: {e}")))?;
        let ts_str = timestamp_ms.to_string();

        let mut req = self
            .http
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
}
