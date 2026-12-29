//! 外部轻量浏览器 Sidecar（Patchright / Playwright）HTTP RPC 适配器。
//!
//! 约定 Sidecar 提供以下 3 个内部接口（均带 `Authorization: Bearer <token>`）：
//! - `POST {base_url}/v1/sessions/refresh`：传入现有 Cookie 与账号代理，返回刷新后的 Cookie；
//! - `POST {base_url}/v1/qr/start`：按账号代理打开登录页并返回二维码；
//! - `GET  {base_url}/v1/qr/{session_token}`：轮询扫码状态，确认后返回最新 Cookie。

use std::time::Duration;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use tracing::debug;
use xh_domain::account::ProxyConfig;
use xh_domain::ids::{AccountId, XianyuUserId};
use xh_domain::secret::SecretString;
use xh_domain::time::TimestampMs;
use xh_protocol::AccountContext;

use crate::manual::validate_and_normalize_cookie;
use crate::{QrCodeChallenge, QrPollStatus, RefreshOutcome, SessionError, SessionRefresher};

#[derive(Debug, Clone)]
pub struct SidecarClientConfig {
    pub base_url: String,
    pub auth_token: Option<SecretString>,
    pub timeout_ms: u64,
}

impl SidecarClientConfig {
    pub fn timeout(&self) -> Duration {
        Duration::from_millis(self.timeout_ms.max(1_000))
    }
}

pub struct HttpSidecarRefresher {
    base_url: String,
    auth_token: Option<SecretString>,
    http: reqwest::Client,
}

impl std::fmt::Debug for HttpSidecarRefresher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HttpSidecarRefresher")
            .field("base_url", &self.base_url)
            .finish_non_exhaustive()
    }
}

impl HttpSidecarRefresher {
    pub fn new(cfg: SidecarClientConfig) -> Result<Self, SessionError> {
        let base_url = cfg.base_url.trim().trim_end_matches('/').to_owned();
        if base_url.is_empty() {
            return Err(SessionError::Config("sidecar base_url is empty".into()));
        }
        let http = reqwest::Client::builder()
            .timeout(cfg.timeout())
            .no_proxy()
            .build()
            .map_err(|e| SessionError::Config(format!("build sidecar http client: {e}")))?;
        Ok(Self {
            base_url,
            auth_token: cfg.auth_token,
            http,
        })
    }

    fn apply_auth(&self, req: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        match &self.auth_token {
            Some(tok) if !tok.is_empty() => req.bearer_auth(tok.expose()),
            _ => req,
        }
    }
}

#[derive(Serialize)]
struct RefreshRequest<'a> {
    account_id: i64,
    cookie: &'a str,
    proxy_url: Option<String>,
    user_agent: Option<&'a str>,
}

#[derive(Deserialize)]
struct RefreshResponse {
    cookie: String,
    xianyu_user_id: Option<String>,
    nick: Option<String>,
    expires_at_ms: Option<TimestampMs>,
}

#[derive(Serialize)]
struct QrStartRequest {
    account_id: i64,
    proxy_url: Option<String>,
}

#[derive(Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
enum QrPollResponse {
    Pending,
    Scanned,
    VerificationRequired {
        #[serde(default)]
        message: String,
        qr_image_base64: Option<String>,
        verify_url: Option<String>,
        expires_at_ms: Option<TimestampMs>,
    },
    Confirmed {
        cookie: String,
        xianyu_user_id: Option<String>,
        nick: Option<String>,
        expires_at_ms: Option<TimestampMs>,
    },
    Expired,
    Failed {
        #[serde(default)]
        reason: String,
    },
}

#[async_trait]
impl SessionRefresher for HttpSidecarRefresher {
    fn kind(&self) -> &'static str {
        "http_sidecar"
    }

    async fn refresh_cookie(&self, ctx: &AccountContext) -> Result<RefreshOutcome, SessionError> {
        let url = format!("{}/v1/sessions/refresh", self.base_url);
        debug!(account_id = %ctx.account_id, "requesting sidecar cookie refresh");
        let resp = self
            .apply_auth(self.http.post(&url))
            .json(&RefreshRequest {
                account_id: ctx.account_id.0,
                cookie: ctx.cookie.expose(),
                proxy_url: ctx.proxy.to_url(),
                user_agent: ctx.user_agent.as_deref(),
            })
            .send()
            .await
            .map_err(|e| SessionError::Transport(e.to_string()))?;

        if !resp.status().is_success() {
            let status = resp.status().as_u16();
            let message = resp.text().await.unwrap_or_default();
            return Err(SessionError::SidecarRejected { status, message });
        }

        let body: RefreshResponse = resp
            .json()
            .await
            .map_err(|e| SessionError::Transport(format!("decode refresh response: {e}")))?;
        let (cookie, extracted_uid) = validate_and_normalize_cookie(&body.cookie)?;
        Ok(RefreshOutcome {
            cookie,
            xianyu_user_id: body
                .xianyu_user_id
                .map(XianyuUserId::new)
                .or(extracted_uid),
            nick: body.nick,
            expires_at_ms: body.expires_at_ms,
        })
    }

    async fn start_qr_login(
        &self,
        account_id: AccountId,
        proxy: &ProxyConfig,
    ) -> Result<QrCodeChallenge, SessionError> {
        let url = format!("{}/v1/qr/start", self.base_url);
        let resp = self
            .apply_auth(self.http.post(&url))
            .json(&QrStartRequest {
                account_id: account_id.0,
                proxy_url: proxy.to_url(),
            })
            .send()
            .await
            .map_err(|e| SessionError::Transport(e.to_string()))?;

        if !resp.status().is_success() {
            let status = resp.status().as_u16();
            let message = resp.text().await.unwrap_or_default();
            return Err(SessionError::SidecarRejected { status, message });
        }

        resp.json::<QrCodeChallenge>()
            .await
            .map_err(|e| SessionError::Transport(format!("decode qr challenge: {e}")))
    }

    async fn poll_qr_login(&self, session_token: &str) -> Result<QrPollStatus, SessionError> {
        let url = format!("{}/v1/qr/{session_token}", self.base_url);
        let resp = self
            .apply_auth(self.http.get(&url))
            .send()
            .await
            .map_err(|e| SessionError::Transport(e.to_string()))?;

        if !resp.status().is_success() {
            let status = resp.status().as_u16();
            let message = resp.text().await.unwrap_or_default();
            return Err(SessionError::SidecarRejected { status, message });
        }

        let body: QrPollResponse = resp
            .json()
            .await
            .map_err(|e| SessionError::Transport(format!("decode qr poll response: {e}")))?;
        Ok(match body {
            QrPollResponse::Pending => QrPollStatus::Pending,
            QrPollResponse::Scanned => QrPollStatus::Scanned,
            QrPollResponse::VerificationRequired {
                message,
                qr_image_base64,
                verify_url,
                expires_at_ms,
            } => QrPollStatus::VerificationRequired {
                message,
                qr_image_base64,
                verify_url,
                expires_at_ms,
            },
            QrPollResponse::Expired => QrPollStatus::Expired,
            QrPollResponse::Failed { reason } => QrPollStatus::Failed { reason },
            QrPollResponse::Confirmed {
                cookie,
                xianyu_user_id,
                nick,
                expires_at_ms,
            } => {
                let (cookie, extracted_uid) = validate_and_normalize_cookie(&cookie)?;
                QrPollStatus::Confirmed(RefreshOutcome {
                    cookie,
                    xianyu_user_id: xianyu_user_id.map(XianyuUserId::new).or(extracted_uid),
                    nick,
                    expires_at_ms,
                })
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::*;

    async fn serve_once(status: &str, json_body: &str, expected_auth: &str) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let status = status.to_owned();
        let json_body = json_body.to_owned();
        let expected_auth = expected_auth.to_owned();
        tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 4096];
            let n = s.read(&mut buf).await.unwrap();
            let req = String::from_utf8_lossy(&buf[..n]);
            assert!(
                req.contains(&format!("authorization: Bearer {expected_auth}"))
                    || req.contains(&format!("Authorization: Bearer {expected_auth}")),
                "missing bearer auth in:\n{req}"
            );
            let resp = format!(
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{json_body}",
                json_body.len()
            );
            s.write_all(resp.as_bytes()).await.unwrap();
        });
        format!("http://{addr}")
    }

    #[tokio::test]
    async fn sidecar_qr_start_and_poll_confirmed() {
        let base = serve_once(
            "200 OK",
            r#"{"session_token":"tok1","qr_image_base64":"AAAA","qr_url":"https://qr","expires_at_ms":999}"#,
            "sec",
        )
        .await;
        let client = HttpSidecarRefresher::new(SidecarClientConfig {
            base_url: base,
            auth_token: Some(SecretString::new("sec")),
            timeout_ms: 5_000,
        })
        .unwrap();
        let qr = client
            .start_qr_login(AccountId(1), &ProxyConfig::direct())
            .await
            .unwrap();
        assert_eq!(qr.session_token, "tok1");

        let base2 = serve_once(
            "200 OK",
            r#"{"status":"confirmed","cookie":"cookie2=new; unb=777","nick":"alice"}"#,
            "sec",
        )
        .await;
        let client2 = HttpSidecarRefresher::new(SidecarClientConfig {
            base_url: base2,
            auth_token: Some(SecretString::new("sec")),
            timeout_ms: 5_000,
        })
        .unwrap();
        match client2.poll_qr_login("tok1").await.unwrap() {
            QrPollStatus::Confirmed(out) => {
                assert_eq!(out.cookie.expose(), "cookie2=new; unb=777");
                assert_eq!(out.xianyu_user_id.unwrap().as_str(), "777");
                assert_eq!(out.nick.as_deref(), Some("alice"));
            }
            other => panic!("unexpected {other:?}"),
        }

        let base3 = serve_once(
            "200 OK",
            r#"{"status":"verification_required","message":"需要人脸验证","qr_image_base64":"FACEQR","expires_at_ms":123456}"#,
            "sec",
        )
        .await;
        let client3 = HttpSidecarRefresher::new(SidecarClientConfig {
            base_url: base3,
            auth_token: Some(SecretString::new("sec")),
            timeout_ms: 5_000,
        })
        .unwrap();
        match client3.poll_qr_login("tok1").await.unwrap() {
            QrPollStatus::VerificationRequired {
                message,
                qr_image_base64,
                expires_at_ms,
                ..
            } => {
                assert_eq!(message, "需要人脸验证");
                assert_eq!(qr_image_base64.as_deref(), Some("FACEQR"));
                assert_eq!(expires_at_ms, Some(123456));
            }
            other => panic!("unexpected {other:?}"),
        }
    }
}
