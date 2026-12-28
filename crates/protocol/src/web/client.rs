//! 闲鱼 Web 协议客户端骨架。
//!
//! 本文件负责：
//! - 账号独立的 HTTP 客户端、代理与 Cookie Jar 管理；
//! - mtop 风格 HTTP 请求管线（配置检查 -> 签名钩子 -> 发送 -> 信封分类）；
//! - WS 长连接建立、token 换取（如配置了 `api_ws_token`）、连接替换与主动断开。
//!
//! 所有平台具体细节（API 名称、签名算法、WS 帧编解码、JSON 字段路径）均已抽离到同目录的
//! `endpoints.rs` / `sign.rs` / `codec.rs` / `parse.rs` 中，后续对接开源协议代码时无需改动这里。

use std::sync::{Arc, RwLock};
use std::time::Duration;

use async_trait::async_trait;
use rand::RngCore;
use reqwest::cookie::Jar;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::sync::Mutex;
use tracing::debug;
use url::Url;
use xh_domain::account::ProxyConfig;
use xh_domain::ids::{AccountId, ItemId, OrderId, XianyuUserId};
use xh_domain::secret::SecretString;
use xh_domain::time::now_ms;

use crate::error::ProtocolError;
use crate::traits::{AccountContext, EventStream, ProtocolFactory, XianyuProtocol};
use crate::types::{ChatTarget, OrderDetail, SendReceipt};
use crate::web::codec::{UnimplementedWsCodec, WsCodec, WsSessionContext};
use crate::web::endpoints::{MtopApi, WebEndpoints};
use crate::web::parse;
use crate::web::sign::{SignContext, SignProvider, UnimplementedSignProvider};
use crate::web::transport;
use crate::web::ws::{self, WsConfig, WsHandle};

pub const DEFAULT_USER_AGENT: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct WebClientConfig {
    pub endpoints: WebEndpoints,
    pub http_timeout_ms: u64,
    pub ws: WsConfig,
    pub default_user_agent: String,
}

impl Default for WebClientConfig {
    fn default() -> Self {
        Self {
            endpoints: WebEndpoints::default(),
            http_timeout_ms: 15_000,
            ws: WsConfig::default(),
            default_user_agent: DEFAULT_USER_AGENT.to_owned(),
        }
    }
}

impl WebClientConfig {
    pub fn http_timeout(&self) -> Duration {
        Duration::from_millis(self.http_timeout_ms.max(1_000))
    }
}

pub struct WebXianyuClient {
    account_id: AccountId,
    xianyu_user_id: Option<XianyuUserId>,
    device_id: String,
    user_agent: String,
    proxy: ProxyConfig,
    cfg: WebClientConfig,
    http: reqwest::Client,
    jar: Arc<Jar>,
    cookie_raw: RwLock<SecretString>,
    signer: Arc<dyn SignProvider>,
    codec: Arc<dyn WsCodec>,
    ws: Mutex<Option<WsHandle>>,
}

impl std::fmt::Debug for WebXianyuClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WebXianyuClient")
            .field("account_id", &self.account_id)
            .field("proxy", &self.proxy)
            .finish_non_exhaustive()
    }
}

impl WebXianyuClient {
    pub fn new(
        ctx: &AccountContext,
        cfg: WebClientConfig,
        signer: Arc<dyn SignProvider>,
        codec: Arc<dyn WsCodec>,
    ) -> Result<Self, ProtocolError> {
        let jar = Arc::new(Jar::default());
        seed_cookie_jar(&jar, &cfg.endpoints.cookie_url, ctx.cookie.expose())?;
        let user_agent = ctx
            .user_agent
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| cfg.default_user_agent.clone());
        let http = transport::build_http_client(&ctx.proxy, jar.clone(), &user_agent, cfg.http_timeout())?;
        Ok(Self {
            account_id: ctx.account_id,
            xianyu_user_id: ctx.xianyu_user_id.clone(),
            device_id: generate_device_id(ctx.account_id),
            user_agent,
            proxy: ctx.proxy.clone(),
            cfg,
            http,
            jar,
            cookie_raw: RwLock::new(ctx.cookie.clone()),
            signer,
            codec,
            ws: Mutex::new(None),
        })
    }

    fn current_cookie(&self) -> SecretString {
        self.cookie_raw
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    /// 通用 mtop HTTP 调用管线。
    async fn call_mtop(&self, api: &MtopApi, data: &Value) -> Result<Value, ProtocolError> {
        if !api.is_configured() {
            // TODO: 对接抓包/参考开源协议实现 —— 在配置或 WebEndpoints 中填入真实 API 名。
            return Err(ProtocolError::NotImplemented(
                "WebEndpoints: mtop API 尚未配置",
            ));
        }

        let data_json = serde_json::to_string(data)?;
        let ts = now_ms();
        let cookie = self.current_cookie();
        let sign_ctx = SignContext {
            api: &api.name,
            version: &api.version,
            data: &data_json,
            timestamp_ms: ts,
            cookie_header: cookie.expose(),
        };
        let signed = self.signer.sign(&sign_ctx).await?;

        let url = self.cfg.endpoints.mtop_url(api);
        let mut req = self
            .http
            .post(&url)
            .header("Origin", &self.cfg.endpoints.origin)
            .header("Referer", format!("{}/", self.cfg.endpoints.origin.trim_end_matches('/')))
            .query(&signed.query)
            .form(&[("data", data_json.as_str())]);

        for (k, v) in &signed.headers {
            req = req.header(k.as_str(), v.as_str());
        }

        debug!(account_id = %self.account_id, api = %api.name, "calling mtop api");
        let resp = req.send().await?;
        let status = resp.status();
        let body: Value = resp.json().await.map_err(|e| {
            ProtocolError::Decode(format!("mtop {} HTTP {}: {e}", api.name, status))
        })?;
        Ok(parse::unwrap_mtop_envelope(&body)?.clone())
    }

    async fn upload_image(&self, image: &[u8]) -> Result<String, ProtocolError> {
        let url = &self.cfg.endpoints.image_upload_url;
        if url.is_empty() || url.starts_with("TODO") {
            // TODO: 对接抓包/参考开源协议实现
            return Err(ProtocolError::NotImplemented(
                "WebEndpoints::image_upload_url 尚未配置",
            ));
        }
        let resp = self
            .http
            .post(url)
            .header("Origin", &self.cfg.endpoints.origin)
            .body(image.to_vec())
            .send()
            .await?;
        let body: Value = resp.json().await?;
        parse::parse_image_upload(&body)
    }

    fn ws_handshake_headers(&self) -> Vec<(String, String)> {
        let mut headers = vec![
            ("Origin".to_owned(), self.cfg.endpoints.origin.clone()),
            ("User-Agent".to_owned(), self.user_agent.clone()),
        ];
        let cookie = self.current_cookie();
        if !cookie.is_empty() {
            headers.push(("Cookie".to_owned(), cookie.expose().to_owned()));
        }
        headers
    }

    async fn active_ws(&self) -> Result<WsHandle, ProtocolError> {
        let guard = self.ws.lock().await;
        match guard.as_ref() {
            Some(h) if !h.is_closed() => Ok(h.clone()),
            _ => Err(ProtocolError::NotConnected),
        }
    }
}

#[async_trait]
impl XianyuProtocol for WebXianyuClient {
    fn kind(&self) -> &'static str {
        "web"
    }

    async fn connect_ws(&self) -> Result<EventStream, ProtocolError> {
        let access_token = if self.cfg.endpoints.api_ws_token.is_configured() {
            let data = self
                .call_mtop(
                    &self.cfg.endpoints.api_ws_token,
                    &json!({ "deviceId": self.device_id }),
                )
                .await?;
            Some(parse::parse_ws_access_token(&data)?)
        } else {
            None
        };

        let session_ctx = WsSessionContext {
            user_id: self.xianyu_user_id.as_ref().map(|u| u.as_str().to_owned()),
            device_id: self.device_id.clone(),
            access_token,
        };
        // 先校验 codec 是否已实现，避免未对接时向远端发起无效 TCP/TLS 连接。
        let register_frames = self.codec.register_frames(&session_ctx)?;

        let headers = self.ws_handshake_headers();
        let ws = transport::connect_ws(
            &self.proxy,
            &self.cfg.endpoints.ws_url,
            &headers,
            self.cfg.ws.connect_timeout(),
        )
        .await?;

        let (handle, stream) = ws::spawn_ws_session(
            self.account_id,
            ws,
            self.codec.clone(),
            session_ctx,
            register_frames,
            self.cfg.ws.clone(),
        )
        .await?;

        let mut guard = self.ws.lock().await;
        if let Some(prev) = guard.replace(handle) {
            prev.disconnect();
        }
        Ok(stream)
    }

    async fn disconnect(&self) {
        if let Some(h) = self.ws.lock().await.take() {
            h.disconnect();
        }
    }

    async fn send_text_message(
        &self,
        target: &ChatTarget,
        text: &str,
    ) -> Result<SendReceipt, ProtocolError> {
        let handle = self.active_ws().await?;
        let frame = self
            .codec
            .encode_text_message(handle.session_ctx(), target, text)?;
        handle.send_text(frame).await?;
        Ok(SendReceipt {
            message_id: None,
            sent_at_ms: now_ms(),
        })
    }

    async fn send_image_message(
        &self,
        target: &ChatTarget,
        image: &[u8],
    ) -> Result<SendReceipt, ProtocolError> {
        let handle = self.active_ws().await?;
        let image_url = self.upload_image(image).await?;
        let frame = self
            .codec
            .encode_image_message(handle.session_ctx(), target, &image_url)?;
        handle.send_text(frame).await?;
        Ok(SendReceipt {
            message_id: None,
            sent_at_ms: now_ms(),
        })
    }

    async fn fetch_order_detail(&self, order_id: &OrderId) -> Result<OrderDetail, ProtocolError> {
        // TODO: 对接抓包/参考开源协议实现 —— 按实际抓包调整请求参数键名。
        let data = self
            .call_mtop(
                &self.cfg.endpoints.api_order_detail,
                &json!({ "orderId": order_id.as_str() }),
            )
            .await?;
        parse::parse_order_detail(order_id, &data)
    }

    async fn confirm_virtual_shipment(&self, order_id: &OrderId) -> Result<(), ProtocolError> {
        // TODO: 对接抓包/参考开源协议实现 —— 按实际抓包调整请求参数键名。
        self.call_mtop(
            &self.cfg.endpoints.api_confirm_shipment,
            &json!({ "orderId": order_id.as_str() }),
        )
        .await?;
        Ok(())
    }

    async fn polish_item(&self, item_id: &ItemId) -> Result<(), ProtocolError> {
        // TODO: 对接抓包/参考开源协议实现 —— 按实际抓包调整请求参数键名。
        self.call_mtop(
            &self.cfg.endpoints.api_polish_item,
            &json!({ "itemId": item_id.as_str() }),
        )
        .await?;
        Ok(())
    }

    async fn list_pending_shipments(&self) -> Result<Vec<OrderId>, ProtocolError> {
        // TODO: 对接抓包/参考开源协议实现 —— 按实际抓包调整筛选条件与分页。
        let data = self
            .call_mtop(&self.cfg.endpoints.api_pending_orders, &json!({}))
            .await?;
        parse::parse_pending_orders(&data)
    }

    async fn update_cookie(&self, cookie: SecretString) -> Result<(), ProtocolError> {
        seed_cookie_jar(&self.jar, &self.cfg.endpoints.cookie_url, cookie.expose())?;
        *self.cookie_raw.write().unwrap_or_else(|p| p.into_inner()) = cookie;
        Ok(())
    }
}

/// 将 `k1=v1; k2=v2` 格式的 Cookie 字符串写入 reqwest Cookie Jar。
fn seed_cookie_jar(jar: &Jar, cookie_url: &str, raw_cookie: &str) -> Result<(), ProtocolError> {
    let raw = raw_cookie.trim();
    if raw.is_empty() {
        return Ok(());
    }
    let url = Url::parse(cookie_url)
        .map_err(|e| ProtocolError::Config(format!("invalid cookie_url {cookie_url}: {e}")))?;
    for pair in raw.split(';') {
        let pair = pair.trim();
        if pair.contains('=') {
            jar.add_cookie_str(pair, &url);
        }
    }
    Ok(())
}

fn generate_device_id(account_id: AccountId) -> String {
    let mut bytes = [0u8; 8];
    rand::thread_rng().fill_bytes(&mut bytes);
    let mut hex = String::with_capacity(16);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{b:02x}");
    }
    format!("xh-{}-{hex}", account_id.0)
}

/// Web 协议工厂：允许注入自定义的 `SignProvider` 与 `WsCodec`。
#[derive(Clone)]
pub struct WebProtocolFactory {
    cfg: WebClientConfig,
    signer: Arc<dyn SignProvider>,
    codec: Arc<dyn WsCodec>,
}

impl WebProtocolFactory {
    pub fn new(
        cfg: WebClientConfig,
        signer: Arc<dyn SignProvider>,
        codec: Arc<dyn WsCodec>,
    ) -> Self {
        Self { cfg, signer, codec }
    }

    /// 默认骨架工厂（使用未实现的 SignProvider / WsCodec 占位，待对接真实协议）。
    pub fn skeleton(cfg: WebClientConfig) -> Self {
        Self {
            cfg,
            signer: Arc::new(UnimplementedSignProvider),
            codec: Arc::new(UnimplementedWsCodec),
        }
    }
}

impl ProtocolFactory for WebProtocolFactory {
    fn create(&self, ctx: &AccountContext) -> Result<Arc<dyn XianyuProtocol>, ProtocolError> {
        let client = WebXianyuClient::new(ctx, self.cfg.clone(), self.signer.clone(), self.codec.clone())?;
        Ok(Arc::new(client))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn skeleton_fails_fast_without_network_calls() {
        let factory = WebProtocolFactory::skeleton(WebClientConfig::default());
        let mut ctx = AccountContext::new(AccountId(1), "acc1");
        ctx.cookie = SecretString::new("unb=100; cookie2=xyz");
        let client = factory.create(&ctx).unwrap();
        assert_eq!(client.kind(), "web");

        assert!(matches!(
            client.connect_ws().await,
            Err(ProtocolError::NotImplemented(_))
        ));
        assert!(matches!(
            client.fetch_order_detail(&OrderId::new("o1")).await,
            Err(ProtocolError::NotImplemented(_))
        ));
        assert!(matches!(
            client
                .send_text_message(&ChatTarget::new("s1", "b1"), "hi")
                .await,
            Err(ProtocolError::NotConnected)
        ));
        client
            .update_cookie(SecretString::new("unb=200; _m_h5_tk=abc_1"))
            .await
            .unwrap();
    }
}
