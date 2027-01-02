//! 闲鱼（Goofish）Web 协议客户端实现。
//!
//! 负责：
//! - 账号独立的 HTTP 客户端、代理与 Cookie Jar 管理；
//! - MTOP 签名调用管线（含 `_m_h5_tk` 过期自动读取 Set-Cookie 刷新重试 1 次）；
//! - WS 长连接建立（先换取 `accessToken`，再按 LWP 协议注册/同步/心跳/收发消息）。

use std::sync::{Arc, RwLock};
use std::time::Duration;

use async_trait::async_trait;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::sync::Mutex;
use tracing::{debug, info, warn};
use xh_domain::account::{ProxyConfig, RiskKind};
use xh_domain::ids::{AccountId, ItemId, MessageId, OrderId, XianyuUserId};
use xh_domain::secret::SecretString;
use xh_domain::time::now_ms;

use crate::error::ProtocolError;
use crate::traits::{AccountContext, EventStream, ProtocolFactory, XianyuProtocol};
use crate::types::{
    ChatTarget, OrderDetail, PendingRateOrder, PendingShipmentSummary, RemoteItemDetail,
    RemoteItemListPage, SendReceipt,
};
use crate::web::codec::{
    extract_lwp_mid, GoofishWsCodec, UnimplementedWsCodec, WsCodec, WsSessionContext,
};
use crate::web::endpoints::{MtopApi, WebEndpoints};
use crate::web::parse;
use crate::web::sign::{GoofishMtopSignProvider, SignContext, SignProvider, UnimplementedSignProvider};
use crate::web::transport;
use crate::web::ws::{self, WsConfig, WsHandle};

pub const DEFAULT_USER_AGENT: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/133.0.0.0 Safari/537.36";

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
            http_timeout_ms: 25_000,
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
    xianyu_user_id: RwLock<Option<XianyuUserId>>,
    device_id: String,
    user_agent: String,
    proxy: ProxyConfig,
    cfg: WebClientConfig,
    http: reqwest::Client,
    cookie_raw: RwLock<SecretString>,
    /// 串行化单账号的静默续期请求，避免并发 MTOP 报错时重复打爆 passport 接口。
    refresh_lock: Mutex<()>,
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
        let user_agent = ctx
            .user_agent
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| cfg.default_user_agent.clone());
        let http = transport::build_http_client(&ctx.proxy, &user_agent, cfg.http_timeout())?;
        let uid_str = ctx
            .xianyu_user_id
            .as_ref()
            .map(|u| u.as_str())
            .or_else(|| extract_cookie_value(ctx.cookie.expose(), "unb"));
        let device_id = generate_goofish_device_id(uid_str, ctx.account_id);
        let xianyu_user_id = ctx
            .xianyu_user_id
            .clone()
            .or_else(|| uid_str.map(XianyuUserId::new));
        Ok(Self {
            account_id: ctx.account_id,
            xianyu_user_id: RwLock::new(xianyu_user_id),
            device_id,
            user_agent,
            proxy: ctx.proxy.clone(),
            cfg,
            http,
            cookie_raw: RwLock::new(ctx.cookie.clone()),
            refresh_lock: Mutex::new(()),
            signer,
            codec,
            ws: Mutex::new(None),
        })
    }

    fn current_user_id(&self) -> Option<String> {
        self.xianyu_user_id
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .as_ref()
            .map(|u| u.as_str().to_owned())
    }

    fn current_cookie(&self) -> SecretString {
        self.cookie_raw
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    /// 从 HTTP 响应的 `Set-Cookie` 中合并新 Cookie 到内存。
    /// 若响应头 `s_status` 为 `STATUS_NOT_EXISTED/EXPIRED/INVALID`，仅合并 `_m_h5_tk` / `_m_h5_tk_enc`，
    /// 防止未登录/失效响应下发的游客 `cookie2` 覆盖真实账号登录态。
    fn merge_set_cookies(&self, headers: &reqwest::header::HeaderMap) -> bool {
        let s_status = headers
            .get("s_status")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        let allow_session = !s_status.eq_ignore_ascii_case("STATUS_NOT_EXISTED")
            && !s_status.eq_ignore_ascii_case("STATUS_EXPIRED")
            && !s_status.eq_ignore_ascii_case("STATUS_INVALID");
        self.merge_set_cookies_filtered(headers, allow_session)
    }

    fn merge_set_cookies_filtered(
        &self,
        headers: &reqwest::header::HeaderMap,
        allow_session_cookies: bool,
    ) -> bool {
        let mut updated = false;
        let current = self.current_cookie();
        let mut pairs: Vec<(String, String)> = current
            .expose()
            .split(';')
            .filter_map(|seg| {
                let (k, v) = seg.split_once('=')?;
                let k = k.trim();
                if k.is_empty() {
                    None
                } else {
                    Some((k.to_owned(), v.trim().to_owned()))
                }
            })
            .collect();

        for val in headers.get_all(reqwest::header::SET_COOKIE) {
            let Ok(raw) = val.to_str() else { continue };
            let mut segs = raw.split(';');
            let Some(first) = segs.next() else { continue };
            let is_deleting = segs.any(|attr| {
                let a = attr.trim().to_ascii_lowercase();
                a == "max-age=0" || a.starts_with("expires=thu, 01 jan 1970")
            });
            if is_deleting {
                continue;
            }
            let Some((k, v)) = first.split_once('=') else { continue };
            let k = k.trim();
            let v = v.trim();
            if k.is_empty()
                || v.is_empty()
                || v == "\"\""
                || v.eq_ignore_ascii_case("deleted")
                || k.eq_ignore_ascii_case("sdkSilent")
            {
                continue;
            }
            if !allow_session_cookies
                && !matches!(k, "_m_h5_tk" | "_m_h5_tk_enc" | "m_h5_tk" | "m_h5_tk_enc")
            {
                continue;
            }
            if let Some(existing) = pairs.iter_mut().find(|(ek, _)| ek == k) {
                if existing.1 != v {
                    existing.1 = v.to_owned();
                    updated = true;
                }
            } else {
                pairs.push((k.to_owned(), v.to_owned()));
                updated = true;
            }
        }

        // 移除历史残留的 sdkSilent 疲劳节流 Cookie，避免干扰后续续期或 Playwright 自动续登
        let before_len = pairs.len();
        pairs.retain(|(k, _)| !k.eq_ignore_ascii_case("sdkSilent"));
        if pairs.len() != before_len {
            updated = true;
        }

        if updated {
            let merged = pairs
                .into_iter()
                .map(|(k, v)| format!("{k}={v}"))
                .collect::<Vec<_>>()
                .join("; ");
            *self.cookie_raw.write().unwrap_or_else(|p| p.into_inner()) =
                SecretString::new(merged);
        }
        updated
    }

    /// 轻量探测并刷新 `_m_h5_tk` / `_m_h5_tk_enc`，仅合并 h5 token 绝不覆盖 `cookie2`。
    async fn prime_h5_token(&self) -> bool {
        let cookie = self.current_cookie();
        if cookie.is_empty() {
            return false;
        }
        let ts = now_ms().to_string();
        let resp = self
            .http
            .post("https://h5api.m.goofish.com/h5/mtop.gaia.nodejs.gaia.idle.data.gw.v2.index.get/1.0/")
            .query(&[
                ("jsv", "2.7.2"),
                ("appKey", self.cfg.endpoints.mtop_app_key.as_str()),
                ("t", ts.as_str()),
                ("sign", "00000000000000000000000000000000"),
                ("v", "1.0"),
                ("type", "originaljson"),
                ("accountSite", "xianyu"),
                ("dataType", "json"),
                ("api", "mtop.gaia.nodejs.gaia.idle.data.gw.v2.index.get"),
                ("sessionOption", "AutoLoginOnly"),
            ])
            .header("Origin", &self.cfg.endpoints.origin)
            .header(
                "Referer",
                format!("{}/", self.cfg.endpoints.origin.trim_end_matches('/')),
            )
            .header("Cookie", cookie.expose())
            .form(&[("data", "{}")])
            .send()
            .await;
        match resp {
            Ok(r) => self.merge_set_cookies_filtered(r.headers(), false),
            Err(_) => false,
        }
    }

    /// 尝试调用闲鱼官方 `silentHasLogin.do` 静默续期短期会话 Cookie，并同步刷新 `_m_h5_tk`。
    ///
    /// 对齐闲鱼官方 `goofish-auto-login/plugin.js` 双路径机制：
    /// - `havana_lgc_exp` 未过期时优先走 `ltl=true`（长效登录续期），失败回退 `skipSessionFilter=true&c2r=true`；
    /// - `cookie3_bak_exp` 未过期时优先走 `skipSessionFilter=true&c2r=true`（备份会话刷新 `cookie2`），失败回退 `ltl=true`；
    /// - 发送前剥离 `sdkSilent` 疲劳节流 Cookie，且绝不将游客响应（`s_status=STATUS_NOT_EXISTED` 或无 `processFinished=true`）
    ///   下发的 `cookie2` 写入账号凭据。
    async fn silent_has_login_refresh(&self) -> bool {
        let _guard = self.refresh_lock.lock().await;
        let cookie = self.current_cookie();
        if cookie.is_empty() {
            return false;
        }
        let now = now_ms();
        let modes = choose_silent_refresh_modes(cookie.expose(), now);
        let send_cookie = strip_sdk_silent_cookie(cookie.expose());
        let referer = format!("{}/", self.cfg.endpoints.origin.trim_end_matches('/'));
        let key_summary = summarize_renewal_cookie_keys(cookie.expose(), now);
        let mut attempt_logs: Vec<String> = Vec::with_capacity(modes.len());

        for mode in modes {
            let query = mode.query_params();
            let resp = self
                .http
                .post("https://passport.goofish.com/newlogin/silentHasLogin.do")
                .query(query)
                .header("Origin", &self.cfg.endpoints.origin)
                .header("Referer", &referer)
                .header("Accept", "*/*")
                .header("Cache-Control", "no-cache")
                .header("Pragma", "no-cache")
                .header("Cookie", &send_cookie)
                .send()
                .await;

            match resp {
                Ok(r) => {
                    let status = r.status();
                    let resp_headers = r.headers().clone();
                    let s_status = resp_headers
                        .get("s_status")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("")
                        .to_owned();
                    let body = r.json::<Value>().await.ok();
                    let authenticated =
                        is_silent_has_login_authenticated(status, &resp_headers, body.as_ref());
                    if authenticated {
                        let mut refreshed = self.merge_set_cookies_filtered(&resp_headers, true);
                        // 若服务端下发可信域 asyncUrls 同步 Cookie，补拉一次（最多 4 条）
                        if let Some(urls) = body
                            .as_ref()
                            .and_then(|b| b.get("content"))
                            .and_then(|c| c.get("data"))
                            .and_then(|d| d.get("asyncUrls"))
                            .and_then(Value::as_array)
                        {
                            for u in urls.iter().filter_map(Value::as_str).take(4) {
                                if is_trusted_alibaba_https(u) {
                                    let latest_cookie =
                                        strip_sdk_silent_cookie(self.current_cookie().expose());
                                    if let Ok(ar) = self
                                        .http
                                        .get(u)
                                        .header("Origin", &self.cfg.endpoints.origin)
                                        .header("Referer", &referer)
                                        .header("Cookie", &latest_cookie)
                                        .send()
                                        .await
                                    {
                                        refreshed |= self.merge_set_cookies(ar.headers());
                                    }
                                }
                            }
                        }
                        let _ = self.prime_h5_token().await;
                        let post_summary =
                            summarize_renewal_cookie_keys(self.current_cookie().expose(), now_ms());
                        info!(
                            account_id = %self.account_id,
                            mode = mode.as_str(),
                            status = %status,
                            s_status = %s_status,
                            refreshed,
                            cookie_keys = %post_summary,
                            "silentHasLogin.do authenticated and cookies merged"
                        );
                        return true;
                    } else {
                        let data = body
                            .as_ref()
                            .and_then(|b| b.get("content"))
                            .and_then(|c| c.get("data"));
                        let result_code = data.and_then(|d| d.get("resultCode")).and_then(Value::as_i64);
                        let process_finished = data
                            .and_then(|d| d.get("processFinished"))
                            .and_then(Value::as_bool);
                        let title_msg = data
                            .and_then(|d| d.get("titleMsg"))
                            .and_then(Value::as_str)
                            .unwrap_or("");
                        attempt_logs.push(format!(
                            "{}(http={},s_status={},code={:?},finished={:?},msg={})",
                            mode.as_str(),
                            status.as_u16(),
                            s_status,
                            result_code,
                            process_finished,
                            title_msg.chars().take(40).collect::<String>()
                        ));
                    }
                }
                Err(e) => {
                    attempt_logs.push(format!("{}(err={})", mode.as_str(), e));
                }
            }
        }

        warn!(
            account_id = %self.account_id,
            attempts = %attempt_logs.join("; "),
            cookie_keys = %key_summary,
            "silentHasLogin.do rejected across all renewal modes; discarded guest Set-Cookie"
        );
        false
    }

    /// 通用 mtop HTTP 调用管线：
    /// - 遇到 `_m_h5_tk` 过期或首次缺失时自动合并 Set-Cookie 重试；
    /// - 遇到短期 `FAIL_SYS_SESSION_EXPIRED`（Session过期）时先自动执行 `silentHasLogin.do` 静默续期再透明重试，
    ///   显著降低闲鱼 1 小时短期会话轮换引发的误风控熔断。
    async fn call_mtop(&self, api: &MtopApi, data: &Value) -> Result<Value, ProtocolError> {
        self.call_mtop_with_opts(api, data, None, None, &[], &[]).await
    }

    async fn call_mtop_with_opts(
        &self,
        api: &MtopApi,
        data: &Value,
        origin_override: Option<&str>,
        referer_override: Option<&str>,
        extra_query: &[(&str, &str)],
        extra_headers: &[(&str, &str)],
    ) -> Result<Value, ProtocolError> {
        if !api.is_configured() {
            return Err(ProtocolError::NotImplemented(
                "WebEndpoints: mtop API 尚未配置",
            ));
        }

        let data_json = serde_json::to_string(data)?;
        let url = self.cfg.endpoints.mtop_url(api);
        let origin = origin_override.unwrap_or(&self.cfg.endpoints.origin);
        let default_referer = format!("{}/", origin.trim_end_matches('/'));
        let referer = referer_override.unwrap_or(&default_referer);

        let mut tried_session_refresh = false;
        for attempt in 0..3 {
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

            let mut req = self
                .http
                .post(&url)
                .header("Origin", origin)
                .header("Referer", referer)
                .query(&signed.query)
                .query(extra_query)
                .form(&[("data", data_json.as_str())]);

            if !cookie.is_empty() {
                req = req.header("Cookie", cookie.expose());
            }

            for (k, v) in &signed.headers {
                req = req.header(k.as_str(), v.as_str());
            }
            for (k, v) in extra_headers {
                req = req.header(*k, *v);
            }

            debug!(account_id = %self.account_id, api = %api.name, attempt, "calling mtop api");
            let resp = req.send().await?;
            let status = resp.status();
            let refreshed = self.merge_set_cookies(resp.headers());
            let raw_text = resp.text().await.map_err(|e| {
                ProtocolError::Network(format!("mtop {} HTTP {} read body: {e}", api.name, status))
            })?;
            let body: Value = match serde_json::from_str(&raw_text) {
                Ok(v) => v,
                Err(e) => {
                    let lower = raw_text.to_ascii_lowercase();
                    if lower.contains("punish")
                        || lower.contains("rgv587")
                        || lower.contains("x5sec")
                        || lower.contains("_____tmd_____")
                        || lower.contains("sec.taobao.com")
                        || raw_text.contains("滑块")
                    {
                        return Err(ProtocolError::RiskChallenge {
                            kind: RiskKind::SliderCaptcha,
                            detail: format!("mtop {} triggered WAF/slider HTML challenge (HTTP {})", api.name, status),
                        });
                    }
                    return Err(ProtocolError::Decode(format!(
                        "mtop {} HTTP {}: {e}",
                        api.name, status
                    )));
                }
            };

            match parse::unwrap_mtop_envelope(&body) {
                Ok(val) => return Ok(val.clone()),
                Err(ProtocolError::Rejected { ref code, ref message })
                    if attempt < 2
                        && refreshed
                        && (code.starts_with("FAIL_SYS_TOKEN")
                            || message.contains("h5 token refresh required")) =>
                {
                    debug!(account_id = %self.account_id, api = %api.name, "h5 token refreshed from Set-Cookie, retrying mtop call");
                    continue;
                }
                Err(ProtocolError::TokenExpired(_))
                    if !tried_session_refresh && attempt < 2 =>
                {
                    tried_session_refresh = true;
                    if self.silent_has_login_refresh().await {
                        debug!(account_id = %self.account_id, api = %api.name, "session refreshed via silentHasLogin.do, retrying mtop call");
                        continue;
                    }
                    return Err(ProtocolError::TokenExpired(
                        "登录会话已过期（silentHasLogin 静默续期未通过）".into(),
                    ));
                }
                Err(e) => return Err(e),
            }
        }

        Err(ProtocolError::Network("mtop retry exhausted".into()))
    }

    async fn upload_image(&self, image: &[u8]) -> Result<String, ProtocolError> {
        let url = &self.cfg.endpoints.image_upload_url;
        if url.is_empty() || url.starts_with("TODO") {
            return Err(ProtocolError::NotImplemented(
                "WebEndpoints::image_upload_url 尚未配置",
            ));
        }
        let (ext, mime) = detect_image_type(image);
        let filename = format!("img_{:012x}.{ext}", rand::random::<u64>() & 0xffff_ffff_ffff);
        let boundary = format!("----XianyuHubBoundary{:016x}", rand::random::<u64>());
        let mut payload = Vec::with_capacity(image.len() + 256);
        payload.extend_from_slice(
            format!(
                "--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{filename}\"\r\nContent-Type: {mime}\r\n\r\n"
            )
            .as_bytes(),
        );
        payload.extend_from_slice(image);
        payload.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());

        let cookie = self.current_cookie();
        let mut req = self
            .http
            .post(url)
            .header("Origin", &self.cfg.endpoints.origin)
            .header("Referer", format!("{}/", self.cfg.endpoints.origin.trim_end_matches('/')))
            .header("X-Requested-With", "XMLHttpRequest")
            .header("Content-Type", format!("multipart/form-data; boundary={boundary}"))
            .body(payload);
        if !cookie.is_empty() {
            req = req.header("Cookie", cookie.expose());
        }
        let resp = req.send().await?;
        let body: Value = resp.json().await?;
        parse::parse_image_upload(&body)
    }

    fn ws_handshake_headers(&self) -> Vec<(String, String)> {
        let mut headers = vec![
            ("Origin".to_owned(), self.cfg.endpoints.origin.clone()),
            ("User-Agent".to_owned(), self.user_agent.clone()),
            ("Accept-Language".to_owned(), "zh-CN,zh;q=0.9".to_owned()),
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
        let cookie = self.current_cookie();
        if cookie.is_empty() {
            return Err(ProtocolError::TokenExpired(
                "账号尚未配置 Cookie，请先扫码登录或粘贴闲鱼 Cookie".into(),
            ));
        }

        let access_token = if self.cfg.endpoints.api_ws_token.is_configured() {
            let token_payload = json!({
                "appKey": self.cfg.endpoints.ws_app_key,
                "deviceId": self.device_id,
            });
            let data = self
                .call_mtop_with_opts(
                    &self.cfg.endpoints.api_ws_token,
                    &token_payload,
                    None,
                    None,
                    &[("spm_cnt", "a21ybx.im.0.0")],
                    &[],
                )
                .await?;
            Some(parse::parse_ws_access_token(&data)?)
        } else {
            None
        };

        let session_ctx = WsSessionContext {
            user_id: self.current_user_id(),
            device_id: self.device_id.clone(),
            access_token,
        };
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
        let message_id = if let Some(mid) = extract_lwp_mid(&frame) {
            handle
                .send_text_and_wait_ack(mid, frame, Duration::from_secs(10))
                .await?
                .map(MessageId::new)
        } else {
            handle.send_text(frame).await?;
            None
        };
        Ok(SendReceipt {
            message_id,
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
        let message_id = if let Some(mid) = extract_lwp_mid(&frame) {
            handle
                .send_text_and_wait_ack(mid, frame, Duration::from_secs(10))
                .await?
                .map(MessageId::new)
        } else {
            handle.send_text(frame).await?;
            None
        };
        Ok(SendReceipt {
            message_id,
            sent_at_ms: now_ms(),
        })
    }

    async fn fetch_order_detail(&self, order_id: &OrderId) -> Result<OrderDetail, ProtocolError> {
        let data = self
            .call_mtop_with_opts(
                &self.cfg.endpoints.api_order_detail,
                &json!({ "tid": order_id.as_str() }),
                None,
                None,
                &[("spm_cnt", "a21ybx.order-detail.0.0")],
                &[],
            )
            .await?;
        parse::parse_order_detail(order_id, &data)
    }

    async fn confirm_virtual_shipment(&self, order_id: &OrderId) -> Result<(), ProtocolError> {
        match self
            .call_mtop(
                &self.cfg.endpoints.api_confirm_shipment,
                &json!({
                    "orderId": order_id.as_str(),
                    "tradeText": "",
                    "picList": [],
                    "newUnconsign": true,
                }),
            )
            .await
        {
            Ok(_) => Ok(()),
            // 闲鱼平台已发货时返回 ORDER_ALREADY_DELIVERY / 已发货成功，按幂等成功处理
            Err(ProtocolError::Rejected { ref code, ref message })
                if code.contains("ORDER_ALREADY_DELIVERY")
                    || message.contains("ORDER_ALREADY_DELIVERY")
                    || message.contains("已发货成功")
                    || message.contains("已发货") =>
            {
                debug!(account_id = %self.account_id, order_id = %order_id, code = %code, "order already shipped remotely; treating as idempotent success");
                Ok(())
            }
            Err(e) => Err(e),
        }
    }

    async fn polish_item(&self, item_id: &ItemId) -> Result<(), ProtocolError> {
        self.call_mtop(
            &self.cfg.endpoints.api_polish_item,
            &json!({ "itemId": item_id.as_str() }),
        )
        .await?;
        Ok(())
    }

    async fn list_pending_shipments(&self) -> Result<Vec<OrderId>, ProtocolError> {
        Ok(self
            .list_pending_shipment_summaries()
            .await?
            .into_iter()
            .map(|s| s.order_id)
            .collect())
    }

    async fn list_pending_shipment_summaries(
        &self,
    ) -> Result<Vec<PendingShipmentSummary>, ProtocolError> {
        let data = self
            .call_mtop_with_opts(
                &self.cfg.endpoints.api_pending_orders,
                &json!({
                    "pageNumber": 1,
                    "rowsPerPage": 20,
                    "orderIds": "",
                    "queryCode": "NOT_SHIP",
                    "orderSearchParam": "{}",
                }),
                Some("https://seller.goofish.com"),
                Some("https://seller.goofish.com/"),
                &[
                    ("valueType", "string"),
                    ("spm_cnt", "a21107h.42826273.0.0"),
                ],
                &[],
            )
            .await?;
        parse::parse_pending_shipment_summaries(&data)
    }

    async fn rate_buyer(&self, order_id: &OrderId, content: &str) -> Result<(), ProtocolError> {
        let feedback = content.trim();
        let feedback = if feedback.is_empty() {
            "感谢您的认可与支持，交易非常愉快，欢迎下次再来~"
        } else {
            feedback
        };
        let res = self
            .call_mtop_with_opts(
                &self.cfg.endpoints.api_rate_create,
                &json!({
                    "tradeId": order_id.as_str(),
                    "feedback": feedback,
                    "rate": 1,
                    "createOrAppend": true,
                }),
                Some("https://seller.goofish.com"),
                Some("https://seller.goofish.com/"),
                &[],
                &[],
            )
            .await
            .and_then(|data| check_mtop_biz_success("rate_create", &data));
        match res {
            Ok(()) => Ok(()),
            Err(ProtocolError::Rejected { ref code, ref message })
                if is_already_rated_rejection(code, message) =>
            {
                debug!(account_id = %self.account_id, order_id = %order_id, code = %code, "order already rated remotely; treating as idempotent success");
                Ok(())
            }
            Err(e) => Err(e),
        }
    }

    async fn list_pending_rates(&self) -> Result<Vec<PendingRateOrder>, ProtocolError> {
        let data = self
            .call_mtop_with_opts(
                &self.cfg.endpoints.api_pending_rates,
                &json!({
                    "pageNumber": 1,
                    "rowsPerPage": 20,
                    "sellerRateStatus": "5",
                }),
                Some("https://seller.goofish.com"),
                Some("https://seller.goofish.com/"),
                &[],
                &[],
            )
            .await?;
        parse::parse_pending_rates(&data)
    }

    async fn request_red_flower(&self, order_id: &OrderId) -> Result<(), ProtocolError> {
        let res = self
            .call_mtop_with_opts(
                &self.cfg.endpoints.api_red_flower,
                &json!({
                    "orderId": order_id.as_str(),
                }),
                Some("https://seller.goofish.com"),
                Some("https://seller.goofish.com/"),
                &[],
                &[],
            )
            .await
            .and_then(|data| check_mtop_biz_success("red_flower", &data));
        match res {
            Ok(()) => Ok(()),
            Err(ProtocolError::Rejected { ref code, ref message })
                if is_already_red_flower_rejection(code, message) =>
            {
                debug!(account_id = %self.account_id, order_id = %order_id, code = %code, "red flower already requested; treating as idempotent success");
                Ok(())
            }
            Err(e) => Err(e),
        }
    }

    async fn list_remote_items(
        &self,
        page: u32,
        page_size: u32,
    ) -> Result<RemoteItemListPage, ProtocolError> {
        let page = page.max(1);
        let page_size = page_size.clamp(1, 50);

        // 1. 若鱼小铺接口已配置，优先尝试拉取（鱼小铺账号可直接获得库存与多规格 SKU 明细）
        if self.cfg.endpoints.api_seller_item_list.is_configured() {
            let seller_res = self
                .call_mtop_with_opts(
                    &self.cfg.endpoints.api_seller_item_list,
                    &json!({
                        "pageNo": page,
                        "pageSize": page_size,
                        "bizType": "commonPro",
                        "searchRequest": "{}",
                        "itemStatus": "0",
                    }),
                    Some("https://seller.goofish.com"),
                    Some("https://seller.goofish.com/?site=COMMONPRO"),
                    &[
                        ("spm_cnt", "a21107h.42826273.0.0"),
                        ("needLoginPC", "true"),
                    ],
                    &[
                        ("idle_site_biz_code", "COMMONPRO"),
                        ("idle_user_group_member_id", ""),
                    ],
                )
                .await;
            if let Ok(data) = seller_res {
                let parsed = parse::parse_seller_item_list(&data, page, page_size)?;
                if !parsed.items.is_empty() || page > 1 {
                    return Ok(parsed);
                }
            }
        }

        // 2. 回退个人版在售商品列表（mtop.idle.web.xyh.item.list，适用所有个人闲鱼账号）
        let uid = self.current_user_id().ok_or_else(|| {
            ProtocolError::TokenExpired("无法识别当前账号的闲鱼用户 ID（unb），请检查 Cookie".into())
        })?;
        let data = self
            .call_mtop_with_opts(
                &self.cfg.endpoints.api_item_list,
                &json!({
                    "needGroupInfo": false,
                    "pageNumber": page,
                    "pageSize": page_size,
                    "groupName": "在售",
                    "groupId": "58877261",
                    "defaultGroup": true,
                    "userId": uid,
                }),
                None,
                None,
                &[("spm_cnt", "a21ybx.im.0.0")],
                &[],
            )
            .await?;
        parse::parse_personal_item_list(&data, page, page_size)
    }

    async fn fetch_remote_item_detail(
        &self,
        item_id: &ItemId,
    ) -> Result<RemoteItemDetail, ProtocolError> {
        // 1. 优先走鱼小铺卖家后台编辑详情接口（卖家态鉴权，不触发公开页 pc.detail 滑块风控）
        if self.cfg.endpoints.api_seller_item_detail.is_configured() {
            let seller_res = self
                .call_mtop_with_opts(
                    &self.cfg.endpoints.api_seller_item_detail,
                    &json!({ "itemId": item_id.as_str() }),
                    Some("https://seller.goofish.com"),
                    Some("https://seller.goofish.com/?site=COMMONPRO"),
                    &[
                        ("idle_site_biz_code", "COMMONPRO"),
                        ("spm_cnt", "a21107h.42826273.0.0"),
                    ],
                    &[
                        ("idle_site_biz_code", "COMMONPRO"),
                        ("idle_user_group_member_id", ""),
                    ],
                )
                .await;
            if let Ok(data) = seller_res {
                if let Ok(parsed) = parse::parse_seller_item_edit_detail(item_id, &data) {
                    return Ok(parsed);
                }
            }
        }

        // 2. 非鱼小铺账号或外部商品时回退公开 pc.detail 接口
        let data = self
            .call_mtop_with_opts(
                &self.cfg.endpoints.api_item_detail,
                &json!({ "itemId": item_id.as_str() }),
                None,
                None,
                &[("spm_cnt", "a21ybx.item.0.0")],
                &[],
            )
            .await?;
        parse::parse_remote_item_detail(item_id, &data)
    }

    async fn update_cookie(&self, cookie: SecretString) -> Result<(), ProtocolError> {
        if let Some(uid) = extract_cookie_value(cookie.expose(), "unb") {
            *self.xianyu_user_id.write().unwrap_or_else(|p| p.into_inner()) =
                Some(XianyuUserId::new(uid));
        }
        *self.cookie_raw.write().unwrap_or_else(|p| p.into_inner()) = cookie;
        Ok(())
    }

    fn current_cookie(&self) -> Option<SecretString> {
        let c = WebXianyuClient::current_cookie(self);
        if c.is_empty() {
            None
        } else {
            Some(c)
        }
    }

    async fn keepalive_cookie(&self) -> Result<Option<SecretString>, ProtocolError> {
        if !self.silent_has_login_refresh().await {
            return Ok(None);
        }
        let c = WebXianyuClient::current_cookie(self);
        if c.is_empty() {
            Ok(None)
        } else {
            Ok(Some(c))
        }
    }
}

fn detect_image_type(bytes: &[u8]) -> (&'static str, &'static str) {
    if bytes.starts_with(&[0x89, 0x50, 0x4E, 0x47]) {
        ("png", "image/png")
    } else if bytes.starts_with(&[0xFF, 0xD8, 0xFF]) {
        ("jpg", "image/jpeg")
    } else if bytes.starts_with(b"GIF8") {
        ("gif", "image/gif")
    } else if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        ("webp", "image/webp")
    } else {
        ("bin", "application/octet-stream")
    }
}

fn extract_cookie_value<'a>(raw: &'a str, key: &str) -> Option<&'a str> {
    for pair in raw.split(';') {
        if let Some((k, v)) = pair.split_once('=') {
            if k.trim() == key {
                let val = v.trim();
                if !val.is_empty() {
                    return Some(val);
                }
            }
        }
    }
    None
}

/// 生成符合 Goofish IM 规范的 `deviceId`（UUIDv4 + `-{userId}`）。
fn generate_goofish_device_id(user_id: Option<&str>, account_id: AccountId) -> String {
    let mut b = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut b);
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let uuid = format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]
    );
    match user_id {
        Some(uid) if !uid.trim().is_empty() => format!("{uuid}-{uid}"),
        _ => format!("{uuid}-acc{}", account_id.0),
    }
}

/// Web 协议工厂：生产环境使用 [`WebProtocolFactory::goofish`]。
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

    /// 生产级闲鱼（Goofish）Web 协议工厂。
    pub fn goofish(cfg: WebClientConfig) -> Self {
        let signer = Arc::new(GoofishMtopSignProvider::new(cfg.endpoints.mtop_app_key.clone()));
        let codec = Arc::new(GoofishWsCodec::new(cfg.endpoints.ws_app_key.clone()));
        Self { cfg, signer, codec }
    }

    /// 占位骨架工厂（仅供测试快速失败使用）。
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

fn check_mtop_biz_success(api: &str, data: &Value) -> Result<(), ProtocolError> {
    let biz_failed = data.get("success").and_then(Value::as_bool) == Some(false)
        || data.get("result").and_then(Value::as_bool) == Some(false);
    if !biz_failed {
        return Ok(());
    }
    let code = data
        .get("errCode")
        .or_else(|| data.get("errorCode"))
        .or_else(|| data.get("code"))
        .and_then(|v| {
            v.as_str()
                .map(str::to_owned)
                .or_else(|| v.as_i64().map(|n| n.to_string()))
        })
        .unwrap_or_else(|| format!("BIZ_ERROR_{api}"));
    let message = data
        .get("errMsg")
        .or_else(|| data.get("errorMsg"))
        .or_else(|| data.get("msg"))
        .or_else(|| data.get("message"))
        .and_then(Value::as_str)
        .unwrap_or("MTOP business success=false")
        .to_owned();
    Err(ProtocolError::Rejected { code, message })
}

fn is_non_idempotent_order_error(code_upper: &str, msg: &str) -> bool {
    code_upper.contains("CLOSED")
        || code_upper.contains("CANCEL")
        || code_upper.contains("REFUND")
        || code_upper.contains("NOT_EXIST")
        || msg.contains("已关闭")
        || msg.contains("已取消")
        || msg.contains("已退款")
        || msg.contains("不存在")
}

fn is_already_rated_rejection(code: &str, message: &str) -> bool {
    let cu = code.to_ascii_uppercase();
    if is_non_idempotent_order_error(&cu, message) {
        return false;
    }
    cu.contains("ALREADY_RATE")
        || cu.contains("RATE_ALREADY")
        || cu.contains("DUPLICATE_RATE")
        || cu.contains("HAS_RATED")
        || message.contains("已评价")
        || message.contains("已经评价")
        || message.contains("重复评价")
        || message.contains("不可重复评")
}

fn is_already_red_flower_rejection(code: &str, message: &str) -> bool {
    let cu = code.to_ascii_uppercase();
    if is_non_idempotent_order_error(&cu, message) {
        return false;
    }
    cu.contains("ALREADY_SEND")
        || cu.contains("ALREADY_FLOWER")
        || cu.contains("ALREADY_REQUEST")
        || cu.contains("DUPLICATE")
        || message.contains("已发送")
        || message.contains("已求过")
        || message.contains("已经求")
        || message.contains("不可重复")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SilentRefreshMode {
    Ltl,
    C2r,
}

impl SilentRefreshMode {
    fn as_str(self) -> &'static str {
        match self {
            Self::Ltl => "ltl",
            Self::C2r => "c2r",
        }
    }

    fn query_params(self) -> &'static [(&'static str, &'static str)] {
        match self {
            Self::Ltl => &[
                ("documentReferer", "https://www.goofish.com/"),
                ("appName", "xianyu"),
                ("appEntrance", "xianyu_sdkSilent"),
                ("fromSite", "0"),
                ("ltl", "true"),
            ],
            Self::C2r => &[
                ("documentReferer", "https://www.goofish.com/"),
                ("appName", "xianyu"),
                ("appEntrance", "xianyu_sdkSilent"),
                ("fromSite", "0"),
                ("skipSessionFilter", "true"),
                ("c2r", "true"),
            ],
        }
    }
}

fn parse_cookie_exp_ms(raw: &str, key: &str) -> Option<i64> {
    extract_cookie_value(raw, key)?.parse::<i64>().ok()
}

fn choose_silent_refresh_modes(cookie_raw: &str, now: i64) -> [SilentRefreshMode; 2] {
    let ltl_valid = parse_cookie_exp_ms(cookie_raw, "havana_lgc_exp").is_some_and(|exp| exp > now);
    let c2r_valid =
        parse_cookie_exp_ms(cookie_raw, "cookie3_bak_exp").is_some_and(|exp| exp > now);
    if ltl_valid {
        [SilentRefreshMode::Ltl, SilentRefreshMode::C2r]
    } else if c2r_valid {
        [SilentRefreshMode::C2r, SilentRefreshMode::Ltl]
    } else {
        [SilentRefreshMode::Ltl, SilentRefreshMode::C2r]
    }
}

fn strip_sdk_silent_cookie(raw: &str) -> String {
    raw.split(';')
        .filter_map(|seg| {
            let (k, v) = seg.split_once('=')?;
            let k = k.trim();
            let v = v.trim();
            if k.is_empty() || k.eq_ignore_ascii_case("sdkSilent") {
                None
            } else {
                Some(format!("{k}={v}"))
            }
        })
        .collect::<Vec<_>>()
        .join("; ")
}

fn summarize_renewal_cookie_keys(raw: &str, now: i64) -> String {
    let has_cookie2 = extract_cookie_value(raw, "cookie2").is_some();
    let has_unb = extract_cookie_value(raw, "unb").is_some();
    let has_lgc2 = extract_cookie_value(raw, "havana_lgc2_0").is_some()
        || extract_cookie_value(raw, "havana_lgc2_77").is_some();
    let lgc_exp = parse_cookie_exp_ms(raw, "havana_lgc_exp");
    let has_c3 = extract_cookie_value(raw, "cookie3_bak").is_some();
    let c3_exp = parse_cookie_exp_ms(raw, "cookie3_bak_exp");
    let lgc_rem_h = lgc_exp.map(|e| (e - now) / 3_600_000);
    let c3_rem_h = c3_exp.map(|e| (e - now) / 3_600_000);
    format!(
        "cookie2={has_cookie2},unb={has_unb},havana_lgc2={has_lgc2},havana_lgc_exp_h={lgc_rem_h:?},cookie3_bak={has_c3},cookie3_bak_exp_h={c3_rem_h:?}"
    )
}

fn is_trusted_alibaba_https(raw_url: &str) -> bool {
    let Ok(u) = url::Url::parse(raw_url.trim()) else {
        return false;
    };
    if u.scheme() != "https" {
        return false;
    }
    let Some(host) = u.host_str() else {
        return false;
    };
    let h = host.to_ascii_lowercase();
    let h = h.trim_end_matches('.');
    const TRUSTED: &[&str] = &[
        "goofish.com",
        "taobao.com",
        "tmall.com",
        "alibaba.com",
        "alipay.com",
        "alicdn.com",
    ];
    TRUSTED
        .iter()
        .any(|d| h == *d || h.ends_with(&format!(".{d}")))
}

/// 严格判断 `passport.goofish.com/newlogin/silentHasLogin.do` 响应是否为真实有效登录态。
///
/// 根据闲鱼官方 `goofish-auto-login/plugin.js` 与 `havana-nlogin` 协议：
/// - **续期成功**：HTTP 200，`content.success=true`，`content.data.resultCode=100` 且 **`processFinished=true`**
///   （且无 `s_status=STATUS_NOT_EXISTED/EXPIRED/INVALID` 及失效提示 `titleMsg`）；
/// - **未登录/失效游客响应**：同样返回 HTTP 200 + `content.success=true` + `resultCode=100`，
///   但**不含 `processFinished=true`**，携带 `titleMsg="您的登录态已失效，请重新登录"`（且 `ltl=true` 下响应头含 `s_status=STATUS_NOT_EXISTED`），
///   同时下发游客 `cookie2`。
fn is_silent_has_login_authenticated(
    status: reqwest::StatusCode,
    headers: &reqwest::header::HeaderMap,
    body: Option<&Value>,
) -> bool {
    if !(status.is_success() || status.is_redirection()) {
        return false;
    }
    let s_status = headers
        .get("s_status")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if s_status.eq_ignore_ascii_case("STATUS_NOT_EXISTED")
        || s_status.eq_ignore_ascii_case("STATUS_EXPIRED")
        || s_status.eq_ignore_ascii_case("STATUS_INVALID")
    {
        return false;
    }
    let Some(body) = body else {
        return status.is_redirection() && s_status.eq_ignore_ascii_case("STATUS_OK");
    };
    let Some(content) = body.get("content") else {
        return false;
    };
    if content.get("success").and_then(Value::as_bool) != Some(true) {
        return false;
    }
    let Some(data) = content.get("data") else {
        return false;
    };
    if data.get("hasLogin").and_then(Value::as_bool) == Some(false) {
        return false;
    }
    if let Some(title_msg) = data.get("titleMsg").and_then(Value::as_str) {
        if title_msg.contains("失效")
            || title_msg.contains("重新登录")
            || title_msg.contains("过期")
            || title_msg.contains("未登录")
        {
            return false;
        }
    }

    let result_code = data.get("resultCode").and_then(Value::as_i64);
    let process_finished = data.get("processFinished").and_then(Value::as_bool) == Some(true);

    // 官方 plugin.js 判定：processFinished === true && resultCode === 100 即续期成功
    if process_finished {
        return true;
    }
    // 仅有 resultCode=100 但缺少 processFinished=true，按游客/未完成响应拒绝
    if result_code == Some(100) {
        return false;
    }

    data.get("hasLogin").and_then(Value::as_bool) == Some(true)
        || data
            .get("asyncUrls")
            .and_then(Value::as_array)
            .is_some_and(|a| !a.is_empty())
        || data
            .get("redirectUrl")
            .and_then(Value::as_str)
            .is_some_and(|s| !s.trim().is_empty())
        || data
            .get("st")
            .and_then(Value::as_str)
            .is_some_and(|s| !s.trim().is_empty())
        || matches!(result_code, Some(0 | 200 | 20000))
        || s_status.eq_ignore_ascii_case("STATUS_OK")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn silent_has_login_rejects_guest_result_code_100_and_preserves_cookie() {
        let mut headers = reqwest::header::HeaderMap::new();
        headers.insert("s_status", "STATUS_NOT_EXISTED".parse().unwrap());
        headers.insert(
            reqwest::header::SET_COOKIE,
            "cookie2=GUEST_COOKIE_POISON; Domain=.goofish.com; Path=/".parse().unwrap(),
        );
        let expired_body = json!({
            "content": {
                "data": {
                    "titleMsg": "您的登录态已失效，请重新登录",
                    "sdkSilent": "1798628407195",
                    "resultCode": 100,
                    "changeView": "default"
                },
                "status": 0,
                "success": true
            },
            "hasError": false
        });
        assert!(!is_silent_has_login_authenticated(
            reqwest::StatusCode::OK,
            &headers,
            Some(&expired_body)
        ));

        // 校验 merge_set_cookies 在 s_status=STATUS_NOT_EXISTED 时绝不覆盖真实 cookie2
        let factory = WebProtocolFactory::goofish(WebClientConfig::default());
        let mut ctx = AccountContext::new(AccountId(9), "acc9");
        ctx.cookie = SecretString::new("unb=12345; cookie2=REAL_USER_COOKIE");
        let client = WebXianyuClient::new(
            &ctx,
            WebClientConfig::default(),
            factory.signer.clone(),
            factory.codec.clone(),
        )
        .unwrap();
        let mut mixed_headers = headers.clone();
        mixed_headers.append(
            reqwest::header::SET_COOKIE,
            "_m_h5_tk=fresh_12345; Domain=.goofish.com; Path=/".parse().unwrap(),
        );
        client.merge_set_cookies(&mixed_headers);
        let after = client.current_cookie();
        assert!(after.expose().contains("cookie2=REAL_USER_COOKIE"));
        assert!(!after.expose().contains("GUEST_COOKIE_POISON"));
        assert!(after.expose().contains("_m_h5_tk=fresh_12345"));

        // 官方 plugin.js 真实成功响应：resultCode=100 且 processFinished=true（即使无 s_status 头也必须放行）
        let empty_headers = reqwest::header::HeaderMap::new();
        let plugin_ok_body = json!({
            "content": {
                "data": {
                    "processFinished": true,
                    "resultCode": 100,
                    "sdkSilent": "1798986839340"
                },
                "status": 0,
                "success": true
            },
            "hasError": false
        });
        assert!(is_silent_has_login_authenticated(
            reqwest::StatusCode::OK,
            &empty_headers,
            Some(&plugin_ok_body)
        ));

        // 即使 processFinished=true，若 s_status=STATUS_NOT_EXISTED 或带失效 titleMsg 也必须拒绝
        assert!(!is_silent_has_login_authenticated(
            reqwest::StatusCode::OK,
            &headers,
            Some(&plugin_ok_body)
        ));

        // c2r=true 失效响应（无 s_status 头、resultCode=100、无 processFinished）必须拒绝
        let c2r_expired_body = json!({
            "content": {
                "data": {
                    "titleMsg": "您的登录态已失效，请重新登录",
                    "sdkSilent": "1798986842158",
                    "resultCode": 100,
                    "changeView": "default"
                },
                "status": 0,
                "success": true
            },
            "hasError": false
        });
        assert!(!is_silent_has_login_authenticated(
            reqwest::StatusCode::OK,
            &empty_headers,
            Some(&c2r_expired_body)
        ));

        // 有效登录态应通过校验
        let mut ok_headers = reqwest::header::HeaderMap::new();
        ok_headers.insert("s_status", "STATUS_OK".parse().unwrap());
        let ok_body = json!({
            "content": {
                "data": {
                    "hasLogin": true,
                    "resultCode": 0
                },
                "status": 0,
                "success": true
            }
        });
        assert!(is_silent_has_login_authenticated(
            reqwest::StatusCode::OK,
            &ok_headers,
            Some(&ok_body)
        ));

        // 验证 sdkSilent 绝不会混入合并结果，且 deleted / Max-Age=0 不会覆盖真实 Cookie
        let mut renew_headers = reqwest::header::HeaderMap::new();
        renew_headers.append(
            reqwest::header::SET_COOKIE,
            "cookie2=NEW_SESSION_COOKIE; Domain=.goofish.com; Path=/".parse().unwrap(),
        );
        renew_headers.append(
            reqwest::header::SET_COOKIE,
            "sdkSilent=1798986839340; Domain=.goofish.com; Path=/".parse().unwrap(),
        );
        renew_headers.append(
            reqwest::header::SET_COOKIE,
            "unb=deleted; Max-Age=0; Domain=.goofish.com; Path=/".parse().unwrap(),
        );
        assert!(client.merge_set_cookies_filtered(&renew_headers, true));
        let renewed = client.current_cookie();
        assert!(renewed.expose().contains("cookie2=NEW_SESSION_COOKIE"));
        assert!(renewed.expose().contains("unb=12345"));
        assert!(!renewed.expose().contains("sdkSilent"));

        // 验证双模式优先级选择（与 goofish-auto-login/plugin.js 一致）
        let now = 1_800_000_000_000i64;
        assert_eq!(
            choose_silent_refresh_modes("havana_lgc_exp=1800003600000; cookie3_bak_exp=1800007200000", now),
            [SilentRefreshMode::Ltl, SilentRefreshMode::C2r]
        );
        assert_eq!(
            choose_silent_refresh_modes("havana_lgc_exp=1799990000000; cookie3_bak_exp=1800007200000", now),
            [SilentRefreshMode::C2r, SilentRefreshMode::Ltl]
        );
        assert_eq!(
            choose_silent_refresh_modes("cookie3_bak_exp=1800007200000", now),
            [SilentRefreshMode::C2r, SilentRefreshMode::Ltl]
        );
        assert_eq!(
            strip_sdk_silent_cookie("unb=123; sdkSilent=9999999999999; cookie2=abc"),
            "unb=123; cookie2=abc"
        );
    }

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

    #[tokio::test]
    async fn goofish_factory_requires_cookie_before_connecting() {
        let factory = WebProtocolFactory::goofish(WebClientConfig::default());
        let ctx = AccountContext::new(AccountId(2), "acc2");
        let client = factory.create(&ctx).unwrap();
        assert!(matches!(
            client.connect_ws().await,
            Err(ProtocolError::TokenExpired(_))
        ));
    }
}
