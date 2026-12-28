//! 闲鱼扫码登录流程接口（支持「新增账号前扫码」与「已有账号续期扫码」）：
//!
//! - `GET  /api/v1/qr/capabilities`：查询当前是否启用真实浏览器 Sidecar；
//! - `POST /api/v1/qr/start`：发起扫码登录（真实 Sidecar 或 Mock 演示），返回二维码与 `session_token`；
//! - `GET  /api/v1/qr/{token}`：轮询扫码状态；确认后服务端把 Cookie 暂存为一次性 `login_ticket`
//!   （10 分钟有效），只向前端返回脱敏信息（`xianyu_user_id`、`nick`、`cookie_keys`），不回传原始 Cookie；
//! - `POST /api/v1/mock/qr/{token}/action`：Mock 扫码演示动作（scan / confirm / expire）。

use axum::extract::{Path, State};
use axum::Json;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use rand::RngCore;
use serde::Deserialize;
use serde_json::{json, Value};
use xh_domain::account::ProxyConfig;
use xh_domain::ids::{AccountId, XianyuUserId};
use xh_domain::secret::SecretString;
use xh_domain::time::now_ms;
use xh_session_keeper::{QrPollStatus, RefreshOutcome};

use crate::api::error::ApiError;
use crate::api::state::{AppState, MockQrSession, MockQrState};

const MOCK_QR_PREFIX: &str = "mqr_";

pub async fn capabilities(State(state): State<AppState>) -> Json<Value> {
    Json(json!({
        "sidecar_enabled": state.sidecar_enabled,
        "refresher_kind": state.session_refresher.kind(),
        "mock_qr_supported": true,
    }))
}

#[derive(Deserialize, Default)]
pub struct StartQrRequest {
    /// 可选：`auto`（默认，优先真实 Sidecar）| `sidecar` | `mock`（本地模拟扫码闭环）。
    #[serde(default)]
    pub mode: Option<String>,
    /// 若为已有账号重新登录，可传入 account_id；新增账号前留空即可。
    pub account_id: Option<i64>,
    /// 该账号将使用的代理 URL（扫码请求将经由同代理出口以保持 IP 一致性）。
    pub proxy_url: Option<String>,
}

pub async fn start_qr(
    State(state): State<AppState>,
    body: Option<Json<StartQrRequest>>,
) -> Result<Json<Value>, ApiError> {
    let req = body.map(|b| b.0).unwrap_or_default();
    let mode = req.mode.as_deref().unwrap_or("auto");

    if mode == "mock" {
        let token = format!("{MOCK_QR_PREFIX}{}", random_hex(12));
        let expires_at_ms = now_ms() + 180_000;
        state.mock_qr_sessions.insert(
            token.clone(),
            MockQrSession {
                account_id: req.account_id,
                state: MockQrState::Pending,
                expires_at_ms,
            },
        );
        // 清理过期 Mock 会话
        let now = now_ms();
        state
            .mock_qr_sessions
            .retain(|_, v| v.expires_at_ms > now - 60_000);

        let svg_data_uri = build_mock_qr_svg_data_uri(&token);
        return Ok(Json(json!({
            "mode": "mock",
            "session_token": token,
            "qr_image_data_uri": svg_data_uri,
            "qr_url": format!("mock://goofish.login/{token}"),
            "expires_at_ms": expires_at_ms,
        })));
    }

    if !state.sidecar_enabled {
        return Err(ApiError::BadRequest(
            "未启用外部浏览器 Sidecar（XIANYU_SIDECAR__ENABLED=false）。请先启动 sidecar/qr_sidecar.py 并开启配置，或切换为「Mock 模拟扫码 / 手动粘贴 Cookie」。".into(),
        ));
    }

    let proxy = match req.proxy_url.as_deref() {
        Some(raw) => ProxyConfig::parse(raw)?,
        None => ProxyConfig::direct(),
    };
    let challenge = state
        .session_refresher
        .start_qr_login(AccountId(req.account_id.unwrap_or(0)), &proxy)
        .await?;

    let qr_image_data_uri = challenge.qr_image_base64.as_deref().map(|raw| {
        if raw.starts_with("data:") {
            raw.to_owned()
        } else {
            format!("data:image/png;base64,{raw}")
        }
    });

    Ok(Json(json!({
        "mode": "sidecar",
        "session_token": challenge.session_token,
        "qr_image_data_uri": qr_image_data_uri,
        "qr_url": challenge.qr_url,
        "expires_at_ms": challenge.expires_at_ms,
    })))
}

pub async fn poll_qr(
    State(state): State<AppState>,
    Path(token): Path<String>,
) -> Result<Json<Value>, ApiError> {
    if token.starts_with(MOCK_QR_PREFIX) {
        let now = now_ms();
        let outcome_opt = {
            let Some(mut entry) = state.mock_qr_sessions.get_mut(&token) else {
                return Ok(Json(json!({ "status": "expired" })));
            };
            if entry.expires_at_ms <= now {
                entry.state = MockQrState::Expired;
            }
            match &entry.state {
                MockQrState::Pending => return Ok(Json(json!({ "status": "pending" }))),
                MockQrState::Scanned => return Ok(Json(json!({ "status": "scanned" }))),
                MockQrState::Expired => return Ok(Json(json!({ "status": "expired" }))),
                MockQrState::Confirmed(out) => out.clone(),
            }
        };
        state.mock_qr_sessions.remove(&token);
        return issue_login_ticket(&state, outcome_opt).await;
    }

    match state.session_refresher.poll_qr_login(&token).await? {
        QrPollStatus::Pending => Ok(Json(json!({ "status": "pending" }))),
        QrPollStatus::Scanned => Ok(Json(json!({ "status": "scanned" }))),
        QrPollStatus::Expired => Ok(Json(json!({ "status": "expired" }))),
        QrPollStatus::Confirmed(outcome) => issue_login_ticket(&state, outcome).await,
    }
}

#[derive(Deserialize)]
pub struct MockQrActionRequest {
    /// `scan` | `confirm` | `expire`
    pub action: String,
    pub nick: Option<String>,
    pub xianyu_user_id: Option<String>,
}

pub async fn mock_qr_action(
    State(state): State<AppState>,
    Path(token): Path<String>,
    Json(req): Json<MockQrActionRequest>,
) -> Result<Json<Value>, ApiError> {
    let Some(mut entry) = state.mock_qr_sessions.get_mut(&token) else {
        return Err(ApiError::NotFound("Mock 扫码会话不存在或已过期".into()));
    };
    match req.action.as_str() {
        "scan" => {
            entry.state = MockQrState::Scanned;
            Ok(Json(json!({ "status": "scanned" })))
        }
        "expire" => {
            entry.state = MockQrState::Expired;
            Ok(Json(json!({ "status": "expired" })))
        }
        "confirm" => {
            let suffix = random_hex(3);
            let uid = req
                .xianyu_user_id
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| format!("22088{}", u16::from_str_radix(&suffix[..4], 16).unwrap_or(1001)));
            let nick = req
                .nick
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| format!("闲鱼卖家_{}", &suffix[..4]));
            let cookie = SecretString::new(format!(
                "unb={uid}; cookie2=mock_c2_{suffix}; _m_h5_tk=mock_tk_{suffix}_1700000000000; _m_h5_tk_enc=mock_enc_{suffix}; _tb_token_=mock_tb_{suffix}; sgcookie=mock_sg_{suffix}"
            ));
            entry.state = MockQrState::Confirmed(RefreshOutcome {
                cookie,
                xianyu_user_id: Some(XianyuUserId::new(uid)),
                nick: Some(nick),
                expires_at_ms: Some(now_ms() + 7 * 86_400_000),
            });
            Ok(Json(json!({ "status": "confirmed" })))
        }
        other => Err(ApiError::BadRequest(format!(
            "不支持的操作 `{other}`（可选 scan / confirm / expire）"
        ))),
    }
}

/// 将扫码得到的敏感 Cookie 暂存于服务端内存票据缓存，仅向前端返回脱敏摘要与一次性 `login_ticket`。
async fn issue_login_ticket(
    state: &AppState,
    outcome: RefreshOutcome,
) -> Result<Json<Value>, ApiError> {
    let cookie_keys = extract_cookie_key_names(outcome.cookie.expose());
    let has_core_cookies = cookie_keys.iter().any(|k| k == "cookie2")
        && cookie_keys.iter().any(|k| k == "unb");
    let uid = outcome.xianyu_user_id.as_ref().map(|u| u.as_str().to_owned());
    let nick = outcome.nick.clone();
    let expires_at_ms = outcome.expires_at_ms;

    let ticket = format!("qrt_{}", random_hex(16));
    state.qr_tickets.insert(ticket.clone(), outcome).await;

    Ok(Json(json!({
        "status": "confirmed",
        "login_ticket": ticket,
        "xianyu_user_id": uid,
        "nick": nick,
        "cookie_keys": cookie_keys,
        "cookie_count": cookie_keys.len(),
        "has_core_cookies": has_core_cookies,
        "expires_at_ms": expires_at_ms,
    })))
}

fn extract_cookie_key_names(raw: &str) -> Vec<String> {
    let mut keys = Vec::new();
    for seg in raw.split(';') {
        if let Some((k, _)) = seg.split_once('=') {
            let k = k.trim();
            if !k.is_empty() && !keys.iter().any(|e| e == k) {
                keys.push(k.to_owned());
            }
        }
    }
    keys
}

fn random_hex(byte_len: usize) -> String {
    let mut buf = vec![0u8; byte_len];
    rand::thread_rng().fill_bytes(&mut buf);
    hex::encode(buf)
}

/// 为 Mock 扫码演示生成一张确定性的 SVG 演示二维码图像（零外部依赖）。
fn build_mock_qr_svg_data_uri(seed: &str) -> String {
    let mut cells = String::new();
    let bytes = seed.as_bytes();
    // 21x21 网格 + 3 个定位角标
    for y in 0..21usize {
        for x in 0..21usize {
            let in_finder = |fx: usize, fy: usize| -> Option<bool> {
                if x >= fx && x < fx + 7 && y >= fy && y < fy + 7 {
                    let dx = x - fx;
                    let dy = y - fy;
                    let border = dx == 0 || dx == 6 || dy == 0 || dy == 6;
                    let center = (2..=4).contains(&dx) && (2..=4).contains(&dy);
                    return Some(border || center);
                }
                None
            };
            let dark = in_finder(0, 0)
                .or_else(|| in_finder(14, 0))
                .or_else(|| in_finder(0, 14))
                .unwrap_or_else(|| {
                    let idx = (y * 21 + x) % bytes.len();
                    let mix = bytes[idx].wrapping_mul(31).wrapping_add((x * 7 + y * 13) as u8);
                    mix & 1 == 1
                });
            if dark {
                let px = 12 + x * 8;
                let py = 12 + y * 8;
                cells.push_str(&format!(
                    r##"<rect x="{px}" y="{py}" width="8" height="8" fill="#111827"/>"##
                ));
            }
        }
    }
    let svg = format!(
        r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 192 214" width="192" height="214"><rect width="192" height="214" rx="10" fill="#ffffff"/>{cells}<text x="96" y="201" text-anchor="middle" font-family="sans-serif" font-size="11" fill="#6b7280">Mock 扫码演示 · 请点击下方按钮</text></svg>"##
    );
    format!("data:image/svg+xml;base64,{}", STANDARD.encode(svg.as_bytes()))
}
