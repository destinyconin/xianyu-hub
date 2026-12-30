//! 真实闲鱼扫码登录接口（仅支持真实浏览器 Sidecar，已彻底移除 Mock 演示逻辑）：
//!
//! - `GET  /api/v1/qr/capabilities`：查询当前 Sidecar 扫码能力状态；
//! - `POST /api/v1/qr/start`：经由 Sidecar 发起真实闲鱼扫码登录，返回二维码与 `session_token`；
//! - `GET  /api/v1/qr/{token}`：轮询扫码状态；确认后服务端把 Cookie 暂存为一次性 `login_ticket`
//!   （绑定发起用户、10 分钟有效），只向前端返回脱敏摘要（`xianyu_user_id`、`nick`、`cookie_keys`），
//!   不回传原始 Cookie。

use axum::extract::{Extension, Path, State};
use axum::Json;
use rand::RngCore;
use serde::Deserialize;
use serde_json::{json, Value};
use xh_domain::account::ProxyConfig;
use xh_domain::crypto::aad;
use xh_domain::ids::AccountId;
use xh_session_keeper::{QrPollStatus, RefreshOutcome, SessionRefresher};
use xh_storage::DbPool;

use crate::api::auth::{
    check_qr_rate_limit, ensure_account_access, validate_proxy_ssrf, AuthUser,
};
use crate::api::error::ApiError;
use crate::api::state::{AppState, QrSessionOwner, QrTicketEntry};

pub async fn capabilities(State(state): State<AppState>) -> Json<Value> {
    Json(json!({
        "sidecar_enabled": state.is_sidecar_enabled(),
        "refresher_kind": state.session_refresher.kind(),
        "desktop_mode": state.is_desktop_mode(),
    }))
}

#[derive(Deserialize, Default)]
pub struct StartQrRequest {
    /// 若为已有账号重新登录，可传入 account_id；新增账号前留空即可。
    pub account_id: Option<i64>,
    /// 该账号将使用的代理 URL（扫码请求将经由同代理出口以保持 IP 一致性）。
    pub proxy_url: Option<String>,
}

pub async fn start_qr(
    State(state): State<AppState>,
    Extension(user): Extension<AuthUser>,
    body: Option<Json<StartQrRequest>>,
) -> Result<Json<Value>, ApiError> {
    let req = body.map(|b| b.0).unwrap_or_default();

    if let Some(aid) = req.account_id {
        ensure_account_access(&state.pool, &user, aid).await?;
    }

    if !state.is_sidecar_enabled() {
        let msg = if state.is_desktop_mode() {
            "本地扫码登录组件尚未安装或未启动，请点击右上角「运行环境」一键下载安装后立即使用（也可先使用手动粘贴 Cookie）。"
        } else {
            "未启用外部浏览器 Sidecar（XIANYU_SIDECAR__ENABLED=false），暂无法生成闲鱼登录二维码，请使用手动粘贴 Cookie。"
        };
        return Err(ApiError::BadRequest(msg.into()));
    }

    check_qr_rate_limit(&state, user.id).await?;

    let proxy = match req
        .proxy_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => ProxyConfig::parse(raw)?,
        None => {
            // 原账号重新扫码且未手填新代理时，自动复用数据库内该账号已保存的加密代理，保持登录出口 IP 一致
            if let Some(aid) = req.account_id {
                let stored_enc: Option<Vec<u8>> = match &state.pool {
                    DbPool::Sqlite(p) => {
                        sqlx::query_scalar("SELECT proxy_url_enc FROM accounts WHERE id = ?")
                            .bind(aid)
                            .fetch_optional(p)
                            .await?
                            .flatten()
                    }
                    DbPool::Postgres(p) => {
                        sqlx::query_scalar("SELECT proxy_url_enc FROM accounts WHERE id = $1")
                            .bind(aid)
                            .fetch_optional(p)
                            .await?
                            .flatten()
                    }
                };
                match stored_enc {
                    Some(enc) => {
                        let url = state.crypto.decrypt_string(&enc, aad::ACCOUNT_PROXY_URL)?;
                        ProxyConfig::parse(&url)?
                    }
                    None => ProxyConfig::direct(),
                }
            } else {
                ProxyConfig::direct()
            }
        }
    };
    validate_proxy_ssrf(&proxy).await?;
    let challenge = state
        .session_refresher
        .start_qr_login(AccountId(req.account_id.unwrap_or(0)), &proxy)
        .await?;

    state
        .qr_session_owners
        .insert(
            challenge.session_token.clone(),
            QrSessionOwner {
                owner_user_id: user.id,
                account_id: req.account_id,
            },
        )
        .await;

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
    Extension(user): Extension<AuthUser>,
    Path(token): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let Some(owner) = state.qr_session_owners.get(&token).await else {
        return Ok(Json(json!({ "status": "expired" })));
    };
    if owner.owner_user_id != user.id && !user.is_admin() {
        return Err(ApiError::Forbidden("无权轮询他人发起的扫码会话".into()));
    }

    match state.session_refresher.poll_qr_login(&token).await? {
        QrPollStatus::Pending => Ok(Json(json!({ "status": "pending" }))),
        QrPollStatus::Scanned => Ok(Json(json!({ "status": "scanned" }))),
        QrPollStatus::VerificationRequired {
            message,
            qr_image_base64,
            verify_url,
            expires_at_ms,
        } => {
            // 续期扫码会话归属 TTL，确保二次人脸核验期间不会被提前淘汰
            state.qr_session_owners.insert(token.clone(), owner).await;
            let qr_image_data_uri = qr_image_base64.as_deref().map(|raw| {
                if raw.starts_with("data:") {
                    raw.to_owned()
                } else {
                    format!("data:image/png;base64,{raw}")
                }
            });
            Ok(Json(json!({
                "status": "verification_required",
                "message": message,
                "qr_image_data_uri": qr_image_data_uri,
                "verify_url": verify_url,
                "expires_at_ms": expires_at_ms,
            })))
        }
        QrPollStatus::Expired => {
            state.qr_session_owners.remove(&token).await;
            Ok(Json(json!({ "status": "expired" })))
        }
        QrPollStatus::Failed { reason } => {
            state.qr_session_owners.remove(&token).await;
            Ok(Json(json!({
                "status": "failed",
                "message": reason,
            })))
        }
        QrPollStatus::Confirmed(outcome) => {
            state.qr_session_owners.remove(&token).await;
            issue_login_ticket(&state, user.id, outcome).await
        }
    }
}

/// 将扫码得到的敏感 Cookie 暂存于服务端内存票据缓存，仅向前端返回脱敏摘要与一次性 `login_ticket`。
async fn issue_login_ticket(
    state: &AppState,
    owner_user_id: i64,
    outcome: RefreshOutcome,
) -> Result<Json<Value>, ApiError> {
    let cookie_keys = extract_cookie_key_names(outcome.cookie.expose());
    let has_core_cookies =
        cookie_keys.iter().any(|k| k == "cookie2") && cookie_keys.iter().any(|k| k == "unb");
    let uid = outcome.xianyu_user_id.as_ref().map(|u| u.as_str().to_owned());
    let nick = outcome.nick.clone();
    let expires_at_ms = outcome.expires_at_ms;

    let ticket = format!("qrt_{}", random_hex(16));
    state
        .qr_tickets
        .insert(
            ticket.clone(),
            QrTicketEntry {
                owner_user_id,
                outcome,
            },
        )
        .await;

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
    rand::rngs::OsRng.fill_bytes(&mut buf);
    hex::encode(buf)
}
