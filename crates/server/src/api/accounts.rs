//! 账号 CRUD、启停控制、人工代发、Sidecar 扫码登录与商品档案配置接口。

use axum::extract::{Path, State};
use axum::Json;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sqlx::Row;
use xh_domain::account::{ProtocolKind, ProxyConfig};
use xh_domain::crypto::aad;
use xh_domain::ids::AccountId;
use xh_domain::time::now_ms;
use xh_protocol::ChatTarget;
use xh_session_keeper::manual::validate_and_normalize_cookie;
use xh_session_keeper::QrPollStatus;
use xh_storage::DbPool;

use crate::api::error::ApiError;
use crate::api::state::AppState;

#[derive(Serialize)]
pub struct AccountView {
    pub id: i64,
    pub name: String,
    pub xianyu_user_id: Option<String>,
    pub nick: Option<String>,
    pub protocol_kind: String,
    pub has_cookie: bool,
    pub proxy_kind: String,
    /// 已脱敏的代理描述（绝不暴露密码）。
    pub proxy_safe: String,
    pub status: String,
    pub status_reason: Option<String>,
    pub enabled: bool,
    pub auto_reply_enabled: bool,
    pub auto_delivery_enabled: bool,
    pub ai_enabled: bool,
    pub reply_delay_min_ms: i64,
    pub reply_delay_max_ms: i64,
    pub delivery_delay_min_ms: i64,
    pub delivery_delay_max_ms: i64,
    pub rate_limit_per_min: i64,
    pub manual_takeover_minutes: i64,
    pub last_online_at: Option<i64>,
    pub last_error_at: Option<i64>,
    pub created_at: i64,
    pub updated_at: i64,
}

const ACCOUNT_SELECT: &str = "SELECT id, name, xianyu_user_id, nick, protocol_kind, \
    (cookie_enc IS NOT NULL) AS has_cookie, proxy_kind, proxy_url_enc, status, status_reason, \
    enabled, auto_reply_enabled, auto_delivery_enabled, ai_enabled, \
    reply_delay_min_ms, reply_delay_max_ms, delivery_delay_min_ms, delivery_delay_max_ms, \
    rate_limit_per_min, manual_takeover_minutes, last_online_at, last_error_at, created_at, updated_at \
    FROM accounts";

fn mask_proxy_enc(state: &AppState, enc: Option<Vec<u8>>) -> String {
    match enc {
        Some(ct) if !ct.is_empty() => state
            .crypto
            .decrypt_string(&ct, aad::ACCOUNT_PROXY_URL)
            .ok()
            .and_then(|raw| ProxyConfig::parse(&raw).ok())
            .map(|p| p.display_safe())
            .unwrap_or_else(|| "***".to_owned()),
        _ => "direct".to_owned(),
    }
}

macro_rules! map_account_row {
    ($state:expr, $r:expr) => {{
        let id: i64 = $r.try_get("id")?;
        let proxy_enc: Option<Vec<u8>> = $r.try_get("proxy_url_enc")?;
        let live = $state.supervisor.snapshot(AccountId(id));
        let db_status: String = $r.try_get("status")?;
        let db_reason: Option<String> = $r.try_get("status_reason")?;
        let (status, status_reason) = match live {
            Some(s) => (s.status.as_str().to_owned(), s.status_reason),
            None => (db_status, db_reason),
        };
        Ok::<AccountView, ApiError>(AccountView {
            id,
            name: $r.try_get("name")?,
            xianyu_user_id: $r.try_get("xianyu_user_id")?,
            nick: $r.try_get("nick")?,
            protocol_kind: $r.try_get("protocol_kind")?,
            has_cookie: $r.try_get("has_cookie")?,
            proxy_kind: $r.try_get("proxy_kind")?,
            proxy_safe: mask_proxy_enc($state, proxy_enc),
            status,
            status_reason,
            enabled: $r.try_get("enabled")?,
            auto_reply_enabled: $r.try_get("auto_reply_enabled")?,
            auto_delivery_enabled: $r.try_get("auto_delivery_enabled")?,
            ai_enabled: $r.try_get("ai_enabled")?,
            reply_delay_min_ms: $r.try_get("reply_delay_min_ms")?,
            reply_delay_max_ms: $r.try_get("reply_delay_max_ms")?,
            delivery_delay_min_ms: $r.try_get("delivery_delay_min_ms")?,
            delivery_delay_max_ms: $r.try_get("delivery_delay_max_ms")?,
            rate_limit_per_min: $r.try_get("rate_limit_per_min")?,
            manual_takeover_minutes: $r.try_get("manual_takeover_minutes")?,
            last_online_at: $r.try_get("last_online_at")?,
            last_error_at: $r.try_get("last_error_at")?,
            created_at: $r.try_get("created_at")?,
            updated_at: $r.try_get("updated_at")?,
        })
    }};
}

pub async fn list_accounts(State(state): State<AppState>) -> Result<Json<Vec<AccountView>>, ApiError> {
    let sql = format!("{ACCOUNT_SELECT} ORDER BY id ASC");
    let list = match &state.pool {
        DbPool::Sqlite(p) => sqlx::query(&sql)
            .fetch_all(p)
            .await?
            .into_iter()
            .map(|r| map_account_row!(&state, r))
            .collect::<Result<Vec<_>, _>>()?,
        DbPool::Postgres(p) => sqlx::query(&sql)
            .fetch_all(p)
            .await?
            .into_iter()
            .map(|r| map_account_row!(&state, r))
            .collect::<Result<Vec<_>, _>>()?,
    };
    Ok(Json(list))
}

#[derive(Deserialize)]
pub struct CreateAccountRequest {
    pub name: String,
    #[serde(default)]
    pub protocol_kind: Option<String>,
    pub cookie: Option<String>,
    /// 扫码登录后由 `/api/v1/qr/{token}` 签发的一次性登录票据（优先于手填 cookie，自动填充 Cookie/UID/昵称）。
    pub qr_login_ticket: Option<String>,
    pub xianyu_user_id: Option<String>,
    pub nick: Option<String>,
    pub proxy_url: Option<String>,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_true")]
    pub auto_reply_enabled: bool,
    #[serde(default = "default_true")]
    pub auto_delivery_enabled: bool,
    #[serde(default)]
    pub ai_enabled: bool,
    #[serde(default = "default_reply_min")]
    pub reply_delay_min_ms: i64,
    #[serde(default = "default_reply_max")]
    pub reply_delay_max_ms: i64,
    #[serde(default = "default_delivery_min")]
    pub delivery_delay_min_ms: i64,
    #[serde(default = "default_delivery_max")]
    pub delivery_delay_max_ms: i64,
    #[serde(default = "default_rate_limit")]
    pub rate_limit_per_min: i64,
    #[serde(default = "default_takeover_min")]
    pub manual_takeover_minutes: i64,
    #[serde(default = "default_true")]
    pub auto_start: bool,
}

fn default_true() -> bool {
    true
}
fn default_reply_min() -> i64 {
    2000
}
fn default_reply_max() -> i64 {
    6000
}
fn default_delivery_min() -> i64 {
    1000
}
fn default_delivery_max() -> i64 {
    3000
}
fn default_rate_limit() -> i64 {
    20
}
fn default_takeover_min() -> i64 {
    30
}

pub async fn create_account(
    State(state): State<AppState>,
    Json(req): Json<CreateAccountRequest>,
) -> Result<Json<AccountView>, ApiError> {
    let name = req.name.trim();
    if name.is_empty() {
        return Err(ApiError::BadRequest("账号名称不能为空".into()));
    }
    let protocol_kind: ProtocolKind = req
        .protocol_kind
        .as_deref()
        .unwrap_or("web")
        .parse()?;

    let (cookie_enc, extracted_uid, extracted_nick, cookie_ts) =
        if let Some(ticket) = req.qr_login_ticket.as_deref().filter(|s| !s.trim().is_empty()) {
            let outcome = state.qr_tickets.remove(ticket).await.ok_or_else(|| {
                ApiError::BadRequest("扫码登录票据无效或已过期，请重新扫码获取二维码".into())
            })?;
            let (norm, uid_from_cookie) = validate_and_normalize_cookie(outcome.cookie.expose())?;
            let enc = state.crypto.encrypt_str(norm.expose(), aad::ACCOUNT_COOKIE)?;
            let uid = outcome
                .xianyu_user_id
                .map(|u| u.into_inner())
                .or_else(|| uid_from_cookie.map(|u| u.into_inner()))
                .or_else(|| req.xianyu_user_id.clone().filter(|s| !s.trim().is_empty()));
            let nick = outcome
                .nick
                .or_else(|| req.nick.clone().filter(|s| !s.trim().is_empty()));
            (Some(enc), uid, nick, Some(now_ms()))
        } else if let Some(raw) = req.cookie.as_deref().filter(|s| !s.trim().is_empty()) {
            let (norm, uid) = validate_and_normalize_cookie(raw)?;
            let enc = state.crypto.encrypt_str(norm.expose(), aad::ACCOUNT_COOKIE)?;
            (
                Some(enc),
                uid.map(|u| u.into_inner())
                    .or_else(|| req.xianyu_user_id.clone().filter(|s| !s.trim().is_empty())),
                req.nick.clone().filter(|s| !s.trim().is_empty()),
                Some(now_ms()),
            )
        } else {
            (
                None,
                req.xianyu_user_id.clone().filter(|s| !s.trim().is_empty()),
                req.nick.clone().filter(|s| !s.trim().is_empty()),
                None,
            )
        };

    let proxy = match req.proxy_url.as_deref() {
        Some(raw) => ProxyConfig::parse(raw)?,
        None => ProxyConfig::direct(),
    };
    let proxy_url_enc = match proxy.to_url() {
        Some(u) => Some(state.crypto.encrypt_str(&u, aad::ACCOUNT_PROXY_URL)?),
        None => None,
    };

    let now = now_ms();
    let id: i64 = match &state.pool {
        DbPool::Sqlite(p) => {
            sqlx::query_scalar(
                "INSERT INTO accounts \
                 (name, xianyu_user_id, nick, protocol_kind, cookie_enc, cookie_updated_at, \
                  proxy_kind, proxy_url_enc, enabled, auto_reply_enabled, auto_delivery_enabled, \
                  ai_enabled, reply_delay_min_ms, reply_delay_max_ms, delivery_delay_min_ms, \
                  delivery_delay_max_ms, rate_limit_per_min, manual_takeover_minutes, created_at, updated_at) \
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) RETURNING id",
            )
            .bind(name)
            .bind(extracted_uid.as_deref())
            .bind(extracted_nick.as_deref())
            .bind(protocol_kind.as_str())
            .bind(&cookie_enc)
            .bind(cookie_ts)
            .bind(proxy.kind.as_str())
            .bind(&proxy_url_enc)
            .bind(req.enabled)
            .bind(req.auto_reply_enabled)
            .bind(req.auto_delivery_enabled)
            .bind(req.ai_enabled)
            .bind(req.reply_delay_min_ms.max(0))
            .bind(req.reply_delay_max_ms.max(0))
            .bind(req.delivery_delay_min_ms.max(0))
            .bind(req.delivery_delay_max_ms.max(0))
            .bind(req.rate_limit_per_min.clamp(1, 600))
            .bind(req.manual_takeover_minutes.max(1))
            .bind(now)
            .bind(now)
            .fetch_one(p)
            .await?
        }
        DbPool::Postgres(p) => {
            sqlx::query_scalar(
                "INSERT INTO accounts \
                 (name, xianyu_user_id, nick, protocol_kind, cookie_enc, cookie_updated_at, \
                  proxy_kind, proxy_url_enc, enabled, auto_reply_enabled, auto_delivery_enabled, \
                  ai_enabled, reply_delay_min_ms, reply_delay_max_ms, delivery_delay_min_ms, \
                  delivery_delay_max_ms, rate_limit_per_min, manual_takeover_minutes, created_at, updated_at) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20) RETURNING id",
            )
            .bind(name)
            .bind(extracted_uid.as_deref())
            .bind(extracted_nick.as_deref())
            .bind(protocol_kind.as_str())
            .bind(&cookie_enc)
            .bind(cookie_ts)
            .bind(proxy.kind.as_str())
            .bind(&proxy_url_enc)
            .bind(req.enabled)
            .bind(req.auto_reply_enabled)
            .bind(req.auto_delivery_enabled)
            .bind(req.ai_enabled)
            .bind(req.reply_delay_min_ms.max(0))
            .bind(req.reply_delay_max_ms.max(0))
            .bind(req.delivery_delay_min_ms.max(0))
            .bind(req.delivery_delay_max_ms.max(0))
            .bind(req.rate_limit_per_min.clamp(1, 600))
            .bind(req.manual_takeover_minutes.max(1))
            .bind(now)
            .bind(now)
            .fetch_one(p)
            .await?
        }
    };

    if req.enabled && req.auto_start {
        state.supervisor.start_account(AccountId(id)).await?;
    }

    fetch_account_view(&state, id).await.map(Json)
}

#[derive(Deserialize)]
pub struct UpdateAccountRequest {
    pub name: Option<String>,
    pub protocol_kind: Option<String>,
    pub cookie: Option<String>,
    pub qr_login_ticket: Option<String>,
    pub nick: Option<String>,
    pub proxy_url: Option<String>,
    pub enabled: Option<bool>,
    pub auto_reply_enabled: Option<bool>,
    pub auto_delivery_enabled: Option<bool>,
    pub ai_enabled: Option<bool>,
    pub reply_delay_min_ms: Option<i64>,
    pub reply_delay_max_ms: Option<i64>,
    pub delivery_delay_min_ms: Option<i64>,
    pub delivery_delay_max_ms: Option<i64>,
    pub rate_limit_per_min: Option<i64>,
    pub manual_takeover_minutes: Option<i64>,
}

pub async fn update_account(
    State(state): State<AppState>,
    Path(id): Path<i64>,
    Json(req): Json<UpdateAccountRequest>,
) -> Result<Json<AccountView>, ApiError> {
    let now = now_ms();
    let protocol_kind_opt = match req.protocol_kind.as_deref() {
        Some(s) => Some(s.parse::<ProtocolKind>()?.as_str().to_owned()),
        None => None,
    };
    let mut cookie_enc_opt: Option<Vec<u8>> = None;
    let mut extracted_uid: Option<String> = None;
    let mut extracted_nick: Option<String> = req.nick.clone().filter(|s| !s.trim().is_empty());

    if let Some(ticket) = req.qr_login_ticket.as_deref().filter(|s| !s.trim().is_empty()) {
        let outcome = state.qr_tickets.remove(ticket).await.ok_or_else(|| {
            ApiError::BadRequest("扫码登录票据无效或已过期，请重新扫码获取二维码".into())
        })?;
        let (norm, uid_from_cookie) = validate_and_normalize_cookie(outcome.cookie.expose())?;
        cookie_enc_opt = Some(state.crypto.encrypt_str(norm.expose(), aad::ACCOUNT_COOKIE)?);
        extracted_uid = outcome
            .xianyu_user_id
            .map(|u| u.into_inner())
            .or_else(|| uid_from_cookie.map(|u| u.into_inner()));
        if outcome.nick.is_some() {
            extracted_nick = outcome.nick;
        }
    } else if let Some(raw) = req.cookie.as_deref().filter(|s| !s.trim().is_empty()) {
        let (norm, uid) = validate_and_normalize_cookie(raw)?;
        cookie_enc_opt = Some(state.crypto.encrypt_str(norm.expose(), aad::ACCOUNT_COOKIE)?);
        extracted_uid = uid.map(|u| u.into_inner());
    }

    let (proxy_kind_opt, proxy_enc_opt, clear_proxy) = match req.proxy_url.as_deref() {
        Some(raw) => {
            let p = ProxyConfig::parse(raw)?;
            match p.to_url() {
                Some(u) => (
                    Some(p.kind.as_str().to_owned()),
                    Some(state.crypto.encrypt_str(&u, aad::ACCOUNT_PROXY_URL)?),
                    false,
                ),
                None => (Some("direct".to_owned()), None, true),
            }
        }
        None => (None, None, false),
    };

    let affected = match &state.pool {
        DbPool::Sqlite(p) => {
            sqlx::query(
                "UPDATE accounts SET \
                 name = COALESCE(?, name), \
                 protocol_kind = COALESCE(?, protocol_kind), \
                 xianyu_user_id = COALESCE(?, xianyu_user_id), \
                 nick = COALESCE(?, nick), \
                 cookie_enc = COALESCE(?, cookie_enc), \
                 cookie_updated_at = CASE WHEN ? IS NOT NULL THEN ? ELSE cookie_updated_at END, \
                 proxy_kind = COALESCE(?, proxy_kind), \
                 proxy_url_enc = CASE WHEN ? THEN NULL ELSE COALESCE(?, proxy_url_enc) END, \
                 enabled = COALESCE(?, enabled), \
                 auto_reply_enabled = COALESCE(?, auto_reply_enabled), \
                 auto_delivery_enabled = COALESCE(?, auto_delivery_enabled), \
                 ai_enabled = COALESCE(?, ai_enabled), \
                 reply_delay_min_ms = COALESCE(?, reply_delay_min_ms), \
                 reply_delay_max_ms = COALESCE(?, reply_delay_max_ms), \
                 delivery_delay_min_ms = COALESCE(?, delivery_delay_min_ms), \
                 delivery_delay_max_ms = COALESCE(?, delivery_delay_max_ms), \
                 rate_limit_per_min = COALESCE(?, rate_limit_per_min), \
                 manual_takeover_minutes = COALESCE(?, manual_takeover_minutes), \
                 updated_at = ? WHERE id = ?",
            )
            .bind(req.name.as_deref())
            .bind(protocol_kind_opt.as_deref())
            .bind(extracted_uid.as_deref())
            .bind(extracted_nick.as_deref())
            .bind(&cookie_enc_opt)
            .bind(&cookie_enc_opt)
            .bind(now)
            .bind(proxy_kind_opt.as_deref())
            .bind(clear_proxy)
            .bind(&proxy_enc_opt)
            .bind(req.enabled)
            .bind(req.auto_reply_enabled)
            .bind(req.auto_delivery_enabled)
            .bind(req.ai_enabled)
            .bind(req.reply_delay_min_ms)
            .bind(req.reply_delay_max_ms)
            .bind(req.delivery_delay_min_ms)
            .bind(req.delivery_delay_max_ms)
            .bind(req.rate_limit_per_min.map(|v| v.clamp(1, 600)))
            .bind(req.manual_takeover_minutes.map(|v| v.max(1)))
            .bind(now)
            .bind(id)
            .execute(p)
            .await?
            .rows_affected()
        }
        DbPool::Postgres(p) => {
            sqlx::query(
                "UPDATE accounts SET \
                 name = COALESCE($1, name), \
                 protocol_kind = COALESCE($2, protocol_kind), \
                 xianyu_user_id = COALESCE($3, xianyu_user_id), \
                 nick = COALESCE($4, nick), \
                 cookie_enc = COALESCE($5, cookie_enc), \
                 cookie_updated_at = CASE WHEN $5 IS NOT NULL THEN $6 ELSE cookie_updated_at END, \
                 proxy_kind = COALESCE($7, proxy_kind), \
                 proxy_url_enc = CASE WHEN $8 THEN NULL ELSE COALESCE($9, proxy_url_enc) END, \
                 enabled = COALESCE($10, enabled), \
                 auto_reply_enabled = COALESCE($11, auto_reply_enabled), \
                 auto_delivery_enabled = COALESCE($12, auto_delivery_enabled), \
                 ai_enabled = COALESCE($13, ai_enabled), \
                 reply_delay_min_ms = COALESCE($14, reply_delay_min_ms), \
                 reply_delay_max_ms = COALESCE($15, reply_delay_max_ms), \
                 delivery_delay_min_ms = COALESCE($16, delivery_delay_min_ms), \
                 delivery_delay_max_ms = COALESCE($17, delivery_delay_max_ms), \
                 rate_limit_per_min = COALESCE($18, rate_limit_per_min), \
                 manual_takeover_minutes = COALESCE($19, manual_takeover_minutes), \
                 updated_at = $20 WHERE id = $21",
            )
            .bind(req.name.as_deref())
            .bind(protocol_kind_opt.as_deref())
            .bind(extracted_uid.as_deref())
            .bind(extracted_nick.as_deref())
            .bind(&cookie_enc_opt)
            .bind(now)
            .bind(proxy_kind_opt.as_deref())
            .bind(clear_proxy)
            .bind(&proxy_enc_opt)
            .bind(req.enabled)
            .bind(req.auto_reply_enabled)
            .bind(req.auto_delivery_enabled)
            .bind(req.ai_enabled)
            .bind(req.reply_delay_min_ms)
            .bind(req.reply_delay_max_ms)
            .bind(req.delivery_delay_min_ms)
            .bind(req.delivery_delay_max_ms)
            .bind(req.rate_limit_per_min.map(|v| v.clamp(1, 600)))
            .bind(req.manual_takeover_minutes.map(|v| v.max(1)))
            .bind(now)
            .bind(id)
            .execute(p)
            .await?
            .rows_affected()
        }
    };

    if affected == 0 {
        return Err(ApiError::NotFound(format!("账号 {id} 不存在")));
    }

    let _ = state.supervisor.reload_account(AccountId(id)).await;
    fetch_account_view(&state, id).await.map(Json)
}

pub async fn delete_account(
    State(state): State<AppState>,
    Path(id): Path<i64>,
) -> Result<Json<Value>, ApiError> {
    let _ = state.supervisor.remove_account(AccountId(id)).await;
    let affected = match &state.pool {
        DbPool::Sqlite(p) => sqlx::query("DELETE FROM accounts WHERE id = ?")
            .bind(id)
            .execute(p)
            .await?
            .rows_affected(),
        DbPool::Postgres(p) => sqlx::query("DELETE FROM accounts WHERE id = $1")
            .bind(id)
            .execute(p)
            .await?
            .rows_affected(),
    };
    if affected == 0 {
        return Err(ApiError::NotFound(format!("账号 {id} 不存在")));
    }
    Ok(Json(json!({ "id": id, "deleted": true })))
}

pub async fn start_account(
    State(state): State<AppState>,
    Path(id): Path<i64>,
) -> Result<Json<Value>, ApiError> {
    state.supervisor.start_account(AccountId(id)).await?;
    Ok(Json(json!({ "id": id, "action": "started" })))
}

#[derive(Deserialize, Default)]
pub struct PauseRequest {
    pub reason: Option<String>,
}

pub async fn pause_account(
    State(state): State<AppState>,
    Path(id): Path<i64>,
    body: Option<Json<PauseRequest>>,
) -> Result<Json<Value>, ApiError> {
    let reason = body.and_then(|b| b.0.reason);
    state
        .supervisor
        .pause_account(AccountId(id), reason)
        .await?;
    Ok(Json(json!({ "id": id, "action": "paused" })))
}

#[derive(Deserialize)]
pub struct SendManualMessageRequest {
    pub session_id: String,
    pub buyer_id: String,
    pub text: String,
}

pub async fn send_manual_message(
    State(state): State<AppState>,
    Path(id): Path<i64>,
    Json(req): Json<SendManualMessageRequest>,
) -> Result<Json<Value>, ApiError> {
    if req.text.trim().is_empty() {
        return Err(ApiError::BadRequest("消息内容不能为空".into()));
    }
    let receipt = state
        .supervisor
        .send_manual_message(
            AccountId(id),
            ChatTarget::new(req.session_id, req.buyer_id),
            req.text,
        )
        .await?;
    Ok(Json(json!({ "sent": true, "receipt": receipt })))
}

pub async fn start_qr_login(
    State(state): State<AppState>,
    Path(id): Path<i64>,
) -> Result<Json<Value>, ApiError> {
    let proxy = load_account_proxy(&state, id).await?;
    let challenge = state
        .session_refresher
        .start_qr_login(AccountId(id), &proxy)
        .await?;
    Ok(Json(serde_json::to_value(challenge).unwrap_or_default()))
}

pub async fn poll_qr_login(
    State(state): State<AppState>,
    Path((id, token)): Path<(i64, String)>,
) -> Result<Json<Value>, ApiError> {
    match state.session_refresher.poll_qr_login(&token).await? {
        QrPollStatus::Pending => Ok(Json(json!({ "status": "pending" }))),
        QrPollStatus::Scanned => Ok(Json(json!({ "status": "scanned" }))),
        QrPollStatus::Expired => Ok(Json(json!({ "status": "expired" }))),
        QrPollStatus::Confirmed(outcome) => {
            let enc = state
                .crypto
                .encrypt_str(outcome.cookie.expose(), aad::ACCOUNT_COOKIE)?;
            let now = now_ms();
            let uid = outcome.xianyu_user_id.as_ref().map(|u| u.as_str());
            match &state.pool {
                DbPool::Sqlite(p) => {
                    sqlx::query(
                        "UPDATE accounts SET cookie_enc = ?, cookie_updated_at = ?, \
                         xianyu_user_id = COALESCE(?, xianyu_user_id), \
                         nick = COALESCE(?, nick), updated_at = ? WHERE id = ?",
                    )
                    .bind(&enc)
                    .bind(now)
                    .bind(uid)
                    .bind(outcome.nick.as_deref())
                    .bind(now)
                    .bind(id)
                    .execute(p)
                    .await?;
                }
                DbPool::Postgres(p) => {
                    sqlx::query(
                        "UPDATE accounts SET cookie_enc = $1, cookie_updated_at = $2, \
                         xianyu_user_id = COALESCE($3, xianyu_user_id), \
                         nick = COALESCE($4, nick), updated_at = $5 WHERE id = $6",
                    )
                    .bind(&enc)
                    .bind(now)
                    .bind(uid)
                    .bind(outcome.nick.as_deref())
                    .bind(now)
                    .bind(id)
                    .execute(p)
                    .await?;
                }
            }
            let _ = state.supervisor.reload_account(AccountId(id)).await;
            Ok(Json(json!({
                "status": "confirmed",
                "xianyu_user_id": uid,
                "nick": outcome.nick,
            })))
        }
    }
}

#[derive(Serialize)]
pub struct ItemView {
    pub id: i64,
    pub account_id: i64,
    pub item_id: String,
    pub title: String,
    pub description: Option<String>,
    pub knowledge: Option<String>,
    pub ai_enabled: Option<bool>,
    pub auto_reply_enabled: bool,
    pub auto_delivery_enabled: bool,
    pub require_confirmation: bool,
    pub confirmation_prompt: Option<String>,
    pub confirmation_keywords: Vec<String>,
    pub updated_at: i64,
}

pub async fn list_account_items(
    State(state): State<AppState>,
    Path(account_id): Path<i64>,
) -> Result<Json<Vec<ItemView>>, ApiError> {
    macro_rules! map_item {
        ($r:expr) => {{
            let kw_raw: String = $r.try_get("confirmation_keywords")?;
            let kws: Vec<String> = serde_json::from_str(&kw_raw).unwrap_or_default();
            Ok::<ItemView, ApiError>(ItemView {
                id: $r.try_get("id")?,
                account_id: $r.try_get("account_id")?,
                item_id: $r.try_get("item_id")?,
                title: $r.try_get("title")?,
                description: $r.try_get("description")?,
                knowledge: $r.try_get("knowledge")?,
                ai_enabled: $r.try_get("ai_enabled")?,
                auto_reply_enabled: $r.try_get("auto_reply_enabled")?,
                auto_delivery_enabled: $r.try_get("auto_delivery_enabled")?,
                require_confirmation: $r.try_get("require_confirmation")?,
                confirmation_prompt: $r.try_get("confirmation_prompt")?,
                confirmation_keywords: kws,
                updated_at: $r.try_get("updated_at")?,
            })
        }};
    }
    let out = match &state.pool {
        DbPool::Sqlite(p) => sqlx::query(
            "SELECT id, account_id, item_id, title, description, knowledge, ai_enabled, \
             auto_reply_enabled, auto_delivery_enabled, require_confirmation, confirmation_prompt, \
             confirmation_keywords, updated_at FROM items WHERE account_id = ? ORDER BY updated_at DESC",
        )
        .bind(account_id)
        .fetch_all(p)
        .await?
        .into_iter()
        .map(|r| map_item!(r))
        .collect::<Result<Vec<_>, _>>()?,
        DbPool::Postgres(p) => sqlx::query(
            "SELECT id, account_id, item_id, title, description, knowledge, ai_enabled, \
             auto_reply_enabled, auto_delivery_enabled, require_confirmation, confirmation_prompt, \
             confirmation_keywords, updated_at FROM items WHERE account_id = $1 ORDER BY updated_at DESC",
        )
        .bind(account_id)
        .fetch_all(p)
        .await?
        .into_iter()
        .map(|r| map_item!(r))
        .collect::<Result<Vec<_>, _>>()?,
    };
    Ok(Json(out))
}

#[derive(Deserialize)]
pub struct UpsertItemRequest {
    pub title: String,
    pub price_cents: Option<i64>,
    pub description: Option<String>,
    pub knowledge: Option<String>,
    pub ai_enabled: Option<bool>,
    #[serde(default = "default_true")]
    pub auto_reply_enabled: bool,
    #[serde(default = "default_true")]
    pub auto_delivery_enabled: bool,
    #[serde(default)]
    pub require_confirmation: bool,
    pub confirmation_prompt: Option<String>,
    #[serde(default)]
    pub confirmation_keywords: Vec<String>,
    #[serde(default)]
    pub auto_polish: bool,
}

pub async fn upsert_item(
    State(state): State<AppState>,
    Path((account_id, item_id)): Path<(i64, String)>,
    Json(req): Json<UpsertItemRequest>,
) -> Result<Json<Value>, ApiError> {
    let now = now_ms();
    let kw_json = serde_json::to_string(&req.confirmation_keywords).unwrap_or_else(|_| "[]".into());
    match &state.pool {
        DbPool::Sqlite(p) => {
            sqlx::query(
                "INSERT INTO items \
                 (account_id, item_id, title, price_cents, description, knowledge, ai_enabled, \
                  auto_reply_enabled, auto_delivery_enabled, require_confirmation, confirmation_prompt, \
                  confirmation_keywords, auto_polish, created_at, updated_at) \
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) \
                 ON CONFLICT(account_id, item_id) DO UPDATE SET \
                  title = excluded.title, price_cents = excluded.price_cents, \
                  description = excluded.description, knowledge = excluded.knowledge, \
                  ai_enabled = excluded.ai_enabled, auto_reply_enabled = excluded.auto_reply_enabled, \
                  auto_delivery_enabled = excluded.auto_delivery_enabled, \
                  require_confirmation = excluded.require_confirmation, \
                  confirmation_prompt = excluded.confirmation_prompt, \
                  confirmation_keywords = excluded.confirmation_keywords, \
                  auto_polish = excluded.auto_polish, updated_at = excluded.updated_at",
            )
            .bind(account_id)
            .bind(&item_id)
            .bind(&req.title)
            .bind(req.price_cents)
            .bind(req.description.as_deref())
            .bind(req.knowledge.as_deref())
            .bind(req.ai_enabled)
            .bind(req.auto_reply_enabled)
            .bind(req.auto_delivery_enabled)
            .bind(req.require_confirmation)
            .bind(req.confirmation_prompt.as_deref())
            .bind(&kw_json)
            .bind(req.auto_polish)
            .bind(now)
            .bind(now)
            .execute(p)
            .await?;
        }
        DbPool::Postgres(p) => {
            sqlx::query(
                "INSERT INTO items \
                 (account_id, item_id, title, price_cents, description, knowledge, ai_enabled, \
                  auto_reply_enabled, auto_delivery_enabled, require_confirmation, confirmation_prompt, \
                  confirmation_keywords, auto_polish, created_at, updated_at) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15) \
                 ON CONFLICT(account_id, item_id) DO UPDATE SET \
                  title = EXCLUDED.title, price_cents = EXCLUDED.price_cents, \
                  description = EXCLUDED.description, knowledge = EXCLUDED.knowledge, \
                  ai_enabled = EXCLUDED.ai_enabled, auto_reply_enabled = EXCLUDED.auto_reply_enabled, \
                  auto_delivery_enabled = EXCLUDED.auto_delivery_enabled, \
                  require_confirmation = EXCLUDED.require_confirmation, \
                  confirmation_prompt = EXCLUDED.confirmation_prompt, \
                  confirmation_keywords = EXCLUDED.confirmation_keywords, \
                  auto_polish = EXCLUDED.auto_polish, updated_at = EXCLUDED.updated_at",
            )
            .bind(account_id)
            .bind(&item_id)
            .bind(&req.title)
            .bind(req.price_cents)
            .bind(req.description.as_deref())
            .bind(req.knowledge.as_deref())
            .bind(req.ai_enabled)
            .bind(req.auto_reply_enabled)
            .bind(req.auto_delivery_enabled)
            .bind(req.require_confirmation)
            .bind(req.confirmation_prompt.as_deref())
            .bind(&kw_json)
            .bind(req.auto_polish)
            .bind(now)
            .bind(now)
            .execute(p)
            .await?;
        }
    }
    Ok(Json(json!({ "account_id": account_id, "item_id": item_id, "saved": true })))
}

async fn fetch_account_view(state: &AppState, id: i64) -> Result<AccountView, ApiError> {
    match &state.pool {
        DbPool::Sqlite(p) => {
            let sql = format!("{ACCOUNT_SELECT} WHERE id = ?");
            let row = sqlx::query(&sql)
                .bind(id)
                .fetch_optional(p)
                .await?
                .ok_or_else(|| ApiError::NotFound(format!("账号 {id} 不存在")))?;
            map_account_row!(state, row)
        }
        DbPool::Postgres(p) => {
            let sql = format!("{ACCOUNT_SELECT} WHERE id = $1");
            let row = sqlx::query(&sql)
                .bind(id)
                .fetch_optional(p)
                .await?
                .ok_or_else(|| ApiError::NotFound(format!("账号 {id} 不存在")))?;
            map_account_row!(state, row)
        }
    }
}

async fn load_account_proxy(state: &AppState, id: i64) -> Result<ProxyConfig, ApiError> {
    let enc: Option<Vec<u8>> = match &state.pool {
        DbPool::Sqlite(p) => sqlx::query_scalar("SELECT proxy_url_enc FROM accounts WHERE id = ?")
            .bind(id)
            .fetch_optional(p)
            .await?
            .ok_or_else(|| ApiError::NotFound(format!("账号 {id} 不存在")))?,
        DbPool::Postgres(p) => {
            sqlx::query_scalar("SELECT proxy_url_enc FROM accounts WHERE id = $1")
                .bind(id)
                .fetch_optional(p)
                .await?
                .ok_or_else(|| ApiError::NotFound(format!("账号 {id} 不存在")))?
        }
    };
    match enc {
        Some(ct) if !ct.is_empty() => {
            let raw = state.crypto.decrypt_string(&ct, aad::ACCOUNT_PROXY_URL)?;
            Ok(ProxyConfig::parse(&raw)?)
        }
        _ => Ok(ProxyConfig::direct()),
    }
}
