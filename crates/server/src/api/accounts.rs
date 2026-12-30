//! 账号 CRUD、启停控制、人工代发、真实 Sidecar 扫码登录与商品档案配置接口（含多用户归属隔离）。

use axum::extract::{Extension, Path, Query, State};
use axum::Json;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sqlx::Row;
use xh_domain::account::{ProtocolKind, ProxyConfig};
use xh_domain::crypto::aad;
use xh_domain::ids::{AccountId, ItemId};
use xh_domain::time::now_ms;
use xh_protocol::{ChatTarget, ItemSkuInfo, RemoteItemDetail};
use xh_session_keeper::manual::validate_and_normalize_cookie;
use xh_session_keeper::{QrPollStatus, SessionRefresher};
use xh_storage::DbPool;

use crate::api::auth::{
    check_qr_rate_limit, ensure_account_access, validate_proxy_ssrf, AuthUser,
};
use crate::api::error::ApiError;
use crate::api::state::{AppState, QrSessionOwner};

#[derive(Serialize)]
pub struct AccountView {
    pub id: i64,
    pub owner_user_id: Option<i64>,
    pub owner_username: Option<String>,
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
    pub auto_rate_enabled: bool,
    pub auto_rate_delay_secs: i64,
    pub auto_rate_content: String,
    pub auto_red_flower_enabled: bool,
    pub auto_red_flower_delay_secs: i64,
    pub auto_red_flower_trigger: String,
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

const ACCOUNT_SELECT: &str = "SELECT a.id, a.owner_user_id, u.username AS owner_username, \
    a.name, a.xianyu_user_id, a.nick, a.protocol_kind, \
    (a.cookie_enc IS NOT NULL) AS has_cookie, a.proxy_kind, a.proxy_url_enc, a.status, a.status_reason, \
    a.enabled, a.auto_reply_enabled, a.auto_delivery_enabled, a.ai_enabled, \
    a.auto_rate_enabled, a.auto_rate_delay_secs, a.auto_rate_content, \
    a.auto_red_flower_enabled, a.auto_red_flower_delay_secs, a.auto_red_flower_trigger, \
    a.reply_delay_min_ms, a.reply_delay_max_ms, a.delivery_delay_min_ms, a.delivery_delay_max_ms, \
    a.rate_limit_per_min, a.manual_takeover_minutes, a.last_online_at, a.last_error_at, a.created_at, a.updated_at \
    FROM accounts a LEFT JOIN users u ON u.id = a.owner_user_id";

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
            owner_user_id: $r.try_get("owner_user_id")?,
            owner_username: $r.try_get("owner_username")?,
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
            auto_rate_enabled: $r.try_get("auto_rate_enabled")?,
            auto_rate_delay_secs: $r.try_get("auto_rate_delay_secs")?,
            auto_rate_content: $r.try_get("auto_rate_content")?,
            auto_red_flower_enabled: $r.try_get("auto_red_flower_enabled")?,
            auto_red_flower_delay_secs: $r.try_get("auto_red_flower_delay_secs")?,
            auto_red_flower_trigger: $r.try_get("auto_red_flower_trigger")?,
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

pub async fn list_accounts(
    State(state): State<AppState>,
    Extension(user): Extension<AuthUser>,
) -> Result<Json<Vec<AccountView>>, ApiError> {
    let list = match &state.pool {
        DbPool::Sqlite(p) => {
            if user.is_admin() {
                let sql = format!("{ACCOUNT_SELECT} ORDER BY a.id ASC");
                sqlx::query(&sql)
                    .fetch_all(p)
                    .await?
                    .into_iter()
                    .map(|r| map_account_row!(&state, r))
                    .collect::<Result<Vec<_>, _>>()?
            } else {
                let sql = format!("{ACCOUNT_SELECT} WHERE a.owner_user_id = ? ORDER BY a.id ASC");
                sqlx::query(&sql)
                    .bind(user.id)
                    .fetch_all(p)
                    .await?
                    .into_iter()
                    .map(|r| map_account_row!(&state, r))
                    .collect::<Result<Vec<_>, _>>()?
            }
        }
        DbPool::Postgres(p) => {
            if user.is_admin() {
                let sql = format!("{ACCOUNT_SELECT} ORDER BY a.id ASC");
                sqlx::query(&sql)
                    .fetch_all(p)
                    .await?
                    .into_iter()
                    .map(|r| map_account_row!(&state, r))
                    .collect::<Result<Vec<_>, _>>()?
            } else {
                let sql = format!("{ACCOUNT_SELECT} WHERE a.owner_user_id = $1 ORDER BY a.id ASC");
                sqlx::query(&sql)
                    .bind(user.id)
                    .fetch_all(p)
                    .await?
                    .into_iter()
                    .map(|r| map_account_row!(&state, r))
                    .collect::<Result<Vec<_>, _>>()?
            }
        }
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
    #[serde(default)]
    pub auto_rate_enabled: bool,
    #[serde(default = "default_auto_rate_delay_secs")]
    pub auto_rate_delay_secs: i64,
    #[serde(default = "default_auto_rate_content")]
    pub auto_rate_content: String,
    #[serde(default)]
    pub auto_red_flower_enabled: bool,
    #[serde(default = "default_auto_red_flower_delay_secs")]
    pub auto_red_flower_delay_secs: i64,
    #[serde(default = "default_auto_red_flower_trigger")]
    pub auto_red_flower_trigger: String,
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
fn default_auto_rate_delay_secs() -> i64 {
    10
}
fn default_auto_rate_content() -> String {
    "感谢您的认可与支持，交易非常愉快，欢迎下次再来~".to_owned()
}
fn default_auto_red_flower_delay_secs() -> i64 {
    5
}
fn default_auto_red_flower_trigger() -> String {
    "after_delivery".to_owned()
}
fn normalize_red_flower_trigger(raw: &str) -> Result<&'static str, ApiError> {
    match raw.trim() {
        "after_delivery" => Ok("after_delivery"),
        "after_confirm" => Ok("after_confirm"),
        other => Err(ApiError::BadRequest(format!(
            "不支持的求小红花触发时机 `{other}`，仅支持 after_delivery 或 after_confirm"
        ))),
    }
}

pub async fn create_account(
    State(state): State<AppState>,
    Extension(user): Extension<AuthUser>,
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
    if protocol_kind != ProtocolKind::Web {
        return Err(ApiError::BadRequest(
            "生产环境仅支持真实闲鱼 Web 协议，已禁用 Mock 测试协议".into(),
        ));
    }

    let proxy = match req.proxy_url.as_deref() {
        Some(raw) => ProxyConfig::parse(raw)?,
        None => ProxyConfig::direct(),
    };
    validate_proxy_ssrf(&proxy).await?;
    let proxy_url_enc = match proxy.to_url() {
        Some(u) => Some(state.crypto.encrypt_str(&u, aad::ACCOUNT_PROXY_URL)?),
        None => None,
    };

    let mut ticket_to_consume: Option<String> = None;
    let (cookie_enc, extracted_uid, extracted_nick, cookie_ts) =
        if let Some(ticket) = req.qr_login_ticket.as_deref().filter(|s| !s.trim().is_empty()) {
            // 先 get 校验归属与格式，通过全部校验后再原子消费，避免他人探测或参数错误误毁有效票据
            let entry = state.qr_tickets.get(ticket).await.ok_or_else(|| {
                ApiError::BadRequest("扫码登录票据无效或已过期，请重新扫码获取二维码".into())
            })?;
            if entry.owner_user_id != user.id && !user.is_admin() {
                return Err(ApiError::Forbidden("无权使用他人发起的扫码登录票据".into()));
            }
            let outcome = entry.outcome;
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
            ticket_to_consume = Some(ticket.to_owned());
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

    if let Some(ref ticket) = ticket_to_consume {
        if state.qr_tickets.remove(ticket).await.is_none() {
            return Err(ApiError::BadRequest(
                "扫码登录票据已被使用或已过期，请重新扫码".into(),
            ));
        }
    }

    let mut r_min = req.reply_delay_min_ms.max(0);
    let mut r_max = req.reply_delay_max_ms.max(0);
    if r_min > r_max {
        std::mem::swap(&mut r_min, &mut r_max);
    }
    let mut d_min = req.delivery_delay_min_ms.max(0);
    let mut d_max = req.delivery_delay_max_ms.max(0);
    if d_min > d_max {
        std::mem::swap(&mut d_min, &mut d_max);
    }

    let auto_rate_content = {
        let trimmed = req.auto_rate_content.trim();
        if trimmed.is_empty() {
            default_auto_rate_content()
        } else {
            trimmed.chars().take(500).collect()
        }
    };
    let auto_red_flower_trigger = normalize_red_flower_trigger(&req.auto_red_flower_trigger)?;

    let now = now_ms();
    let id: i64 = match &state.pool {
        DbPool::Sqlite(p) => {
            sqlx::query_scalar(
                "INSERT INTO accounts \
                 (owner_user_id, name, xianyu_user_id, nick, protocol_kind, cookie_enc, cookie_updated_at, \
                  proxy_kind, proxy_url_enc, enabled, auto_reply_enabled, auto_delivery_enabled, \
                  ai_enabled, auto_rate_enabled, auto_rate_delay_secs, auto_rate_content, \
                  auto_red_flower_enabled, auto_red_flower_delay_secs, auto_red_flower_trigger, \
                  reply_delay_min_ms, reply_delay_max_ms, delivery_delay_min_ms, \
                  delivery_delay_max_ms, rate_limit_per_min, manual_takeover_minutes, created_at, updated_at) \
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) RETURNING id",
            )
            .bind(user.id)
            .bind(name)
            .bind(extracted_uid.as_deref())
            .bind(extracted_nick.as_deref())
            .bind(ProtocolKind::Web.as_str())
            .bind(&cookie_enc)
            .bind(cookie_ts)
            .bind(proxy.kind.as_str())
            .bind(&proxy_url_enc)
            .bind(req.enabled)
            .bind(req.auto_reply_enabled)
            .bind(req.auto_delivery_enabled)
            .bind(req.ai_enabled)
            .bind(req.auto_rate_enabled)
            .bind(req.auto_rate_delay_secs.clamp(0, 3600))
            .bind(&auto_rate_content)
            .bind(req.auto_red_flower_enabled)
            .bind(req.auto_red_flower_delay_secs.clamp(0, 3600))
            .bind(auto_red_flower_trigger)
            .bind(r_min)
            .bind(r_max)
            .bind(d_min)
            .bind(d_max)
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
                 (owner_user_id, name, xianyu_user_id, nick, protocol_kind, cookie_enc, cookie_updated_at, \
                  proxy_kind, proxy_url_enc, enabled, auto_reply_enabled, auto_delivery_enabled, \
                  ai_enabled, auto_rate_enabled, auto_rate_delay_secs, auto_rate_content, \
                  auto_red_flower_enabled, auto_red_flower_delay_secs, auto_red_flower_trigger, \
                  reply_delay_min_ms, reply_delay_max_ms, delivery_delay_min_ms, \
                  delivery_delay_max_ms, rate_limit_per_min, manual_takeover_minutes, created_at, updated_at) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, $21, $22, $23, $24, $25, $26, $27) RETURNING id",
            )
            .bind(user.id)
            .bind(name)
            .bind(extracted_uid.as_deref())
            .bind(extracted_nick.as_deref())
            .bind(ProtocolKind::Web.as_str())
            .bind(&cookie_enc)
            .bind(cookie_ts)
            .bind(proxy.kind.as_str())
            .bind(&proxy_url_enc)
            .bind(req.enabled)
            .bind(req.auto_reply_enabled)
            .bind(req.auto_delivery_enabled)
            .bind(req.ai_enabled)
            .bind(req.auto_rate_enabled)
            .bind(req.auto_rate_delay_secs.clamp(0, 3600))
            .bind(&auto_rate_content)
            .bind(req.auto_red_flower_enabled)
            .bind(req.auto_red_flower_delay_secs.clamp(0, 3600))
            .bind(auto_red_flower_trigger)
            .bind(r_min)
            .bind(r_max)
            .bind(d_min)
            .bind(d_max)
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
    pub auto_rate_enabled: Option<bool>,
    pub auto_rate_delay_secs: Option<i64>,
    pub auto_rate_content: Option<String>,
    pub auto_red_flower_enabled: Option<bool>,
    pub auto_red_flower_delay_secs: Option<i64>,
    pub auto_red_flower_trigger: Option<String>,
    pub reply_delay_min_ms: Option<i64>,
    pub reply_delay_max_ms: Option<i64>,
    pub delivery_delay_min_ms: Option<i64>,
    pub delivery_delay_max_ms: Option<i64>,
    pub rate_limit_per_min: Option<i64>,
    pub manual_takeover_minutes: Option<i64>,
    /// 更新凭据/配置后是否立即解除熔断并启动上线（用于一键重新扫码续登）。
    #[serde(default)]
    pub auto_start: Option<bool>,
}

pub async fn update_account(
    State(state): State<AppState>,
    Extension(user): Extension<AuthUser>,
    Path(id): Path<i64>,
    Json(req): Json<UpdateAccountRequest>,
) -> Result<Json<AccountView>, ApiError> {
    ensure_account_access(&state.pool, &user, id).await?;

    let validated_name = match req.name.as_deref() {
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return Err(ApiError::BadRequest("账号名称不能为空".into()));
            }
            Some(trimmed.to_owned())
        }
        None => None,
    };

    let now = now_ms();
    let protocol_kind_opt = match req.protocol_kind.as_deref() {
        Some(s) => {
            let pk: ProtocolKind = s.parse()?;
            if pk != ProtocolKind::Web {
                return Err(ApiError::BadRequest(
                    "生产环境仅支持真实闲鱼 Web 协议".into(),
                ));
            }
            Some(pk.as_str().to_owned())
        }
        None => None,
    };

    let (proxy_kind_opt, proxy_enc_opt, clear_proxy) = match req.proxy_url.as_deref() {
        Some(raw) => {
            let p = ProxyConfig::parse(raw)?;
            validate_proxy_ssrf(&p).await?;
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

    let mut cookie_enc_opt: Option<Vec<u8>> = None;
    let mut extracted_uid: Option<String> = None;
    let mut extracted_nick: Option<String> = req.nick.clone().filter(|s| !s.trim().is_empty());
    let mut ticket_to_consume: Option<String> = None;

    if let Some(ticket) = req.qr_login_ticket.as_deref().filter(|s| !s.trim().is_empty()) {
        let entry = state.qr_tickets.get(ticket).await.ok_or_else(|| {
            ApiError::BadRequest("扫码登录票据无效或已过期，请重新扫码获取二维码".into())
        })?;
        if entry.owner_user_id != user.id && !user.is_admin() {
            return Err(ApiError::Forbidden("无权使用他人发起的扫码登录票据".into()));
        }
        let outcome = entry.outcome;
        let (norm, uid_from_cookie) = validate_and_normalize_cookie(outcome.cookie.expose())?;
        cookie_enc_opt = Some(state.crypto.encrypt_str(norm.expose(), aad::ACCOUNT_COOKIE)?);
        extracted_uid = outcome
            .xianyu_user_id
            .map(|u| u.into_inner())
            .or_else(|| uid_from_cookie.map(|u| u.into_inner()));
        if outcome.nick.is_some() {
            extracted_nick = outcome.nick;
        }
        ticket_to_consume = Some(ticket.to_owned());
    } else if let Some(raw) = req.cookie.as_deref().filter(|s| !s.trim().is_empty()) {
        let (norm, uid) = validate_and_normalize_cookie(raw)?;
        cookie_enc_opt = Some(state.crypto.encrypt_str(norm.expose(), aad::ACCOUNT_COOKIE)?);
        extracted_uid = uid.map(|u| u.into_inner());
    }

    if let Some(ref ticket) = ticket_to_consume {
        if state.qr_tickets.remove(ticket).await.is_none() {
            return Err(ApiError::BadRequest(
                "扫码登录票据已被使用或已过期，请重新扫码".into(),
            ));
        }
    }

    let (cur_enabled, cur_rmin, cur_rmax, cur_dmin, cur_dmax): (bool, i64, i64, i64, i64) =
        match &state.pool {
            DbPool::Sqlite(p) => sqlx::query_as(
                "SELECT enabled, reply_delay_min_ms, reply_delay_max_ms, delivery_delay_min_ms, delivery_delay_max_ms \
                 FROM accounts WHERE id = ?",
            )
            .bind(id)
            .fetch_optional(p)
            .await?
            .ok_or_else(|| ApiError::NotFound(format!("账号 {id} 不存在")))?,
            DbPool::Postgres(p) => sqlx::query_as(
                "SELECT enabled, reply_delay_min_ms, reply_delay_max_ms, delivery_delay_min_ms, delivery_delay_max_ms \
                 FROM accounts WHERE id = $1",
            )
            .bind(id)
            .fetch_optional(p)
            .await?
            .ok_or_else(|| ApiError::NotFound(format!("账号 {id} 不存在")))?,
        };

    let (reply_min, reply_max) = if req.reply_delay_min_ms.is_some() || req.reply_delay_max_ms.is_some() {
        let mut a = req.reply_delay_min_ms.unwrap_or(cur_rmin).max(0);
        let mut b = req.reply_delay_max_ms.unwrap_or(cur_rmax).max(0);
        if a > b {
            std::mem::swap(&mut a, &mut b);
        }
        (Some(a), Some(b))
    } else {
        (None, None)
    };
    let (delivery_min, delivery_max) =
        if req.delivery_delay_min_ms.is_some() || req.delivery_delay_max_ms.is_some() {
            let mut a = req.delivery_delay_min_ms.unwrap_or(cur_dmin).max(0);
            let mut b = req.delivery_delay_max_ms.unwrap_or(cur_dmax).max(0);
            if a > b {
                std::mem::swap(&mut a, &mut b);
            }
            (Some(a), Some(b))
        } else {
            (None, None)
        };

    let validated_rate_content = match req.auto_rate_content.as_deref() {
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return Err(ApiError::BadRequest("自动好评文案不能为空".into()));
            }
            Some(trimmed.chars().take(500).collect::<String>())
        }
        None => None,
    };
    let validated_flower_trigger = match req.auto_red_flower_trigger.as_deref() {
        Some(raw) => Some(normalize_red_flower_trigger(raw)?),
        None => None,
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
                 auto_rate_enabled = COALESCE(?, auto_rate_enabled), \
                 auto_rate_delay_secs = COALESCE(?, auto_rate_delay_secs), \
                 auto_rate_content = COALESCE(?, auto_rate_content), \
                 auto_red_flower_enabled = COALESCE(?, auto_red_flower_enabled), \
                 auto_red_flower_delay_secs = COALESCE(?, auto_red_flower_delay_secs), \
                 auto_red_flower_trigger = COALESCE(?, auto_red_flower_trigger), \
                 reply_delay_min_ms = COALESCE(?, reply_delay_min_ms), \
                 reply_delay_max_ms = COALESCE(?, reply_delay_max_ms), \
                 delivery_delay_min_ms = COALESCE(?, delivery_delay_min_ms), \
                 delivery_delay_max_ms = COALESCE(?, delivery_delay_max_ms), \
                 rate_limit_per_min = COALESCE(?, rate_limit_per_min), \
                 manual_takeover_minutes = COALESCE(?, manual_takeover_minutes), \
                 updated_at = ? WHERE id = ?",
            )
            .bind(validated_name.as_deref())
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
            .bind(req.auto_rate_enabled)
            .bind(req.auto_rate_delay_secs.map(|v| v.clamp(0, 3600)))
            .bind(validated_rate_content.as_deref())
            .bind(req.auto_red_flower_enabled)
            .bind(req.auto_red_flower_delay_secs.map(|v| v.clamp(0, 3600)))
            .bind(validated_flower_trigger)
            .bind(reply_min)
            .bind(reply_max)
            .bind(delivery_min)
            .bind(delivery_max)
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
                 auto_rate_enabled = COALESCE($14, auto_rate_enabled), \
                 auto_rate_delay_secs = COALESCE($15, auto_rate_delay_secs), \
                 auto_rate_content = COALESCE($16, auto_rate_content), \
                 auto_red_flower_enabled = COALESCE($17, auto_red_flower_enabled), \
                 auto_red_flower_delay_secs = COALESCE($18, auto_red_flower_delay_secs), \
                 auto_red_flower_trigger = COALESCE($19, auto_red_flower_trigger), \
                 reply_delay_min_ms = COALESCE($20, reply_delay_min_ms), \
                 reply_delay_max_ms = COALESCE($21, reply_delay_max_ms), \
                 delivery_delay_min_ms = COALESCE($22, delivery_delay_min_ms), \
                 delivery_delay_max_ms = COALESCE($23, delivery_delay_max_ms), \
                 rate_limit_per_min = COALESCE($24, rate_limit_per_min), \
                 manual_takeover_minutes = COALESCE($25, manual_takeover_minutes), \
                 updated_at = $26 WHERE id = $27",
            )
            .bind(validated_name.as_deref())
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
            .bind(req.auto_rate_enabled)
            .bind(req.auto_rate_delay_secs.map(|v| v.clamp(0, 3600)))
            .bind(validated_rate_content.as_deref())
            .bind(req.auto_red_flower_enabled)
            .bind(req.auto_red_flower_delay_secs.map(|v| v.clamp(0, 3600)))
            .bind(validated_flower_trigger)
            .bind(reply_min)
            .bind(reply_max)
            .bind(delivery_min)
            .bind(delivery_max)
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
    if req.auto_start == Some(true) && req.enabled.unwrap_or(cur_enabled) {
        let already_online = state
            .supervisor
            .snapshot(AccountId(id))
            .is_some_and(|s| s.status == xh_domain::account::AccountStatus::Online);
        if !already_online {
            state.supervisor.start_account(AccountId(id)).await?;
        }
    }
    fetch_account_view(&state, id).await.map(Json)
}

pub async fn delete_account(
    State(state): State<AppState>,
    Extension(user): Extension<AuthUser>,
    Path(id): Path<i64>,
) -> Result<Json<Value>, ApiError> {
    ensure_account_access(&state.pool, &user, id).await?;
    // 先检查关联订单流水，存在关联时直接拒绝而不误杀在线 Actor
    let order_cnt: i64 = match &state.pool {
        DbPool::Sqlite(p) => {
            sqlx::query_scalar("SELECT COUNT(*) FROM delivery_records WHERE account_id = ?")
                .bind(id)
                .fetch_one(p)
                .await?
        }
        DbPool::Postgres(p) => {
            sqlx::query_scalar("SELECT COUNT(*) FROM delivery_records WHERE account_id = $1")
                .bind(id)
                .fetch_one(p)
                .await?
        }
    };
    if order_cnt > 0 {
        return Err(ApiError::Conflict(
            "该账号存在关联订单发货流水，禁止直接删除以保护审计记录（可改为禁用）".into(),
        ));
    }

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
    Extension(user): Extension<AuthUser>,
    Path(id): Path<i64>,
) -> Result<Json<Value>, ApiError> {
    ensure_account_access(&state.pool, &user, id).await?;
    let enabled: bool = match &state.pool {
        DbPool::Sqlite(p) => sqlx::query_scalar("SELECT enabled FROM accounts WHERE id = ?")
            .bind(id)
            .fetch_one(p)
            .await?,
        DbPool::Postgres(p) => sqlx::query_scalar("SELECT enabled FROM accounts WHERE id = $1")
            .bind(id)
            .fetch_one(p)
            .await?,
    };
    if !enabled {
        return Err(ApiError::BadRequest(
            "该账号当前处于禁用状态，请先在编辑中启用后再启动".into(),
        ));
    }
    state.supervisor.start_account(AccountId(id)).await?;
    Ok(Json(json!({ "id": id, "action": "started" })))
}

#[derive(Deserialize, Default)]
pub struct PauseRequest {
    pub reason: Option<String>,
}

pub async fn pause_account(
    State(state): State<AppState>,
    Extension(user): Extension<AuthUser>,
    Path(id): Path<i64>,
    body: Option<Json<PauseRequest>>,
) -> Result<Json<Value>, ApiError> {
    ensure_account_access(&state.pool, &user, id).await?;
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
    Extension(user): Extension<AuthUser>,
    Path(id): Path<i64>,
    Json(req): Json<SendManualMessageRequest>,
) -> Result<Json<Value>, ApiError> {
    ensure_account_access(&state.pool, &user, id).await?;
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
    Extension(user): Extension<AuthUser>,
    Path(id): Path<i64>,
) -> Result<Json<Value>, ApiError> {
    ensure_account_access(&state.pool, &user, id).await?;
    check_qr_rate_limit(&state, user.id).await?;
    let proxy = load_account_proxy(&state, id).await?;
    validate_proxy_ssrf(&proxy).await?;
    let challenge = state
        .session_refresher
        .start_qr_login(AccountId(id), &proxy)
        .await?;
    state
        .qr_session_owners
        .insert(
            challenge.session_token.clone(),
            QrSessionOwner {
                owner_user_id: user.id,
                account_id: Some(id),
            },
        )
        .await;
    Ok(Json(serde_json::to_value(challenge).unwrap_or_default()))
}

pub async fn poll_qr_login(
    State(state): State<AppState>,
    Extension(user): Extension<AuthUser>,
    Path((id, token)): Path<(i64, String)>,
) -> Result<Json<Value>, ApiError> {
    ensure_account_access(&state.pool, &user, id).await?;
    // Fail-Closed：校验扫码会话归属人以及绑定的目标账号 ID
    let Some(owner) = state.qr_session_owners.get(&token).await else {
        return Ok(Json(json!({ "status": "expired" })));
    };
    if owner.owner_user_id != user.id && !user.is_admin() {
        return Err(ApiError::Forbidden("无权轮询他人的扫码会话".into()));
    }
    if owner.account_id != Some(id) {
        return Err(ApiError::Forbidden("该扫码会话未绑定当前账号".into()));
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
            let (norm, uid_from_cookie) = validate_and_normalize_cookie(outcome.cookie.expose())?;
            let enc = state
                .crypto
                .encrypt_str(norm.expose(), aad::ACCOUNT_COOKIE)?;
            let now = now_ms();
            let uid_owned = outcome
                .xianyu_user_id
                .map(|u| u.into_inner())
                .or_else(|| uid_from_cookie.map(|u| u.into_inner()));
            let uid = uid_owned.as_deref();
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
    pub account_name: Option<String>,
    pub item_id: String,
    pub title: String,
    pub price_cents: Option<i64>,
    pub description: Option<String>,
    pub image_url: Option<String>,
    pub quantity: Option<i64>,
    pub status: String,
    pub skus: Vec<ItemSkuInfo>,
    pub detail_url: String,
    pub knowledge: Option<String>,
    pub ai_enabled: Option<bool>,
    pub auto_reply_enabled: bool,
    pub auto_delivery_enabled: bool,
    pub require_confirmation: bool,
    pub confirmation_prompt: Option<String>,
    pub confirmation_keywords: Vec<String>,
    pub auto_polish: bool,
    pub binding_count: i64,
    pub updated_at: i64,
}

const ITEM_SELECT: &str = "SELECT i.id, i.account_id, a.name AS account_name, i.item_id, i.title, \
    i.price_cents, i.description, i.image_url, i.quantity, i.status, i.skus_json, i.knowledge, \
    i.ai_enabled, i.auto_reply_enabled, i.auto_delivery_enabled, i.require_confirmation, \
    i.confirmation_prompt, i.confirmation_keywords, i.auto_polish, i.updated_at, \
    (SELECT COUNT(*) FROM delivery_bindings b WHERE b.account_id = i.account_id AND b.item_id = i.item_id AND b.enabled = TRUE) AS binding_count \
    FROM items i JOIN accounts a ON a.id = i.account_id";

macro_rules! map_item_row {
    ($r:expr) => {{
        let item_id: String = $r.try_get("item_id")?;
        let kw_raw: String = $r.try_get("confirmation_keywords")?;
        let kws: Vec<String> = serde_json::from_str(&kw_raw).unwrap_or_default();
        let skus_raw: String = $r.try_get("skus_json")?;
        let skus: Vec<ItemSkuInfo> = serde_json::from_str(&skus_raw).unwrap_or_default();
        Ok::<ItemView, ApiError>(ItemView {
            id: $r.try_get("id")?,
            account_id: $r.try_get("account_id")?,
            account_name: $r.try_get("account_name")?,
            detail_url: format!("https://www.goofish.com/item?id={item_id}"),
            item_id,
            title: $r.try_get("title")?,
            price_cents: $r.try_get("price_cents")?,
            description: $r.try_get("description")?,
            image_url: $r.try_get("image_url")?,
            quantity: $r.try_get("quantity")?,
            status: $r.try_get("status")?,
            skus,
            knowledge: $r.try_get("knowledge")?,
            ai_enabled: $r.try_get("ai_enabled")?,
            auto_reply_enabled: $r.try_get("auto_reply_enabled")?,
            auto_delivery_enabled: $r.try_get("auto_delivery_enabled")?,
            require_confirmation: $r.try_get("require_confirmation")?,
            confirmation_prompt: $r.try_get("confirmation_prompt")?,
            confirmation_keywords: kws,
            auto_polish: $r.try_get("auto_polish")?,
            binding_count: $r.try_get("binding_count")?,
            updated_at: $r.try_get("updated_at")?,
        })
    }};
}

#[derive(Deserialize, Default)]
pub struct ListItemsQuery {
    pub account_id: Option<i64>,
    pub q: Option<String>,
}

pub async fn list_all_items(
    State(state): State<AppState>,
    Extension(user): Extension<AuthUser>,
    Query(query): Query<ListItemsQuery>,
) -> Result<Json<Vec<ItemView>>, ApiError> {
    if let Some(aid) = query.account_id {
        ensure_account_access(&state.pool, &user, aid).await?;
    }
    let keyword = query
        .q
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.to_ascii_lowercase());

    let mut items = match &state.pool {
        DbPool::Sqlite(p) => {
            if let Some(aid) = query.account_id {
                let sql = format!("{ITEM_SELECT} WHERE i.account_id = ? ORDER BY i.updated_at DESC");
                sqlx::query(&sql)
                    .bind(aid)
                    .fetch_all(p)
                    .await?
                    .into_iter()
                    .map(|r| map_item_row!(r))
                    .collect::<Result<Vec<_>, _>>()?
            } else if user.is_admin() {
                let sql = format!("{ITEM_SELECT} ORDER BY i.updated_at DESC");
                sqlx::query(&sql)
                    .fetch_all(p)
                    .await?
                    .into_iter()
                    .map(|r| map_item_row!(r))
                    .collect::<Result<Vec<_>, _>>()?
            } else {
                let sql = format!("{ITEM_SELECT} WHERE a.owner_user_id = ? ORDER BY i.updated_at DESC");
                sqlx::query(&sql)
                    .bind(user.id)
                    .fetch_all(p)
                    .await?
                    .into_iter()
                    .map(|r| map_item_row!(r))
                    .collect::<Result<Vec<_>, _>>()?
            }
        }
        DbPool::Postgres(p) => {
            if let Some(aid) = query.account_id {
                let sql = format!("{ITEM_SELECT} WHERE i.account_id = $1 ORDER BY i.updated_at DESC");
                sqlx::query(&sql)
                    .bind(aid)
                    .fetch_all(p)
                    .await?
                    .into_iter()
                    .map(|r| map_item_row!(r))
                    .collect::<Result<Vec<_>, _>>()?
            } else if user.is_admin() {
                let sql = format!("{ITEM_SELECT} ORDER BY i.updated_at DESC");
                sqlx::query(&sql)
                    .fetch_all(p)
                    .await?
                    .into_iter()
                    .map(|r| map_item_row!(r))
                    .collect::<Result<Vec<_>, _>>()?
            } else {
                let sql = format!("{ITEM_SELECT} WHERE a.owner_user_id = $1 ORDER BY i.updated_at DESC");
                sqlx::query(&sql)
                    .bind(user.id)
                    .fetch_all(p)
                    .await?
                    .into_iter()
                    .map(|r| map_item_row!(r))
                    .collect::<Result<Vec<_>, _>>()?
            }
        }
    };

    if let Some(kw) = keyword {
        items.retain(|it| {
            it.item_id.to_ascii_lowercase().contains(&kw)
                || it.title.to_ascii_lowercase().contains(&kw)
                || it.skus.iter().any(|s| {
                    s.sku_id.to_ascii_lowercase().contains(&kw)
                        || s.spec_text.to_ascii_lowercase().contains(&kw)
                })
        });
    }

    Ok(Json(items))
}

pub async fn list_account_items(
    State(state): State<AppState>,
    Extension(user): Extension<AuthUser>,
    Path(account_id): Path<i64>,
) -> Result<Json<Vec<ItemView>>, ApiError> {
    ensure_account_access(&state.pool, &user, account_id).await?;
    let out = match &state.pool {
        DbPool::Sqlite(p) => {
            let sql = format!("{ITEM_SELECT} WHERE i.account_id = ? ORDER BY i.updated_at DESC");
            sqlx::query(&sql)
                .bind(account_id)
                .fetch_all(p)
                .await?
                .into_iter()
                .map(|r| map_item_row!(r))
                .collect::<Result<Vec<_>, _>>()?
        }
        DbPool::Postgres(p) => {
            let sql = format!("{ITEM_SELECT} WHERE i.account_id = $1 ORDER BY i.updated_at DESC");
            sqlx::query(&sql)
                .bind(account_id)
                .fetch_all(p)
                .await?
                .into_iter()
                .map(|r| map_item_row!(r))
                .collect::<Result<Vec<_>, _>>()?
        }
    };
    Ok(Json(out))
}

#[derive(Deserialize, Default)]
pub struct SyncItemsRequest {
    pub max_pages: Option<u32>,
    pub page_size: Option<u32>,
    /// 是否同时逐件调用 pc.detail 拉取所有 SKU ID 与商品详情（默认 false；开启后最多补抓 30 件）。
    pub fetch_details: Option<bool>,
}

/// 一键从闲鱼拉取该账号在售商品并同步入库（保留已有 AI 知识与防刷配置）。
pub async fn sync_account_items(
    State(state): State<AppState>,
    Extension(user): Extension<AuthUser>,
    Path(account_id): Path<i64>,
    body: Option<Json<SyncItemsRequest>>,
) -> Result<Json<Value>, ApiError> {
    ensure_account_access(&state.pool, &user, account_id).await?;
    let req = body.map(|b| b.0).unwrap_or_default();
    let max_pages = req.max_pages.unwrap_or(3).clamp(1, 10);
    let page_size = req.page_size.unwrap_or(20).clamp(1, 50);
    let fetch_details = req.fetch_details.unwrap_or(false);

    let mut source = String::new();
    let mut fetched_count = 0usize;
    let mut synced_ids: Vec<String> = Vec::new();
    let mut last_has_more = false;

    for page in 1..=max_pages {
        let res = state
            .supervisor
            .list_remote_items(AccountId(account_id), page, page_size)
            .await?;
        if source.is_empty() {
            source = res.source.clone();
        }
        let authoritative_skus = res.source == "seller";
        let count = res.items.len();
        fetched_count += count;

        for item in &res.items {
            let id_str = item.item_id.as_str().to_owned();
            if synced_ids.iter().any(|x| x == &id_str) {
                continue;
            }
            let skus_json = serde_json::to_string(&item.skus).unwrap_or_else(|_| "[]".into());
            upsert_remote_item_metadata(
                &state.pool,
                account_id,
                &id_str,
                &item.title,
                item.price_cents,
                None,
                item.image_url.as_deref(),
                item.quantity,
                &item.status,
                &skus_json,
                None,
                authoritative_skus,
            )
            .await?;
            synced_ids.push(id_str);
        }

        last_has_more = res.has_more;
        if !res.has_more || count == 0 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
    }

    // 若已拉取完全部在售页，将本地仍标为在售但远端已下架/售出的历史商品同步为 off_shelf
    if !last_has_more && !synced_ids.is_empty() {
        let now = now_ms();
        match &state.pool {
            DbPool::Sqlite(p) => {
                let placeholders = vec!["?"; synced_ids.len()].join(",");
                let sql = format!(
                    "UPDATE items SET status = 'off_shelf', updated_at = ? \
                     WHERE account_id = ? AND status IN ('on_sale', '在卖', '出售中') \
                       AND item_id NOT IN ({placeholders})"
                );
                let mut q = sqlx::query(&sql).bind(now).bind(account_id);
                for id in &synced_ids {
                    q = q.bind(id);
                }
                let _ = q.execute(p).await;
            }
            DbPool::Postgres(p) => {
                let _ = sqlx::query(
                    "UPDATE items SET status = 'off_shelf', updated_at = $1 \
                     WHERE account_id = $2 AND status IN ('on_sale', '在卖', '出售中') \
                       AND NOT (item_id = ANY($3))",
                )
                .bind(now)
                .bind(account_id)
                .bind(&synced_ids)
                .execute(p)
                .await;
            }
        }
    }

    let mut detail_fetched_count = 0usize;
    let mut detail_failed_count = 0usize;
    if fetch_details {
        for item_id in synced_ids.iter().take(30) {
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
            match state
                .supervisor
                .fetch_remote_item_detail(AccountId(account_id), &ItemId::new(item_id))
                .await
            {
                Ok(detail) => {
                    persist_remote_item_detail(&state.pool, account_id, &detail).await?;
                    detail_fetched_count += 1;
                }
                Err(err) => {
                    tracing::warn!(
                        account_id,
                        item_id = %item_id,
                        error = %err,
                        "failed fetching item detail during sync"
                    );
                    detail_failed_count += 1;
                }
            }
        }
    }

    let items = list_account_items_vec(&state.pool, account_id).await?;
    Ok(Json(json!({
        "account_id": account_id,
        "source": source,
        "fetched_count": fetched_count,
        "synced_count": synced_ids.len(),
        "detail_fetched_count": detail_fetched_count,
        "detail_failed_count": detail_failed_count,
        "items": items,
    })))
}

#[derive(Deserialize, Default)]
pub struct ItemDetailQuery {
    /// true（默认）实时调用闲鱼 `mtop.taobao.idle.pc.detail` 刷新并入库；false 优先读取本地缓存。
    pub refresh: Option<bool>,
}

/// 获取单个闲鱼商品完整详情与全部 SKU ID/规格明细（优先复用已同步的本地商品/SKU，实时刷新优先走鱼小铺卖家后台接口并内置优雅降级）。
pub async fn get_item_detail(
    State(state): State<AppState>,
    Extension(user): Extension<AuthUser>,
    Path((account_id, raw_item_id)): Path<(i64, String)>,
    Query(query): Query<ItemDetailQuery>,
) -> Result<Json<Value>, ApiError> {
    ensure_account_access(&state.pool, &user, account_id).await?;
    let item_id = normalize_goofish_item_id(&raw_item_id)?;
    let force_refresh = query.refresh.unwrap_or(true);

    let mut cached = false;
    let mut warning: Option<String> = None;

    let local_before = fetch_single_item_view(&state.pool, account_id, &item_id).await?;
    let cached_detail = load_cached_item_detail(&state.pool, account_id, &item_id)
        .await?
        .and_then(|raw| serde_json::from_str::<RemoteItemDetail>(&raw).ok());

    let remote: RemoteItemDetail = if !force_refresh {
        if let Some(d) = cached_detail {
            cached = true;
            d
        } else if let Some(ref lv) = local_before {
            // 已通过商品列表同步到完整 SKU 时，直接基于本地入库记录渲染详情，0 额外请求、零风控
            cached = true;
            build_detail_from_local_item(lv)
        } else {
            let live = state
                .supervisor
                .fetch_remote_item_detail(AccountId(account_id), &ItemId::new(&item_id))
                .await?;
            persist_remote_item_detail(&state.pool, account_id, &live).await?;
            live
        }
    } else {
        match state
            .supervisor
            .fetch_remote_item_detail(AccountId(account_id), &ItemId::new(&item_id))
            .await
        {
            Ok(live) => {
                persist_remote_item_detail(&state.pool, account_id, &live).await?;
                live
            }
            Err(err) => {
                // 实时接口被风控或超时时，若本地已有同步商品与 SKU 数据则优雅降级返回，绝不阻塞查看 SKU ID 与绑卡
                let fallback = cached_detail.or_else(|| local_before.as_ref().map(build_detail_from_local_item));
                if let Some(fb) = fallback {
                    cached = true;
                    warning = Some(format!(
                        "实时刷新未通过（{}），已自动展示本地同步的商品与全部 SKU 数据",
                        ApiError::from(err)
                    ));
                    fb
                } else {
                    return Err(err.into());
                }
            }
        }
    };

    let local = fetch_single_item_view(&state.pool, account_id, &item_id).await?;
    let bindings = fetch_item_bindings(&state.pool, account_id, &item_id).await?;

    Ok(Json(json!({
        "cached": cached,
        "warning": warning,
        "remote": remote,
        "local": local,
        "bindings": bindings,
    })))
}

fn build_detail_from_local_item(it: &ItemView) -> RemoteItemDetail {
    let valid_prices: Vec<i64> = it
        .skus
        .iter()
        .filter_map(|s| s.price_cents)
        .filter(|&p| p > 0)
        .collect();
    let price_cents = it.price_cents.or_else(|| valid_prices.iter().copied().min());
    let price_text = if !valid_prices.is_empty() {
        let lo = *valid_prices.iter().min().unwrap();
        let hi = *valid_prices.iter().max().unwrap();
        if lo == hi {
            Some(format!("¥{:.2}", lo as f64 / 100.0))
        } else {
            Some(format!("¥{:.2} ~ ¥{:.2}", lo as f64 / 100.0, hi as f64 / 100.0))
        }
    } else {
        price_cents.map(|c| format!("¥{:.2}", c as f64 / 100.0))
    };

    RemoteItemDetail {
        item_id: ItemId::new(it.item_id.clone()),
        title: it.title.clone(),
        description: it.description.clone(),
        price_cents,
        original_price_cents: None,
        price_text,
        quantity: it.quantity,
        status: it.status.clone(),
        category_id: None,
        image_urls: it.image_url.clone().into_iter().collect(),
        browse_count: None,
        want_count: None,
        seller_id: None,
        seller_nick: None,
        detail_url: it.detail_url.clone(),
        skus: it.skus.clone(),
    }
}

/// 一键擦亮指定闲鱼商品。
pub async fn polish_account_item(
    State(state): State<AppState>,
    Extension(user): Extension<AuthUser>,
    Path((account_id, raw_item_id)): Path<(i64, String)>,
) -> Result<Json<Value>, ApiError> {
    ensure_account_access(&state.pool, &user, account_id).await?;
    let item_id = normalize_goofish_item_id(&raw_item_id)?;
    state
        .supervisor
        .polish_item(AccountId(account_id), ItemId::new(&item_id))
        .await?;
    let now = now_ms();
    match &state.pool {
        DbPool::Sqlite(p) => {
            let _ = sqlx::query(
                "UPDATE items SET last_polished_at = ?, updated_at = ? WHERE account_id = ? AND item_id = ?",
            )
            .bind(now)
            .bind(now)
            .bind(account_id)
            .bind(&item_id)
            .execute(p)
            .await;
        }
        DbPool::Postgres(p) => {
            let _ = sqlx::query(
                "UPDATE items SET last_polished_at = $1, updated_at = $2 WHERE account_id = $3 AND item_id = $4",
            )
            .bind(now)
            .bind(now)
            .bind(account_id)
            .bind(&item_id)
            .execute(p)
            .await;
        }
    }
    Ok(Json(json!({
        "account_id": account_id,
        "item_id": item_id,
        "polished": true,
        "polished_at": now,
    })))
}

/// 若输入为闲鱼商品链接（含 `?id=...` 或 `?itemId=...`），自动提取商品 ID；空白字符串返回 `None`。
pub(crate) fn extract_item_id_if_url(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.contains("://") {
        if let Some((_, q)) = trimmed.split_once('?') {
            let q = q.split('#').next().unwrap_or(q);
            for seg in q.split('&') {
                if let Some((k, v)) = seg.split_once('=') {
                    if (k == "id" || k == "itemId") && !v.trim().is_empty() {
                        return Some(v.trim().to_owned());
                    }
                }
            }
        }
    }
    Some(trimmed.to_owned())
}

fn normalize_goofish_item_id(raw: &str) -> Result<String, ApiError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ApiError::BadRequest("商品 ID 不能为空".into()));
    }
    // 支持直接粘贴闲鱼商品链接（如 https://www.goofish.com/item?id=888001）
    if let Some((_, q)) = trimmed.split_once('?') {
        let q = q.split('#').next().unwrap_or(q);
        for seg in q.split('&') {
            if let Some((k, v)) = seg.split_once('=') {
                if (k == "id" || k == "itemId") && !v.trim().is_empty() {
                    let cand = v.trim();
                    if cand.len() <= 64 && cand.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-') {
                        return Ok(cand.to_owned());
                    }
                }
            }
        }
    }
    if trimmed.len() > 64
        || !trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        return Err(ApiError::BadRequest("无效的商品 ID 格式（请输入纯商品 ID 或闲鱼商品链接）".into()));
    }
    Ok(trimmed.to_owned())
}

/// 写入或更新远端同步的商品元数据。
///
/// - `replace_skus = true`（鱼小铺卖家列表或单商品详情接口）：无条件覆盖 `skus_json`（包括清空为 `'[]'`），
///   并在未传入新 `detail_json` 时清空旧 `detail_json` 缓存，彻底杜绝改动/删光 SKU 后仍展示旧缓存。
/// - `replace_skus = false`（个人版列表接口不含 SKU）：保留既有 `skus_json` 与 `detail_json`。
#[allow(clippy::too_many_arguments)]
async fn upsert_remote_item_metadata(
    pool: &DbPool,
    account_id: i64,
    item_id: &str,
    title: &str,
    price_cents: Option<i64>,
    description: Option<&str>,
    image_url: Option<&str>,
    quantity: Option<i64>,
    status: &str,
    skus_json: &str,
    detail_json: Option<&str>,
    replace_skus: bool,
) -> Result<(), ApiError> {
    let now = now_ms();
    match pool {
        DbPool::Sqlite(p) => {
            sqlx::query(
                "INSERT INTO items \
                 (account_id, item_id, title, price_cents, description, image_url, quantity, status, skus_json, detail_json, created_at, updated_at) \
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) \
                 ON CONFLICT(account_id, item_id) DO UPDATE SET \
                  title = CASE WHEN excluded.title != '' THEN excluded.title ELSE items.title END, \
                  price_cents = COALESCE(excluded.price_cents, items.price_cents), \
                  description = COALESCE(excluded.description, items.description), \
                  image_url = COALESCE(excluded.image_url, items.image_url), \
                  quantity = COALESCE(excluded.quantity, items.quantity), \
                  status = excluded.status, \
                  skus_json = CASE WHEN ? OR excluded.skus_json != '[]' THEN excluded.skus_json ELSE items.skus_json END, \
                  detail_json = CASE WHEN excluded.detail_json IS NOT NULL THEN excluded.detail_json WHEN ? THEN NULL ELSE items.detail_json END, \
                  updated_at = excluded.updated_at",
            )
            .bind(account_id)
            .bind(item_id)
            .bind(title)
            .bind(price_cents)
            .bind(description)
            .bind(image_url)
            .bind(quantity)
            .bind(status)
            .bind(skus_json)
            .bind(detail_json)
            .bind(now)
            .bind(now)
            .bind(replace_skus)
            .bind(replace_skus)
            .execute(p)
            .await?;
        }
        DbPool::Postgres(p) => {
            sqlx::query(
                "INSERT INTO items \
                 (account_id, item_id, title, price_cents, description, image_url, quantity, status, skus_json, detail_json, created_at, updated_at) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12) \
                 ON CONFLICT(account_id, item_id) DO UPDATE SET \
                  title = CASE WHEN EXCLUDED.title != '' THEN EXCLUDED.title ELSE items.title END, \
                  price_cents = COALESCE(EXCLUDED.price_cents, items.price_cents), \
                  description = COALESCE(EXCLUDED.description, items.description), \
                  image_url = COALESCE(EXCLUDED.image_url, items.image_url), \
                  quantity = COALESCE(EXCLUDED.quantity, items.quantity), \
                  status = EXCLUDED.status, \
                  skus_json = CASE WHEN $13 OR EXCLUDED.skus_json != '[]' THEN EXCLUDED.skus_json ELSE items.skus_json END, \
                  detail_json = CASE WHEN EXCLUDED.detail_json IS NOT NULL THEN EXCLUDED.detail_json WHEN $14 THEN NULL ELSE items.detail_json END, \
                  updated_at = EXCLUDED.updated_at",
            )
            .bind(account_id)
            .bind(item_id)
            .bind(title)
            .bind(price_cents)
            .bind(description)
            .bind(image_url)
            .bind(quantity)
            .bind(status)
            .bind(skus_json)
            .bind(detail_json)
            .bind(now)
            .bind(now)
            .bind(replace_skus)
            .bind(replace_skus)
            .execute(p)
            .await?;
        }
    }
    Ok(())
}

async fn persist_remote_item_detail(
    pool: &DbPool,
    account_id: i64,
    detail: &RemoteItemDetail,
) -> Result<(), ApiError> {
    let skus_json = serde_json::to_string(&detail.skus).unwrap_or_else(|_| "[]".into());
    let detail_json = serde_json::to_string(detail).ok();
    let image_url = detail.image_urls.first().map(String::as_str);
    upsert_remote_item_metadata(
        pool,
        account_id,
        detail.item_id.as_str(),
        &detail.title,
        detail.price_cents,
        detail.description.as_deref(),
        image_url,
        detail.quantity,
        &detail.status,
        &skus_json,
        detail_json.as_deref(),
        true,
    )
    .await
}

async fn load_cached_item_detail(
    pool: &DbPool,
    account_id: i64,
    item_id: &str,
) -> Result<Option<String>, ApiError> {
    let raw: Option<Option<String>> = match pool {
        DbPool::Sqlite(p) => {
            sqlx::query_scalar(
                "SELECT detail_json FROM items WHERE account_id = ? AND item_id = ?",
            )
            .bind(account_id)
            .bind(item_id)
            .fetch_optional(p)
            .await?
        }
        DbPool::Postgres(p) => {
            sqlx::query_scalar(
                "SELECT detail_json FROM items WHERE account_id = $1 AND item_id = $2",
            )
            .bind(account_id)
            .bind(item_id)
            .fetch_optional(p)
            .await?
        }
    };
    Ok(raw.flatten().filter(|s| !s.trim().is_empty()))
}

async fn list_account_items_vec(pool: &DbPool, account_id: i64) -> Result<Vec<ItemView>, ApiError> {
    match pool {
        DbPool::Sqlite(p) => {
            let sql = format!("{ITEM_SELECT} WHERE i.account_id = ? ORDER BY i.updated_at DESC");
            sqlx::query(&sql)
                .bind(account_id)
                .fetch_all(p)
                .await?
                .into_iter()
                .map(|r| map_item_row!(r))
                .collect::<Result<Vec<_>, _>>()
        }
        DbPool::Postgres(p) => {
            let sql = format!("{ITEM_SELECT} WHERE i.account_id = $1 ORDER BY i.updated_at DESC");
            sqlx::query(&sql)
                .bind(account_id)
                .fetch_all(p)
                .await?
                .into_iter()
                .map(|r| map_item_row!(r))
                .collect::<Result<Vec<_>, _>>()
        }
    }
}

async fn fetch_single_item_view(
    pool: &DbPool,
    account_id: i64,
    item_id: &str,
) -> Result<Option<ItemView>, ApiError> {
    match pool {
        DbPool::Sqlite(p) => {
            let sql = format!("{ITEM_SELECT} WHERE i.account_id = ? AND i.item_id = ?");
            let row = sqlx::query(&sql)
                .bind(account_id)
                .bind(item_id)
                .fetch_optional(p)
                .await?;
            row.map(|r| map_item_row!(r)).transpose()
        }
        DbPool::Postgres(p) => {
            let sql = format!("{ITEM_SELECT} WHERE i.account_id = $1 AND i.item_id = $2");
            let row = sqlx::query(&sql)
                .bind(account_id)
                .bind(item_id)
                .fetch_optional(p)
                .await?;
            row.map(|r| map_item_row!(r)).transpose()
        }
    }
}

async fn fetch_item_bindings(
    pool: &DbPool,
    account_id: i64,
    item_id: &str,
) -> Result<Vec<Value>, ApiError> {
    macro_rules! map_b {
        ($r:expr) => {{
            Ok::<Value, ApiError>(json!({
                "id": $r.try_get::<i64, _>("id")?,
                "sku_key": $r.try_get::<String, _>("sku_key")?,
                "source_type": $r.try_get::<String, _>("source_type")?,
                "card_group_id": $r.try_get::<Option<i64>, _>("card_group_id")?,
                "keys_per_unit": $r.try_get::<i64, _>("keys_per_unit")?,
                "enabled": $r.try_get::<bool, _>("enabled")?,
            }))
        }};
    }
    match pool {
        DbPool::Sqlite(p) => sqlx::query(
            "SELECT id, sku_key, source_type, card_group_id, keys_per_unit, enabled \
             FROM delivery_bindings WHERE account_id = ? AND item_id = ? ORDER BY id ASC",
        )
        .bind(account_id)
        .bind(item_id)
        .fetch_all(p)
        .await?
        .into_iter()
        .map(|r| map_b!(r))
        .collect(),
        DbPool::Postgres(p) => sqlx::query(
            "SELECT id, sku_key, source_type, card_group_id, keys_per_unit, enabled \
             FROM delivery_bindings WHERE account_id = $1 AND item_id = $2 ORDER BY id ASC",
        )
        .bind(account_id)
        .bind(item_id)
        .fetch_all(p)
        .await?
        .into_iter()
        .map(|r| map_b!(r))
        .collect(),
    }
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
    Extension(user): Extension<AuthUser>,
    Path((account_id, raw_item_id)): Path<(i64, String)>,
    Json(req): Json<UpsertItemRequest>,
) -> Result<Json<Value>, ApiError> {
    ensure_account_access(&state.pool, &user, account_id).await?;
    let item_id = normalize_goofish_item_id(&raw_item_id)?;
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
                  title = excluded.title, \
                  price_cents = COALESCE(excluded.price_cents, items.price_cents), \
                  description = COALESCE(excluded.description, items.description), \
                  knowledge = excluded.knowledge, \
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
                  title = EXCLUDED.title, \
                  price_cents = COALESCE(EXCLUDED.price_cents, items.price_cents), \
                  description = COALESCE(EXCLUDED.description, items.description), \
                  knowledge = EXCLUDED.knowledge, \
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

fn deserialize_double_option<'de, T, D>(de: D) -> Result<Option<Option<T>>, D::Error>
where
    T: Deserialize<'de>,
    D: serde::Deserializer<'de>,
{
    Deserialize::deserialize(de).map(Some)
}

#[derive(Deserialize)]
pub struct PatchItemRequest {
    pub auto_delivery_enabled: Option<bool>,
    pub auto_reply_enabled: Option<bool>,
    #[serde(default, deserialize_with = "deserialize_double_option")]
    pub ai_enabled: Option<Option<bool>>,
    pub require_confirmation: Option<bool>,
    pub auto_polish: Option<bool>,
}

/// 单商品轻量局部更新（单条原子 UPSERT，专用于快速切换每件商品的自动发货 / 自动回复 / AI / 擦亮开关，不覆盖其他字段）。
pub async fn patch_item(
    State(state): State<AppState>,
    Extension(user): Extension<AuthUser>,
    Path((account_id, raw_item_id)): Path<(i64, String)>,
    Json(req): Json<PatchItemRequest>,
) -> Result<Json<ItemView>, ApiError> {
    ensure_account_access(&state.pool, &user, account_id).await?;
    let item_id = normalize_goofish_item_id(&raw_item_id)?;
    let now = now_ms();
    let update_ai = req.ai_enabled.is_some();
    let ai_val = req.ai_enabled.flatten();

    match &state.pool {
        DbPool::Sqlite(p) => {
            sqlx::query(
                "INSERT INTO items \
                 (account_id, item_id, title, auto_delivery_enabled, auto_reply_enabled, ai_enabled, \
                  require_confirmation, auto_polish, created_at, updated_at) \
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?) \
                 ON CONFLICT(account_id, item_id) DO UPDATE SET \
                  auto_delivery_enabled = COALESCE(?, items.auto_delivery_enabled), \
                  auto_reply_enabled = COALESCE(?, items.auto_reply_enabled), \
                  ai_enabled = CASE WHEN ? THEN ? ELSE items.ai_enabled END, \
                  require_confirmation = COALESCE(?, items.require_confirmation), \
                  auto_polish = COALESCE(?, items.auto_polish), \
                  updated_at = excluded.updated_at",
            )
            .bind(account_id)
            .bind(&item_id)
            .bind(&item_id)
            .bind(req.auto_delivery_enabled.unwrap_or(true))
            .bind(req.auto_reply_enabled.unwrap_or(true))
            .bind(ai_val)
            .bind(req.require_confirmation.unwrap_or(false))
            .bind(req.auto_polish.unwrap_or(false))
            .bind(now)
            .bind(now)
            .bind(req.auto_delivery_enabled)
            .bind(req.auto_reply_enabled)
            .bind(update_ai)
            .bind(ai_val)
            .bind(req.require_confirmation)
            .bind(req.auto_polish)
            .execute(p)
            .await?;
        }
        DbPool::Postgres(p) => {
            sqlx::query(
                "INSERT INTO items \
                 (account_id, item_id, title, auto_delivery_enabled, auto_reply_enabled, ai_enabled, \
                  require_confirmation, auto_polish, created_at, updated_at) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10) \
                 ON CONFLICT(account_id, item_id) DO UPDATE SET \
                  auto_delivery_enabled = COALESCE($11, items.auto_delivery_enabled), \
                  auto_reply_enabled = COALESCE($12, items.auto_reply_enabled), \
                  ai_enabled = CASE WHEN $13 THEN $14 ELSE items.ai_enabled END, \
                  require_confirmation = COALESCE($15, items.require_confirmation), \
                  auto_polish = COALESCE($16, items.auto_polish), \
                  updated_at = EXCLUDED.updated_at",
            )
            .bind(account_id)
            .bind(&item_id)
            .bind(&item_id)
            .bind(req.auto_delivery_enabled.unwrap_or(true))
            .bind(req.auto_reply_enabled.unwrap_or(true))
            .bind(ai_val)
            .bind(req.require_confirmation.unwrap_or(false))
            .bind(req.auto_polish.unwrap_or(false))
            .bind(now)
            .bind(now)
            .bind(req.auto_delivery_enabled)
            .bind(req.auto_reply_enabled)
            .bind(update_ai)
            .bind(ai_val)
            .bind(req.require_confirmation)
            .bind(req.auto_polish)
            .execute(p)
            .await?;
        }
    }

    fetch_single_item_view(&state.pool, account_id, &item_id)
        .await?
        .map(Json)
        .ok_or_else(|| ApiError::NotFound(format!("商品 {item_id} 不存在")))
}

async fn fetch_account_view(state: &AppState, id: i64) -> Result<AccountView, ApiError> {
    match &state.pool {
        DbPool::Sqlite(p) => {
            let sql = format!("{ACCOUNT_SELECT} WHERE a.id = ?");
            let row = sqlx::query(&sql)
                .bind(id)
                .fetch_optional(p)
                .await?
                .ok_or_else(|| ApiError::NotFound(format!("账号 {id} 不存在")))?;
            map_account_row!(state, row)
        }
        DbPool::Postgres(p) => {
            let sql = format!("{ACCOUNT_SELECT} WHERE a.id = $1");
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

#[cfg(test)]
mod tests {
    use super::*;
    use xh_storage::DatabaseConfig;

    #[tokio::test]
    async fn upsert_remote_item_metadata_replaces_skus_when_authoritative() {
        let pool = DbPool::connect(&DatabaseConfig::sqlite_memory()).await.unwrap();
        let ts = now_ms();
        let acc_id: i64 = sqlx::query_scalar(
            "INSERT INTO accounts (name, enabled, created_at, updated_at) VALUES ('acc', 1, ?, ?) RETURNING id",
        )
        .bind(ts)
        .bind(ts)
        .fetch_one(pool.as_sqlite().unwrap())
        .await
        .unwrap();

        let old_skus = r#"[{"sku_id":"1","spec_text":"份数:1份","price_cents":1,"quantity":10,"properties":[]}]"#;
        upsert_remote_item_metadata(
            &pool,
            acc_id,
            "1110082267102",
            "教程",
            Some(1),
            None,
            None,
            Some(10),
            "on_sale",
            old_skus,
            Some(r#"{"skus":[]}"#),
            true,
        )
        .await
        .unwrap();

        // 非权威来源（个人版列表）返回 [] 时应保留既有 SKU 与详情缓存
        upsert_remote_item_metadata(
            &pool,
            acc_id,
            "1110082267102",
            "教程",
            Some(1),
            None,
            None,
            Some(10),
            "on_sale",
            "[]",
            None,
            false,
        )
        .await
        .unwrap();
        let kept = fetch_single_item_view(&pool, acc_id, "1110082267102")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(kept.skus.len(), 1);

        // 权威来源（鱼小铺列表/详情）返回 [] 时必须覆盖清空旧 SKU 并清除旧 detail_json 缓存
        upsert_remote_item_metadata(
            &pool,
            acc_id,
            "1110082267102",
            "教程",
            Some(1),
            None,
            None,
            Some(2996),
            "on_sale",
            "[]",
            None,
            true,
        )
        .await
        .unwrap();
        let cleared = fetch_single_item_view(&pool, acc_id, "1110082267102")
            .await
            .unwrap()
            .unwrap();
        assert!(cleared.skus.is_empty(), "authoritative empty SKU list must overwrite stale SKUs");
        assert!(
            load_cached_item_detail(&pool, acc_id, "1110082267102")
                .await
                .unwrap()
                .is_none(),
            "authoritative list sync without detail_json must clear stale detail cache"
        );
    }
}
