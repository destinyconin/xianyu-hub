//! 自动回复规则 CRUD、轻量 RAG 知识片段管理与单会话人工接管开关接口（含多用户归属隔离）。

use axum::extract::{Extension, Path, State};
use axum::Json;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sqlx::Row;
use xh_domain::ids::AccountId;
use xh_domain::reply::{MatchType, ReplyLayer};
use xh_domain::time::now_ms;
use xh_responder::{ConversationState, CreateRuleInput, KnowledgeSnippet, ReplyRule};
use xh_storage::DbPool;

use crate::api::auth::{
    ensure_account_access, ensure_knowledge_access, ensure_rule_access, AuthUser,
};
use crate::api::error::ApiError;
use crate::api::state::AppState;

const RULE_COLS: &str = "id, account_id, item_id, layer, match_type, pattern, reply_content, \
    reply_image_url, priority, enabled, hit_count, created_at, updated_at";

pub async fn list_rules(
    State(state): State<AppState>,
    Extension(user): Extension<AuthUser>,
) -> Result<Json<Vec<ReplyRule>>, ApiError> {
    macro_rules! map_r {
        ($r:expr) => {{
            let layer_s: String = $r.try_get("layer")?;
            let match_s: String = $r.try_get("match_type")?;
            Ok::<ReplyRule, ApiError>(ReplyRule {
                id: $r.try_get("id")?,
                account_id: $r.try_get("account_id")?,
                item_id: $r.try_get("item_id")?,
                layer: layer_s.parse::<ReplyLayer>()?,
                match_type: match_s.parse::<MatchType>()?,
                pattern: $r.try_get("pattern")?,
                reply_content: $r.try_get("reply_content")?,
                reply_image_url: $r.try_get("reply_image_url")?,
                priority: $r.try_get("priority")?,
                enabled: $r.try_get("enabled")?,
                hit_count: $r.try_get("hit_count")?,
                created_at: $r.try_get("created_at")?,
                updated_at: $r.try_get("updated_at")?,
            })
        }};
    }

    let out = match &state.pool {
        DbPool::Sqlite(p) => {
            if user.is_admin() {
                let sql = format!("SELECT {RULE_COLS} FROM reply_rules ORDER BY priority ASC, id ASC");
                sqlx::query(&sql)
                    .fetch_all(p)
                    .await?
                    .into_iter()
                    .map(|r| map_r!(r))
                    .collect::<Result<Vec<_>, _>>()?
            } else {
                let sql = format!(
                    "SELECT {RULE_COLS} FROM reply_rules WHERE owner_user_id = ? ORDER BY priority ASC, id ASC"
                );
                sqlx::query(&sql)
                    .bind(user.id)
                    .fetch_all(p)
                    .await?
                    .into_iter()
                    .map(|r| map_r!(r))
                    .collect::<Result<Vec<_>, _>>()?
            }
        }
        DbPool::Postgres(p) => {
            if user.is_admin() {
                let sql = format!("SELECT {RULE_COLS} FROM reply_rules ORDER BY priority ASC, id ASC");
                sqlx::query(&sql)
                    .fetch_all(p)
                    .await?
                    .into_iter()
                    .map(|r| map_r!(r))
                    .collect::<Result<Vec<_>, _>>()?
            } else {
                let sql = format!(
                    "SELECT {RULE_COLS} FROM reply_rules WHERE owner_user_id = $1 ORDER BY priority ASC, id ASC"
                );
                sqlx::query(&sql)
                    .bind(user.id)
                    .fetch_all(p)
                    .await?
                    .into_iter()
                    .map(|r| map_r!(r))
                    .collect::<Result<Vec<_>, _>>()?
            }
        }
    };
    Ok(Json(out))
}

#[derive(Deserialize)]
pub struct CreateRuleRequest {
    pub account_id: Option<i64>,
    pub item_id: Option<String>,
    pub layer: String,
    pub match_type: String,
    pub pattern: String,
    pub reply_content: String,
    pub reply_image_url: Option<String>,
    #[serde(default = "default_priority")]
    pub priority: i64,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

fn default_priority() -> i64 {
    100
}
fn default_true() -> bool {
    true
}

pub async fn create_rule(
    State(state): State<AppState>,
    Extension(user): Extension<AuthUser>,
    Json(req): Json<CreateRuleRequest>,
) -> Result<Json<ReplyRule>, ApiError> {
    if req.pattern.trim().is_empty() || req.reply_content.trim().is_empty() {
        return Err(ApiError::BadRequest("匹配模式与回复内容不能为空".into()));
    }
    match req.account_id {
        Some(aid) => ensure_account_access(&state.pool, &user, aid).await?,
        None if !user.is_admin() => {
            return Err(ApiError::BadRequest(
                "普通用户创建回复规则必须指定自己名下的闲鱼账号".into(),
            ));
        }
        None => {}
    }

    let normalized_img_url = req
        .reply_image_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    if let Some(ref img_url) = normalized_img_url {
        xh_delivery::validate_public_url(img_url, false)
            .await
            .map_err(|msg| ApiError::BadRequest(format!("回复图片地址不合法：{msg}")))?;
    }

    let normalized_item_id = req
        .item_id
        .as_deref()
        .and_then(crate::api::accounts::extract_item_id_if_url);
    let layer: ReplyLayer = req.layer.parse()?;
    if layer == ReplyLayer::ItemExclusive && normalized_item_id.is_none() {
        return Err(ApiError::BadRequest(
            "商品专属规则（item_exclusive）必须填写商品 ID".into(),
        ));
    }
    let match_type: MatchType = req.match_type.parse()?;
    if match_type == MatchType::Regex {
        regex::Regex::new(req.pattern.trim()).map_err(|e| {
            ApiError::BadRequest(format!("无效正则表达式 `{}`: {e}", req.pattern.trim()))
        })?;
    }
    let rule = state
        .responder
        .repo()
        .create_rule_with_owner(
            Some(user.id),
            &CreateRuleInput {
                account_id: req.account_id,
                item_id: normalized_item_id,
                layer,
                match_type,
                pattern: req.pattern.trim().to_owned(),
                reply_content: req.reply_content.trim().to_owned(),
                reply_image_url: normalized_img_url,
                priority: req.priority,
                enabled: req.enabled,
            },
            now_ms(),
        )
        .await?;
    Ok(Json(rule))
}

#[derive(Deserialize)]
pub struct UpdateRuleRequest {
    pub layer: Option<String>,
    pub item_id: Option<String>,
    pub pattern: Option<String>,
    pub match_type: Option<String>,
    pub reply_content: Option<String>,
    pub priority: Option<i64>,
    pub enabled: Option<bool>,
}

pub async fn update_rule(
    State(state): State<AppState>,
    Extension(user): Extension<AuthUser>,
    Path(id): Path<i64>,
    Json(req): Json<UpdateRuleRequest>,
) -> Result<Json<Value>, ApiError> {
    ensure_rule_access(&state.pool, &user, id).await?;

    let existing: (String, Option<String>, String, String) = match &state.pool {
        DbPool::Sqlite(p) => {
            sqlx::query_as("SELECT layer, item_id, match_type, pattern FROM reply_rules WHERE id = ?")
                .bind(id)
                .fetch_optional(p)
                .await?
                .ok_or_else(|| ApiError::NotFound(format!("规则 {id} 不存在")))?
        }
        DbPool::Postgres(p) => {
            sqlx::query_as("SELECT layer, item_id, match_type, pattern FROM reply_rules WHERE id = $1")
                .bind(id)
                .fetch_optional(p)
                .await?
                .ok_or_else(|| ApiError::NotFound(format!("规则 {id} 不存在")))?
        }
    };

    let next_layer = match req.layer.as_deref() {
        Some(s) => Some(s.parse::<ReplyLayer>()?),
        None => None,
    };
    let effective_layer = next_layer.unwrap_or(existing.0.parse::<ReplyLayer>()?);

    let update_item_id = req.item_id.is_some();
    let effective_item_id: Option<String> = match req.item_id.as_deref() {
        Some(raw) => crate::api::accounts::extract_item_id_if_url(raw),
        None => existing.1.clone(),
    };
    if effective_layer == ReplyLayer::ItemExclusive && effective_item_id.is_none() {
        return Err(ApiError::BadRequest(
            "商品专属规则（item_exclusive）必须填写商品 ID".into(),
        ));
    }

    let next_pattern = match req.pattern.as_deref() {
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return Err(ApiError::BadRequest("匹配模式不能为空".into()));
            }
            Some(trimmed.to_owned())
        }
        None => None,
    };
    let next_reply_content = match req.reply_content.as_deref() {
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return Err(ApiError::BadRequest("回复内容不能为空".into()));
            }
            Some(trimmed.to_owned())
        }
        None => None,
    };

    let mt = match req.match_type.as_deref() {
        Some(s) => Some(s.parse::<MatchType>()?),
        None => None,
    };
    let effective_mt = mt.unwrap_or(existing.2.parse::<MatchType>()?);
    let effective_pattern = next_pattern.as_deref().unwrap_or(existing.3.as_str());
    if effective_mt == MatchType::Regex {
        regex::Regex::new(effective_pattern).map_err(|e| {
            ApiError::BadRequest(format!("无效正则表达式 `{effective_pattern}`: {e}"))
        })?;
    }

    let now = now_ms();
    let affected = match &state.pool {
        DbPool::Sqlite(p) => {
            sqlx::query(
                "UPDATE reply_rules SET \
                 layer = COALESCE(?, layer), \
                 item_id = CASE WHEN ? THEN ? ELSE item_id END, \
                 pattern = COALESCE(?, pattern), \
                 match_type = COALESCE(?, match_type), \
                 reply_content = COALESCE(?, reply_content), \
                 priority = COALESCE(?, priority), \
                 enabled = COALESCE(?, enabled), \
                 updated_at = ? WHERE id = ?",
            )
            .bind(next_layer.map(|l| l.as_str()))
            .bind(update_item_id)
            .bind(effective_item_id.as_deref())
            .bind(next_pattern.as_deref())
            .bind(mt.map(|m| m.as_str()))
            .bind(next_reply_content.as_deref())
            .bind(req.priority)
            .bind(req.enabled)
            .bind(now)
            .bind(id)
            .execute(p)
            .await?
            .rows_affected()
        }
        DbPool::Postgres(p) => {
            sqlx::query(
                "UPDATE reply_rules SET \
                 layer = COALESCE($1, layer), \
                 item_id = CASE WHEN $2 THEN $3 ELSE item_id END, \
                 pattern = COALESCE($4, pattern), \
                 match_type = COALESCE($5, match_type), \
                 reply_content = COALESCE($6, reply_content), \
                 priority = COALESCE($7, priority), \
                 enabled = COALESCE($8, enabled), \
                 updated_at = $9 WHERE id = $10",
            )
            .bind(next_layer.map(|l| l.as_str()))
            .bind(update_item_id)
            .bind(effective_item_id.as_deref())
            .bind(next_pattern.as_deref())
            .bind(mt.map(|m| m.as_str()))
            .bind(next_reply_content.as_deref())
            .bind(req.priority)
            .bind(req.enabled)
            .bind(now)
            .bind(id)
            .execute(p)
            .await?
            .rows_affected()
        }
    };
    if affected == 0 {
        return Err(ApiError::NotFound(format!("规则 {id} 不存在")));
    }
    Ok(Json(json!({ "id": id, "updated": true })))
}

pub async fn delete_rule(
    State(state): State<AppState>,
    Extension(user): Extension<AuthUser>,
    Path(id): Path<i64>,
) -> Result<Json<Value>, ApiError> {
    ensure_rule_access(&state.pool, &user, id).await?;
    let affected = match &state.pool {
        DbPool::Sqlite(p) => sqlx::query("DELETE FROM reply_rules WHERE id = ?")
            .bind(id)
            .execute(p)
            .await?
            .rows_affected(),
        DbPool::Postgres(p) => sqlx::query("DELETE FROM reply_rules WHERE id = $1")
            .bind(id)
            .execute(p)
            .await?
            .rows_affected(),
    };
    if affected == 0 {
        return Err(ApiError::NotFound(format!("规则 {id} 不存在")));
    }
    Ok(Json(json!({ "id": id, "deleted": true })))
}

// =========================================================================
// 轻量 RAG 知识片段
// =========================================================================

pub async fn list_knowledge(
    State(state): State<AppState>,
    Extension(user): Extension<AuthUser>,
) -> Result<Json<Vec<KnowledgeSnippet>>, ApiError> {
    macro_rules! map_k {
        ($r:expr) => {
            Ok::<KnowledgeSnippet, ApiError>(KnowledgeSnippet {
                id: $r.try_get("id")?,
                account_id: $r.try_get("account_id")?,
                item_id: $r.try_get("item_id")?,
                title: $r.try_get("title")?,
                content: $r.try_get("content")?,
                keywords: $r.try_get("keywords")?,
                enabled: $r.try_get("enabled")?,
            })
        };
    }
    let out = match &state.pool {
        DbPool::Sqlite(p) => {
            if user.is_admin() {
                sqlx::query(
                    "SELECT id, account_id, item_id, title, content, keywords, enabled \
                     FROM knowledge_snippets ORDER BY id DESC",
                )
                .fetch_all(p)
                .await?
                .into_iter()
                .map(|r| map_k!(r))
                .collect::<Result<Vec<_>, _>>()?
            } else {
                sqlx::query(
                    "SELECT id, account_id, item_id, title, content, keywords, enabled \
                     FROM knowledge_snippets WHERE owner_user_id = ? ORDER BY id DESC",
                )
                .bind(user.id)
                .fetch_all(p)
                .await?
                .into_iter()
                .map(|r| map_k!(r))
                .collect::<Result<Vec<_>, _>>()?
            }
        }
        DbPool::Postgres(p) => {
            if user.is_admin() {
                sqlx::query(
                    "SELECT id, account_id, item_id, title, content, keywords, enabled \
                     FROM knowledge_snippets ORDER BY id DESC",
                )
                .fetch_all(p)
                .await?
                .into_iter()
                .map(|r| map_k!(r))
                .collect::<Result<Vec<_>, _>>()?
            } else {
                sqlx::query(
                    "SELECT id, account_id, item_id, title, content, keywords, enabled \
                     FROM knowledge_snippets WHERE owner_user_id = $1 ORDER BY id DESC",
                )
                .bind(user.id)
                .fetch_all(p)
                .await?
                .into_iter()
                .map(|r| map_k!(r))
                .collect::<Result<Vec<_>, _>>()?
            }
        }
    };
    Ok(Json(out))
}

#[derive(Deserialize)]
pub struct CreateKnowledgeRequest {
    pub account_id: Option<i64>,
    pub item_id: Option<String>,
    pub title: String,
    pub content: String,
    #[serde(default)]
    pub keywords: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

pub async fn create_knowledge(
    State(state): State<AppState>,
    Extension(user): Extension<AuthUser>,
    Json(req): Json<CreateKnowledgeRequest>,
) -> Result<Json<Value>, ApiError> {
    if req.title.trim().is_empty() || req.content.trim().is_empty() {
        return Err(ApiError::BadRequest("知识片段标题与内容不能为空".into()));
    }
    match req.account_id {
        Some(aid) => ensure_account_access(&state.pool, &user, aid).await?,
        None if !user.is_admin() => {
            return Err(ApiError::BadRequest(
                "普通用户创建知识片段必须指定自己名下的闲鱼账号".into(),
            ));
        }
        None => {}
    }

    let normalized_item_id = req
        .item_id
        .as_deref()
        .and_then(crate::api::accounts::extract_item_id_if_url);
    let now = now_ms();
    let id: i64 = match &state.pool {
        DbPool::Sqlite(p) => {
            sqlx::query_scalar(
                "INSERT INTO knowledge_snippets \
                 (owner_user_id, account_id, item_id, title, content, keywords, enabled, created_at, updated_at) \
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) RETURNING id",
            )
            .bind(user.id)
            .bind(req.account_id)
            .bind(normalized_item_id.as_deref())
            .bind(req.title.trim())
            .bind(req.content.trim())
            .bind(req.keywords.trim())
            .bind(req.enabled)
            .bind(now)
            .bind(now)
            .fetch_one(p)
            .await?
        }
        DbPool::Postgres(p) => {
            sqlx::query_scalar(
                "INSERT INTO knowledge_snippets \
                 (owner_user_id, account_id, item_id, title, content, keywords, enabled, created_at, updated_at) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) RETURNING id",
            )
            .bind(user.id)
            .bind(req.account_id)
            .bind(normalized_item_id.as_deref())
            .bind(req.title.trim())
            .bind(req.content.trim())
            .bind(req.keywords.trim())
            .bind(req.enabled)
            .bind(now)
            .bind(now)
            .fetch_one(p)
            .await?
        }
    };
    Ok(Json(json!({ "id": id })))
}

pub async fn delete_knowledge(
    State(state): State<AppState>,
    Extension(user): Extension<AuthUser>,
    Path(id): Path<i64>,
) -> Result<Json<Value>, ApiError> {
    ensure_knowledge_access(&state.pool, &user, id).await?;
    let affected = match &state.pool {
        DbPool::Sqlite(p) => sqlx::query("DELETE FROM knowledge_snippets WHERE id = ?")
            .bind(id)
            .execute(p)
            .await?
            .rows_affected(),
        DbPool::Postgres(p) => sqlx::query("DELETE FROM knowledge_snippets WHERE id = $1")
            .bind(id)
            .execute(p)
            .await?
            .rows_affected(),
    };
    if affected == 0 {
        return Err(ApiError::NotFound(format!("知识片段 {id} 不存在")));
    }
    Ok(Json(json!({ "id": id, "deleted": true })))
}

// =========================================================================
// 会话托管状态 & 人工接管开关
// =========================================================================

pub async fn list_conversations(
    State(state): State<AppState>,
    Extension(user): Extension<AuthUser>,
) -> Result<Json<Vec<ConversationState>>, ApiError> {
    let base = "SELECT c.id, c.account_id, c.session_id, c.buyer_id, c.buyer_nick, c.item_id, \
                c.manual_takeover_until, c.auto_reply_disabled, c.ai_rounds, \
                c.last_default_reply_at, c.last_message_at \
                FROM conversations c INNER JOIN accounts a ON a.id = c.account_id";
    macro_rules! map_c {
        ($r:expr) => {
            Ok::<ConversationState, ApiError>(ConversationState {
                id: $r.try_get("id")?,
                account_id: $r.try_get("account_id")?,
                session_id: $r.try_get("session_id")?,
                buyer_id: $r.try_get("buyer_id")?,
                buyer_nick: $r.try_get("buyer_nick")?,
                item_id: $r.try_get("item_id")?,
                manual_takeover_until: $r.try_get("manual_takeover_until")?,
                auto_reply_disabled: $r.try_get("auto_reply_disabled")?,
                ai_rounds: $r.try_get("ai_rounds")?,
                last_default_reply_at: $r.try_get("last_default_reply_at")?,
                last_message_at: $r.try_get("last_message_at")?,
            })
        };
    }
    let out = match &state.pool {
        DbPool::Sqlite(p) => {
            if user.is_admin() {
                let sql = format!("{base} ORDER BY c.updated_at DESC LIMIT 100");
                sqlx::query(&sql)
                    .fetch_all(p)
                    .await?
                    .into_iter()
                    .map(|r| map_c!(r))
                    .collect::<Result<Vec<_>, _>>()?
            } else {
                let sql = format!(
                    "{base} WHERE a.owner_user_id = ? ORDER BY c.updated_at DESC LIMIT 100"
                );
                sqlx::query(&sql)
                    .bind(user.id)
                    .fetch_all(p)
                    .await?
                    .into_iter()
                    .map(|r| map_c!(r))
                    .collect::<Result<Vec<_>, _>>()?
            }
        }
        DbPool::Postgres(p) => {
            if user.is_admin() {
                let sql = format!("{base} ORDER BY c.updated_at DESC LIMIT 100");
                sqlx::query(&sql)
                    .fetch_all(p)
                    .await?
                    .into_iter()
                    .map(|r| map_c!(r))
                    .collect::<Result<Vec<_>, _>>()?
            } else {
                let sql = format!(
                    "{base} WHERE a.owner_user_id = $1 ORDER BY c.updated_at DESC LIMIT 100"
                );
                sqlx::query(&sql)
                    .bind(user.id)
                    .fetch_all(p)
                    .await?
                    .into_iter()
                    .map(|r| map_c!(r))
                    .collect::<Result<Vec<_>, _>>()?
            }
        }
    };
    Ok(Json(out))
}

#[derive(Deserialize)]
pub struct ToggleSessionAutoReplyRequest {
    pub auto_reply_disabled: Option<bool>,
    pub manual_takeover_minutes: Option<i64>,
}

pub async fn toggle_session_auto_reply(
    State(state): State<AppState>,
    Extension(user): Extension<AuthUser>,
    Path((account_id, session_id)): Path<(i64, String)>,
    Json(req): Json<ToggleSessionAutoReplyRequest>,
) -> Result<Json<Value>, ApiError> {
    ensure_account_access(&state.pool, &user, account_id).await?;
    if let Some(disabled) = req.auto_reply_disabled {
        state
            .responder
            .repo()
            .set_session_auto_reply_disabled(account_id, &session_id, disabled, now_ms())
            .await?;
    }
    if let Some(mins) = req.manual_takeover_minutes {
        state
            .responder
            .trigger_manual_takeover(AccountId(account_id), &session_id, mins)
            .await?;
    }
    Ok(Json(json!({
        "account_id": account_id,
        "session_id": session_id,
        "updated": true,
    })))
}

#[derive(Serialize)]
pub struct ChatMessageView {
    pub id: i64,
    pub message_id: String,
    pub direction: String,
    pub sender_id: Option<String>,
    pub sender_nick: Option<String>,
    pub item_id: Option<String>,
    pub content_type: String,
    pub content: String,
    pub reply_source: Option<String>,
    pub sent_at: i64,
}

pub async fn list_conversation_messages(
    State(state): State<AppState>,
    Extension(user): Extension<AuthUser>,
    Path((account_id, session_id)): Path<(i64, String)>,
) -> Result<Json<Vec<ChatMessageView>>, ApiError> {
    ensure_account_access(&state.pool, &user, account_id).await?;
    macro_rules! map_m {
        ($r:expr) => {
            Ok::<ChatMessageView, ApiError>(ChatMessageView {
                id: $r.try_get("id")?,
                message_id: $r.try_get("message_id")?,
                direction: $r.try_get("direction")?,
                sender_id: $r.try_get("sender_id")?,
                sender_nick: $r.try_get("sender_nick")?,
                item_id: $r.try_get("item_id")?,
                content_type: $r.try_get("content_type")?,
                content: $r.try_get("content")?,
                reply_source: $r.try_get("reply_source")?,
                sent_at: $r.try_get("sent_at")?,
            })
        };
    }
    let mut rows = match &state.pool {
        DbPool::Sqlite(p) => sqlx::query(
            "SELECT id, message_id, direction, sender_id, sender_nick, item_id, \
                    content_type, content, reply_source, sent_at \
             FROM chat_messages \
             WHERE account_id = ? AND session_id = ? \
             ORDER BY sent_at DESC, id DESC LIMIT 100",
        )
        .bind(account_id)
        .bind(&session_id)
        .fetch_all(p)
        .await?
        .into_iter()
        .map(|r| map_m!(r))
        .collect::<Result<Vec<_>, _>>()?,
        DbPool::Postgres(p) => sqlx::query(
            "SELECT id, message_id, direction, sender_id, sender_nick, item_id, \
                    content_type, content, reply_source, sent_at \
             FROM chat_messages \
             WHERE account_id = $1 AND session_id = $2 \
             ORDER BY sent_at DESC, id DESC LIMIT 100",
        )
        .bind(account_id)
        .bind(&session_id)
        .fetch_all(p)
        .await?
        .into_iter()
        .map(|r| map_m!(r))
        .collect::<Result<Vec<_>, _>>()?,
    };
    rows.reverse();
    Ok(Json(rows))
}
