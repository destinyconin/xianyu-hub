//! 自动回复规则 CRUD、轻量 RAG 知识片段管理与单会话人工接管开关接口。

use axum::extract::{Path, State};
use axum::Json;
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::Row;
use xh_domain::ids::AccountId;
use xh_domain::reply::{MatchType, ReplyLayer};
use xh_domain::time::now_ms;
use xh_responder::{ConversationState, CreateRuleInput, KnowledgeSnippet, ReplyRule};
use xh_storage::DbPool;

use crate::api::error::ApiError;
use crate::api::state::AppState;

const RULE_COLS: &str = "id, account_id, item_id, layer, match_type, pattern, reply_content, \
    reply_image_url, priority, enabled, hit_count, created_at, updated_at";

pub async fn list_rules(State(state): State<AppState>) -> Result<Json<Vec<ReplyRule>>, ApiError> {
    let sql = format!("SELECT {RULE_COLS} FROM reply_rules ORDER BY priority ASC, id ASC");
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
        DbPool::Sqlite(p) => sqlx::query(&sql)
            .fetch_all(p)
            .await?
            .into_iter()
            .map(|r| map_r!(r))
            .collect::<Result<Vec<_>, _>>()?,
        DbPool::Postgres(p) => sqlx::query(&sql)
            .fetch_all(p)
            .await?
            .into_iter()
            .map(|r| map_r!(r))
            .collect::<Result<Vec<_>, _>>()?,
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
    Json(req): Json<CreateRuleRequest>,
) -> Result<Json<ReplyRule>, ApiError> {
    if req.pattern.trim().is_empty() || req.reply_content.trim().is_empty() {
        return Err(ApiError::BadRequest("匹配模式与回复内容不能为空".into()));
    }
    let layer: ReplyLayer = req.layer.parse()?;
    let match_type: MatchType = req.match_type.parse()?;
    let rule = state
        .responder
        .repo()
        .create_rule(
            &CreateRuleInput {
                account_id: req.account_id,
                item_id: req.item_id,
                layer,
                match_type,
                pattern: req.pattern,
                reply_content: req.reply_content,
                reply_image_url: req.reply_image_url,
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
    pub pattern: Option<String>,
    pub match_type: Option<String>,
    pub reply_content: Option<String>,
    pub priority: Option<i64>,
    pub enabled: Option<bool>,
}

pub async fn update_rule(
    State(state): State<AppState>,
    Path(id): Path<i64>,
    Json(req): Json<UpdateRuleRequest>,
) -> Result<Json<Value>, ApiError> {
    let mt = match req.match_type.as_deref() {
        Some(s) => Some(s.parse::<MatchType>()?),
        None => None,
    };
    if mt == Some(MatchType::Regex) {
        if let Some(pat) = req.pattern.as_deref() {
            regex::Regex::new(pat)
                .map_err(|e| ApiError::BadRequest(format!("无效正则表达式 `{pat}`: {e}")))?;
        }
    }
    let now = now_ms();
    let affected = match &state.pool {
        DbPool::Sqlite(p) => {
            sqlx::query(
                "UPDATE reply_rules SET \
                 pattern = COALESCE(?, pattern), \
                 match_type = COALESCE(?, match_type), \
                 reply_content = COALESCE(?, reply_content), \
                 priority = COALESCE(?, priority), \
                 enabled = COALESCE(?, enabled), \
                 updated_at = ? WHERE id = ?",
            )
            .bind(req.pattern.as_deref())
            .bind(mt.map(|m| m.as_str()))
            .bind(req.reply_content.as_deref())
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
                 pattern = COALESCE($1, pattern), \
                 match_type = COALESCE($2, match_type), \
                 reply_content = COALESCE($3, reply_content), \
                 priority = COALESCE($4, priority), \
                 enabled = COALESCE($5, enabled), \
                 updated_at = $6 WHERE id = $7",
            )
            .bind(req.pattern.as_deref())
            .bind(mt.map(|m| m.as_str()))
            .bind(req.reply_content.as_deref())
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
    Path(id): Path<i64>,
) -> Result<Json<Value>, ApiError> {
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
) -> Result<Json<Vec<KnowledgeSnippet>>, ApiError> {
    let sql = "SELECT id, account_id, item_id, title, content, keywords, enabled \
               FROM knowledge_snippets ORDER BY id DESC";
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
        DbPool::Sqlite(p) => sqlx::query(sql)
            .fetch_all(p)
            .await?
            .into_iter()
            .map(|r| map_k!(r))
            .collect::<Result<Vec<_>, _>>()?,
        DbPool::Postgres(p) => sqlx::query(sql)
            .fetch_all(p)
            .await?
            .into_iter()
            .map(|r| map_k!(r))
            .collect::<Result<Vec<_>, _>>()?,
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
    Json(req): Json<CreateKnowledgeRequest>,
) -> Result<Json<Value>, ApiError> {
    if req.title.trim().is_empty() || req.content.trim().is_empty() {
        return Err(ApiError::BadRequest("知识片段标题与内容不能为空".into()));
    }
    let now = now_ms();
    let id: i64 = match &state.pool {
        DbPool::Sqlite(p) => {
            sqlx::query_scalar(
                "INSERT INTO knowledge_snippets \
                 (account_id, item_id, title, content, keywords, enabled, created_at, updated_at) \
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?) RETURNING id",
            )
            .bind(req.account_id)
            .bind(req.item_id.as_deref())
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
                 (account_id, item_id, title, content, keywords, enabled, created_at, updated_at) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8) RETURNING id",
            )
            .bind(req.account_id)
            .bind(req.item_id.as_deref())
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
    Path(id): Path<i64>,
) -> Result<Json<Value>, ApiError> {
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
) -> Result<Json<Vec<ConversationState>>, ApiError> {
    let sql = "SELECT id, account_id, session_id, buyer_id, buyer_nick, item_id, \
               manual_takeover_until, auto_reply_disabled, ai_rounds, last_default_reply_at, last_message_at \
               FROM conversations ORDER BY updated_at DESC LIMIT 100";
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
        DbPool::Sqlite(p) => sqlx::query(sql)
            .fetch_all(p)
            .await?
            .into_iter()
            .map(|r| map_c!(r))
            .collect::<Result<Vec<_>, _>>()?,
        DbPool::Postgres(p) => sqlx::query(sql)
            .fetch_all(p)
            .await?
            .into_iter()
            .map(|r| map_c!(r))
            .collect::<Result<Vec<_>, _>>()?,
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
    Path((account_id, session_id)): Path<(i64, String)>,
    Json(req): Json<ToggleSessionAutoReplyRequest>,
) -> Result<Json<Value>, ApiError> {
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
