//! 订单流水查询、异常待处理订单列表、手动触发补发与补偿扫描接口（含多用户归属隔离）。

use axum::extract::{Extension, Path, Query, State};
use axum::Json;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sqlx::Row;
use xh_delivery::{AccountProtocolResolver, DeliveryOutcome};
use xh_domain::ids::{AccountId, OrderId};
use xh_storage::DbPool;

use crate::api::auth::{ensure_account_access, AuthUser};
use crate::api::error::ApiError;
use crate::api::state::AppState;

#[derive(Deserialize)]
pub struct OrderListQuery {
    pub account_id: Option<i64>,
    pub status: Option<String>,
    /// 为 true 时筛选所有需人工/补偿关注的异常订单。
    pub attention: Option<bool>,
    pub limit: Option<i64>,
}

#[derive(Serialize)]
pub struct OrderSummaryView {
    pub id: i64,
    pub account_id: i64,
    pub order_id: String,
    pub item_id: Option<String>,
    pub sku_name: Option<String>,
    pub quantity: i64,
    pub buyer_id: Option<String>,
    pub buyer_nick: Option<String>,
    pub source_type: Option<String>,
    pub status: String,
    pub key_count: i64,
    pub retry_count: i64,
    pub max_retries: i64,
    pub last_error: Option<String>,
    pub completed_at: Option<i64>,
    pub buyer_rated_at: Option<i64>,
    pub seller_rated_at: Option<i64>,
    pub red_flower_sent_at: Option<i64>,
    pub created_at: i64,
    pub updated_at: i64,
}

const ORDER_COLS: &str = "r.id, r.account_id, r.order_id, r.item_id, r.sku_name, r.quantity, r.buyer_id, \
    r.buyer_nick, r.source_type, r.status, r.key_count, r.retry_count, r.max_retries, r.last_error, \
    r.completed_at, r.buyer_rated_at, r.seller_rated_at, r.red_flower_sent_at, r.created_at, r.updated_at";

macro_rules! map_order {
    ($r:expr) => {
        Ok::<OrderSummaryView, ApiError>(OrderSummaryView {
            id: $r.try_get("id")?,
            account_id: $r.try_get("account_id")?,
            order_id: $r.try_get("order_id")?,
            item_id: $r.try_get("item_id")?,
            sku_name: $r.try_get("sku_name")?,
            quantity: $r.try_get("quantity")?,
            buyer_id: $r.try_get("buyer_id")?,
            buyer_nick: $r.try_get("buyer_nick")?,
            source_type: $r.try_get("source_type")?,
            status: $r.try_get("status")?,
            key_count: $r.try_get("key_count")?,
            retry_count: $r.try_get("retry_count")?,
            max_retries: $r.try_get("max_retries")?,
            last_error: $r.try_get("last_error")?,
            completed_at: $r.try_get("completed_at")?,
            buyer_rated_at: $r.try_get("buyer_rated_at")?,
            seller_rated_at: $r.try_get("seller_rated_at")?,
            red_flower_sent_at: $r.try_get("red_flower_sent_at")?,
            created_at: $r.try_get("created_at")?,
            updated_at: $r.try_get("updated_at")?,
        })
    };
}

pub async fn list_orders(
    State(state): State<AppState>,
    Extension(user): Extension<AuthUser>,
    Query(q): Query<OrderListQuery>,
) -> Result<Json<Vec<OrderSummaryView>>, ApiError> {
    if let Some(aid) = q.account_id {
        ensure_account_access(&state.pool, &user, aid).await?;
    }
    let limit = q.limit.unwrap_or(50).clamp(1, 200);
    let attention = q.attention.unwrap_or(false);

    let out = match &state.pool {
        DbPool::Sqlite(p) => {
            let mut sql = format!(
                "SELECT {ORDER_COLS} FROM delivery_records r \
                 INNER JOIN accounts a ON a.id = r.account_id WHERE 1=1"
            );
            if !user.is_admin() {
                sql.push_str(" AND a.owner_user_id = ?");
            }
            if q.account_id.is_some() {
                sql.push_str(" AND r.account_id = ?");
            }
            if attention {
                sql.push_str(
                    " AND r.status IN ('manual_intervention_required', 'delivery_failed', 'retry_pending')",
                );
            } else if q.status.is_some() {
                sql.push_str(" AND r.status = ?");
            }
            sql.push_str(" ORDER BY r.updated_at DESC LIMIT ?");
            let mut query = sqlx::query(&sql);
            if !user.is_admin() {
                query = query.bind(user.id);
            }
            if let Some(aid) = q.account_id {
                query = query.bind(aid);
            }
            if !attention {
                if let Some(st) = q.status.as_deref() {
                    query = query.bind(st);
                }
            }
            let rows = query.bind(limit).fetch_all(p).await?;
            rows.into_iter()
                .map(|r| map_order!(r))
                .collect::<Result<Vec<_>, _>>()?
        }
        DbPool::Postgres(p) => {
            let mut sql = format!(
                "SELECT {ORDER_COLS} FROM delivery_records r \
                 INNER JOIN accounts a ON a.id = r.account_id WHERE 1=1"
            );
            let mut idx = 1usize;
            if !user.is_admin() {
                sql.push_str(&format!(" AND a.owner_user_id = ${idx}"));
                idx += 1;
            }
            if q.account_id.is_some() {
                sql.push_str(&format!(" AND r.account_id = ${idx}"));
                idx += 1;
            }
            if attention {
                sql.push_str(
                    " AND r.status IN ('manual_intervention_required', 'delivery_failed', 'retry_pending')",
                );
            } else if q.status.is_some() {
                sql.push_str(&format!(" AND r.status = ${idx}"));
                idx += 1;
            }
            sql.push_str(&format!(" ORDER BY r.updated_at DESC LIMIT ${idx}"));
            let mut query = sqlx::query(&sql);
            if !user.is_admin() {
                query = query.bind(user.id);
            }
            if let Some(aid) = q.account_id {
                query = query.bind(aid);
            }
            if !attention {
                if let Some(st) = q.status.as_deref() {
                    query = query.bind(st);
                }
            }
            let rows = query.bind(limit).fetch_all(p).await?;
            rows.into_iter()
                .map(|r| map_order!(r))
                .collect::<Result<Vec<_>, _>>()?
        }
    };

    Ok(Json(out))
}

#[derive(Serialize)]
pub struct AttemptView {
    pub id: i64,
    pub attempt_no: i64,
    pub action: String,
    pub success: bool,
    pub error: Option<String>,
    pub created_at: i64,
}

pub async fn get_order(
    State(state): State<AppState>,
    Extension(user): Extension<AuthUser>,
    Path(order_id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let record = state
        .delivery
        .repo()
        .get_record_by_order(&order_id)
        .await?
        .ok_or_else(|| ApiError::NotFound(format!("订单 {order_id} 不存在")))?;
    ensure_account_access(&state.pool, &user, record.account_id).await?;
    let attempts: Vec<AttemptView> = state
        .delivery
        .repo()
        .list_attempts(record.id)
        .await?
        .into_iter()
        .map(|a| AttemptView {
            id: a.id,
            attempt_no: a.attempt_no,
            action: a.action,
            success: a.success,
            error: a.error,
            created_at: a.created_at,
        })
        .collect();
    Ok(Json(json!({
        "record": record,
        "attempts": attempts,
    })))
}

#[derive(Deserialize, Default)]
pub struct ManualRetryRequest {
    #[serde(default = "default_true")]
    pub reset_retry_count: bool,
}

fn default_true() -> bool {
    true
}

/// 手动触发补发：复用已绑定的同一组卡密或内容快照，绝不二次扣卡。
pub async fn manual_retry_order(
    State(state): State<AppState>,
    Extension(user): Extension<AuthUser>,
    Path(order_id): Path<String>,
    body: Option<Json<ManualRetryRequest>>,
) -> Result<Json<Value>, ApiError> {
    let reset = body.map(|b| b.0.reset_retry_count).unwrap_or(true);
    let record = state
        .delivery
        .repo()
        .get_record_by_order(&order_id)
        .await?
        .ok_or_else(|| ApiError::NotFound(format!("订单 {order_id} 不存在")))?;
    ensure_account_access(&state.pool, &user, record.account_id).await?;
    let account_id = AccountId(record.account_id);
    let proto = state
        .supervisor
        .get_protocol(account_id)
        .await
        .ok_or_else(|| {
            ApiError::Conflict(format!("账号 {} 当前不在线，无法执行补发", record.account_id))
        })?;

    let outcome = state
        .delivery
        .manual_retry(&OrderId::new(order_id.clone()), proto.as_ref(), reset)
        .await?;

    let (result, detail) = match outcome {
        DeliveryOutcome::Completed { key_count, .. } => {
            state
                .supervisor
                .on_delivery_completed(account_id, &order_id, key_count)
                .await;
            ("completed", json!({ "key_count": key_count }))
        }
        DeliveryOutcome::ScheduledRetry { retry_count, next_retry_at, .. } => (
            "scheduled_retry",
            json!({ "retry_count": retry_count, "next_retry_at": next_retry_at }),
        ),
        DeliveryOutcome::EscalatedManual { reason, .. } => ("escalated_manual", json!({ "reason": reason })),
        other => ("other", json!({ "detail": format!("{other:?}") })),
    };

    Ok(Json(json!({
        "order_id": order_id,
        "result": result,
        "detail": detail,
    })))
}

pub async fn run_reconcile_now(
    State(state): State<AppState>,
    Extension(user): Extension<AuthUser>,
) -> Result<Json<Value>, ApiError> {
    if !user.is_admin() && !state.is_desktop_mode() {
        return Err(ApiError::Forbidden("仅管理员可手动触发全平台补偿扫描".into()));
    }
    let report = state.reconciler.run_once().await?;
    let auto_rated = state.reconciler.poll_pending_rates().await.unwrap_or(0);
    Ok(Json(json!({
        "polled_accounts": report.polled_accounts,
        "discovered_pending_orders": report.discovered_pending_orders,
        "retried_records": report.retried_records,
        "completed": report.completed,
        "failed": report.failed,
        "escalated": report.escalated,
        "auto_rated_scheduled": auto_rated,
    })))
}

#[derive(Deserialize, Default)]
pub struct ManualRateRequest {
    pub account_id: Option<i64>,
    pub content: Option<String>,
}

fn validate_order_id(raw: &str) -> Result<String, ApiError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 64
        || !trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err(ApiError::BadRequest("订单号格式不合法".into()));
    }
    Ok(trimmed.to_owned())
}

/// 手动对指定订单买家发表好评（可自定义文案，留空则沿用账号配置的好评文案）。
pub async fn manual_rate_order(
    State(state): State<AppState>,
    Extension(user): Extension<AuthUser>,
    Path(order_id): Path<String>,
    body: Option<Json<ManualRateRequest>>,
) -> Result<Json<Value>, ApiError> {
    let order_id = validate_order_id(&order_id)?;
    let req = body.map(|b| b.0).unwrap_or_default();
    let account_id = match state.delivery.repo().get_record_by_order(&order_id).await? {
        Some(rec) => rec.account_id,
        None => req.account_id.ok_or_else(|| {
            ApiError::BadRequest("未在发货流水中找到该订单，请传入 account_id".into())
        })?,
    };
    ensure_account_access(&state.pool, &user, account_id).await?;

    let content = match req.content.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(c) => c.chars().take(500).collect::<String>(),
        None => {
            let db_content: Option<String> = match &state.pool {
                DbPool::Sqlite(p) => {
                    sqlx::query_scalar("SELECT auto_rate_content FROM accounts WHERE id = ?")
                        .bind(account_id)
                        .fetch_optional(p)
                        .await?
                }
                DbPool::Postgres(p) => {
                    sqlx::query_scalar("SELECT auto_rate_content FROM accounts WHERE id = $1")
                        .bind(account_id)
                        .fetch_optional(p)
                        .await?
                }
            };
            db_content
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| "感谢您的认可与支持，交易非常愉快，欢迎下次再来~".to_owned())
        }
    };

    state
        .supervisor
        .rate_order(AccountId(account_id), OrderId::new(&order_id), content.clone())
        .await?;

    Ok(Json(json!({
        "order_id": order_id,
        "account_id": account_id,
        "rated": true,
        "content": content,
    })))
}

#[derive(Deserialize, Default)]
pub struct ManualRedFlowerRequest {
    pub account_id: Option<i64>,
}

/// 手动向指定订单买家发送「求小红花」。
pub async fn manual_red_flower_order(
    State(state): State<AppState>,
    Extension(user): Extension<AuthUser>,
    Path(order_id): Path<String>,
    body: Option<Json<ManualRedFlowerRequest>>,
) -> Result<Json<Value>, ApiError> {
    let order_id = validate_order_id(&order_id)?;
    let req = body.map(|b| b.0).unwrap_or_default();
    let account_id = match state.delivery.repo().get_record_by_order(&order_id).await? {
        Some(rec) => rec.account_id,
        None => req.account_id.ok_or_else(|| {
            ApiError::BadRequest("未在发货流水中找到该订单，请传入 account_id".into())
        })?,
    };
    ensure_account_access(&state.pool, &user, account_id).await?;

    state
        .supervisor
        .request_red_flower(AccountId(account_id), OrderId::new(&order_id))
        .await?;

    Ok(Json(json!({
        "order_id": order_id,
        "account_id": account_id,
        "sent": true,
    })))
}

#[derive(Deserialize, Default)]
pub struct PostActionsQuery {
    pub account_id: Option<i64>,
    pub action: Option<String>,
    pub limit: Option<i64>,
}

#[derive(Serialize)]
pub struct PostActionView {
    pub id: i64,
    pub account_id: i64,
    pub order_id: String,
    pub action: String,
    pub status: String,
    pub detail: Option<String>,
    pub last_error: Option<String>,
    pub attempts: i64,
    pub scheduled_at: Option<i64>,
    pub completed_at: Option<i64>,
    pub created_at: i64,
    pub updated_at: i64,
}

pub async fn list_post_actions(
    State(state): State<AppState>,
    Extension(user): Extension<AuthUser>,
    Query(q): Query<PostActionsQuery>,
) -> Result<Json<Vec<PostActionView>>, ApiError> {
    if let Some(aid) = q.account_id {
        ensure_account_access(&state.pool, &user, aid).await?;
    }
    let limit = q.limit.unwrap_or(50).clamp(1, 200);

    macro_rules! map_pa {
        ($r:expr) => {
            Ok::<PostActionView, ApiError>(PostActionView {
                id: $r.try_get("id")?,
                account_id: $r.try_get("account_id")?,
                order_id: $r.try_get("order_id")?,
                action: $r.try_get("action")?,
                status: $r.try_get("status")?,
                detail: $r.try_get("detail")?,
                last_error: $r.try_get("last_error")?,
                attempts: $r.try_get("attempts")?,
                scheduled_at: $r.try_get("scheduled_at")?,
                completed_at: $r.try_get("completed_at")?,
                created_at: $r.try_get("created_at")?,
                updated_at: $r.try_get("updated_at")?,
            })
        };
    }

    let cols = "p.id, p.account_id, p.order_id, p.action, p.status, p.detail, p.last_error, \
                p.attempts, p.scheduled_at, p.completed_at, p.created_at, p.updated_at";
    let out = match &state.pool {
        DbPool::Sqlite(p) => {
            let mut sql = format!(
                "SELECT {cols} FROM order_post_actions p \
                 INNER JOIN accounts a ON a.id = p.account_id WHERE 1=1"
            );
            if !user.is_admin() {
                sql.push_str(" AND a.owner_user_id = ?");
            }
            if q.account_id.is_some() {
                sql.push_str(" AND p.account_id = ?");
            }
            if q.action.is_some() {
                sql.push_str(" AND p.action = ?");
            }
            sql.push_str(" ORDER BY p.updated_at DESC LIMIT ?");
            let mut query = sqlx::query(&sql);
            if !user.is_admin() {
                query = query.bind(user.id);
            }
            if let Some(aid) = q.account_id {
                query = query.bind(aid);
            }
            if let Some(act) = q.action.as_deref() {
                query = query.bind(act);
            }
            query
                .bind(limit)
                .fetch_all(p)
                .await?
                .into_iter()
                .map(|r| map_pa!(r))
                .collect::<Result<Vec<_>, _>>()?
        }
        DbPool::Postgres(p) => {
            let mut sql = format!(
                "SELECT {cols} FROM order_post_actions p \
                 INNER JOIN accounts a ON a.id = p.account_id WHERE 1=1"
            );
            let mut idx = 1usize;
            if !user.is_admin() {
                sql.push_str(&format!(" AND a.owner_user_id = ${idx}"));
                idx += 1;
            }
            if q.account_id.is_some() {
                sql.push_str(&format!(" AND p.account_id = ${idx}"));
                idx += 1;
            }
            if q.action.is_some() {
                sql.push_str(&format!(" AND p.action = ${idx}"));
                idx += 1;
            }
            sql.push_str(&format!(" ORDER BY p.updated_at DESC LIMIT ${idx}"));
            let mut query = sqlx::query(&sql);
            if !user.is_admin() {
                query = query.bind(user.id);
            }
            if let Some(aid) = q.account_id {
                query = query.bind(aid);
            }
            if let Some(act) = q.action.as_deref() {
                query = query.bind(act);
            }
            query
                .bind(limit)
                .fetch_all(p)
                .await?
                .into_iter()
                .map(|r| map_pa!(r))
                .collect::<Result<Vec<_>, _>>()?
        }
    };
    Ok(Json(out))
}
