//! 订单流水查询、异常待处理订单列表、手动触发补发与手动执行补偿扫描接口。

use axum::extract::{Path, Query, State};
use axum::Json;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sqlx::Row;
use xh_delivery::{AccountProtocolResolver, DeliveryOutcome};
use xh_domain::ids::{AccountId, OrderId};
use xh_storage::DbPool;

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
    pub created_at: i64,
    pub updated_at: i64,
}

const ORDER_COLS: &str = "id, account_id, order_id, item_id, sku_name, quantity, buyer_id, \
    buyer_nick, source_type, status, key_count, retry_count, max_retries, last_error, \
    completed_at, created_at, updated_at";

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
            created_at: $r.try_get("created_at")?,
            updated_at: $r.try_get("updated_at")?,
        })
    };
}

pub async fn list_orders(
    State(state): State<AppState>,
    Query(q): Query<OrderListQuery>,
) -> Result<Json<Vec<OrderSummaryView>>, ApiError> {
    let limit = q.limit.unwrap_or(50).clamp(1, 200);
    let attention = q.attention.unwrap_or(false);

    let out = match &state.pool {
        DbPool::Sqlite(p) => {
            let mut sql = format!("SELECT {ORDER_COLS} FROM delivery_records WHERE 1=1");
            if q.account_id.is_some() {
                sql.push_str(" AND account_id = ?");
            }
            if attention {
                sql.push_str(" AND status IN ('manual_intervention_required', 'delivery_failed', 'retry_pending')");
            } else if q.status.is_some() {
                sql.push_str(" AND status = ?");
            }
            sql.push_str(" ORDER BY updated_at DESC LIMIT ?");
            let mut query = sqlx::query(&sql);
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
            let mut sql = format!("SELECT {ORDER_COLS} FROM delivery_records WHERE 1=1");
            let mut idx = 1usize;
            if q.account_id.is_some() {
                sql.push_str(&format!(" AND account_id = ${idx}"));
                idx += 1;
            }
            if attention {
                sql.push_str(" AND status IN ('manual_intervention_required', 'delivery_failed', 'retry_pending')");
            } else if q.status.is_some() {
                sql.push_str(&format!(" AND status = ${idx}"));
                idx += 1;
            }
            sql.push_str(&format!(" ORDER BY updated_at DESC LIMIT ${idx}"));
            let mut query = sqlx::query(&sql);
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
    Path(order_id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let record = state
        .delivery
        .repo()
        .get_record_by_order(&order_id)
        .await?
        .ok_or_else(|| ApiError::NotFound(format!("订单 {order_id} 不存在")))?;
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
        DeliveryOutcome::Completed { key_count, .. } => ("completed", json!({ "key_count": key_count })),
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

pub async fn run_reconcile_now(State(state): State<AppState>) -> Result<Json<Value>, ApiError> {
    let report = state.reconciler.run_once().await?;
    Ok(Json(json!({
        "polled_accounts": report.polled_accounts,
        "discovered_pending_orders": report.discovered_pending_orders,
        "retried_records": report.retried_records,
        "completed": report.completed,
        "failed": report.failed,
        "escalated": report.escalated,
    })))
}
