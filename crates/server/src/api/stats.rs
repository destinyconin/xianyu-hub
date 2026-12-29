//! 系统健康检查、总览统计与告警管理接口（含多用户数据隔离）。

use axum::extract::{Extension, Path, Query, State};
use axum::Json;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sqlx::Row;
use xh_delivery::StockSummary;
use xh_domain::account::AccountStatus;
use xh_domain::time::now_ms;
use xh_storage::DbPool;
use xh_supervisor::AccountRuntimeSnapshot;

use crate::api::auth::{ensure_account_access, list_owned_account_ids, AuthUser};
use crate::api::error::ApiError;
use crate::api::state::AppState;

pub async fn healthz(State(state): State<AppState>) -> Result<Json<Value>, ApiError> {
    state.pool.health_check().await?;
    Ok(Json(json!({
        "status": "ok",
        "db_kind": format!("{:?}", state.pool.kind()).to_lowercase(),
        "desktop_mode": state.is_desktop_mode(),
        "uptime_ms": (now_ms() - state.started_at_ms).max(0),
        "version": env!("CARGO_PKG_VERSION"),
    })))
}

#[derive(Serialize)]
pub struct AccountStatusCounts {
    pub total_managed: usize,
    pub online: usize,
    pub risk_paused: usize,
    pub paused: usize,
    pub reconnecting: usize,
    pub offline: usize,
}

#[derive(Serialize)]
pub struct OverviewStats {
    pub accounts_summary: AccountStatusCounts,
    pub accounts: Vec<AccountRuntimeSnapshot>,
    pub today_delivered_orders: i64,
    pub today_delivered_keys: i64,
    pub today_failed_orders: i64,
    pub manual_intervention_orders: i64,
    pub retry_pending_orders: i64,
    pub unacknowledged_alerts: i64,
    pub card_stocks: Vec<StockSummary>,
}

/// 今日 UTC 零点毫秒时间戳（供统计「今日自动发货数」）。
fn today_start_ms(now: i64) -> i64 {
    const DAY_MS: i64 = 86_400_000;
    (now / DAY_MS) * DAY_MS
}

pub async fn overview(
    State(state): State<AppState>,
    Extension(user): Extension<AuthUser>,
) -> Result<Json<OverviewStats>, ApiError> {
    let all_snapshots = state.supervisor.list_snapshots();
    let snapshots: Vec<AccountRuntimeSnapshot> = if user.is_admin() {
        all_snapshots
    } else {
        let owned = list_owned_account_ids(&state.pool, user.id).await?;
        all_snapshots
            .into_iter()
            .filter(|s| owned.contains(&s.account_id))
            .collect()
    };

    let mut counts = AccountStatusCounts {
        total_managed: snapshots.len(),
        online: 0,
        risk_paused: 0,
        paused: 0,
        reconnecting: 0,
        offline: 0,
    };
    for s in &snapshots {
        match s.status {
            AccountStatus::Online => counts.online += 1,
            AccountStatus::RiskPaused => counts.risk_paused += 1,
            AccountStatus::Paused | AccountStatus::Disabled => counts.paused += 1,
            AccountStatus::Connecting | AccountStatus::Reconnecting => counts.reconnecting += 1,
            AccountStatus::Offline => counts.offline += 1,
        }
    }

    let start_of_day = today_start_ms(now_ms());

    let (today_orders, today_keys, today_failed, manual_cnt, retry_cnt, unack_alerts, group_pairs): (
        i64,
        i64,
        i64,
        i64,
        i64,
        i64,
        Vec<(i64, i64)>,
    ) = match &state.pool {
        DbPool::Sqlite(p) => {
            if user.is_admin() {
                let (to, tk): (i64, i64) = sqlx::query_as(
                    "SELECT COUNT(*), COALESCE(SUM(key_count), 0) FROM delivery_records \
                     WHERE status = 'completed' AND completed_at >= ?",
                )
                .bind(start_of_day)
                .fetch_one(p)
                .await?;
                let tf: i64 = sqlx::query_scalar(
                    "SELECT COUNT(*) FROM delivery_records \
                     WHERE status IN ('delivery_failed', 'manual_intervention_required') AND updated_at >= ?",
                )
                .bind(start_of_day)
                .fetch_one(p)
                .await?;
                let mc: i64 = sqlx::query_scalar(
                    "SELECT COUNT(*) FROM delivery_records WHERE status = 'manual_intervention_required'",
                )
                .fetch_one(p)
                .await?;
                let rc: i64 = sqlx::query_scalar(
                    "SELECT COUNT(*) FROM delivery_records WHERE status IN ('retry_pending', 'delivery_failed')",
                )
                .fetch_one(p)
                .await?;
                let ua: i64 = sqlx::query_scalar(
                    "SELECT COUNT(*) FROM alert_logs WHERE acknowledged = FALSE",
                )
                .fetch_one(p)
                .await?;
                let gids: Vec<(i64, i64)> = sqlx::query_as(
                    "SELECT id, low_stock_threshold FROM card_groups ORDER BY id ASC",
                )
                .fetch_all(p)
                .await?;
                (to, tk, tf, mc, rc, ua, gids)
            } else {
                let (to, tk): (i64, i64) = sqlx::query_as(
                    "SELECT COUNT(*), COALESCE(SUM(r.key_count), 0) FROM delivery_records r \
                     INNER JOIN accounts a ON a.id = r.account_id \
                     WHERE a.owner_user_id = ? AND r.status = 'completed' AND r.completed_at >= ?",
                )
                .bind(user.id)
                .bind(start_of_day)
                .fetch_one(p)
                .await?;
                let tf: i64 = sqlx::query_scalar(
                    "SELECT COUNT(*) FROM delivery_records r \
                     INNER JOIN accounts a ON a.id = r.account_id \
                     WHERE a.owner_user_id = ? AND r.status IN ('delivery_failed', 'manual_intervention_required') AND r.updated_at >= ?",
                )
                .bind(user.id)
                .bind(start_of_day)
                .fetch_one(p)
                .await?;
                let mc: i64 = sqlx::query_scalar(
                    "SELECT COUNT(*) FROM delivery_records r \
                     INNER JOIN accounts a ON a.id = r.account_id \
                     WHERE a.owner_user_id = ? AND r.status = 'manual_intervention_required'",
                )
                .bind(user.id)
                .fetch_one(p)
                .await?;
                let rc: i64 = sqlx::query_scalar(
                    "SELECT COUNT(*) FROM delivery_records r \
                     INNER JOIN accounts a ON a.id = r.account_id \
                     WHERE a.owner_user_id = ? AND r.status IN ('retry_pending', 'delivery_failed')",
                )
                .bind(user.id)
                .fetch_one(p)
                .await?;
                let ua: i64 = sqlx::query_scalar(
                    "SELECT COUNT(*) FROM alert_logs al \
                     INNER JOIN accounts a ON a.id = al.account_id \
                     WHERE a.owner_user_id = ? AND al.acknowledged = FALSE",
                )
                .bind(user.id)
                .fetch_one(p)
                .await?;
                let gids: Vec<(i64, i64)> = sqlx::query_as(
                    "SELECT id, low_stock_threshold FROM card_groups WHERE owner_user_id = ? ORDER BY id ASC",
                )
                .bind(user.id)
                .fetch_all(p)
                .await?;
                (to, tk, tf, mc, rc, ua, gids)
            }
        }
        DbPool::Postgres(p) => {
            if user.is_admin() {
                let (to, tk): (i64, i64) = sqlx::query_as(
                    "SELECT COUNT(*), COALESCE(SUM(key_count), 0)::BIGINT FROM delivery_records \
                     WHERE status = 'completed' AND completed_at >= $1",
                )
                .bind(start_of_day)
                .fetch_one(p)
                .await?;
                let tf: i64 = sqlx::query_scalar(
                    "SELECT COUNT(*) FROM delivery_records \
                     WHERE status IN ('delivery_failed', 'manual_intervention_required') AND updated_at >= $1",
                )
                .bind(start_of_day)
                .fetch_one(p)
                .await?;
                let mc: i64 = sqlx::query_scalar(
                    "SELECT COUNT(*) FROM delivery_records WHERE status = 'manual_intervention_required'",
                )
                .fetch_one(p)
                .await?;
                let rc: i64 = sqlx::query_scalar(
                    "SELECT COUNT(*) FROM delivery_records WHERE status IN ('retry_pending', 'delivery_failed')",
                )
                .fetch_one(p)
                .await?;
                let ua: i64 = sqlx::query_scalar(
                    "SELECT COUNT(*) FROM alert_logs WHERE acknowledged = FALSE",
                )
                .fetch_one(p)
                .await?;
                let gids: Vec<(i64, i64)> = sqlx::query_as(
                    "SELECT id, low_stock_threshold FROM card_groups ORDER BY id ASC",
                )
                .fetch_all(p)
                .await?;
                (to, tk, tf, mc, rc, ua, gids)
            } else {
                let (to, tk): (i64, i64) = sqlx::query_as(
                    "SELECT COUNT(*), COALESCE(SUM(r.key_count), 0)::BIGINT FROM delivery_records r \
                     INNER JOIN accounts a ON a.id = r.account_id \
                     WHERE a.owner_user_id = $1 AND r.status = 'completed' AND r.completed_at >= $2",
                )
                .bind(user.id)
                .bind(start_of_day)
                .fetch_one(p)
                .await?;
                let tf: i64 = sqlx::query_scalar(
                    "SELECT COUNT(*) FROM delivery_records r \
                     INNER JOIN accounts a ON a.id = r.account_id \
                     WHERE a.owner_user_id = $1 AND r.status IN ('delivery_failed', 'manual_intervention_required') AND r.updated_at >= $2",
                )
                .bind(user.id)
                .bind(start_of_day)
                .fetch_one(p)
                .await?;
                let mc: i64 = sqlx::query_scalar(
                    "SELECT COUNT(*) FROM delivery_records r \
                     INNER JOIN accounts a ON a.id = r.account_id \
                     WHERE a.owner_user_id = $1 AND r.status = 'manual_intervention_required'",
                )
                .bind(user.id)
                .fetch_one(p)
                .await?;
                let rc: i64 = sqlx::query_scalar(
                    "SELECT COUNT(*) FROM delivery_records r \
                     INNER JOIN accounts a ON a.id = r.account_id \
                     WHERE a.owner_user_id = $1 AND r.status IN ('retry_pending', 'delivery_failed')",
                )
                .bind(user.id)
                .fetch_one(p)
                .await?;
                let ua: i64 = sqlx::query_scalar(
                    "SELECT COUNT(*) FROM alert_logs al \
                     INNER JOIN accounts a ON a.id = al.account_id \
                     WHERE a.owner_user_id = $1 AND al.acknowledged = FALSE",
                )
                .bind(user.id)
                .fetch_one(p)
                .await?;
                let gids: Vec<(i64, i64)> = sqlx::query_as(
                    "SELECT id, low_stock_threshold FROM card_groups WHERE owner_user_id = $1 ORDER BY id ASC",
                )
                .bind(user.id)
                .fetch_all(p)
                .await?;
                (to, tk, tf, mc, rc, ua, gids)
            }
        }
    };

    let card_stocks = state.delivery.stock_summaries_batch(&group_pairs).await?;

    Ok(Json(OverviewStats {
        accounts_summary: counts,
        accounts: snapshots,
        today_delivered_orders: today_orders,
        today_delivered_keys: today_keys,
        today_failed_orders: today_failed,
        manual_intervention_orders: manual_cnt,
        retry_pending_orders: retry_cnt,
        unacknowledged_alerts: unack_alerts,
        card_stocks,
    }))
}

#[derive(Deserialize)]
pub struct AlertListQuery {
    pub account_id: Option<i64>,
    pub category: Option<String>,
    pub unacknowledged: Option<bool>,
    pub limit: Option<i64>,
}

#[derive(Serialize)]
pub struct AlertLogView {
    pub id: i64,
    pub account_id: Option<i64>,
    pub level: String,
    pub category: String,
    pub title: String,
    pub content: String,
    pub channels: String,
    pub sent_ok: bool,
    pub error: Option<String>,
    pub acknowledged: bool,
    pub created_at: i64,
}

pub async fn list_alerts(
    State(state): State<AppState>,
    Extension(user): Extension<AuthUser>,
    Query(q): Query<AlertListQuery>,
) -> Result<Json<Vec<AlertLogView>>, ApiError> {
    if let Some(aid) = q.account_id {
        ensure_account_access(&state.pool, &user, aid).await?;
    }
    let limit = q.limit.unwrap_or(50).clamp(1, 200);
    let only_unack = q.unacknowledged.unwrap_or(false);

    macro_rules! map_alert {
        ($r:expr) => {
            Ok::<AlertLogView, sqlx::Error>(AlertLogView {
                id: $r.try_get("id")?,
                account_id: $r.try_get("account_id")?,
                level: $r.try_get("level")?,
                category: $r.try_get("category")?,
                title: $r.try_get("title")?,
                content: $r.try_get("content")?,
                channels: $r.try_get("channels")?,
                sent_ok: $r.try_get("sent_ok")?,
                error: $r.try_get("error")?,
                acknowledged: $r.try_get("acknowledged")?,
                created_at: $r.try_get("created_at")?,
            })
        };
    }

    let out: Vec<AlertLogView> = match &state.pool {
        DbPool::Sqlite(p) => {
            let mut sql = if user.is_admin() {
                "SELECT al.id, al.account_id, al.level, al.category, al.title, al.content, \
                 al.channels, al.sent_ok, al.error, al.acknowledged, al.created_at \
                 FROM alert_logs al WHERE 1=1"
                    .to_owned()
            } else {
                "SELECT al.id, al.account_id, al.level, al.category, al.title, al.content, \
                 al.channels, al.sent_ok, al.error, al.acknowledged, al.created_at \
                 FROM alert_logs al INNER JOIN accounts a ON a.id = al.account_id \
                 WHERE a.owner_user_id = ?"
                    .to_owned()
            };
            if q.account_id.is_some() {
                sql.push_str(" AND al.account_id = ?");
            }
            if q.category.is_some() {
                sql.push_str(" AND al.category = ?");
            }
            if only_unack {
                sql.push_str(" AND al.acknowledged = FALSE");
            }
            sql.push_str(" ORDER BY al.id DESC LIMIT ?");
            let mut query = sqlx::query(&sql);
            if !user.is_admin() {
                query = query.bind(user.id);
            }
            if let Some(aid) = q.account_id {
                query = query.bind(aid);
            }
            if let Some(cat) = q.category.as_deref() {
                query = query.bind(cat);
            }
            query
                .bind(limit)
                .fetch_all(p)
                .await?
                .into_iter()
                .map(|r| map_alert!(r))
                .collect::<Result<Vec<_>, _>>()?
        }
        DbPool::Postgres(p) => {
            let mut idx = 1usize;
            let mut sql = if user.is_admin() {
                "SELECT al.id, al.account_id, al.level, al.category, al.title, al.content, \
                 al.channels, al.sent_ok, al.error, al.acknowledged, al.created_at \
                 FROM alert_logs al WHERE 1=1"
                    .to_owned()
            } else {
                idx += 1;
                "SELECT al.id, al.account_id, al.level, al.category, al.title, al.content, \
                 al.channels, al.sent_ok, al.error, al.acknowledged, al.created_at \
                 FROM alert_logs al INNER JOIN accounts a ON a.id = al.account_id \
                 WHERE a.owner_user_id = $1"
                    .to_owned()
            };
            if q.account_id.is_some() {
                sql.push_str(&format!(" AND al.account_id = ${idx}"));
                idx += 1;
            }
            if q.category.is_some() {
                sql.push_str(&format!(" AND al.category = ${idx}"));
                idx += 1;
            }
            if only_unack {
                sql.push_str(" AND al.acknowledged = FALSE");
            }
            sql.push_str(&format!(" ORDER BY al.id DESC LIMIT ${idx}"));
            let mut query = sqlx::query(&sql);
            if !user.is_admin() {
                query = query.bind(user.id);
            }
            if let Some(aid) = q.account_id {
                query = query.bind(aid);
            }
            if let Some(cat) = q.category.as_deref() {
                query = query.bind(cat);
            }
            query
                .bind(limit)
                .fetch_all(p)
                .await?
                .into_iter()
                .map(|r| map_alert!(r))
                .collect::<Result<Vec<_>, _>>()?
        }
    };

    Ok(Json(out))
}

pub async fn ack_alert(
    State(state): State<AppState>,
    Extension(user): Extension<AuthUser>,
    Path(id): Path<i64>,
) -> Result<Json<Value>, ApiError> {
    if !user.is_admin() {
        let acc_opt: Option<Option<i64>> = match &state.pool {
            DbPool::Sqlite(p) => {
                sqlx::query_scalar("SELECT account_id FROM alert_logs WHERE id = ?")
                    .bind(id)
                    .fetch_optional(p)
                    .await?
            }
            DbPool::Postgres(p) => {
                sqlx::query_scalar("SELECT account_id FROM alert_logs WHERE id = $1")
                    .bind(id)
                    .fetch_optional(p)
                    .await?
            }
        };
        match acc_opt {
            None => return Err(ApiError::NotFound(format!("告警 {id} 不存在"))),
            Some(Some(aid)) => ensure_account_access(&state.pool, &user, aid).await?,
            Some(None) => return Err(ApiError::Forbidden("无权操作全局系统告警".into())),
        }
    }

    let affected = match &state.pool {
        DbPool::Sqlite(p) => {
            sqlx::query("UPDATE alert_logs SET acknowledged = TRUE WHERE id = ?")
                .bind(id)
                .execute(p)
                .await?
                .rows_affected()
        }
        DbPool::Postgres(p) => {
            sqlx::query("UPDATE alert_logs SET acknowledged = TRUE WHERE id = $1")
                .bind(id)
                .execute(p)
                .await?
                .rows_affected()
        }
    };
    if affected == 0 {
        return Err(ApiError::NotFound(format!("告警 {id} 不存在")));
    }
    Ok(Json(json!({ "id": id, "acknowledged": true })))
}
