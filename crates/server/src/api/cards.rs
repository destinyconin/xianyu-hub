//! 卡密分组管理、批量去重导入、打码查询、卡密作废与商品 SKU 发货绑定接口。

use axum::extract::{Path, Query, State};
use axum::Json;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sqlx::Row;
use xh_delivery::{ImportSummary, StockSummary, UpsertBindingInput};
use xh_domain::crypto::aad;
use xh_domain::delivery::DeliverySourceType;
use xh_domain::redact::mask_middle;
use xh_domain::time::now_ms;
use xh_storage::DbPool;

use crate::api::error::ApiError;
use crate::api::state::AppState;

#[derive(Serialize)]
pub struct CardGroupWithStock {
    pub id: i64,
    pub name: String,
    pub description: Option<String>,
    pub low_stock_threshold: i64,
    pub stock: StockSummary,
}

pub async fn list_card_groups(
    State(state): State<AppState>,
) -> Result<Json<Vec<CardGroupWithStock>>, ApiError> {
    let rows: Vec<(i64, String, Option<String>, i64)> = match &state.pool {
        DbPool::Sqlite(p) => {
            sqlx::query_as("SELECT id, name, description, low_stock_threshold FROM card_groups ORDER BY id ASC")
                .fetch_all(p)
                .await?
        }
        DbPool::Postgres(p) => {
            sqlx::query_as("SELECT id, name, description, low_stock_threshold FROM card_groups ORDER BY id ASC")
                .fetch_all(p)
                .await?
        }
    };

    let mut out = Vec::with_capacity(rows.len());
    for (id, name, description, low_stock_threshold) in rows {
        let stock = state.delivery.stock_summary(id).await?;
        out.push(CardGroupWithStock {
            id,
            name,
            description,
            low_stock_threshold,
            stock,
        });
    }
    Ok(Json(out))
}

#[derive(Deserialize)]
pub struct CreateCardGroupRequest {
    pub name: String,
    pub description: Option<String>,
    #[serde(default = "default_threshold")]
    pub low_stock_threshold: i64,
}

fn default_threshold() -> i64 {
    5
}

pub async fn create_card_group(
    State(state): State<AppState>,
    Json(req): Json<CreateCardGroupRequest>,
) -> Result<Json<Value>, ApiError> {
    let name = req.name.trim();
    if name.is_empty() {
        return Err(ApiError::BadRequest("卡密分组名称不能为空".into()));
    }
    let group = state
        .delivery
        .create_card_group(name, req.description.as_deref(), req.low_stock_threshold)
        .await?;
    Ok(Json(serde_json::to_value(group).unwrap_or_default()))
}

#[derive(Deserialize)]
pub struct ImportCardsRequest {
    /// 支持字符串数组 `lines`，或按行分隔的大文本 `text`（二选一）。
    #[serde(default)]
    pub lines: Vec<String>,
    pub text: Option<String>,
    pub import_batch: Option<String>,
}

pub async fn import_cards(
    State(state): State<AppState>,
    Path(group_id): Path<i64>,
    Json(req): Json<ImportCardsRequest>,
) -> Result<Json<ImportSummary>, ApiError> {
    let mut lines = req.lines;
    if let Some(txt) = req.text {
        lines.extend(txt.lines().map(str::to_owned));
    }
    let summary = state
        .delivery
        .import_cards(group_id, &lines, req.import_batch.as_deref())
        .await?;
    Ok(Json(summary))
}

#[derive(Deserialize)]
pub struct ListKeysQuery {
    pub status: Option<String>,
    pub limit: Option<i64>,
    pub offset: Option<i64>,
}

#[derive(Serialize)]
pub struct CardKeyMaskedView {
    pub id: i64,
    pub group_id: i64,
    /// 前后各保留 2 位字符的脱敏预览，防止后台接口大面积泄密。
    pub secret_masked: String,
    pub status: String,
    pub bound_order_id: Option<String>,
    pub import_batch: Option<String>,
    pub allocated_at: Option<i64>,
    pub delivered_at: Option<i64>,
    pub created_at: i64,
}

pub async fn list_card_keys(
    State(state): State<AppState>,
    Path(group_id): Path<i64>,
    Query(q): Query<ListKeysQuery>,
) -> Result<Json<Vec<CardKeyMaskedView>>, ApiError> {
    let limit = q.limit.unwrap_or(50).clamp(1, 500);
    let offset = q.offset.unwrap_or(0).max(0);

    macro_rules! decode_key {
        ($r:expr) => {{
            let enc: Vec<u8> = $r.try_get("secret_enc")?;
            let masked = state
                .crypto
                .decrypt_string(&enc, aad::CARD_SECRET)
                .map(|s| mask_middle(&s, 2))
                .unwrap_or_else(|_| "***".to_owned());
            Ok::<CardKeyMaskedView, ApiError>(CardKeyMaskedView {
                id: $r.try_get("id")?,
                group_id: $r.try_get("group_id")?,
                secret_masked: masked,
                status: $r.try_get("status")?,
                bound_order_id: $r.try_get("bound_order_id")?,
                import_batch: $r.try_get("import_batch")?,
                allocated_at: $r.try_get("allocated_at")?,
                delivered_at: $r.try_get("delivered_at")?,
                created_at: $r.try_get("created_at")?,
            })
        }};
    }

    let out = match &state.pool {
        DbPool::Sqlite(p) => {
            let rows = if let Some(st) = q.status.as_deref() {
                sqlx::query(
                    "SELECT id, group_id, secret_enc, status, bound_order_id, import_batch, allocated_at, delivered_at, created_at \
                     FROM card_keys WHERE group_id = ? AND status = ? ORDER BY id DESC LIMIT ? OFFSET ?",
                )
                .bind(group_id)
                .bind(st)
                .bind(limit)
                .bind(offset)
                .fetch_all(p)
                .await?
            } else {
                sqlx::query(
                    "SELECT id, group_id, secret_enc, status, bound_order_id, import_batch, allocated_at, delivered_at, created_at \
                     FROM card_keys WHERE group_id = ? ORDER BY id DESC LIMIT ? OFFSET ?",
                )
                .bind(group_id)
                .bind(limit)
                .bind(offset)
                .fetch_all(p)
                .await?
            };
            rows.into_iter()
                .map(|r| decode_key!(r))
                .collect::<Result<Vec<_>, _>>()?
        }
        DbPool::Postgres(p) => {
            let rows = if let Some(st) = q.status.as_deref() {
                sqlx::query(
                    "SELECT id, group_id, secret_enc, status, bound_order_id, import_batch, allocated_at, delivered_at, created_at \
                     FROM card_keys WHERE group_id = $1 AND status = $2 ORDER BY id DESC LIMIT $3 OFFSET $4",
                )
                .bind(group_id)
                .bind(st)
                .bind(limit)
                .bind(offset)
                .fetch_all(p)
                .await?
            } else {
                sqlx::query(
                    "SELECT id, group_id, secret_enc, status, bound_order_id, import_batch, allocated_at, delivered_at, created_at \
                     FROM card_keys WHERE group_id = $1 ORDER BY id DESC LIMIT $2 OFFSET $3",
                )
                .bind(group_id)
                .bind(limit)
                .bind(offset)
                .fetch_all(p)
                .await?
            };
            rows.into_iter()
                .map(|r| decode_key!(r))
                .collect::<Result<Vec<_>, _>>()?
        }
    };

    Ok(Json(out))
}

pub async fn void_card_key(
    State(state): State<AppState>,
    Path(card_key_id): Path<i64>,
) -> Result<Json<Value>, ApiError> {
    state
        .delivery
        .repo()
        .void_card_key(card_key_id, now_ms())
        .await?;
    Ok(Json(json!({ "id": card_key_id, "status": "voided" })))
}

#[derive(Serialize)]
pub struct BindingView {
    pub id: i64,
    pub account_id: i64,
    pub item_id: String,
    pub sku_key: String,
    pub source_type: String,
    pub card_group_id: Option<i64>,
    pub keys_per_unit: i64,
    pub has_fixed_content: bool,
    pub fixed_image_url: Option<String>,
    pub external_api_url: Option<String>,
    pub has_external_secret: bool,
    pub external_timeout_ms: i64,
    pub message_template: String,
    pub enabled: bool,
}

pub async fn list_bindings(
    State(state): State<AppState>,
) -> Result<Json<Vec<BindingView>>, ApiError> {
    let sql = "SELECT id, account_id, item_id, sku_key, source_type, card_group_id, keys_per_unit, \
               (fixed_content_enc IS NOT NULL) AS has_fixed_content, fixed_image_url, \
               external_api_url, (external_api_secret_enc IS NOT NULL) AS has_external_secret, \
               external_timeout_ms, message_template, enabled \
               FROM delivery_bindings ORDER BY id ASC";
    macro_rules! map_b {
        ($r:expr) => {
            Ok::<BindingView, ApiError>(BindingView {
                id: $r.try_get("id")?,
                account_id: $r.try_get("account_id")?,
                item_id: $r.try_get("item_id")?,
                sku_key: $r.try_get("sku_key")?,
                source_type: $r.try_get("source_type")?,
                card_group_id: $r.try_get("card_group_id")?,
                keys_per_unit: $r.try_get("keys_per_unit")?,
                has_fixed_content: $r.try_get("has_fixed_content")?,
                fixed_image_url: $r.try_get("fixed_image_url")?,
                external_api_url: $r.try_get("external_api_url")?,
                has_external_secret: $r.try_get("has_external_secret")?,
                external_timeout_ms: $r.try_get("external_timeout_ms")?,
                message_template: $r.try_get("message_template")?,
                enabled: $r.try_get("enabled")?,
            })
        };
    }

    let out = match &state.pool {
        DbPool::Sqlite(p) => sqlx::query(sql)
            .fetch_all(p)
            .await?
            .into_iter()
            .map(|r| map_b!(r))
            .collect::<Result<Vec<_>, _>>()?,
        DbPool::Postgres(p) => sqlx::query(sql)
            .fetch_all(p)
            .await?
            .into_iter()
            .map(|r| map_b!(r))
            .collect::<Result<Vec<_>, _>>()?,
    };
    Ok(Json(out))
}

#[derive(Deserialize)]
pub struct UpsertBindingRequest {
    pub account_id: i64,
    pub item_id: String,
    #[serde(default)]
    pub sku_key: String,
    pub source_type: String,
    pub card_group_id: Option<i64>,
    #[serde(default = "default_one")]
    pub keys_per_unit: i64,
    pub fixed_content: Option<String>,
    pub fixed_image_url: Option<String>,
    pub external_api_url: Option<String>,
    pub external_api_secret: Option<String>,
    pub external_timeout_ms: Option<i64>,
    #[serde(default = "default_tpl")]
    pub message_template: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

fn default_one() -> i64 {
    1
}
fn default_tpl() -> String {
    "{card_keys}".into()
}
fn default_true() -> bool {
    true
}

pub async fn upsert_binding(
    State(state): State<AppState>,
    Json(req): Json<UpsertBindingRequest>,
) -> Result<Json<BindingView>, ApiError> {
    let source_type: DeliverySourceType = req.source_type.parse()?;
    let b = state
        .delivery
        .upsert_binding(&UpsertBindingInput {
            account_id: req.account_id,
            item_id: req.item_id,
            sku_key: req.sku_key,
            source_type,
            card_group_id: req.card_group_id,
            keys_per_unit: req.keys_per_unit,
            fixed_content: req.fixed_content,
            fixed_image_url: req.fixed_image_url,
            external_api_url: req.external_api_url,
            external_api_secret: req.external_api_secret,
            external_timeout_ms: req.external_timeout_ms,
            message_template: req.message_template,
            enabled: req.enabled,
        })
        .await?;

    Ok(Json(BindingView {
        id: b.id,
        account_id: b.account_id,
        item_id: b.item_id,
        sku_key: b.sku_key,
        source_type: b.source_type.as_str().to_owned(),
        card_group_id: b.card_group_id,
        keys_per_unit: b.keys_per_unit,
        has_fixed_content: b.fixed_content_enc.is_some(),
        fixed_image_url: b.fixed_image_url,
        external_api_url: b.external_api_url,
        has_external_secret: b.external_api_secret_enc.is_some(),
        external_timeout_ms: b.external_timeout_ms,
        message_template: b.message_template,
        enabled: b.enabled,
    }))
}

pub async fn delete_binding(
    State(state): State<AppState>,
    Path(id): Path<i64>,
) -> Result<Json<Value>, ApiError> {
    let affected = match &state.pool {
        DbPool::Sqlite(p) => sqlx::query("DELETE FROM delivery_bindings WHERE id = ?")
            .bind(id)
            .execute(p)
            .await?
            .rows_affected(),
        DbPool::Postgres(p) => sqlx::query("DELETE FROM delivery_bindings WHERE id = $1")
            .bind(id)
            .execute(p)
            .await?
            .rows_affected(),
    };
    if affected == 0 {
        return Err(ApiError::NotFound(format!("发货绑定 {id} 不存在")));
    }
    Ok(Json(json!({ "id": id, "deleted": true })))
}

pub async fn delete_card_group(
    State(state): State<AppState>,
    Path(id): Path<i64>,
) -> Result<Json<Value>, ApiError> {
    let affected = match &state.pool {
        DbPool::Sqlite(p) => sqlx::query("DELETE FROM card_groups WHERE id = ?")
            .bind(id)
            .execute(p)
            .await?
            .rows_affected(),
        DbPool::Postgres(p) => sqlx::query("DELETE FROM card_groups WHERE id = $1")
            .bind(id)
            .execute(p)
            .await?
            .rows_affected(),
    };
    if affected == 0 {
        return Err(ApiError::NotFound(format!("卡密分组 {id} 不存在")));
    }
    Ok(Json(json!({ "id": id, "deleted": true })))
}
