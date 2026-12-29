//! 卡密分组管理、批量去重导入、打码查询、卡密作废与商品 SKU 发货绑定接口（含多用户归属隔离）。

use axum::extract::{Extension, Path, Query, State};
use axum::http::header::{CACHE_CONTROL, PRAGMA};
use axum::response::IntoResponse;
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

use crate::api::auth::{
    ensure_account_access, ensure_binding_access, ensure_card_group_access, ensure_card_key_access,
    AuthUser,
};
use crate::api::error::ApiError;
use crate::api::state::AppState;

#[derive(Serialize)]
pub struct CardGroupWithStock {
    pub id: i64,
    pub owner_user_id: Option<i64>,
    pub name: String,
    pub description: Option<String>,
    pub low_stock_threshold: i64,
    pub stock: StockSummary,
}

pub async fn list_card_groups(
    State(state): State<AppState>,
    Extension(user): Extension<AuthUser>,
) -> Result<Json<Vec<CardGroupWithStock>>, ApiError> {
    let rows: Vec<(i64, Option<i64>, String, Option<String>, i64)> = match &state.pool {
        DbPool::Sqlite(p) => {
            if user.is_admin() {
                sqlx::query_as(
                    "SELECT id, owner_user_id, name, description, low_stock_threshold \
                     FROM card_groups ORDER BY id ASC",
                )
                .fetch_all(p)
                .await?
            } else {
                sqlx::query_as(
                    "SELECT id, owner_user_id, name, description, low_stock_threshold \
                     FROM card_groups WHERE owner_user_id = ? ORDER BY id ASC",
                )
                .bind(user.id)
                .fetch_all(p)
                .await?
            }
        }
        DbPool::Postgres(p) => {
            if user.is_admin() {
                sqlx::query_as(
                    "SELECT id, owner_user_id, name, description, low_stock_threshold \
                     FROM card_groups ORDER BY id ASC",
                )
                .fetch_all(p)
                .await?
            } else {
                sqlx::query_as(
                    "SELECT id, owner_user_id, name, description, low_stock_threshold \
                     FROM card_groups WHERE owner_user_id = $1 ORDER BY id ASC",
                )
                .bind(user.id)
                .fetch_all(p)
                .await?
            }
        }
    };

    let group_pairs: Vec<(i64, i64)> = rows.iter().map(|r| (r.0, r.4)).collect();
    let stocks = state.delivery.stock_summaries_batch(&group_pairs).await?;
    let mut stock_map: std::collections::HashMap<i64, StockSummary> =
        stocks.into_iter().map(|s| (s.group_id, s)).collect();

    let mut out = Vec::with_capacity(rows.len());
    for (id, owner_user_id, name, description, low_stock_threshold) in rows {
        let stock = stock_map.remove(&id).unwrap_or(StockSummary {
            group_id: id,
            low_stock_threshold,
            ..Default::default()
        });
        out.push(CardGroupWithStock {
            id,
            owner_user_id,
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
    Extension(user): Extension<AuthUser>,
    Json(req): Json<CreateCardGroupRequest>,
) -> Result<Json<Value>, ApiError> {
    let name = req.name.trim();
    if name.is_empty() {
        return Err(ApiError::BadRequest("卡密分组名称不能为空".into()));
    }
    let group = state
        .delivery
        .create_card_group_with_owner(
            Some(user.id),
            name,
            req.description.as_deref(),
            req.low_stock_threshold,
        )
        .await?;
    Ok(Json(serde_json::to_value(group).unwrap_or_default()))
}

#[derive(Deserialize)]
pub struct UpdateCardGroupRequest {
    pub name: Option<String>,
    pub description: Option<String>,
    pub low_stock_threshold: Option<i64>,
}

pub async fn update_card_group(
    State(state): State<AppState>,
    Extension(user): Extension<AuthUser>,
    Path(group_id): Path<i64>,
    Json(req): Json<UpdateCardGroupRequest>,
) -> Result<Json<Value>, ApiError> {
    ensure_card_group_access(&state.pool, &user, group_id).await?;
    if let Some(ref raw_name) = req.name {
        if raw_name.trim().is_empty() {
            return Err(ApiError::BadRequest("卡密分组名称不能为空".into()));
        }
    }
    let desc_update = req.description.as_ref().map(|d| {
        let trimmed = d.trim();
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed)
        }
    });
    let updated = state
        .delivery
        .update_card_group(
            group_id,
            req.name.as_deref(),
            desc_update,
            req.low_stock_threshold,
        )
        .await?
        .ok_or_else(|| ApiError::NotFound(format!("卡密分组 {group_id} 不存在")))?;
    Ok(Json(serde_json::to_value(updated).unwrap_or_default()))
}

#[derive(Deserialize)]
pub struct ImportCardsRequest {
    /// 支持字符串数组 `lines`，或按行分隔的大文本 `text`（二选一）。
    #[serde(default)]
    pub lines: Vec<String>,
    pub text: Option<String>,
    pub import_batch: Option<String>,
    /// 是否允许重复导入（开启后按 `repeat_count` 重复写入相同卡密，跳过盲索引去重）。
    #[serde(default)]
    pub allow_duplicate: bool,
    /// 允许重复导入时，每条非空卡密重复写入的次数（1~10000）。
    #[serde(default = "default_one_usize")]
    pub repeat_count: usize,
}

fn default_one_usize() -> usize {
    1
}

pub async fn import_cards(
    State(state): State<AppState>,
    Extension(user): Extension<AuthUser>,
    Path(group_id): Path<i64>,
    Json(req): Json<ImportCardsRequest>,
) -> Result<Json<ImportSummary>, ApiError> {
    ensure_card_group_access(&state.pool, &user, group_id).await?;
    let mut lines = req.lines;
    if let Some(txt) = req.text {
        lines.extend(txt.lines().map(str::to_owned));
    }
    if req.allow_duplicate && (req.repeat_count == 0 || req.repeat_count > 10_000) {
        return Err(ApiError::BadRequest("重复导入次数必须在 1~10000 之间".into()));
    }
    let summary = state
        .delivery
        .import_cards_with_options(
            group_id,
            &lines,
            req.import_batch.as_deref(),
            req.allow_duplicate,
            req.repeat_count,
        )
        .await?;
    Ok(Json(summary))
}

#[derive(Deserialize)]
pub struct ListKeysQuery {
    pub status: Option<String>,
    pub limit: Option<i64>,
    pub offset: Option<i64>,
    /// 为 true 时附带明文（仅用户主动打开「眼睛」查看开关时传 true，默认严格脱敏）。
    pub reveal: Option<bool>,
}

#[derive(Serialize)]
pub struct CardKeyMaskedView {
    pub id: i64,
    pub group_id: i64,
    /// 前后各保留 2 位字符的脱敏预览，防止后台接口默认泄密。
    pub secret_masked: String,
    /// 仅当请求显式传 `reveal=true` 时返回明文。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub secret_plain: Option<String>,
    pub status: String,
    pub bound_order_id: Option<String>,
    pub import_batch: Option<String>,
    pub allocated_at: Option<i64>,
    pub delivered_at: Option<i64>,
    pub created_at: i64,
}

pub async fn list_card_keys(
    State(state): State<AppState>,
    Extension(user): Extension<AuthUser>,
    Path(group_id): Path<i64>,
    Query(q): Query<ListKeysQuery>,
) -> Result<impl IntoResponse, ApiError> {
    ensure_card_group_access(&state.pool, &user, group_id).await?;
    let limit = q.limit.unwrap_or(50).clamp(1, 500);
    let offset = q.offset.unwrap_or(0).max(0);
    let reveal = q.reveal.unwrap_or(false);

    macro_rules! decode_key {
        ($r:expr) => {{
            let enc: Vec<u8> = $r.try_get("secret_enc")?;
            let decrypted = state.crypto.decrypt_string(&enc, aad::CARD_SECRET).ok();
            let masked = decrypted
                .as_deref()
                .map(|s| mask_middle(s, 2))
                .unwrap_or_else(|| "***".to_owned());
            let plain = if reveal { decrypted } else { None };
            Ok::<CardKeyMaskedView, ApiError>(CardKeyMaskedView {
                id: $r.try_get("id")?,
                group_id: $r.try_get("group_id")?,
                secret_masked: masked,
                secret_plain: plain,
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

    Ok((
        [
            (CACHE_CONTROL, "no-store, no-cache, must-revalidate, max-age=0"),
            (PRAGMA, "no-cache"),
            (
                axum::http::header::HeaderName::from_static("cdn-cache-control"),
                "no-store",
            ),
        ],
        Json(out),
    ))
}

/// 按需查看单张卡密明文（需具备该卡密池归属权限，响应头禁止任何缓存）。
pub async fn reveal_card_key(
    State(state): State<AppState>,
    Extension(user): Extension<AuthUser>,
    Path(card_key_id): Path<i64>,
) -> Result<impl IntoResponse, ApiError> {
    ensure_card_key_access(&state.pool, &user, card_key_id).await?;
    let enc_opt: Option<Vec<u8>> = match &state.pool {
        DbPool::Sqlite(p) => {
            sqlx::query_scalar("SELECT secret_enc FROM card_keys WHERE id = ?")
                .bind(card_key_id)
                .fetch_optional(p)
                .await?
        }
        DbPool::Postgres(p) => {
            sqlx::query_scalar("SELECT secret_enc FROM card_keys WHERE id = $1")
                .bind(card_key_id)
                .fetch_optional(p)
                .await?
        }
    };
    let enc = enc_opt.ok_or_else(|| ApiError::NotFound(format!("卡密 #{card_key_id} 不存在")))?;
    let secret = state.crypto.decrypt_string(&enc, aad::CARD_SECRET)?;
    Ok((
        [
            (CACHE_CONTROL, "no-store, no-cache, must-revalidate, max-age=0"),
            (PRAGMA, "no-cache"),
            (
                axum::http::header::HeaderName::from_static("cdn-cache-control"),
                "no-store",
            ),
        ],
        Json(json!({ "id": card_key_id, "secret": secret })),
    ))
}

pub async fn void_card_key(
    State(state): State<AppState>,
    Extension(user): Extension<AuthUser>,
    Path(card_key_id): Path<i64>,
) -> Result<Json<Value>, ApiError> {
    ensure_card_key_access(&state.pool, &user, card_key_id).await?;
    state
        .delivery
        .repo()
        .void_card_key(card_key_id, now_ms())
        .await?;
    Ok(Json(json!({ "id": card_key_id, "status": "voided" })))
}

/// 删除单张已发出或已作废的卡密。
pub async fn delete_card_key(
    State(state): State<AppState>,
    Extension(user): Extension<AuthUser>,
    Path(card_key_id): Path<i64>,
) -> Result<Json<Value>, ApiError> {
    ensure_card_key_access(&state.pool, &user, card_key_id).await?;
    state.delivery.delete_card_key(card_key_id).await?;
    Ok(Json(json!({ "id": card_key_id, "deleted": true })))
}

#[derive(Deserialize, Default)]
pub struct CleanupCardKeysRequest {
    /// 允许值为 `"delivered"`、`"voided"`；为空时默认两者全部清理。
    #[serde(default)]
    pub statuses: Vec<String>,
}

/// 批量清理分组内已发出与已作废的卡密。
pub async fn cleanup_card_keys(
    State(state): State<AppState>,
    Extension(user): Extension<AuthUser>,
    Path(group_id): Path<i64>,
    body: Option<Json<CleanupCardKeysRequest>>,
) -> Result<Json<Value>, ApiError> {
    ensure_card_group_access(&state.pool, &user, group_id).await?;
    let req = body.map(|b| b.0).unwrap_or_default();
    let (include_delivered, include_voided) = if req.statuses.is_empty() {
        (true, true)
    } else {
        let mut deliv = false;
        let mut voided = false;
        for s in &req.statuses {
            match s.as_str() {
                "delivered" => deliv = true,
                "voided" => voided = true,
                other => {
                    return Err(ApiError::BadRequest(format!(
                        "仅支持清理 delivered 或 voided 状态，不支持：{other}"
                    )));
                }
            }
        }
        (deliv, voided)
    };
    let deleted = state
        .delivery
        .cleanup_card_keys(group_id, include_delivered, include_voided)
        .await?;
    Ok(Json(json!({
        "group_id": group_id,
        "deleted": deleted,
    })))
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
    Extension(user): Extension<AuthUser>,
) -> Result<Json<Vec<BindingView>>, ApiError> {
    let base = "SELECT b.id, b.account_id, b.item_id, b.sku_key, b.source_type, b.card_group_id, b.keys_per_unit, \
                (b.fixed_content_enc IS NOT NULL) AS has_fixed_content, b.fixed_image_url, \
                b.external_api_url, (b.external_api_secret_enc IS NOT NULL) AS has_external_secret, \
                b.external_timeout_ms, b.message_template, b.enabled \
                FROM delivery_bindings b INNER JOIN accounts a ON a.id = b.account_id";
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
        DbPool::Sqlite(p) => {
            if user.is_admin() {
                let sql = format!("{base} ORDER BY b.id ASC");
                sqlx::query(&sql)
                    .fetch_all(p)
                    .await?
                    .into_iter()
                    .map(|r| map_b!(r))
                    .collect::<Result<Vec<_>, _>>()?
            } else {
                let sql = format!("{base} WHERE a.owner_user_id = ? ORDER BY b.id ASC");
                sqlx::query(&sql)
                    .bind(user.id)
                    .fetch_all(p)
                    .await?
                    .into_iter()
                    .map(|r| map_b!(r))
                    .collect::<Result<Vec<_>, _>>()?
            }
        }
        DbPool::Postgres(p) => {
            if user.is_admin() {
                let sql = format!("{base} ORDER BY b.id ASC");
                sqlx::query(&sql)
                    .fetch_all(p)
                    .await?
                    .into_iter()
                    .map(|r| map_b!(r))
                    .collect::<Result<Vec<_>, _>>()?
            } else {
                let sql = format!("{base} WHERE a.owner_user_id = $1 ORDER BY b.id ASC");
                sqlx::query(&sql)
                    .bind(user.id)
                    .fetch_all(p)
                    .await?
                    .into_iter()
                    .map(|r| map_b!(r))
                    .collect::<Result<Vec<_>, _>>()?
            }
        }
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
    Extension(user): Extension<AuthUser>,
    Json(req): Json<UpsertBindingRequest>,
) -> Result<Json<BindingView>, ApiError> {
    // 双向归属校验：账号与卡密池均须归属当前用户（或管理员），防止越权盗用他人卡密池
    ensure_account_access(&state.pool, &user, req.account_id).await?;
    if let Some(gid) = req.card_group_id {
        ensure_card_group_access(&state.pool, &user, gid).await?;
    }

    let source_type: DeliverySourceType = req.source_type.parse()?;
    if source_type == DeliverySourceType::ExternalApi {
        let raw_url = req
            .external_api_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| ApiError::BadRequest("外部 API 发货源必须填写 external_api_url".into()))?;
        xh_delivery::validate_public_url(raw_url, false)
            .await
            .map_err(|msg| ApiError::BadRequest(format!("外部取卡 API 地址不合法：{msg}")))?;
    }
    if let Some(img_url) = req
        .fixed_image_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        xh_delivery::validate_public_url(img_url, false)
            .await
            .map_err(|msg| ApiError::BadRequest(format!("固定图片地址不合法：{msg}")))?;
    }

    let normalized_item_id = crate::api::accounts::extract_item_id_if_url(&req.item_id)
        .ok_or_else(|| ApiError::BadRequest("商品 ID 不能为空".into()))?;

    let b = state
        .delivery
        .upsert_binding(&UpsertBindingInput {
            account_id: req.account_id,
            item_id: normalized_item_id,
            sku_key: req.sku_key.trim().to_owned(),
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
    Extension(user): Extension<AuthUser>,
    Path(id): Path<i64>,
) -> Result<Json<Value>, ApiError> {
    ensure_binding_access(&state.pool, &user, id).await?;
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
    Extension(user): Extension<AuthUser>,
    Path(id): Path<i64>,
) -> Result<Json<Value>, ApiError> {
    ensure_card_group_access(&state.pool, &user, id).await?;
    let affected = match &state.pool {
        DbPool::Sqlite(p) => {
            let mut tx = DbPool::begin_sqlite_immediate(p).await?;
            let bind_cnt: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM delivery_bindings WHERE card_group_id = ?",
            )
            .bind(id)
            .fetch_one(&mut *tx)
            .await?;
            if bind_cnt > 0 {
                return Err(ApiError::Conflict(
                    "该卡密分组存在关联的商品发货绑定，请先解除绑定后再删除".into(),
                ));
            }
            let locked_cnt: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM card_keys \
                 WHERE group_id = ? AND (status IN ('allocated', 'delivered') OR delivery_record_id IS NOT NULL)",
            )
            .bind(id)
            .fetch_one(&mut *tx)
            .await?;
            if locked_cnt > 0 {
                return Err(ApiError::Conflict(
                    "该卡密分组包含已锁定或已发出的历史卡密，禁止删除以保护订单审计记录".into(),
                ));
            }
            sqlx::query("DELETE FROM card_keys WHERE group_id = ? AND status IN ('available', 'voided')")
                .bind(id)
                .execute(&mut *tx)
                .await?;
            let rows = sqlx::query("DELETE FROM card_groups WHERE id = ?")
                .bind(id)
                .execute(&mut *tx)
                .await?
                .rows_affected();
            tx.commit().await?;
            rows
        }
        DbPool::Postgres(p) => {
            let mut tx = DbPool::begin_postgres(p).await?;
            let bind_cnt: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM delivery_bindings WHERE card_group_id = $1",
            )
            .bind(id)
            .fetch_one(&mut *tx)
            .await?;
            if bind_cnt > 0 {
                return Err(ApiError::Conflict(
                    "该卡密分组存在关联的商品发货绑定，请先解除绑定后再删除".into(),
                ));
            }
            let locked_cnt: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM card_keys \
                 WHERE group_id = $1 AND (status IN ('allocated', 'delivered') OR delivery_record_id IS NOT NULL)",
            )
            .bind(id)
            .fetch_one(&mut *tx)
            .await?;
            if locked_cnt > 0 {
                return Err(ApiError::Conflict(
                    "该卡密分组包含已锁定或已发出的历史卡密，禁止删除以保护订单审计记录".into(),
                ));
            }
            sqlx::query("DELETE FROM card_keys WHERE group_id = $1 AND status IN ('available', 'voided')")
                .bind(id)
                .execute(&mut *tx)
                .await?;
            let rows = sqlx::query("DELETE FROM card_groups WHERE id = $1")
                .bind(id)
                .execute(&mut *tx)
                .await?
                .rows_affected();
            tx.commit().await?;
            rows
        }
    };
    if affected == 0 {
        return Err(ApiError::NotFound(format!("卡密分组 {id} 不存在")));
    }
    Ok(Json(json!({ "id": id, "deleted": true })))
}
