//! 发货引擎双数据库方言（SQLite WAL / PostgreSQL）事务仓储。
//!
//! 所有防重发关键路径均在单个 ACID 事务内完成：
//! - SQLite 使用 `BEGIN IMMEDIATE` 获取写锁并由 `busy_timeout` 排队，规避 WAL 读升写死锁；
//! - PostgreSQL 使用 `ON CONFLICT DO NOTHING` + `SELECT ... FOR UPDATE [SKIP LOCKED]` 行级锁；
//! - 结合 `delivery_records.order_id` 唯一索引、`version` 乐观锁 CAS、以及领域状态机守卫形成多层防线。

use std::collections::HashSet;

use sqlx::Row;
use xh_domain::card::{normalize_secret, CardKeyEvent, CardKeyStatus};
use xh_domain::chat::delivery_message_placeholder;
use xh_domain::crypto::{aad, blind_domain, Crypto};
use xh_domain::delivery::{DeliveryEvent, DeliverySourceType, DeliveryStatus};
use xh_domain::time::TimestampMs;
use xh_protocol::OrderDetail;
use xh_storage::DbPool;

use crate::error::DeliveryError;
use crate::types::{
    CardGroup, DeliveryBinding, DeliveryRecord, ImportSummary, ItemDeliveryPolicy, StockSummary,
    UpsertBindingInput,
};

/// 付款事件认领结果。
#[derive(Debug)]
pub enum ClaimOutcome {
    Acquired(Box<DeliveryRecord>),
    AlreadyHandled {
        status: DeliveryStatus,
        reason: &'static str,
    },
}

/// 原子分配 / 绑定结果。
#[derive(Debug)]
pub struct AllocationResult {
    pub record: DeliveryRecord,
    /// 解密后的发货内容列表（用于渲染发送给买家）。
    pub secrets: Vec<String>,
    /// 仅卡密池分配时返回 `(分组, 剩余可用数)`，用于低库存阈值告警判断。
    pub remaining_stock: Option<(CardGroup, i64)>,
}

/// 发货动作审计记录。
#[derive(Debug, Clone)]
pub struct DeliveryAttempt {
    pub id: i64,
    pub delivery_record_id: i64,
    pub attempt_no: i64,
    pub action: String,
    pub success: bool,
    pub error: Option<String>,
    pub created_at: TimestampMs,
}

const DELIVERY_RECORD_COLS: &str = "id, account_id, order_id, item_id, sku_name, quantity, \
    buyer_id, buyer_nick, session_id, binding_id, source_type, status, key_count, \
    (delivered_content_enc IS NOT NULL) AS has_content_snapshot, \
    retry_count, max_retries, next_retry_at, last_error, \
    confirmation_requested_at, keys_allocated_at, message_sent_at, \
    shipment_confirmed_at, completed_at, lock_owner, lock_expires_at, \
    version, created_at, updated_at";

const BINDING_COLS: &str = "id, account_id, item_id, sku_key, source_type, card_group_id, \
    keys_per_unit, fixed_content_enc, fixed_image_url, external_api_url, \
    external_api_secret_enc, external_timeout_ms, message_template, enabled";

const CARD_GROUP_COLS: &str = "id, name, description, low_stock_threshold, \
    last_low_stock_alert_at, created_at, updated_at";

macro_rules! decode_delivery_record {
    ($row:expr) => {{
        let r = &$row;
        let status_str: String = r.try_get("status")?;
        let source_opt: Option<String> = r.try_get("source_type")?;
        let source_type = match source_opt {
            Some(s) => Some(s.parse::<DeliverySourceType>()?),
            None => None,
        };
        Ok::<DeliveryRecord, DeliveryError>(DeliveryRecord {
            id: r.try_get("id")?,
            account_id: r.try_get("account_id")?,
            order_id: r.try_get("order_id")?,
            item_id: r.try_get("item_id")?,
            sku_name: r.try_get("sku_name")?,
            quantity: r.try_get("quantity")?,
            buyer_id: r.try_get("buyer_id")?,
            buyer_nick: r.try_get("buyer_nick")?,
            session_id: r.try_get("session_id")?,
            binding_id: r.try_get("binding_id")?,
            source_type,
            status: status_str.parse::<DeliveryStatus>()?,
            key_count: r.try_get("key_count")?,
            has_content_snapshot: r.try_get::<bool, _>("has_content_snapshot")?,
            retry_count: r.try_get("retry_count")?,
            max_retries: r.try_get("max_retries")?,
            next_retry_at: r.try_get("next_retry_at")?,
            last_error: r.try_get("last_error")?,
            confirmation_requested_at: r.try_get("confirmation_requested_at")?,
            keys_allocated_at: r.try_get("keys_allocated_at")?,
            message_sent_at: r.try_get("message_sent_at")?,
            shipment_confirmed_at: r.try_get("shipment_confirmed_at")?,
            completed_at: r.try_get("completed_at")?,
            lock_owner: r.try_get("lock_owner")?,
            lock_expires_at: r.try_get("lock_expires_at")?,
            version: r.try_get("version")?,
            created_at: r.try_get("created_at")?,
            updated_at: r.try_get("updated_at")?,
        })
    }};
}

macro_rules! decode_binding {
    ($row:expr) => {{
        let r = &$row;
        let source_str: String = r.try_get("source_type")?;
        Ok::<DeliveryBinding, DeliveryError>(DeliveryBinding {
            id: r.try_get("id")?,
            account_id: r.try_get("account_id")?,
            item_id: r.try_get("item_id")?,
            sku_key: r.try_get("sku_key")?,
            source_type: source_str.parse::<DeliverySourceType>()?,
            card_group_id: r.try_get("card_group_id")?,
            keys_per_unit: r.try_get("keys_per_unit")?,
            fixed_content_enc: r.try_get("fixed_content_enc")?,
            fixed_image_url: r.try_get("fixed_image_url")?,
            external_api_url: r.try_get("external_api_url")?,
            external_api_secret_enc: r.try_get("external_api_secret_enc")?,
            external_timeout_ms: r.try_get("external_timeout_ms")?,
            message_template: r.try_get("message_template")?,
            enabled: r.try_get("enabled")?,
        })
    }};
}

macro_rules! decode_card_group {
    ($row:expr) => {{
        let r = &$row;
        Ok::<CardGroup, DeliveryError>(CardGroup {
            id: r.try_get("id")?,
            name: r.try_get("name")?,
            description: r.try_get("description")?,
            low_stock_threshold: r.try_get("low_stock_threshold")?,
            last_low_stock_alert_at: r.try_get("last_low_stock_alert_at")?,
            created_at: r.try_get("created_at")?,
            updated_at: r.try_get("updated_at")?,
        })
    }};
}

macro_rules! decode_item_policy {
    ($row:expr) => {{
        let r = &$row;
        let kw_json: String = r.try_get("confirmation_keywords")?;
        let keywords: Vec<String> = serde_json::from_str(&kw_json).unwrap_or_default();
        Ok::<ItemDeliveryPolicy, DeliveryError>(ItemDeliveryPolicy {
            title: r.try_get("title")?,
            auto_delivery_enabled: r.try_get("auto_delivery_enabled")?,
            require_confirmation: r.try_get("require_confirmation")?,
            confirmation_prompt: r.try_get("confirmation_prompt")?,
            confirmation_keywords: keywords,
        })
    }};
}

#[derive(Clone, Debug)]
pub struct DeliveryRepo {
    pool: DbPool,
    crypto: Crypto,
}

impl DeliveryRepo {
    pub fn new(pool: DbPool, crypto: Crypto) -> Self {
        Self { pool, crypto }
    }

    pub fn pool(&self) -> &DbPool {
        &self.pool
    }

    pub fn crypto(&self) -> &Crypto {
        &self.crypto
    }

    // =========================================================================
    // 卡密分组与卡密池管理
    // =========================================================================

    pub async fn create_card_group(
        &self,
        name: &str,
        description: Option<&str>,
        low_stock_threshold: i64,
        now: TimestampMs,
    ) -> Result<CardGroup, DeliveryError> {
        let threshold = low_stock_threshold.max(0);
        match &self.pool {
            DbPool::Sqlite(p) => {
                let sql = format!(
                    "INSERT INTO card_groups (name, description, low_stock_threshold, created_at, updated_at) \
                     VALUES (?, ?, ?, ?, ?) RETURNING {CARD_GROUP_COLS}"
                );
                let row = sqlx::query(&sql)
                    .bind(name)
                    .bind(description)
                    .bind(threshold)
                    .bind(now)
                    .bind(now)
                    .fetch_one(p)
                    .await?;
                decode_card_group!(row)
            }
            DbPool::Postgres(p) => {
                let sql = format!(
                    "INSERT INTO card_groups (name, description, low_stock_threshold, created_at, updated_at) \
                     VALUES ($1, $2, $3, $4, $5) RETURNING {CARD_GROUP_COLS}"
                );
                let row = sqlx::query(&sql)
                    .bind(name)
                    .bind(description)
                    .bind(threshold)
                    .bind(now)
                    .bind(now)
                    .fetch_one(p)
                    .await?;
                decode_card_group!(row)
            }
        }
    }

    pub async fn get_card_group(&self, group_id: i64) -> Result<Option<CardGroup>, DeliveryError> {
        match &self.pool {
            DbPool::Sqlite(p) => {
                let sql = format!("SELECT {CARD_GROUP_COLS} FROM card_groups WHERE id = ?");
                let row = sqlx::query(&sql).bind(group_id).fetch_optional(p).await?;
                row.map(|r| decode_card_group!(r)).transpose()
            }
            DbPool::Postgres(p) => {
                let sql = format!("SELECT {CARD_GROUP_COLS} FROM card_groups WHERE id = $1");
                let row = sqlx::query(&sql).bind(group_id).fetch_optional(p).await?;
                row.map(|r| decode_card_group!(r)).transpose()
            }
        }
    }

    /// 批量导入卡密：自动规范化去空、AES-256-GCM 静态加密、HMAC 盲索引去重（批内 + 库内）。
    pub async fn import_cards(
        &self,
        group_id: i64,
        raw_lines: &[String],
        import_batch: Option<&str>,
        now: TimestampMs,
    ) -> Result<ImportSummary, DeliveryError> {
        let mut summary = ImportSummary {
            total_lines: raw_lines.len(),
            ..Default::default()
        };

        let mut seen = HashSet::with_capacity(raw_lines.len());
        let mut prepared: Vec<(Vec<u8>, String)> = Vec::with_capacity(raw_lines.len());

        for line in raw_lines {
            let Some(secret) = normalize_secret(line) else {
                summary.empty_skipped += 1;
                continue;
            };
            let hash = self
                .crypto
                .blind_index(blind_domain::CARD_SECRET, secret.as_bytes());
            if !seen.insert(hash.clone()) {
                summary.duplicates += 1;
                continue;
            }
            let enc = self.crypto.encrypt_str(&secret, aad::CARD_SECRET)?;
            prepared.push((enc, hash));
        }

        if prepared.is_empty() {
            return Ok(summary);
        }

        match &self.pool {
            DbPool::Sqlite(p) => {
                let mut tx = DbPool::begin_sqlite_immediate(p).await?;
                for (enc, hash) in &prepared {
                    let res = sqlx::query(
                        "INSERT OR IGNORE INTO card_keys \
                         (group_id, secret_enc, secret_hash, status, import_batch, created_at, updated_at) \
                         VALUES (?, ?, ?, 'available', ?, ?, ?)",
                    )
                    .bind(group_id)
                    .bind(enc)
                    .bind(hash)
                    .bind(import_batch)
                    .bind(now)
                    .bind(now)
                    .execute(&mut *tx)
                    .await?;
                    if res.rows_affected() == 1 {
                        summary.imported += 1;
                    } else {
                        summary.duplicates += 1;
                    }
                }
                tx.commit().await?;
            }
            DbPool::Postgres(p) => {
                let mut tx = DbPool::begin_postgres(p).await?;
                for (enc, hash) in &prepared {
                    let res = sqlx::query(
                        "INSERT INTO card_keys \
                         (group_id, secret_enc, secret_hash, status, import_batch, created_at, updated_at) \
                         VALUES ($1, $2, $3, 'available', $4, $5, $6) \
                         ON CONFLICT (group_id, secret_hash) DO NOTHING",
                    )
                    .bind(group_id)
                    .bind(enc)
                    .bind(hash)
                    .bind(import_batch)
                    .bind(now)
                    .bind(now)
                    .execute(&mut *tx)
                    .await?;
                    if res.rows_affected() == 1 {
                        summary.imported += 1;
                    } else {
                        summary.duplicates += 1;
                    }
                }
                tx.commit().await?;
            }
        }

        Ok(summary)
    }

    pub async fn stock_summary(&self, group_id: i64) -> Result<StockSummary, DeliveryError> {
        let group = self
            .get_card_group(group_id)
            .await?
            .ok_or_else(|| DeliveryError::InvalidConfig(format!("card_group {group_id} not found")))?;

        let mut out = StockSummary {
            group_id,
            low_stock_threshold: group.low_stock_threshold,
            ..Default::default()
        };

        let rows: Vec<(String, i64)> = match &self.pool {
            DbPool::Sqlite(p) => {
                sqlx::query_as(
                    "SELECT status, COUNT(*) FROM card_keys WHERE group_id = ? GROUP BY status",
                )
                .bind(group_id)
                .fetch_all(p)
                .await?
            }
            DbPool::Postgres(p) => {
                sqlx::query_as(
                    "SELECT status, COUNT(*) FROM card_keys WHERE group_id = $1 GROUP BY status",
                )
                .bind(group_id)
                .fetch_all(p)
                .await?
            }
        };

        for (status, count) in rows {
            match status.parse::<CardKeyStatus>()? {
                CardKeyStatus::Available => out.available = count,
                CardKeyStatus::Allocated => out.allocated = count,
                CardKeyStatus::Delivered => out.delivered = count,
                CardKeyStatus::Voided => out.voided = count,
            }
        }
        Ok(out)
    }

    /// 手动作废单张卡密（仅 `Available` / `Allocated` 允许作废，`Delivered` 拒绝）。
    pub async fn void_card_key(
        &self,
        card_key_id: i64,
        now: TimestampMs,
    ) -> Result<(), DeliveryError> {
        match &self.pool {
            DbPool::Sqlite(p) => {
                let mut tx = DbPool::begin_sqlite_immediate(p).await?;
                let status_opt: Option<String> =
                    sqlx::query_scalar("SELECT status FROM card_keys WHERE id = ?")
                        .bind(card_key_id)
                        .fetch_optional(&mut *tx)
                        .await?;
                let status = status_opt
                    .ok_or_else(|| DeliveryError::CardKeyInvalid(format!("id {card_key_id} not found")))?
                    .parse::<CardKeyStatus>()?;
                let next = status.transition(CardKeyEvent::Void)?;
                sqlx::query("UPDATE card_keys SET status = ?, updated_at = ? WHERE id = ?")
                    .bind(next.as_str())
                    .bind(now)
                    .bind(card_key_id)
                    .execute(&mut *tx)
                    .await?;
                tx.commit().await?;
            }
            DbPool::Postgres(p) => {
                let mut tx = DbPool::begin_postgres(p).await?;
                let status_opt: Option<String> =
                    sqlx::query_scalar("SELECT status FROM card_keys WHERE id = $1 FOR UPDATE")
                        .bind(card_key_id)
                        .fetch_optional(&mut *tx)
                        .await?;
                let status = status_opt
                    .ok_or_else(|| DeliveryError::CardKeyInvalid(format!("id {card_key_id} not found")))?
                    .parse::<CardKeyStatus>()?;
                let next = status.transition(CardKeyEvent::Void)?;
                sqlx::query("UPDATE card_keys SET status = $1, updated_at = $2 WHERE id = $3")
                    .bind(next.as_str())
                    .bind(now)
                    .bind(card_key_id)
                    .execute(&mut *tx)
                    .await?;
                tx.commit().await?;
            }
        }
        Ok(())
    }

    pub async fn mark_low_stock_alerted(
        &self,
        group_id: i64,
        now: TimestampMs,
    ) -> Result<(), DeliveryError> {
        match &self.pool {
            DbPool::Sqlite(p) => {
                sqlx::query("UPDATE card_groups SET last_low_stock_alert_at = ?, updated_at = ? WHERE id = ?")
                    .bind(now)
                    .bind(now)
                    .bind(group_id)
                    .execute(p)
                    .await?;
            }
            DbPool::Postgres(p) => {
                sqlx::query("UPDATE card_groups SET last_low_stock_alert_at = $1, updated_at = $2 WHERE id = $3")
                    .bind(now)
                    .bind(now)
                    .bind(group_id)
                    .execute(p)
                    .await?;
            }
        }
        Ok(())
    }

    // =========================================================================
    // 账号/商品发货策略与绑定
    // =========================================================================

    pub async fn is_account_auto_delivery_enabled(
        &self,
        account_id: i64,
    ) -> Result<bool, DeliveryError> {
        let enabled: Option<bool> = match &self.pool {
            DbPool::Sqlite(p) => {
                sqlx::query_scalar("SELECT auto_delivery_enabled FROM accounts WHERE id = ?")
                    .bind(account_id)
                    .fetch_optional(p)
                    .await?
            }
            DbPool::Postgres(p) => {
                sqlx::query_scalar("SELECT auto_delivery_enabled FROM accounts WHERE id = $1")
                    .bind(account_id)
                    .fetch_optional(p)
                    .await?
            }
        };
        Ok(enabled.unwrap_or(false))
    }

    pub async fn get_item_policy(
        &self,
        account_id: i64,
        item_id: &str,
    ) -> Result<Option<ItemDeliveryPolicy>, DeliveryError> {
        match &self.pool {
            DbPool::Sqlite(p) => {
                let row = sqlx::query(
                    "SELECT title, auto_delivery_enabled, require_confirmation, \
                     confirmation_prompt, confirmation_keywords \
                     FROM items WHERE account_id = ? AND item_id = ?",
                )
                .bind(account_id)
                .bind(item_id)
                .fetch_optional(p)
                .await?;
                row.map(|r| decode_item_policy!(r)).transpose()
            }
            DbPool::Postgres(p) => {
                let row = sqlx::query(
                    "SELECT title, auto_delivery_enabled, require_confirmation, \
                     confirmation_prompt, confirmation_keywords \
                     FROM items WHERE account_id = $1 AND item_id = $2",
                )
                .bind(account_id)
                .bind(item_id)
                .fetch_optional(p)
                .await?;
                row.map(|r| decode_item_policy!(r)).transpose()
            }
        }
    }

    pub async fn upsert_binding(
        &self,
        input: &UpsertBindingInput,
        now: TimestampMs,
    ) -> Result<DeliveryBinding, DeliveryError> {
        let keys_per_unit = input.keys_per_unit.max(1);
        let timeout_ms = input.external_timeout_ms.unwrap_or(8_000).max(500);
        let fixed_enc = match &input.fixed_content {
            Some(s) if !s.is_empty() => Some(self.crypto.encrypt_str(s, aad::BINDING_FIXED_CONTENT)?),
            _ => None,
        };
        let api_secret_enc = match &input.external_api_secret {
            Some(s) if !s.is_empty() => Some(self.crypto.encrypt_str(s, aad::BINDING_API_SECRET)?),
            _ => None,
        };
        let template = if input.message_template.trim().is_empty() {
            "{card_keys}"
        } else {
            input.message_template.as_str()
        };

        match &self.pool {
            DbPool::Sqlite(p) => {
                let sql = format!(
                    "INSERT INTO delivery_bindings \
                     (account_id, item_id, sku_key, source_type, card_group_id, keys_per_unit, \
                      fixed_content_enc, fixed_image_url, external_api_url, external_api_secret_enc, \
                      external_timeout_ms, message_template, enabled, created_at, updated_at) \
                     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) \
                     ON CONFLICT(account_id, item_id, sku_key) DO UPDATE SET \
                      source_type = excluded.source_type, \
                      card_group_id = excluded.card_group_id, \
                      keys_per_unit = excluded.keys_per_unit, \
                      fixed_content_enc = excluded.fixed_content_enc, \
                      fixed_image_url = excluded.fixed_image_url, \
                      external_api_url = excluded.external_api_url, \
                      external_api_secret_enc = excluded.external_api_secret_enc, \
                      external_timeout_ms = excluded.external_timeout_ms, \
                      message_template = excluded.message_template, \
                      enabled = excluded.enabled, \
                      updated_at = excluded.updated_at \
                     RETURNING {BINDING_COLS}"
                );
                let row = sqlx::query(&sql)
                    .bind(input.account_id)
                    .bind(&input.item_id)
                    .bind(&input.sku_key)
                    .bind(input.source_type.as_str())
                    .bind(input.card_group_id)
                    .bind(keys_per_unit)
                    .bind(&fixed_enc)
                    .bind(&input.fixed_image_url)
                    .bind(&input.external_api_url)
                    .bind(&api_secret_enc)
                    .bind(timeout_ms)
                    .bind(template)
                    .bind(input.enabled)
                    .bind(now)
                    .bind(now)
                    .fetch_one(p)
                    .await?;
                decode_binding!(row)
            }
            DbPool::Postgres(p) => {
                let sql = format!(
                    "INSERT INTO delivery_bindings \
                     (account_id, item_id, sku_key, source_type, card_group_id, keys_per_unit, \
                      fixed_content_enc, fixed_image_url, external_api_url, external_api_secret_enc, \
                      external_timeout_ms, message_template, enabled, created_at, updated_at) \
                     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15) \
                     ON CONFLICT(account_id, item_id, sku_key) DO UPDATE SET \
                      source_type = EXCLUDED.source_type, \
                      card_group_id = EXCLUDED.card_group_id, \
                      keys_per_unit = EXCLUDED.keys_per_unit, \
                      fixed_content_enc = EXCLUDED.fixed_content_enc, \
                      fixed_image_url = EXCLUDED.fixed_image_url, \
                      external_api_url = EXCLUDED.external_api_url, \
                      external_api_secret_enc = EXCLUDED.external_api_secret_enc, \
                      external_timeout_ms = EXCLUDED.external_timeout_ms, \
                      message_template = EXCLUDED.message_template, \
                      enabled = EXCLUDED.enabled, \
                      updated_at = EXCLUDED.updated_at \
                     RETURNING {BINDING_COLS}"
                );
                let row = sqlx::query(&sql)
                    .bind(input.account_id)
                    .bind(&input.item_id)
                    .bind(&input.sku_key)
                    .bind(input.source_type.as_str())
                    .bind(input.card_group_id)
                    .bind(keys_per_unit)
                    .bind(&fixed_enc)
                    .bind(&input.fixed_image_url)
                    .bind(&input.external_api_url)
                    .bind(&api_secret_enc)
                    .bind(timeout_ms)
                    .bind(template)
                    .bind(input.enabled)
                    .bind(now)
                    .bind(now)
                    .fetch_one(p)
                    .await?;
                decode_binding!(row)
            }
        }
    }

    /// 按「精确 SKU -> 空 SKU 兜底」顺序解析商品发货绑定。
    pub async fn resolve_binding(
        &self,
        account_id: i64,
        item_id: &str,
        sku_name: Option<&str>,
    ) -> Result<Option<DeliveryBinding>, DeliveryError> {
        let sku = sku_name.unwrap_or("").trim();
        let rows: Vec<DeliveryBinding> = match &self.pool {
            DbPool::Sqlite(p) => {
                let sql = format!(
                    "SELECT {BINDING_COLS} FROM delivery_bindings \
                     WHERE account_id = ? AND item_id = ? AND enabled = TRUE \
                       AND (sku_key = ? OR sku_key = '')"
                );
                let raw = sqlx::query(&sql)
                    .bind(account_id)
                    .bind(item_id)
                    .bind(sku)
                    .fetch_all(p)
                    .await?;
                raw.into_iter()
                    .map(|r| decode_binding!(r))
                    .collect::<Result<Vec<_>, _>>()?
            }
            DbPool::Postgres(p) => {
                let sql = format!(
                    "SELECT {BINDING_COLS} FROM delivery_bindings \
                     WHERE account_id = $1 AND item_id = $2 AND enabled = TRUE \
                       AND (sku_key = $3 OR sku_key = '')"
                );
                let raw = sqlx::query(&sql)
                    .bind(account_id)
                    .bind(item_id)
                    .bind(sku)
                    .fetch_all(p)
                    .await?;
                raw.into_iter()
                    .map(|r| decode_binding!(r))
                    .collect::<Result<Vec<_>, _>>()?
            }
        };

        // 优先精确匹配非空 sku_key，其次兜底 sku_key == ""
        if !sku.is_empty() {
            if let Some(exact) = rows.iter().find(|b| b.sku_key == sku) {
                return Ok(Some(exact.clone()));
            }
        }
        Ok(rows.into_iter().find(|b| b.sku_key.is_empty()))
    }

    pub async fn get_binding(&self, binding_id: i64) -> Result<Option<DeliveryBinding>, DeliveryError> {
        match &self.pool {
            DbPool::Sqlite(p) => {
                let sql = format!("SELECT {BINDING_COLS} FROM delivery_bindings WHERE id = ?");
                let row = sqlx::query(&sql).bind(binding_id).fetch_optional(p).await?;
                row.map(|r| decode_binding!(r)).transpose()
            }
            DbPool::Postgres(p) => {
                let sql = format!("SELECT {BINDING_COLS} FROM delivery_bindings WHERE id = $1");
                let row = sqlx::query(&sql).bind(binding_id).fetch_optional(p).await?;
                row.map(|r| decode_binding!(r)).transpose()
            }
        }
    }

    // =========================================================================
    // 订单认领与租约锁（零重复发货第一道闸）
    // =========================================================================

    /// 原子创建或接管 `order_id` 的发货流水与租约锁。
    ///
    /// - 20 个并发任务同时到达时，仅有 1 个能获得 `ClaimOutcome::Acquired`，其余 19 个命中
    ///   `UNIQUE(order_id)` 并立即返回 `ClaimOutcome::AlreadyHandled`。
    pub async fn acquire_order_for_payment(
        &self,
        account_id: i64,
        order_id: &str,
        owner: &str,
        lease_ttl_ms: i64,
        max_retries: i64,
        now: TimestampMs,
    ) -> Result<ClaimOutcome, DeliveryError> {
        let expires = now + lease_ttl_ms;
        match &self.pool {
            DbPool::Sqlite(p) => {
                let mut tx = DbPool::begin_sqlite_immediate(p).await?;
                let inserted = sqlx::query(
                    "INSERT OR IGNORE INTO delivery_records \
                     (account_id, order_id, status, max_retries, lock_owner, lock_expires_at, version, created_at, updated_at) \
                     VALUES (?, ?, 'paid', ?, ?, ?, 0, ?, ?)",
                )
                .bind(account_id)
                .bind(order_id)
                .bind(max_retries)
                .bind(owner)
                .bind(expires)
                .bind(now)
                .bind(now)
                .execute(&mut *tx)
                .await?;

                let select_sql = format!(
                    "SELECT {DELIVERY_RECORD_COLS} FROM delivery_records WHERE order_id = ?"
                );
                let row = sqlx::query(&select_sql)
                    .bind(order_id)
                    .fetch_one(&mut *tx)
                    .await?;
                let rec = decode_delivery_record!(row)?;

                if inserted.rows_affected() == 1 {
                    tx.commit().await?;
                    return Ok(ClaimOutcome::Acquired(Box::new(rec)));
                }

                // 已存在：检查是否允许接管（仅当仍停留在 Paid 且租约已过期时接管）
                if let Some(reason) = existing_payment_skip_reason(&rec, now) {
                    tx.commit().await?;
                    return Ok(ClaimOutcome::AlreadyHandled {
                        status: rec.status,
                        reason,
                    });
                }

                let upd_sql = format!(
                    "UPDATE delivery_records SET lock_owner = ?, lock_expires_at = ?, \
                     version = version + 1, updated_at = ? WHERE id = ? AND version = ? \
                     RETURNING {DELIVERY_RECORD_COLS}"
                );
                let updated = sqlx::query(&upd_sql)
                    .bind(owner)
                    .bind(expires)
                    .bind(now)
                    .bind(rec.id)
                    .bind(rec.version)
                    .fetch_optional(&mut *tx)
                    .await?;
                tx.commit().await?;
                match updated {
                    Some(r) => Ok(ClaimOutcome::Acquired(Box::new(decode_delivery_record!(r)?))),
                    None => Ok(ClaimOutcome::AlreadyHandled {
                        status: rec.status,
                        reason: "concurrent_claim_conflict",
                    }),
                }
            }
            DbPool::Postgres(p) => {
                let mut tx = DbPool::begin_postgres(p).await?;
                let ins_sql = format!(
                    "INSERT INTO delivery_records \
                     (account_id, order_id, status, max_retries, lock_owner, lock_expires_at, version, created_at, updated_at) \
                     VALUES ($1, $2, 'paid', $3, $4, $5, 0, $6, $7) \
                     ON CONFLICT (order_id) DO NOTHING \
                     RETURNING {DELIVERY_RECORD_COLS}"
                );
                if let Some(row) = sqlx::query(&ins_sql)
                    .bind(account_id)
                    .bind(order_id)
                    .bind(max_retries)
                    .bind(owner)
                    .bind(expires)
                    .bind(now)
                    .bind(now)
                    .fetch_optional(&mut *tx)
                    .await?
                {
                    let rec = decode_delivery_record!(row)?;
                    tx.commit().await?;
                    return Ok(ClaimOutcome::Acquired(Box::new(rec)));
                }

                let select_sql = format!(
                    "SELECT {DELIVERY_RECORD_COLS} FROM delivery_records WHERE order_id = $1 FOR UPDATE"
                );
                let row = sqlx::query(&select_sql)
                    .bind(order_id)
                    .fetch_one(&mut *tx)
                    .await?;
                let rec = decode_delivery_record!(row)?;

                if let Some(reason) = existing_payment_skip_reason(&rec, now) {
                    tx.commit().await?;
                    return Ok(ClaimOutcome::AlreadyHandled {
                        status: rec.status,
                        reason,
                    });
                }

                let upd_sql = format!(
                    "UPDATE delivery_records SET lock_owner = $1, lock_expires_at = $2, \
                     version = version + 1, updated_at = $3 WHERE id = $4 AND version = $5 \
                     RETURNING {DELIVERY_RECORD_COLS}"
                );
                let updated = sqlx::query(&upd_sql)
                    .bind(owner)
                    .bind(expires)
                    .bind(now)
                    .bind(rec.id)
                    .bind(rec.version)
                    .fetch_optional(&mut *tx)
                    .await?;
                tx.commit().await?;
                match updated {
                    Some(r) => Ok(ClaimOutcome::Acquired(Box::new(decode_delivery_record!(r)?))),
                    None => Ok(ClaimOutcome::AlreadyHandled {
                        status: rec.status,
                        reason: "concurrent_claim_conflict",
                    }),
                }
            }
        }
    }

    /// 仅在远端确认订单仍为 `WaitingPayment` 且未绑定任何内容时删除误创建的 `Paid` 占位行。
    pub async fn delete_unpaid_placeholder(
        &self,
        record_id: i64,
        owner: &str,
        version: i64,
    ) -> Result<(), DeliveryError> {
        match &self.pool {
            DbPool::Sqlite(p) => {
                sqlx::query(
                    "DELETE FROM delivery_records \
                     WHERE id = ? AND lock_owner = ? AND version = ? \
                       AND status = 'paid' AND key_count = 0 AND delivered_content_enc IS NULL",
                )
                .bind(record_id)
                .bind(owner)
                .bind(version)
                .execute(p)
                .await?;
            }
            DbPool::Postgres(p) => {
                sqlx::query(
                    "DELETE FROM delivery_records \
                     WHERE id = $1 AND lock_owner = $2 AND version = $3 \
                       AND status = 'paid' AND key_count = 0 AND delivered_content_enc IS NULL",
                )
                .bind(record_id)
                .bind(owner)
                .bind(version)
                .execute(p)
                .await?;
            }
        }
        Ok(())
    }

    /// 将拉取到的订单详情落库（不覆盖已存在的 `session_id`）。
    pub async fn sync_order_detail(
        &self,
        record_id: i64,
        version: i64,
        detail: &OrderDetail,
        fallback_session_id: Option<&str>,
        now: TimestampMs,
    ) -> Result<DeliveryRecord, DeliveryError> {
        let session_id = detail
            .session_id
            .as_ref()
            .map(|s| s.as_str())
            .or(fallback_session_id);
        let qty = i64::from(detail.quantity.max(1));

        match &self.pool {
            DbPool::Sqlite(p) => {
                let sql = format!(
                    "UPDATE delivery_records SET \
                     item_id = ?, sku_name = ?, quantity = ?, buyer_id = ?, buyer_nick = ?, \
                     session_id = COALESCE(?, session_id), version = version + 1, updated_at = ? \
                     WHERE id = ? AND version = ? RETURNING {DELIVERY_RECORD_COLS}"
                );
                let row = sqlx::query(&sql)
                    .bind(detail.item_id.as_str())
                    .bind(detail.sku_name.as_deref())
                    .bind(qty)
                    .bind(detail.buyer_id.as_str())
                    .bind(detail.buyer_nick.as_deref())
                    .bind(session_id)
                    .bind(now)
                    .bind(record_id)
                    .bind(version)
                    .fetch_optional(p)
                    .await?
                    .ok_or_else(|| DeliveryError::ConcurrencyConflict(detail.order_id.to_string()))?;
                decode_delivery_record!(row)
            }
            DbPool::Postgres(p) => {
                let sql = format!(
                    "UPDATE delivery_records SET \
                     item_id = $1, sku_name = $2, quantity = $3, buyer_id = $4, buyer_nick = $5, \
                     session_id = COALESCE($6, session_id), version = version + 1, updated_at = $7 \
                     WHERE id = $8 AND version = $9 RETURNING {DELIVERY_RECORD_COLS}"
                );
                let row = sqlx::query(&sql)
                    .bind(detail.item_id.as_str())
                    .bind(detail.sku_name.as_deref())
                    .bind(qty)
                    .bind(detail.buyer_id.as_str())
                    .bind(detail.buyer_nick.as_deref())
                    .bind(session_id)
                    .bind(now)
                    .bind(record_id)
                    .bind(version)
                    .fetch_optional(p)
                    .await?
                    .ok_or_else(|| DeliveryError::ConcurrencyConflict(detail.order_id.to_string()))?;
                decode_delivery_record!(row)
            }
        }
    }

    pub async fn mark_awaiting_confirmation(
        &self,
        record: &DeliveryRecord,
        now: TimestampMs,
    ) -> Result<DeliveryRecord, DeliveryError> {
        let next = record
            .status
            .transition(DeliveryEvent::RequestConfirmation, record.progress())?;
        match &self.pool {
            DbPool::Sqlite(p) => {
                let sql = format!(
                    "UPDATE delivery_records SET status = ?, confirmation_requested_at = ?, \
                     lock_owner = NULL, lock_expires_at = NULL, version = version + 1, updated_at = ? \
                     WHERE id = ? AND version = ? RETURNING {DELIVERY_RECORD_COLS}"
                );
                let row = sqlx::query(&sql)
                    .bind(next.as_str())
                    .bind(now)
                    .bind(now)
                    .bind(record.id)
                    .bind(record.version)
                    .fetch_optional(p)
                    .await?
                    .ok_or_else(|| DeliveryError::ConcurrencyConflict(record.order_id.clone()))?;
                decode_delivery_record!(row)
            }
            DbPool::Postgres(p) => {
                let sql = format!(
                    "UPDATE delivery_records SET status = $1, confirmation_requested_at = $2, \
                     lock_owner = NULL, lock_expires_at = NULL, version = version + 1, updated_at = $3 \
                     WHERE id = $4 AND version = $5 RETURNING {DELIVERY_RECORD_COLS}"
                );
                let row = sqlx::query(&sql)
                    .bind(next.as_str())
                    .bind(now)
                    .bind(now)
                    .bind(record.id)
                    .bind(record.version)
                    .fetch_optional(p)
                    .await?
                    .ok_or_else(|| DeliveryError::ConcurrencyConflict(record.order_id.clone()))?;
                decode_delivery_record!(row)
            }
        }
    }

    pub async fn list_awaiting_confirmation_for_buyer(
        &self,
        account_id: i64,
        buyer_id: &str,
        session_id: &str,
    ) -> Result<Vec<DeliveryRecord>, DeliveryError> {
        match &self.pool {
            DbPool::Sqlite(p) => {
                let sql = format!(
                    "SELECT {DELIVERY_RECORD_COLS} FROM delivery_records \
                     WHERE account_id = ? AND status = 'awaiting_confirmation' \
                       AND (buyer_id = ? OR session_id = ?) \
                     ORDER BY created_at ASC"
                );
                let rows = sqlx::query(&sql)
                    .bind(account_id)
                    .bind(buyer_id)
                    .bind(session_id)
                    .fetch_all(p)
                    .await?;
                rows.into_iter().map(|r| decode_delivery_record!(r)).collect()
            }
            DbPool::Postgres(p) => {
                let sql = format!(
                    "SELECT {DELIVERY_RECORD_COLS} FROM delivery_records \
                     WHERE account_id = $1 AND status = 'awaiting_confirmation' \
                       AND (buyer_id = $2 OR session_id = $3) \
                     ORDER BY created_at ASC"
                );
                let rows = sqlx::query(&sql)
                    .bind(account_id)
                    .bind(buyer_id)
                    .bind(session_id)
                    .fetch_all(p)
                    .await?;
                rows.into_iter().map(|r| decode_delivery_record!(r)).collect()
            }
        }
    }

    /// 原子认领一条处于 `AwaitingConfirmation` 的订单以进入发货流程（防买家连发确认消息并发重发）。
    pub async fn claim_awaiting_confirmation(
        &self,
        record_id: i64,
        session_id: &str,
        owner: &str,
        lease_ttl_ms: i64,
        now: TimestampMs,
    ) -> Result<Option<DeliveryRecord>, DeliveryError> {
        let expires = now + lease_ttl_ms;
        match &self.pool {
            DbPool::Sqlite(p) => {
                let mut tx = DbPool::begin_sqlite_immediate(p).await?;
                let sql = format!(
                    "UPDATE delivery_records SET lock_owner = ?, lock_expires_at = ?, \
                     session_id = COALESCE(session_id, ?), version = version + 1, updated_at = ? \
                     WHERE id = ? AND status = 'awaiting_confirmation' \
                       AND (lock_expires_at IS NULL OR lock_expires_at <= ?) \
                     RETURNING {DELIVERY_RECORD_COLS}"
                );
                let row = sqlx::query(&sql)
                    .bind(owner)
                    .bind(expires)
                    .bind(session_id)
                    .bind(now)
                    .bind(record_id)
                    .bind(now)
                    .fetch_optional(&mut *tx)
                    .await?;
                tx.commit().await?;
                row.map(|r| decode_delivery_record!(r)).transpose()
            }
            DbPool::Postgres(p) => {
                let mut tx = DbPool::begin_postgres(p).await?;
                let sql = format!(
                    "UPDATE delivery_records SET lock_owner = $1, lock_expires_at = $2, \
                     session_id = COALESCE(session_id, $3), version = version + 1, updated_at = $4 \
                     WHERE id = $5 AND status = 'awaiting_confirmation' \
                       AND (lock_expires_at IS NULL OR lock_expires_at <= $6) \
                     RETURNING {DELIVERY_RECORD_COLS}"
                );
                let row = sqlx::query(&sql)
                    .bind(owner)
                    .bind(expires)
                    .bind(session_id)
                    .bind(now)
                    .bind(record_id)
                    .bind(now)
                    .fetch_optional(&mut *tx)
                    .await?;
                tx.commit().await?;
                row.map(|r| decode_delivery_record!(r)).transpose()
            }
        }
    }

    // =========================================================================
    // 核心原子扣卡 / 绑定内容事务（零重复扣卡、零部分扣卡）
    // =========================================================================

    /// 在单个 ACID 事务内锁定并扣减 `required_count` 张卡密，同时将流水状态推进至 `KeyAllocated`。
    ///
    /// - 若该订单已绑定过卡密（`progress.content_bound == true`），**绝不扣减新卡密**，直接返回已绑定的同一组卡密；
    /// - 若可用库存不足 `required_count`，整体回滚，零部分扣减。
    pub async fn allocate_card_pool_tx(
        &self,
        record_id: i64,
        binding: &DeliveryBinding,
        required_count: usize,
        now: TimestampMs,
    ) -> Result<AllocationResult, DeliveryError> {
        let group_id = binding.card_group_id.ok_or_else(|| {
            DeliveryError::InvalidConfig(format!("binding {} missing card_group_id", binding.id))
        })?;
        let count_i64 = i64::try_from(required_count.max(1)).unwrap_or(1);

        match &self.pool {
            DbPool::Sqlite(p) => {
                let mut tx = DbPool::begin_sqlite_immediate(p).await?;
                let sel_sql = format!(
                    "SELECT {DELIVERY_RECORD_COLS} FROM delivery_records WHERE id = ?"
                );
                let row = sqlx::query(&sel_sql)
                    .bind(record_id)
                    .fetch_optional(&mut *tx)
                    .await?
                    .ok_or_else(|| DeliveryError::RecordNotFound(record_id.to_string()))?;
                let rec = decode_delivery_record!(row)?;

                if rec.progress().content_bound {
                    let existing: Vec<Vec<u8>> = sqlx::query_scalar(
                        "SELECT secret_enc FROM card_keys WHERE delivery_record_id = ? ORDER BY id ASC",
                    )
                    .bind(rec.id)
                    .fetch_all(&mut *tx)
                    .await?;
                    let secrets = existing
                        .iter()
                        .map(|ct| self.crypto.decrypt_string(ct, aad::CARD_SECRET))
                        .collect::<Result<Vec<_>, _>>()?;
                    tx.commit().await?;
                    return Ok(AllocationResult {
                        record: rec,
                        secrets,
                        remaining_stock: None,
                    });
                }

                let next_status = rec
                    .status
                    .transition(DeliveryEvent::KeysAllocated, rec.progress())?;

                let picked: Vec<(i64, Vec<u8>)> = sqlx::query_as(
                    "SELECT id, secret_enc FROM card_keys \
                     WHERE group_id = ? AND status = 'available' \
                     ORDER BY id ASC LIMIT ?",
                )
                .bind(group_id)
                .bind(count_i64)
                .fetch_all(&mut *tx)
                .await?;

                if picked.len() < required_count.max(1) {
                    let available = picked.len();
                    tx.rollback().await?;
                    return Err(DeliveryError::InsufficientStock {
                        group_id,
                        needed: required_count.max(1),
                        available,
                    });
                }

                // 先完成解密验证，避免解密失败导致卡密被半途标记为 allocated
                let mut secrets = Vec::with_capacity(picked.len());
                for (_, ct) in &picked {
                    secrets.push(self.crypto.decrypt_string(ct, aad::CARD_SECRET)?);
                }

                for (key_id, _) in &picked {
                    let res = sqlx::query(
                        "UPDATE card_keys SET status = 'allocated', bound_order_id = ?, \
                         delivery_record_id = ?, allocated_at = ?, updated_at = ? \
                         WHERE id = ? AND status = 'available'",
                    )
                    .bind(&rec.order_id)
                    .bind(rec.id)
                    .bind(now)
                    .bind(now)
                    .bind(key_id)
                    .execute(&mut *tx)
                    .await?;
                    if res.rows_affected() != 1 {
                        tx.rollback().await?;
                        return Err(DeliveryError::ConcurrencyConflict(rec.order_id.clone()));
                    }
                }

                let upd_sql = format!(
                    "UPDATE delivery_records SET status = ?, binding_id = ?, source_type = 'card_pool', \
                     key_count = ?, keys_allocated_at = ?, version = version + 1, updated_at = ? \
                     WHERE id = ? AND version = ? RETURNING {DELIVERY_RECORD_COLS}"
                );
                let updated_row = sqlx::query(&upd_sql)
                    .bind(next_status.as_str())
                    .bind(binding.id)
                    .bind(picked.len() as i64)
                    .bind(now)
                    .bind(now)
                    .bind(rec.id)
                    .bind(rec.version)
                    .fetch_optional(&mut *tx)
                    .await?
                    .ok_or_else(|| DeliveryError::ConcurrencyConflict(rec.order_id.clone()))?;
                let updated = decode_delivery_record!(updated_row)?;

                sqlx::query(
                    "INSERT INTO delivery_attempts \
                     (delivery_record_id, attempt_no, action, success, error, created_at) \
                     VALUES (?, ?, 'allocate', TRUE, NULL, ?)",
                )
                .bind(updated.id)
                .bind(updated.retry_count + 1)
                .bind(now)
                .execute(&mut *tx)
                .await?;

                let rem_count: i64 = sqlx::query_scalar(
                    "SELECT COUNT(*) FROM card_keys WHERE group_id = ? AND status = 'available'",
                )
                .bind(group_id)
                .fetch_one(&mut *tx)
                .await?;
                let grp_sql = format!("SELECT {CARD_GROUP_COLS} FROM card_groups WHERE id = ?");
                let grp_row = sqlx::query(&grp_sql)
                    .bind(group_id)
                    .fetch_one(&mut *tx)
                    .await?;
                let group = decode_card_group!(grp_row)?;

                tx.commit().await?;
                Ok(AllocationResult {
                    record: updated,
                    secrets,
                    remaining_stock: Some((group, rem_count)),
                })
            }
            DbPool::Postgres(p) => {
                let mut tx = DbPool::begin_postgres(p).await?;
                let sel_sql = format!(
                    "SELECT {DELIVERY_RECORD_COLS} FROM delivery_records WHERE id = $1 FOR UPDATE"
                );
                let row = sqlx::query(&sel_sql)
                    .bind(record_id)
                    .fetch_optional(&mut *tx)
                    .await?
                    .ok_or_else(|| DeliveryError::RecordNotFound(record_id.to_string()))?;
                let rec = decode_delivery_record!(row)?;

                if rec.progress().content_bound {
                    let existing: Vec<Vec<u8>> = sqlx::query_scalar(
                        "SELECT secret_enc FROM card_keys WHERE delivery_record_id = $1 ORDER BY id ASC",
                    )
                    .bind(rec.id)
                    .fetch_all(&mut *tx)
                    .await?;
                    let secrets = existing
                        .iter()
                        .map(|ct| self.crypto.decrypt_string(ct, aad::CARD_SECRET))
                        .collect::<Result<Vec<_>, _>>()?;
                    tx.commit().await?;
                    return Ok(AllocationResult {
                        record: rec,
                        secrets,
                        remaining_stock: None,
                    });
                }

                let next_status = rec
                    .status
                    .transition(DeliveryEvent::KeysAllocated, rec.progress())?;

                let picked: Vec<(i64, Vec<u8>)> = sqlx::query_as(
                    "SELECT id, secret_enc FROM card_keys \
                     WHERE group_id = $1 AND status = 'available' \
                     ORDER BY id ASC LIMIT $2 FOR UPDATE SKIP LOCKED",
                )
                .bind(group_id)
                .bind(count_i64)
                .fetch_all(&mut *tx)
                .await?;

                if picked.len() < required_count.max(1) {
                    let available = picked.len();
                    tx.rollback().await?;
                    return Err(DeliveryError::InsufficientStock {
                        group_id,
                        needed: required_count.max(1),
                        available,
                    });
                }

                let mut secrets = Vec::with_capacity(picked.len());
                for (_, ct) in &picked {
                    secrets.push(self.crypto.decrypt_string(ct, aad::CARD_SECRET)?);
                }

                for (key_id, _) in &picked {
                    let res = sqlx::query(
                        "UPDATE card_keys SET status = 'allocated', bound_order_id = $1, \
                         delivery_record_id = $2, allocated_at = $3, updated_at = $4 \
                         WHERE id = $5 AND status = 'available'",
                    )
                    .bind(&rec.order_id)
                    .bind(rec.id)
                    .bind(now)
                    .bind(now)
                    .bind(key_id)
                    .execute(&mut *tx)
                    .await?;
                    if res.rows_affected() != 1 {
                        tx.rollback().await?;
                        return Err(DeliveryError::ConcurrencyConflict(rec.order_id.clone()));
                    }
                }

                let upd_sql = format!(
                    "UPDATE delivery_records SET status = $1, binding_id = $2, source_type = 'card_pool', \
                     key_count = $3, keys_allocated_at = $4, version = version + 1, updated_at = $5 \
                     WHERE id = $6 AND version = $7 RETURNING {DELIVERY_RECORD_COLS}"
                );
                let updated_row = sqlx::query(&upd_sql)
                    .bind(next_status.as_str())
                    .bind(binding.id)
                    .bind(picked.len() as i64)
                    .bind(now)
                    .bind(now)
                    .bind(rec.id)
                    .bind(rec.version)
                    .fetch_optional(&mut *tx)
                    .await?
                    .ok_or_else(|| DeliveryError::ConcurrencyConflict(rec.order_id.clone()))?;
                let updated = decode_delivery_record!(updated_row)?;

                sqlx::query(
                    "INSERT INTO delivery_attempts \
                     (delivery_record_id, attempt_no, action, success, error, created_at) \
                     VALUES ($1, $2, 'allocate', TRUE, NULL, $3)",
                )
                .bind(updated.id)
                .bind(updated.retry_count + 1)
                .bind(now)
                .execute(&mut *tx)
                .await?;

                let rem_count: i64 = sqlx::query_scalar(
                    "SELECT COUNT(*) FROM card_keys WHERE group_id = $1 AND status = 'available'",
                )
                .bind(group_id)
                .fetch_one(&mut *tx)
                .await?;
                let grp_sql = format!("SELECT {CARD_GROUP_COLS} FROM card_groups WHERE id = $1");
                let grp_row = sqlx::query(&grp_sql)
                    .bind(group_id)
                    .fetch_one(&mut *tx)
                    .await?;
                let group = decode_card_group!(grp_row)?;

                tx.commit().await?;
                Ok(AllocationResult {
                    record: updated,
                    secrets,
                    remaining_stock: Some((group, rem_count)),
                })
            }
        }
    }

    /// 将固定内容或外部 API 返回的结果加密快照到 `delivery_records.delivered_content_enc`，
    /// 并推进状态至 `KeyAllocated`。重试时只重发该快照，绝不重复调用外部接口。
    pub async fn bind_snapshot_content_tx(
        &self,
        record_id: i64,
        binding_id: i64,
        source_type: DeliverySourceType,
        secrets: Vec<String>,
        action: &str,
        now: TimestampMs,
    ) -> Result<AllocationResult, DeliveryError> {
        let json_payload = serde_json::to_string(&secrets)
            .map_err(|e| DeliveryError::InvalidConfig(format!("serialize snapshot: {e}")))?;
        let snapshot_enc = self
            .crypto
            .encrypt_str(&json_payload, aad::DELIVERY_CONTENT)?;

        match &self.pool {
            DbPool::Sqlite(p) => {
                let mut tx = DbPool::begin_sqlite_immediate(p).await?;
                let sel_sql = format!(
                    "SELECT {DELIVERY_RECORD_COLS} FROM delivery_records WHERE id = ?"
                );
                let row = sqlx::query(&sel_sql)
                    .bind(record_id)
                    .fetch_optional(&mut *tx)
                    .await?
                    .ok_or_else(|| DeliveryError::RecordNotFound(record_id.to_string()))?;
                let rec = decode_delivery_record!(row)?;

                if rec.progress().content_bound {
                    let existing_ct: Vec<u8> = sqlx::query_scalar(
                        "SELECT delivered_content_enc FROM delivery_records WHERE id = ?",
                    )
                    .bind(rec.id)
                    .fetch_one(&mut *tx)
                    .await?;
                    let existing_secrets = self.decrypt_snapshot(&existing_ct)?;
                    tx.commit().await?;
                    return Ok(AllocationResult {
                        record: rec,
                        secrets: existing_secrets,
                        remaining_stock: None,
                    });
                }

                let next = rec
                    .status
                    .transition(DeliveryEvent::KeysAllocated, rec.progress())?;

                let upd_sql = format!(
                    "UPDATE delivery_records SET status = ?, binding_id = ?, source_type = ?, \
                     key_count = ?, delivered_content_enc = ?, keys_allocated_at = ?, \
                     version = version + 1, updated_at = ? \
                     WHERE id = ? AND version = ? RETURNING {DELIVERY_RECORD_COLS}"
                );
                let updated_row = sqlx::query(&upd_sql)
                    .bind(next.as_str())
                    .bind(binding_id)
                    .bind(source_type.as_str())
                    .bind(secrets.len() as i64)
                    .bind(&snapshot_enc)
                    .bind(now)
                    .bind(now)
                    .bind(rec.id)
                    .bind(rec.version)
                    .fetch_optional(&mut *tx)
                    .await?
                    .ok_or_else(|| DeliveryError::ConcurrencyConflict(rec.order_id.clone()))?;
                let updated = decode_delivery_record!(updated_row)?;

                sqlx::query(
                    "INSERT INTO delivery_attempts \
                     (delivery_record_id, attempt_no, action, success, error, created_at) \
                     VALUES (?, ?, ?, TRUE, NULL, ?)",
                )
                .bind(updated.id)
                .bind(updated.retry_count + 1)
                .bind(action)
                .bind(now)
                .execute(&mut *tx)
                .await?;

                tx.commit().await?;
                Ok(AllocationResult {
                    record: updated,
                    secrets,
                    remaining_stock: None,
                })
            }
            DbPool::Postgres(p) => {
                let mut tx = DbPool::begin_postgres(p).await?;
                let sel_sql = format!(
                    "SELECT {DELIVERY_RECORD_COLS} FROM delivery_records WHERE id = $1 FOR UPDATE"
                );
                let row = sqlx::query(&sel_sql)
                    .bind(record_id)
                    .fetch_optional(&mut *tx)
                    .await?
                    .ok_or_else(|| DeliveryError::RecordNotFound(record_id.to_string()))?;
                let rec = decode_delivery_record!(row)?;

                if rec.progress().content_bound {
                    let existing_ct: Vec<u8> = sqlx::query_scalar(
                        "SELECT delivered_content_enc FROM delivery_records WHERE id = $1",
                    )
                    .bind(rec.id)
                    .fetch_one(&mut *tx)
                    .await?;
                    let existing_secrets = self.decrypt_snapshot(&existing_ct)?;
                    tx.commit().await?;
                    return Ok(AllocationResult {
                        record: rec,
                        secrets: existing_secrets,
                        remaining_stock: None,
                    });
                }

                let next = rec
                    .status
                    .transition(DeliveryEvent::KeysAllocated, rec.progress())?;

                let upd_sql = format!(
                    "UPDATE delivery_records SET status = $1, binding_id = $2, source_type = $3, \
                     key_count = $4, delivered_content_enc = $5, keys_allocated_at = $6, \
                     version = version + 1, updated_at = $7 \
                     WHERE id = $8 AND version = $9 RETURNING {DELIVERY_RECORD_COLS}"
                );
                let updated_row = sqlx::query(&upd_sql)
                    .bind(next.as_str())
                    .bind(binding_id)
                    .bind(source_type.as_str())
                    .bind(secrets.len() as i64)
                    .bind(&snapshot_enc)
                    .bind(now)
                    .bind(now)
                    .bind(rec.id)
                    .bind(rec.version)
                    .fetch_optional(&mut *tx)
                    .await?
                    .ok_or_else(|| DeliveryError::ConcurrencyConflict(rec.order_id.clone()))?;
                let updated = decode_delivery_record!(updated_row)?;

                sqlx::query(
                    "INSERT INTO delivery_attempts \
                     (delivery_record_id, attempt_no, action, success, error, created_at) \
                     VALUES ($1, $2, $3, TRUE, NULL, $4)",
                )
                .bind(updated.id)
                .bind(updated.retry_count + 1)
                .bind(action)
                .bind(now)
                .execute(&mut *tx)
                .await?;

                tx.commit().await?;
                Ok(AllocationResult {
                    record: updated,
                    secrets,
                    remaining_stock: None,
                })
            }
        }
    }

    /// 读取已经绑定到该订单的卡密或内容快照（供失败补偿重试使用，绝不二次分配）。
    pub async fn load_bound_secrets(
        &self,
        record: &DeliveryRecord,
    ) -> Result<Vec<String>, DeliveryError> {
        if record.source_type == Some(DeliverySourceType::CardPool) {
            let rows: Vec<Vec<u8>> = match &self.pool {
                DbPool::Sqlite(p) => {
                    sqlx::query_scalar(
                        "SELECT secret_enc FROM card_keys WHERE delivery_record_id = ? ORDER BY id ASC",
                    )
                    .bind(record.id)
                    .fetch_all(p)
                    .await?
                }
                DbPool::Postgres(p) => {
                    sqlx::query_scalar(
                        "SELECT secret_enc FROM card_keys WHERE delivery_record_id = $1 ORDER BY id ASC",
                    )
                    .bind(record.id)
                    .fetch_all(p)
                    .await?
                }
            };
            rows.iter()
                .map(|ct| self.crypto.decrypt_string(ct, aad::CARD_SECRET).map_err(Into::into))
                .collect()
        } else {
            let ct: Option<Vec<u8>> = match &self.pool {
                DbPool::Sqlite(p) => {
                    sqlx::query_scalar(
                        "SELECT delivered_content_enc FROM delivery_records WHERE id = ?",
                    )
                    .bind(record.id)
                    .fetch_one(p)
                    .await?
                }
                DbPool::Postgres(p) => {
                    sqlx::query_scalar(
                        "SELECT delivered_content_enc FROM delivery_records WHERE id = $1",
                    )
                    .bind(record.id)
                    .fetch_one(p)
                    .await?
                }
            };
            match ct {
                Some(bytes) => self.decrypt_snapshot(&bytes),
                None => Err(DeliveryError::RecordNotFound(format!(
                    "missing content snapshot for order {}",
                    record.order_id
                ))),
            }
        }
    }

    fn decrypt_snapshot(&self, bytes: &[u8]) -> Result<Vec<String>, DeliveryError> {
        let json = self.crypto.decrypt_string(bytes, aad::DELIVERY_CONTENT)?;
        serde_json::from_str(&json)
            .map_err(|e| DeliveryError::InvalidConfig(format!("corrupt content snapshot: {e}")))
    }

    // =========================================================================
    // 发送确认、完成、失败重试、退款与补偿查询
    // =========================================================================

    /// 原子标记消息已发送，并将卡密状态推进为 `Delivered`，聊天表仅落脱敏摘要。
    pub async fn mark_message_sent(
        &self,
        record: &DeliveryRecord,
        platform_message_id: Option<&str>,
        now: TimestampMs,
    ) -> Result<DeliveryRecord, DeliveryError> {
        let next = record
            .status
            .transition(DeliveryEvent::MessageSent, record.progress())?;
        let synthetic_msg_id = platform_message_id
            .map(str::to_owned)
            .unwrap_or_else(|| format!("delivery-{}", record.order_id));
        let placeholder = delivery_message_placeholder(&record.order_id, record.key_count.max(0) as usize);

        match &self.pool {
            DbPool::Sqlite(p) => {
                let mut tx = DbPool::begin_sqlite_immediate(p).await?;
                let upd_sql = format!(
                    "UPDATE delivery_records SET status = ?, message_sent_at = ?, last_error = NULL, \
                     version = version + 1, updated_at = ? \
                     WHERE id = ? AND version = ? RETURNING {DELIVERY_RECORD_COLS}"
                );
                let row = sqlx::query(&upd_sql)
                    .bind(next.as_str())
                    .bind(now)
                    .bind(now)
                    .bind(record.id)
                    .bind(record.version)
                    .fetch_optional(&mut *tx)
                    .await?
                    .ok_or_else(|| DeliveryError::ConcurrencyConflict(record.order_id.clone()))?;
                let updated = decode_delivery_record!(row)?;

                if updated.source_type == Some(DeliverySourceType::CardPool) {
                    sqlx::query(
                        "UPDATE card_keys SET status = 'delivered', delivered_at = ?, updated_at = ? \
                         WHERE delivery_record_id = ? AND status = 'allocated'",
                    )
                    .bind(now)
                    .bind(now)
                    .bind(updated.id)
                    .execute(&mut *tx)
                    .await?;
                }

                sqlx::query(
                    "INSERT INTO delivery_attempts \
                     (delivery_record_id, attempt_no, action, success, error, created_at) \
                     VALUES (?, ?, 'send_message', TRUE, NULL, ?)",
                )
                .bind(updated.id)
                .bind(updated.retry_count + 1)
                .bind(now)
                .execute(&mut *tx)
                .await?;

                if let Some(session_id) = updated.session_id.as_deref() {
                    sqlx::query(
                        "INSERT OR IGNORE INTO chat_messages \
                         (account_id, session_id, message_id, direction, item_id, content_type, content, reply_source, sent_at, created_at) \
                         VALUES (?, ?, ?, 'out', ?, 'text', ?, 'delivery', ?, ?)",
                    )
                    .bind(updated.account_id)
                    .bind(session_id)
                    .bind(&synthetic_msg_id)
                    .bind(updated.item_id.as_deref())
                    .bind(&placeholder)
                    .bind(now)
                    .bind(now)
                    .execute(&mut *tx)
                    .await?;
                }

                tx.commit().await?;
                Ok(updated)
            }
            DbPool::Postgres(p) => {
                let mut tx = DbPool::begin_postgres(p).await?;
                let upd_sql = format!(
                    "UPDATE delivery_records SET status = $1, message_sent_at = $2, last_error = NULL, \
                     version = version + 1, updated_at = $3 \
                     WHERE id = $4 AND version = $5 RETURNING {DELIVERY_RECORD_COLS}"
                );
                let row = sqlx::query(&upd_sql)
                    .bind(next.as_str())
                    .bind(now)
                    .bind(now)
                    .bind(record.id)
                    .bind(record.version)
                    .fetch_optional(&mut *tx)
                    .await?
                    .ok_or_else(|| DeliveryError::ConcurrencyConflict(record.order_id.clone()))?;
                let updated = decode_delivery_record!(row)?;

                if updated.source_type == Some(DeliverySourceType::CardPool) {
                    sqlx::query(
                        "UPDATE card_keys SET status = 'delivered', delivered_at = $1, updated_at = $2 \
                         WHERE delivery_record_id = $3 AND status = 'allocated'",
                    )
                    .bind(now)
                    .bind(now)
                    .bind(updated.id)
                    .execute(&mut *tx)
                    .await?;
                }

                sqlx::query(
                    "INSERT INTO delivery_attempts \
                     (delivery_record_id, attempt_no, action, success, error, created_at) \
                     VALUES ($1, $2, 'send_message', TRUE, NULL, $3)",
                )
                .bind(updated.id)
                .bind(updated.retry_count + 1)
                .bind(now)
                .execute(&mut *tx)
                .await?;

                if let Some(session_id) = updated.session_id.as_deref() {
                    sqlx::query(
                        "INSERT INTO chat_messages \
                         (account_id, session_id, message_id, direction, item_id, content_type, content, reply_source, sent_at, created_at) \
                         VALUES ($1, $2, $3, 'out', $4, 'text', $5, 'delivery', $6, $7) \
                         ON CONFLICT (account_id, message_id) DO NOTHING",
                    )
                    .bind(updated.account_id)
                    .bind(session_id)
                    .bind(&synthetic_msg_id)
                    .bind(updated.item_id.as_deref())
                    .bind(&placeholder)
                    .bind(now)
                    .bind(now)
                    .execute(&mut *tx)
                    .await?;
                }

                tx.commit().await?;
                Ok(updated)
            }
        }
    }

    /// 原子推进 `MessageSent -> ShipmentConfirmed -> Completed` 并释放租约锁。
    pub async fn mark_completed(
        &self,
        record: &DeliveryRecord,
        now: TimestampMs,
    ) -> Result<DeliveryRecord, DeliveryError> {
        let mut progress = record.progress();
        let after_confirm = if record.status == DeliveryStatus::ShipmentConfirmed {
            DeliveryStatus::ShipmentConfirmed
        } else {
            let s = record
                .status
                .transition(DeliveryEvent::ShipmentConfirmed, progress)?;
            progress.shipment_confirmed = true;
            s
        };
        let final_status = after_confirm.transition(DeliveryEvent::Complete, progress)?;

        match &self.pool {
            DbPool::Sqlite(p) => {
                let mut tx = DbPool::begin_sqlite_immediate(p).await?;
                let upd_sql = format!(
                    "UPDATE delivery_records SET status = ?, \
                     shipment_confirmed_at = COALESCE(shipment_confirmed_at, ?), \
                     completed_at = ?, lock_owner = NULL, lock_expires_at = NULL, \
                     last_error = NULL, version = version + 1, updated_at = ? \
                     WHERE id = ? AND version = ? RETURNING {DELIVERY_RECORD_COLS}"
                );
                let row = sqlx::query(&upd_sql)
                    .bind(final_status.as_str())
                    .bind(now)
                    .bind(now)
                    .bind(now)
                    .bind(record.id)
                    .bind(record.version)
                    .fetch_optional(&mut *tx)
                    .await?
                    .ok_or_else(|| DeliveryError::ConcurrencyConflict(record.order_id.clone()))?;
                let updated = decode_delivery_record!(row)?;

                sqlx::query(
                    "INSERT INTO delivery_attempts \
                     (delivery_record_id, attempt_no, action, success, error, created_at) \
                     VALUES (?, ?, 'confirm_shipment', TRUE, NULL, ?)",
                )
                .bind(updated.id)
                .bind(updated.retry_count + 1)
                .bind(now)
                .execute(&mut *tx)
                .await?;

                tx.commit().await?;
                Ok(updated)
            }
            DbPool::Postgres(p) => {
                let mut tx = DbPool::begin_postgres(p).await?;
                let upd_sql = format!(
                    "UPDATE delivery_records SET status = $1, \
                     shipment_confirmed_at = COALESCE(shipment_confirmed_at, $2), \
                     completed_at = $3, lock_owner = NULL, lock_expires_at = NULL, \
                     last_error = NULL, version = version + 1, updated_at = $4 \
                     WHERE id = $5 AND version = $6 RETURNING {DELIVERY_RECORD_COLS}"
                );
                let row = sqlx::query(&upd_sql)
                    .bind(final_status.as_str())
                    .bind(now)
                    .bind(now)
                    .bind(now)
                    .bind(record.id)
                    .bind(record.version)
                    .fetch_optional(&mut *tx)
                    .await?
                    .ok_or_else(|| DeliveryError::ConcurrencyConflict(record.order_id.clone()))?;
                let updated = decode_delivery_record!(row)?;

                sqlx::query(
                    "INSERT INTO delivery_attempts \
                     (delivery_record_id, attempt_no, action, success, error, created_at) \
                     VALUES ($1, $2, 'confirm_shipment', TRUE, NULL, $3)",
                )
                .bind(updated.id)
                .bind(updated.retry_count + 1)
                .bind(now)
                .execute(&mut *tx)
                .await?;

                tx.commit().await?;
                Ok(updated)
            }
        }
    }

    /// 外部已发货（远端状态已为 Shipped/Completed）时直接收口为 `Completed`。
    pub async fn mark_externally_completed(
        &self,
        record: &DeliveryRecord,
        now: TimestampMs,
    ) -> Result<DeliveryRecord, DeliveryError> {
        match &self.pool {
            DbPool::Sqlite(p) => {
                let sql = format!(
                    "UPDATE delivery_records SET status = 'completed', completed_at = ?, \
                     lock_owner = NULL, lock_expires_at = NULL, last_error = NULL, \
                     version = version + 1, updated_at = ? \
                     WHERE id = ? AND version = ? RETURNING {DELIVERY_RECORD_COLS}"
                );
                let row = sqlx::query(&sql)
                    .bind(now)
                    .bind(now)
                    .bind(record.id)
                    .bind(record.version)
                    .fetch_optional(p)
                    .await?
                    .ok_or_else(|| DeliveryError::ConcurrencyConflict(record.order_id.clone()))?;
                decode_delivery_record!(row)
            }
            DbPool::Postgres(p) => {
                let sql = format!(
                    "UPDATE delivery_records SET status = 'completed', completed_at = $1, \
                     lock_owner = NULL, lock_expires_at = NULL, last_error = NULL, \
                     version = version + 1, updated_at = $2 \
                     WHERE id = $3 AND version = $4 RETURNING {DELIVERY_RECORD_COLS}"
                );
                let row = sqlx::query(&sql)
                    .bind(now)
                    .bind(now)
                    .bind(record.id)
                    .bind(record.version)
                    .fetch_optional(p)
                    .await?
                    .ok_or_else(|| DeliveryError::ConcurrencyConflict(record.order_id.clone()))?;
                decode_delivery_record!(row)
            }
        }
    }

    /// 记录一次失败并根据重试次数/不可重试标记决定进入 `RetryPending` 还是升级 `ManualInterventionRequired`。
    /// 绝不解绑或释放已分配的卡密。
    #[allow(clippy::too_many_arguments)]
    pub async fn mark_failed_or_escalate(
        &self,
        record: &DeliveryRecord,
        action: &str,
        error_msg: &str,
        force_escalate: bool,
        next_retry_at: Option<TimestampMs>,
        now: TimestampMs,
    ) -> Result<(DeliveryRecord, bool), DeliveryError> {
        let progress = record.progress();
        let failed = record.status.transition(DeliveryEvent::Fail, progress)?;
        let new_retry_count = record.retry_count + 1;
        let escalate = force_escalate || new_retry_count >= record.max_retries;
        let (target_status, scheduled_at) = if escalate {
            (failed.transition(DeliveryEvent::Escalate, progress)?, None)
        } else {
            (
                failed.transition(DeliveryEvent::ScheduleRetry, progress)?,
                next_retry_at.or(Some(now)),
            )
        };

        let truncated_err: String = error_msg.chars().take(500).collect();

        match &self.pool {
            DbPool::Sqlite(p) => {
                let mut tx = DbPool::begin_sqlite_immediate(p).await?;
                let upd_sql = format!(
                    "UPDATE delivery_records SET status = ?, retry_count = ?, next_retry_at = ?, \
                     last_error = ?, lock_owner = NULL, lock_expires_at = NULL, \
                     version = version + 1, updated_at = ? \
                     WHERE id = ? AND version = ? RETURNING {DELIVERY_RECORD_COLS}"
                );
                let row = sqlx::query(&upd_sql)
                    .bind(target_status.as_str())
                    .bind(new_retry_count)
                    .bind(scheduled_at)
                    .bind(&truncated_err)
                    .bind(now)
                    .bind(record.id)
                    .bind(record.version)
                    .fetch_optional(&mut *tx)
                    .await?
                    .ok_or_else(|| DeliveryError::ConcurrencyConflict(record.order_id.clone()))?;
                let updated = decode_delivery_record!(row)?;

                sqlx::query(
                    "INSERT INTO delivery_attempts \
                     (delivery_record_id, attempt_no, action, success, error, created_at) \
                     VALUES (?, ?, ?, FALSE, ?, ?)",
                )
                .bind(updated.id)
                .bind(new_retry_count)
                .bind(action)
                .bind(&truncated_err)
                .bind(now)
                .execute(&mut *tx)
                .await?;

                tx.commit().await?;
                Ok((updated, escalate))
            }
            DbPool::Postgres(p) => {
                let mut tx = DbPool::begin_postgres(p).await?;
                let upd_sql = format!(
                    "UPDATE delivery_records SET status = $1, retry_count = $2, next_retry_at = $3, \
                     last_error = $4, lock_owner = NULL, lock_expires_at = NULL, \
                     version = version + 1, updated_at = $5 \
                     WHERE id = $6 AND version = $7 RETURNING {DELIVERY_RECORD_COLS}"
                );
                let row = sqlx::query(&upd_sql)
                    .bind(target_status.as_str())
                    .bind(new_retry_count)
                    .bind(scheduled_at)
                    .bind(&truncated_err)
                    .bind(now)
                    .bind(record.id)
                    .bind(record.version)
                    .fetch_optional(&mut *tx)
                    .await?
                    .ok_or_else(|| DeliveryError::ConcurrencyConflict(record.order_id.clone()))?;
                let updated = decode_delivery_record!(row)?;

                sqlx::query(
                    "INSERT INTO delivery_attempts \
                     (delivery_record_id, attempt_no, action, success, error, created_at) \
                     VALUES ($1, $2, $3, FALSE, $4, $5)",
                )
                .bind(updated.id)
                .bind(new_retry_count)
                .bind(action)
                .bind(&truncated_err)
                .bind(now)
                .execute(&mut *tx)
                .await?;

                tx.commit().await?;
                Ok((updated, escalate))
            }
        }
    }

    /// 退款处理：未绑定内容转 `Cancelled`；已绑定内容转 `Refunded` 并将已分配卡密置为 `Voided`（绝不回池）。
    pub async fn mark_refunded(
        &self,
        order_id: &str,
        reason: Option<&str>,
        now: TimestampMs,
    ) -> Result<Option<DeliveryRecord>, DeliveryError> {
        match &self.pool {
            DbPool::Sqlite(p) => {
                let mut tx = DbPool::begin_sqlite_immediate(p).await?;
                let sel_sql = format!(
                    "SELECT {DELIVERY_RECORD_COLS} FROM delivery_records WHERE order_id = ?"
                );
                let Some(row) = sqlx::query(&sel_sql)
                    .bind(order_id)
                    .fetch_optional(&mut *tx)
                    .await?
                else {
                    tx.commit().await?;
                    return Ok(None);
                };
                let rec = decode_delivery_record!(row)?;
                if rec.status.is_terminal() {
                    tx.commit().await?;
                    return Ok(Some(rec));
                }
                let target = rec.status.transition(DeliveryEvent::Refund, rec.progress())?;
                let upd_sql = format!(
                    "UPDATE delivery_records SET status = ?, last_error = COALESCE(?, last_error), \
                     lock_owner = NULL, lock_expires_at = NULL, version = version + 1, updated_at = ? \
                     WHERE id = ? RETURNING {DELIVERY_RECORD_COLS}"
                );
                let updated_row = sqlx::query(&upd_sql)
                    .bind(target.as_str())
                    .bind(reason)
                    .bind(now)
                    .bind(rec.id)
                    .fetch_one(&mut *tx)
                    .await?;
                let updated = decode_delivery_record!(updated_row)?;

                if target == DeliveryStatus::Refunded {
                    sqlx::query(
                        "UPDATE card_keys SET status = 'voided', updated_at = ? \
                         WHERE delivery_record_id = ? AND status = 'allocated'",
                    )
                    .bind(now)
                    .bind(updated.id)
                    .execute(&mut *tx)
                    .await?;
                }

                tx.commit().await?;
                Ok(Some(updated))
            }
            DbPool::Postgres(p) => {
                let mut tx = DbPool::begin_postgres(p).await?;
                let sel_sql = format!(
                    "SELECT {DELIVERY_RECORD_COLS} FROM delivery_records WHERE order_id = $1 FOR UPDATE"
                );
                let Some(row) = sqlx::query(&sel_sql)
                    .bind(order_id)
                    .fetch_optional(&mut *tx)
                    .await?
                else {
                    tx.commit().await?;
                    return Ok(None);
                };
                let rec = decode_delivery_record!(row)?;
                if rec.status.is_terminal() {
                    tx.commit().await?;
                    return Ok(Some(rec));
                }
                let target = rec.status.transition(DeliveryEvent::Refund, rec.progress())?;
                let upd_sql = format!(
                    "UPDATE delivery_records SET status = $1, last_error = COALESCE($2, last_error), \
                     lock_owner = NULL, lock_expires_at = NULL, version = version + 1, updated_at = $3 \
                     WHERE id = $4 RETURNING {DELIVERY_RECORD_COLS}"
                );
                let updated_row = sqlx::query(&upd_sql)
                    .bind(target.as_str())
                    .bind(reason)
                    .bind(now)
                    .bind(rec.id)
                    .fetch_one(&mut *tx)
                    .await?;
                let updated = decode_delivery_record!(updated_row)?;

                if target == DeliveryStatus::Refunded {
                    sqlx::query(
                        "UPDATE card_keys SET status = 'voided', updated_at = $1 \
                         WHERE delivery_record_id = $2 AND status = 'allocated'",
                    )
                    .bind(now)
                    .bind(updated.id)
                    .execute(&mut *tx)
                    .await?;
                }

                tx.commit().await?;
                Ok(Some(updated))
            }
        }
    }

    /// 人工手动触发补发：将 `ManualInterventionRequired`（或 `DeliveryFailed` / `RetryPending`）
    /// 重置为 `RetryPending` 并立即加租约锁执行。
    pub async fn prepare_manual_retry(
        &self,
        order_id: &str,
        reset_retry_count: bool,
        owner: &str,
        lease_ttl_ms: i64,
        now: TimestampMs,
    ) -> Result<DeliveryRecord, DeliveryError> {
        let expires = now + lease_ttl_ms;
        match &self.pool {
            DbPool::Sqlite(p) => {
                let mut tx = DbPool::begin_sqlite_immediate(p).await?;
                let sel_sql = format!(
                    "SELECT {DELIVERY_RECORD_COLS} FROM delivery_records WHERE order_id = ?"
                );
                let row = sqlx::query(&sel_sql)
                    .bind(order_id)
                    .fetch_optional(&mut *tx)
                    .await?
                    .ok_or_else(|| DeliveryError::RecordNotFound(order_id.to_owned()))?;
                let rec = decode_delivery_record!(row)?;
                if rec.lock_owner.is_some() && rec.lock_expires_at.unwrap_or(0) > now {
                    tx.rollback().await?;
                    return Err(DeliveryError::ConcurrencyConflict(rec.order_id));
                }
                let next = manual_retry_target(&rec)?;
                let new_retry = if reset_retry_count { 0 } else { rec.retry_count };
                let upd_sql = format!(
                    "UPDATE delivery_records SET status = ?, retry_count = ?, next_retry_at = ?, \
                     lock_owner = ?, lock_expires_at = ?, version = version + 1, updated_at = ? \
                     WHERE id = ? AND version = ? RETURNING {DELIVERY_RECORD_COLS}"
                );
                let updated = sqlx::query(&upd_sql)
                    .bind(next.as_str())
                    .bind(new_retry)
                    .bind(now)
                    .bind(owner)
                    .bind(expires)
                    .bind(now)
                    .bind(rec.id)
                    .bind(rec.version)
                    .fetch_optional(&mut *tx)
                    .await?
                    .ok_or_else(|| DeliveryError::ConcurrencyConflict(rec.order_id.clone()))?;
                tx.commit().await?;
                decode_delivery_record!(updated)
            }
            DbPool::Postgres(p) => {
                let mut tx = DbPool::begin_postgres(p).await?;
                let sel_sql = format!(
                    "SELECT {DELIVERY_RECORD_COLS} FROM delivery_records WHERE order_id = $1 FOR UPDATE"
                );
                let row = sqlx::query(&sel_sql)
                    .bind(order_id)
                    .fetch_optional(&mut *tx)
                    .await?
                    .ok_or_else(|| DeliveryError::RecordNotFound(order_id.to_owned()))?;
                let rec = decode_delivery_record!(row)?;
                if rec.lock_owner.is_some() && rec.lock_expires_at.unwrap_or(0) > now {
                    tx.rollback().await?;
                    return Err(DeliveryError::ConcurrencyConflict(rec.order_id));
                }
                let next = manual_retry_target(&rec)?;
                let new_retry = if reset_retry_count { 0 } else { rec.retry_count };
                let upd_sql = format!(
                    "UPDATE delivery_records SET status = $1, retry_count = $2, next_retry_at = $3, \
                     lock_owner = $4, lock_expires_at = $5, version = version + 1, updated_at = $6 \
                     WHERE id = $7 AND version = $8 RETURNING {DELIVERY_RECORD_COLS}"
                );
                let updated = sqlx::query(&upd_sql)
                    .bind(next.as_str())
                    .bind(new_retry)
                    .bind(now)
                    .bind(owner)
                    .bind(expires)
                    .bind(now)
                    .bind(rec.id)
                    .bind(rec.version)
                    .fetch_optional(&mut *tx)
                    .await?
                    .ok_or_else(|| DeliveryError::ConcurrencyConflict(rec.order_id.clone()))?;
                tx.commit().await?;
                decode_delivery_record!(updated)
            }
        }
    }

    /// 扫描需要补偿恢复的记录 ID（卡死或到达重试时间、且当前无有效租约）。
    pub async fn list_reconcile_candidates(
        &self,
        now: TimestampMs,
        limit: i64,
    ) -> Result<Vec<i64>, DeliveryError> {
        let lim = limit.max(1);
        match &self.pool {
            DbPool::Sqlite(p) => {
                let ids: Vec<i64> = sqlx::query_scalar(
                    "SELECT id FROM delivery_records \
                     WHERE (lock_expires_at IS NULL OR lock_expires_at <= ?) \
                       AND ( \
                         status IN ('paid', 'key_allocated', 'message_sent', 'shipment_confirmed', 'delivery_failed') \
                         OR (status = 'retry_pending' AND (next_retry_at IS NULL OR next_retry_at <= ?)) \
                       ) \
                     ORDER BY updated_at ASC LIMIT ?",
                )
                .bind(now)
                .bind(now)
                .bind(lim)
                .fetch_all(p)
                .await?;
                Ok(ids)
            }
            DbPool::Postgres(p) => {
                let ids: Vec<i64> = sqlx::query_scalar(
                    "SELECT id FROM delivery_records \
                     WHERE (lock_expires_at IS NULL OR lock_expires_at <= $1) \
                       AND ( \
                         status IN ('paid', 'key_allocated', 'message_sent', 'shipment_confirmed', 'delivery_failed') \
                         OR (status = 'retry_pending' AND (next_retry_at IS NULL OR next_retry_at <= $2)) \
                       ) \
                     ORDER BY updated_at ASC LIMIT $3",
                )
                .bind(now)
                .bind(now)
                .bind(lim)
                .fetch_all(p)
                .await?;
                Ok(ids)
            }
        }
    }

    /// 补偿任务原子认领单条待恢复记录。
    pub async fn claim_record_for_resume(
        &self,
        record_id: i64,
        owner: &str,
        lease_ttl_ms: i64,
        now: TimestampMs,
    ) -> Result<Option<DeliveryRecord>, DeliveryError> {
        let expires = now + lease_ttl_ms;
        match &self.pool {
            DbPool::Sqlite(p) => {
                let mut tx = DbPool::begin_sqlite_immediate(p).await?;
                let sql = format!(
                    "UPDATE delivery_records SET \
                     status = CASE WHEN status = 'delivery_failed' THEN 'retry_pending' ELSE status END, \
                     lock_owner = ?, lock_expires_at = ?, \
                     version = version + 1, updated_at = ? \
                     WHERE id = ? \
                       AND (lock_expires_at IS NULL OR lock_expires_at <= ?) \
                       AND ( \
                         status IN ('paid', 'key_allocated', 'message_sent', 'shipment_confirmed', 'delivery_failed') \
                         OR (status = 'retry_pending' AND (next_retry_at IS NULL OR next_retry_at <= ?)) \
                       ) \
                     RETURNING {DELIVERY_RECORD_COLS}"
                );
                let row = sqlx::query(&sql)
                    .bind(owner)
                    .bind(expires)
                    .bind(now)
                    .bind(record_id)
                    .bind(now)
                    .bind(now)
                    .fetch_optional(&mut *tx)
                    .await?;
                tx.commit().await?;
                row.map(|r| decode_delivery_record!(r)).transpose()
            }
            DbPool::Postgres(p) => {
                let mut tx = DbPool::begin_postgres(p).await?;
                let sql = format!(
                    "UPDATE delivery_records SET \
                     status = CASE WHEN status = 'delivery_failed' THEN 'retry_pending' ELSE status END, \
                     lock_owner = $1, lock_expires_at = $2, \
                     version = version + 1, updated_at = $3 \
                     WHERE id = $4 \
                       AND (lock_expires_at IS NULL OR lock_expires_at <= $5) \
                       AND ( \
                         status IN ('paid', 'key_allocated', 'message_sent', 'shipment_confirmed', 'delivery_failed') \
                         OR (status = 'retry_pending' AND (next_retry_at IS NULL OR next_retry_at <= $6)) \
                       ) \
                     RETURNING {DELIVERY_RECORD_COLS}"
                );
                let row = sqlx::query(&sql)
                    .bind(owner)
                    .bind(expires)
                    .bind(now)
                    .bind(record_id)
                    .bind(now)
                    .bind(now)
                    .fetch_optional(&mut *tx)
                    .await?;
                tx.commit().await?;
                row.map(|r| decode_delivery_record!(r)).transpose()
            }
        }
    }

    pub async fn release_lease(
        &self,
        record_id: i64,
        owner: &str,
        now: TimestampMs,
    ) -> Result<(), DeliveryError> {
        match &self.pool {
            DbPool::Sqlite(p) => {
                sqlx::query(
                    "UPDATE delivery_records SET lock_owner = NULL, lock_expires_at = NULL, updated_at = ? \
                     WHERE id = ? AND lock_owner = ?",
                )
                .bind(now)
                .bind(record_id)
                .bind(owner)
                .execute(p)
                .await?;
            }
            DbPool::Postgres(p) => {
                sqlx::query(
                    "UPDATE delivery_records SET lock_owner = NULL, lock_expires_at = NULL, updated_at = $1 \
                     WHERE id = $2 AND lock_owner = $3",
                )
                .bind(now)
                .bind(record_id)
                .bind(owner)
                .execute(p)
                .await?;
            }
        }
        Ok(())
    }

    pub async fn get_record_by_order(
        &self,
        order_id: &str,
    ) -> Result<Option<DeliveryRecord>, DeliveryError> {
        match &self.pool {
            DbPool::Sqlite(p) => {
                let sql = format!(
                    "SELECT {DELIVERY_RECORD_COLS} FROM delivery_records WHERE order_id = ?"
                );
                let row = sqlx::query(&sql).bind(order_id).fetch_optional(p).await?;
                row.map(|r| decode_delivery_record!(r)).transpose()
            }
            DbPool::Postgres(p) => {
                let sql = format!(
                    "SELECT {DELIVERY_RECORD_COLS} FROM delivery_records WHERE order_id = $1"
                );
                let row = sqlx::query(&sql).bind(order_id).fetch_optional(p).await?;
                row.map(|r| decode_delivery_record!(r)).transpose()
            }
        }
    }

    pub async fn list_attempts(
        &self,
        record_id: i64,
    ) -> Result<Vec<DeliveryAttempt>, DeliveryError> {
        match &self.pool {
            DbPool::Sqlite(p) => {
                let rows = sqlx::query(
                    "SELECT id, delivery_record_id, attempt_no, action, success, error, created_at \
                     FROM delivery_attempts WHERE delivery_record_id = ? ORDER BY id ASC",
                )
                .bind(record_id)
                .fetch_all(p)
                .await?;
                rows.into_iter()
                    .map(|r| {
                        Ok(DeliveryAttempt {
                            id: r.try_get("id")?,
                            delivery_record_id: r.try_get("delivery_record_id")?,
                            attempt_no: r.try_get("attempt_no")?,
                            action: r.try_get("action")?,
                            success: r.try_get("success")?,
                            error: r.try_get("error")?,
                            created_at: r.try_get("created_at")?,
                        })
                    })
                    .collect()
            }
            DbPool::Postgres(p) => {
                let rows = sqlx::query(
                    "SELECT id, delivery_record_id, attempt_no, action, success, error, created_at \
                     FROM delivery_attempts WHERE delivery_record_id = $1 ORDER BY id ASC",
                )
                .bind(record_id)
                .fetch_all(p)
                .await?;
                rows.into_iter()
                    .map(|r| {
                        Ok(DeliveryAttempt {
                            id: r.try_get("id")?,
                            delivery_record_id: r.try_get("delivery_record_id")?,
                            attempt_no: r.try_get("attempt_no")?,
                            action: r.try_get("action")?,
                            success: r.try_get("success")?,
                            error: r.try_get("error")?,
                            created_at: r.try_get("created_at")?,
                        })
                    })
                    .collect()
            }
        }
    }
}

fn existing_payment_skip_reason(rec: &DeliveryRecord, now: TimestampMs) -> Option<&'static str> {
    if rec.status.is_completed() {
        return Some("already_completed");
    }
    if rec.status.is_terminal() {
        return Some("already_terminal");
    }
    if rec.status == DeliveryStatus::AwaitingConfirmation {
        return Some("awaiting_confirmation");
    }
    if rec.status == DeliveryStatus::ManualInterventionRequired {
        return Some("manual_intervention_required");
    }
    if rec.lock_owner.is_some() && rec.lock_expires_at.unwrap_or(0) > now {
        return Some("in_flight");
    }
    if rec.status != DeliveryStatus::Paid {
        return Some("in_retry_pipeline");
    }
    None
}

fn manual_retry_target(rec: &DeliveryRecord) -> Result<DeliveryStatus, DeliveryError> {
    match rec.status {
        DeliveryStatus::ManualInterventionRequired => Ok(rec
            .status
            .transition(DeliveryEvent::ManualRetry, rec.progress())?),
        DeliveryStatus::DeliveryFailed => Ok(rec
            .status
            .transition(DeliveryEvent::ScheduleRetry, rec.progress())?),
        DeliveryStatus::RetryPending
        | DeliveryStatus::Paid
        | DeliveryStatus::KeyAllocated
        | DeliveryStatus::MessageSent
        | DeliveryStatus::ShipmentConfirmed => Ok(DeliveryStatus::RetryPending),
        _ => Err(rec
            .status
            .transition(DeliveryEvent::ManualRetry, rec.progress())
            .unwrap_err()
            .into()),
    }
}


