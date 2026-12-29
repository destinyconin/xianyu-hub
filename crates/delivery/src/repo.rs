//! 发货引擎双数据库方言（SQLite WAL / PostgreSQL）事务仓储。
//!
//! 所有防重发关键路径均在单个 ACID 事务内完成：
//! - SQLite 使用 `BEGIN IMMEDIATE` 获取写锁并由 `busy_timeout` 排队，规避 WAL 读升写死锁；
//! - PostgreSQL 使用 `ON CONFLICT DO NOTHING` + `SELECT ... FOR UPDATE [SKIP LOCKED]` 行级锁；
//! - 结合 `delivery_records.order_id` 唯一索引、`version` 乐观锁 CAS、以及领域状态机守卫形成多层防线。

use std::collections::{HashMap, HashSet};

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
    shipment_confirmed_at, completed_at, buyer_rated_at, seller_rated_at, red_flower_sent_at, \
    lock_owner, lock_expires_at, \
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
            buyer_rated_at: r.try_get("buyer_rated_at")?,
            seller_rated_at: r.try_get("seller_rated_at")?,
            red_flower_sent_at: r.try_get("red_flower_sent_at")?,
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
        self.create_card_group_with_owner(None, name, description, low_stock_threshold, now)
            .await
    }

    pub async fn create_card_group_with_owner(
        &self,
        owner_user_id: Option<i64>,
        name: &str,
        description: Option<&str>,
        low_stock_threshold: i64,
        now: TimestampMs,
    ) -> Result<CardGroup, DeliveryError> {
        let threshold = low_stock_threshold.max(0);
        match &self.pool {
            DbPool::Sqlite(p) => {
                let sql = format!(
                    "INSERT INTO card_groups (owner_user_id, name, description, low_stock_threshold, created_at, updated_at) \
                     VALUES (?, ?, ?, ?, ?, ?) RETURNING {CARD_GROUP_COLS}"
                );
                let row = sqlx::query(&sql)
                    .bind(owner_user_id)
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
                    "INSERT INTO card_groups (owner_user_id, name, description, low_stock_threshold, created_at, updated_at) \
                     VALUES ($1, $2, $3, $4, $5, $6) RETURNING {CARD_GROUP_COLS}"
                );
                let row = sqlx::query(&sql)
                    .bind(owner_user_id)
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

    pub async fn update_card_group(
        &self,
        group_id: i64,
        name: Option<&str>,
        description: Option<Option<&str>>,
        low_stock_threshold: Option<i64>,
        now: TimestampMs,
    ) -> Result<Option<CardGroup>, DeliveryError> {
        let Some(existing) = self.get_card_group(group_id).await? else {
            return Ok(None);
        };
        let next_name = match name {
            Some(n) => {
                let trimmed = n.trim();
                if trimmed.is_empty() {
                    return Err(DeliveryError::InvalidConfig(
                        "card_group name must not be empty".into(),
                    ));
                }
                trimmed.to_owned()
            }
            None => existing.name,
        };
        let next_desc: Option<String> = match description {
            Some(d) => d.map(str::trim).filter(|s| !s.is_empty()).map(str::to_owned),
            None => existing.description,
        };
        let next_threshold = low_stock_threshold
            .map(|t| t.max(0))
            .unwrap_or(existing.low_stock_threshold);

        match &self.pool {
            DbPool::Sqlite(p) => {
                let sql = format!(
                    "UPDATE card_groups SET name = ?, description = ?, low_stock_threshold = ?, updated_at = ? \
                     WHERE id = ? RETURNING {CARD_GROUP_COLS}"
                );
                let row = sqlx::query(&sql)
                    .bind(&next_name)
                    .bind(next_desc.as_deref())
                    .bind(next_threshold)
                    .bind(now)
                    .bind(group_id)
                    .fetch_optional(p)
                    .await?;
                row.map(|r| decode_card_group!(r)).transpose()
            }
            DbPool::Postgres(p) => {
                let sql = format!(
                    "UPDATE card_groups SET name = $1, description = $2, low_stock_threshold = $3, updated_at = $4 \
                     WHERE id = $5 RETURNING {CARD_GROUP_COLS}"
                );
                let row = sqlx::query(&sql)
                    .bind(&next_name)
                    .bind(next_desc.as_deref())
                    .bind(next_threshold)
                    .bind(now)
                    .bind(group_id)
                    .fetch_optional(p)
                    .await?;
                row.map(|r| decode_card_group!(r)).transpose()
            }
        }
    }

    /// 批量导入卡密（默认自动去重；开启 `allow_duplicate` 时支持按 `repeat_count` 批量重复导入相同卡密）。
    pub async fn import_cards(
        &self,
        group_id: i64,
        raw_lines: &[String],
        import_batch: Option<&str>,
        now: TimestampMs,
    ) -> Result<ImportSummary, DeliveryError> {
        self.import_cards_with_options(group_id, raw_lines, import_batch, false, 1, now)
            .await
    }

    pub async fn import_cards_with_options(
        &self,
        group_id: i64,
        raw_lines: &[String],
        import_batch: Option<&str>,
        allow_duplicate: bool,
        repeat_count: usize,
        now: TimestampMs,
    ) -> Result<ImportSummary, DeliveryError> {
        const MAX_IMPORT_ROWS: usize = 10_000;

        let effective_repeat = if allow_duplicate {
            if repeat_count == 0 || repeat_count > MAX_IMPORT_ROWS {
                return Err(DeliveryError::InvalidConfig(format!(
                    "重复导入次数必须在 1~{MAX_IMPORT_ROWS} 之间"
                )));
            }
            repeat_count
        } else {
            1
        };

        let mut summary = ImportSummary {
            total_lines: raw_lines.len(),
            ..Default::default()
        };

        let mut prepared: Vec<(Vec<u8>, String)> = Vec::new();

        if allow_duplicate {
            let mut non_empty: Vec<String> = Vec::with_capacity(raw_lines.len());
            for line in raw_lines {
                match normalize_secret(line) {
                    Some(secret) => non_empty.push(secret),
                    None => summary.empty_skipped += 1,
                }
            }
            let total_expanded = non_empty.len().saturating_mul(effective_repeat);
            if total_expanded > MAX_IMPORT_ROWS {
                return Err(DeliveryError::InvalidConfig(format!(
                    "单次最多导入 {MAX_IMPORT_ROWS} 条卡密（当前展开 {total_expanded} 条），请调小重复次数或分批导入"
                )));
            }
            summary.total_lines = total_expanded;
            prepared.reserve(total_expanded);
            for secret in &non_empty {
                let hash = self
                    .crypto
                    .blind_index(blind_domain::CARD_SECRET, secret.as_bytes());
                for _ in 0..effective_repeat {
                    // 每条记录使用独立随机 Nonce 静态加密
                    let enc = self.crypto.encrypt_str(secret, aad::CARD_SECRET)?;
                    prepared.push((enc, hash.clone()));
                }
            }
        } else {
            let mut seen = HashSet::with_capacity(raw_lines.len().min(MAX_IMPORT_ROWS));
            let mut non_empty_count = 0usize;
            for line in raw_lines {
                let Some(secret) = normalize_secret(line) else {
                    summary.empty_skipped += 1;
                    continue;
                };
                non_empty_count += 1;
                if non_empty_count > MAX_IMPORT_ROWS {
                    return Err(DeliveryError::InvalidConfig(format!(
                        "单次最多导入 {MAX_IMPORT_ROWS} 条非空卡密，请分批导入"
                    )));
                }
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
        }

        if prepared.is_empty() {
            return Ok(summary);
        }

        const CHUNK_SIZE: usize = 200;

        match &self.pool {
            DbPool::Sqlite(p) => {
                let mut tx = DbPool::begin_sqlite_immediate(p).await?;
                let mut to_insert: Vec<&(Vec<u8>, String)> = Vec::with_capacity(prepared.len());
                if allow_duplicate {
                    to_insert.extend(prepared.iter());
                } else {
                    let mut existing: HashSet<String> = HashSet::new();
                    for chunk in prepared.chunks(CHUNK_SIZE) {
                        let placeholders = vec!["?"; chunk.len()].join(",");
                        let sql = format!(
                            "SELECT secret_hash FROM card_keys WHERE group_id = ? AND secret_hash IN ({placeholders})"
                        );
                        let mut q = sqlx::query_scalar::<_, String>(&sql).bind(group_id);
                        for (_, h) in chunk {
                            q = q.bind(h);
                        }
                        for h in q.fetch_all(&mut *tx).await? {
                            existing.insert(h);
                        }
                    }
                    for item in &prepared {
                        if existing.contains(&item.1) {
                            summary.duplicates += 1;
                        } else {
                            to_insert.push(item);
                        }
                    }
                }
                for chunk in to_insert.chunks(CHUNK_SIZE) {
                    let values_sql = vec!["(?, ?, ?, 'available', ?, ?, ?)"; chunk.len()].join(",");
                    let sql = format!(
                        "INSERT INTO card_keys \
                         (group_id, secret_enc, secret_hash, status, import_batch, created_at, updated_at) \
                         VALUES {values_sql}"
                    );
                    let mut q = sqlx::query(&sql);
                    for (enc, hash) in chunk {
                        q = q
                            .bind(group_id)
                            .bind(enc)
                            .bind(hash)
                            .bind(import_batch)
                            .bind(now)
                            .bind(now);
                    }
                    let res = q.execute(&mut *tx).await?;
                    summary.imported += res.rows_affected() as usize;
                }
                tx.commit().await?;
            }
            DbPool::Postgres(p) => {
                let mut tx = DbPool::begin_postgres(p).await?;
                let mut to_insert: Vec<&(Vec<u8>, String)> = Vec::with_capacity(prepared.len());
                if allow_duplicate {
                    to_insert.extend(prepared.iter());
                } else {
                    // 同一卡密池去重导入串行化，防止并发重复导入穿透
                    sqlx::query("SELECT id FROM card_groups WHERE id = $1 FOR UPDATE")
                        .bind(group_id)
                        .fetch_optional(&mut *tx)
                        .await?;
                    let mut existing: HashSet<String> = HashSet::new();
                    for chunk in prepared.chunks(CHUNK_SIZE) {
                        let hashes: Vec<&str> = chunk.iter().map(|(_, h)| h.as_str()).collect();
                        let found: Vec<String> = sqlx::query_scalar(
                            "SELECT secret_hash FROM card_keys WHERE group_id = $1 AND secret_hash = ANY($2)",
                        )
                        .bind(group_id)
                        .bind(&hashes)
                        .fetch_all(&mut *tx)
                        .await?;
                        existing.extend(found);
                    }
                    for item in &prepared {
                        if existing.contains(&item.1) {
                            summary.duplicates += 1;
                        } else {
                            to_insert.push(item);
                        }
                    }
                }
                for chunk in to_insert.chunks(CHUNK_SIZE) {
                    let mut values_parts = Vec::with_capacity(chunk.len());
                    for i in 0..chunk.len() {
                        let base = i * 6;
                        values_parts.push(format!(
                            "(${}, ${}, ${}, 'available', ${}, ${}, ${})",
                            base + 1,
                            base + 2,
                            base + 3,
                            base + 4,
                            base + 5,
                            base + 6
                        ));
                    }
                    let sql = format!(
                        "INSERT INTO card_keys \
                         (group_id, secret_enc, secret_hash, status, import_batch, created_at, updated_at) \
                         VALUES {}",
                        values_parts.join(",")
                    );
                    let mut q = sqlx::query(&sql);
                    for (enc, hash) in chunk {
                        q = q
                            .bind(group_id)
                            .bind(enc)
                            .bind(hash)
                            .bind(import_batch)
                            .bind(now)
                            .bind(now);
                    }
                    let res = q.execute(&mut *tx).await?;
                    summary.imported += res.rows_affected() as usize;
                }
                tx.commit().await?;
            }
        }

        Ok(summary)
    }

    /// 批量聚合指定分组的库存统计（仅扫描目标 `group_id` + 覆盖索引 `ix_card_keys_group_status`，消除 N+1 与跨租户全表扫描）。
    pub async fn stock_summaries_batch(
        &self,
        groups: &[(i64, i64)],
    ) -> Result<Vec<StockSummary>, DeliveryError> {
        if groups.is_empty() {
            return Ok(Vec::new());
        }
        let mut by_group: HashMap<i64, StockSummary> = HashMap::with_capacity(groups.len());
        let mut group_ids: Vec<i64> = Vec::with_capacity(groups.len());
        for &(gid, threshold) in groups {
            group_ids.push(gid);
            by_group.insert(
                gid,
                StockSummary {
                    group_id: gid,
                    low_stock_threshold: threshold,
                    ..Default::default()
                },
            );
        }

        let mut rows: Vec<(i64, String, i64)> = Vec::new();
        match &self.pool {
            DbPool::Sqlite(p) => {
                for chunk in group_ids.chunks(200) {
                    let placeholders = vec!["?"; chunk.len()].join(",");
                    let sql = format!(
                        "SELECT group_id, status, COUNT(*) FROM card_keys \
                         WHERE group_id IN ({placeholders}) GROUP BY group_id, status"
                    );
                    let mut q = sqlx::query_as::<_, (i64, String, i64)>(&sql);
                    for &gid in chunk {
                        q = q.bind(gid);
                    }
                    rows.extend(q.fetch_all(p).await?);
                }
            }
            DbPool::Postgres(p) => {
                rows = sqlx::query_as(
                    "SELECT group_id, status, COUNT(*) FROM card_keys \
                     WHERE group_id = ANY($1) GROUP BY group_id, status",
                )
                .bind(&group_ids)
                .fetch_all(p)
                .await?;
            }
        }

        for (gid, status, count) in rows {
            if let Some(entry) = by_group.get_mut(&gid) {
                match status.parse::<CardKeyStatus>()? {
                    CardKeyStatus::Available => entry.available = count,
                    CardKeyStatus::Allocated => entry.allocated = count,
                    CardKeyStatus::Delivered => entry.delivered = count,
                    CardKeyStatus::Voided => entry.voided = count,
                }
            }
        }

        Ok(groups
            .iter()
            .filter_map(|(gid, _)| by_group.remove(gid))
            .collect())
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

    /// 手动作废单张卡密（仅 `Available` 或未关联在途订单的 `Allocated` 允许手动作废，`Delivered` 及在途锁卡拒绝）。
    pub async fn void_card_key(
        &self,
        card_key_id: i64,
        now: TimestampMs,
    ) -> Result<(), DeliveryError> {
        let check_voidable = |status_str: &str, rec_status: Option<&str>| -> Result<CardKeyStatus, DeliveryError> {
            let status = status_str.parse::<CardKeyStatus>()?;
            if status == CardKeyStatus::Allocated {
                let is_terminal = matches!(
                    rec_status,
                    None | Some("completed") | Some("refunded") | Some("cancelled")
                );
                if !is_terminal {
                    return Err(DeliveryError::CardKeyInvalid(
                        "该卡密已被在途发货订单锁定，禁止手动作废；如需取消请先处理对应订单退款".into(),
                    ));
                }
            }
            Ok(status.transition(CardKeyEvent::Void)?)
        };

        match &self.pool {
            DbPool::Sqlite(p) => {
                let mut tx = DbPool::begin_sqlite_immediate(p).await?;
                let row: Option<(String, Option<String>)> = sqlx::query_as(
                    "SELECT k.status, r.status \
                     FROM card_keys k LEFT JOIN delivery_records r ON r.id = k.delivery_record_id \
                     WHERE k.id = ?",
                )
                .bind(card_key_id)
                .fetch_optional(&mut *tx)
                .await?;
                let (status_str, rec_status) = row.ok_or_else(|| {
                    DeliveryError::RecordNotFound(format!("卡密 #{card_key_id} 不存在"))
                })?;
                let next = check_voidable(&status_str, rec_status.as_deref())?;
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
                let row: Option<(String, Option<String>)> = sqlx::query_as(
                    "SELECT k.status, r.status \
                     FROM card_keys k LEFT JOIN delivery_records r ON r.id = k.delivery_record_id \
                     WHERE k.id = $1 FOR UPDATE OF k",
                )
                .bind(card_key_id)
                .fetch_optional(&mut *tx)
                .await?;
                let (status_str, rec_status) = row.ok_or_else(|| {
                    DeliveryError::RecordNotFound(format!("卡密 #{card_key_id} 不存在"))
                })?;
                let next = check_voidable(&status_str, rec_status.as_deref())?;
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

    /// 删除单张卡密（仅允许删除无在途订单关联的 `voided` 已作废或 `delivered` 已发出卡密）。
    pub async fn delete_card_key(&self, card_key_id: i64) -> Result<(), DeliveryError> {
        let validate_and_check = |status: &str, rec_status: Option<&str>| -> Result<(), DeliveryError> {
            match status {
                "voided" | "delivered" => {
                    let is_terminal = matches!(
                        rec_status,
                        None | Some("completed") | Some("refunded") | Some("cancelled")
                    );
                    if !is_terminal {
                        return Err(DeliveryError::CardKeyInvalid(
                            "该卡密关联订单仍在发货处理中，请等待订单终态后再删除".into(),
                        ));
                    }
                    Ok(())
                }
                _ => Err(DeliveryError::CardKeyInvalid(
                    "仅允许删除已发出或已作废的卡密，可用/已锁定卡密请先作废".into(),
                )),
            }
        };

        match &self.pool {
            DbPool::Sqlite(p) => {
                let mut tx = DbPool::begin_sqlite_immediate(p).await?;
                let row: Option<(String, Option<String>)> = sqlx::query_as(
                    "SELECT k.status, r.status \
                     FROM card_keys k LEFT JOIN delivery_records r ON r.id = k.delivery_record_id \
                     WHERE k.id = ?",
                )
                .bind(card_key_id)
                .fetch_optional(&mut *tx)
                .await?;
                let (status, rec_status) = row.ok_or_else(|| {
                    DeliveryError::RecordNotFound(format!("卡密 #{card_key_id} 不存在"))
                })?;
                validate_and_check(&status, rec_status.as_deref())?;
                sqlx::query("DELETE FROM card_keys WHERE id = ?")
                    .bind(card_key_id)
                    .execute(&mut *tx)
                    .await?;
                tx.commit().await?;
            }
            DbPool::Postgres(p) => {
                let mut tx = DbPool::begin_postgres(p).await?;
                let row: Option<(String, Option<String>)> = sqlx::query_as(
                    "SELECT k.status, r.status \
                     FROM card_keys k LEFT JOIN delivery_records r ON r.id = k.delivery_record_id \
                     WHERE k.id = $1 FOR UPDATE OF k",
                )
                .bind(card_key_id)
                .fetch_optional(&mut *tx)
                .await?;
                let (status, rec_status) = row.ok_or_else(|| {
                    DeliveryError::RecordNotFound(format!("卡密 #{card_key_id} 不存在"))
                })?;
                validate_and_check(&status, rec_status.as_deref())?;
                sqlx::query("DELETE FROM card_keys WHERE id = $1")
                    .bind(card_key_id)
                    .execute(&mut *tx)
                    .await?;
                tx.commit().await?;
            }
        }
        Ok(())
    }

    /// 批量清理分组内已作废和/或已发出（且无在途订单关联）的历史卡密。
    pub async fn cleanup_card_keys(
        &self,
        group_id: i64,
        include_delivered: bool,
        include_voided: bool,
    ) -> Result<u64, DeliveryError> {
        if !include_delivered && !include_voided {
            return Ok(0);
        }
        let deleted = match &self.pool {
            DbPool::Sqlite(p) => {
                sqlx::query(
                    "DELETE FROM card_keys \
                     WHERE group_id = ? \
                       AND ((? AND status = 'voided') OR (? AND status = 'delivered')) \
                       AND ( \
                         delivery_record_id IS NULL \
                         OR EXISTS ( \
                           SELECT 1 FROM delivery_records r \
                           WHERE r.id = card_keys.delivery_record_id \
                             AND r.status IN ('completed', 'refunded', 'cancelled') \
                         ) \
                       )",
                )
                .bind(group_id)
                .bind(include_voided)
                .bind(include_delivered)
                .execute(p)
                .await?
                .rows_affected()
            }
            DbPool::Postgres(p) => {
                sqlx::query(
                    "DELETE FROM card_keys \
                     WHERE group_id = $1 \
                       AND (($2 AND status = 'voided') OR ($3 AND status = 'delivered')) \
                       AND ( \
                         delivery_record_id IS NULL \
                         OR EXISTS ( \
                           SELECT 1 FROM delivery_records r \
                           WHERE r.id = card_keys.delivery_record_id \
                             AND r.status IN ('completed', 'refunded', 'cancelled') \
                         ) \
                       )",
                )
                .bind(group_id)
                .bind(include_voided)
                .bind(include_delivered)
                .execute(p)
                .await?
                .rows_affected()
            }
        };
        Ok(deleted)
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
                      fixed_content_enc = COALESCE(excluded.fixed_content_enc, delivery_bindings.fixed_content_enc), \
                      fixed_image_url = excluded.fixed_image_url, \
                      external_api_url = excluded.external_api_url, \
                      external_api_secret_enc = COALESCE(excluded.external_api_secret_enc, delivery_bindings.external_api_secret_enc), \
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
                      fixed_content_enc = COALESCE(EXCLUDED.fixed_content_enc, delivery_bindings.fixed_content_enc), \
                      fixed_image_url = EXCLUDED.fixed_image_url, \
                      external_api_url = EXCLUDED.external_api_url, \
                      external_api_secret_enc = COALESCE(EXCLUDED.external_api_secret_enc, delivery_bindings.external_api_secret_enc), \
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

    /// 按「精确 SKU 名称 -> 空 SKU 兜底」顺序解析商品发货绑定。
    pub async fn resolve_binding(
        &self,
        account_id: i64,
        item_id: &str,
        sku_name: Option<&str>,
    ) -> Result<Option<DeliveryBinding>, DeliveryError> {
        self.resolve_binding_for_order(account_id, item_id, None, sku_name)
            .await
    }

    /// 按「精确 SKU ID -> 精确 SKU 名称 -> 规格值匹配 -> 空 SKU 兜底」顺序解析商品发货绑定。
    pub async fn resolve_binding_for_order(
        &self,
        account_id: i64,
        item_id: &str,
        sku_id: Option<&str>,
        sku_name: Option<&str>,
    ) -> Result<Option<DeliveryBinding>, DeliveryError> {
        let sid = sku_id.unwrap_or("").trim();
        let sname = sku_name.unwrap_or("").trim();
        let rows: Vec<DeliveryBinding> = match &self.pool {
            DbPool::Sqlite(p) => {
                let sql = format!(
                    "SELECT {BINDING_COLS} FROM delivery_bindings \
                     WHERE account_id = ? AND item_id = ? AND enabled = TRUE"
                );
                let raw = sqlx::query(&sql)
                    .bind(account_id)
                    .bind(item_id)
                    .fetch_all(p)
                    .await?;
                raw.into_iter()
                    .map(|r| decode_binding!(r))
                    .collect::<Result<Vec<_>, _>>()?
            }
            DbPool::Postgres(p) => {
                let sql = format!(
                    "SELECT {BINDING_COLS} FROM delivery_bindings \
                     WHERE account_id = $1 AND item_id = $2 AND enabled = TRUE"
                );
                let raw = sqlx::query(&sql)
                    .bind(account_id)
                    .bind(item_id)
                    .fetch_all(p)
                    .await?;
                raw.into_iter()
                    .map(|r| decode_binding!(r))
                    .collect::<Result<Vec<_>, _>>()?
            }
        };

        let mut effective_sid = sid.to_owned();
        let mut effective_sname = sname.replace('：', ":");
        if (effective_sid.is_empty() || effective_sname.is_empty()) && !rows.is_empty() {
            if let Ok(Some(skus_raw)) = self.load_item_skus_json(account_id, item_id).await {
                if let Ok(skus) = serde_json::from_str::<Vec<xh_protocol::ItemSkuInfo>>(&skus_raw) {
                    if effective_sid.is_empty() && !effective_sname.is_empty() {
                        if let Some(m) = skus
                            .iter()
                            .find(|s| s.spec_text.trim().replace('：', ":") == effective_sname)
                        {
                            effective_sid = m.sku_id.trim().to_owned();
                        } else {
                            let needle = effective_sname
                                .split_once(':')
                                .map(|(_, v)| v.trim())
                                .unwrap_or(effective_sname.as_str());
                            if !needle.is_empty() {
                                let matches: Vec<&xh_protocol::ItemSkuInfo> = skus
                                    .iter()
                                    .filter(|s| {
                                        let st = s.spec_text.trim().replace('：', ":");
                                        st == needle
                                            || st
                                                .split_once(':')
                                                .map(|(_, v)| v.trim() == needle)
                                                .unwrap_or(false)
                                            || (s.properties.len() == 1
                                                && s.properties[0].value.trim() == needle)
                                    })
                                    .collect();
                                if matches.len() == 1 {
                                    effective_sid = matches[0].sku_id.trim().to_owned();
                                }
                            }
                        }
                    } else if effective_sname.is_empty() && !effective_sid.is_empty() {
                        if let Some(m) = skus.iter().find(|s| s.sku_id.trim() == effective_sid) {
                            effective_sname = m.spec_text.trim().replace('：', ":");
                        }
                    }
                }
            }
        }

        // 1. 精确匹配平台 SKU ID
        if !effective_sid.is_empty() {
            if let Some(exact) = rows.iter().find(|b| b.sku_key == effective_sid) {
                return Ok(Some(exact.clone()));
            }
        }
        // 2. 精确匹配完整规格文本（如 "时长:月卡"，兼容全角冒号 "："）
        let norm_sname = effective_sname.replace('：', ":");
        if !norm_sname.is_empty() {
            if let Some(exact) = rows
                .iter()
                .find(|b| b.sku_key.trim().replace('：', ":") == norm_sname)
            {
                return Ok(Some(exact.clone()));
            }
            // 3. 兼容仅填规格值（如订单返回 "时长:月卡"，绑定填写 "月卡"；或订单返回 "2份"，绑定填写 "份数:2份"）
            if let Some((_, val_part)) = norm_sname.split_once(':') {
                let val_trimmed = val_part.trim();
                if !val_trimmed.is_empty() {
                    if let Some(m) = rows.iter().find(|b| b.sku_key.trim() == val_trimmed) {
                        return Ok(Some(m.clone()));
                    }
                }
            } else {
                let matches: Vec<&DeliveryBinding> = rows
                    .iter()
                    .filter(|b| {
                        let bk = b.sku_key.trim().replace('：', ":");
                        bk.split_once(':')
                            .map(|(_, v)| v.trim() == norm_sname)
                            .unwrap_or(false)
                    })
                    .collect();
                if matches.len() == 1 {
                    return Ok(Some(matches[0].clone()));
                }
            }
        }
        // 4. 兜底空 SKU 绑定
        Ok(rows.into_iter().find(|b| b.sku_key.is_empty()))
    }

    async fn load_item_skus_json(
        &self,
        account_id: i64,
        item_id: &str,
    ) -> Result<Option<String>, DeliveryError> {
        let raw: Option<String> = match &self.pool {
            DbPool::Sqlite(p) => {
                sqlx::query_scalar(
                    "SELECT skus_json FROM items WHERE account_id = ? AND item_id = ?",
                )
                .bind(account_id)
                .bind(item_id)
                .fetch_optional(p)
                .await?
            }
            DbPool::Postgres(p) => {
                sqlx::query_scalar(
                    "SELECT skus_json FROM items WHERE account_id = $1 AND item_id = $2",
                )
                .bind(account_id)
                .bind(item_id)
                .fetch_optional(p)
                .await?
            }
        };
        Ok(raw.filter(|s| !s.trim().is_empty() && s.trim() != "[]"))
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

    /// 仅在远端确认订单仍为 `WaitingPayment` 或商品已关闭自动发货且未绑定任何内容时删除未锁卡的占位/待重试行。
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
                       AND status IN ('paid', 'retry_pending', 'delivery_failed') \
                       AND key_count = 0 AND delivered_content_enc IS NULL",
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
                       AND status IN ('paid', 'retry_pending', 'delivery_failed') \
                       AND key_count = 0 AND delivered_content_enc IS NULL",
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
            if rows.is_empty() || (record.key_count > 0 && rows.len() as i64 != record.key_count) {
                return Err(DeliveryError::CardKeyInvalid(format!(
                    "订单 {} 已绑定卡密记录缺失（预期 {} 条，实际 {} 条），请人工核查",
                    record.order_id,
                    record.key_count,
                    rows.len()
                )));
            }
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

    /// 退款处理（严格按 `account_id + order_id` 隔离，杜绝跨账号/跨租户误作废）：
    /// 未绑定内容转 `Cancelled`；已绑定内容转 `Refunded` 并将已分配卡密置为 `Voided`（绝不回池）。
    pub async fn mark_refunded(
        &self,
        account_id: i64,
        order_id: &str,
        reason: Option<&str>,
        now: TimestampMs,
    ) -> Result<Option<DeliveryRecord>, DeliveryError> {
        match &self.pool {
            DbPool::Sqlite(p) => {
                let mut tx = DbPool::begin_sqlite_immediate(p).await?;
                let sel_sql = format!(
                    "SELECT {DELIVERY_RECORD_COLS} FROM delivery_records \
                     WHERE account_id = ? AND order_id = ?"
                );
                let Some(row) = sqlx::query(&sel_sql)
                    .bind(account_id)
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
                    "SELECT {DELIVERY_RECORD_COLS} FROM delivery_records \
                     WHERE account_id = $1 AND order_id = $2 FOR UPDATE"
                );
                let Some(row) = sqlx::query(&sel_sql)
                    .bind(account_id)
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

    /// 从本地 `conversations` 表按「账号 + 买家 + 商品（优先） / 最近会话（兜底）」反查聊天会话 ID。
    /// 解决闲鱼 `order.detail` 接口不返回 `sessionId` 导致轮询拉单无法发消息的问题。
    pub async fn find_session_id_for_buyer(
        &self,
        account_id: i64,
        buyer_id: &str,
        item_id: Option<&str>,
    ) -> Result<Option<String>, DeliveryError> {
        let buyer_id = buyer_id.trim();
        if buyer_id.is_empty() || buyer_id == "unknown" {
            return Ok(None);
        }
        let item_opt = item_id.map(str::trim).filter(|s| !s.is_empty());

        match &self.pool {
            DbPool::Sqlite(p) => {
                if let Some(iid) = item_opt {
                    let exact: Option<String> = sqlx::query_scalar(
                        "SELECT session_id FROM conversations \
                         WHERE account_id = ? AND buyer_id = ? AND item_id = ? \
                         ORDER BY updated_at DESC LIMIT 1",
                    )
                    .bind(account_id)
                    .bind(buyer_id)
                    .bind(iid)
                    .fetch_optional(p)
                    .await?;
                    if exact.as_deref().is_some_and(|s| !s.is_empty()) {
                        return Ok(exact);
                    }
                }
                let fallback: Option<String> = sqlx::query_scalar(
                    "SELECT session_id FROM conversations \
                     WHERE account_id = ? AND buyer_id = ? \
                     ORDER BY updated_at DESC LIMIT 1",
                )
                .bind(account_id)
                .bind(buyer_id)
                .fetch_optional(p)
                .await?;
                Ok(fallback.filter(|s| !s.is_empty()))
            }
            DbPool::Postgres(p) => {
                if let Some(iid) = item_opt {
                    let exact: Option<String> = sqlx::query_scalar(
                        "SELECT session_id FROM conversations \
                         WHERE account_id = $1 AND buyer_id = $2 AND item_id = $3 \
                         ORDER BY updated_at DESC LIMIT 1",
                    )
                    .bind(account_id)
                    .bind(buyer_id)
                    .bind(iid)
                    .fetch_optional(p)
                    .await?;
                    if exact.as_deref().is_some_and(|s| !s.is_empty()) {
                        return Ok(exact);
                    }
                }
                let fallback: Option<String> = sqlx::query_scalar(
                    "SELECT session_id FROM conversations \
                     WHERE account_id = $1 AND buyer_id = $2 \
                     ORDER BY updated_at DESC LIMIT 1",
                )
                .bind(account_id)
                .bind(buyer_id)
                .fetch_optional(p)
                .await?;
                Ok(fallback.filter(|s| !s.is_empty()))
            }
        }
    }

    /// 补写已解析出的 `session_id` 到发货流水行（CAS 版本推进）。
    pub async fn update_record_session_id(
        &self,
        record_id: i64,
        version: i64,
        session_id: &str,
        now: TimestampMs,
    ) -> Result<DeliveryRecord, DeliveryError> {
        match &self.pool {
            DbPool::Sqlite(p) => {
                let sql = format!(
                    "UPDATE delivery_records SET session_id = ?, version = version + 1, updated_at = ? \
                     WHERE id = ? AND version = ? RETURNING {DELIVERY_RECORD_COLS}"
                );
                let row = sqlx::query(&sql)
                    .bind(session_id)
                    .bind(now)
                    .bind(record_id)
                    .bind(version)
                    .fetch_optional(p)
                    .await?
                    .ok_or_else(|| DeliveryError::ConcurrencyConflict(record_id.to_string()))?;
                decode_delivery_record!(row)
            }
            DbPool::Postgres(p) => {
                let sql = format!(
                    "UPDATE delivery_records SET session_id = $1, version = version + 1, updated_at = $2 \
                     WHERE id = $3 AND version = $4 RETURNING {DELIVERY_RECORD_COLS}"
                );
                let row = sqlx::query(&sql)
                    .bind(session_id)
                    .bind(now)
                    .bind(record_id)
                    .bind(version)
                    .fetch_optional(p)
                    .await?
                    .ok_or_else(|| DeliveryError::ConcurrencyConflict(record_id.to_string()))?;
                decode_delivery_record!(row)
            }
        }
    }

    /// 按买家与可选商品反查最近一笔已完成发货的订单号（供无 orderId 的评价/收货事件关联）。
    pub async fn find_latest_order_for_buyer(
        &self,
        account_id: i64,
        buyer_id: Option<&str>,
        session_id: Option<&str>,
        item_id: Option<&str>,
    ) -> Result<Option<String>, DeliveryError> {
        let buyer = buyer_id.map(str::trim).filter(|s| !s.is_empty());
        let sess = session_id.map(str::trim).filter(|s| !s.is_empty());
        let item = item_id.map(str::trim).filter(|s| !s.is_empty());
        if buyer.is_none() && sess.is_none() {
            return Ok(None);
        }

        match &self.pool {
            DbPool::Sqlite(p) => {
                if let (Some(b), Some(iid)) = (buyer, item) {
                    let res: Option<String> = sqlx::query_scalar(
                        "SELECT order_id FROM delivery_records \
                         WHERE account_id = ? AND buyer_id = ? AND item_id = ? \
                           AND status IN ('completed', 'shipment_confirmed', 'message_sent') \
                         ORDER BY updated_at DESC LIMIT 1",
                    )
                    .bind(account_id)
                    .bind(b)
                    .bind(iid)
                    .fetch_optional(p)
                    .await?;
                    if res.is_some() {
                        return Ok(res);
                    }
                }
                if let Some(b) = buyer {
                    let res: Option<String> = sqlx::query_scalar(
                        "SELECT order_id FROM delivery_records \
                         WHERE account_id = ? AND buyer_id = ? \
                           AND status IN ('completed', 'shipment_confirmed', 'message_sent') \
                         ORDER BY updated_at DESC LIMIT 1",
                    )
                    .bind(account_id)
                    .bind(b)
                    .fetch_optional(p)
                    .await?;
                    if res.is_some() {
                        return Ok(res);
                    }
                }
                if let Some(s) = sess {
                    let res: Option<String> = sqlx::query_scalar(
                        "SELECT order_id FROM delivery_records \
                         WHERE account_id = ? AND session_id = ? \
                           AND status IN ('completed', 'shipment_confirmed', 'message_sent') \
                         ORDER BY updated_at DESC LIMIT 1",
                    )
                    .bind(account_id)
                    .bind(s)
                    .fetch_optional(p)
                    .await?;
                    return Ok(res);
                }
                Ok(None)
            }
            DbPool::Postgres(p) => {
                if let (Some(b), Some(iid)) = (buyer, item) {
                    let res: Option<String> = sqlx::query_scalar(
                        "SELECT order_id FROM delivery_records \
                         WHERE account_id = $1 AND buyer_id = $2 AND item_id = $3 \
                           AND status IN ('completed', 'shipment_confirmed', 'message_sent') \
                         ORDER BY updated_at DESC LIMIT 1",
                    )
                    .bind(account_id)
                    .bind(b)
                    .bind(iid)
                    .fetch_optional(p)
                    .await?;
                    if res.is_some() {
                        return Ok(res);
                    }
                }
                if let Some(b) = buyer {
                    let res: Option<String> = sqlx::query_scalar(
                        "SELECT order_id FROM delivery_records \
                         WHERE account_id = $1 AND buyer_id = $2 \
                           AND status IN ('completed', 'shipment_confirmed', 'message_sent') \
                         ORDER BY updated_at DESC LIMIT 1",
                    )
                    .bind(account_id)
                    .bind(b)
                    .fetch_optional(p)
                    .await?;
                    if res.is_some() {
                        return Ok(res);
                    }
                }
                if let Some(s) = sess {
                    let res: Option<String> = sqlx::query_scalar(
                        "SELECT order_id FROM delivery_records \
                         WHERE account_id = $1 AND session_id = $2 \
                           AND status IN ('completed', 'shipment_confirmed', 'message_sent') \
                         ORDER BY updated_at DESC LIMIT 1",
                    )
                    .bind(account_id)
                    .bind(s)
                    .fetch_optional(p)
                    .await?;
                    return Ok(res);
                }
                Ok(None)
            }
        }
    }

    // =========================================================================
    // 售后自动化动作（自动好评 / 自动求小红花）幂等账本
    // =========================================================================

    pub async fn record_buyer_rated(
        &self,
        order_id: &str,
        now: TimestampMs,
    ) -> Result<(), DeliveryError> {
        match &self.pool {
            DbPool::Sqlite(p) => {
                sqlx::query(
                    "UPDATE delivery_records SET buyer_rated_at = COALESCE(buyer_rated_at, ?), updated_at = ? \
                     WHERE order_id = ?",
                )
                .bind(now)
                .bind(now)
                .bind(order_id)
                .execute(p)
                .await?;
            }
            DbPool::Postgres(p) => {
                sqlx::query(
                    "UPDATE delivery_records SET buyer_rated_at = COALESCE(buyer_rated_at, $1), updated_at = $2 \
                     WHERE order_id = $3",
                )
                .bind(now)
                .bind(now)
                .bind(order_id)
                .execute(p)
                .await?;
            }
        }
        Ok(())
    }

    /// 原子认领订单售后动作（`action = "auto_rate" | "red_flower"`）。
    /// - 首次认领返回 `true`；
    /// - 已完成、正在进行中（10 分钟内）或失败超限（>=5 次）返回 `false`，保证零重复评价/刷屏。
    pub async fn claim_post_action(
        &self,
        account_id: i64,
        order_id: &str,
        action: &str,
        detail: Option<&str>,
        scheduled_at: TimestampMs,
        now: TimestampMs,
    ) -> Result<bool, DeliveryError> {
        let stale_cutoff = now - 10 * 60_000;
        match &self.pool {
            DbPool::Sqlite(p) => {
                let mut tx = DbPool::begin_sqlite_immediate(p).await?;
                let ins = sqlx::query(
                    "INSERT OR IGNORE INTO order_post_actions \
                     (account_id, order_id, action, status, detail, attempts, scheduled_at, created_at, updated_at) \
                     VALUES (?, ?, ?, 'pending', ?, 1, ?, ?, ?)",
                )
                .bind(account_id)
                .bind(order_id)
                .bind(action)
                .bind(detail)
                .bind(scheduled_at)
                .bind(now)
                .bind(now)
                .execute(&mut *tx)
                .await?;
                if ins.rows_affected() == 1 {
                    tx.commit().await?;
                    return Ok(true);
                }
                let upd = sqlx::query(
                    "UPDATE order_post_actions \
                     SET status = 'pending', detail = COALESCE(?, detail), attempts = attempts + 1, \
                         scheduled_at = ?, updated_at = ? \
                     WHERE account_id = ? AND order_id = ? AND action = ? \
                       AND ((status = 'failed' AND attempts < 5) \
                            OR (status = 'pending' AND COALESCE(scheduled_at, updated_at) < ?))",
                )
                .bind(detail)
                .bind(scheduled_at)
                .bind(now)
                .bind(account_id)
                .bind(order_id)
                .bind(action)
                .bind(stale_cutoff)
                .execute(&mut *tx)
                .await?;
                tx.commit().await?;
                Ok(upd.rows_affected() == 1)
            }
            DbPool::Postgres(p) => {
                let mut tx = DbPool::begin_postgres(p).await?;
                let ins = sqlx::query(
                    "INSERT INTO order_post_actions \
                     (account_id, order_id, action, status, detail, attempts, scheduled_at, created_at, updated_at) \
                     VALUES ($1, $2, $3, 'pending', $4, 1, $5, $6, $7) \
                     ON CONFLICT (account_id, order_id, action) DO NOTHING",
                )
                .bind(account_id)
                .bind(order_id)
                .bind(action)
                .bind(detail)
                .bind(scheduled_at)
                .bind(now)
                .bind(now)
                .execute(&mut *tx)
                .await?;
                if ins.rows_affected() == 1 {
                    tx.commit().await?;
                    return Ok(true);
                }
                let upd = sqlx::query(
                    "UPDATE order_post_actions \
                     SET status = 'pending', detail = COALESCE($1, detail), attempts = attempts + 1, \
                         scheduled_at = $2, updated_at = $3 \
                     WHERE account_id = $4 AND order_id = $5 AND action = $6 \
                       AND ((status = 'failed' AND attempts < 5) \
                            OR (status = 'pending' AND COALESCE(scheduled_at, updated_at) < $7))",
                )
                .bind(detail)
                .bind(scheduled_at)
                .bind(now)
                .bind(account_id)
                .bind(order_id)
                .bind(action)
                .bind(stale_cutoff)
                .execute(&mut *tx)
                .await?;
                tx.commit().await?;
                Ok(upd.rows_affected() == 1)
            }
        }
    }

    pub async fn complete_post_action(
        &self,
        account_id: i64,
        order_id: &str,
        action: &str,
        detail: Option<&str>,
        now: TimestampMs,
    ) -> Result<(), DeliveryError> {
        match &self.pool {
            DbPool::Sqlite(p) => {
                let mut tx = DbPool::begin_sqlite_immediate(p).await?;
                sqlx::query(
                    "INSERT INTO order_post_actions \
                     (account_id, order_id, action, status, detail, attempts, completed_at, created_at, updated_at) \
                     VALUES (?, ?, ?, 'completed', ?, 1, ?, ?, ?) \
                     ON CONFLICT(account_id, order_id, action) DO UPDATE SET \
                      status = 'completed', detail = COALESCE(excluded.detail, order_post_actions.detail), \
                      last_error = NULL, completed_at = excluded.completed_at, updated_at = excluded.updated_at",
                )
                .bind(account_id)
                .bind(order_id)
                .bind(action)
                .bind(detail)
                .bind(now)
                .bind(now)
                .bind(now)
                .execute(&mut *tx)
                .await?;
                if action == "auto_rate" {
                    sqlx::query(
                        "UPDATE delivery_records SET seller_rated_at = ?, updated_at = ? WHERE order_id = ?",
                    )
                    .bind(now)
                    .bind(now)
                    .bind(order_id)
                    .execute(&mut *tx)
                    .await?;
                } else if action == "red_flower" {
                    sqlx::query(
                        "UPDATE delivery_records SET red_flower_sent_at = ?, updated_at = ? WHERE order_id = ?",
                    )
                    .bind(now)
                    .bind(now)
                    .bind(order_id)
                    .execute(&mut *tx)
                    .await?;
                }
                tx.commit().await?;
            }
            DbPool::Postgres(p) => {
                let mut tx = DbPool::begin_postgres(p).await?;
                sqlx::query(
                    "INSERT INTO order_post_actions \
                     (account_id, order_id, action, status, detail, attempts, completed_at, created_at, updated_at) \
                     VALUES ($1, $2, $3, 'completed', $4, 1, $5, $6, $7) \
                     ON CONFLICT(account_id, order_id, action) DO UPDATE SET \
                      status = 'completed', detail = COALESCE(EXCLUDED.detail, order_post_actions.detail), \
                      last_error = NULL, completed_at = EXCLUDED.completed_at, updated_at = EXCLUDED.updated_at",
                )
                .bind(account_id)
                .bind(order_id)
                .bind(action)
                .bind(detail)
                .bind(now)
                .bind(now)
                .bind(now)
                .execute(&mut *tx)
                .await?;
                if action == "auto_rate" {
                    sqlx::query(
                        "UPDATE delivery_records SET seller_rated_at = $1, updated_at = $2 WHERE order_id = $3",
                    )
                    .bind(now)
                    .bind(now)
                    .bind(order_id)
                    .execute(&mut *tx)
                    .await?;
                } else if action == "red_flower" {
                    sqlx::query(
                        "UPDATE delivery_records SET red_flower_sent_at = $1, updated_at = $2 WHERE order_id = $3",
                    )
                    .bind(now)
                    .bind(now)
                    .bind(order_id)
                    .execute(&mut *tx)
                    .await?;
                }
                tx.commit().await?;
            }
        }
        Ok(())
    }

    pub async fn fail_post_action(
        &self,
        account_id: i64,
        order_id: &str,
        action: &str,
        error: &str,
        now: TimestampMs,
    ) -> Result<(), DeliveryError> {
        let truncated: String = error.chars().take(500).collect();
        match &self.pool {
            DbPool::Sqlite(p) => {
                sqlx::query(
                    "UPDATE order_post_actions SET status = 'failed', last_error = ?, updated_at = ? \
                     WHERE account_id = ? AND order_id = ? AND action = ?",
                )
                .bind(&truncated)
                .bind(now)
                .bind(account_id)
                .bind(order_id)
                .bind(action)
                .execute(p)
                .await?;
            }
            DbPool::Postgres(p) => {
                sqlx::query(
                    "UPDATE order_post_actions SET status = 'failed', last_error = $1, updated_at = $2 \
                     WHERE account_id = $3 AND order_id = $4 AND action = $5",
                )
                .bind(&truncated)
                .bind(now)
                .bind(account_id)
                .bind(order_id)
                .bind(action)
                .execute(p)
                .await?;
            }
        }
        Ok(())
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

#[cfg(test)]
mod tests {
    use super::*;
    use xh_storage::DatabaseConfig;

    #[tokio::test]
    async fn sku_id_and_spec_text_bindings_cross_resolve_via_item_skus_json() {
        let pool = DbPool::connect(&DatabaseConfig {
            url: "sqlite::memory:".into(),
            auto_migrate: true,
            ..Default::default()
        })
        .await
        .unwrap();
        let crypto = Crypto::from_encoded_key(&Crypto::generate_master_key()).unwrap();
        let repo = DeliveryRepo::new(pool.clone(), crypto);

        let DbPool::Sqlite(ref p) = pool else {
            panic!("expected sqlite");
        };
        sqlx::query(
            "INSERT INTO accounts (id, name, protocol_kind, created_at, updated_at) \
             VALUES (1, 'shop1', 'web', 1000, 1000)",
        )
        .execute(p)
        .await
        .unwrap();

        let skus_json = serde_json::json!([
            {
                "sku_id": "6172085644396",
                "spec_text": "款式:15美金",
                "price_cents": 10800,
                "quantity": 50,
                "properties": [{"name": "款式", "value": "15美金"}]
            },
            {
                "sku_id": "6172085644397",
                "spec_text": "款式:25美金",
                "price_cents": 18000,
                "quantity": 30,
                "properties": [{"name": "款式", "value": "25美金"}]
            }
        ])
        .to_string();

        sqlx::query(
            "INSERT INTO items (account_id, item_id, title, skus_json, created_at, updated_at) \
             VALUES (1, '998877', 'Apple Gift Card', ?, 1000, 1000)",
        )
        .bind(&skus_json)
        .execute(p)
        .await
        .unwrap();

        let g15 = repo
            .create_card_group_with_owner(None, "15USD", Some("15 usd cards"), 5, 1000)
            .await
            .unwrap();
        let g25 = repo
            .create_card_group_with_owner(None, "25USD", None, 3, 1000)
            .await
            .unwrap();

        // 更新卡密分组元数据校验
        let updated_g15 = repo
            .update_card_group(g15.id, Some("15USD-Pro"), Some(None), Some(10), 2000)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(updated_g15.name, "15USD-Pro");
        assert_eq!(updated_g15.description, None);
        assert_eq!(updated_g15.low_stock_threshold, 10);

        // g15 按平台 SKU ID 绑定，g25 按规格文本绑定
        let b15 = repo
            .upsert_binding(
                &UpsertBindingInput {
                    account_id: 1,
                    item_id: "998877".into(),
                    sku_key: "6172085644396".into(),
                    source_type: DeliverySourceType::CardPool,
                    card_group_id: Some(g15.id),
                    keys_per_unit: 1,
                    fixed_content: None,
                    fixed_image_url: None,
                    external_api_url: None,
                    external_api_secret: None,
                    external_timeout_ms: None,
                    message_template: "{card_keys}".into(),
                    enabled: true,
                },
                1000,
            )
            .await
            .unwrap();
        let b25 = repo
            .upsert_binding(
                &UpsertBindingInput {
                    account_id: 1,
                    item_id: "998877".into(),
                    sku_key: "款式:25美金".into(),
                    source_type: DeliverySourceType::CardPool,
                    card_group_id: Some(g25.id),
                    keys_per_unit: 1,
                    fixed_content: None,
                    fixed_image_url: None,
                    external_api_url: None,
                    external_api_secret: None,
                    external_timeout_ms: None,
                    message_template: "{card_keys}".into(),
                    enabled: true,
                },
                1000,
            )
            .await
            .unwrap();

        // 场景 A：订单仅返回 sku_name="款式:15美金"（或确认后重试时 sku_id 为 None），仍可精确命中 SKU ID 绑定 b15
        let m1 = repo
            .resolve_binding_for_order(1, "998877", None, Some("款式:15美金"))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(m1.id, b15.id);

        // 场景 B：订单仅返回简短规格值 sku_name="15美金"，同样唯一映射命中 b15
        let m2 = repo
            .resolve_binding_for_order(1, "998877", None, Some("15美金"))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(m2.id, b15.id);

        // 场景 C：订单仅返回 sku_id="6172085644397"，仍可反向映射命中规格绑定 b25
        let m3 = repo
            .resolve_binding_for_order(1, "998877", Some("6172085644397"), None)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(m3.id, b25.id);
    }
}


