//! 自动卡密发货核心编排引擎。

use std::sync::Arc;
use std::time::Duration;

use rand::RngCore;
use tracing::{debug, info, warn};
use xh_domain::alert::{AlertCategory, AlertLevel};
use xh_domain::crypto::aad;
use xh_domain::delivery::{DeliverySourceType, DeliveryStatus};
use xh_domain::ids::{AccountId, BuyerId, OrderId, SessionId};
use xh_domain::time::{Clock, SystemClock};
use xh_protocol::{ChatTarget, OrderPaidEvent, ProtocolError, RemoteOrderStatus, XianyuProtocol};

use crate::error::DeliveryError;
use crate::external::{ExternalCardClient, ExternalFetchRequest};
use crate::repo::{ClaimOutcome, DeliveryRepo};
use crate::template::{matches_confirmation_keywords, render_delivery_message, TemplateContext};
use crate::types::{
    CardGroup, DeliveryAlert, DeliveryAlertSink, DeliveryBinding, DeliveryEngineConfig,
    DeliveryOutcome, DeliveryRecord, ImportSummary, NoopAlertSink, StockSummary,
    UpsertBindingInput,
};

#[derive(Clone)]
pub struct DeliveryEngine {
    repo: DeliveryRepo,
    external: ExternalCardClient,
    alerts: Arc<dyn DeliveryAlertSink>,
    clock: Arc<dyn Clock>,
    cfg: DeliveryEngineConfig,
}

impl std::fmt::Debug for DeliveryEngine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DeliveryEngine")
            .field("cfg", &self.cfg)
            .finish_non_exhaustive()
    }
}

impl DeliveryEngine {
    pub fn new(repo: DeliveryRepo, cfg: DeliveryEngineConfig) -> Self {
        let external = ExternalCardClient::with_allow_private(cfg.allow_private_external_api);
        Self {
            repo,
            external,
            alerts: Arc::new(NoopAlertSink),
            clock: Arc::new(SystemClock),
            cfg,
        }
    }

    pub fn with_alert_sink(mut self, alerts: Arc<dyn DeliveryAlertSink>) -> Self {
        self.alerts = alerts;
        self
    }

    pub fn with_clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = clock;
        self
    }

    pub fn repo(&self) -> &DeliveryRepo {
        &self.repo
    }

    pub fn config(&self) -> &DeliveryEngineConfig {
        &self.cfg
    }

    pub fn clock(&self) -> &dyn Clock {
        self.clock.as_ref()
    }

    // =========================================================================
    // 卡密仓库 & 绑定管理门面（供管理后台 API 与测试调用）
    // =========================================================================

    pub async fn create_card_group(
        &self,
        name: &str,
        description: Option<&str>,
        low_stock_threshold: i64,
    ) -> Result<CardGroup, DeliveryError> {
        self.repo
            .create_card_group_with_owner(None, name, description, low_stock_threshold, self.clock.now_ms())
            .await
    }

    pub async fn create_card_group_with_owner(
        &self,
        owner_user_id: Option<i64>,
        name: &str,
        description: Option<&str>,
        low_stock_threshold: i64,
    ) -> Result<CardGroup, DeliveryError> {
        self.repo
            .create_card_group_with_owner(
                owner_user_id,
                name,
                description,
                low_stock_threshold,
                self.clock.now_ms(),
            )
            .await
    }

    pub async fn update_card_group(
        &self,
        group_id: i64,
        name: Option<&str>,
        description: Option<Option<&str>>,
        low_stock_threshold: Option<i64>,
    ) -> Result<Option<CardGroup>, DeliveryError> {
        self.repo
            .update_card_group(
                group_id,
                name,
                description,
                low_stock_threshold,
                self.clock.now_ms(),
            )
            .await
    }

    pub async fn import_cards(
        &self,
        group_id: i64,
        raw_lines: &[String],
        import_batch: Option<&str>,
    ) -> Result<ImportSummary, DeliveryError> {
        self.repo
            .import_cards(group_id, raw_lines, import_batch, self.clock.now_ms())
            .await
    }

    pub async fn import_cards_with_options(
        &self,
        group_id: i64,
        raw_lines: &[String],
        import_batch: Option<&str>,
        allow_duplicate: bool,
        repeat_count: usize,
    ) -> Result<ImportSummary, DeliveryError> {
        self.repo
            .import_cards_with_options(
                group_id,
                raw_lines,
                import_batch,
                allow_duplicate,
                repeat_count,
                self.clock.now_ms(),
            )
            .await
    }

    pub async fn stock_summary(&self, group_id: i64) -> Result<StockSummary, DeliveryError> {
        self.repo.stock_summary(group_id).await
    }

    pub async fn stock_summaries_batch(
        &self,
        groups: &[(i64, i64)],
    ) -> Result<Vec<StockSummary>, DeliveryError> {
        self.repo.stock_summaries_batch(groups).await
    }

    pub async fn delete_card_key(&self, card_key_id: i64) -> Result<(), DeliveryError> {
        self.repo.delete_card_key(card_key_id).await
    }

    pub async fn cleanup_card_keys(
        &self,
        group_id: i64,
        include_delivered: bool,
        include_voided: bool,
    ) -> Result<u64, DeliveryError> {
        self.repo
            .cleanup_card_keys(group_id, include_delivered, include_voided)
            .await
    }

    pub async fn upsert_binding(
        &self,
        input: &UpsertBindingInput,
    ) -> Result<DeliveryBinding, DeliveryError> {
        self.repo.upsert_binding(input, self.clock.now_ms()).await
    }

    // =========================================================================
    // 核心业务入口
    // =========================================================================

    /// 处理付款事件（WS 实时推送或 Reconciler 定时拉取兜底）。
    ///
    /// 并发安全：同一 `order_id` 同时被多个任务调用时，数据库 `UNIQUE(order_id)` +
    /// 租约锁保证仅有 1 个任务执行发货，其余立即返回 `DeliveryOutcome::SkippedDuplicate`。
    pub async fn handle_order_paid(
        &self,
        account_id: AccountId,
        protocol: &dyn XianyuProtocol,
        event: &OrderPaidEvent,
    ) -> Result<DeliveryOutcome, DeliveryError> {
        if !self.repo.is_account_auto_delivery_enabled(account_id.0).await? {
            return Ok(DeliveryOutcome::AutoDeliveryDisabled {
                order_id: event.order_id.clone(),
            });
        }

        let owner = new_lease_owner("paid");
        let now = self.clock.now_ms();

        let record = match self
            .repo
            .acquire_order_for_payment(
                account_id.0,
                event.order_id.as_str(),
                &owner,
                self.cfg.lease_ttl_ms,
                self.cfg.default_max_retries,
                now,
            )
            .await?
        {
            ClaimOutcome::Acquired(rec) => *rec,
            ClaimOutcome::AlreadyHandled { status, reason } => {
                debug!(
                    account_id = %account_id,
                    order_id = %event.order_id,
                    %status,
                    reason,
                    "duplicate/already-handled order paid event skipped"
                );
                return Ok(DeliveryOutcome::SkippedDuplicate {
                    order_id: event.order_id.clone(),
                    reason,
                });
            }
        };

        self.drive_record(
            record,
            &owner,
            protocol,
            event.session_id.as_ref().map(|s| s.as_str()),
            true,
            false,
        )
        .await
    }

    /// 监听到买家文本消息时，检查是否命中该买家的「待确认发货」订单关键词。
    ///
    /// - 返回空 `Vec` 表示未命中（responder 继续走后续回复规则链）；
    /// - 返回非空 `Vec` 表示已拦截并触发了对应的原子发货流程。
    pub async fn handle_confirmation_reply(
        &self,
        account_id: AccountId,
        protocol: &dyn XianyuProtocol,
        buyer_id: &BuyerId,
        session_id: &SessionId,
        message_text: &str,
    ) -> Result<Vec<DeliveryOutcome>, DeliveryError> {
        let awaiting = self
            .repo
            .list_awaiting_confirmation_for_buyer(
                account_id.0,
                buyer_id.as_str(),
                session_id.as_str(),
            )
            .await?;

        if awaiting.is_empty() {
            return Ok(Vec::new());
        }

        let mut outcomes = Vec::new();
        for rec in awaiting {
            let keywords = match rec.item_id.as_deref() {
                Some(item_id) => self
                    .repo
                    .get_item_policy(account_id.0, item_id)
                    .await?
                    .map(|p| p.confirmation_keywords)
                    .unwrap_or_default(),
                None => Vec::new(),
            };
            if !matches_confirmation_keywords(message_text, &keywords) {
                continue;
            }

            let owner = new_lease_owner("confirm");
            let now = self.clock.now_ms();
            let Some(claimed) = self
                .repo
                .claim_awaiting_confirmation(
                    rec.id,
                    session_id.as_str(),
                    &owner,
                    self.cfg.lease_ttl_ms,
                    now,
                )
                .await?
            else {
                outcomes.push(DeliveryOutcome::SkippedDuplicate {
                    order_id: OrderId::new(rec.order_id),
                    reason: "confirmation_already_claimed",
                });
                continue;
            };

            let outcome = self
                .drive_record(claimed, &owner, protocol, Some(session_id.as_str()), false, false)
                .await?;
            outcomes.push(outcome);
        }

        Ok(outcomes)
    }

    /// 处理已核实归属的订单退款事件：未绑定内容置 `Cancelled`，已绑定内容置 `Refunded` 且已分配卡密作废（永不回池）。
    pub async fn handle_order_refunded(
        &self,
        account_id: AccountId,
        order_id: &OrderId,
        reason: Option<&str>,
    ) -> Result<Option<DeliveryRecord>, DeliveryError> {
        let updated = self
            .repo
            .mark_refunded(account_id.0, order_id.as_str(), reason, self.clock.now_ms())
            .await?;
        if let Some(ref rec) = updated {
            info!(account_id = %account_id, order_id = %order_id, status = %rec.status, "order refund processed");
        }
        Ok(updated)
    }

    /// 面向实时 WS `OrderRefunded` 推送的二次复核入口：
    /// 先通过 `protocol.fetch_order_detail` 核实远端真实订单状态确实为 `Refunding` / `Closed`，
    /// 再按 `account_id` 隔离落库，彻底杜绝恶意/伪造消息作废卡密。
    pub async fn handle_verified_order_refunded(
        &self,
        account_id: AccountId,
        protocol: &dyn XianyuProtocol,
        order_id: &OrderId,
        reason: Option<&str>,
    ) -> Result<Option<DeliveryRecord>, DeliveryError> {
        let detail = protocol.fetch_order_detail(order_id).await?;
        match detail.status {
            RemoteOrderStatus::Refunding | RemoteOrderStatus::Closed => {
                self.handle_order_refunded(account_id, order_id, reason)
                    .await
            }
            other => {
                warn!(
                    account_id = %account_id,
                    order_id = %order_id,
                    remote_status = other.as_str(),
                    "ignoring unverified websocket refund event because remote order is not refunding/closed"
                );
                Ok(None)
            }
        }
    }

    /// 管理后台手动补发（针对 `ManualInterventionRequired` / `DeliveryFailed` / `RetryPending` 订单）。
    /// 若订单已绑定过卡密或外部内容快照，**只重发原内容，绝不二次扣卡**。
    pub async fn manual_retry(
        &self,
        order_id: &OrderId,
        protocol: &dyn XianyuProtocol,
        reset_retry_count: bool,
    ) -> Result<DeliveryOutcome, DeliveryError> {
        let owner = new_lease_owner("manual");
        let now = self.clock.now_ms();
        let record = self
            .repo
            .prepare_manual_retry(
                order_id.as_str(),
                reset_retry_count,
                &owner,
                self.cfg.lease_ttl_ms,
                now,
            )
            .await?;
        self.drive_record(record, &owner, protocol, None, false, true)
            .await
    }

    /// 补偿任务恢复单条已认领记录（从持久化进度断点继续）。
    pub(crate) async fn resume_claimed(
        &self,
        record: DeliveryRecord,
        owner: &str,
        protocol: &dyn XianyuProtocol,
    ) -> Result<DeliveryOutcome, DeliveryError> {
        self.drive_record(record, owner, protocol, None, true, false)
            .await
    }

    // =========================================================================
    // 状态机驱动主干（严格按进度断点恢复）
    // =========================================================================

    async fn drive_record(
        &self,
        mut record: DeliveryRecord,
        owner: &str,
        protocol: &dyn XianyuProtocol,
        fallback_session_id: Option<&str>,
        check_confirmation: bool,
        is_manual: bool,
    ) -> Result<DeliveryOutcome, DeliveryError> {
        let order_id = OrderId::new(record.order_id.clone());
        let mut item_title_opt: Option<String> = None;
        let mut sku_id_opt: Option<String> = None;

        // ---------------------------------------------------------------------
        // Step 0: 补齐订单详情（首次或上次在拉详情阶段失败时执行）
        // ---------------------------------------------------------------------
        if record.item_id.is_none() || record.buyer_id.is_none() {
            match protocol.fetch_order_detail(&order_id).await {
                Ok(detail) => {
                    if !record.progress().content_bound {
                        match detail.status {
                            RemoteOrderStatus::WaitingPayment => {
                                self.repo
                                    .delete_unpaid_placeholder(record.id, owner, record.version)
                                    .await?;
                                return Ok(DeliveryOutcome::OrderNotShippable {
                                    order_id,
                                    remote_status: detail.status.as_str().to_owned(),
                                });
                            }
                            RemoteOrderStatus::Shipped | RemoteOrderStatus::Completed => {
                                self.repo
                                    .mark_externally_completed(&record, self.clock.now_ms())
                                    .await?;
                                return Ok(DeliveryOutcome::OrderNotShippable {
                                    order_id,
                                    remote_status: detail.status.as_str().to_owned(),
                                });
                            }
                            RemoteOrderStatus::Refunding | RemoteOrderStatus::Closed => {
                                self.repo
                                    .mark_refunded(
                                        record.account_id,
                                        &record.order_id,
                                        Some("remote order closed/refunding"),
                                        self.clock.now_ms(),
                                    )
                                    .await?;
                                return Ok(DeliveryOutcome::OrderNotShippable {
                                    order_id,
                                    remote_status: detail.status.as_str().to_owned(),
                                });
                            }
                            RemoteOrderStatus::Paid | RemoteOrderStatus::Unknown => {}
                        }
                    }
                    item_title_opt = detail.item_title.clone();
                    sku_id_opt = detail.sku_id.clone();
                    record = self
                        .repo
                        .sync_order_detail(
                            record.id,
                            record.version,
                            &detail,
                            fallback_session_id,
                            self.clock.now_ms(),
                        )
                        .await?;
                }
                Err(e) => {
                    return self
                        .handle_protocol_error(&record, "fetch_order", e)
                        .await;
                }
            }
        }

        let item_id = record
            .item_id
            .clone()
            .unwrap_or_default();

        // ---------------------------------------------------------------------
        // Step 0.5: 补全缺失的聊天会话 session_id（order.detail 接口不返回 sessionId，
        //           优先从 WS fallback 或本地 conversations 表按 buyer_id + item_id 反查）
        // ---------------------------------------------------------------------
        if record
            .session_id
            .as_deref()
            .map(str::trim)
            .unwrap_or("")
            .is_empty()
        {
            let mut resolved_session = fallback_session_id
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
            if resolved_session.is_none() {
                if let Some(buyer_id) = record.buyer_id.as_deref() {
                    resolved_session = self
                        .repo
                        .find_session_id_for_buyer(
                            record.account_id,
                            buyer_id,
                            (!item_id.is_empty()).then_some(item_id.as_str()),
                        )
                        .await?;
                }
            }
            if let Some(sid) = resolved_session {
                record = self
                    .repo
                    .update_record_session_id(record.id, record.version, &sid, self.clock.now_ms())
                    .await?;
            }
        }

        let item_policy = if !item_id.is_empty() {
            self.repo.get_item_policy(record.account_id, &item_id).await?
        } else {
            None
        };
        if item_title_opt.is_none() {
            item_title_opt = item_policy.as_ref().map(|p| p.title.clone());
        }

        // ---------------------------------------------------------------------
        // Step 1: 商品自动发货开关与「发货确认语句防刷」检查
        // ---------------------------------------------------------------------
        if !record.progress().content_bound {
            if !is_manual && item_policy.as_ref().is_some_and(|p| !p.auto_delivery_enabled) {
                self.repo
                    .delete_unpaid_placeholder(record.id, owner, record.version)
                    .await?;
                return Ok(DeliveryOutcome::AutoDeliveryDisabled { order_id });
            }

            // 在锁卡/扣卡前先确认已具备发消息所需的 session_id + buyer_id；
            // 若尚未收到聊天会话推送，先进入可重试状态，绝不提前锁定卡密或直接转人工！
            if chat_target_from_record(&record).is_none() {
                return self
                    .record_failure(
                        &record,
                        "resolve_session",
                        "尚未获取到该买家的聊天会话 ID（session_id），等待会话同步后自动重试",
                        false,
                    )
                    .await;
            }

            if check_confirmation
                && record.status == DeliveryStatus::Paid
                && item_policy.as_ref().is_some_and(|p| p.require_confirmation)
            {
                let Some(target) = chat_target_from_record(&record) else {
                    return self
                        .record_failure(
                            &record,
                            "send_confirmation",
                            "missing session_id/buyer_id for confirmation prompt",
                            true,
                        )
                        .await;
                };
                let prompt = item_policy
                    .as_ref()
                    .and_then(|p| p.confirmation_prompt.as_deref())
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or(&self.cfg.default_confirmation_prompt);

                if let Err(e) = protocol.send_text_message(&target, prompt).await {
                    return self
                        .handle_protocol_error(&record, "send_confirmation", e)
                        .await;
                }
                self.repo
                    .mark_awaiting_confirmation(&record, self.clock.now_ms())
                    .await?;
                info!(
                    account_id = record.account_id,
                    order_id = %order_id,
                    "confirmation prompt sent; order awaiting buyer reply"
                );
                return Ok(DeliveryOutcome::AwaitingConfirmation { order_id });
            }
        }

        // ---------------------------------------------------------------------
        // Step 2: 原子分配卡密 / 绑定固定内容 / 外部 API 取卡并落快照
        // ---------------------------------------------------------------------
        let mut binding_opt: Option<DeliveryBinding> = None;
        let mut bound_secrets: Option<Vec<String>> = None;

        if !record.progress().content_bound {
            let binding = match self
                .repo
                .resolve_binding_for_order(
                    record.account_id,
                    &item_id,
                    sku_id_opt.as_deref(),
                    record.sku_name.as_deref(),
                )
                .await?
            {
                Some(b) => b,
                None => {
                    let msg = format!(
                        "未找到商品 {item_id} (SKU={:?}) 的发货源绑定",
                        record.sku_name.as_deref().unwrap_or("")
                    );
                    return self.record_failure(&record, "allocate", &msg, true).await;
                }
            };

            let alloc = match binding.source_type {
                DeliverySourceType::CardPool => {
                    let required = (record.quantity.max(1) * binding.keys_per_unit.max(1)) as usize;
                    match self
                        .repo
                        .allocate_card_pool_tx(record.id, &binding, required, self.clock.now_ms())
                        .await
                    {
                        Ok(res) => {
                            if let Some((group, rem)) = &res.remaining_stock {
                                self.maybe_emit_low_stock_alert(
                                    AccountId(record.account_id),
                                    group,
                                    *rem,
                                    false,
                                )
                                .await;
                            }
                            res
                        }
                        Err(DeliveryError::InsufficientStock {
                            group_id,
                            needed,
                            available,
                        }) => {
                            if let Ok(Some(group)) = self.repo.get_card_group(group_id).await {
                                self.maybe_emit_low_stock_alert(
                                    AccountId(record.account_id),
                                    &group,
                                    available as i64,
                                    true,
                                )
                                .await;
                            }
                            let msg = format!(
                                "卡密池(分组 #{group_id})库存不足：需 {needed} 张，剩余 {available} 张"
                            );
                            return self.record_failure(&record, "allocate", &msg, false).await;
                        }
                        Err(e) => {
                            let force = e.is_non_retryable();
                            return self
                                .record_failure(&record, "allocate", &e.to_string(), force)
                                .await;
                        }
                    }
                }
                DeliverySourceType::Fixed => {
                    let content = match binding.fixed_content_enc.as_deref() {
                        Some(ct) => self
                            .repo
                            .crypto()
                            .decrypt_string(ct, aad::BINDING_FIXED_CONTENT)?,
                        None => {
                            return self
                                .record_failure(
                                    &record,
                                    "allocate",
                                    "固定内容发货绑定未配置内容",
                                    true,
                                )
                                .await;
                        }
                    };
                    self.repo
                        .bind_snapshot_content_tx(
                            record.id,
                            binding.id,
                            DeliverySourceType::Fixed,
                            vec![content],
                            "allocate",
                            self.clock.now_ms(),
                        )
                        .await?
                }
                DeliverySourceType::ExternalApi => {
                    let Some(url) = binding.external_api_url.as_deref().filter(|s| !s.trim().is_empty()) else {
                        return self
                            .record_failure(
                                &record,
                                "external_fetch",
                                "外部 API 发货绑定未配置 external_api_url",
                                true,
                            )
                            .await;
                    };
                    let secret = match binding.external_api_secret_enc.as_deref() {
                        Some(ct) => Some(
                            self.repo
                                .crypto()
                                .decrypt_string(ct, aad::BINDING_API_SECRET)?,
                        ),
                        None => None,
                    };
                    let count = (record.quantity.max(1) * binding.keys_per_unit.max(1)) as usize;
                    let timeout_ms = if binding.external_timeout_ms > 0 {
                        binding.external_timeout_ms as u64
                    } else {
                        self.cfg.external_default_timeout_ms
                    };
                    let req = ExternalFetchRequest {
                        order_id: &record.order_id,
                        account_id: record.account_id,
                        item_id: &item_id,
                        sku_name: record.sku_name.as_deref(),
                        quantity: record.quantity,
                        keys_per_unit: binding.keys_per_unit,
                        count,
                        buyer_id: record.buyer_id.as_deref().unwrap_or(""),
                    };
                    match self
                        .external
                        .fetch_cards(
                            url,
                            secret.as_deref(),
                            Duration::from_millis(timeout_ms),
                            self.clock.now_ms(),
                            &req,
                        )
                        .await
                    {
                        Ok(cards) => {
                            self.repo
                                .bind_snapshot_content_tx(
                                    record.id,
                                    binding.id,
                                    DeliverySourceType::ExternalApi,
                                    cards,
                                    "external_fetch",
                                    self.clock.now_ms(),
                                )
                                .await?
                        }
                        Err(e) => {
                            let force = e.is_non_retryable();
                            return self
                                .record_failure(&record, "external_fetch", &e.to_string(), force)
                                .await;
                        }
                    }
                }
            };

            record = alloc.record;
            bound_secrets = Some(alloc.secrets);
            binding_opt = Some(binding);
        }

        // ---------------------------------------------------------------------
        // Step 3: 发送发货消息（若 message_sent_at 已存在则跳过，杜绝重复发消息）
        // ---------------------------------------------------------------------
        if !record.progress().message_sent {
            let secrets = match bound_secrets {
                Some(s) => s,
                None => match self.repo.load_bound_secrets(&record).await {
                    Ok(s) if !s.is_empty() => s,
                    Ok(_) => {
                        return self
                            .record_failure(
                                &record,
                                "load_bound_secrets",
                                "已绑定发货内容为空，禁止向买家发送空卡密，已转人工介入",
                                true,
                            )
                            .await;
                    }
                    Err(e) => {
                        return self
                            .record_failure(
                                &record,
                                "load_bound_secrets",
                                &format!("读取已绑定卡密失败：{e}"),
                                true,
                            )
                            .await;
                    }
                },
            };
            if binding_opt.is_none() {
                if let Some(bid) = record.binding_id {
                    binding_opt = self.repo.get_binding(bid).await?;
                }
            }
            let template = binding_opt
                .as_ref()
                .map(|b| b.message_template.as_str())
                .unwrap_or("{card_keys}");

            let Some(target) = chat_target_from_record(&record) else {
                return self
                    .record_failure(
                        &record,
                        "send_message",
                        "missing session_id/buyer_id when sending delivery message",
                        false,
                    )
                    .await;
            };

            let joined_keys = secrets.join("\n");
            let rendered = render_delivery_message(
                template,
                &TemplateContext {
                    card_keys: &joined_keys,
                    buyer_nick: record.buyer_nick.as_deref().unwrap_or("买家"),
                    item_title: item_title_opt.as_deref().unwrap_or(""),
                    sku_name: record.sku_name.as_deref().unwrap_or(""),
                    order_id: &record.order_id,
                    quantity: record.quantity,
                },
            );

            match protocol.send_text_message(&target, &rendered).await {
                Ok(receipt) => {
                    record = self
                        .repo
                        .mark_message_sent(
                            &record,
                            receipt.message_id.as_ref().map(|m| m.as_str()),
                            self.clock.now_ms(),
                        )
                        .await?;
                    // 若绑定配置了附加图片（fixed_image_url），尽力补发图片消息，失败仅记告警不回滚已发出的卡密文本
                    if let Some(img_url) = binding_opt
                        .as_ref()
                        .and_then(|b| b.fixed_image_url.as_deref())
                        .map(str::trim)
                        .filter(|u| !u.is_empty())
                    {
                        match crate::external::fetch_public_image_bytes(
                            img_url,
                            Duration::from_secs(10),
                            5 * 1024 * 1024,
                            self.cfg.allow_private_external_api,
                        )
                        .await
                        {
                            Ok(bytes) => {
                                if let Err(e) = protocol.send_image_message(&target, &bytes).await {
                                    warn!(
                                        account_id = record.account_id,
                                        order_id = %record.order_id,
                                        error = %e,
                                        "failed sending fixed_image_url attachment after card text"
                                    );
                                }
                            }
                            Err(e) => {
                                warn!(
                                    account_id = record.account_id,
                                    order_id = %record.order_id,
                                    error = %e,
                                    "failed downloading fixed_image_url attachment"
                                );
                            }
                        }
                    }
                }
                Err(e) => {
                    return self
                        .handle_protocol_error(&record, "send_message", e)
                        .await;
                }
            }
        }

        // ---------------------------------------------------------------------
        // Step 4: 平台侧确认无需物流发货并完结订单
        // ---------------------------------------------------------------------
        if !record.progress().shipment_confirmed {
            match protocol.confirm_virtual_shipment(&order_id).await {
                Ok(()) => {}
                Err(ProtocolError::Rejected { ref code, .. })
                    if code == "ORDER_ALREADY_SHIPPED" =>
                {
                    debug!(order_id = %order_id, "order already shipped on platform; treating as confirmed");
                }
                Err(e) => {
                    return self
                        .handle_protocol_error(&record, "confirm_shipment", e)
                        .await;
                }
            }
        }

        record = self
            .repo
            .mark_completed(&record, self.clock.now_ms())
            .await?;
        info!(
            account_id = record.account_id,
            order_id = %order_id,
            key_count = record.key_count,
            "order delivery completed"
        );
        Ok(DeliveryOutcome::Completed {
            order_id,
            key_count: record.key_count.max(0) as usize,
        })
    }

    async fn handle_protocol_error(
        &self,
        record: &DeliveryRecord,
        action: &str,
        err: ProtocolError,
    ) -> Result<DeliveryOutcome, DeliveryError> {
        let fatal = err.is_session_fatal();
        let outcome = self
            .record_failure(record, action, &err.to_string(), false)
            .await?;
        if fatal {
            // 会话级致命错误（Cookie 失效 / 滑块 / 人脸）必须透传给 supervisor 立即触发熔断
            return Err(DeliveryError::Protocol(err));
        }
        Ok(outcome)
    }

    async fn record_failure(
        &self,
        record: &DeliveryRecord,
        action: &str,
        error_msg: &str,
        force_escalate: bool,
    ) -> Result<DeliveryOutcome, DeliveryError> {
        let now = self.clock.now_ms();
        let attempt = u32::try_from((record.retry_count + 1).max(1)).unwrap_or(1);
        let delay_ms = self.cfg.retry_backoff.delay(attempt).as_millis() as i64;
        let next_retry = now + delay_ms;

        let (updated, escalated) = self
            .repo
            .mark_failed_or_escalate(
                record,
                action,
                error_msg,
                force_escalate,
                Some(next_retry),
                now,
            )
            .await?;

        let order_id = OrderId::new(updated.order_id.clone());
        if escalated {
            warn!(
                account_id = updated.account_id,
                order_id = %order_id,
                action,
                retry_count = updated.retry_count,
                error = error_msg,
                "delivery escalated to manual intervention"
            );
            self.alerts
                .emit(DeliveryAlert {
                    account_id: Some(AccountId(updated.account_id)),
                    level: AlertLevel::Critical,
                    category: AlertCategory::ManualIntervention,
                    title: format!("订单 {order_id} 自动发货失败，需人工介入"),
                    content: format!(
                        "账号 #{}, 订单 {order_id} 在阶段 [{action}] 失败（已重试 {}/{} 次），原因：{error_msg}。请前往后台核查并点击手动补发。",
                        updated.account_id, updated.retry_count, updated.max_retries
                    ),
                    dedup_key: Some(format!("delivery:manual:{order_id}")),
                })
                .await;
            Ok(DeliveryOutcome::EscalatedManual {
                order_id,
                reason: error_msg.to_owned(),
            })
        } else {
            warn!(
                account_id = updated.account_id,
                order_id = %order_id,
                action,
                retry_count = updated.retry_count,
                next_retry_at = next_retry,
                error = error_msg,
                "delivery step failed; scheduled for retry"
            );
            self.alerts
                .emit(DeliveryAlert {
                    account_id: Some(AccountId(updated.account_id)),
                    level: AlertLevel::Warning,
                    category: AlertCategory::DeliveryFailed,
                    title: format!("订单 {order_id} 发货步骤 [{action}] 失败，将自动重试"),
                    content: format!(
                        "账号 #{}, 订单 {order_id} 第 {}/{} 次失败：{error_msg}",
                        updated.account_id, updated.retry_count, updated.max_retries
                    ),
                    dedup_key: Some(format!("delivery:failed:{order_id}:{action}")),
                })
                .await;
            Ok(DeliveryOutcome::ScheduledRetry {
                order_id,
                retry_count: updated.retry_count,
                next_retry_at: next_retry,
            })
        }
    }

    async fn maybe_emit_low_stock_alert(
        &self,
        account_id: AccountId,
        group: &CardGroup,
        remaining: i64,
        out_of_stock: bool,
    ) {
        if !out_of_stock && remaining > group.low_stock_threshold {
            return;
        }
        let now = self.clock.now_ms();
        if !out_of_stock {
            if let Some(last) = group.last_low_stock_alert_at {
                if now - last < self.cfg.low_stock_alert_cooldown_ms {
                    return;
                }
            }
        }
        let _ = self.repo.mark_low_stock_alerted(group.id, now).await;
        let level = if out_of_stock || remaining == 0 {
            AlertLevel::Critical
        } else {
            AlertLevel::Warning
        };
        let title = if out_of_stock {
            format!("卡密池 [{}] 库存不足，发货受阻", group.name)
        } else {
            format!("卡密池 [{}] 低库存预警（剩余 {}）", group.name, remaining)
        };
        self.alerts
            .emit(DeliveryAlert {
                account_id: Some(account_id),
                level,
                category: AlertCategory::LowStock,
                title,
                content: format!(
                    "卡密分组 [{}] (id={}) 当前剩余可用卡密 {remaining} 张，预警阈值 {} 张，请尽快补货。",
                    group.name, group.id, group.low_stock_threshold
                ),
                dedup_key: Some(format!(
                    "low_stock:{}:{}",
                    group.id,
                    if out_of_stock { "empty" } else { "low" }
                )),
            })
            .await;
    }
}

fn chat_target_from_record(rec: &DeliveryRecord) -> Option<ChatTarget> {
    let session_id = rec.session_id.as_deref().filter(|s| !s.is_empty())?;
    let buyer_id = rec.buyer_id.as_deref().filter(|s| !s.is_empty())?;
    Some(ChatTarget::new(session_id, buyer_id))
}

pub(crate) fn new_lease_owner(prefix: &str) -> String {
    let mut buf = [0u8; 8];
    rand::thread_rng().fill_bytes(&mut buf);
    format!("{prefix}-{}", hex::encode(buf))
}
