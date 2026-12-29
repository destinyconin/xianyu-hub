//! 发货补偿兜底轮询器（Reconciler）。
//!
//! 承担两项周期性任务，彻底杜绝「WS 漏推」与「中途失败卡单」：
//! 1. 主动轮询各在线账号的 `list_pending_shipments()`，把漏推的待发货订单送入幂等发货引擎；
//! 2. 扫描数据库中处于 `Paid / KeyAllocated / MessageSent / ShipmentConfirmed / DeliveryFailed / RetryPending`
//!    且到达重试时间、无活跃租约的订单，严格按持久化断点幂等恢复，超限自动转人工并告警。

use std::sync::Arc;
use std::time::Duration;

use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};
use xh_domain::ids::AccountId;
use xh_protocol::OrderPaidEvent;

use crate::engine::{new_lease_owner, DeliveryEngine};
use crate::error::DeliveryError;
use crate::types::{AccountProtocolResolver, DeliveryOutcome, ReconcileReport, ReconcilerConfig};

#[derive(Clone)]
pub struct DeliveryReconciler {
    engine: DeliveryEngine,
    resolver: Arc<dyn AccountProtocolResolver>,
    cfg: ReconcilerConfig,
}

impl DeliveryReconciler {
    pub fn new(
        engine: DeliveryEngine,
        resolver: Arc<dyn AccountProtocolResolver>,
        cfg: ReconcilerConfig,
    ) -> Self {
        Self {
            engine,
            resolver,
            cfg,
        }
    }

    /// 启动后台常驻补偿循环，直至 `cancel` 被取消（支持优雅停机）。
    pub fn spawn(self, cancel: CancellationToken) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            let mut reconcile_tick = tokio::time::interval(Duration::from_millis(
                self.cfg.reconcile_interval_ms.max(100),
            ));
            reconcile_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

            let mut poll_tick = tokio::time::interval(Duration::from_millis(
                self.cfg.pending_poll_interval_ms.max(500),
            ));
            poll_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            let mut poll_round: u64 = 0;

            info!(
                reconcile_interval_ms = self.cfg.reconcile_interval_ms,
                pending_poll_interval_ms = self.cfg.pending_poll_interval_ms,
                "delivery reconciler started"
            );

            loop {
                tokio::select! {
                    biased;
                    _ = cancel.cancelled() => {
                        info!("delivery reconciler shutting down");
                        break;
                    }
                    _ = reconcile_tick.tick() => {
                        match self.reconcile_stuck_orders().await {
                            Ok(rep) if rep.retried_records > 0 => {
                                info!(
                                    retried = rep.retried_records,
                                    completed = rep.completed,
                                    failed = rep.failed,
                                    escalated = rep.escalated,
                                    "reconcile cycle finished"
                                );
                            }
                            Ok(_) => {}
                            Err(e) => warn!(error = %e, "reconcile cycle error"),
                        }
                    }
                    _ = poll_tick.tick() => {
                        poll_round = poll_round.wrapping_add(1);
                        // 生产周期加入随机拟人化抖动（1.5s~9.5s），打破固定整点轮询指纹以降低平台风控概率
                        if self.cfg.pending_poll_interval_ms >= 5_000 {
                            let jitter_ms = rand::random::<u64>() % 8_000 + 1_500;
                            tokio::select! {
                                _ = cancel.cancelled() => break,
                                _ = tokio::time::sleep(Duration::from_millis(jitter_ms)) => {}
                            }
                        }
                        match self.poll_pending_shipments().await {
                            Ok(rep) if rep.discovered_pending_orders > 0 => {
                                info!(
                                    accounts = rep.polled_accounts,
                                    discovered = rep.discovered_pending_orders,
                                    completed = rep.completed,
                                    "pending shipment poll finished"
                                );
                            }
                            Ok(_) => {}
                            Err(e) => warn!(error = %e, "pending shipment poll error"),
                        }
                        // 待评价兜底改为每 3 轮执行一次并错峰间隔，避免两个 seller.goofish.com MTOP 接口同毫秒并发触发风控
                        if poll_round == 1 || poll_round % 3 == 0 {
                            if self.cfg.pending_poll_interval_ms >= 5_000 {
                                let gap_ms = rand::random::<u64>() % 2_000 + 1_200;
                                tokio::select! {
                                    _ = cancel.cancelled() => break,
                                    _ = tokio::time::sleep(Duration::from_millis(gap_ms)) => {}
                                }
                            }
                            if let Err(e) = self.poll_pending_rates_with_cancel(cancel.clone()).await {
                                warn!(error = %e, "pending rate poll error");
                            }
                        }
                    }
                }
            }
        })
    }

    /// 同步执行一轮完整的「兜底拉单 + 卡单重试」（主要用于确定性集成测试或管理接口手动触发）。
    pub async fn run_once(&self) -> Result<ReconcileReport, DeliveryError> {
        let a = self.poll_pending_shipments().await?;
        let b = self.reconcile_stuck_orders().await?;
        Ok(ReconcileReport {
            polled_accounts: a.polled_accounts,
            discovered_pending_orders: a.discovered_pending_orders,
            retried_records: b.retried_records,
            completed: a.completed + b.completed,
            failed: a.failed + b.failed,
            escalated: a.escalated + b.escalated,
        })
    }

    /// 主动拉取各在线账号待发货订单，补漏 WS 丢失的付款通知。
    pub async fn poll_pending_shipments(&self) -> Result<ReconcileReport, DeliveryError> {
        let mut report = ReconcileReport::default();
        let active = self.resolver.active_accounts().await;
        report.polled_accounts = active.len();

        for (account_id, protocol) in active {
            let pending_items = match protocol.list_pending_shipment_summaries().await {
                Ok(items) => items,
                Err(e) => {
                    warn!(%account_id, error = %e, "failed to poll pending shipments");
                    if e.is_session_fatal() {
                        let kind = e
                            .risk_kind()
                            .unwrap_or(xh_domain::account::RiskKind::Unknown);
                        self.resolver
                            .notify_fatal_error(account_id, kind, e.to_string())
                            .await;
                    }
                    continue;
                }
            };

            for summary in pending_items {
                let order_id = summary.order_id;
                // 若流水表已存在该订单则直接跳过（其重试由 reconcile_stuck_orders 接管）
                if self
                    .engine
                    .repo()
                    .get_record_by_order(order_id.as_str())
                    .await?
                    .is_some()
                {
                    continue;
                }

                // 若商品已显式关闭自动发货，直接跳过，避免反复调用 order.detail
                if let Some(ref iid) = summary.item_id {
                    if self
                        .engine
                        .repo()
                        .get_item_policy(account_id.0, iid.as_str())
                        .await?
                        .is_some_and(|p| !p.auto_delivery_enabled)
                    {
                        debug!(
                            %account_id,
                            order_id = %order_id,
                            item_id = %iid,
                            "skipping polled order because item auto_delivery_enabled is false"
                        );
                        continue;
                    }
                }

                report.discovered_pending_orders += 1;
                let event = OrderPaidEvent {
                    order_id,
                    buyer_id: summary.buyer_id,
                    session_id: None,
                    item_id: summary.item_id,
                    paid_at_ms: None,
                };
                match self
                    .engine
                    .handle_order_paid(account_id, protocol.as_ref(), &event)
                    .await
                {
                    Ok(DeliveryOutcome::Completed {
                        order_id,
                        key_count,
                    }) => {
                        report.completed += 1;
                        self.resolver
                            .notify_delivery_completed(account_id, order_id.as_str(), key_count)
                            .await;
                    }
                    Ok(DeliveryOutcome::EscalatedManual { .. }) => report.escalated += 1,
                    Ok(DeliveryOutcome::ScheduledRetry { .. }) => report.failed += 1,
                    Ok(_) => {}
                    Err(e) => {
                        warn!(%account_id, error = %e, "failed delivering polled order");
                        report.failed += 1;
                        if e.is_session_fatal() {
                            let kind = match &e {
                                DeliveryError::Protocol(pe) => pe
                                    .risk_kind()
                                    .unwrap_or(xh_domain::account::RiskKind::Unknown),
                                _ => xh_domain::account::RiskKind::Unknown,
                            };
                            self.resolver
                                .notify_fatal_error(account_id, kind, e.to_string())
                                .await;
                        }
                    }
                }
            }
        }

        Ok(report)
    }

    /// 兜底轮询待评价列表：发现买家已评价但 WS 未推送的订单，延迟指定秒数（默认 10 秒）后自动好评。
    pub async fn poll_pending_rates(&self) -> Result<usize, DeliveryError> {
        self.poll_pending_rates_with_cancel(CancellationToken::new())
            .await
    }

    pub async fn poll_pending_rates_with_cancel(
        &self,
        cancel: CancellationToken,
    ) -> Result<usize, DeliveryError> {
        let targets = self.resolver.auto_rate_accounts().await;
        let mut scheduled = 0usize;

        for (account_id, protocol, delay_secs, content) in targets {
            let list = match protocol.list_pending_rates().await {
                Ok(v) => v,
                Err(e) => {
                    debug!(%account_id, error = %e, "failed polling pending rates");
                    if e.is_session_fatal() {
                        let kind = e
                            .risk_kind()
                            .unwrap_or(xh_domain::account::RiskKind::Unknown);
                        self.resolver
                            .notify_fatal_error(account_id, kind, e.to_string())
                            .await;
                    }
                    continue;
                }
            };

            for item in list {
                if !item.buyer_rated {
                    continue;
                }
                let now = self.engine.clock().now_ms();
                let _ = self
                    .engine
                    .repo()
                    .record_buyer_rated(item.order_id.as_str(), now)
                    .await;

                let delay_ms = (delay_secs.max(0)) * 1_000;
                let wait_ms = match item.buyer_rated_at_ms {
                    Some(rated_at) => (rated_at + delay_ms - now).max(0) as u64,
                    None => delay_ms as u64,
                };
                let claimed = self
                    .engine
                    .repo()
                    .claim_post_action(
                        account_id.0,
                        item.order_id.as_str(),
                        "auto_rate",
                        Some(&content),
                        now + wait_ms as i64,
                        now,
                    )
                    .await?;
                if !claimed {
                    continue;
                }

                scheduled += 1;
                let engine = self.engine.clone();
                let resolver = self.resolver.clone();
                let proto = protocol.clone();
                let oid = item.order_id;
                let text = content.clone();
                let task_cancel = cancel.clone();
                tokio::spawn(async move {
                    if wait_ms > 0 {
                        tokio::select! {
                            _ = task_cancel.cancelled() => return,
                            _ = tokio::time::sleep(Duration::from_millis(wait_ms)) => {}
                        }
                    }
                    // 唤醒后复核账号仍在线且自动好评仍开启，防止暂停/风控熔断期间继续请求平台
                    let active_now = resolver
                        .auto_rate_accounts()
                        .await
                        .into_iter()
                        .find(|(aid, _, _, _)| *aid == account_id);
                    let Some((_, live_proto, _, live_text)) = active_now else {
                        let ts = engine.clock().now_ms();
                        let _ = engine
                            .repo()
                            .fail_post_action(
                                account_id.0,
                                oid.as_str(),
                                "auto_rate",
                                "cancelled: account offline or auto_rate disabled during delay",
                                ts,
                            )
                            .await;
                        return;
                    };
                    let final_text = if live_text.trim().is_empty() { text } else { live_text };
                    let _ = proto; // 使用最新活跃协议实例
                    match live_proto.rate_buyer(&oid, &final_text).await {
                        Ok(()) => {
                            let ts = engine.clock().now_ms();
                            let _ = engine
                                .repo()
                                .complete_post_action(
                                    account_id.0,
                                    oid.as_str(),
                                    "auto_rate",
                                    Some(&final_text),
                                    ts,
                                )
                                .await;
                            info!(%account_id, order_id = %oid, "reconciler auto-rated buyer order");
                            resolver.notify_auto_rated(account_id, oid.as_str()).await;
                        }
                        Err(e) => {
                            let ts = engine.clock().now_ms();
                            let _ = engine
                                .repo()
                                .fail_post_action(
                                    account_id.0,
                                    oid.as_str(),
                                    "auto_rate",
                                    &e.to_string(),
                                    ts,
                                )
                                .await;
                            warn!(%account_id, order_id = %oid, error = %e, "reconciler auto-rate failed");
                            if e.is_session_fatal() {
                                let kind = e
                                    .risk_kind()
                                    .unwrap_or(xh_domain::account::RiskKind::Unknown);
                                resolver
                                    .notify_fatal_error(account_id, kind, e.to_string())
                                    .await;
                            }
                        }
                    }
                });
            }
        }
        Ok(scheduled)
    }

    /// 扫描并幂等恢复卡住 / 待重试订单。
    pub async fn reconcile_stuck_orders(&self) -> Result<ReconcileReport, DeliveryError> {
        let mut report = ReconcileReport::default();
        let now = self.engine.clock().now_ms();
        let candidate_ids = self
            .engine
            .repo()
            .list_reconcile_candidates(now, self.cfg.batch_size)
            .await?;

        for record_id in candidate_ids {
            let owner = new_lease_owner("reconciler");
            let Some(record) = self
                .engine
                .repo()
                .claim_record_for_resume(
                    record_id,
                    &owner,
                    self.engine.config().lease_ttl_ms,
                    now,
                )
                .await?
            else {
                continue;
            };

            let account_id = AccountId(record.account_id);
            let Some(protocol) = self.resolver.get_protocol(account_id).await else {
                debug!(
                    %account_id,
                    order_id = %record.order_id,
                    "account offline during reconcile; releasing lease"
                );
                self.engine
                    .repo()
                    .release_lease(record.id, &owner, self.engine.clock().now_ms())
                    .await?;
                continue;
            };

            report.retried_records += 1;
            match self
                .engine
                .resume_claimed(record, &owner, protocol.as_ref())
                .await
            {
                Ok(DeliveryOutcome::Completed {
                    order_id,
                    key_count,
                }) => {
                    report.completed += 1;
                    self.resolver
                        .notify_delivery_completed(account_id, order_id.as_str(), key_count)
                        .await;
                }
                Ok(DeliveryOutcome::EscalatedManual { .. }) => report.escalated += 1,
                Ok(DeliveryOutcome::ScheduledRetry { .. }) => report.failed += 1,
                Ok(_) => {}
                Err(e) => {
                    warn!(%account_id, error = %e, "reconcile resume failed");
                    report.failed += 1;
                    if e.is_session_fatal() {
                        let kind = match &e {
                            DeliveryError::Protocol(pe) => pe
                                .risk_kind()
                                .unwrap_or(xh_domain::account::RiskKind::Unknown),
                            _ => xh_domain::account::RiskKind::Unknown,
                        };
                        self.resolver
                            .notify_fatal_error(account_id, kind, e.to_string())
                            .await;
                    }
                }
            }
        }

        Ok(report)
    }
}
