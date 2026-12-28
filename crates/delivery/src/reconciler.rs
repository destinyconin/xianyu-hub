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
            let pending_ids = match protocol.list_pending_shipments().await {
                Ok(ids) => ids,
                Err(e) => {
                    warn!(%account_id, error = %e, "failed to poll pending shipments");
                    continue;
                }
            };

            for order_id in pending_ids {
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

                report.discovered_pending_orders += 1;
                let event = OrderPaidEvent {
                    order_id,
                    buyer_id: None,
                    session_id: None,
                    item_id: None,
                    paid_at_ms: None,
                };
                match self
                    .engine
                    .handle_order_paid(account_id, protocol.as_ref(), &event)
                    .await
                {
                    Ok(DeliveryOutcome::Completed { .. }) => report.completed += 1,
                    Ok(DeliveryOutcome::EscalatedManual { .. }) => report.escalated += 1,
                    Ok(DeliveryOutcome::ScheduledRetry { .. }) => report.failed += 1,
                    Ok(_) => {}
                    Err(e) => {
                        warn!(%account_id, error = %e, "failed delivering polled order");
                        report.failed += 1;
                    }
                }
            }
        }

        Ok(report)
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
                Ok(DeliveryOutcome::Completed { .. }) => report.completed += 1,
                Ok(DeliveryOutcome::EscalatedManual { .. }) => report.escalated += 1,
                Ok(DeliveryOutcome::ScheduledRetry { .. }) => report.failed += 1,
                Ok(_) => {}
                Err(e) => {
                    warn!(%account_id, error = %e, "reconcile resume failed");
                    report.failed += 1;
                }
            }
        }

        Ok(report)
    }
}
