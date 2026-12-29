//! 多账号监管调度中心（`AccountSupervisor`），实现 `AccountProtocolResolver`。

use std::sync::{Arc, RwLock};
use std::time::Duration;

use async_trait::async_trait;
use dashmap::DashMap;
use tokio::sync::{broadcast, mpsc, oneshot};
use tracing::{error, info, warn};
use xh_delivery::{AccountProtocolResolver, DeliveryEngine};
use xh_domain::account::AccountStatus;
use xh_domain::alert::{AlertCategory, AlertLevel};
use xh_domain::ids::{AccountId, ItemId, OrderId};
use xh_domain::time::{Clock, SystemClock};
use xh_notifier::NotifierHub;
use xh_protocol::{
    ChatTarget, ProtocolFactory, RemoteItemDetail, RemoteItemListPage, SendReceipt, XianyuProtocol,
};
use xh_responder::ResponderEngine;
use xh_session_keeper::SessionRefresher;

use crate::actor::{AccountActor, AccountCommand, ActorDeps, RateLimitedProtocol};
use crate::error::SupervisorError;
use crate::repo::AccountRepo;
use crate::types::{
    AccountRuntimeConfig, AccountRuntimeSnapshot, SupervisorConfig, SupervisorEvent,
};

struct ManagedAccount {
    cmd_tx: mpsc::Sender<AccountCommand>,
    protocol: Arc<RateLimitedProtocol>,
    snapshot: Arc<RwLock<AccountRuntimeSnapshot>>,
}

/// 全局多账号监管中心：线程安全、可 Clone，负责管理所有 `AccountActor` 生命周期与故障隔离。
#[derive(Clone)]
pub struct AccountSupervisor {
    deps: Arc<ActorDeps>,
    accounts: Arc<DashMap<AccountId, ManagedAccount>>,
}

impl std::fmt::Debug for AccountSupervisor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AccountSupervisor")
            .field("managed_accounts", &self.accounts.len())
            .finish()
    }
}

impl AccountSupervisor {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        cfg: SupervisorConfig,
        factory: Arc<dyn ProtocolFactory>,
        repo: AccountRepo,
        delivery: DeliveryEngine,
        responder: ResponderEngine,
        notifier: NotifierHub,
    ) -> Self {
        let (events_tx, _) = broadcast::channel(512);
        let deps = Arc::new(ActorDeps {
            supervisor_cfg: cfg,
            factory,
            repo,
            delivery,
            responder,
            notifier,
            session_refresher: None,
            clock: Arc::new(SystemClock),
            events_tx,
        });
        Self {
            deps,
            accounts: Arc::new(DashMap::new()),
        }
    }

    /// 注入会话自动续期适配器（如 Sidecar Playwright 续期），登录态失效时优先自动无感续期而非立即熔断。
    pub fn with_session_refresher(self, refresher: Arc<dyn SessionRefresher>) -> Self {
        let deps = Arc::new(ActorDeps {
            supervisor_cfg: self.deps.supervisor_cfg.clone(),
            factory: self.deps.factory.clone(),
            repo: self.deps.repo.clone(),
            delivery: self.deps.delivery.clone(),
            responder: self.deps.responder.clone(),
            notifier: self.deps.notifier.clone(),
            session_refresher: Some(refresher),
            clock: self.deps.clock.clone(),
            events_tx: self.deps.events_tx.clone(),
        });
        Self {
            deps,
            accounts: self.accounts,
        }
    }

    pub fn with_clock(self, clock: Arc<dyn Clock>) -> Self {
        let deps = Arc::new(ActorDeps {
            supervisor_cfg: self.deps.supervisor_cfg.clone(),
            factory: self.deps.factory.clone(),
            repo: self.deps.repo.clone(),
            delivery: self.deps.delivery.clone(),
            responder: self.deps.responder.clone(),
            notifier: self.deps.notifier.clone(),
            session_refresher: self.deps.session_refresher.clone(),
            clock,
            events_tx: self.deps.events_tx.clone(),
        });
        Self {
            deps,
            accounts: self.accounts,
        }
    }

    /// 订阅实时运行事件流（供 Phase 4 WebSocket 后台推送）。
    pub fn subscribe_events(&self) -> broadcast::Receiver<SupervisorEvent> {
        self.deps.events_tx.subscribe()
    }

    /// 订单发货完成统一回调（供手动补发与 Reconciler 补发共同调用）：
    /// 广播实时 WS 通知，并按账号配置触发「发货完成后自动求小红花」。
    pub async fn on_delivery_completed(
        &self,
        account_id: AccountId,
        order_id: &str,
        key_count: usize,
    ) {
        let _ = self.deps.events_tx.send(SupervisorEvent::DeliveryCompleted {
            account_id: account_id.0,
            order_id: order_id.to_owned(),
            key_count,
            timestamp_ms: self.deps.clock.now_ms(),
        });

        if let Some(entry) = self.accounts.get(&account_id) {
            let (enabled, delay_secs, proto, snapshot, cmd_tx) = {
                let snap = entry.snapshot.read().unwrap_or_else(|p| p.into_inner());
                (
                    snap.status == AccountStatus::Online
                        && snap.auto_red_flower_enabled
                        && snap.auto_red_flower_trigger == "after_delivery",
                    snap.auto_red_flower_delay_secs.max(0) as u64,
                    entry.protocol.clone(),
                    entry.snapshot.clone(),
                    entry.cmd_tx.clone(),
                )
            };
            if enabled {
                let delivery = self.deps.delivery.clone();
                let events_tx = self.deps.events_tx.clone();
                let clock = self.deps.clock.clone();
                let oid = OrderId::new(order_id);
                tokio::spawn(async move {
                    let now = clock.now_ms();
                    let claimed = delivery
                        .repo()
                        .claim_post_action(
                            account_id.0,
                            oid.as_str(),
                            "red_flower",
                            Some("after_delivery"),
                            now + (delay_secs as i64) * 1_000,
                            now,
                        )
                        .await
                        .unwrap_or(false);
                    if !claimed {
                        return;
                    }
                    if delay_secs > 0 {
                        tokio::time::sleep(Duration::from_secs(delay_secs)).await;
                    }
                    let still_active = {
                        let snap = snapshot.read().unwrap_or_else(|p| p.into_inner());
                        snap.status == AccountStatus::Online && snap.auto_red_flower_enabled
                    };
                    if !still_active {
                        let ts = clock.now_ms();
                        let _ = delivery
                            .repo()
                            .fail_post_action(
                                account_id.0,
                                oid.as_str(),
                                "red_flower",
                                "cancelled: account paused or auto_red_flower disabled during delay",
                                ts,
                            )
                            .await;
                        return;
                    }
                    match proto.request_red_flower(&oid).await {
                        Ok(()) => {
                            let ts = clock.now_ms();
                            let _ = delivery
                                .repo()
                                .complete_post_action(
                                    account_id.0,
                                    oid.as_str(),
                                    "red_flower",
                                    Some("after_delivery"),
                                    ts,
                                )
                                .await;
                            let _ = events_tx.send(SupervisorEvent::RedFlowerSent {
                                account_id: account_id.0,
                                order_id: oid.into_inner(),
                                timestamp_ms: ts,
                            });
                        }
                        Err(e) => {
                            let ts = clock.now_ms();
                            let _ = delivery
                                .repo()
                                .fail_post_action(
                                    account_id.0,
                                    oid.as_str(),
                                    "red_flower",
                                    &e.to_string(),
                                    ts,
                                )
                                .await;
                            if e.is_session_fatal() {
                                let kind = e
                                    .risk_kind()
                                    .unwrap_or(xh_domain::account::RiskKind::Unknown);
                                let _ = cmd_tx
                                    .send(AccountCommand::ReportFatalRisk {
                                        kind,
                                        detail: e.to_string(),
                                    })
                                    .await;
                            }
                        }
                    }
                });
            }
        }
    }

    /// 启动时从数据库加载所有 `enabled = true` 的账号并拉起各自 Actor。
    pub async fn load_and_start_all(&self) -> Result<usize, SupervisorError> {
        let list = self.deps.repo.load_enabled_accounts().await?;
        let mut started = 0usize;
        for cfg in list {
            if let Err(e) = self.spawn_account(cfg, true) {
                warn!(error = %e, "failed to spawn enabled account on startup");
            } else {
                started += 1;
            }
        }
        info!(started, "supervisor loaded enabled accounts");
        Ok(started)
    }

    /// 注册并启动单个账号的独立 Actor 任务（内置 Panic 隔离监视器）。
    pub fn spawn_account(
        &self,
        cfg: AccountRuntimeConfig,
        auto_start: bool,
    ) -> Result<(), SupervisorError> {
        let account_id = cfg.account_id;
        if self.accounts.contains_key(&account_id) {
            return Err(SupervisorError::AlreadyManaged(account_id.0));
        }

        let raw_proto = self.deps.factory.create(&cfg.to_protocol_context())?;
        let proto = Arc::new(RateLimitedProtocol::new(
            account_id,
            raw_proto,
            cfg.rate_limit_per_min,
            self.deps.responder.clone(),
        ));
        let snapshot = Arc::new(RwLock::new(AccountRuntimeSnapshot {
            account_id: cfg.account_id.0,
            name: cfg.name.clone(),
            protocol_kind: cfg.protocol_kind,
            proxy: cfg.proxy.display_safe(),
            status: AccountStatus::Offline,
            status_reason: None,
            enabled: cfg.enabled,
            auto_reply_enabled: cfg.auto_reply_enabled,
            auto_delivery_enabled: cfg.auto_delivery_enabled,
            ai_enabled: cfg.ai_enabled,
            auto_rate_enabled: cfg.auto_rate_enabled,
            auto_rate_delay_secs: cfg.auto_rate_delay_secs,
            auto_rate_content: cfg.auto_rate_content.clone(),
            auto_red_flower_enabled: cfg.auto_red_flower_enabled,
            auto_red_flower_delay_secs: cfg.auto_red_flower_delay_secs,
            auto_red_flower_trigger: cfg.auto_red_flower_trigger.clone(),
            rate_limit_per_min: cfg.rate_limit_per_min,
            consecutive_errors: 0,
            reconnect_attempts: 0,
            last_online_at: None,
            last_error_at: None,
        }));

        let (cmd_tx, cmd_rx) =
            mpsc::channel(self.deps.supervisor_cfg.command_channel_size.max(8));
        let name_for_watch = cfg.name.clone();
        let actor = AccountActor::new(
            cfg,
            proto.clone(),
            snapshot.clone(),
            self.deps.clone(),
            cmd_rx,
        );

        self.accounts.insert(
            account_id,
            ManagedAccount {
                cmd_tx,
                protocol: proto,
                snapshot: snapshot.clone(),
            },
        );

        // Panic 隔离：子任务发生 panic 时只清理该账号、记录状态并告警，绝不影响其他账号
        let handle = tokio::spawn(actor.run(auto_start));
        let accounts_ref = self.accounts.clone();
        let deps_ref = self.deps.clone();
        tokio::spawn(async move {
            if let Err(join_err) = handle.await {
                if join_err.is_panic() {
                    error!(%account_id, name = %name_for_watch, "account actor panicked; isolated from sibling accounts");
                    let now = deps_ref.clock.now_ms();
                    let _ = deps_ref
                        .repo
                        .update_status(
                            account_id,
                            AccountStatus::Offline,
                            Some("actor panicked"),
                            None,
                            Some(now),
                            now,
                        )
                        .await;
                    deps_ref
                        .notifier
                        .emit(
                            Some(account_id),
                            AlertLevel::Critical,
                            AlertCategory::System,
                            format!("账号 [{name_for_watch}] 运行任务异常崩溃"),
                            format!("账号 ID={account_id} 的 Actor 任务发生 panic，已被隔离，其他账号不受影响。"),
                            Some(format!("panic:{account_id}")),
                        )
                        .await;
                    accounts_ref.remove(&account_id);
                }
            }
        });

        Ok(())
    }

    /// 启动或恢复账号（若尚未托管则自动从数据库加载后启动）。
    pub async fn start_account(&self, account_id: AccountId) -> Result<(), SupervisorError> {
        if let Some(entry) = self.accounts.get(&account_id) {
            entry
                .cmd_tx
                .send(AccountCommand::Start)
                .await
                .map_err(|_| SupervisorError::ActorStopped(account_id.0))?;
            return Ok(());
        }
        let cfg = self
            .deps
            .repo
            .load_account(account_id)
            .await?
            .ok_or(SupervisorError::AccountNotFound(account_id.0))?;
        self.spawn_account(cfg, true)
    }

    pub async fn pause_account(
        &self,
        account_id: AccountId,
        reason: Option<String>,
    ) -> Result<(), SupervisorError> {
        let entry = self
            .accounts
            .get(&account_id)
            .ok_or(SupervisorError::AccountNotFound(account_id.0))?;
        entry
            .cmd_tx
            .send(AccountCommand::Pause { reason })
            .await
            .map_err(|_| SupervisorError::ActorStopped(account_id.0))
    }

    /// 从数据库重新加载配置并热更新已运行的 Actor（不意外拉起未启动的账号，避免产生脏熔断告警）。
    pub async fn reload_account(&self, account_id: AccountId) -> Result<(), SupervisorError> {
        let cfg = self
            .deps
            .repo
            .load_account(account_id)
            .await?
            .ok_or(SupervisorError::AccountNotFound(account_id.0))?;
        if let Some(entry) = self.accounts.get(&account_id) {
            entry
                .cmd_tx
                .send(AccountCommand::UpdateConfig(Box::new(cfg)))
                .await
                .map_err(|_| SupervisorError::ActorStopped(account_id.0))?;
        }
        Ok(())
    }

    /// 停止并移除单个账号（删除账号前调用）。
    pub async fn remove_account(&self, account_id: AccountId) -> Result<(), SupervisorError> {
        let Some((_, entry)) = self.accounts.remove(&account_id) else {
            return Ok(());
        };
        let (tx, rx) = oneshot::channel();
        let _ = entry.cmd_tx.send(AccountCommand::Shutdown { reply: tx }).await;
        let grace = Duration::from_millis(self.deps.supervisor_cfg.shutdown_grace_ms.max(500));
        let _ = tokio::time::timeout(grace, rx).await;
        Ok(())
    }

    /// 通过指定账号主动发送人工消息（同步触发人工接管冷却）。
    pub async fn send_manual_message(
        &self,
        account_id: AccountId,
        target: ChatTarget,
        text: String,
    ) -> Result<SendReceipt, SupervisorError> {
        let entry = self
            .accounts
            .get(&account_id)
            .ok_or(SupervisorError::AccountNotFound(account_id.0))?;
        let (tx, rx) = oneshot::channel();
        entry
            .cmd_tx
            .send(AccountCommand::SendManualMessage {
                target,
                text,
                reply: tx,
            })
            .await
            .map_err(|_| SupervisorError::ActorStopped(account_id.0))?;
        rx.await
            .map_err(|_| SupervisorError::ActorStopped(account_id.0))?
    }

    pub async fn polish_item(
        &self,
        account_id: AccountId,
        item_id: ItemId,
    ) -> Result<(), SupervisorError> {
        if let Some(entry) = self.accounts.get(&account_id) {
            let (tx, rx) = oneshot::channel();
            entry
                .cmd_tx
                .send(AccountCommand::PolishItem { item_id, reply: tx })
                .await
                .map_err(|_| SupervisorError::ActorStopped(account_id.0))?;
            return rx
                .await
                .map_err(|_| SupervisorError::ActorStopped(account_id.0))?;
        }
        let proto = self.get_or_build_protocol(account_id).await?;
        proto.polish_item(&item_id).await?;
        Ok(())
    }

    /// 主动对指定订单发表好评。
    pub async fn rate_order(
        &self,
        account_id: AccountId,
        order_id: OrderId,
        content: String,
    ) -> Result<(), SupervisorError> {
        if let Some(entry) = self.accounts.get(&account_id) {
            let (tx, rx) = oneshot::channel();
            entry
                .cmd_tx
                .send(AccountCommand::RateOrder {
                    order_id,
                    content,
                    reply: tx,
                })
                .await
                .map_err(|_| SupervisorError::ActorStopped(account_id.0))?;
            return rx
                .await
                .map_err(|_| SupervisorError::ActorStopped(account_id.0))?;
        }
        let proto = self.get_or_build_protocol(account_id).await?;
        proto.rate_buyer(&order_id, &content).await?;
        let now = self.deps.clock.now_ms();
        let _ = self
            .deps
            .delivery
            .repo()
            .complete_post_action(account_id.0, order_id.as_str(), "auto_rate", Some(&content), now)
            .await;
        let _ = self.deps.events_tx.send(SupervisorEvent::AutoRateCompleted {
            account_id: account_id.0,
            order_id: order_id.into_inner(),
            timestamp_ms: now,
        });
        Ok(())
    }

    /// 主动向指定订单买家发送「求小红花」。
    pub async fn request_red_flower(
        &self,
        account_id: AccountId,
        order_id: OrderId,
    ) -> Result<(), SupervisorError> {
        if let Some(entry) = self.accounts.get(&account_id) {
            let (tx, rx) = oneshot::channel();
            entry
                .cmd_tx
                .send(AccountCommand::RequestRedFlower {
                    order_id,
                    reply: tx,
                })
                .await
                .map_err(|_| SupervisorError::ActorStopped(account_id.0))?;
            return rx
                .await
                .map_err(|_| SupervisorError::ActorStopped(account_id.0))?;
        }
        let proto = self.get_or_build_protocol(account_id).await?;
        proto.request_red_flower(&order_id).await?;
        let now = self.deps.clock.now_ms();
        let _ = self
            .deps
            .delivery
            .repo()
            .complete_post_action(account_id.0, order_id.as_str(), "red_flower", Some("manual"), now)
            .await;
        let _ = self.deps.events_tx.send(SupervisorEvent::RedFlowerSent {
            account_id: account_id.0,
            order_id: order_id.into_inner(),
            timestamp_ms: now,
        });
        Ok(())
    }

    /// 获取指定账号的协议客户端（已运行则复用在线实例的限流与动态 Cookie；未运行则按库内加密配置即时构造）。
    pub async fn get_or_build_protocol(
        &self,
        account_id: AccountId,
    ) -> Result<Arc<dyn XianyuProtocol>, SupervisorError> {
        if let Some(entry) = self.accounts.get(&account_id) {
            let proto: Arc<dyn XianyuProtocol> = entry.protocol.clone();
            return Ok(proto);
        }
        let cfg = self
            .deps
            .repo
            .load_account(account_id)
            .await?
            .ok_or(SupervisorError::AccountNotFound(account_id.0))?;
        Ok(self.deps.factory.create(&cfg.to_protocol_context())?)
    }

    /// 分页拉取指定账号在闲鱼上的在售商品列表。
    pub async fn list_remote_items(
        &self,
        account_id: AccountId,
        page: u32,
        page_size: u32,
    ) -> Result<RemoteItemListPage, SupervisorError> {
        let proto = self.get_or_build_protocol(account_id).await?;
        Ok(proto.list_remote_items(page, page_size).await?)
    }

    /// 拉取指定账号下某件闲鱼商品的完整详情与全部 SKU ID/规格明细。
    pub async fn fetch_remote_item_detail(
        &self,
        account_id: AccountId,
        item_id: &ItemId,
    ) -> Result<RemoteItemDetail, SupervisorError> {
        let proto = self.get_or_build_protocol(account_id).await?;
        Ok(proto.fetch_remote_item_detail(item_id).await?)
    }

    pub fn snapshot(&self, account_id: AccountId) -> Option<AccountRuntimeSnapshot> {
        self.accounts
            .get(&account_id)
            .map(|e| e.snapshot.read().unwrap_or_else(|p| p.into_inner()).clone())
    }

    pub fn list_snapshots(&self) -> Vec<AccountRuntimeSnapshot> {
        let mut out: Vec<_> = self
            .accounts
            .iter()
            .map(|e| e.snapshot.read().unwrap_or_else(|p| p.into_inner()).clone())
            .collect();
        out.sort_by_key(|s| s.account_id);
        out
    }

    /// 全局优雅停机：并行向所有账号发送 `Shutdown`，等待在途发货完成与 WS 关闭。
    pub async fn shutdown_all(&self) {
        let ids: Vec<AccountId> = self.accounts.iter().map(|e| *e.key()).collect();
        let mut waiters = Vec::with_capacity(ids.len());
        for id in ids {
            if let Some((_, entry)) = self.accounts.remove(&id) {
                let (tx, rx) = oneshot::channel();
                if entry.cmd_tx.send(AccountCommand::Shutdown { reply: tx }).await.is_ok() {
                    waiters.push(rx);
                }
            }
        }
        let grace = Duration::from_millis(self.deps.supervisor_cfg.shutdown_grace_ms.max(1_000));
        let _ = tokio::time::timeout(grace, futures::future::join_all(waiters)).await;
        info!("all account actors stopped");
    }
}

#[async_trait]
impl AccountProtocolResolver for AccountSupervisor {
    async fn active_accounts(&self) -> Vec<(AccountId, Arc<dyn XianyuProtocol>)> {
        self.accounts
            .iter()
            .filter_map(|e| {
                let snap = e.snapshot.read().unwrap_or_else(|p| p.into_inner());
                if snap.status == AccountStatus::Online && snap.auto_delivery_enabled {
                    let proto: Arc<dyn XianyuProtocol> = e.protocol.clone();
                    Some((*e.key(), proto))
                } else {
                    None
                }
            })
            .collect()
    }

    async fn auto_rate_accounts(&self) -> Vec<(AccountId, Arc<dyn XianyuProtocol>, i64, String)> {
        self.accounts
            .iter()
            .filter_map(|e| {
                let snap = e.snapshot.read().unwrap_or_else(|p| p.into_inner());
                if snap.status == AccountStatus::Online && snap.auto_rate_enabled {
                    let proto: Arc<dyn XianyuProtocol> = e.protocol.clone();
                    Some((
                        *e.key(),
                        proto,
                        snap.auto_rate_delay_secs,
                        snap.auto_rate_content.clone(),
                    ))
                } else {
                    None
                }
            })
            .collect()
    }

    async fn get_protocol(&self, account_id: AccountId) -> Option<Arc<dyn XianyuProtocol>> {
        self.accounts.get(&account_id).and_then(|e| {
            let snap = e.snapshot.read().unwrap_or_else(|p| p.into_inner());
            if snap.status == AccountStatus::Online {
                let proto: Arc<dyn XianyuProtocol> = e.protocol.clone();
                Some(proto)
            } else {
                None
            }
        })
    }

    async fn notify_delivery_completed(
        &self,
        account_id: AccountId,
        order_id: &str,
        key_count: usize,
    ) {
        self.on_delivery_completed(account_id, order_id, key_count)
            .await;
    }

    async fn notify_auto_rated(&self, account_id: AccountId, order_id: &str) {
        let _ = self.deps.events_tx.send(SupervisorEvent::AutoRateCompleted {
            account_id: account_id.0,
            order_id: order_id.to_owned(),
            timestamp_ms: self.deps.clock.now_ms(),
        });
    }

    async fn notify_fatal_error(
        &self,
        account_id: AccountId,
        kind: xh_domain::account::RiskKind,
        detail: String,
    ) {
        if let Some(entry) = self.accounts.get(&account_id) {
            let _ = entry
                .cmd_tx
                .send(AccountCommand::ReportFatalRisk { kind, detail })
                .await;
        }
    }
}
