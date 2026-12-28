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
use xh_domain::ids::{AccountId, ItemId};
use xh_domain::time::{Clock, SystemClock};
use xh_notifier::NotifierHub;
use xh_protocol::{ChatTarget, ProtocolFactory, SendReceipt, XianyuProtocol};
use xh_responder::ResponderEngine;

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
            clock: Arc::new(SystemClock),
            events_tx,
        });
        Self {
            deps,
            accounts: Arc::new(DashMap::new()),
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
        let proto = Arc::new(RateLimitedProtocol::new(raw_proto, cfg.rate_limit_per_min));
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

    /// 从数据库重新加载配置并热更新运行中的 Actor。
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
            Ok(())
        } else if cfg.enabled {
            self.spawn_account(cfg, true)
        } else {
            Ok(())
        }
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
        let entry = self
            .accounts
            .get(&account_id)
            .ok_or(SupervisorError::AccountNotFound(account_id.0))?;
        let (tx, rx) = oneshot::channel();
        entry
            .cmd_tx
            .send(AccountCommand::PolishItem { item_id, reply: tx })
            .await
            .map_err(|_| SupervisorError::ActorStopped(account_id.0))?;
        rx.await
            .map_err(|_| SupervisorError::ActorStopped(account_id.0))?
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
}
