//! 单账号独立限流装饰器与 `AccountActor` 生命周期任务。
//!
//! 每个账号拥有：
//! - 独立的 `RateLimitedProtocol`（内置 `governor` 令牌桶，支持热更新配额）；
//! - 独立的 `tokio::spawn` Actor 循环、指数退避重连状态与连续错误计数；
//! - 独立的在途发货追踪器（`TaskTracker`），保证优雅停机前等待在途发货事务完成；
//! - 独立的风控熔断器（`RiskPaused`）：一旦触发立刻断连 WS、落库状态、发出告警，绝不波及其他账号。

use std::num::NonZeroU32;
use std::pin::Pin;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use async_trait::async_trait;
use futures::StreamExt;
use governor::clock::DefaultClock;
use governor::state::{InMemoryState, NotKeyed};
use governor::{Quota, RateLimiter};
use tokio::sync::{broadcast, mpsc, oneshot};
use tokio::time::Sleep;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;
use tracing::{debug, info, warn};
use xh_delivery::{DeliveryEngine, DeliveryOutcome};
use xh_domain::account::{AccountStatus, RiskKind};
use xh_domain::alert::{AlertCategory, AlertLevel};
use xh_domain::ids::{AccountId, ItemId, OrderId};
use xh_domain::reply::ReplySource;
use xh_domain::secret::SecretString;
use xh_domain::time::Clock;
use xh_notifier::NotifierHub;
use xh_protocol::{
    ChatTarget, EventStream, OrderDetail, OrderPaidEvent, PendingRateOrder, PendingShipmentSummary,
    ProtocolError, ProtocolEvent, ProtocolFactory, RemoteItemDetail, RemoteItemListPage,
    SendReceipt, XianyuProtocol,
};
use xh_responder::{IncomingChatContext, ReplyDecision, ResponderEngine};
use xh_session_keeper::SessionRefresher;

use crate::error::SupervisorError;
use crate::repo::AccountRepo;
use crate::types::{
    AccountRuntimeConfig, AccountRuntimeSnapshot, SupervisorConfig, SupervisorEvent,
};

pub type AccountLimiter = RateLimiter<NotKeyed, InMemoryState, DefaultClock>;

/// 按账号每分钟出站配额构造令牌桶限流器。
pub fn build_rate_limiter(per_min: u32) -> Arc<AccountLimiter> {
    let n = NonZeroU32::new(per_min.max(1)).expect("non-zero");
    // 突发容量限制为 min(per_min, 5)，避免单账号瞬间发出一大波消息触发闲鱼频控
    let burst = NonZeroU32::new(per_min.clamp(1, 5)).expect("non-zero");
    let quota = Quota::per_minute(n).allow_burst(burst);
    Arc::new(RateLimiter::direct(quota))
}

/// 为单账号协议实例包裹独立 `governor` 令牌桶，对出站发消息/擦亮操作自动限流，
/// 并在发消息前后登记机器人出站指纹以防止 WS 回显误触发人工接管冷却或明文卡密入库。
pub struct RateLimitedProtocol {
    account_id: AccountId,
    inner: RwLock<Arc<dyn XianyuProtocol>>,
    limiter: RwLock<Arc<AccountLimiter>>,
    responder: ResponderEngine,
}

impl RateLimitedProtocol {
    pub fn new(
        account_id: AccountId,
        inner: Arc<dyn XianyuProtocol>,
        rate_limit_per_min: u32,
        responder: ResponderEngine,
    ) -> Self {
        Self {
            account_id,
            inner: RwLock::new(inner),
            limiter: RwLock::new(build_rate_limiter(rate_limit_per_min)),
            responder,
        }
    }

    pub fn replace_inner(&self, next: Arc<dyn XianyuProtocol>) {
        *self.inner.write().unwrap_or_else(|p| p.into_inner()) = next;
    }

    pub fn set_rate_limit(&self, per_min: u32) {
        *self.limiter.write().unwrap_or_else(|p| p.into_inner()) = build_rate_limiter(per_min);
    }

    fn inner(&self) -> Arc<dyn XianyuProtocol> {
        self.inner.read().unwrap_or_else(|p| p.into_inner()).clone()
    }

    async fn wait_permit(&self) {
        let lim = self
            .limiter
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        lim.until_ready().await;
    }
}

#[async_trait]
impl XianyuProtocol for RateLimitedProtocol {
    fn kind(&self) -> &'static str {
        self.inner().kind()
    }

    async fn connect_ws(&self) -> Result<EventStream, ProtocolError> {
        self.inner().connect_ws().await
    }

    async fn disconnect(&self) {
        self.inner().disconnect().await;
    }

    async fn send_text_message(
        &self,
        target: &ChatTarget,
        text: &str,
    ) -> Result<SendReceipt, ProtocolError> {
        self.wait_permit().await;
        // 发送前先登记文本指纹，彻底杜绝 WS 极速回显竞态导致明文卡密落库或误触发人工接管
        self.responder
            .register_bot_outbound(self.account_id, target.session_id.as_str(), None, text)
            .await;
        let receipt = self.inner().send_text_message(target, text).await?;
        if let Some(ref mid) = receipt.message_id {
            self.responder
                .register_bot_outbound(
                    self.account_id,
                    target.session_id.as_str(),
                    Some(mid.as_str()),
                    text,
                )
                .await;
        }
        Ok(receipt)
    }

    async fn send_image_message(
        &self,
        target: &ChatTarget,
        image: &[u8],
    ) -> Result<SendReceipt, ProtocolError> {
        self.wait_permit().await;
        self.responder
            .register_bot_outbound_image(self.account_id, target.session_id.as_str(), None)
            .await;
        let receipt = self.inner().send_image_message(target, image).await?;
        if let Some(ref mid) = receipt.message_id {
            self.responder
                .register_bot_outbound_image(
                    self.account_id,
                    target.session_id.as_str(),
                    Some(mid.as_str()),
                )
                .await;
        }
        Ok(receipt)
    }

    async fn fetch_order_detail(&self, order_id: &OrderId) -> Result<OrderDetail, ProtocolError> {
        self.inner().fetch_order_detail(order_id).await
    }

    async fn confirm_virtual_shipment(&self, order_id: &OrderId) -> Result<(), ProtocolError> {
        self.inner().confirm_virtual_shipment(order_id).await
    }

    async fn polish_item(&self, item_id: &ItemId) -> Result<(), ProtocolError> {
        self.wait_permit().await;
        self.inner().polish_item(item_id).await
    }

    async fn list_pending_shipments(&self) -> Result<Vec<OrderId>, ProtocolError> {
        self.inner().list_pending_shipments().await
    }

    async fn list_pending_shipment_summaries(
        &self,
    ) -> Result<Vec<PendingShipmentSummary>, ProtocolError> {
        self.inner().list_pending_shipment_summaries().await
    }

    async fn rate_buyer(&self, order_id: &OrderId, content: &str) -> Result<(), ProtocolError> {
        self.wait_permit().await;
        self.inner().rate_buyer(order_id, content).await
    }

    async fn list_pending_rates(&self) -> Result<Vec<PendingRateOrder>, ProtocolError> {
        self.inner().list_pending_rates().await
    }

    async fn request_red_flower(&self, order_id: &OrderId) -> Result<(), ProtocolError> {
        self.wait_permit().await;
        self.inner().request_red_flower(order_id).await
    }

    async fn list_remote_items(
        &self,
        page: u32,
        page_size: u32,
    ) -> Result<RemoteItemListPage, ProtocolError> {
        self.inner().list_remote_items(page, page_size).await
    }

    async fn fetch_remote_item_detail(
        &self,
        item_id: &ItemId,
    ) -> Result<RemoteItemDetail, ProtocolError> {
        self.inner().fetch_remote_item_detail(item_id).await
    }

    async fn update_cookie(&self, cookie: SecretString) -> Result<(), ProtocolError> {
        self.inner().update_cookie(cookie).await
    }

    fn current_cookie(&self) -> Option<SecretString> {
        self.inner().current_cookie()
    }

    async fn keepalive_cookie(&self) -> Result<Option<SecretString>, ProtocolError> {
        self.inner().keepalive_cookie().await
    }
}

/// 发往单账号 Actor 的控制指令。
pub enum AccountCommand {
    /// 启动 / 从暂停或风控熔断中恢复（重置连续错误计数）。
    Start,
    /// 管理员手动暂停并断开 WS。
    Pause { reason: Option<String> },
    /// 热更新配置（Cookie、限流、延迟、开关；若代理变更则重建底层客户端并重连）。
    UpdateConfig(Box<AccountRuntimeConfig>),
    /// 外部后台组件（如 Reconciler）捕获到该账号会话级致命风控时通知 Actor 立即触发熔断。
    ReportFatalRisk { kind: RiskKind, detail: String },
    /// 后台主动代发人工消息（同步触发该会话的人工接管冷却）。
    SendManualMessage {
        target: ChatTarget,
        text: String,
        reply: oneshot::Sender<Result<SendReceipt, SupervisorError>>,
    },
    /// 擦亮指定商品。
    PolishItem {
        item_id: ItemId,
        reply: oneshot::Sender<Result<(), SupervisorError>>,
    },
    /// 对指定订单发送好评。
    RateOrder {
        order_id: OrderId,
        content: String,
        reply: oneshot::Sender<Result<(), SupervisorError>>,
    },
    /// 对指定订单发送「求小红花」。
    RequestRedFlower {
        order_id: OrderId,
        reply: oneshot::Sender<Result<(), SupervisorError>>,
    },
    /// 优雅退出：停止消费新事件 -> 等待在途发货完成 -> 断开 WS -> 结束任务。
    Shutdown {
        reply: oneshot::Sender<()>,
    },
}

/// 在途子任务汇报给 Actor 主循环的内部信号。
enum InternalSignal {
    FatalRisk { kind: RiskKind, detail: String },
    TransientError { detail: String },
}

pub(crate) struct ActorDeps {
    pub supervisor_cfg: SupervisorConfig,
    pub factory: Arc<dyn ProtocolFactory>,
    pub repo: AccountRepo,
    pub delivery: DeliveryEngine,
    pub responder: ResponderEngine,
    pub notifier: NotifierHub,
    pub session_refresher: Option<Arc<dyn SessionRefresher>>,
    pub clock: Arc<dyn Clock>,
    pub events_tx: broadcast::Sender<SupervisorEvent>,
}

pub(crate) struct AccountActor {
    config: AccountRuntimeConfig,
    protocol: Arc<RateLimitedProtocol>,
    snapshot: Arc<RwLock<AccountRuntimeSnapshot>>,
    deps: Arc<ActorDeps>,
    cmd_rx: mpsc::Receiver<AccountCommand>,
    sig_tx: mpsc::UnboundedSender<InternalSignal>,
    sig_rx: mpsc::UnboundedReceiver<InternalSignal>,
    event_stream: Option<EventStream>,
    reconnect_sleep: Option<Pin<Box<Sleep>>>,
    delivery_tracker: TaskTracker,
    reply_cancel: CancellationToken,
    status: AccountStatus,
    status_reason: Option<String>,
    consecutive_errors: u32,
    reconnect_attempts: u32,
    last_online_at: Option<i64>,
    last_error_at: Option<i64>,
    /// 上次尝试自动续期 Cookie 的时间戳（10 分钟冷却，避免死循环重试）。
    last_auto_refresh_at: Option<i64>,
}

impl AccountActor {
    pub(crate) fn new(
        config: AccountRuntimeConfig,
        protocol: Arc<RateLimitedProtocol>,
        snapshot: Arc<RwLock<AccountRuntimeSnapshot>>,
        deps: Arc<ActorDeps>,
        cmd_rx: mpsc::Receiver<AccountCommand>,
    ) -> Self {
        let (sig_tx, sig_rx) = mpsc::unbounded_channel();
        Self {
            config,
            protocol,
            snapshot,
            deps,
            cmd_rx,
            sig_tx,
            sig_rx,
            event_stream: None,
            reconnect_sleep: None,
            delivery_tracker: TaskTracker::new(),
            reply_cancel: CancellationToken::new(),
            status: AccountStatus::Offline,
            status_reason: None,
            consecutive_errors: 0,
            reconnect_attempts: 0,
            last_online_at: None,
            last_error_at: None,
            last_auto_refresh_at: None,
        }
    }

    pub(crate) async fn run(mut self, auto_start: bool) {
        if auto_start && self.config.enabled {
            self.connect_now().await;
        } else {
            let st = if self.config.enabled {
                AccountStatus::Paused
            } else {
                AccountStatus::Disabled
            };
            self.set_status(st, None, false, false).await;
        }

        let sync_period = Duration::from_secs(5 * 60);
        let mut cookie_sync_tick =
            tokio::time::interval_at(tokio::time::Instant::now() + sync_period, sync_period);
        cookie_sync_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        // 闲鱼 MTOP 短期会话约 60 分钟轮换，每 35 分钟主动执行一次静默保活并持久化新 Cookie，
        // 避免闲置 1 小时后触发 Session过期 导致风控熔断。
        let keepalive_period = Duration::from_secs(35 * 60);
        let mut keepalive_tick = tokio::time::interval_at(
            tokio::time::Instant::now() + keepalive_period,
            keepalive_period,
        );
        keepalive_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        loop {
            tokio::select! {
                biased;

                // 1. 优先响应控制指令（启停、热更新、主动发消息、优雅退出）
                maybe_cmd = self.cmd_rx.recv() => {
                    match maybe_cmd {
                        Some(AccountCommand::Shutdown { reply }) => {
                            self.graceful_shutdown().await;
                            let _ = reply.send(());
                            break;
                        }
                        Some(cmd) => self.handle_command(cmd).await,
                        None => {
                            self.graceful_shutdown().await;
                            break;
                        }
                    }
                }

                // 2. 在途子任务汇报的致命风控或瞬时错误
                Some(sig) = self.sig_rx.recv() => {
                    match sig {
                        InternalSignal::FatalRisk { kind, detail } => {
                            self.trip_circuit_breaker(kind, &detail).await;
                        }
                        InternalSignal::TransientError { detail } => {
                            self.record_transient_error(&detail).await;
                        }
                    }
                }

                // 3. 指数退避重连定时器到期
                _ = async {
                    if let Some(sleep) = self.reconnect_sleep.as_mut() {
                        sleep.await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                } => {
                    self.reconnect_sleep = None;
                    if self.status.allows_auto_reconnect() {
                        self.connect_now().await;
                    }
                }

                // 4. 消费 WS 标准化事件流
                maybe_event = async {
                    if let Some(stream) = self.event_stream.as_mut() {
                        stream.next().await
                    } else {
                        std::future::pending::<Option<ProtocolEvent>>().await
                    }
                } => {
                    match maybe_event {
                        Some(ev) => self.handle_protocol_event(ev).await,
                        None => {
                            self.event_stream = None;
                            if self.status.allows_auto_reconnect() {
                                self.schedule_reconnect("websocket stream ended").await;
                            }
                        }
                    }
                }

                // 5. 定期检查协议层内存中自动刷新的 Cookie（如 _m_h5_tk）并加密回写数据库
                _ = cookie_sync_tick.tick() => {
                    if self.status == AccountStatus::Online {
                        self.sync_cookie_to_db_if_changed().await;
                    }
                }

                // 6. 在线账号长周期静默保活（silentHasLogin.do）并回写最新 Cookie
                _ = keepalive_tick.tick() => {
                    if self.status == AccountStatus::Online {
                        match self.protocol.keepalive_cookie().await {
                            Ok(Some(_)) => self.sync_cookie_to_db_if_changed().await,
                            Ok(None) => warn!(
                                account_id = %self.config.account_id,
                                name = %self.config.name,
                                "periodic silentHasLogin keepalive returned unauthenticated; session may expire when cookie2 TTL ends"
                            ),
                            Err(e) => warn!(
                                account_id = %self.config.account_id,
                                name = %self.config.name,
                                error = %e,
                                "periodic cookie keepalive check failed"
                            ),
                        }
                    }
                }
            }
        }
    }

    async fn handle_command(&mut self, cmd: AccountCommand) {
        match cmd {
            AccountCommand::Start => {
                self.consecutive_errors = 0;
                self.reconnect_attempts = 0;
                self.reconnect_sleep = None;
                self.last_auto_refresh_at = None;
                self.connect_now().await;
            }
            AccountCommand::Pause { reason } => {
                self.reconnect_sleep = None;
                self.event_stream = None;
                self.protocol.disconnect().await;
                self.set_status(AccountStatus::Paused, reason, false, false)
                    .await;
            }
            AccountCommand::UpdateConfig(next) => {
                let proxy_or_kind_changed = self.config.proxy != next.proxy
                    || self.config.protocol_kind != next.protocol_kind
                    || self.config.user_agent != next.user_agent;
                let cookie_changed = self.config.cookie.expose() != next.cookie.expose();
                let rate_changed = self.config.rate_limit_per_min != next.rate_limit_per_min;
                let was_enabled = self.config.enabled;

                self.config = *next;
                if rate_changed {
                    self.protocol.set_rate_limit(self.config.rate_limit_per_min);
                }

                // 若账号被禁用，立即断开 WS、取消重连并将状态置为 Disabled
                if !self.config.enabled {
                    self.reconnect_sleep = None;
                    self.event_stream = None;
                    self.protocol.disconnect().await;
                    if self.status != AccountStatus::Disabled {
                        self.set_status(
                            AccountStatus::Disabled,
                            Some("账号已被禁用".into()),
                            false,
                            false,
                        )
                        .await;
                    }
                    return;
                }

                if proxy_or_kind_changed {
                    match self.deps.factory.create(&self.config.to_protocol_context()) {
                        Ok(new_proto) => {
                            let was_connected = self.event_stream.is_some();
                            self.protocol.disconnect().await;
                            self.event_stream = None;
                            self.protocol.replace_inner(new_proto);
                            if was_connected && self.config.enabled {
                                self.connect_now().await;
                            }
                        }
                        Err(e) => {
                            warn!(
                                account_id = %self.config.account_id,
                                error = %e,
                                "failed rebuilding protocol after config update"
                            );
                        }
                    }
                } else if cookie_changed {
                    self.last_auto_refresh_at = None;
                    if let Err(e) = self.protocol.update_cookie(self.config.cookie.clone()).await {
                        warn!(
                            account_id = %self.config.account_id,
                            error = %e,
                            "failed hot-updating cookie"
                        );
                    } else if self.event_stream.is_some() {
                        // Cookie 变更后重建 WS 以换取新 IM accessToken
                        self.reconnect_sleep = None;
                        self.protocol.disconnect().await;
                        self.event_stream = None;
                        self.connect_now().await;
                        return;
                    }
                }
                if !was_enabled && self.config.enabled && self.status == AccountStatus::Disabled {
                    self.set_status(AccountStatus::Paused, None, false, false)
                        .await;
                } else {
                    self.sync_snapshot();
                }
            }
            AccountCommand::SendManualMessage {
                target,
                text,
                reply,
            } => {
                let proto = self.protocol.clone();
                let responder = self.deps.responder.clone();
                let acc_id = self.config.account_id;
                let minutes = self.config.manual_takeover_minutes;
                let sig_tx = self.sig_tx.clone();
                tokio::spawn(async move {
                    let res = proto.send_text_message(&target, &text).await;
                    match res {
                        Ok(receipt) => {
                            let _ = responder
                                .trigger_manual_takeover(acc_id, target.session_id.as_str(), minutes)
                                .await;
                            let _ = responder
                                .record_sent_reply(
                                    acc_id,
                                    target.session_id.as_str(),
                                    receipt.message_id.as_ref().map(|m| m.as_str()),
                                    None,
                                    &text,
                                    ReplySource::Manual,
                                )
                                .await;
                            let _ = reply.send(Ok(receipt));
                        }
                        Err(e) => {
                            if e.is_session_fatal() {
                                let _ = sig_tx.send(InternalSignal::FatalRisk {
                                    kind: e.risk_kind().unwrap_or(RiskKind::Unknown),
                                    detail: e.to_string(),
                                });
                            }
                            let _ = reply.send(Err(SupervisorError::Protocol(e)));
                        }
                    }
                });
            }
            AccountCommand::ReportFatalRisk { kind, detail } => {
                self.trip_circuit_breaker(kind, &detail).await;
            }
            AccountCommand::PolishItem { item_id, reply } => {
                let proto = self.protocol.clone();
                let sig_tx = self.sig_tx.clone();
                tokio::spawn(async move {
                    let res = proto.polish_item(&item_id).await;
                    if let Err(ref e) = res {
                        if e.is_session_fatal() {
                            let _ = sig_tx.send(InternalSignal::FatalRisk {
                                kind: e.risk_kind().unwrap_or(RiskKind::Unknown),
                                detail: e.to_string(),
                            });
                        }
                    }
                    let _ = reply.send(res.map_err(SupervisorError::Protocol));
                });
            }
            AccountCommand::RateOrder {
                order_id,
                content,
                reply,
            } => {
                let proto = self.protocol.clone();
                let delivery = self.deps.delivery.clone();
                let acc_id = self.config.account_id;
                let sig_tx = self.sig_tx.clone();
                let events_tx = self.deps.events_tx.clone();
                let clock = self.deps.clock.clone();
                tokio::spawn(async move {
                    let res = proto.rate_buyer(&order_id, &content).await;
                    match &res {
                        Ok(()) => {
                            let now = clock.now_ms();
                            let _ = delivery
                                .repo()
                                .complete_post_action(
                                    acc_id.0,
                                    order_id.as_str(),
                                    "auto_rate",
                                    Some(&content),
                                    now,
                                )
                                .await;
                            let _ = events_tx.send(SupervisorEvent::AutoRateCompleted {
                                account_id: acc_id.0,
                                order_id: order_id.into_inner(),
                                timestamp_ms: now,
                            });
                        }
                        Err(e) if e.is_session_fatal() => {
                            let _ = sig_tx.send(InternalSignal::FatalRisk {
                                kind: e.risk_kind().unwrap_or(RiskKind::Unknown),
                                detail: e.to_string(),
                            });
                        }
                        Err(_) => {}
                    }
                    let _ = reply.send(res.map_err(SupervisorError::Protocol));
                });
            }
            AccountCommand::RequestRedFlower { order_id, reply } => {
                let proto = self.protocol.clone();
                let delivery = self.deps.delivery.clone();
                let acc_id = self.config.account_id;
                let sig_tx = self.sig_tx.clone();
                let events_tx = self.deps.events_tx.clone();
                let clock = self.deps.clock.clone();
                tokio::spawn(async move {
                    let res = proto.request_red_flower(&order_id).await;
                    match &res {
                        Ok(()) => {
                            let now = clock.now_ms();
                            let _ = delivery
                                .repo()
                                .complete_post_action(
                                    acc_id.0,
                                    order_id.as_str(),
                                    "red_flower",
                                    Some("manual"),
                                    now,
                                )
                                .await;
                            let _ = events_tx.send(SupervisorEvent::RedFlowerSent {
                                account_id: acc_id.0,
                                order_id: order_id.into_inner(),
                                timestamp_ms: now,
                            });
                        }
                        Err(e) if e.is_session_fatal() => {
                            let _ = sig_tx.send(InternalSignal::FatalRisk {
                                kind: e.risk_kind().unwrap_or(RiskKind::Unknown),
                                detail: e.to_string(),
                            });
                        }
                        Err(_) => {}
                    }
                    let _ = reply.send(res.map_err(SupervisorError::Protocol));
                });
            }
            AccountCommand::Shutdown { .. } => unreachable!(),
        }
    }

    async fn connect_now(&mut self) {
        self.set_status(AccountStatus::Connecting, None, false, false)
            .await;
        match self.protocol.connect_ws().await {
            Ok(stream) => {
                self.event_stream = Some(stream);
                self.consecutive_errors = 0;
                self.reconnect_attempts = 0;
                self.reconnect_sleep = None;
                self.set_status(AccountStatus::Online, None, true, false)
                    .await;
                self.sync_cookie_to_db_if_changed().await;
                info!(
                    account_id = %self.config.account_id,
                    name = %self.config.name,
                    proxy = %self.config.proxy.display_safe(),
                    "account online"
                );
            }
            Err(e) => {
                if e.is_session_fatal() {
                    let kind = e.risk_kind().unwrap_or(RiskKind::Unknown);
                    self.trip_circuit_breaker(kind, &e.to_string()).await;
                } else {
                    self.record_transient_error(&e.to_string()).await;
                }
            }
        }
    }

    async fn handle_protocol_event(&mut self, event: ProtocolEvent) {
        match event {
            ProtocolEvent::TokenExpired { detail } => {
                self.trip_circuit_breaker(RiskKind::CookieExpired, &detail)
                    .await;
            }
            ProtocolEvent::RiskChallenge(ev) => {
                let detail = match ev.verify_url {
                    Some(url) => format!("{} (验证链接: {url})", ev.detail),
                    None => ev.detail,
                };
                self.trip_circuit_breaker(ev.kind, &detail).await;
            }
            ProtocolEvent::Disconnected { reason } => {
                self.event_stream = None;
                if self.status.allows_auto_reconnect() {
                    self.schedule_reconnect(&reason).await;
                }
            }
            ProtocolEvent::OrderPaid(paid) => {
                // 先记录会话映射（session_id + buyer_id + item_id），避免后续重试或补偿找不到会话
                if let Some(ref sid) = paid.session_id {
                    let responder = self.deps.responder.clone();
                    let acc_id = self.config.account_id.0;
                    let sid_str = sid.as_str().to_owned();
                    let bid_opt = paid.buyer_id.as_ref().map(|b| b.as_str().to_owned());
                    let iid_opt = paid.item_id.as_ref().map(|i| i.as_str().to_owned());
                    let now = self.deps.clock.now_ms();
                    tokio::spawn(async move {
                        let _ = responder
                            .repo()
                            .upsert_conversation(
                                acc_id,
                                &sid_str,
                                bid_opt.as_deref(),
                                None,
                                iid_opt.as_deref(),
                                now,
                            )
                            .await;
                    });
                }

                if !self.config.auto_delivery_enabled {
                    return;
                }
                let delivery = self.deps.delivery.clone();
                let proto: Arc<dyn XianyuProtocol> = self.protocol.clone();
                let acc_id = self.config.account_id;
                let delay = self.config.delivery_delay.sample();
                let sig_tx = self.sig_tx.clone();
                let events_tx = self.deps.events_tx.clone();
                let clock = self.deps.clock.clone();
                let red_flower_after_delivery = self.config.auto_red_flower_enabled
                    && self.config.auto_red_flower_trigger == "after_delivery";
                let red_flower_delay = Duration::from_secs(
                    self.config.auto_red_flower_delay_secs.max(0) as u64,
                );
                let cancel = self.reply_cancel.clone();
                let snapshot = self.snapshot.clone();

                // 发货任务受 delivery_tracker 追踪，优雅停机必须等待其全部落库完成
                self.delivery_tracker.spawn(async move {
                    if !delay.is_zero() {
                        tokio::time::sleep(delay).await;
                    }
                    match delivery.handle_order_paid(acc_id, proto.as_ref(), &paid).await {
                        Ok(DeliveryOutcome::Completed {
                            order_id,
                            key_count,
                        }) => {
                            let oid_str = order_id.as_str().to_owned();
                            let _ = events_tx.send(SupervisorEvent::DeliveryCompleted {
                                account_id: acc_id.0,
                                order_id: oid_str.clone(),
                                key_count,
                                timestamp_ms: clock.now_ms(),
                            });
                            if red_flower_after_delivery {
                                spawn_red_flower_task(
                                    acc_id,
                                    OrderId::new(oid_str),
                                    red_flower_delay,
                                    "after_delivery",
                                    delivery,
                                    proto,
                                    sig_tx,
                                    events_tx,
                                    clock,
                                    cancel,
                                    snapshot,
                                );
                            }
                        }
                        Ok(_) => {}
                        Err(e) if e.is_session_fatal() => {
                            let kind = match &e {
                                xh_delivery::DeliveryError::Protocol(pe) => {
                                    pe.risk_kind().unwrap_or(RiskKind::Unknown)
                                }
                                _ => RiskKind::Unknown,
                            };
                            let _ = sig_tx.send(InternalSignal::FatalRisk {
                                kind,
                                detail: e.to_string(),
                            });
                        }
                        Err(e) => {
                            warn!(account_id = %acc_id, order_id = %paid.order_id, error = %e, "delivery error");
                        }
                    }
                });
            }
            ProtocolEvent::OrderPaymentHint(hint) => {
                // WS 付款卡片未携带 orderId：先落库会话映射，再立即拉取待发货列表触发秒级自动发货
                let responder = self.deps.responder.clone();
                let delivery = self.deps.delivery.clone();
                let proto: Arc<dyn XianyuProtocol> = self.protocol.clone();
                let acc_id = self.config.account_id;
                let auto_delivery = self.config.auto_delivery_enabled;
                let delivery_delay = self.config.delivery_delay.sample();
                let sig_tx = self.sig_tx.clone();
                let events_tx = self.deps.events_tx.clone();
                let clock = self.deps.clock.clone();
                let red_flower_after_delivery = self.config.auto_red_flower_enabled
                    && self.config.auto_red_flower_trigger == "after_delivery";
                let red_flower_delay = Duration::from_secs(
                    self.config.auto_red_flower_delay_secs.max(0) as u64,
                );
                let cancel = self.reply_cancel.clone();
                let snapshot = self.snapshot.clone();

                self.delivery_tracker.spawn(async move {
                    if let Some(ref sid) = hint.session_id {
                        let _ = responder
                            .repo()
                            .upsert_conversation(
                                acc_id.0,
                                sid.as_str(),
                                hint.buyer_id.as_ref().map(|b| b.as_str()),
                                None,
                                hint.item_id.as_ref().map(|i| i.as_str()),
                                clock.now_ms(),
                            )
                            .await;
                    }
                    if !auto_delivery {
                        return;
                    }
                    // 稍候 1.2s 等待平台订单状态落库一致
                    let wait = delivery_delay.max(Duration::from_millis(1_200));
                    tokio::time::sleep(wait).await;

                    let summaries = match proto.list_pending_shipment_summaries().await {
                        Ok(list) => list,
                        Err(e) => {
                            if e.is_session_fatal() {
                                let _ = sig_tx.send(InternalSignal::FatalRisk {
                                    kind: e.risk_kind().unwrap_or(RiskKind::Unknown),
                                    detail: e.to_string(),
                                });
                            } else {
                                warn!(account_id = %acc_id, error = %e, "payment-hint pending order poll failed");
                            }
                            return;
                        }
                    };

                    for summary in summaries {
                        // 若已存在流水记录则跳过
                        if delivery
                            .repo()
                            .get_record_by_order(summary.order_id.as_str())
                            .await
                            .ok()
                            .flatten()
                            .is_some()
                        {
                            continue;
                        }
                        let matched_session = if summary.buyer_id.is_none()
                            || hint.buyer_id.is_none()
                            || summary.buyer_id == hint.buyer_id
                        {
                            hint.session_id.clone()
                        } else {
                            None
                        };
                        let paid = OrderPaidEvent {
                            order_id: summary.order_id.clone(),
                            buyer_id: summary.buyer_id.or_else(|| hint.buyer_id.clone()),
                            session_id: matched_session,
                            item_id: summary.item_id.or_else(|| hint.item_id.clone()),
                            paid_at_ms: Some(hint.detected_at_ms),
                        };
                        match delivery.handle_order_paid(acc_id, proto.as_ref(), &paid).await {
                            Ok(DeliveryOutcome::Completed {
                                order_id,
                                key_count,
                            }) => {
                                let oid_str = order_id.as_str().to_owned();
                                let _ = events_tx.send(SupervisorEvent::DeliveryCompleted {
                                    account_id: acc_id.0,
                                    order_id: oid_str.clone(),
                                    key_count,
                                    timestamp_ms: clock.now_ms(),
                                });
                                if red_flower_after_delivery {
                                    spawn_red_flower_task(
                                        acc_id,
                                        OrderId::new(oid_str),
                                        red_flower_delay,
                                        "after_delivery",
                                        delivery.clone(),
                                        proto.clone(),
                                        sig_tx.clone(),
                                        events_tx.clone(),
                                        clock.clone(),
                                        cancel.clone(),
                                        snapshot.clone(),
                                    );
                                }
                            }
                            Ok(_) => {}
                            Err(e) if e.is_session_fatal() => {
                                let kind = match &e {
                                    xh_delivery::DeliveryError::Protocol(pe) => {
                                        pe.risk_kind().unwrap_or(RiskKind::Unknown)
                                    }
                                    _ => RiskKind::Unknown,
                                };
                                let _ = sig_tx.send(InternalSignal::FatalRisk {
                                    kind,
                                    detail: e.to_string(),
                                });
                                break;
                            }
                            Err(e) => {
                                warn!(account_id = %acc_id, order_id = %summary.order_id, error = %e, "payment-hint delivery error");
                            }
                        }
                    }
                });
            }
            ProtocolEvent::OrderCompleted(completed) => {
                if !self.config.auto_red_flower_enabled
                    || self.config.auto_red_flower_trigger != "after_confirm"
                {
                    return;
                }
                let delivery = self.deps.delivery.clone();
                let proto: Arc<dyn XianyuProtocol> = self.protocol.clone();
                let acc_id = self.config.account_id;
                let sig_tx = self.sig_tx.clone();
                let events_tx = self.deps.events_tx.clone();
                let clock = self.deps.clock.clone();
                let delay = Duration::from_secs(
                    self.config.auto_red_flower_delay_secs.max(0) as u64,
                );
                let cancel = self.reply_cancel.clone();
                let snapshot = self.snapshot.clone();

                tokio::spawn(async move {
                    let order_id = match completed.order_id {
                        Some(oid) => oid,
                        None => {
                            match delivery
                                .repo()
                                .find_latest_order_for_buyer(
                                    acc_id.0,
                                    completed.buyer_id.as_ref().map(|b| b.as_str()),
                                    completed.session_id.as_ref().map(|s| s.as_str()),
                                    completed.item_id.as_ref().map(|i| i.as_str()),
                                )
                                .await
                            {
                                Ok(Some(oid)) => OrderId::new(oid),
                                _ => return,
                            }
                        }
                    };
                    spawn_red_flower_task(
                        acc_id,
                        order_id,
                        delay,
                        "after_confirm",
                        delivery,
                        proto,
                        sig_tx,
                        events_tx,
                        clock,
                        cancel,
                        snapshot,
                    );
                });
            }
            ProtocolEvent::BuyerRated(rated) => {
                let delivery = self.deps.delivery.clone();
                let proto: Arc<dyn XianyuProtocol> = self.protocol.clone();
                let acc_id = self.config.account_id;
                let auto_rate = self.config.auto_rate_enabled;
                let delay_secs = self.config.auto_rate_delay_secs.max(0) as u64;
                let rate_content = self.config.auto_rate_content.clone();
                let sig_tx = self.sig_tx.clone();
                let events_tx = self.deps.events_tx.clone();
                let clock = self.deps.clock.clone();
                let cancel = self.reply_cancel.clone();
                let snapshot = self.snapshot.clone();

                tokio::spawn(async move {
                    if let Some(ref oid) = rated.order_id {
                        let _ = delivery
                            .repo()
                            .record_buyer_rated(oid.as_str(), rated.rated_at_ms)
                            .await;
                    }
                    if !auto_rate {
                        return;
                    }

                    // 已知 order_id 时在 sleep 前预先认领幂等槽位，彻底杜绝重复 WS 推送在内存中堆积多个等待任务
                    let preclaimed_oid = if let Some(ref oid) = rated.order_id {
                        let now = clock.now_ms();
                        let scheduled_at = now + (delay_secs as i64) * 1_000;
                        match delivery
                            .repo()
                            .claim_post_action(
                                acc_id.0,
                                oid.as_str(),
                                "auto_rate",
                                Some(&rate_content),
                                scheduled_at,
                                now,
                            )
                            .await
                        {
                            Ok(true) => Some(oid.clone()),
                            Ok(false) => return,
                            Err(e) => {
                                warn!(account_id = %acc_id, order_id = %oid, error = %e, "pre-claim auto_rate failed");
                                return;
                            }
                        }
                    } else {
                        None
                    };

                    info!(
                        account_id = %acc_id,
                        order_id = ?rated.order_id,
                        delay_secs,
                        "buyer review detected; scheduling auto positive review"
                    );
                    if delay_secs > 0 {
                        tokio::select! {
                            _ = cancel.cancelled() => return,
                            _ = tokio::time::sleep(Duration::from_secs(delay_secs)) => {}
                        }
                    }

                    // 唤醒后复核账号仍在线且自动好评仍处于开启状态（防止暂停/熔断期间继续请求平台）
                    let (still_active, live_content) = {
                        let snap = snapshot.read().unwrap_or_else(|p| p.into_inner());
                        (
                            snap.status == AccountStatus::Online && snap.auto_rate_enabled,
                            snap.auto_rate_content.clone(),
                        )
                    };
                    let final_content = if live_content.trim().is_empty() {
                        rate_content
                    } else {
                        live_content
                    };
                    if !still_active {
                        if let Some(oid) = preclaimed_oid {
                            let ts = clock.now_ms();
                            let _ = delivery
                                .repo()
                                .fail_post_action(
                                    acc_id.0,
                                    oid.as_str(),
                                    "auto_rate",
                                    "cancelled: account paused or auto_rate disabled during delay",
                                    ts,
                                )
                                .await;
                        }
                        return;
                    }

                    // 解析目标订单号：优先使用已认领的 order_id；缺失时优先查远端待评列表，仅在远端异常时谨慎按 item_id 强匹配回退
                    let mut target_orders: Vec<(OrderId, bool)> = Vec::new();
                    if let Some(oid) = preclaimed_oid {
                        target_orders.push((oid, true));
                    } else {
                        match proto.list_pending_rates().await {
                            Ok(pending) => {
                                for p in pending {
                                    if !p.buyer_rated {
                                        continue;
                                    }
                                    let buyer_match = rated.buyer_id.is_none()
                                        || p.buyer_id.is_none()
                                        || p.buyer_id == rated.buyer_id;
                                    if buyer_match {
                                        target_orders.push((p.order_id, false));
                                    }
                                }
                            }
                            Err(e) => {
                                warn!(account_id = %acc_id, error = %e, "list_pending_rates failed after BuyerRated; attempting strict local fallback");
                                if rated.item_id.is_some() {
                                    if let Ok(Some(oid)) = delivery
                                        .repo()
                                        .find_latest_order_for_buyer(
                                            acc_id.0,
                                            rated.buyer_id.as_ref().map(|b| b.as_str()),
                                            rated.session_id.as_ref().map(|s| s.as_str()),
                                            rated.item_id.as_ref().map(|i| i.as_str()),
                                        )
                                        .await
                                    {
                                        target_orders.push((OrderId::new(oid), false));
                                    }
                                }
                            }
                        }
                    }

                    for (oid, already_claimed) in target_orders {
                        if !already_claimed {
                            let now = clock.now_ms();
                            let claimed = match delivery
                                .repo()
                                .claim_post_action(
                                    acc_id.0,
                                    oid.as_str(),
                                    "auto_rate",
                                    Some(&final_content),
                                    now,
                                    now,
                                )
                                .await
                            {
                                Ok(c) => c,
                                Err(e) => {
                                    warn!(account_id = %acc_id, order_id = %oid, error = %e, "claim auto_rate failed");
                                    continue;
                                }
                            };
                            if !claimed {
                                continue;
                            }
                        }
                        match proto.rate_buyer(&oid, &final_content).await {
                            Ok(()) => {
                                let ts = clock.now_ms();
                                let _ = delivery
                                    .repo()
                                    .complete_post_action(
                                        acc_id.0,
                                        oid.as_str(),
                                        "auto_rate",
                                        Some(&final_content),
                                        ts,
                                    )
                                    .await;
                                info!(account_id = %acc_id, order_id = %oid, "auto positive review succeeded");
                                let _ = events_tx.send(SupervisorEvent::AutoRateCompleted {
                                    account_id: acc_id.0,
                                    order_id: oid.into_inner(),
                                    timestamp_ms: ts,
                                });
                            }
                            Err(e) => {
                                let ts = clock.now_ms();
                                let _ = delivery
                                    .repo()
                                    .fail_post_action(
                                        acc_id.0,
                                        oid.as_str(),
                                        "auto_rate",
                                        &e.to_string(),
                                        ts,
                                    )
                                    .await;
                                warn!(account_id = %acc_id, order_id = %oid, error = %e, "auto positive review failed");
                                if e.is_session_fatal() {
                                    let _ = sig_tx.send(InternalSignal::FatalRisk {
                                        kind: e.risk_kind().unwrap_or(RiskKind::Unknown),
                                        detail: e.to_string(),
                                    });
                                    break;
                                }
                            }
                        }
                    }
                });
            }
            ProtocolEvent::OrderRefunded(refund) => {
                let delivery = self.deps.delivery.clone();
                let proto: Arc<dyn XianyuProtocol> = self.protocol.clone();
                let acc_id = self.config.account_id;
                self.delivery_tracker.spawn(async move {
                    if let Err(e) = delivery
                        .handle_verified_order_refunded(
                            acc_id,
                            proto.as_ref(),
                            &refund.order_id,
                            refund.reason.as_deref(),
                        )
                        .await
                    {
                        warn!(account_id = %acc_id, order_id = %refund.order_id, error = %e, "verified refund handling failed");
                    }
                });
            }
            ProtocolEvent::ChatMessage(msg) => {
                let responder = self.deps.responder.clone();
                let proto: Arc<dyn XianyuProtocol> = self.protocol.clone();
                let acc_id = self.config.account_id;
                let auto_reply = self.config.auto_reply_enabled;
                let ai_enabled = self.config.ai_enabled;
                let takeover_mins = self.config.manual_takeover_minutes;
                let reply_delay = self.config.reply_delay.sample();
                let cancel = self.reply_cancel.clone();
                let sig_tx = self.sig_tx.clone();
                let events_tx = self.deps.events_tx.clone();
                let clock = self.deps.clock.clone();
                let delivery = self.deps.delivery.clone();
                let snapshot = self.snapshot.clone();
                let red_flower_after_delivery = self.config.auto_red_flower_enabled
                    && self.config.auto_red_flower_trigger == "after_delivery";
                let red_flower_delay = Duration::from_secs(
                    self.config.auto_red_flower_delay_secs.max(0) as u64,
                );

                // 发货确认词触发的发货也可能发生在此任务内，因此同样纳入 delivery_tracker
                self.delivery_tracker.spawn(async move {
                    let target = msg.target();
                    let session_id = msg.session_id.clone();
                    let item_id = msg.item_id.clone();

                    let decision = match responder
                        .handle_message(IncomingChatContext {
                            account_id: acc_id,
                            account_auto_reply: auto_reply,
                            account_ai_enabled: ai_enabled,
                            manual_takeover_minutes: takeover_mins,
                            message: msg,
                            protocol: proto.clone(),
                        })
                        .await
                    {
                        Ok(d) => d,
                        Err(xh_responder::ResponderError::Delivery(de)) if de.is_session_fatal() => {
                            let kind = match &de {
                                xh_delivery::DeliveryError::Protocol(pe) => {
                                    pe.risk_kind().unwrap_or(RiskKind::Unknown)
                                }
                                _ => RiskKind::Unknown,
                            };
                            let _ = sig_tx.send(InternalSignal::FatalRisk {
                                kind,
                                detail: de.to_string(),
                            });
                            return;
                        }
                        Err(e) => {
                            warn!(account_id = %acc_id, error = %e, "responder failed");
                            return;
                        }
                    };

                    match decision {
                        ReplyDecision::DelegatedToDelivery { outcomes } => {
                            for out in outcomes {
                                if let DeliveryOutcome::Completed {
                                    order_id,
                                    key_count,
                                } = out
                                {
                                    let oid_str = order_id.as_str().to_owned();
                                    let _ = events_tx.send(SupervisorEvent::DeliveryCompleted {
                                        account_id: acc_id.0,
                                        order_id: oid_str.clone(),
                                        key_count,
                                        timestamp_ms: clock.now_ms(),
                                    });
                                    if red_flower_after_delivery {
                                        spawn_red_flower_task(
                                            acc_id,
                                            OrderId::new(oid_str),
                                            red_flower_delay,
                                            "after_delivery",
                                            delivery.clone(),
                                            proto.clone(),
                                            sig_tx.clone(),
                                            events_tx.clone(),
                                            clock.clone(),
                                            cancel.clone(),
                                            snapshot.clone(),
                                        );
                                    }
                                }
                            }
                        }
                        ReplyDecision::Reply {
                            text,
                            image_url,
                            source,
                            ..
                        } => {
                            if !reply_delay.is_zero() {
                                tokio::select! {
                                    _ = cancel.cancelled() => return,
                                    _ = tokio::time::sleep(reply_delay) => {}
                                }
                            }
                            match proto.send_text_message(&target, &text).await {
                                Ok(receipt) => {
                                    let _ = responder
                                        .record_sent_reply(
                                            acc_id,
                                            session_id.as_str(),
                                            receipt.message_id.as_ref().map(|m| m.as_str()),
                                            item_id.as_ref().map(|i| i.as_str()),
                                            &text,
                                            source,
                                        )
                                        .await;
                                    let _ = events_tx.send(SupervisorEvent::ChatReplied {
                                        account_id: acc_id.0,
                                        session_id: session_id.into_inner(),
                                        source,
                                        timestamp_ms: clock.now_ms(),
                                    });
                                    if let Some(img_url) = image_url
                                        .as_deref()
                                        .map(str::trim)
                                        .filter(|u| !u.is_empty())
                                    {
                                        match xh_delivery::fetch_public_image_bytes(
                                            img_url,
                                            Duration::from_secs(10),
                                            5 * 1024 * 1024,
                                            false,
                                        )
                                        .await
                                        {
                                            Ok(bytes) => {
                                                if let Err(e) =
                                                    proto.send_image_message(&target, &bytes).await
                                                {
                                                    warn!(
                                                        account_id = %acc_id,
                                                        error = %e,
                                                        "failed sending reply_image_url attachment"
                                                    );
                                                }
                                            }
                                            Err(e) => {
                                                warn!(
                                                    account_id = %acc_id,
                                                    error = %e,
                                                    "failed downloading reply_image_url attachment"
                                                );
                                            }
                                        }
                                    }
                                }
                                Err(e) if e.is_session_fatal() => {
                                    let _ = sig_tx.send(InternalSignal::FatalRisk {
                                        kind: e.risk_kind().unwrap_or(RiskKind::Unknown),
                                        detail: e.to_string(),
                                    });
                                }
                                Err(e) => {
                                    let _ = sig_tx.send(InternalSignal::TransientError {
                                        detail: format!("send reply failed: {e}"),
                                    });
                                }
                            }
                        }
                        ReplyDecision::Suppressed { .. } | ReplyDecision::NoReply => {}
                    }
                });
            }
        }
    }

    async fn record_transient_error(&mut self, detail: &str) {
        self.consecutive_errors += 1;
        let max_err = self.deps.supervisor_cfg.max_consecutive_errors.max(1);
        warn!(
            account_id = %self.config.account_id,
            name = %self.config.name,
            consecutive_errors = self.consecutive_errors,
            threshold = max_err,
            error = detail,
            "account transient protocol error"
        );

        if self.consecutive_errors >= max_err {
            self.trip_circuit_breaker(
                RiskKind::ConsecutiveErrors,
                &format!("连续报错 {} 次，最近错误：{detail}", self.consecutive_errors),
            )
            .await;
            return;
        }

        if self.event_stream.is_none() && self.status.allows_auto_reconnect() {
            self.schedule_reconnect(detail).await;
        } else {
            self.last_error_at = Some(self.deps.clock.now_ms());
            self.sync_snapshot();
        }
    }

    async fn schedule_reconnect(&mut self, reason: &str) {
        self.reconnect_attempts += 1;
        let delay = self
            .deps
            .supervisor_cfg
            .reconnect_backoff
            .delay(self.reconnect_attempts);
        debug!(
            account_id = %self.config.account_id,
            attempt = self.reconnect_attempts,
            delay_ms = delay.as_millis() as u64,
            reason,
            "scheduling ws reconnect"
        );
        self.set_status(
            AccountStatus::Reconnecting,
            Some(reason.to_owned()),
            false,
            true,
        )
        .await;
        self.reconnect_sleep = Some(Box::pin(tokio::time::sleep(delay)));
    }

    /// 当遇到 `CookieExpired`（Session过期）时，在触发风控熔断前优先执行两级无感自动续期：
    /// 1. 协议层 `silentHasLogin.do` + `_m_h5_tk` 轻量静默续期；
    /// 2. 注入的 Sidecar（Playwright 浏览器兜底）`refresh_cookie` 深度续期。
    /// 10 分钟内最多自动尝试一次，防止真正失效的 Cookie 无限循环。
    async fn try_auto_recover_expired_session(&mut self) -> Option<String> {
        let now = self.deps.clock.now_ms();
        if self
            .last_auto_refresh_at
            .is_some_and(|ts| now.saturating_sub(ts) < 10 * 60_000)
        {
            return None;
        }
        self.last_auto_refresh_at = Some(now);

        // 1. 先尝试协议层轻量续期（silentHasLogin.do 双模式 ltl/c2r + _m_h5_tk），确认 Cookie 确实刷新
        let prev_cookie = self
            .protocol
            .current_cookie()
            .unwrap_or_else(|| self.config.cookie.clone());
        if let Ok(Some(updated)) = self.protocol.keepalive_cookie().await {
            if !updated.is_empty() && updated.expose() != prev_cookie.expose() {
                let _ = self
                    .deps
                    .repo
                    .persist_refreshed_cookie(self.config.account_id, updated.expose(), now)
                    .await;
                self.config.cookie = updated;
                info!(
                    account_id = %self.config.account_id,
                    name = %self.config.name,
                    "auto-recovered expired session via silentHasLogin keepalive"
                );
                return Some("已通过 silentHasLogin 自动续期 Cookie，正在重新连接".into());
            }
        }

        // 2. 若已配置外部 Sidecar 续期器（支持 Playwright 浏览器兜底刷新），尝试深度无感续期
        let Some(refresher) = self.deps.session_refresher.clone() else {
            return None;
        };
        if refresher.kind() == "manual" {
            return None;
        }

        info!(
            account_id = %self.config.account_id,
            name = %self.config.name,
            refresher_kind = refresher.kind(),
            "session expired; attempting automatic cookie refresh via sidecar before RiskPaused"
        );
        let mut ctx = self.config.to_protocol_context();
        if !prev_cookie.is_empty() {
            ctx.cookie = prev_cookie;
        }
        match refresher.refresh_cookie(&ctx).await {
            Ok(outcome) if !outcome.cookie.is_empty() => {
                if let Err(e) = self
                    .deps
                    .repo
                    .persist_refreshed_cookie(
                        self.config.account_id,
                        outcome.cookie.expose(),
                        now,
                    )
                    .await
                {
                    warn!(
                        account_id = %self.config.account_id,
                        error = %e,
                        "sidecar refresh succeeded but failed persisting cookie"
                    );
                }
                self.config.cookie = outcome.cookie.clone();
                let _ = self.protocol.update_cookie(outcome.cookie).await;
                info!(
                    account_id = %self.config.account_id,
                    name = %self.config.name,
                    "auto-recovered expired session via sidecar refresher"
                );
                Some("已通过 Sidecar 自动无感续期 Cookie，正在重新连接".into())
            }
            Ok(_) => {
                warn!(
                    account_id = %self.config.account_id,
                    "sidecar refresher returned empty cookie"
                );
                None
            }
            Err(e) => {
                warn!(
                    account_id = %self.config.account_id,
                    name = %self.config.name,
                    error = %e,
                    "automatic sidecar session refresh failed; escalating to RiskPaused"
                );
                None
            }
        }
    }

    /// 风控熔断：登录态过期时先尝试两级无感自动续期；真正不可恢复时立即断开 WS、状态置为 `RiskPaused` 并告警。
    async fn trip_circuit_breaker(&mut self, kind: RiskKind, detail: &str) {
        if self.status == AccountStatus::RiskPaused {
            return;
        }

        if kind == RiskKind::CookieExpired {
            if let Some(note) = self.try_auto_recover_expired_session().await {
                self.consecutive_errors = 0;
                self.reconnect_attempts = 0;
                self.event_stream = None;
                self.protocol.disconnect().await;
                self.set_status(AccountStatus::Reconnecting, Some(note), false, true)
                    .await;
                self.reconnect_sleep = Some(Box::pin(tokio::time::sleep(Duration::from_millis(400))));
                return;
            }
        }

        warn!(
            account_id = %self.config.account_id,
            name = %self.config.name,
            %kind,
            detail,
            "tripping risk circuit breaker -> RiskPaused"
        );

        self.reconnect_sleep = None;
        self.event_stream = None;
        self.protocol.disconnect().await;

        let reason = format!("{}: {detail}", kind.label());
        self.set_status(AccountStatus::RiskPaused, Some(reason.clone()), false, true)
            .await;

        let title = format!("账号 [{}] 触发风控熔断：{}", self.config.name, kind.label());
        let content = format!(
            "账号：{} (ID={})\n代理：{}\n原因：{detail}\n当前状态：已自动断开 WS 并暂停托管（RiskPaused）\n建议处理动作：{}",
            self.config.name,
            self.config.account_id,
            self.config.proxy.display_safe(),
            kind.suggested_action()
        );
        self.deps
            .notifier
            .emit(
                Some(self.config.account_id),
                AlertLevel::Critical,
                AlertCategory::Risk,
                title,
                content,
                Some(format!("risk:{}:{}", self.config.account_id, kind.as_str())),
            )
            .await;
    }

    async fn graceful_shutdown(&mut self) {
        info!(
            account_id = %self.config.account_id,
            name = %self.config.name,
            "account actor shutting down gracefully"
        );
        // 1. 停止接收新 WS 事件，取消尚未发出的延时聊天回复
        self.reconnect_sleep = None;
        self.event_stream = None;
        self.reply_cancel.cancel();

        // 2. 等待所有在途发货事务完成（带宽限超时）
        self.delivery_tracker.close();
        let grace = Duration::from_millis(self.deps.supervisor_cfg.shutdown_grace_ms.max(500));
        if tokio::time::timeout(grace, self.delivery_tracker.wait())
            .await
            .is_err()
        {
            warn!(
                account_id = %self.config.account_id,
                "timed out waiting for in-flight delivery tasks during shutdown"
            );
        }

        // 3. 关闭 WS 长连接并落库离线状态（保留 RiskPaused 避免停机误清风控标记）
        self.protocol.disconnect().await;
        if self.status != AccountStatus::RiskPaused {
            self.set_status(
                AccountStatus::Offline,
                Some("graceful shutdown".into()),
                false,
                false,
            )
            .await;
        }
    }

    async fn sync_cookie_to_db_if_changed(&mut self) {
        let Some(latest) = self.protocol.current_cookie() else {
            return;
        };
        if latest.is_empty() || latest.expose() == self.config.cookie.expose() {
            return;
        }
        let now = self.deps.clock.now_ms();
        match self
            .deps
            .repo
            .persist_refreshed_cookie(self.config.account_id, latest.expose(), now)
            .await
        {
            Ok(()) => {
                debug!(
                    account_id = %self.config.account_id,
                    "persisted refreshed runtime cookie to database"
                );
                self.config.cookie = latest;
            }
            Err(e) => {
                warn!(
                    account_id = %self.config.account_id,
                    error = %e,
                    "failed persisting refreshed cookie to database"
                );
            }
        }
    }

    async fn set_status(
        &mut self,
        status: AccountStatus,
        reason: Option<String>,
        mark_online: bool,
        mark_error: bool,
    ) {
        let now = self.deps.clock.now_ms();
        self.status = status;
        self.status_reason = reason.clone();
        if mark_online {
            self.last_online_at = Some(now);
        }
        if mark_error {
            self.last_error_at = Some(now);
        }
        self.sync_snapshot();

        let _ = self
            .deps
            .repo
            .update_status(
                self.config.account_id,
                status,
                reason.as_deref(),
                mark_online.then_some(now),
                mark_error.then_some(now),
                now,
            )
            .await;

        let _ = self.deps.events_tx.send(SupervisorEvent::AccountStatusChanged {
            account_id: self.config.account_id.0,
            account_name: self.config.name.clone(),
            status,
            reason,
            timestamp_ms: now,
        });
    }

    fn sync_snapshot(&self) {
        let mut snap = self.snapshot.write().unwrap_or_else(|p| p.into_inner());
        snap.name = self.config.name.clone();
        snap.protocol_kind = self.config.protocol_kind;
        snap.proxy = self.config.proxy.display_safe();
        snap.status = self.status;
        snap.status_reason = self.status_reason.clone();
        snap.enabled = self.config.enabled;
        snap.auto_reply_enabled = self.config.auto_reply_enabled;
        snap.auto_delivery_enabled = self.config.auto_delivery_enabled;
        snap.ai_enabled = self.config.ai_enabled;
        snap.auto_rate_enabled = self.config.auto_rate_enabled;
        snap.auto_rate_delay_secs = self.config.auto_rate_delay_secs;
        snap.auto_rate_content = self.config.auto_rate_content.clone();
        snap.auto_red_flower_enabled = self.config.auto_red_flower_enabled;
        snap.auto_red_flower_delay_secs = self.config.auto_red_flower_delay_secs;
        snap.auto_red_flower_trigger = self.config.auto_red_flower_trigger.clone();
        snap.rate_limit_per_min = self.config.rate_limit_per_min;
        snap.consecutive_errors = self.consecutive_errors;
        snap.reconnect_attempts = self.reconnect_attempts;
        snap.last_online_at = self.last_online_at;
        snap.last_error_at = self.last_error_at;
    }
}

#[allow(clippy::too_many_arguments)]
fn spawn_red_flower_task(
    acc_id: AccountId,
    order_id: OrderId,
    delay: Duration,
    trigger: &str,
    delivery: DeliveryEngine,
    proto: Arc<dyn XianyuProtocol>,
    sig_tx: mpsc::UnboundedSender<InternalSignal>,
    events_tx: broadcast::Sender<SupervisorEvent>,
    clock: Arc<dyn Clock>,
    cancel: CancellationToken,
    snapshot: Arc<RwLock<AccountRuntimeSnapshot>>,
) {
    let trigger = trigger.to_owned();
    tokio::spawn(async move {
        let now = clock.now_ms();
        let claimed = match delivery
            .repo()
            .claim_post_action(
                acc_id.0,
                order_id.as_str(),
                "red_flower",
                Some(&trigger),
                now + delay.as_millis() as i64,
                now,
            )
            .await
        {
            Ok(c) => c,
            Err(e) => {
                warn!(account_id = %acc_id, order_id = %order_id, error = %e, "claim red_flower failed");
                return;
            }
        };
        if !claimed {
            return;
        }
        if !delay.is_zero() {
            tokio::select! {
                _ = cancel.cancelled() => return,
                _ = tokio::time::sleep(delay) => {}
            }
        }
        // 唤醒后复核账号仍在线且自动求小红花仍开启
        let still_active = {
            let snap = snapshot.read().unwrap_or_else(|p| p.into_inner());
            snap.status == AccountStatus::Online && snap.auto_red_flower_enabled
        };
        if !still_active {
            let ts = clock.now_ms();
            let _ = delivery
                .repo()
                .fail_post_action(
                    acc_id.0,
                    order_id.as_str(),
                    "red_flower",
                    "cancelled: account paused or auto_red_flower disabled during delay",
                    ts,
                )
                .await;
            return;
        }
        match proto.request_red_flower(&order_id).await {
            Ok(()) => {
                let ts = clock.now_ms();
                let _ = delivery
                    .repo()
                    .complete_post_action(
                        acc_id.0,
                        order_id.as_str(),
                        "red_flower",
                        Some(&trigger),
                        ts,
                    )
                    .await;
                info!(account_id = %acc_id, order_id = %order_id, trigger, "auto red-flower request succeeded");
                let _ = events_tx.send(SupervisorEvent::RedFlowerSent {
                    account_id: acc_id.0,
                    order_id: order_id.into_inner(),
                    timestamp_ms: ts,
                });
            }
            Err(e) => {
                let ts = clock.now_ms();
                let _ = delivery
                    .repo()
                    .fail_post_action(
                        acc_id.0,
                        order_id.as_str(),
                        "red_flower",
                        &e.to_string(),
                        ts,
                    )
                    .await;
                warn!(account_id = %acc_id, order_id = %order_id, error = %e, "auto red-flower request failed");
                if e.is_session_fatal() {
                    let _ = sig_tx.send(InternalSignal::FatalRisk {
                        kind: e.risk_kind().unwrap_or(RiskKind::Unknown),
                        detail: e.to_string(),
                    });
                }
            }
        }
    });
}
