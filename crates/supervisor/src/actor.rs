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
use xh_domain::ids::{ItemId, OrderId};
use xh_domain::reply::ReplySource;
use xh_domain::secret::SecretString;
use xh_domain::time::Clock;
use xh_notifier::NotifierHub;
use xh_protocol::{
    ChatTarget, EventStream, OrderDetail, ProtocolError, ProtocolEvent, ProtocolFactory,
    SendReceipt, XianyuProtocol,
};
use xh_responder::{IncomingChatContext, ReplyDecision, ResponderEngine};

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

/// 为单账号协议实例包裹独立 `governor` 令牌桶，对出站发消息/擦亮操作自动限流。
pub struct RateLimitedProtocol {
    inner: RwLock<Arc<dyn XianyuProtocol>>,
    limiter: RwLock<Arc<AccountLimiter>>,
}

impl RateLimitedProtocol {
    pub fn new(inner: Arc<dyn XianyuProtocol>, rate_limit_per_min: u32) -> Self {
        Self {
            inner: RwLock::new(inner),
            limiter: RwLock::new(build_rate_limiter(rate_limit_per_min)),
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
        self.inner().send_text_message(target, text).await
    }

    async fn send_image_message(
        &self,
        target: &ChatTarget,
        image: &[u8],
    ) -> Result<SendReceipt, ProtocolError> {
        self.wait_permit().await;
        self.inner().send_image_message(target, image).await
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

    async fn update_cookie(&self, cookie: SecretString) -> Result<(), ProtocolError> {
        self.inner().update_cookie(cookie).await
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
            }
        }
    }

    async fn handle_command(&mut self, cmd: AccountCommand) {
        match cmd {
            AccountCommand::Start => {
                self.consecutive_errors = 0;
                self.reconnect_attempts = 0;
                self.reconnect_sleep = None;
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

                self.config = *next;
                if rate_changed {
                    self.protocol.set_rate_limit(self.config.rate_limit_per_min);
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
                    if let Err(e) = self.protocol.update_cookie(self.config.cookie.clone()).await {
                        warn!(
                            account_id = %self.config.account_id,
                            error = %e,
                            "failed hot-updating cookie"
                        );
                    }
                }
                self.sync_snapshot();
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
                            let _ = events_tx.send(SupervisorEvent::DeliveryCompleted {
                                account_id: acc_id.0,
                                order_id: order_id.into_inner(),
                                key_count,
                                timestamp_ms: clock.now_ms(),
                            });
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
            ProtocolEvent::OrderRefunded(refund) => {
                let delivery = self.deps.delivery.clone();
                self.delivery_tracker.spawn(async move {
                    if let Err(e) = delivery
                        .handle_order_refunded(&refund.order_id, refund.reason.as_deref())
                        .await
                    {
                        warn!(order_id = %refund.order_id, error = %e, "refund handling failed");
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

                    if let ReplyDecision::Reply { text, source, .. } = decision {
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

    /// 风控熔断：立即断开 WS、状态置为 `RiskPaused`、停止重连、通过 `notifier` 发送含建议动作的告警。
    async fn trip_circuit_breaker(&mut self, kind: RiskKind, detail: &str) {
        if self.status == AccountStatus::RiskPaused {
            return;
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
        snap.rate_limit_per_min = self.config.rate_limit_per_min;
        snap.consecutive_errors = self.consecutive_errors;
        snap.reconnect_attempts = self.reconnect_attempts;
        snap.last_online_at = self.last_online_at;
        snap.last_error_at = self.last_error_at;
    }
}
