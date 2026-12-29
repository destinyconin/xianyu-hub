//! 内存 Mock 协议实现：端到端测试与后台调试的基础设施。
//!
//! 能力：
//! - 注入买家消息 / 付款事件（可模拟 WS 重复推送）/ 退款 / Token 失效 / 风控挑战；
//! - 按操作类型注入故障（下 N 次调用返回指定错误）；
//! - 记录全部出站动作（发消息、确认发货、擦亮）供断言；
//! - 可配置人为延迟，模拟真实网络往返以放大并发竞态。

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use async_trait::async_trait;
use tokio::sync::mpsc;
use xh_domain::account::RiskKind;
use xh_domain::ids::{AccountId, BuyerId, ItemId, MessageId, OrderId, SessionId};
use xh_domain::secret::SecretString;
use xh_domain::time::{now_ms, TimestampMs};

use crate::error::ProtocolError;
use crate::traits::{AccountContext, EventStream, ProtocolFactory, XianyuProtocol};
use crate::types::{
    BuyerRatedEvent, ChatMessage, ChatTarget, MessageContent, OrderCompletedEvent, OrderDetail,
    OrderPaidEvent, OrderRefundedEvent, PendingRateOrder, ProtocolEvent, RemoteOrderStatus,
    RiskChallengeEvent, SendReceipt,
};

/// 可注入故障的操作类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MockOp {
    ConnectWs,
    SendText,
    SendImage,
    FetchOrder,
    ConfirmShipment,
    Polish,
    ListPending,
    UpdateCookie,
    RateBuyer,
    ListPendingRates,
    RequestRedFlower,
}

/// 出站消息记录。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SentContent {
    Text(String),
    Image { size: usize },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SentMessage {
    pub target: ChatTarget,
    pub content: SentContent,
    pub message_id: MessageId,
    pub at_ms: TimestampMs,
}

#[derive(Default)]
struct MockState {
    event_tx: Option<mpsc::UnboundedSender<ProtocolEvent>>,
    orders: HashMap<OrderId, OrderDetail>,
    sent: Vec<SentMessage>,
    shipments: Vec<OrderId>,
    polished: Vec<ItemId>,
    rated_orders: Vec<(OrderId, String)>,
    pending_rates: Vec<PendingRateOrder>,
    red_flowers: Vec<OrderId>,
    faults: HashMap<MockOp, VecDeque<ProtocolError>>,
    calls: HashMap<MockOp, u64>,
    connects: u64,
    dropped_events: u64,
    latency: Duration,
    cookie: Option<SecretString>,
    seq: u64,
}

struct MockInner {
    account_id: AccountId,
    state: Mutex<MockState>,
}

/// Mock 客户端。Clone 后共享同一份状态（测试代码持有一份用于注入/断言）。
#[derive(Clone)]
pub struct MockXianyuClient {
    inner: Arc<MockInner>,
}

impl std::fmt::Debug for MockXianyuClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MockXianyuClient")
            .field("account_id", &self.inner.account_id)
            .finish_non_exhaustive()
    }
}

impl MockXianyuClient {
    pub fn new(account_id: AccountId) -> Self {
        Self {
            inner: Arc::new(MockInner {
                account_id,
                state: Mutex::new(MockState::default()),
            }),
        }
    }

    pub fn account_id(&self) -> AccountId {
        self.inner.account_id
    }

    fn state(&self) -> MutexGuard<'_, MockState> {
        // 测试中某个任务 panic 不应让后续断言全部失败，故忽略 poison。
        self.inner.state.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// 记录调用并弹出预置故障；返回 (故障, 延迟)。
    fn enter(&self, op: MockOp) -> (Option<ProtocolError>, Duration) {
        let mut st = self.state();
        *st.calls.entry(op).or_default() += 1;
        let fault = st.faults.get_mut(&op).and_then(|q| q.pop_front());
        (fault, st.latency)
    }

    async fn simulate(&self, op: MockOp) -> Result<(), ProtocolError> {
        let (fault, latency) = self.enter(op);
        if !latency.is_zero() {
            tokio::time::sleep(latency).await;
        }
        match fault {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }

    fn next_message_id(st: &mut MockState) -> MessageId {
        st.seq += 1;
        MessageId::new(format!("mock-out-{}", st.seq))
    }

    // ------------------------------------------------------------------
    // 场景构造
    // ------------------------------------------------------------------

    /// 设置每次出站调用的人为延迟。
    pub fn set_latency(&self, latency: Duration) {
        self.state().latency = latency;
    }

    /// 新增/覆盖订单详情。
    pub fn upsert_order(&self, detail: OrderDetail) {
        self.state().orders.insert(detail.order_id.clone(), detail);
    }

    pub fn set_order_status(&self, order_id: &OrderId, status: RemoteOrderStatus) -> bool {
        match self.state().orders.get_mut(order_id) {
            Some(o) => {
                o.status = status;
                true
            }
            None => false,
        }
    }

    pub fn order(&self, order_id: &OrderId) -> Option<OrderDetail> {
        self.state().orders.get(order_id).cloned()
    }

    /// 让接下来 1 次 `op` 调用返回错误。
    pub fn fail_next(&self, op: MockOp, err: ProtocolError) {
        self.fail_times(op, err, 1);
    }

    /// 让接下来 `times` 次 `op` 调用返回错误。
    pub fn fail_times(&self, op: MockOp, err: ProtocolError, times: usize) {
        let mut st = self.state();
        let q = st.faults.entry(op).or_default();
        for _ in 0..times {
            q.push_back(err.clone());
        }
    }

    pub fn clear_faults(&self) {
        self.state().faults.clear();
    }

    /// 向当前 WS 连接推送事件；未连接时事件被丢弃（模拟真实 WS 漏推）并返回 false。
    pub fn inject_event(&self, event: ProtocolEvent) -> bool {
        let mut st = self.state();
        let delivered = st
            .event_tx
            .as_ref()
            .map(|tx| tx.send(event).is_ok())
            .unwrap_or(false);
        if !delivered {
            st.dropped_events += 1;
        }
        delivered
    }

    /// 模拟买家发来文本消息。
    pub fn inject_buyer_text(
        &self,
        session_id: &str,
        buyer_id: &str,
        item_id: Option<&str>,
        text: &str,
    ) -> bool {
        let id = {
            let mut st = self.state();
            st.seq += 1;
            format!("mock-in-{}", st.seq)
        };
        self.inject_event(ProtocolEvent::ChatMessage(ChatMessage {
            message_id: MessageId::new(id),
            session_id: SessionId::new(session_id),
            sender_id: BuyerId::new(buyer_id),
            sender_nick: Some(format!("buyer_{buyer_id}")),
            item_id: item_id.map(ItemId::new),
            content: MessageContent::Text(text.to_owned()),
            sent_at_ms: now_ms(),
            is_self: false,
        }))
    }

    /// 模拟商家在其他设备上人工回复（is_self = true）。
    pub fn inject_seller_manual_reply(&self, session_id: &str, buyer_id: &str, text: &str) -> bool {
        let id = {
            let mut st = self.state();
            st.seq += 1;
            format!("mock-self-{}", st.seq)
        };
        self.inject_event(ProtocolEvent::ChatMessage(ChatMessage {
            message_id: MessageId::new(id),
            session_id: SessionId::new(session_id),
            sender_id: BuyerId::new(buyer_id),
            sender_nick: None,
            item_id: None,
            content: MessageContent::Text(text.to_owned()),
            sent_at_ms: now_ms(),
            is_self: true,
        }))
    }

    /// 模拟买家付款：写入订单详情（状态 Paid）并推送 `pushes` 次 OrderPaid（>1 即模拟重复推送）。
    /// 返回成功推送到连接上的次数。
    pub fn simulate_payment(&self, detail: OrderDetail, pushes: usize) -> usize {
        let mut detail = detail;
        detail.status = RemoteOrderStatus::Paid;
        let event = OrderPaidEvent {
            order_id: detail.order_id.clone(),
            buyer_id: Some(detail.buyer_id.clone()),
            session_id: detail.session_id.clone(),
            item_id: Some(detail.item_id.clone()),
            paid_at_ms: Some(detail.paid_at_ms.unwrap_or_else(now_ms)),
        };
        self.upsert_order(detail);
        (0..pushes)
            .filter(|_| self.inject_event(ProtocolEvent::OrderPaid(event.clone())))
            .count()
    }

    pub fn simulate_refund(&self, order_id: &OrderId, reason: Option<&str>) -> bool {
        self.set_order_status(order_id, RemoteOrderStatus::Refunding);
        self.inject_event(ProtocolEvent::OrderRefunded(OrderRefundedEvent {
            order_id: order_id.clone(),
            reason: reason.map(str::to_owned),
        }))
    }

    pub fn simulate_buyer_rated(
        &self,
        order_id: Option<&OrderId>,
        buyer_id: Option<&str>,
        session_id: Option<&str>,
        item_id: Option<&str>,
    ) -> bool {
        self.inject_event(ProtocolEvent::BuyerRated(BuyerRatedEvent {
            order_id: order_id.cloned(),
            buyer_id: buyer_id.map(BuyerId::new),
            session_id: session_id.map(SessionId::new),
            item_id: item_id.map(ItemId::new),
            rated_at_ms: now_ms(),
        }))
    }

    pub fn simulate_order_completed(
        &self,
        order_id: Option<&OrderId>,
        buyer_id: Option<&str>,
        session_id: Option<&str>,
        item_id: Option<&str>,
    ) -> bool {
        self.inject_event(ProtocolEvent::OrderCompleted(OrderCompletedEvent {
            order_id: order_id.cloned(),
            buyer_id: buyer_id.map(BuyerId::new),
            session_id: session_id.map(SessionId::new),
            item_id: item_id.map(ItemId::new),
            completed_at_ms: now_ms(),
        }))
    }

    pub fn set_pending_rates(&self, list: Vec<PendingRateOrder>) {
        self.state().pending_rates = list;
    }

    pub fn rated_orders(&self) -> Vec<(OrderId, String)> {
        self.state().rated_orders.clone()
    }

    pub fn red_flowers(&self) -> Vec<OrderId> {
        self.state().red_flowers.clone()
    }

    pub fn inject_token_expired(&self, detail: &str) -> bool {
        self.inject_event(ProtocolEvent::TokenExpired {
            detail: detail.to_owned(),
        })
    }

    pub fn inject_risk(&self, kind: RiskKind, detail: &str) -> bool {
        self.inject_event(ProtocolEvent::RiskChallenge(RiskChallengeEvent {
            kind,
            detail: detail.to_owned(),
            verify_url: None,
        }))
    }

    /// 服务端主动断开：推送 Disconnected 后关闭流。
    pub fn force_disconnect(&self, reason: &str) {
        let mut st = self.state();
        if let Some(tx) = st.event_tx.take() {
            let _ = tx.send(ProtocolEvent::Disconnected {
                reason: reason.to_owned(),
            });
        }
    }

    // ------------------------------------------------------------------
    // 断言辅助
    // ------------------------------------------------------------------

    pub fn sent_messages(&self) -> Vec<SentMessage> {
        self.state().sent.clone()
    }

    pub fn sent_texts_to(&self, session_id: &str) -> Vec<String> {
        self.state()
            .sent
            .iter()
            .filter(|m| m.target.session_id.as_str() == session_id)
            .filter_map(|m| match &m.content {
                SentContent::Text(t) => Some(t.clone()),
                SentContent::Image { .. } => None,
            })
            .collect()
    }

    pub fn shipments(&self) -> Vec<OrderId> {
        self.state().shipments.clone()
    }

    pub fn polished_items(&self) -> Vec<ItemId> {
        self.state().polished.clone()
    }

    pub fn call_count(&self, op: MockOp) -> u64 {
        self.state().calls.get(&op).copied().unwrap_or(0)
    }

    pub fn connect_count(&self) -> u64 {
        self.state().connects
    }

    pub fn dropped_events(&self) -> u64 {
        self.state().dropped_events
    }

    pub fn is_connected(&self) -> bool {
        self.state()
            .event_tx
            .as_ref()
            .map(|tx| !tx.is_closed())
            .unwrap_or(false)
    }

    pub fn current_cookie(&self) -> Option<SecretString> {
        self.state().cookie.clone()
    }
}

#[async_trait]
impl XianyuProtocol for MockXianyuClient {
    fn kind(&self) -> &'static str {
        "mock"
    }

    async fn connect_ws(&self) -> Result<EventStream, ProtocolError> {
        self.simulate(MockOp::ConnectWs).await?;
        let (tx, rx) = mpsc::unbounded_channel();
        {
            let mut st = self.state();
            st.connects += 1;
            // 替换旧连接：旧流随 sender drop 而结束。
            st.event_tx = Some(tx);
        }
        let stream = futures::stream::unfold(rx, |mut rx| async move {
            rx.recv().await.map(|ev| (ev, rx))
        });
        Ok(Box::pin(stream))
    }

    async fn disconnect(&self) {
        self.state().event_tx = None;
    }

    async fn send_text_message(
        &self,
        target: &ChatTarget,
        text: &str,
    ) -> Result<SendReceipt, ProtocolError> {
        self.simulate(MockOp::SendText).await?;
        let mut st = self.state();
        let message_id = Self::next_message_id(&mut st);
        let at_ms = now_ms();
        st.sent.push(SentMessage {
            target: target.clone(),
            content: SentContent::Text(text.to_owned()),
            message_id: message_id.clone(),
            at_ms,
        });
        Ok(SendReceipt {
            message_id: Some(message_id),
            sent_at_ms: at_ms,
        })
    }

    async fn send_image_message(
        &self,
        target: &ChatTarget,
        image: &[u8],
    ) -> Result<SendReceipt, ProtocolError> {
        self.simulate(MockOp::SendImage).await?;
        let mut st = self.state();
        let message_id = Self::next_message_id(&mut st);
        let at_ms = now_ms();
        st.sent.push(SentMessage {
            target: target.clone(),
            content: SentContent::Image { size: image.len() },
            message_id: message_id.clone(),
            at_ms,
        });
        Ok(SendReceipt {
            message_id: Some(message_id),
            sent_at_ms: at_ms,
        })
    }

    async fn fetch_order_detail(&self, order_id: &OrderId) -> Result<OrderDetail, ProtocolError> {
        self.simulate(MockOp::FetchOrder).await?;
        self.state()
            .orders
            .get(order_id)
            .cloned()
            .ok_or_else(|| ProtocolError::NotFound(format!("order {order_id}")))
    }

    async fn confirm_virtual_shipment(&self, order_id: &OrderId) -> Result<(), ProtocolError> {
        self.simulate(MockOp::ConfirmShipment).await?;
        let mut st = self.state();
        let order = st
            .orders
            .get_mut(order_id)
            .ok_or_else(|| ProtocolError::NotFound(format!("order {order_id}")))?;
        match order.status {
            RemoteOrderStatus::Paid => {
                order.status = RemoteOrderStatus::Shipped;
                st.shipments.push(order_id.clone());
                Ok(())
            }
            // 平台对已发货订单再次确认通常返回业务错误；这里保持同样语义，便于测试幂等处理。
            RemoteOrderStatus::Shipped | RemoteOrderStatus::Completed => Err(ProtocolError::Rejected {
                code: "ORDER_ALREADY_SHIPPED".into(),
                message: format!("order {order_id} already shipped"),
            }),
            other => Err(ProtocolError::Rejected {
                code: "ORDER_STATUS_INVALID".into(),
                message: format!("order {order_id} is {other}"),
            }),
        }
    }

    async fn polish_item(&self, item_id: &ItemId) -> Result<(), ProtocolError> {
        self.simulate(MockOp::Polish).await?;
        self.state().polished.push(item_id.clone());
        Ok(())
    }

    async fn list_pending_shipments(&self) -> Result<Vec<OrderId>, ProtocolError> {
        self.simulate(MockOp::ListPending).await?;
        let mut ids: Vec<OrderId> = self
            .state()
            .orders
            .values()
            .filter(|o| o.status.is_shippable())
            .map(|o| o.order_id.clone())
            .collect();
        ids.sort();
        Ok(ids)
    }

    async fn update_cookie(&self, cookie: SecretString) -> Result<(), ProtocolError> {
        self.simulate(MockOp::UpdateCookie).await?;
        self.state().cookie = Some(cookie);
        Ok(())
    }

    async fn rate_buyer(&self, order_id: &OrderId, content: &str) -> Result<(), ProtocolError> {
        self.simulate(MockOp::RateBuyer).await?;
        let mut st = self.state();
        st.rated_orders.push((order_id.clone(), content.to_owned()));
        st.pending_rates.retain(|p| &p.order_id != order_id);
        Ok(())
    }

    async fn list_pending_rates(&self) -> Result<Vec<PendingRateOrder>, ProtocolError> {
        self.simulate(MockOp::ListPendingRates).await?;
        Ok(self.state().pending_rates.clone())
    }

    async fn request_red_flower(&self, order_id: &OrderId) -> Result<(), ProtocolError> {
        self.simulate(MockOp::RequestRedFlower).await?;
        self.state().red_flowers.push(order_id.clone());
        Ok(())
    }
}

/// Mock 工厂：按账号缓存 Mock 实例，supervisor 与测试/调试 API 拿到的是同一个实例。
#[derive(Clone, Default)]
pub struct MockProtocolFactory {
    clients: Arc<Mutex<HashMap<AccountId, MockXianyuClient>>>,
}

impl MockProtocolFactory {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn client(&self, account_id: AccountId) -> MockXianyuClient {
        self.clients
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .entry(account_id)
            .or_insert_with(|| MockXianyuClient::new(account_id))
            .clone()
    }

    pub fn existing(&self, account_id: AccountId) -> Option<MockXianyuClient> {
        self.clients
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(&account_id)
            .cloned()
    }
}

impl ProtocolFactory for MockProtocolFactory {
    fn create(&self, ctx: &AccountContext) -> Result<Arc<dyn XianyuProtocol>, ProtocolError> {
        Ok(Arc::new(self.client(ctx.account_id)))
    }
}

/// 构造测试订单的便捷函数。
pub fn sample_order(order_id: &str, buyer_id: &str, item_id: &str, quantity: u32) -> OrderDetail {
    OrderDetail {
        order_id: OrderId::new(order_id),
        buyer_id: BuyerId::new(buyer_id),
        buyer_nick: Some(format!("buyer_{buyer_id}")),
        item_id: ItemId::new(item_id),
        item_title: Some(format!("item {item_id}")),
        sku_id: None,
        sku_name: None,
        quantity,
        status: RemoteOrderStatus::Paid,
        amount_cents: Some(990),
        session_id: Some(SessionId::new(format!("s-{buyer_id}"))),
        paid_at_ms: Some(now_ms()),
    }
}

#[cfg(test)]
mod tests {
    use futures::StreamExt;

    use super::*;

    #[tokio::test]
    async fn events_flow_through_stream_including_duplicates() {
        let mock = MockXianyuClient::new(AccountId(1));
        assert!(!mock.inject_buyer_text("s1", "b1", None, "lost"), "no connection yet");
        assert_eq!(mock.dropped_events(), 1);

        let mut stream = mock.connect_ws().await.unwrap();
        assert!(mock.is_connected());
        assert!(mock.inject_buyer_text("s1", "b1", Some("i1"), "在吗"));
        assert_eq!(mock.simulate_payment(sample_order("o1", "b1", "i1", 1), 3), 3);

        match stream.next().await.unwrap() {
            ProtocolEvent::ChatMessage(m) => {
                assert_eq!(m.content.as_text(), Some("在吗"));
                assert!(!m.is_self);
                assert_eq!(m.item_id.unwrap().as_str(), "i1");
            }
            other => panic!("unexpected {other:?}"),
        }
        for _ in 0..3 {
            assert!(matches!(stream.next().await.unwrap(), ProtocolEvent::OrderPaid(e) if e.order_id.as_str() == "o1"));
        }

        mock.force_disconnect("server bye");
        assert!(matches!(stream.next().await.unwrap(), ProtocolEvent::Disconnected { .. }));
        assert!(stream.next().await.is_none());
        assert!(!mock.is_connected());
    }

    #[tokio::test]
    async fn reconnect_replaces_old_stream() {
        let mock = MockXianyuClient::new(AccountId(1));
        let mut s1 = mock.connect_ws().await.unwrap();
        let mut s2 = mock.connect_ws().await.unwrap();
        assert_eq!(mock.connect_count(), 2);
        assert!(s1.next().await.is_none(), "old stream ends");
        mock.inject_token_expired("cookie invalid");
        assert!(s2.next().await.unwrap().is_session_fatal());
    }

    #[tokio::test]
    async fn fault_injection_and_recording() {
        let mock = MockXianyuClient::new(AccountId(2));
        let target = ChatTarget::new("s1", "b1");
        mock.fail_times(MockOp::SendText, ProtocolError::Network("boom".into()), 2);
        assert!(mock.send_text_message(&target, "a").await.is_err());
        assert!(mock.send_text_message(&target, "b").await.is_err());
        mock.send_text_message(&target, "c").await.unwrap();
        mock.send_image_message(&target, &[1, 2, 3]).await.unwrap();
        assert_eq!(mock.call_count(MockOp::SendText), 3);
        assert_eq!(mock.sent_texts_to("s1"), vec!["c".to_owned()]);
        assert_eq!(mock.sent_messages().len(), 2);

        mock.fail_next(
            MockOp::ConnectWs,
            ProtocolError::RiskChallenge {
                kind: RiskKind::SliderCaptcha,
                detail: "slide".into(),
            },
        );
        let err = mock.connect_ws().await.err().unwrap();
        assert!(err.is_session_fatal());
    }

    #[tokio::test]
    async fn shipment_semantics() {
        let mock = MockXianyuClient::new(AccountId(3));
        let order = sample_order("o9", "b9", "i9", 2);
        let id = order.order_id.clone();
        assert!(matches!(
            mock.confirm_virtual_shipment(&id).await,
            Err(ProtocolError::NotFound(_))
        ));
        mock.upsert_order(order);
        assert_eq!(mock.list_pending_shipments().await.unwrap(), vec![id.clone()]);
        mock.confirm_virtual_shipment(&id).await.unwrap();
        assert!(matches!(
            mock.confirm_virtual_shipment(&id).await,
            Err(ProtocolError::Rejected { .. })
        ));
        assert_eq!(mock.shipments(), vec![id.clone()]);
        assert!(mock.list_pending_shipments().await.unwrap().is_empty());
        assert_eq!(
            mock.fetch_order_detail(&id).await.unwrap().status,
            RemoteOrderStatus::Shipped
        );
        mock.polish_item(&ItemId::new("i9")).await.unwrap();
        assert_eq!(mock.polished_items().len(), 1);
    }

    #[tokio::test]
    async fn factory_shares_instances() {
        let factory = MockProtocolFactory::new();
        let ctx = AccountContext::new(AccountId(5), "acc5");
        let proto = factory.create(&ctx).unwrap();
        let handle = factory.existing(AccountId(5)).unwrap();
        proto
            .send_text_message(&ChatTarget::new("s", "b"), "hi")
            .await
            .unwrap();
        assert_eq!(handle.sent_messages().len(), 1);
        proto.update_cookie(SecretString::new("c=1")).await.unwrap();
        assert_eq!(handle.current_cookie().unwrap().expose(), "c=1");
        assert!(factory.existing(AccountId(6)).is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn latency_is_simulated() {
        let mock = MockXianyuClient::new(AccountId(7));
        mock.set_latency(Duration::from_millis(250));
        let start = tokio::time::Instant::now();
        mock.polish_item(&ItemId::new("x")).await.unwrap();
        assert!(start.elapsed() >= Duration::from_millis(250));
    }
}
