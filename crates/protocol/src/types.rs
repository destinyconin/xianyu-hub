//! 标准化协议数据结构。所有协议适配器都必须把平台报文翻译成这里的类型。

use serde::{Deserialize, Serialize};
use xh_domain::account::RiskKind;
use xh_domain::ids::{BuyerId, ItemId, MessageId, OrderId, SessionId};
use xh_domain::string_enum;
use xh_domain::time::TimestampMs;

/// 消息发送目标。闲鱼发消息通常需要「会话 ID + 对端用户 ID」两者，故不只用 session_id。
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ChatTarget {
    pub session_id: SessionId,
    pub buyer_id: BuyerId,
}

impl ChatTarget {
    pub fn new(session_id: impl Into<SessionId>, buyer_id: impl Into<BuyerId>) -> Self {
        Self {
            session_id: session_id.into(),
            buyer_id: buyer_id.into(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", content = "value", rename_all = "snake_case")]
pub enum MessageContent {
    Text(String),
    Image { url: String },
    /// 平台系统消息（如"买家已付款"卡片），原样保留文本供规则匹配。
    System(String),
}

impl MessageContent {
    pub fn as_text(&self) -> Option<&str> {
        match self {
            Self::Text(t) | Self::System(t) => Some(t),
            Self::Image { .. } => None,
        }
    }
}

/// 收到的聊天消息。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChatMessage {
    pub message_id: MessageId,
    pub session_id: SessionId,
    /// 发送方用户 ID（若 `is_self` 为 true 则是我方账号）。
    pub sender_id: BuyerId,
    pub sender_nick: Option<String>,
    pub item_id: Option<ItemId>,
    pub content: MessageContent,
    pub sent_at_ms: TimestampMs,
    /// 是否为我方账号发出（例如商家在手机 App 上人工回复）——用于触发「人工接管冷却」。
    pub is_self: bool,
}

impl ChatMessage {
    pub fn target(&self) -> ChatTarget {
        ChatTarget {
            session_id: self.session_id.clone(),
            buyer_id: self.sender_id.clone(),
        }
    }
}

/// 付款事件（WS 推送，可能重复、可能丢失——业务层必须幂等并配合补偿轮询）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrderPaidEvent {
    pub order_id: OrderId,
    pub buyer_id: Option<BuyerId>,
    pub session_id: Option<SessionId>,
    pub item_id: Option<ItemId>,
    pub paid_at_ms: Option<TimestampMs>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrderRefundedEvent {
    pub order_id: OrderId,
    pub reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RiskChallengeEvent {
    pub kind: RiskKind,
    pub detail: String,
    /// 需要人工打开的验证链接（如有）。
    pub verify_url: Option<String>,
}

/// 协议层输出的标准化事件。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum ProtocolEvent {
    ChatMessage(ChatMessage),
    OrderPaid(OrderPaidEvent),
    OrderRefunded(OrderRefundedEvent),
    TokenExpired { detail: String },
    RiskChallenge(RiskChallengeEvent),
    /// 长连接断开（流随后结束）。`reason` 供 supervisor 判断是否重连。
    Disconnected { reason: String },
}

impl ProtocolEvent {
    /// 会话级致命事件：supervisor 收到后必须熔断。
    pub fn is_session_fatal(&self) -> bool {
        matches!(self, Self::TokenExpired { .. } | Self::RiskChallenge(_))
    }
}

string_enum! {
    /// 平台侧订单状态（归一化）。
    pub enum RemoteOrderStatus {
        WaitingPayment => "waiting_payment",
        /// 已付款、待发货。
        Paid => "paid",
        Shipped => "shipped",
        Completed => "completed",
        Refunding => "refunding",
        Closed => "closed",
        Unknown => "unknown",
    }
}

impl RemoteOrderStatus {
    /// 是否处于可发货状态。
    pub fn is_shippable(self) -> bool {
        matches!(self, Self::Paid)
    }
}

/// 订单详情。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrderDetail {
    pub order_id: OrderId,
    pub buyer_id: BuyerId,
    pub buyer_nick: Option<String>,
    pub item_id: ItemId,
    pub item_title: Option<String>,
    pub sku_id: Option<String>,
    /// SKU 规格文本，如 "颜色:红色;版本:月卡"。用于匹配 delivery_bindings.sku_key。
    pub sku_name: Option<String>,
    pub quantity: u32,
    pub status: RemoteOrderStatus,
    pub amount_cents: Option<i64>,
    pub session_id: Option<SessionId>,
    pub paid_at_ms: Option<TimestampMs>,
}

/// 发送回执。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SendReceipt {
    pub message_id: Option<MessageId>,
    pub sent_at_ms: TimestampMs,
}
