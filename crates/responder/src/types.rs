use std::sync::Arc;

use serde::{Deserialize, Serialize};
use xh_delivery::DeliveryOutcome;
use xh_domain::ids::AccountId;
use xh_domain::reply::{MatchType, ReplyLayer, ReplySource};
use xh_domain::secret::SecretString;
use xh_domain::time::TimestampMs;
use xh_protocol::{ChatMessage, XianyuProtocol};

/// 默认兜底回复配置。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct DefaultReplyConfig {
    pub enabled: bool,
    pub content: String,
    /// 同一会话兜底回复冷却（毫秒），防刷屏。
    pub cooldown_ms: i64,
}

impl Default for DefaultReplyConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            content: "您好，当前咨询人数较多，我看到后会第一时间回复您~".to_owned(),
            cooldown_ms: 10 * 60 * 1_000,
        }
    }
}

/// OpenAI 兼容 LLM 配置。
#[derive(Debug, Clone)]
pub struct LlmClientConfig {
    pub enabled: bool,
    pub base_url: String,
    pub model: String,
    pub api_key: Option<SecretString>,
    pub timeout_ms: u64,
    pub max_tokens: u32,
    pub temperature: f32,
    pub max_rounds_per_session: i64,
    pub context_messages: usize,
    pub max_rag_snippets: usize,
    pub system_prompt_prefix: String,
}

impl Default for LlmClientConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            base_url: "https://api.openai.com/v1".to_owned(),
            model: "gpt-4o-mini".to_owned(),
            api_key: None,
            timeout_ms: 15_000,
            max_tokens: 300,
            temperature: 0.4,
            max_rounds_per_session: 10,
            context_messages: 8,
            max_rag_snippets: 5,
            system_prompt_prefix:
                "你是一名专业、友善、回复简短的闲鱼虚拟商品客服，严禁编造商品说明之外的承诺。"
                    .to_owned(),
        }
    }
}

/// 分层回复引擎配置。
#[derive(Debug, Clone, Default)]
pub struct ResponderConfig {
    pub llm: LlmClientConfig,
    pub default_reply: DefaultReplyConfig,
    /// WS 消息去重内存缓存最大条数。
    pub dedup_cache_capacity: u64,
}

/// 送入责任链的入站消息上下文。
pub struct IncomingChatContext {
    pub account_id: AccountId,
    pub account_auto_reply: bool,
    pub account_ai_enabled: bool,
    pub manual_takeover_minutes: i64,
    pub message: ChatMessage,
    pub protocol: Arc<dyn XianyuProtocol>,
}

/// 自动回复被拦截的原因。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SuppressReason {
    DuplicateMessage,
    ManualTakeoverTriggered,
    ManualTakeoverActive { until_ms: TimestampMs },
    AutoReplyDisabledForSession,
    AutoReplyDisabledForAccountOrItem,
    NonTextMessage,
    DefaultReplyCooldown,
}

/// 责任链最终决策。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReplyDecision {
    /// 命中回复：由调用方（Actor）走限流与拟人化延时后发送。
    Reply {
        text: String,
        image_url: Option<String>,
        source: ReplySource,
        matched_rule_id: Option<i64>,
    },
    /// 命中发货确认词，已路由至发货引擎处理。
    DelegatedToDelivery { outcomes: Vec<DeliveryOutcome> },
    /// 被高优先级规则拦截或处于冷却中。
    Suppressed { reason: SuppressReason },
    /// 无规则命中且未开启默认回复。
    NoReply,
}

/// 自动回复规则持久化实体。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReplyRule {
    pub id: i64,
    pub account_id: Option<i64>,
    pub item_id: Option<String>,
    pub layer: ReplyLayer,
    pub match_type: MatchType,
    pub pattern: String,
    pub reply_content: String,
    pub reply_image_url: Option<String>,
    pub priority: i64,
    pub enabled: bool,
    pub hit_count: i64,
    pub created_at: TimestampMs,
    pub updated_at: TimestampMs,
}

#[derive(Debug, Clone)]
pub struct CreateRuleInput {
    pub account_id: Option<i64>,
    pub item_id: Option<String>,
    pub layer: ReplyLayer,
    pub match_type: MatchType,
    pub pattern: String,
    pub reply_content: String,
    pub reply_image_url: Option<String>,
    pub priority: i64,
    pub enabled: bool,
}

/// RAG 知识片段。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KnowledgeSnippet {
    pub id: i64,
    pub account_id: Option<i64>,
    pub item_id: Option<String>,
    pub title: String,
    pub content: String,
    pub keywords: String,
    pub enabled: bool,
}

/// 会话级托管状态。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConversationState {
    pub id: i64,
    pub account_id: i64,
    pub session_id: String,
    pub buyer_id: Option<String>,
    pub buyer_nick: Option<String>,
    pub item_id: Option<String>,
    pub manual_takeover_until: Option<TimestampMs>,
    pub auto_reply_disabled: bool,
    pub ai_rounds: i64,
    pub last_default_reply_at: Option<TimestampMs>,
    pub last_message_at: Option<TimestampMs>,
}

/// 商品回复上下文（来自 `items` 表）。
#[derive(Debug, Clone)]
pub struct ItemReplyContext {
    pub title: String,
    pub description: Option<String>,
    pub knowledge: Option<String>,
    pub ai_enabled: Option<bool>,
    pub auto_reply_enabled: bool,
}

/// 订单摘要（用于动态变量 `{sku_name}` / `{order_status}` 渲染）。
#[derive(Debug, Clone)]
pub struct BuyerOrderSnapshot {
    pub order_id: String,
    pub sku_name: Option<String>,
    pub status: String,
}

/// 历史聊天记录条目（用于组装 LLM 多轮上下文）。
#[derive(Debug, Clone)]
pub struct ChatHistoryEntry {
    pub direction: String,
    pub content: String,
}
