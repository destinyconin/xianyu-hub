//! 分层自动回复责任链核心引擎。
//!
//! 严格按以下 6 层优先级依次匹配，命中即停止：
//! 1. 人工接管冷却拦截（含商家自发消息触发冷却、后台手动关闭该会话托管）；
//! 2. 发货确认词拦截（路由至 `DeliveryEngine::handle_confirmation_reply`）；
//! 3. 指定商品专属规则（`layer = 'item_exclusive'`）；
//! 4. 商品级 -> 全局关键词规则（`layer = 'keyword'`，支持 Exact / Contains / Regex）；
//! 5. AI 智能客服（OpenAI 兼容 LLM + 轻量 RAG + 单会话最大轮次限制）；
//! 6. 默认兜底回复（带同一会话冷却时间防刷屏）。

use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
use std::sync::Arc;
use std::time::Duration;

use moka::future::Cache;
use tracing::{debug, info, warn};
use xh_delivery::DeliveryEngine;
use xh_domain::ids::AccountId;
use xh_domain::reply::{ReplyLayer, ReplySource};
use xh_domain::time::{Clock, SystemClock};
use xh_protocol::MessageContent;

use crate::error::ResponderError;
use crate::llm::{
    build_llm_messages, select_rag_snippets, LlmProvider, LlmRequest, OpenAiCompatibleClient,
};
use crate::matcher::{render_reply_vars, ReplyTemplateVars, RuleMatcher};
use crate::repo::ResponderRepo;
use crate::types::{
    IncomingChatContext, ReplyDecision, ResponderConfig, SuppressReason,
};

#[derive(Clone)]
pub struct ResponderEngine {
    repo: ResponderRepo,
    delivery: Option<DeliveryEngine>,
    llm: Option<Arc<dyn LlmProvider>>,
    matcher: Arc<RuleMatcher>,
    dedup_cache: Cache<(i64, String), ()>,
    bot_msg_id_cache: Cache<(i64, String), ()>,
    bot_text_cache: Cache<(i64, String, u64), ()>,
    bot_image_cache: Cache<(i64, String), ()>,
    clock: Arc<dyn Clock>,
    cfg: ResponderConfig,
}

impl std::fmt::Debug for ResponderEngine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResponderEngine")
            .field("has_delivery", &self.delivery.is_some())
            .field("has_llm", &self.llm.is_some())
            .finish_non_exhaustive()
    }
}

impl ResponderEngine {
    pub fn new(repo: ResponderRepo, cfg: ResponderConfig) -> Self {
        let cap = if cfg.dedup_cache_capacity == 0 {
            10_000
        } else {
            cfg.dedup_cache_capacity
        };
        let dedup_cache = Cache::builder()
            .max_capacity(cap)
            .time_to_live(Duration::from_secs(600))
            .build();
        let bot_msg_id_cache = Cache::builder()
            .max_capacity(cap)
            .time_to_live(Duration::from_secs(180))
            .build();
        let bot_text_cache = Cache::builder()
            .max_capacity(cap)
            .time_to_live(Duration::from_secs(180))
            .build();
        let bot_image_cache = Cache::builder()
            .max_capacity(cap)
            .time_to_live(Duration::from_secs(20))
            .build();
        let llm: Option<Arc<dyn LlmProvider>> = if cfg.llm.enabled {
            match OpenAiCompatibleClient::new(&cfg.llm) {
                Ok(c) => Some(Arc::new(c)),
                Err(e) => {
                    warn!(error = %e, "failed to initialize OpenAI client; AI layer disabled");
                    None
                }
            }
        } else {
            None
        };
        Self {
            repo,
            delivery: None,
            llm,
            matcher: Arc::new(RuleMatcher::new()),
            dedup_cache,
            bot_msg_id_cache,
            bot_text_cache,
            bot_image_cache,
            clock: Arc::new(SystemClock),
            cfg,
        }
    }

    pub fn with_delivery(mut self, delivery: DeliveryEngine) -> Self {
        self.delivery = Some(delivery);
        self
    }

    pub fn with_llm_provider(mut self, llm: Arc<dyn LlmProvider>) -> Self {
        self.llm = Some(llm);
        self
    }

    pub fn with_clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = clock;
        self
    }

    pub fn repo(&self) -> &ResponderRepo {
        &self.repo
    }

    /// 登记机器人刚发出的出站消息指纹：防止 WS 回显本机发卡/自动回复消息时
    /// 误触发「人工接管冷却」或将明文卡密写入 `chat_messages`。
    pub async fn register_bot_outbound(
        &self,
        account_id: AccountId,
        session_id: &str,
        message_id: Option<&str>,
        text: &str,
    ) {
        if let Some(mid) = message_id.map(str::trim).filter(|s| !s.is_empty()) {
            self.bot_msg_id_cache
                .insert((account_id.0, mid.to_owned()), ())
                .await;
        }
        let norm = text.trim();
        if !norm.is_empty() {
            self.bot_text_cache
                .insert((account_id.0, session_id.to_owned(), hash_text(norm)), ())
                .await;
        }
    }

    /// 登记机器人刚发出的出站图片指纹：防止图片附件 WS 回显误触发人工接管冷却。
    pub async fn register_bot_outbound_image(
        &self,
        account_id: AccountId,
        session_id: &str,
        message_id: Option<&str>,
    ) {
        if let Some(mid) = message_id.map(str::trim).filter(|s| !s.is_empty()) {
            self.bot_msg_id_cache
                .insert((account_id.0, mid.to_owned()), ())
                .await;
        }
        if !session_id.trim().is_empty() {
            self.bot_image_cache
                .insert((account_id.0, session_id.to_owned()), ())
                .await;
        }
    }

    /// 供后台/Actor 主动发人工消息时触发人工接管冷却。
    pub async fn trigger_manual_takeover(
        &self,
        account_id: AccountId,
        session_id: &str,
        minutes: i64,
    ) -> Result<(), ResponderError> {
        let now = self.clock.now_ms();
        let until = now + minutes.max(1) * 60_000;
        self.repo
            .set_manual_takeover_until(account_id.0, session_id, until, now)
            .await
    }

    /// 记录机器人发出的回复消息，供后续 AI 上下文使用。
    #[allow(clippy::too_many_arguments)]
    pub async fn record_sent_reply(
        &self,
        account_id: AccountId,
        session_id: &str,
        message_id: Option<&str>,
        item_id: Option<&str>,
        text: &str,
        source: ReplySource,
    ) -> Result<(), ResponderError> {
        let now = self.clock.now_ms();
        let mid = message_id
            .map(str::to_owned)
            .unwrap_or_else(|| format!("bot-{}-{now}", account_id.0));
        self.repo
            .record_outbound_text(account_id.0, session_id, &mid, item_id, text, source, now)
            .await
    }

    /// 执行 6 层责任链，返回最终回复决策。
    pub async fn handle_message(
        &self,
        ctx: IncomingChatContext,
    ) -> Result<ReplyDecision, ResponderError> {
        let now = self.clock.now_ms();
        let acc_id = ctx.account_id.0;
        let msg = &ctx.message;
        let cache_key = (acc_id, msg.message_id.as_str().to_owned());

        // 0. 拦截本机发出的自动发货/自动回复在 WS 上的自回显，避免泄露明文卡密入库或误触发人工接管冷却
        if msg.is_self {
            let matched_id = self.bot_msg_id_cache.contains_key(&cache_key);
            let matched_text = msg
                .content
                .as_text()
                .map(str::trim)
                .filter(|t| !t.is_empty())
                .is_some_and(|t| {
                    self.bot_text_cache
                        .contains_key(&(acc_id, msg.session_id.as_str().to_owned(), hash_text(t)))
                });
            let matched_image = matches!(msg.content, MessageContent::Image { .. })
                && self
                    .bot_image_cache
                    .contains_key(&(acc_id, msg.session_id.as_str().to_owned()));
            if matched_id || matched_text || matched_image {
                debug!(
                    account_id = acc_id,
                    session_id = %msg.session_id,
                    message_id = %msg.message_id,
                    "suppressed bot outbound self-echo on websocket"
                );
                return Ok(ReplyDecision::Suppressed {
                    reason: SuppressReason::DuplicateMessage,
                });
            }
        }

        // 0.1 WS 消息双层去重（Moka 内存短时缓存 + DB UNIQUE(account_id, message_id)）
        if self.dedup_cache.contains_key(&cache_key) {
            return Ok(ReplyDecision::Suppressed {
                reason: SuppressReason::DuplicateMessage,
            });
        }
        let is_new = self.repo.record_chat_message(acc_id, msg, now).await?;
        self.dedup_cache.insert(cache_key, ()).await;
        if !is_new {
            return Ok(ReplyDecision::Suppressed {
                reason: SuppressReason::DuplicateMessage,
            });
        }

        // 更新会话状态（自发消息不覆盖 buyer_id / buyer_nick）
        let (buyer_id_opt, buyer_nick_opt) = if msg.is_self {
            (None, None)
        } else {
            (Some(msg.sender_id.as_str()), msg.sender_nick.as_deref())
        };
        let conv = self
            .repo
            .upsert_conversation(
                acc_id,
                msg.session_id.as_str(),
                buyer_id_opt,
                buyer_nick_opt,
                msg.item_id.as_ref().map(|i| i.as_str()),
                now,
            )
            .await?;

        // =====================================================================
        // Layer 1: 人工接管冷却拦截（最高优先级）
        // =====================================================================
        if msg.is_self {
            let minutes = ctx.manual_takeover_minutes.max(1);
            let until = now + minutes * 60_000;
            self.repo
                .set_manual_takeover_until(acc_id, msg.session_id.as_str(), until, now)
                .await?;
            info!(
                account_id = acc_id,
                session_id = %msg.session_id,
                minutes,
                "seller manual reply detected; pausing auto-reply for session"
            );
            return Ok(ReplyDecision::Suppressed {
                reason: SuppressReason::ManualTakeoverTriggered,
            });
        }

        if conv.auto_reply_disabled {
            return Ok(ReplyDecision::Suppressed {
                reason: SuppressReason::AutoReplyDisabledForSession,
            });
        }

        if let Some(until) = conv.manual_takeover_until {
            if until > now {
                debug!(
                    account_id = acc_id,
                    session_id = %msg.session_id,
                    until_ms = until,
                    "session in manual takeover cooldown"
                );
                return Ok(ReplyDecision::Suppressed {
                    reason: SuppressReason::ManualTakeoverActive { until_ms: until },
                });
            }
        }

        let Some(text) = msg.content.as_text().map(str::trim).filter(|t| !t.is_empty()) else {
            return Ok(ReplyDecision::Suppressed {
                reason: SuppressReason::NonTextMessage,
            });
        };

        // =====================================================================
        // Layer 2: 发货确认词拦截（直接路由至 delivery 引擎）
        // =====================================================================
        if let Some(delivery) = &self.delivery {
            let outcomes = delivery
                .handle_confirmation_reply(
                    ctx.account_id,
                    ctx.protocol.as_ref(),
                    &msg.sender_id,
                    &msg.session_id,
                    text,
                )
                .await?;
            if !outcomes.is_empty() {
                info!(
                    account_id = acc_id,
                    session_id = %msg.session_id,
                    triggered = outcomes.len(),
                    "buyer message matched delivery confirmation keyword"
                );
                return Ok(ReplyDecision::DelegatedToDelivery { outcomes });
            }
        }

        // 加载商品与订单上下文，校验账号/商品自动回复总开关
        let effective_item_id = msg
            .item_id
            .as_ref()
            .map(|i| i.as_str())
            .or(conv.item_id.as_deref());
        let item_ctx = match effective_item_id {
            Some(iid) => self.repo.get_item_context(acc_id, iid).await?,
            None => None,
        };

        if !ctx.account_auto_reply || item_ctx.as_ref().is_some_and(|i| !i.auto_reply_enabled) {
            return Ok(ReplyDecision::Suppressed {
                reason: SuppressReason::AutoReplyDisabledForAccountOrItem,
            });
        }

        let latest_order = self
            .repo
            .get_latest_buyer_order(acc_id, msg.sender_id.as_str())
            .await?;

        let buyer_nick = msg
            .sender_nick
            .as_deref()
            .or(conv.buyer_nick.as_deref())
            .unwrap_or("买家");
        let item_title = item_ctx.as_ref().map(|i| i.title.as_str()).unwrap_or("");
        let sku_name = latest_order
            .as_ref()
            .and_then(|o| o.sku_name.as_deref())
            .unwrap_or("");
        let order_status = latest_order
            .as_ref()
            .map(|o| o.status.as_str())
            .unwrap_or("none");

        let vars = ReplyTemplateVars {
            buyer_nick,
            item_title,
            sku_name,
            order_status,
        };

        let rules = self
            .repo
            .list_applicable_rules(acc_id, effective_item_id)
            .await?;

        // =====================================================================
        // Layer 3: 指定商品专属规则（item_exclusive）
        // =====================================================================
        if let Some(iid) = effective_item_id {
            for rule in rules
                .iter()
                .filter(|r| r.layer == ReplyLayer::ItemExclusive && r.item_id.as_deref() == Some(iid))
            {
                if self.matcher.matches(rule, text) {
                    let _ = self.repo.increment_rule_hit(rule.id).await;
                    return Ok(ReplyDecision::Reply {
                        text: render_reply_vars(&rule.reply_content, &vars),
                        image_url: rule.reply_image_url.clone(),
                        source: ReplySource::Rule,
                        matched_rule_id: Some(rule.id),
                    });
                }
            }
        }

        // =====================================================================
        // Layer 4: 商品级 -> 全局关键词/正则规则（keyword）
        // =====================================================================
        let mut keyword_rules: Vec<_> = rules
            .iter()
            .filter(|r| r.layer == ReplyLayer::Keyword)
            .collect();
        // 商品级关键词优先于全局关键词，同级按 priority ASC, id ASC
        keyword_rules.sort_by(|a, b| {
            b.item_id
                .is_some()
                .cmp(&a.item_id.is_some())
                .then_with(|| a.priority.cmp(&b.priority))
                .then_with(|| a.id.cmp(&b.id))
        });
        for rule in keyword_rules {
            if self.matcher.matches(rule, text) {
                let _ = self.repo.increment_rule_hit(rule.id).await;
                return Ok(ReplyDecision::Reply {
                    text: render_reply_vars(&rule.reply_content, &vars),
                    image_url: rule.reply_image_url.clone(),
                    source: ReplySource::Rule,
                    matched_rule_id: Some(rule.id),
                });
            }
        }

        // 系统通知卡片（如 [我已拍下，待付款]）不触发 AI 客服或默认兜底回复，避免尴尬抢答
        if matches!(msg.content, MessageContent::System(_)) {
            return Ok(ReplyDecision::NoReply);
        }

        // =====================================================================
        // Layer 5: AI 智能客服（OpenAI 兼容 LLM + 轻量 RAG + 轮次上限）
        // =====================================================================
        let ai_allowed = item_ctx
            .as_ref()
            .and_then(|i| i.ai_enabled)
            .unwrap_or(ctx.account_ai_enabled);

        if ai_allowed && self.cfg.llm.enabled {
            if let Some(llm) = &self.llm {
                if conv.ai_rounds < self.cfg.llm.max_rounds_per_session {
                    let all_snippets = self
                        .repo
                        .list_knowledge_snippets(acc_id, effective_item_id)
                        .await?;
                    let picked = select_rag_snippets(
                        text,
                        effective_item_id,
                        &all_snippets,
                        self.cfg.llm.max_rag_snippets.max(1),
                    );
                    let history = self
                        .repo
                        .list_recent_history(
                            acc_id,
                            msg.session_id.as_str(),
                            self.cfg.llm.context_messages,
                        )
                        .await?;

                    let messages = build_llm_messages(
                        &self.cfg.llm,
                        buyer_nick,
                        item_ctx.as_ref(),
                        latest_order.as_ref(),
                        &picked,
                        &history,
                        text,
                    );

                    match llm
                        .complete(&LlmRequest {
                            model: self.cfg.llm.model.clone(),
                            messages,
                            max_tokens: self.cfg.llm.max_tokens,
                            temperature: self.cfg.llm.temperature,
                        })
                        .await
                    {
                        Ok(ai_reply) => {
                            let _ = self.repo.increment_ai_rounds(conv.id, now).await;
                            return Ok(ReplyDecision::Reply {
                                text: ai_reply,
                                image_url: None,
                                source: ReplySource::Ai,
                                matched_rule_id: None,
                            });
                        }
                        Err(e) => {
                            warn!(
                                account_id = acc_id,
                                session_id = %msg.session_id,
                                error = %e,
                                "LLM completion failed; falling through to default reply"
                            );
                        }
                    }
                } else {
                    debug!(
                        account_id = acc_id,
                        session_id = %msg.session_id,
                        rounds = conv.ai_rounds,
                        max_rounds = self.cfg.llm.max_rounds_per_session,
                        "AI round limit reached for session"
                    );
                }
            }
        }

        // =====================================================================
        // Layer 6: 默认兜底回复（带同一会话冷却防刷屏）
        // =====================================================================
        if self.cfg.default_reply.enabled && !self.cfg.default_reply.content.trim().is_empty() {
            let in_cooldown = conv
                .last_default_reply_at
                .is_some_and(|last| now - last < self.cfg.default_reply.cooldown_ms);
            if in_cooldown {
                return Ok(ReplyDecision::Suppressed {
                    reason: SuppressReason::DefaultReplyCooldown,
                });
            }
            self.repo.mark_default_reply_sent(conv.id, now).await?;
            return Ok(ReplyDecision::Reply {
                text: render_reply_vars(&self.cfg.default_reply.content, &vars),
                image_url: None,
                source: ReplySource::Default,
                matched_rule_id: None,
            });
        }

        Ok(ReplyDecision::NoReply)
    }
}

fn hash_text(text: &str) -> u64 {
    let mut h = DefaultHasher::new();
    text.hash(&mut h);
    h.finish()
}
