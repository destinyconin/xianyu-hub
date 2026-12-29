//! 自动回复模块双数据库方言（SQLite / PostgreSQL）仓储。

use sqlx::Row;
use xh_domain::reply::{MatchType, ReplyLayer, ReplySource};
use xh_domain::time::TimestampMs;
use xh_protocol::{ChatMessage, MessageContent};
use xh_storage::DbPool;

use crate::error::ResponderError;
use crate::types::{
    BuyerOrderSnapshot, ChatHistoryEntry, ConversationState, CreateRuleInput, ItemReplyContext,
    KnowledgeSnippet, ReplyRule,
};

const CONV_COLS: &str = "id, account_id, session_id, buyer_id, buyer_nick, item_id, \
    manual_takeover_until, auto_reply_disabled, ai_rounds, last_default_reply_at, last_message_at";

const RULE_COLS: &str = "id, account_id, item_id, layer, match_type, pattern, reply_content, \
    reply_image_url, priority, enabled, hit_count, created_at, updated_at";

macro_rules! decode_conv {
    ($row:expr) => {{
        let r = &$row;
        Ok::<ConversationState, ResponderError>(ConversationState {
            id: r.try_get("id")?,
            account_id: r.try_get("account_id")?,
            session_id: r.try_get("session_id")?,
            buyer_id: r.try_get("buyer_id")?,
            buyer_nick: r.try_get("buyer_nick")?,
            item_id: r.try_get("item_id")?,
            manual_takeover_until: r.try_get("manual_takeover_until")?,
            auto_reply_disabled: r.try_get("auto_reply_disabled")?,
            ai_rounds: r.try_get("ai_rounds")?,
            last_default_reply_at: r.try_get("last_default_reply_at")?,
            last_message_at: r.try_get("last_message_at")?,
        })
    }};
}

macro_rules! decode_rule {
    ($row:expr) => {{
        let r = &$row;
        let layer_s: String = r.try_get("layer")?;
        let match_s: String = r.try_get("match_type")?;
        Ok::<ReplyRule, ResponderError>(ReplyRule {
            id: r.try_get("id")?,
            account_id: r.try_get("account_id")?,
            item_id: r.try_get("item_id")?,
            layer: layer_s.parse::<ReplyLayer>()?,
            match_type: match_s.parse::<MatchType>()?,
            pattern: r.try_get("pattern")?,
            reply_content: r.try_get("reply_content")?,
            reply_image_url: r.try_get("reply_image_url")?,
            priority: r.try_get("priority")?,
            enabled: r.try_get("enabled")?,
            hit_count: r.try_get("hit_count")?,
            created_at: r.try_get("created_at")?,
            updated_at: r.try_get("updated_at")?,
        })
    }};
}

#[derive(Clone, Debug)]
pub struct ResponderRepo {
    pool: DbPool,
}

impl ResponderRepo {
    pub fn new(pool: DbPool) -> Self {
        Self { pool }
    }

    pub fn pool(&self) -> &DbPool {
        &self.pool
    }

    /// 持久化入站/自发聊天消息；返回 `false` 表示该 `message_id` 已处理过（WS 重复推送去重）。
    pub async fn record_chat_message(
        &self,
        account_id: i64,
        msg: &ChatMessage,
        now: TimestampMs,
    ) -> Result<bool, ResponderError> {
        let direction = if msg.is_self { "out" } else { "in" };
        let (content_type, content) = match &msg.content {
            MessageContent::Text(t) => ("text", t.as_str()),
            MessageContent::Image { url } => ("image", url.as_str()),
            MessageContent::System(s) => ("system", s.as_str()),
        };
        let reply_source = if msg.is_self { Some("manual") } else { None };

        let affected = match &self.pool {
            DbPool::Sqlite(p) => {
                sqlx::query(
                    "INSERT OR IGNORE INTO chat_messages \
                     (account_id, session_id, message_id, direction, sender_id, sender_nick, \
                      item_id, content_type, content, reply_source, sent_at, created_at) \
                     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                )
                .bind(account_id)
                .bind(msg.session_id.as_str())
                .bind(msg.message_id.as_str())
                .bind(direction)
                .bind(msg.sender_id.as_str())
                .bind(msg.sender_nick.as_deref())
                .bind(msg.item_id.as_ref().map(|i| i.as_str()))
                .bind(content_type)
                .bind(content)
                .bind(reply_source)
                .bind(msg.sent_at_ms)
                .bind(now)
                .execute(p)
                .await?
                .rows_affected()
            }
            DbPool::Postgres(p) => {
                sqlx::query(
                    "INSERT INTO chat_messages \
                     (account_id, session_id, message_id, direction, sender_id, sender_nick, \
                      item_id, content_type, content, reply_source, sent_at, created_at) \
                     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12) \
                     ON CONFLICT (account_id, message_id) DO NOTHING",
                )
                .bind(account_id)
                .bind(msg.session_id.as_str())
                .bind(msg.message_id.as_str())
                .bind(direction)
                .bind(msg.sender_id.as_str())
                .bind(msg.sender_nick.as_deref())
                .bind(msg.item_id.as_ref().map(|i| i.as_str()))
                .bind(content_type)
                .bind(content)
                .bind(reply_source)
                .bind(msg.sent_at_ms)
                .bind(now)
                .execute(p)
                .await?
                .rows_affected()
            }
        };

        Ok(affected == 1)
    }

    /// 持久化机器人/人工发送的出站文本消息（供后续多轮 AI 上下文使用）。
    #[allow(clippy::too_many_arguments)]
    pub async fn record_outbound_text(
        &self,
        account_id: i64,
        session_id: &str,
        message_id: &str,
        item_id: Option<&str>,
        text: &str,
        source: ReplySource,
        now: TimestampMs,
    ) -> Result<(), ResponderError> {
        match &self.pool {
            DbPool::Sqlite(p) => {
                sqlx::query(
                    "INSERT OR IGNORE INTO chat_messages \
                     (account_id, session_id, message_id, direction, item_id, content_type, \
                      content, reply_source, sent_at, created_at) \
                     VALUES (?, ?, ?, 'out', ?, 'text', ?, ?, ?, ?)",
                )
                .bind(account_id)
                .bind(session_id)
                .bind(message_id)
                .bind(item_id)
                .bind(text)
                .bind(source.as_str())
                .bind(now)
                .bind(now)
                .execute(p)
                .await?;
            }
            DbPool::Postgres(p) => {
                sqlx::query(
                    "INSERT INTO chat_messages \
                     (account_id, session_id, message_id, direction, item_id, content_type, \
                      content, reply_source, sent_at, created_at) \
                     VALUES ($1, $2, $3, 'out', $4, 'text', $5, $6, $7, $8) \
                     ON CONFLICT (account_id, message_id) DO NOTHING",
                )
                .bind(account_id)
                .bind(session_id)
                .bind(message_id)
                .bind(item_id)
                .bind(text)
                .bind(source.as_str())
                .bind(now)
                .bind(now)
                .execute(p)
                .await?;
            }
        }
        Ok(())
    }

    /// 创建或更新会话状态（保留历史 `manual_takeover_until` / `ai_rounds` 等字段）。
    #[allow(clippy::too_many_arguments)]
    pub async fn upsert_conversation(
        &self,
        account_id: i64,
        session_id: &str,
        buyer_id: Option<&str>,
        buyer_nick: Option<&str>,
        item_id: Option<&str>,
        now: TimestampMs,
    ) -> Result<ConversationState, ResponderError> {
        match &self.pool {
            DbPool::Sqlite(p) => {
                let sql = format!(
                    "INSERT INTO conversations \
                     (account_id, session_id, buyer_id, buyer_nick, item_id, last_message_at, created_at, updated_at) \
                     VALUES (?, ?, ?, ?, ?, ?, ?, ?) \
                     ON CONFLICT(account_id, session_id) DO UPDATE SET \
                      buyer_id = COALESCE(excluded.buyer_id, conversations.buyer_id), \
                      buyer_nick = COALESCE(excluded.buyer_nick, conversations.buyer_nick), \
                      item_id = COALESCE(excluded.item_id, conversations.item_id), \
                      last_message_at = excluded.last_message_at, \
                      updated_at = excluded.updated_at \
                     RETURNING {CONV_COLS}"
                );
                let row = sqlx::query(&sql)
                    .bind(account_id)
                    .bind(session_id)
                    .bind(buyer_id)
                    .bind(buyer_nick)
                    .bind(item_id)
                    .bind(now)
                    .bind(now)
                    .bind(now)
                    .fetch_one(p)
                    .await?;
                decode_conv!(row)
            }
            DbPool::Postgres(p) => {
                let sql = format!(
                    "INSERT INTO conversations \
                     (account_id, session_id, buyer_id, buyer_nick, item_id, last_message_at, created_at, updated_at) \
                     VALUES ($1, $2, $3, $4, $5, $6, $7, $8) \
                     ON CONFLICT(account_id, session_id) DO UPDATE SET \
                      buyer_id = COALESCE(EXCLUDED.buyer_id, conversations.buyer_id), \
                      buyer_nick = COALESCE(EXCLUDED.buyer_nick, conversations.buyer_nick), \
                      item_id = COALESCE(EXCLUDED.item_id, conversations.item_id), \
                      last_message_at = EXCLUDED.last_message_at, \
                      updated_at = EXCLUDED.updated_at \
                     RETURNING {CONV_COLS}"
                );
                let row = sqlx::query(&sql)
                    .bind(account_id)
                    .bind(session_id)
                    .bind(buyer_id)
                    .bind(buyer_nick)
                    .bind(item_id)
                    .bind(now)
                    .bind(now)
                    .bind(now)
                    .fetch_one(p)
                    .await?;
                decode_conv!(row)
            }
        }
    }

    /// 触发人工接管冷却：暂停该会话自动回复与 AI 接管直至 `until_ms`。
    pub async fn set_manual_takeover_until(
        &self,
        account_id: i64,
        session_id: &str,
        until_ms: TimestampMs,
        now: TimestampMs,
    ) -> Result<(), ResponderError> {
        match &self.pool {
            DbPool::Sqlite(p) => {
                sqlx::query(
                    "INSERT INTO conversations \
                     (account_id, session_id, manual_takeover_until, created_at, updated_at) \
                     VALUES (?, ?, ?, ?, ?) \
                     ON CONFLICT(account_id, session_id) DO UPDATE SET \
                      manual_takeover_until = excluded.manual_takeover_until, \
                      updated_at = excluded.updated_at",
                )
                .bind(account_id)
                .bind(session_id)
                .bind(until_ms)
                .bind(now)
                .bind(now)
                .execute(p)
                .await?;
            }
            DbPool::Postgres(p) => {
                sqlx::query(
                    "INSERT INTO conversations \
                     (account_id, session_id, manual_takeover_until, created_at, updated_at) \
                     VALUES ($1, $2, $3, $4, $5) \
                     ON CONFLICT(account_id, session_id) DO UPDATE SET \
                      manual_takeover_until = EXCLUDED.manual_takeover_until, \
                      updated_at = EXCLUDED.updated_at",
                )
                .bind(account_id)
                .bind(session_id)
                .bind(until_ms)
                .bind(now)
                .bind(now)
                .execute(p)
                .await?;
            }
        }
        Ok(())
    }

    /// 后台手动开关单个会话的自动托管。
    pub async fn set_session_auto_reply_disabled(
        &self,
        account_id: i64,
        session_id: &str,
        disabled: bool,
        now: TimestampMs,
    ) -> Result<(), ResponderError> {
        match &self.pool {
            DbPool::Sqlite(p) => {
                sqlx::query(
                    "INSERT INTO conversations \
                     (account_id, session_id, auto_reply_disabled, created_at, updated_at) \
                     VALUES (?, ?, ?, ?, ?) \
                     ON CONFLICT(account_id, session_id) DO UPDATE SET \
                      auto_reply_disabled = excluded.auto_reply_disabled, \
                      updated_at = excluded.updated_at",
                )
                .bind(account_id)
                .bind(session_id)
                .bind(disabled)
                .bind(now)
                .bind(now)
                .execute(p)
                .await?;
            }
            DbPool::Postgres(p) => {
                sqlx::query(
                    "INSERT INTO conversations \
                     (account_id, session_id, auto_reply_disabled, created_at, updated_at) \
                     VALUES ($1, $2, $3, $4, $5) \
                     ON CONFLICT(account_id, session_id) DO UPDATE SET \
                      auto_reply_disabled = EXCLUDED.auto_reply_disabled, \
                      updated_at = EXCLUDED.updated_at",
                )
                .bind(account_id)
                .bind(session_id)
                .bind(disabled)
                .bind(now)
                .bind(now)
                .execute(p)
                .await?;
            }
        }
        Ok(())
    }

    pub async fn increment_ai_rounds(
        &self,
        conv_id: i64,
        now: TimestampMs,
    ) -> Result<(), ResponderError> {
        match &self.pool {
            DbPool::Sqlite(p) => {
                sqlx::query(
                    "UPDATE conversations SET ai_rounds = ai_rounds + 1, updated_at = ? WHERE id = ?",
                )
                .bind(now)
                .bind(conv_id)
                .execute(p)
                .await?;
            }
            DbPool::Postgres(p) => {
                sqlx::query(
                    "UPDATE conversations SET ai_rounds = ai_rounds + 1, updated_at = $1 WHERE id = $2",
                )
                .bind(now)
                .bind(conv_id)
                .execute(p)
                .await?;
            }
        }
        Ok(())
    }

    pub async fn mark_default_reply_sent(
        &self,
        conv_id: i64,
        now: TimestampMs,
    ) -> Result<(), ResponderError> {
        match &self.pool {
            DbPool::Sqlite(p) => {
                sqlx::query(
                    "UPDATE conversations SET last_default_reply_at = ?, updated_at = ? WHERE id = ?",
                )
                .bind(now)
                .bind(now)
                .bind(conv_id)
                .execute(p)
                .await?;
            }
            DbPool::Postgres(p) => {
                sqlx::query(
                    "UPDATE conversations SET last_default_reply_at = $1, updated_at = $2 WHERE id = $3",
                )
                .bind(now)
                .bind(now)
                .bind(conv_id)
                .execute(p)
                .await?;
            }
        }
        Ok(())
    }

    // =========================================================================
    // 回复规则与知识库查询
    // =========================================================================

    pub async fn create_rule(
        &self,
        input: &CreateRuleInput,
        now: TimestampMs,
    ) -> Result<ReplyRule, ResponderError> {
        self.create_rule_with_owner(None, input, now).await
    }

    pub async fn create_rule_with_owner(
        &self,
        owner_user_id: Option<i64>,
        input: &CreateRuleInput,
        now: TimestampMs,
    ) -> Result<ReplyRule, ResponderError> {
        if input.match_type == MatchType::Regex {
            regex::Regex::new(&input.pattern).map_err(|e| ResponderError::InvalidRegex {
                pattern: input.pattern.clone(),
                reason: e.to_string(),
            })?;
        }
        match &self.pool {
            DbPool::Sqlite(p) => {
                let sql = format!(
                    "INSERT INTO reply_rules \
                     (owner_user_id, account_id, item_id, layer, match_type, pattern, reply_content, \
                      reply_image_url, priority, enabled, created_at, updated_at) \
                     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) RETURNING {RULE_COLS}"
                );
                let row = sqlx::query(&sql)
                    .bind(owner_user_id)
                    .bind(input.account_id)
                    .bind(input.item_id.as_deref())
                    .bind(input.layer.as_str())
                    .bind(input.match_type.as_str())
                    .bind(&input.pattern)
                    .bind(&input.reply_content)
                    .bind(input.reply_image_url.as_deref())
                    .bind(input.priority)
                    .bind(input.enabled)
                    .bind(now)
                    .bind(now)
                    .fetch_one(p)
                    .await?;
                decode_rule!(row)
            }
            DbPool::Postgres(p) => {
                let sql = format!(
                    "INSERT INTO reply_rules \
                     (owner_user_id, account_id, item_id, layer, match_type, pattern, reply_content, \
                      reply_image_url, priority, enabled, created_at, updated_at) \
                     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12) RETURNING {RULE_COLS}"
                );
                let row = sqlx::query(&sql)
                    .bind(owner_user_id)
                    .bind(input.account_id)
                    .bind(input.item_id.as_deref())
                    .bind(input.layer.as_str())
                    .bind(input.match_type.as_str())
                    .bind(&input.pattern)
                    .bind(&input.reply_content)
                    .bind(input.reply_image_url.as_deref())
                    .bind(input.priority)
                    .bind(input.enabled)
                    .bind(now)
                    .bind(now)
                    .fetch_one(p)
                    .await?;
                decode_rule!(row)
            }
        }
    }

    /// 加载适用于 `(account_id, item_id)` 的全部启用规则（多租户严格隔离：全局规则仅作用于同归属用户的账号）。
    pub async fn list_applicable_rules(
        &self,
        account_id: i64,
        item_id: Option<&str>,
    ) -> Result<Vec<ReplyRule>, ResponderError> {
        let mut rules: Vec<ReplyRule> = match &self.pool {
            DbPool::Sqlite(p) => {
                let sql = format!(
                    "SELECT {RULE_COLS} FROM reply_rules \
                     WHERE enabled = TRUE \
                       AND ( \
                         account_id = ? \
                         OR (account_id IS NULL AND ( \
                           owner_user_id IS NULL \
                           OR owner_user_id = (SELECT owner_user_id FROM accounts WHERE id = ?) \
                         )) \
                       ) \
                       AND (item_id IS NULL OR item_id = ?) \
                     ORDER BY priority ASC, id ASC"
                );
                let rows = sqlx::query(&sql)
                    .bind(account_id)
                    .bind(account_id)
                    .bind(item_id.unwrap_or(""))
                    .fetch_all(p)
                    .await?;
                rows.into_iter()
                    .map(|r| decode_rule!(r))
                    .collect::<Result<Vec<_>, _>>()?
            }
            DbPool::Postgres(p) => {
                let sql = format!(
                    "SELECT {RULE_COLS} FROM reply_rules \
                     WHERE enabled = TRUE \
                       AND ( \
                         account_id = $1 \
                         OR (account_id IS NULL AND ( \
                           owner_user_id IS NULL \
                           OR owner_user_id = (SELECT owner_user_id FROM accounts WHERE id = $1) \
                         )) \
                       ) \
                       AND (item_id IS NULL OR item_id = $2) \
                     ORDER BY priority ASC, id ASC"
                );
                let rows = sqlx::query(&sql)
                    .bind(account_id)
                    .bind(item_id.unwrap_or(""))
                    .fetch_all(p)
                    .await?;
                rows.into_iter()
                    .map(|r| decode_rule!(r))
                    .collect::<Result<Vec<_>, _>>()?
            }
        };

        // 如果没有 item_id，过滤掉绑定了具体 item_id 的规则（避免空串误命中）
        if item_id.is_none() {
            rules.retain(|r| r.item_id.is_none());
        }
        Ok(rules)
    }

    pub async fn increment_rule_hit(&self, rule_id: i64) -> Result<(), ResponderError> {
        match &self.pool {
            DbPool::Sqlite(p) => {
                sqlx::query("UPDATE reply_rules SET hit_count = hit_count + 1 WHERE id = ?")
                    .bind(rule_id)
                    .execute(p)
                    .await?;
            }
            DbPool::Postgres(p) => {
                sqlx::query("UPDATE reply_rules SET hit_count = hit_count + 1 WHERE id = $1")
                    .bind(rule_id)
                    .execute(p)
                    .await?;
            }
        }
        Ok(())
    }

    pub async fn list_knowledge_snippets(
        &self,
        account_id: i64,
        item_id: Option<&str>,
    ) -> Result<Vec<KnowledgeSnippet>, ResponderError> {
        let mut snippets: Vec<KnowledgeSnippet> = match &self.pool {
            DbPool::Sqlite(p) => {
                let rows = sqlx::query(
                    "SELECT id, account_id, item_id, title, content, keywords, enabled \
                     FROM knowledge_snippets \
                     WHERE enabled = TRUE \
                       AND ( \
                         account_id = ? \
                         OR (account_id IS NULL AND ( \
                           owner_user_id IS NULL \
                           OR owner_user_id = (SELECT owner_user_id FROM accounts WHERE id = ?) \
                         )) \
                       ) \
                       AND (item_id IS NULL OR item_id = ?)",
                )
                .bind(account_id)
                .bind(account_id)
                .bind(item_id.unwrap_or(""))
                .fetch_all(p)
                .await?;
                rows.into_iter()
                    .map(|r| {
                        Ok::<KnowledgeSnippet, ResponderError>(KnowledgeSnippet {
                            id: r.try_get("id")?,
                            account_id: r.try_get("account_id")?,
                            item_id: r.try_get("item_id")?,
                            title: r.try_get("title")?,
                            content: r.try_get("content")?,
                            keywords: r.try_get("keywords")?,
                            enabled: r.try_get("enabled")?,
                        })
                    })
                    .collect::<Result<Vec<_>, _>>()?
            }
            DbPool::Postgres(p) => {
                let rows = sqlx::query(
                    "SELECT id, account_id, item_id, title, content, keywords, enabled \
                     FROM knowledge_snippets \
                     WHERE enabled = TRUE \
                       AND ( \
                         account_id = $1 \
                         OR (account_id IS NULL AND ( \
                           owner_user_id IS NULL \
                           OR owner_user_id = (SELECT owner_user_id FROM accounts WHERE id = $1) \
                         )) \
                       ) \
                       AND (item_id IS NULL OR item_id = $2)",
                )
                .bind(account_id)
                .bind(item_id.unwrap_or(""))
                .fetch_all(p)
                .await?;
                rows.into_iter()
                    .map(|r| {
                        Ok::<KnowledgeSnippet, ResponderError>(KnowledgeSnippet {
                            id: r.try_get("id")?,
                            account_id: r.try_get("account_id")?,
                            item_id: r.try_get("item_id")?,
                            title: r.try_get("title")?,
                            content: r.try_get("content")?,
                            keywords: r.try_get("keywords")?,
                            enabled: r.try_get("enabled")?,
                        })
                    })
                    .collect::<Result<Vec<_>, _>>()?
            }
        };
        if item_id.is_none() {
            snippets.retain(|s| s.item_id.is_none());
        }
        Ok(snippets)
    }

    pub async fn get_item_context(
        &self,
        account_id: i64,
        item_id: &str,
    ) -> Result<Option<ItemReplyContext>, ResponderError> {
        match &self.pool {
            DbPool::Sqlite(p) => {
                let row = sqlx::query(
                    "SELECT title, description, knowledge, ai_enabled, auto_reply_enabled \
                     FROM items WHERE account_id = ? AND item_id = ?",
                )
                .bind(account_id)
                .bind(item_id)
                .fetch_optional(p)
                .await?;
                row.map(|r| {
                    Ok(ItemReplyContext {
                        title: r.try_get("title")?,
                        description: r.try_get("description")?,
                        knowledge: r.try_get("knowledge")?,
                        ai_enabled: r.try_get("ai_enabled")?,
                        auto_reply_enabled: r.try_get("auto_reply_enabled")?,
                    })
                })
                .transpose()
            }
            DbPool::Postgres(p) => {
                let row = sqlx::query(
                    "SELECT title, description, knowledge, ai_enabled, auto_reply_enabled \
                     FROM items WHERE account_id = $1 AND item_id = $2",
                )
                .bind(account_id)
                .bind(item_id)
                .fetch_optional(p)
                .await?;
                row.map(|r| {
                    Ok(ItemReplyContext {
                        title: r.try_get("title")?,
                        description: r.try_get("description")?,
                        knowledge: r.try_get("knowledge")?,
                        ai_enabled: r.try_get("ai_enabled")?,
                        auto_reply_enabled: r.try_get("auto_reply_enabled")?,
                    })
                })
                .transpose()
            }
        }
    }

    /// 读取该买家在当前账号下的最近一条订单，用于动态变量 `{sku_name}` / `{order_status}` 与 AI 上下文。
    pub async fn get_latest_buyer_order(
        &self,
        account_id: i64,
        buyer_id: &str,
    ) -> Result<Option<BuyerOrderSnapshot>, ResponderError> {
        match &self.pool {
            DbPool::Sqlite(p) => {
                let row = sqlx::query(
                    "SELECT order_id, sku_name, status FROM delivery_records \
                     WHERE account_id = ? AND buyer_id = ? \
                     ORDER BY created_at DESC LIMIT 1",
                )
                .bind(account_id)
                .bind(buyer_id)
                .fetch_optional(p)
                .await?;
                row.map(|r| {
                    Ok(BuyerOrderSnapshot {
                        order_id: r.try_get("order_id")?,
                        sku_name: r.try_get("sku_name")?,
                        status: r.try_get("status")?,
                    })
                })
                .transpose()
            }
            DbPool::Postgres(p) => {
                let row = sqlx::query(
                    "SELECT order_id, sku_name, status FROM delivery_records \
                     WHERE account_id = $1 AND buyer_id = $2 \
                     ORDER BY created_at DESC LIMIT 1",
                )
                .bind(account_id)
                .bind(buyer_id)
                .fetch_optional(p)
                .await?;
                row.map(|r| {
                    Ok(BuyerOrderSnapshot {
                        order_id: r.try_get("order_id")?,
                        sku_name: r.try_get("sku_name")?,
                        status: r.try_get("status")?,
                    })
                })
                .transpose()
            }
        }
    }

    /// 加载最近 `limit` 条会话文本消息，按时间正序返回供 LLM 多轮上下文使用。
    pub async fn list_recent_history(
        &self,
        account_id: i64,
        session_id: &str,
        limit: usize,
    ) -> Result<Vec<ChatHistoryEntry>, ResponderError> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let lim = limit as i64;
        let mut entries: Vec<ChatHistoryEntry> = match &self.pool {
            DbPool::Sqlite(p) => {
                let rows = sqlx::query(
                    "SELECT direction, content FROM chat_messages \
                     WHERE account_id = ? AND session_id = ? AND content_type = 'text' \
                     ORDER BY sent_at DESC, id DESC LIMIT ?",
                )
                .bind(account_id)
                .bind(session_id)
                .bind(lim)
                .fetch_all(p)
                .await?;
                rows.into_iter()
                    .map(|r| {
                        Ok::<_, ResponderError>(ChatHistoryEntry {
                            direction: r.try_get("direction")?,
                            content: r.try_get("content")?,
                        })
                    })
                    .collect::<Result<Vec<_>, _>>()?
            }
            DbPool::Postgres(p) => {
                let rows = sqlx::query(
                    "SELECT direction, content FROM chat_messages \
                     WHERE account_id = $1 AND session_id = $2 AND content_type = 'text' \
                     ORDER BY sent_at DESC, id DESC LIMIT $3",
                )
                .bind(account_id)
                .bind(session_id)
                .bind(lim)
                .fetch_all(p)
                .await?;
                rows.into_iter()
                    .map(|r| {
                        Ok::<_, ResponderError>(ChatHistoryEntry {
                            direction: r.try_get("direction")?,
                            content: r.try_get("content")?,
                        })
                    })
                    .collect::<Result<Vec<_>, _>>()?
            }
        };
        entries.reverse();
        Ok(entries)
    }
}
