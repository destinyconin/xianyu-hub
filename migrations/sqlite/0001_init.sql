-- =====================================================================
-- xianyu-hub 初始化表结构（SQLite 方言）
-- 约定：
--   * 所有时间字段为 BIGINT Unix 毫秒（UTC），便于跨 SQLite/PostgreSQL 一致处理；
--   * *_enc 字段为应用层 AES-256-GCM 密文（版本头 + key_id + nonce + ciphertext+tag）；
--   * 布尔字段统一使用 BOOLEAN（SQLite 以 0/1 存储）；
--   * 状态字段为 TEXT，取值由 domain crate 中的强类型枚举约束。
-- 与 migrations/postgres/0001_init.sql 保持字段一一对应。
-- =====================================================================

-- ---------------------------------------------------------------------
-- 闲鱼账号
-- ---------------------------------------------------------------------
CREATE TABLE accounts (
    id                      INTEGER PRIMARY KEY AUTOINCREMENT,
    name                    TEXT    NOT NULL,                 -- 后台备注名（租户内唯一，见 0002）
    xianyu_user_id          TEXT    UNIQUE,                   -- 平台用户 ID（登录后回填）
    nick                    TEXT,
    protocol_kind           TEXT    NOT NULL DEFAULT 'web',   -- web | mock
    cookie_enc              BLOB,                             -- 加密 Cookie
    cookie_updated_at       BIGINT,
    proxy_kind              TEXT    NOT NULL DEFAULT 'direct',-- direct | http | socks5
    proxy_url_enc           BLOB,                             -- 加密代理 URL（含账号密码）
    status                  TEXT    NOT NULL DEFAULT 'offline',
    status_reason           TEXT,
    enabled                 BOOLEAN NOT NULL DEFAULT TRUE,    -- 启动时是否自动拉起 Actor
    auto_reply_enabled      BOOLEAN NOT NULL DEFAULT TRUE,
    auto_delivery_enabled   BOOLEAN NOT NULL DEFAULT TRUE,
    ai_enabled              BOOLEAN NOT NULL DEFAULT FALSE,
    reply_delay_min_ms      BIGINT  NOT NULL DEFAULT 2000,
    reply_delay_max_ms      BIGINT  NOT NULL DEFAULT 6000,
    delivery_delay_min_ms   BIGINT  NOT NULL DEFAULT 1000,
    delivery_delay_max_ms   BIGINT  NOT NULL DEFAULT 3000,
    rate_limit_per_min      BIGINT  NOT NULL DEFAULT 20,      -- 单账号出站消息令牌桶
    manual_takeover_minutes BIGINT  NOT NULL DEFAULT 30,
    settings_json           TEXT    NOT NULL DEFAULT '{}',    -- 扩展配置（UA、设备指纹等）
    last_online_at          BIGINT,
    last_error_at           BIGINT,
    created_at              BIGINT  NOT NULL,
    updated_at              BIGINT  NOT NULL
);

-- ---------------------------------------------------------------------
-- 商品（含 RAG 专属知识、发货确认配置）
-- ---------------------------------------------------------------------
CREATE TABLE items (
    id                      INTEGER PRIMARY KEY AUTOINCREMENT,
    account_id              BIGINT  NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    item_id                 TEXT    NOT NULL,                 -- 平台商品 ID
    title                   TEXT    NOT NULL DEFAULT '',
    price_cents             BIGINT,
    description             TEXT,
    knowledge               TEXT,                             -- 商品专属知识（AI System Prompt）
    status                  TEXT    NOT NULL DEFAULT 'on_sale',
    ai_enabled              BOOLEAN,                          -- NULL = 继承账号设置
    auto_reply_enabled      BOOLEAN NOT NULL DEFAULT TRUE,
    auto_delivery_enabled   BOOLEAN NOT NULL DEFAULT TRUE,
    require_confirmation    BOOLEAN NOT NULL DEFAULT FALSE,   -- 发货确认语句防刷
    confirmation_prompt     TEXT,                             -- 例：请回复【确认收货】获取卡密
    confirmation_keywords   TEXT    NOT NULL DEFAULT '[]',    -- JSON 数组
    auto_polish             BOOLEAN NOT NULL DEFAULT FALSE,
    last_polished_at        BIGINT,
    created_at              BIGINT  NOT NULL,
    updated_at              BIGINT  NOT NULL,
    UNIQUE (account_id, item_id)
);

-- ---------------------------------------------------------------------
-- 卡密分组（库存池）
-- ---------------------------------------------------------------------
CREATE TABLE card_groups (
    id                      INTEGER PRIMARY KEY AUTOINCREMENT,
    name                    TEXT    NOT NULL,
    description             TEXT,
    low_stock_threshold     BIGINT  NOT NULL DEFAULT 5,
    last_low_stock_alert_at BIGINT,
    created_at              BIGINT  NOT NULL,
    updated_at              BIGINT  NOT NULL
);

-- ---------------------------------------------------------------------
-- 商品 + SKU -> 发货源 映射
-- sku_key = '' 表示该商品所有规格的兜底绑定
-- ---------------------------------------------------------------------
CREATE TABLE delivery_bindings (
    id                      INTEGER PRIMARY KEY AUTOINCREMENT,
    account_id              BIGINT  NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    item_id                 TEXT    NOT NULL,
    sku_key                 TEXT    NOT NULL DEFAULT '',
    source_type             TEXT    NOT NULL,                 -- card_pool | fixed | external_api
    card_group_id           BIGINT  REFERENCES card_groups(id) ON DELETE RESTRICT,
    keys_per_unit           BIGINT  NOT NULL DEFAULT 1,       -- 一单多码：扣减 quantity * keys_per_unit
    fixed_content_enc       BLOB,                             -- 固定内容（网盘链接/教程）
    fixed_image_url         TEXT,
    external_api_url        TEXT,
    external_api_secret_enc BLOB,                             -- 外部取卡签名密钥
    external_timeout_ms     BIGINT  NOT NULL DEFAULT 8000,
    message_template        TEXT    NOT NULL DEFAULT '{card_keys}', -- 支持 {card_keys} {buyer_nick} {item_title} {sku_name} {order_id}
    enabled                 BOOLEAN NOT NULL DEFAULT TRUE,
    created_at              BIGINT  NOT NULL,
    updated_at              BIGINT  NOT NULL,
    UNIQUE (account_id, item_id, sku_key)
);

-- ---------------------------------------------------------------------
-- 发货流水 = 订单发货状态机（order_id 全局唯一，防重发第一道闸）
-- ---------------------------------------------------------------------
CREATE TABLE delivery_records (
    id                      INTEGER PRIMARY KEY AUTOINCREMENT,
    account_id              BIGINT  NOT NULL REFERENCES accounts(id) ON DELETE RESTRICT,
    order_id                TEXT    NOT NULL,
    item_id                 TEXT,
    sku_name                TEXT,
    quantity                BIGINT  NOT NULL DEFAULT 1,
    buyer_id                TEXT,
    buyer_nick              TEXT,
    session_id              TEXT,                             -- 发送卡密的会话
    binding_id              BIGINT  REFERENCES delivery_bindings(id) ON DELETE SET NULL,
    source_type             TEXT,
    status                  TEXT    NOT NULL,
    key_count               BIGINT  NOT NULL DEFAULT 0,       -- 已绑定卡密条数
    delivered_content_enc   BLOB,                             -- 固定内容/外部 API 结果快照（重试只重发快照）
    retry_count             BIGINT  NOT NULL DEFAULT 0,
    max_retries             BIGINT  NOT NULL DEFAULT 5,
    next_retry_at           BIGINT,
    last_error              TEXT,
    confirmation_requested_at BIGINT,
    keys_allocated_at       BIGINT,
    message_sent_at         BIGINT,
    shipment_confirmed_at   BIGINT,
    completed_at            BIGINT,
    lock_owner              TEXT,                             -- 处理租约（多实例/补偿任务互斥）
    lock_expires_at         BIGINT,
    version                 BIGINT  NOT NULL DEFAULT 0,       -- 乐观锁 CAS
    created_at              BIGINT  NOT NULL,
    updated_at              BIGINT  NOT NULL
);
CREATE UNIQUE INDEX ux_delivery_records_order ON delivery_records (order_id);
CREATE INDEX ix_delivery_records_status_retry ON delivery_records (status, next_retry_at);
CREATE INDEX ix_delivery_records_buyer ON delivery_records (account_id, buyer_id, status);
CREATE INDEX ix_delivery_records_created ON delivery_records (created_at);

-- ---------------------------------------------------------------------
-- 卡密
-- secret_hash = HMAC-SHA256(blind_key, secret) 盲索引，用于密文场景下的导入去重
-- ---------------------------------------------------------------------
CREATE TABLE card_keys (
    id                      INTEGER PRIMARY KEY AUTOINCREMENT,
    group_id                BIGINT  NOT NULL REFERENCES card_groups(id) ON DELETE RESTRICT,
    secret_enc              BLOB    NOT NULL,
    secret_hash             TEXT    NOT NULL,
    status                  TEXT    NOT NULL DEFAULT 'available', -- available | allocated | delivered | voided
    bound_order_id          TEXT,
    delivery_record_id      BIGINT  REFERENCES delivery_records(id) ON DELETE RESTRICT,
    import_batch            TEXT,
    allocated_at            BIGINT,
    delivered_at            BIGINT,
    created_at              BIGINT  NOT NULL,
    updated_at              BIGINT  NOT NULL,
    UNIQUE (group_id, secret_hash)
);
-- 分配热点：只索引可用卡密（部分索引）
CREATE INDEX ix_card_keys_available ON card_keys (group_id, id) WHERE status = 'available';
CREATE INDEX ix_card_keys_order ON card_keys (bound_order_id);
CREATE INDEX ix_card_keys_record ON card_keys (delivery_record_id);

-- ---------------------------------------------------------------------
-- 发货动作审计（每次发消息/确认发货/外部取卡尝试）
-- ---------------------------------------------------------------------
CREATE TABLE delivery_attempts (
    id                      INTEGER PRIMARY KEY AUTOINCREMENT,
    delivery_record_id      BIGINT  NOT NULL REFERENCES delivery_records(id) ON DELETE CASCADE,
    attempt_no              BIGINT  NOT NULL,
    action                  TEXT    NOT NULL,                 -- allocate | external_fetch | send_message | confirm_shipment
    success                 BOOLEAN NOT NULL,
    error                   TEXT,
    created_at              BIGINT  NOT NULL
);
CREATE INDEX ix_delivery_attempts_record ON delivery_attempts (delivery_record_id);

-- ---------------------------------------------------------------------
-- 自动回复规则
-- account_id NULL = 所有账号；item_id NULL = 全局规则
-- ---------------------------------------------------------------------
CREATE TABLE reply_rules (
    id                      INTEGER PRIMARY KEY AUTOINCREMENT,
    account_id              BIGINT  REFERENCES accounts(id) ON DELETE CASCADE,
    item_id                 TEXT,
    layer                   TEXT    NOT NULL,                 -- item_exclusive | keyword
    match_type              TEXT    NOT NULL,                 -- exact | contains | regex
    pattern                 TEXT    NOT NULL,
    reply_content           TEXT    NOT NULL,
    reply_image_url         TEXT,
    priority                BIGINT  NOT NULL DEFAULT 100,     -- 数值越小越优先
    enabled                 BOOLEAN NOT NULL DEFAULT TRUE,
    hit_count               BIGINT  NOT NULL DEFAULT 0,
    created_at              BIGINT  NOT NULL,
    updated_at              BIGINT  NOT NULL
);
CREATE INDEX ix_reply_rules_lookup ON reply_rules (account_id, item_id, enabled, priority);

-- ---------------------------------------------------------------------
-- 轻量 RAG 知识片段
-- ---------------------------------------------------------------------
CREATE TABLE knowledge_snippets (
    id                      INTEGER PRIMARY KEY AUTOINCREMENT,
    account_id              BIGINT  REFERENCES accounts(id) ON DELETE CASCADE,
    item_id                 TEXT,
    title                   TEXT    NOT NULL,
    content                 TEXT    NOT NULL,
    keywords                TEXT    NOT NULL DEFAULT '',      -- 逗号分隔，用于关键词召回
    enabled                 BOOLEAN NOT NULL DEFAULT TRUE,
    created_at              BIGINT  NOT NULL,
    updated_at              BIGINT  NOT NULL
);
CREATE INDEX ix_knowledge_lookup ON knowledge_snippets (account_id, item_id, enabled);

-- ---------------------------------------------------------------------
-- 会话状态（人工接管冷却、AI 轮次、兜底回复冷却）
-- ---------------------------------------------------------------------
CREATE TABLE conversations (
    id                      INTEGER PRIMARY KEY AUTOINCREMENT,
    account_id              BIGINT  NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    session_id              TEXT    NOT NULL,
    buyer_id                TEXT,
    buyer_nick              TEXT,
    item_id                 TEXT,
    manual_takeover_until   BIGINT,
    auto_reply_disabled     BOOLEAN NOT NULL DEFAULT FALSE,   -- 后台手动关闭托管
    ai_rounds               BIGINT  NOT NULL DEFAULT 0,
    last_default_reply_at   BIGINT,
    last_message_at         BIGINT,
    created_at              BIGINT  NOT NULL,
    updated_at              BIGINT  NOT NULL,
    UNIQUE (account_id, session_id)
);

-- ---------------------------------------------------------------------
-- 聊天记录（message_id 去重 WS 重复推送；发货消息只存脱敏摘要）
-- ---------------------------------------------------------------------
CREATE TABLE chat_messages (
    id                      INTEGER PRIMARY KEY AUTOINCREMENT,
    account_id              BIGINT  NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    session_id              TEXT    NOT NULL,
    message_id              TEXT    NOT NULL,
    direction               TEXT    NOT NULL,                 -- in | out
    sender_id               TEXT,
    sender_nick             TEXT,
    item_id                 TEXT,
    content_type            TEXT    NOT NULL DEFAULT 'text',  -- text | image | system
    content                 TEXT    NOT NULL,
    reply_source            TEXT,                             -- rule | ai | default | delivery | manual | system
    sent_at                 BIGINT  NOT NULL,
    created_at              BIGINT  NOT NULL,
    UNIQUE (account_id, message_id)
);
CREATE INDEX ix_chat_messages_session ON chat_messages (account_id, session_id, sent_at);

-- ---------------------------------------------------------------------
-- 告警日志
-- ---------------------------------------------------------------------
CREATE TABLE alert_logs (
    id                      INTEGER PRIMARY KEY AUTOINCREMENT,
    account_id              BIGINT  REFERENCES accounts(id) ON DELETE SET NULL,
    level                   TEXT    NOT NULL,                 -- info | warning | critical
    category                TEXT    NOT NULL,                 -- risk | low_stock | delivery_failed | manual_intervention | session | system
    title                   TEXT    NOT NULL,
    content                 TEXT    NOT NULL,
    dedup_key               TEXT,                             -- 告警去重/抑制键
    channels                TEXT    NOT NULL DEFAULT '',      -- 实际推送渠道
    sent_ok                 BOOLEAN NOT NULL DEFAULT FALSE,
    error                   TEXT,
    acknowledged            BOOLEAN NOT NULL DEFAULT FALSE,
    created_at              BIGINT  NOT NULL
);
CREATE INDEX ix_alert_logs_created ON alert_logs (created_at);
CREATE INDEX ix_alert_logs_dedup ON alert_logs (dedup_key, created_at);

-- ---------------------------------------------------------------------
-- 系统级 KV 配置（LLM api_key 等敏感项加密存于 value_enc）
-- ---------------------------------------------------------------------
CREATE TABLE system_settings (
    key                     TEXT    PRIMARY KEY,
    value                   TEXT,
    value_enc               BLOB,
    updated_at              BIGINT  NOT NULL
);
