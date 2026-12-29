-- =====================================================================
-- 0004: 自动好评（买家评论后延迟自动好评 + 自定义文案）与自动求小红花
-- =====================================================================

ALTER TABLE accounts ADD COLUMN auto_rate_enabled BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE accounts ADD COLUMN auto_rate_delay_secs BIGINT NOT NULL DEFAULT 10;
ALTER TABLE accounts ADD COLUMN auto_rate_content TEXT NOT NULL DEFAULT '感谢您的认可与支持，交易非常愉快，欢迎下次再来~';
ALTER TABLE accounts ADD COLUMN auto_red_flower_enabled BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE accounts ADD COLUMN auto_red_flower_delay_secs BIGINT NOT NULL DEFAULT 5;
ALTER TABLE accounts ADD COLUMN auto_red_flower_trigger TEXT NOT NULL DEFAULT 'after_delivery';

ALTER TABLE delivery_records ADD COLUMN buyer_rated_at BIGINT;
ALTER TABLE delivery_records ADD COLUMN seller_rated_at BIGINT;
ALTER TABLE delivery_records ADD COLUMN red_flower_sent_at BIGINT;

-- 订单售后自动化动作幂等审计表（支持自动好评与自动求小红花，同时覆盖历史/非自动发卡订单）
CREATE TABLE order_post_actions (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    account_id      BIGINT  NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    order_id        TEXT    NOT NULL,
    action          TEXT    NOT NULL,                 -- auto_rate | red_flower
    status          TEXT    NOT NULL DEFAULT 'pending', -- pending | completed | failed | skipped
    detail          TEXT,
    last_error      TEXT,
    attempts        BIGINT  NOT NULL DEFAULT 0,
    scheduled_at    BIGINT,
    completed_at    BIGINT,
    created_at      BIGINT  NOT NULL,
    updated_at      BIGINT  NOT NULL,
    UNIQUE (account_id, order_id, action)
);
CREATE INDEX ix_order_post_actions_lookup ON order_post_actions (account_id, action, status);
