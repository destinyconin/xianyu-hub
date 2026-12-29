-- =====================================================================
-- 0005: 解除 card_keys(group_id, secret_hash) 唯一约束以支持重复导入模式
-- 普通模式仍在应用层按 secret_hash 盲索引去重；开启重复开关时可批量写入相同卡密
-- =====================================================================

CREATE TABLE card_keys_new (
    id                      INTEGER PRIMARY KEY AUTOINCREMENT,
    group_id                BIGINT  NOT NULL REFERENCES card_groups(id) ON DELETE RESTRICT,
    secret_enc              BLOB    NOT NULL,
    secret_hash             TEXT    NOT NULL,
    status                  TEXT    NOT NULL DEFAULT 'available',
    bound_order_id          TEXT,
    delivery_record_id      BIGINT  REFERENCES delivery_records(id) ON DELETE RESTRICT,
    import_batch            TEXT,
    allocated_at            BIGINT,
    delivered_at            BIGINT,
    created_at              BIGINT  NOT NULL,
    updated_at              BIGINT  NOT NULL
);

INSERT INTO card_keys_new (
    id, group_id, secret_enc, secret_hash, status, bound_order_id,
    delivery_record_id, import_batch, allocated_at, delivered_at, created_at, updated_at
)
SELECT
    id, group_id, secret_enc, secret_hash, status, bound_order_id,
    delivery_record_id, import_batch, allocated_at, delivered_at, created_at, updated_at
FROM card_keys;

DROP TABLE card_keys;
ALTER TABLE card_keys_new RENAME TO card_keys;

CREATE INDEX ix_card_keys_available ON card_keys (group_id, id) WHERE status = 'available';
CREATE INDEX ix_card_keys_order ON card_keys (bound_order_id);
CREATE INDEX ix_card_keys_record ON card_keys (delivery_record_id);
CREATE INDEX ix_card_keys_group_hash ON card_keys (group_id, secret_hash);
