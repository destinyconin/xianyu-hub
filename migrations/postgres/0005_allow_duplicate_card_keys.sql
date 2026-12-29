-- =====================================================================
-- 0005: 解除 card_keys(group_id, secret_hash) 唯一约束以支持重复导入模式
-- =====================================================================

ALTER TABLE card_keys DROP CONSTRAINT IF EXISTS card_keys_group_id_secret_hash_key;
CREATE INDEX IF NOT EXISTS ix_card_keys_group_hash ON card_keys (group_id, secret_hash);
