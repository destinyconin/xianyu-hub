-- =====================================================================
-- 0006: 为 card_keys 增加 (group_id, status) 联合覆盖索引，消除批量库存统计全表扫描
-- =====================================================================

CREATE INDEX IF NOT EXISTS ix_card_keys_group_status ON card_keys (group_id, status);
