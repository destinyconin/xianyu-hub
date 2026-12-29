-- 为商品表增加主图、库存、SKU 明细与详情缓存（增量扩展，兼容已有数据库）
ALTER TABLE items ADD COLUMN image_url TEXT;
ALTER TABLE items ADD COLUMN quantity BIGINT;
ALTER TABLE items ADD COLUMN skus_json TEXT NOT NULL DEFAULT '[]';
ALTER TABLE items ADD COLUMN detail_json TEXT;
