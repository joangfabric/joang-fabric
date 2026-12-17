-- 운영 D1에 한 번 적용합니다. 기존 users-schema.sql 적용이 선행되어야 합니다.
ALTER TABLE orders ADD COLUMN tracking_number TEXT;
CREATE INDEX IF NOT EXISTS orders_by_user_date ON orders (user_id, created_at DESC, id DESC);
