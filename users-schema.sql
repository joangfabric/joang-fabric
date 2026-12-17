-- 조앙원단 자사몰 회원(손님) 계정 — D1 joang-orders(821f8d7c-f12a-4acb-9a27-130f4e2b5a5e)
-- 적용: Cloudflare D1 /query API로 아래 문장을 하나씩 실행한다(두 번 실행해도 안전하도록 IF NOT EXISTS).
-- 비밀번호는 worker.js가 PBKDF2-SHA256(랜덤 salt)으로 해시해 저장한다. 평문은 저장하지 않는다.

CREATE TABLE IF NOT EXISTS users (
  id TEXT PRIMARY KEY,
  phone TEXT UNIQUE NOT NULL,
  name TEXT NOT NULL,
  password_hash TEXT NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE UNIQUE INDEX IF NOT EXISTS users_phone ON users (phone);

-- 기존 주문 행은 user_id가 NULL로 남고 그대로 동작한다.
ALTER TABLE orders ADD COLUMN user_id TEXT;

CREATE INDEX IF NOT EXISTS orders_user_id ON orders (user_id);
