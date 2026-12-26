-- 주인장 작품 갤러리(첫 화면 '작품 갤러리 → 주인장 작품') 테이블.
-- worker.js가 처음 사용할 때 CREATE TABLE IF NOT EXISTS로 같은 테이블을 자동으로 만들므로
-- 이 파일은 따로 실행하지 않아도 동작합니다. 미리 만들어 두고 싶을 때 한 번 실행하세요.
--   npx wrangler d1 execute joang-orders --remote --file=owner-works-schema.sql
CREATE TABLE IF NOT EXISTS owner_works (
  id TEXT PRIMARY KEY NOT NULL,
  title TEXT NOT NULL,
  product_url TEXT NOT NULL DEFAULT '',
  image TEXT NOT NULL,
  sort_order INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL,
  photo BLOB
);
