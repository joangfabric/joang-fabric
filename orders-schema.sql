CREATE TABLE IF NOT EXISTS orders (
  id TEXT PRIMARY KEY,
  created_at TEXT NOT NULL,
  body TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT '입금 대기'
    CHECK (status IN ('입금 대기', '입금 확인', '발송완료', '취소'))
);
CREATE INDEX IF NOT EXISTS orders_created_at ON orders (created_at DESC);
