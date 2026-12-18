CREATE TABLE IF NOT EXISTS shop_daily_visitors (
  day TEXT NOT NULL,
  browser_id TEXT NOT NULL,
  visits INTEGER NOT NULL DEFAULT 1,
  last_visit INTEGER NOT NULL,
  PRIMARY KEY (day, browser_id)
);
CREATE INDEX IF NOT EXISTS users_created_at ON users (created_at);
