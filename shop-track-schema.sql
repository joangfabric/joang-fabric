CREATE TABLE IF NOT EXISTS shop_daily_referrers (
  day TEXT NOT NULL,
  source TEXT NOT NULL,
  visits INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (day, source)
);
CREATE TABLE IF NOT EXISTS shop_daily_product_views (
  day TEXT NOT NULL,
  product_id TEXT NOT NULL,
  views INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (day, product_id)
);
CREATE TABLE IF NOT EXISTS shop_daily_dwell (
  day TEXT NOT NULL PRIMARY KEY,
  sessions INTEGER NOT NULL DEFAULT 0,
  total_seconds INTEGER NOT NULL DEFAULT 0
);
