-- Apply before deploying the Worker and storefront together.
CREATE TABLE IF NOT EXISTS member_favorites (
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  product_id TEXT NOT NULL REFERENCES products(product_key) ON DELETE CASCADE,
  created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
  PRIMARY KEY (user_id, product_id)
) WITHOUT ROWID;

CREATE INDEX IF NOT EXISTS member_favorites_by_product ON member_favorites (product_id);
