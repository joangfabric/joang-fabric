-- Apply once after inquiries-schema.sql and product-ids-migration.sql.
ALTER TABLE inquiries ADD COLUMN product_id TEXT;
ALTER TABLE inquiries ADD COLUMN product_name TEXT;

CREATE TABLE product_reviews (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  product_id TEXT NOT NULL REFERENCES products(product_key),
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  message TEXT NOT NULL CHECK (length(message) BETWEEN 1 AND 1000),
  created_at TEXT NOT NULL,
  hidden INTEGER NOT NULL DEFAULT 0 CHECK (hidden IN (0, 1)),
  UNIQUE (product_id, user_id)
);
CREATE INDEX product_reviews_public ON product_reviews(product_id, id DESC) WHERE hidden = 0;
