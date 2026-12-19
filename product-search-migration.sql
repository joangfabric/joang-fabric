-- Apply once before deploying product search pages.
ALTER TABLE products ADD COLUMN updated_at TEXT;

-- This migration first publishes the server-rendered product pages.
UPDATE products
SET updated_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
WHERE body IS NOT NULL AND updated_at IS NULL;

CREATE TRIGGER products_search_created
AFTER INSERT ON products
WHEN NEW.body IS NOT NULL AND NEW.updated_at IS NULL
BEGIN
  UPDATE products SET updated_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
  WHERE product_key = NEW.product_key;
END;

CREATE TRIGGER products_search_modified
AFTER UPDATE OF body ON products
WHEN NEW.body IS NOT OLD.body
BEGIN
  UPDATE products SET updated_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
  WHERE product_key = NEW.product_key;
END;
