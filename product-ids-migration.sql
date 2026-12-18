-- Apply once to the D1 database running products-schema.sql from 971577a.
-- Original code keys are encoded into reserved legacy IDs, including deleted rows.
-- Abort a repeated invocation before remapping any IDs.
CREATE TABLE IF NOT EXISTS product_schema_migrations (name TEXT PRIMARY KEY);
INSERT INTO product_schema_migrations (name) VALUES ('product_ids_v1');

CREATE TABLE products_by_id (
  product_key TEXT PRIMARY KEY NOT NULL CHECK (product_key GLOB 'p_*'),
  code TEXT NOT NULL,
  revision INTEGER NOT NULL DEFAULT 1,
  body TEXT
);
INSERT INTO products_by_id (product_key, code, revision, body)
SELECT 'p_legacy_' || lower(hex(product_key)), code, revision, body FROM products;

CREATE TABLE product_images_by_id (
  id TEXT PRIMARY KEY NOT NULL,
  product_key TEXT NOT NULL REFERENCES products_by_id(product_key),
  data BLOB NOT NULL
);
INSERT INTO product_images_by_id (id, product_key, data)
SELECT id, 'p_legacy_' || lower(hex(product_key)), data FROM product_images;

DROP TABLE product_images;
DROP TABLE products;
ALTER TABLE products_by_id RENAME TO products;
ALTER TABLE product_images_by_id RENAME TO product_images;
CREATE INDEX product_images_product_key ON product_images(product_key);

CREATE UNIQUE INDEX products_active_code_title
ON products(lower(code), lower(trim(json_extract(body, '$.name'))))
WHERE body IS NOT NULL AND COALESCE(json_extract(body, '$.soldOut'), 0) = 0;
