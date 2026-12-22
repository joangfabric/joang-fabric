-- Run before deploying the storefront promotions Worker and HTML.
CREATE TABLE IF NOT EXISTS storefront_promotions (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  revision INTEGER NOT NULL DEFAULT 0,
  best_ids TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(best_ids)),
  sale_items TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(sale_items)),
  starts_on TEXT,
  ends_on TEXT
);

INSERT OR IGNORE INTO storefront_promotions (id) VALUES (1);

-- Keep the catalogue authoritative for stock, regular prices, and option differences.
-- If later catalogue edits invalidate a discount, stop applying it immediately.
CREATE VIEW IF NOT EXISTS storefront_sale_prices AS
SELECT p.product_key, s.key AS position, settings.starts_on, settings.ends_on, json_extract(s.value, '$.price') AS sale_price,
       json_extract(p.body, '$.price') - json_extract(s.value, '$.price') AS discount
FROM storefront_promotions settings, json_each(settings.sale_items) s
JOIN products p ON p.product_key = json_extract(s.value, '$.id')
WHERE settings.id = 1 AND p.body IS NOT NULL AND COALESCE(json_extract(p.body, '$.soldOut'), 0) <> 1
  AND json_extract(s.value, '$.price') > 0
  AND json_extract(s.value, '$.price') < json_extract(p.body, '$.price')
  AND NOT EXISTS (
    SELECT 1 FROM json_each(p.body, '$.options') o
    WHERE CASE WHEN o.type = 'object' THEN json_extract(o.value, '$.price') END
          <= json_extract(p.body, '$.price') - json_extract(s.value, '$.price')
  );
