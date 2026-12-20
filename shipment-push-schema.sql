-- Apply after web-push-schema.sql.
CREATE TABLE IF NOT EXISTS shipment_push_subscriptions (
  endpoint TEXT PRIMARY KEY NOT NULL,
  subscription_id TEXT NOT NULL UNIQUE,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  p256dh TEXT NOT NULL,
  auth TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS shipment_push_user ON shipment_push_subscriptions(user_id);

CREATE TABLE IF NOT EXISTS shipment_push_events (
  order_id TEXT PRIMARY KEY NOT NULL REFERENCES orders(id) ON DELETE CASCADE,
  user_id TEXT REFERENCES users(id) ON DELETE SET NULL,
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS shipment_push_deliveries (
  kind TEXT NOT NULL DEFAULT 'shipment' CHECK (kind = 'shipment'),
  source_id TEXT NOT NULL REFERENCES shipment_push_events(order_id) ON DELETE CASCADE,
  endpoint TEXT NOT NULL,
  subscription_id TEXT NOT NULL,
  created_at TEXT NOT NULL,
  available_at INTEGER NOT NULL DEFAULT 0,
  lease TEXT,
  attempts INTEGER NOT NULL DEFAULT 0,
  done_at TEXT,
  PRIMARY KEY (kind, source_id, endpoint)
);
CREATE INDEX IF NOT EXISTS shipment_push_ready ON shipment_push_deliveries(available_at, created_at) WHERE done_at IS NULL;
CREATE INDEX IF NOT EXISTS shipment_push_done ON shipment_push_deliveries(done_at) WHERE done_at IS NOT NULL;

-- Old shipped orders never generate a new phone alert when edited.
INSERT OR IGNORE INTO shipment_push_events (order_id, user_id, created_at)
SELECT id, NULL, created_at FROM orders
WHERE user_id IS NOT NULL AND status = '발송완료' AND length(tracking_number) = 11
  AND tracking_number NOT GLOB '*[^0-9]*'
  AND NOT EXISTS (SELECT 1 FROM shipment_push_events e WHERE e.order_id = orders.id);

CREATE TRIGGER IF NOT EXISTS shipment_push_queue AFTER INSERT ON shipment_push_events
BEGIN
  INSERT INTO shipment_push_deliveries (source_id, endpoint, subscription_id, created_at)
    SELECT NEW.order_id, endpoint, subscription_id, NEW.created_at
    FROM shipment_push_subscriptions WHERE user_id = NEW.user_id;
END;

CREATE TRIGGER IF NOT EXISTS shipment_push_on_dispatch AFTER UPDATE OF status, tracking_number ON orders
WHEN NEW.user_id IS NOT NULL AND NEW.status = '발송완료' AND length(NEW.tracking_number) = 11
  AND NEW.tracking_number NOT GLOB '*[^0-9]*'
  AND (OLD.status <> '발송완료' OR OLD.tracking_number IS NULL OR length(OLD.tracking_number) <> 11
    OR OLD.tracking_number GLOB '*[^0-9]*')
BEGIN
  INSERT INTO shipment_push_events (order_id, user_id, created_at)
    VALUES (NEW.id, NEW.user_id, strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
    ON CONFLICT(order_id) DO NOTHING;
END;
