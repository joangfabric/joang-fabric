-- Apply once, after inquiries-schema.sql and staff-and-notice-schema.sql.
ALTER TABLE orders ADD COLUMN notified_at TEXT;

-- Historical orders/inquiries do not generate delivery jobs.
UPDATE orders SET notified_at = created_at WHERE notified_at IS NULL;
UPDATE inquiries SET notified_at = created_at WHERE notified_at IS NULL;

CREATE TABLE push_subscriptions (
  endpoint TEXT PRIMARY KEY NOT NULL,
  subscription_id TEXT NOT NULL UNIQUE,
  user_id TEXT NOT NULL REFERENCES staff_roles(user_id) ON DELETE CASCADE,
  p256dh TEXT NOT NULL,
  auth TEXT NOT NULL,
  last_test_at INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX push_subscriptions_staff ON push_subscriptions(user_id);
-- Jobs bind to the original subscription ID so a reused endpoint does not inherit older deliveries.
CREATE TABLE push_deliveries (
  kind TEXT NOT NULL CHECK (kind IN ('order', 'inquiry')),
  source_id TEXT NOT NULL,
  endpoint TEXT NOT NULL,
  subscription_id TEXT NOT NULL,
  created_at TEXT NOT NULL,
  available_at INTEGER NOT NULL DEFAULT 0,
  lease TEXT,
  attempts INTEGER NOT NULL DEFAULT 0,
  done_at TEXT,
  PRIMARY KEY (kind, source_id, endpoint)
);
CREATE INDEX push_deliveries_ready ON push_deliveries(available_at, created_at) WHERE done_at IS NULL;
CREATE INDEX push_deliveries_endpoint ON push_deliveries(endpoint) WHERE done_at IS NULL;
CREATE INDEX push_deliveries_done ON push_deliveries(done_at) WHERE done_at IS NOT NULL;

CREATE TRIGGER push_on_order AFTER INSERT ON orders WHEN NEW.notified_at IS NULL
BEGIN
  INSERT INTO push_deliveries (kind, source_id, endpoint, subscription_id, created_at)
    SELECT 'order', NEW.id, endpoint, subscription_id, NEW.created_at FROM push_subscriptions;
  UPDATE orders SET notified_at = NEW.created_at WHERE id = NEW.id
    AND NOT EXISTS (SELECT 1 FROM push_deliveries WHERE kind = 'order' AND source_id = NEW.id);
END;

CREATE TRIGGER push_on_inquiry AFTER INSERT ON inquiries WHEN NEW.notified_at IS NULL
BEGIN
  INSERT INTO push_deliveries (kind, source_id, endpoint, subscription_id, created_at)
    SELECT 'inquiry', CAST(NEW.id AS TEXT), endpoint, subscription_id, NEW.created_at FROM push_subscriptions;
  UPDATE inquiries SET notified_at = NEW.created_at WHERE id = NEW.id
    AND NOT EXISTS (SELECT 1 FROM push_deliveries WHERE kind = 'inquiry' AND source_id = CAST(NEW.id AS TEXT));
END;

CREATE TRIGGER push_on_unsubscribe AFTER DELETE ON push_subscriptions
BEGIN
  UPDATE push_deliveries SET available_at = 0, lease = NULL
    WHERE endpoint = OLD.endpoint AND done_at IS NULL;
END;
