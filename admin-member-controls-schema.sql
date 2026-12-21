-- Apply once after users, staff, and both push schemas.
ALTER TABLE users ADD COLUMN blocked_at TEXT;
ALTER TABLE users ADD COLUMN session_revision INTEGER NOT NULL DEFAULT 0;
ALTER TABLE orders ADD COLUMN cutting_terms_agreed_at TEXT;

CREATE TRIGGER admin_block_stop_push AFTER UPDATE OF blocked_at ON users
WHEN OLD.blocked_at IS NULL AND NEW.blocked_at IS NOT NULL
BEGIN
  DELETE FROM push_subscriptions WHERE user_id = NEW.id;
  DELETE FROM shipment_push_subscriptions WHERE user_id = NEW.id;
END;

CREATE TRIGGER admin_order_delete_push AFTER DELETE ON orders
BEGIN
  DELETE FROM push_deliveries WHERE kind = 'order' AND source_id = OLD.id;
END;

CREATE TRIGGER admin_inquiry_delete_push AFTER DELETE ON inquiries
BEGIN
  DELETE FROM push_deliveries WHERE kind = 'inquiry' AND source_id = CAST(OLD.id AS TEXT);
END;
