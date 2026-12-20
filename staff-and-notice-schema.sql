CREATE TABLE IF NOT EXISTS staff_roles (
  user_id TEXT PRIMARY KEY NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  role TEXT NOT NULL CHECK (role IN ('manager', 'operator'))
);

CREATE TABLE IF NOT EXISTS staff_seen_orders (
  order_id TEXT PRIMARY KEY NOT NULL REFERENCES orders(id) ON DELETE CASCADE,
  seen_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS orders_status_for_staff ON orders(status, id);

CREATE TABLE IF NOT EXISTS home_notice (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  title TEXT NOT NULL,
  message TEXT NOT NULL,
  starts_on TEXT NOT NULL,
  ends_on TEXT NOT NULL,
  enabled INTEGER NOT NULL CHECK (enabled IN (0, 1)),
  revision INTEGER NOT NULL,
  photo BLOB
);
