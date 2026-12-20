CREATE TABLE IF NOT EXISTS inquiries (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  request_id TEXT NOT NULL UNIQUE,
  user_id TEXT REFERENCES users(id) ON DELETE SET NULL,
  name TEXT NOT NULL,
  phone TEXT NOT NULL,
  message TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'answered')),
  reply TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  answered_at TEXT,
  notified_at TEXT,
  revision INTEGER NOT NULL DEFAULT 1,
  CHECK (status <> 'answered' OR (length(reply) > 0 AND answered_at IS NOT NULL))
);

CREATE INDEX IF NOT EXISTS inquiries_member_history ON inquiries (user_id, id DESC);
CREATE INDEX IF NOT EXISTS inquiries_contact_window ON inquiries (phone, created_at);
CREATE INDEX IF NOT EXISTS inquiries_pending ON inquiries (id) WHERE status = 'pending';
CREATE INDEX IF NOT EXISTS inquiries_unnotified ON inquiries (id) WHERE notified_at IS NULL;
