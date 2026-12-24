CREATE TABLE IF NOT EXISTS home_news_settings (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  revision INTEGER NOT NULL,
  body TEXT NOT NULL CHECK (json_valid(body))
);

INSERT OR IGNORE INTO home_news_settings (id, revision, body) VALUES (1, 0, '[]');
