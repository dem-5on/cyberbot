PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS clusters (
  id                  INTEGER PRIMARY KEY,
  headline            TEXT,
  summary_json        TEXT,
  severity            TEXT,
  category            TEXT,
  cves                TEXT,          -- JSON array
  is_kev              INTEGER DEFAULT 0,
  is_primary          INTEGER DEFAULT 0,
  is_exploited        INTEGER DEFAULT 0,
  source_count        INTEGER DEFAULT 1,
  score               REAL DEFAULT 0,
  status              TEXT DEFAULT 'pending', -- pending | sent
  telegram_message_id INTEGER,
  created_at          TEXT NOT NULL,
  updated_at          TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS articles (
  id            INTEGER PRIMARY KEY,
  source        TEXT NOT NULL,
  url           TEXT NOT NULL UNIQUE,
  title         TEXT NOT NULL,
  full_text     TEXT,
  description   TEXT,
  published_at  TEXT,
  fetched_at    TEXT NOT NULL,
  cluster_id    INTEGER REFERENCES clusters(id)
);

CREATE TABLE IF NOT EXISTS bookmarks (
  cluster_id  INTEGER PRIMARY KEY REFERENCES clusters(id),
  status      TEXT DEFAULT 'unread',   -- unread | read
  saved_at    TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS qa_history (
  id          INTEGER PRIMARY KEY,
  cluster_id  INTEGER REFERENCES clusters(id),
  role        TEXT,                    -- user | assistant
  content     TEXT,
  created_at  TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS settings (
  key    TEXT PRIMARY KEY,
  value  TEXT
);

CREATE TABLE IF NOT EXISTS source_state (
  source        TEXT PRIMARY KEY,
  last_etag     TEXT,
  last_modified TEXT,
  last_checked  TEXT,
  last_seen_id  TEXT,
  error_count   INTEGER DEFAULT 0,
  last_error    TEXT
);

CREATE INDEX IF NOT EXISTS idx_articles_cluster ON articles(cluster_id);
CREATE INDEX IF NOT EXISTS idx_clusters_created ON clusters(created_at);
CREATE INDEX IF NOT EXISTS idx_clusters_status_score ON clusters(status, score);
CREATE INDEX IF NOT EXISTS idx_qa_cluster ON qa_history(cluster_id);
