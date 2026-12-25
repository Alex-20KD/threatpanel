-- ThreatPanel schema v1. All timestamps are stored as UTC RFC3339Nano text.

CREATE TABLE IF NOT EXISTS settings (
  key   TEXT PRIMARY KEY,
  value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS sources (
  source_id           TEXT PRIMARY KEY,
  name                TEXT NOT NULL,
  category            TEXT NOT NULL DEFAULT '',
  description         TEXT NOT NULL DEFAULT '',
  requires_key        INTEGER NOT NULL DEFAULT 0,
  credential_env      TEXT NOT NULL DEFAULT '',
  docs_url            TEXT NOT NULL DEFAULT '',
  feed_kind           TEXT NOT NULL DEFAULT '',
  sort_order          INTEGER NOT NULL DEFAULT 0,
  initial_window_days INTEGER NOT NULL DEFAULT 0,
  enabled             INTEGER NOT NULL DEFAULT 1,
  interval_seconds    INTEGER NOT NULL DEFAULT 300,
  updated_at          TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS source_state (
  source_id            TEXT PRIMARY KEY REFERENCES sources(source_id) ON DELETE CASCADE,
  status               TEXT NOT NULL DEFAULT 'pending',
  last_attempt_at      TEXT,
  last_success_at      TEXT,
  last_item_at         TEXT,
  next_poll_at         TEXT,
  last_error           TEXT NOT NULL DEFAULT '',
  error_code           TEXT NOT NULL DEFAULT '',
  consecutive_failures INTEGER NOT NULL DEFAULT 0,
  cursor               TEXT NOT NULL DEFAULT '',
  etag                 TEXT NOT NULL DEFAULT '',
  last_modified        TEXT NOT NULL DEFAULT '',
  items_last_run       INTEGER NOT NULL DEFAULT 0,
  note                 TEXT NOT NULL DEFAULT '',
  duration_ms          INTEGER NOT NULL DEFAULT 0,
  updated_at           TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS items (
  id              TEXT PRIMARY KEY,
  source_id       TEXT NOT NULL REFERENCES sources(source_id) ON DELETE CASCADE,
  external_id     TEXT NOT NULL,
  fingerprint     TEXT NOT NULL,
  type            TEXT NOT NULL,
  title           TEXT NOT NULL,
  summary         TEXT NOT NULL DEFAULT '',
  url             TEXT NOT NULL DEFAULT '',
  published_at    TEXT NOT NULL,
  ingested_at     TEXT NOT NULL,
  first_seen_at   TEXT NOT NULL,
  last_seen_at    TEXT NOT NULL,
  severity        TEXT NOT NULL,
  base_severity   TEXT NOT NULL,
  base_score      INTEGER NOT NULL,
  priority        INTEGER NOT NULL,
  confidence      INTEGER NOT NULL DEFAULT 50,
  is_kev          INTEGER NOT NULL DEFAULT 0,
  kev_ransomware  INTEGER NOT NULL DEFAULT 0,
  epss_score      REAL,
  epss_percentile REAL,
  triage_status   TEXT NOT NULL DEFAULT 'new',
  triage_note     TEXT NOT NULL DEFAULT '',
  triaged_at      TEXT,
  tags_json       TEXT NOT NULL DEFAULT '[]',
  cves_json       TEXT NOT NULL DEFAULT '[]',
  details_json    TEXT NOT NULL DEFAULT '{}',
  raw_payload     TEXT,
  raw_expires_at  TEXT,
  UNIQUE (source_id, external_id)
);

CREATE INDEX IF NOT EXISTS idx_items_published ON items (published_at DESC);
CREATE INDEX IF NOT EXISTS idx_items_ingested ON items (ingested_at DESC);
CREATE INDEX IF NOT EXISTS idx_items_priority ON items (priority DESC, published_at DESC);
CREATE INDEX IF NOT EXISTS idx_items_type ON items (type, published_at DESC);
CREATE INDEX IF NOT EXISTS idx_items_source ON items (source_id, published_at DESC);
CREATE INDEX IF NOT EXISTS idx_items_fingerprint ON items (fingerprint);
CREATE INDEX IF NOT EXISTS idx_items_triage ON items (triage_status);
CREATE INDEX IF NOT EXISTS idx_items_first_seen ON items (first_seen_at);

CREATE TABLE IF NOT EXISTS item_iocs (
  item_id    TEXT NOT NULL REFERENCES items(id) ON DELETE CASCADE,
  kind       TEXT NOT NULL,
  value      TEXT NOT NULL,
  normalized TEXT NOT NULL,
  position   INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (item_id, kind, normalized)
);
CREATE INDEX IF NOT EXISTS idx_ioc_normalized ON item_iocs (normalized);
CREATE INDEX IF NOT EXISTS idx_ioc_kind_normalized ON item_iocs (kind, normalized);

CREATE TABLE IF NOT EXISTS item_cves (
  item_id TEXT NOT NULL REFERENCES items(id) ON DELETE CASCADE,
  cve     TEXT NOT NULL,
  PRIMARY KEY (item_id, cve)
);
CREATE INDEX IF NOT EXISTS idx_item_cves_cve ON item_cves (cve);

CREATE TABLE IF NOT EXISTS kev (
  cve_id             TEXT PRIMARY KEY,
  vendor             TEXT NOT NULL DEFAULT '',
  product            TEXT NOT NULL DEFAULT '',
  name               TEXT NOT NULL DEFAULT '',
  date_added         TEXT NOT NULL DEFAULT '',
  due_date           TEXT NOT NULL DEFAULT '',
  known_ransomware   TEXT NOT NULL DEFAULT '',
  ransomware         INTEGER NOT NULL DEFAULT 0,
  short_description  TEXT NOT NULL DEFAULT '',
  required_action    TEXT NOT NULL DEFAULT '',
  notes              TEXT NOT NULL DEFAULT '',
  cwes_json          TEXT NOT NULL DEFAULT '[]',
  catalog_version    TEXT NOT NULL DEFAULT '',
  updated_at         TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS epss (
  cve_id     TEXT PRIMARY KEY,
  score      REAL NOT NULL,
  percentile REAL NOT NULL,
  scored_at  TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS tactics (
  shortname    TEXT PRIMARY KEY,
  external_id  TEXT NOT NULL DEFAULT '',
  name         TEXT NOT NULL,
  description  TEXT NOT NULL DEFAULT '',
  sort_order   INTEGER NOT NULL DEFAULT 0,
  updated_at   TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS techniques (
  external_id     TEXT PRIMARY KEY,
  stix_id         TEXT NOT NULL DEFAULT '',
  name            TEXT NOT NULL,
  description     TEXT NOT NULL DEFAULT '',
  tactics_json    TEXT NOT NULL DEFAULT '[]',
  platforms_json  TEXT NOT NULL DEFAULT '[]',
  is_subtechnique INTEGER NOT NULL DEFAULT 0,
  deprecated      INTEGER NOT NULL DEFAULT 0,
  url             TEXT NOT NULL DEFAULT '',
  modified        TEXT NOT NULL DEFAULT '',
  updated_at      TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS watch_rules (
  id           TEXT PRIMARY KEY,
  name         TEXT NOT NULL,
  keyword      TEXT NOT NULL DEFAULT '',
  type         TEXT NOT NULL DEFAULT '',
  source_id    TEXT NOT NULL DEFAULT '',
  min_priority INTEGER NOT NULL DEFAULT 0,
  enabled      INTEGER NOT NULL DEFAULT 1,
  created_at   TEXT NOT NULL,
  updated_at   TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS alerts (
  id          TEXT PRIMARY KEY,
  rule_id     TEXT NOT NULL REFERENCES watch_rules(id) ON DELETE CASCADE,
  rule_name   TEXT NOT NULL DEFAULT '',
  item_id     TEXT NOT NULL REFERENCES items(id) ON DELETE CASCADE,
  item_title  TEXT NOT NULL DEFAULT '',
  item_type   TEXT NOT NULL DEFAULT '',
  source_id   TEXT NOT NULL DEFAULT '',
  source_name TEXT NOT NULL DEFAULT '',
  severity    TEXT NOT NULL DEFAULT 'medium',
  priority    INTEGER NOT NULL DEFAULT 0,
  created_at  TEXT NOT NULL,
  read_at     TEXT,
  UNIQUE (rule_id, item_id)
);
CREATE INDEX IF NOT EXISTS idx_alerts_created ON alerts (created_at DESC);
CREATE INDEX IF NOT EXISTS idx_alerts_unread ON alerts (read_at);
CREATE INDEX IF NOT EXISTS idx_alerts_item ON alerts (item_id);
