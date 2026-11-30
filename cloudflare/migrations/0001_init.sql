PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS iocs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  type TEXT NOT NULL CHECK (type IN ('md5','sha1','sha256','url','domain','ip','email','filename')),
  value TEXT NOT NULL,
  source TEXT NOT NULL DEFAULT 'manual',
  severity TEXT NOT NULL DEFAULT 'unknown' CHECK (severity IN ('critical','high','medium','low','informational','unknown')),
  created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
  updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
  UNIQUE(type, value)
);

CREATE INDEX IF NOT EXISTS idx_iocs_type_value ON iocs(type, value);
CREATE INDEX IF NOT EXISTS idx_iocs_created_at ON iocs(created_at DESC);

CREATE TABLE IF NOT EXISTS scans (
  id TEXT PRIMARY KEY,
  filename TEXT NOT NULL,
  object_key TEXT NOT NULL,
  size_bytes INTEGER NOT NULL CHECK (size_bytes > 0),
  status TEXT NOT NULL CHECK (status IN ('queued','running','completed','failed','deleted')),
  verdict TEXT NOT NULL DEFAULT 'pending' CHECK (verdict IN ('pending','malicious','suspicious','no_match','error')),
  severity TEXT NOT NULL DEFAULT 'unknown',
  error_message TEXT,
  quarantine_key TEXT,
  quarantined_at TEXT,
  created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
  started_at TEXT,
  completed_at TEXT
);

CREATE INDEX IF NOT EXISTS idx_scans_created_at ON scans(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_scans_status ON scans(status);
CREATE INDEX IF NOT EXISTS idx_scans_verdict ON scans(verdict);

CREATE TABLE IF NOT EXISTS scan_results (
  scan_id TEXT PRIMARY KEY REFERENCES scans(id) ON DELETE CASCADE,
  sha1 TEXT NOT NULL,
  sha256 TEXT NOT NULL,
  file_type TEXT NOT NULL DEFAULT 'unknown',
  entropy REAL NOT NULL DEFAULT 0,
  matches_json TEXT NOT NULL DEFAULT '[]',
  findings_json TEXT NOT NULL DEFAULT '[]',
  files_scanned INTEGER NOT NULL DEFAULT 1,
  detections INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
);

CREATE INDEX IF NOT EXISTS idx_scan_results_sha256 ON scan_results(sha256);
CREATE INDEX IF NOT EXISTS idx_scan_results_sha1 ON scan_results(sha1);

CREATE TABLE IF NOT EXISTS audit_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  event_type TEXT NOT NULL,
  resource_type TEXT NOT NULL,
  resource_id TEXT,
  details_json TEXT NOT NULL DEFAULT '{}',
  created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
);

CREATE INDEX IF NOT EXISTS idx_audit_events_created_at ON audit_events(created_at DESC);
