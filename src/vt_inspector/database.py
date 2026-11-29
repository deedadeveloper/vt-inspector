import os
import sqlite3
from pathlib import Path

from .iocs import normalize_ioc

DEFAULT_DB = Path(
    os.path.expanduser(
        os.getenv(
            "VT_INSPECTOR_DB",
            "~/.local/share/vt-inspector/iocs.sqlite3"
        )
    )
)

class IOCStore:
    def __init__(self, database=DEFAULT_DB):
        self.database = Path(database)
        self.database.parent.mkdir(parents=True, exist_ok=True)
        self.initialize()

    def connect(self):
        db = sqlite3.connect(self.database)
        db.row_factory = sqlite3.Row
        return db

    def initialize(self):
        with self.connect() as db:
            db.execute("""
                CREATE TABLE IF NOT EXISTS iocs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    type TEXT NOT NULL,
                    value TEXT NOT NULL,
                    source TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    created_at TEXT DEFAULT CURRENT_TIMESTAMP,
                    UNIQUE(type, value)
                )
            """)
            db.execute("""
                CREATE INDEX IF NOT EXISTS idx_ioc_lookup
                ON iocs(type, value)
            """)

    def add(self, value, kind="auto", source="manual",
            severity="unknown"):
        kind, value = normalize_ioc(value, kind)

        with self.connect() as db:
            result = db.execute("""
                INSERT OR IGNORE INTO iocs
                (type, value, source, severity)
                VALUES (?, ?, ?, ?)
            """, (kind, value, source, severity))

            return result.rowcount > 0

    def find(self, kind, value):
        with self.connect() as db:
            row = db.execute("""
                SELECT * FROM iocs
                WHERE type = ? AND value = ?
            """, (kind, value)).fetchone()
            return dict(row) if row else None

    def match_hashes(self, hashes):
        matches = []
        for kind, value in hashes.items():
            result = self.find(kind, value)
            if result:
                matches.append(result)
        return matches

    def list(self, limit=500):
        with self.connect() as db:
            rows = db.execute("""
                SELECT * FROM iocs
                ORDER BY created_at DESC
                LIMIT ?
            """, (limit,)).fetchall()
            return [dict(row) for row in rows]

    def count(self):
        with self.connect() as db:
            return db.execute(
                "SELECT COUNT(*) FROM iocs"
            ).fetchone()[0]
