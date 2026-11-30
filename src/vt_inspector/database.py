import os
import sqlite3
from contextlib import contextmanager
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

VALID_SEVERITIES = {"critical", "high", "medium", "low", "informational", "unknown"}


class IOCStore:
    def __init__(self, database=DEFAULT_DB):
        self.database = Path(database).expanduser()
        self.database.parent.mkdir(parents=True, exist_ok=True)
        self.initialize()

    @contextmanager
    def connect(self):
        db = sqlite3.connect(self.database, timeout=30)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys = ON")
        db.execute("PRAGMA busy_timeout = 30000")
        try:
            yield db
            db.commit()
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    def initialize(self):
        with self.connect() as db:
            db.execute("PRAGMA journal_mode = WAL")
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
            db.execute("""
                CREATE INDEX IF NOT EXISTS idx_ioc_created
                ON iocs(created_at DESC)
            """)

    @staticmethod
    def _validate_severity(severity):
        severity = str(severity).strip().lower()
        if severity not in VALID_SEVERITIES:
            raise ValueError(f"Unsupported severity: {severity}")
        return severity

    def add(self, value, kind="auto", source="manual", severity="unknown"):
        kind, value = normalize_ioc(value, kind)
        source = str(source).strip()[:200] or "manual"
        severity = self._validate_severity(severity)

        with self.connect() as db:
            result = db.execute("""
                INSERT OR IGNORE INTO iocs
                (type, value, source, severity)
                VALUES (?, ?, ?, ?)
            """, (kind, value, source, severity))
            return result.rowcount > 0

    def bulk_add(self, entries):
        inserted = 0
        duplicates = 0
        errors = []

        with self.connect() as db:
            for index, item in enumerate(entries):
                try:
                    kind, value = normalize_ioc(
                        item.get("value", ""),
                        item.get("type", "auto")
                    )
                    source = str(item.get("source", "import")).strip()[:200] or "import"
                    severity = self._validate_severity(item.get("severity", "unknown"))
                    result = db.execute("""
                        INSERT OR IGNORE INTO iocs
                        (type, value, source, severity)
                        VALUES (?, ?, ?, ?)
                    """, (kind, value, source, severity))
                    if result.rowcount:
                        inserted += 1
                    else:
                        duplicates += 1
                except (TypeError, ValueError) as exc:
                    errors.append({"index": index, "error": str(exc)})

        return {
            "inserted": inserted,
            "duplicates": duplicates,
            "errors": errors
        }

    def find(self, kind, value):
        with self.connect() as db:
            row = db.execute("""
                SELECT * FROM iocs
                WHERE type = ? AND value = ?
            """, (kind, value)).fetchone()
            return dict(row) if row else None

    def match_hashes(self, hashes):
        if not hashes:
            return []
        clauses = []
        values = []
        for kind, value in hashes.items():
            clauses.append("(type = ? AND value = ?)")
            values.extend((kind, value))
        with self.connect() as db:
            rows = db.execute(
                "SELECT * FROM iocs WHERE " + " OR ".join(clauses),
                values
            ).fetchall()
            return [dict(row) for row in rows]

    def list(self, limit=500, offset=0, kind=None, search=None):
        clauses = []
        values = []
        if kind:
            clauses.append("type = ?")
            values.append(kind)
        if search:
            clauses.append("value LIKE ?")
            values.append(f"%{str(search)[:120]}%")
        query = "SELECT * FROM iocs"
        if clauses:
            query += " WHERE " + " AND ".join(clauses)
        query += " ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?"
        values.extend((int(limit), int(offset)))
        with self.connect() as db:
            rows = db.execute(query, values).fetchall()
            return [dict(row) for row in rows]

    def delete(self, ioc_id):
        with self.connect() as db:
            result = db.execute("DELETE FROM iocs WHERE id = ?", (int(ioc_id),))
            return result.rowcount > 0

    def count(self):
        with self.connect() as db:
            return db.execute(
                "SELECT COUNT(*) FROM iocs"
            ).fetchone()[0]
