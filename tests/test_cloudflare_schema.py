import sqlite3
from pathlib import Path


def test_cloudflare_d1_migration_creates_expected_schema():
    migration = Path(__file__).parents[1] / "cloudflare" / "migrations" / "0001_init.sql"
    connection = sqlite3.connect(":memory:")
    try:
        connection.executescript(migration.read_text(encoding="utf-8"))
        tables = {
            row[0]
            for row in connection.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            )
        }
        assert {"iocs", "scans", "scan_results", "audit_events"} <= tables

        scan_columns = {
            row[1] for row in connection.execute("PRAGMA table_info(scans)")
        }
        assert {"quarantine_key", "quarantined_at", "verdict", "status"} <= scan_columns

        result_columns = {
            row[1] for row in connection.execute("PRAGMA table_info(scan_results)")
        }
        assert {"sha1", "sha256", "file_type", "entropy", "findings_json"} <= result_columns
    finally:
        connection.close()
