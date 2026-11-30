import json

import pytest

from vt_inspector.iocs import normalize_ioc, parse_ioc_file
from vt_inspector.database import IOCStore


def test_sha256_detection():
    value = "a" * 64
    assert normalize_ioc(value) == ("sha256", value)


def test_invalid_sha256():
    with pytest.raises(ValueError):
        normalize_ioc("not-a-hash", "sha256")


def test_ip_detection():
    assert normalize_ioc("127.0.0.1") == ("ip", "127.0.0.1")


def test_domain_detection():
    assert normalize_ioc("Example.COM") == ("domain", "example.com")


def test_file_name_is_not_misclassified_as_domain():
    assert normalize_ioc("invoice.exe") == ("filename", "invoice.exe")


def test_com_filename_can_be_explicitly_typed():
    assert normalize_ioc("program.com", "filename") == ("filename", "program.com")


def test_url_normalization_removes_fragment():
    assert normalize_ioc("HTTPS://Example.com/path#fragment") == (
        "url", "https://example.com/path"
    )


def test_url_credentials_are_rejected():
    with pytest.raises(ValueError):
        normalize_ioc("https://user:password@example.com", "url")


def test_database_insert_and_match(tmp_path):
    store = IOCStore(tmp_path / "test.sqlite3")
    digest = "b" * 64

    assert store.add(digest)
    assert not store.add(digest)

    assert store.find("sha256", digest) is not None
    assert store.count() == 1


def test_bulk_add_reports_inserted_duplicates_and_invalid(tmp_path):
    store = IOCStore(tmp_path / "bulk.sqlite3")
    result = store.bulk_add([
        {"value": "c" * 64, "type": "sha256", "severity": "high"},
        {"value": "c" * 64, "type": "sha256", "severity": "high"},
        {"value": "bad", "type": "sha256"}
    ])
    assert result["inserted"] == 1
    assert result["duplicates"] == 1
    assert len(result["errors"]) == 1


def test_stix_sha256_pattern(tmp_path):
    path = tmp_path / "feed.json"
    path.write_text(json.dumps({
        "type": "bundle",
        "objects": [{
            "type": "indicator",
            "pattern": "[file:hashes.'SHA-256' = '" + "d" * 64 + "']"
        }]
    }))
    parsed = list(parse_ioc_file(path))
    assert parsed == [{
        "value": "d" * 64,
        "type": "sha256",
        "source": str(path),
        "severity": "unknown"
    }]
