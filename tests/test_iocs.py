import pytest

from vt_inspector.iocs import normalize_ioc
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


def test_database_insert_and_match(tmp_path):
    store = IOCStore(tmp_path / "test.sqlite3")
    digest = "b" * 64

    assert store.add(digest)
    assert not store.add(digest)

    assert store.find("sha256", digest) is not None
    assert store.count() == 1
