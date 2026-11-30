import os

import pytest

from vt_inspector.database import IOCStore
from vt_inspector.scanner import calculate_hashes, scan_file


def test_local_hash_detection(tmp_path):
    sample = tmp_path / "sample.txt"
    sample.write_text("test sample")

    store = IOCStore(tmp_path / "test.sqlite3")
    hashes = calculate_hashes(sample)
    store.add(hashes["sha256"], "sha256", "test-feed", "high")

    result = scan_file(sample, store)

    assert result["status"] == "malicious"
    assert result["hashes"]["sha256"] == hashes["sha256"]
    assert len(result["matches"]) == 1


def test_symbolic_links_are_rejected(tmp_path):
    target = tmp_path / "target.txt"
    target.write_text("target")
    link = tmp_path / "link.txt"
    try:
        link.symlink_to(target)
    except (OSError, NotImplementedError):
        pytest.skip("Symbolic links are not available on this platform")

    with pytest.raises((ValueError, OSError)):
        scan_file(link, IOCStore(tmp_path / "test.sqlite3"))


def test_scan_reports_filename_indicator(tmp_path):
    sample = tmp_path / "suspicious.exe"
    sample.write_bytes(b"not a real executable")
    store = IOCStore(tmp_path / "test.sqlite3")
    store.add("suspicious.exe", "filename", "test-feed", "medium")

    result = scan_file(sample, store)
    assert result["status"] == "malicious"
    assert result["matches"][0]["type"] == "filename"
