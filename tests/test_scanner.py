from vt_inspector.database import IOCStore
from vt_inspector.scanner import scan_file


def test_local_hash_detection(tmp_path):
    sample = tmp_path / "sample.txt"
    sample.write_text("test sample")

    store = IOCStore(tmp_path / "test.sqlite3")

    from vt_inspector.scanner import calculate_hashes
    hashes = calculate_hashes(sample)

    store.add(hashes["sha256"], "sha256", "test-feed", "high")

    result = scan_file(sample, store)

    assert result["status"] == "malicious"
    assert len(result["matches"]) == 1
