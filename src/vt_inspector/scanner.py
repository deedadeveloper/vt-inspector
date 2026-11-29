import hashlib
from pathlib import Path

from .database import IOCStore

def calculate_hashes(filename):
    hashes = {
        "md5": hashlib.md5(),
        "sha1": hashlib.sha1(),
        "sha256": hashlib.sha256()
    }

    with open(filename, "rb") as f:
        while chunk := f.read(1024 * 1024):
            for digest in hashes.values():
                digest.update(chunk)

    return {
        name: digest.hexdigest()
        for name, digest in hashes.items()
    }


def scan_file(filename, store=None):
    path = Path(filename)

    if path.is_symlink():
        raise ValueError("Symbolic links are not scanned")

    if not path.is_file():
        raise FileNotFoundError(str(path))

    store = store or IOCStore()
    hashes = calculate_hashes(path)

    matches = store.match_hashes(hashes)

    filename_match = store.find(
        "filename", path.name.lower()
    )

    if filename_match:
        matches.append(filename_match)

    return {
        "file": str(path.resolve()),
        "size": path.stat().st_size,
        "hashes": hashes,
        "status": "malicious" if matches else "no_local_match",
        "matches": matches
    }


def scan_directory(directory, store=None):
    root = Path(directory)

    if not root.is_dir():
        raise NotADirectoryError(str(root))

    store = store or IOCStore()
    results = []

    for path in root.rglob("*"):
        if path.is_symlink() or not path.is_file():
            continue

        try:
            results.append(scan_file(path, store))
        except (OSError, ValueError) as exc:
            results.append({
                "file": str(path),
                "status": "scan_error",
                "error": str(exc)
            })

    return {
        "directory": str(root.resolve()),
        "files_scanned": sum(
            item["status"] != "scan_error" for item in results
        ),
        "errors": sum(
            item["status"] == "scan_error" for item in results
        ),
        "detections": sum(
            item["status"] == "malicious" for item in results
        ),
        "results": results
    }
