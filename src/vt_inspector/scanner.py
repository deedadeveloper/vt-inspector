import hashlib
import os
import stat
from pathlib import Path

from .database import IOCStore


def _open_regular_file(filename):
    path = Path(filename)
    flags = os.O_RDONLY
    flags |= getattr(os, "O_CLOEXEC", 0)
    flags |= getattr(os, "O_NOFOLLOW", 0)
    descriptor = os.open(path, flags)
    file_obj = os.fdopen(descriptor, "rb")
    metadata = os.fstat(file_obj.fileno())
    if not stat.S_ISREG(metadata.st_mode):
        file_obj.close()
        raise ValueError("Only regular files can be scanned")
    return path, file_obj, metadata


def _hash_stream(file_obj):
    hashes = {
        "md5": hashlib.md5(),
        "sha1": hashlib.sha1(),
        "sha256": hashlib.sha256()
    }
    while chunk := file_obj.read(1024 * 1024):
        for digest in hashes.values():
            digest.update(chunk)
    return {name: digest.hexdigest() for name, digest in hashes.items()}


def calculate_hashes(filename):
    path = Path(filename)
    if path.is_symlink():
        raise ValueError("Symbolic links are not scanned")
    _, file_obj, _ = _open_regular_file(path)
    with file_obj:
        return _hash_stream(file_obj)


def scan_file(filename, store=None):
    path = Path(filename)
    if path.is_symlink():
        raise ValueError("Symbolic links are not scanned")

    path, file_obj, before = _open_regular_file(path)
    with file_obj:
        hashes = _hash_stream(file_obj)
        after = os.fstat(file_obj.fileno())

    if (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns) != (
        after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns
    ):
        raise RuntimeError("File changed while it was being scanned")

    store = store or IOCStore()
    matches = store.match_hashes(hashes)
    filename_match = store.find("filename", path.name.lower())
    if filename_match and filename_match not in matches:
        matches.append(filename_match)

    return {
        "file": str(path.resolve()),
        "name": path.name,
        "size": after.st_size,
        "modified_at": after.st_mtime,
        "hashes": hashes,
        "status": "malicious" if matches else "no_local_match",
        "severity": max(
            (item.get("severity", "unknown") for item in matches),
            key=lambda value: {
                "critical": 5, "high": 4, "medium": 3,
                "low": 2, "informational": 1, "unknown": 0
            }.get(value, 0),
            default="unknown"
        ),
        "matches": matches
    }


def scan_directory(directory, store=None):
    root = Path(directory)
    if root.is_symlink():
        raise ValueError("Symbolic-link directories are not scanned")
    if not root.is_dir():
        raise NotADirectoryError(str(root))

    store = store or IOCStore()
    results = []
    for path in root.rglob("*"):
        try:
            if path.is_symlink() or not path.is_file():
                continue
            results.append(scan_file(path, store))
        except (OSError, ValueError, RuntimeError) as exc:
            results.append({
                "file": str(path),
                "status": "scan_error",
                "error": str(exc)
            })

    return {
        "directory": str(root.resolve()),
        "files_scanned": sum(item["status"] != "scan_error" for item in results),
        "errors": sum(item["status"] == "scan_error" for item in results),
        "detections": sum(item["status"] == "malicious" for item in results),
        "results": results
    }
