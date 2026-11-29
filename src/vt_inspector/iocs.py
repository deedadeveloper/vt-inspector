import csv
import ipaddress
import json
import re
from pathlib import Path
from urllib.parse import urlsplit

HASH_PATTERNS = {
    "md5": re.compile(r"^[a-fA-F0-9]{32}$"),
    "sha1": re.compile(r"^[a-fA-F0-9]{40}$"),
    "sha256": re.compile(r"^[a-fA-F0-9]{64}$"),
}

def normalize_ioc(value: str, kind: str = "auto"):
    value = value.strip()
    if not value:
        raise ValueError("Empty IOC")

    if kind == "auto":
        for name, pattern in HASH_PATTERNS.items():
            if pattern.fullmatch(value):
                return name, value.lower()

        try:
            return "ip", str(ipaddress.ip_address(value))
        except ValueError:
            pass

        if "://" in value:
            return "url", value

        if "@" in value:
            return "email", value.lower()

        if "/" not in value and "." in value:
            return "domain", value.rstrip(".").lower()

        return "filename", value.lower()

    kind = kind.lower()

    if kind in HASH_PATTERNS:
        if not HASH_PATTERNS[kind].fullmatch(value):
            raise ValueError(f"Invalid {kind} hash")
        return kind, value.lower()

    if kind == "ip":
        return kind, str(ipaddress.ip_address(value))

    if kind == "url":
        parsed = urlsplit(value)
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            raise ValueError("Invalid HTTP/HTTPS URL")
        return kind, value

    if kind == "domain":
        domain = value.rstrip(".").lower()
        if len(domain) > 253 or not re.fullmatch(
            r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)(?:\.(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?))*",
            domain
        ):
            raise ValueError("Invalid domain")
        return kind, domain

    if kind == "filename":
        if "/" in value or "\\" in value:
            raise ValueError("Filename IOC cannot contain a path")
        return kind, value.lower()

    if kind == "email":
        if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", value):
            raise ValueError("Invalid email IOC")
        return kind, value.lower()

    raise ValueError(f"Unsupported IOC type: {kind}")


def parse_ioc_file(filename: str):
    path = Path(filename)
    if not path.is_file():
        raise FileNotFoundError(filename)

    suffix = path.suffix.lower()

    if suffix == ".csv":
        with path.open(newline="", encoding="utf-8-sig") as f:
            for row in csv.DictReader(f):
                value = row.get("value") or row.get("indicator")
                if value:
                    yield {
                        "value": value.strip(),
                        "type": row.get("type", "auto"),
                        "source": row.get("source", str(path)),
                        "severity": row.get("severity", "unknown")
                    }
        return

    if suffix in (".json", ".stix"):
        data = json.loads(path.read_text(encoding="utf-8"))

        entries = data if isinstance(data, list) else data.get(
            "indicators", data.get("objects", [])
        )

        for item in entries:
            if not isinstance(item, dict):
                continue

            value = item.get("value") or item.get("indicator")
            kind = item.get("type", "auto")

            # Basic STIX pattern extraction.
            pattern = item.get("pattern", "")
            if not value and pattern:
                match = re.search(
                    r"""(?:MD5|SHA-1|SHA-256|domain-name:value|url:value|ipv4-addr:value|ipv6-addr:value)\s*=\s*['"]([^'"]+)['"]""",
                    pattern,
                    re.IGNORECASE
                )
                if match:
                    value = match.group(1)
                    if "SHA-256" in pattern:
                        kind = "sha256"
                    elif "SHA-1" in pattern:
                        kind = "sha1"
                    elif "MD5" in pattern:
                        kind = "md5"
                    elif "domain-name" in pattern:
                        kind = "domain"
                    elif "url:" in pattern:
                        kind = "url"
                    else:
                        kind = "ip"

            if value:
                yield {
                    "value": value,
                    "type": kind,
                    "source": str(path),
                    "severity": item.get("severity", "unknown")
                }
        return

    for line in path.read_text(encoding="utf-8-sig").splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            yield {
                "value": line,
                "type": "auto",
                "source": str(path),
                "severity": "unknown"
            }
