import csv
import ipaddress
import json
import re
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

HASH_PATTERNS = {
    "md5": re.compile(r"^[a-fA-F0-9]{32}$"),
    "sha1": re.compile(r"^[a-fA-F0-9]{40}$"),
    "sha256": re.compile(r"^[a-fA-F0-9]{64}$"),
}

DOMAIN_PATTERN = re.compile(
    r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)"
    r"(?:\.(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?))*",
    re.IGNORECASE,
)
KNOWN_FILE_EXTENSIONS = {
    "exe", "dll", "sys", "scr", "com", "bat", "cmd", "ps1", "vbs",
    "js", "jse", "hta", "msi", "jar", "py", "sh", "bin", "elf",
    "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "zip",
    "7z", "rar", "gz", "tar", "png", "jpg", "jpeg", "gif", "txt",
}

# Suffixes that are both a file extension and a top-level domain. A bare
# "example.com" is far more likely to be a domain than a DOS executable,
# so auto-detection tries the domain first for these.
AMBIGUOUS_TOP_LEVEL_DOMAINS = {"com", "zip", "sh", "py"}



def normalize_ioc(value: str, kind: str = "auto"):
    value = str(value).strip()
    if not value:
        raise ValueError("Empty IOC")

    kind = str(kind or "auto").strip().lower()
    if kind == "auto":
        for name, pattern in HASH_PATTERNS.items():
            if pattern.fullmatch(value):
                return name, value.lower()

        try:
            return "ip", str(ipaddress.ip_address(value))
        except ValueError:
            pass

        if "://" in value:
            return normalize_ioc(value, "url")
        if "@" in value:
            return normalize_ioc(value, "email")

        if "/" not in value and "\\" not in value and "." in value:
            suffix = value.rsplit(".", 1)[-1].lower()
            if suffix not in KNOWN_FILE_EXTENSIONS or suffix in AMBIGUOUS_TOP_LEVEL_DOMAINS:
                try:
                    return normalize_ioc(value, "domain")
                except ValueError:
                    pass

        return normalize_ioc(value, "filename")

    if kind in HASH_PATTERNS:
        if not HASH_PATTERNS[kind].fullmatch(value):
            raise ValueError(f"Invalid {kind} hash")
        return kind, value.lower()

    if kind == "ip":
        return kind, str(ipaddress.ip_address(value))

    if kind == "url":
        parsed = urlsplit(value)
        if parsed.scheme.lower() not in ("http", "https") or not parsed.hostname:
            raise ValueError("Invalid HTTP/HTTPS URL")
        if parsed.username is not None or parsed.password is not None:
            raise ValueError("URLs containing credentials are not accepted")
        try:
            port = parsed.port
        except ValueError as exc:
            raise ValueError("Invalid URL port") from exc
        hostname = parsed.hostname.lower()
        if ":" in hostname:
            hostname = f"[{hostname}]"
        netloc = hostname if port is None else f"{hostname}:{port}"
        return kind, urlunsplit((
            parsed.scheme.lower(),
            netloc,
            parsed.path or "/",
            parsed.query,
            ""
        ))

    if kind == "domain":
        domain = value.rstrip(".").lower()
        if len(domain) > 253 or not DOMAIN_PATTERN.fullmatch(domain):
            raise ValueError("Invalid domain")
        return kind, domain

    if kind == "filename":
        if "/" in value or "\\" in value or "\0" in value:
            raise ValueError("Filename IOC cannot contain a path")
        if value in (".", ".."):
            raise ValueError("Invalid filename IOC")
        return kind, value.lower()

    if kind == "email":
        if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", value):
            raise ValueError("Invalid email IOC")
        return kind, value.lower()

    raise ValueError(f"Unsupported IOC type: {kind}")


def _stix_pattern_ioc(pattern):
    if not isinstance(pattern, str):
        return None

    checks = (
        (r"file:hashes\.(?:'SHA-256'|SHA-256)\s*=\s*'([^']+)'", "sha256"),
        (r"file:hashes\.(?:'SHA-1'|SHA-1)\s*=\s*'([^']+)'", "sha1"),
        (r"file:hashes\.MD5\s*=\s*'([^']+)'", "md5"),
        (r"domain-name:value\s*=\s*'([^']+)'", "domain"),
        (r"url:value\s*=\s*'([^']+)'", "url"),
        (r"ipv[46]-addr:value\s*=\s*'([^']+)'", "ip"),
        (r"email-addr:value\s*=\s*'([^']+)'", "email"),
    )
    for expression, kind in checks:
        match = re.search(expression, pattern, re.IGNORECASE)
        if match:
            return {"value": match.group(1), "type": kind}
    return None


def parse_ioc_file(filename: str):
    path = Path(filename)
    if not path.is_file():
        raise FileNotFoundError(filename)

    suffix = path.suffix.lower()
    if suffix == ".csv":
        with path.open(newline="", encoding="utf-8-sig") as stream:
            for row in csv.DictReader(stream):
                normalized_row = {str(key).strip().lower(): value for key, value in row.items() if key}
                value = normalized_row.get("value") or normalized_row.get("indicator")
                if value:
                    yield {
                        "value": value.strip(),
                        "type": normalized_row.get("type") or "auto",
                        "source": normalized_row.get("source") or str(path),
                        "severity": normalized_row.get("severity") or "unknown",
                    }
        return

    if suffix in (".json", ".stix"):
        data = json.loads(path.read_text(encoding="utf-8-sig"))
        if isinstance(data, list):
            entries = data
        elif isinstance(data, dict):
            if "value" in data or "indicator" in data:
                entries = [data]
            else:
                entries = data.get("indicators", data.get("objects", []))
        else:
            raise ValueError("IOC JSON must be an object or array")

        if not isinstance(entries, list):
            raise ValueError("IOC JSON indicators/objects must be an array")

        for item in entries:
            if not isinstance(item, dict):
                continue
            value = item.get("value") or item.get("indicator")
            kind = item.get("type", "auto")
            if not value:
                extracted = _stix_pattern_ioc(item.get("pattern"))
                if extracted:
                    value = extracted["value"]
                    kind = extracted["type"]
            if value:
                yield {
                    "value": str(value),
                    "type": str(kind),
                    "source": str(item.get("source") or item.get("name") or path),
                    "severity": str(item.get("severity", "unknown")),
                }
        return

    for line in path.read_text(encoding="utf-8-sig").splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            yield {
                "value": line,
                "type": "auto",
                "source": str(path),
                "severity": "unknown",
            }
