# Architecture

## Layers

1. CLI and dashboard interfaces.
2. FastAPI service.
3. Shared Python inspection engine.
4. IOC normalization and SQLite storage.
5. Local file hashing and matching.
6. External threat intelligence providers.

## Trust boundaries

- Local scanning is offline-capable.
- VirusTotal lookups are explicit external operations.
- Provider credentials remain server-side.
- File uploads and execution are not enabled.
- Quarantine requires a separate, verified implementation.

## IOC types

MD5, SHA1, SHA256, URL, domain, IP, email and filename.

## Planned extensions

- YARA rules.
- STIX/TAXII feed integrations.
- File metadata inspection.
- Archive inspection.
- Quarantine.
- Scheduled scans.
- Additional threat intelligence providers.
