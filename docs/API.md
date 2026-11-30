# VT Inspector API contract

The production Cloudflare API is rooted at `/api/v1`. Browser requests should use the same origin as the dashboard and be protected by Cloudflare Access. Machine clients may use `Authorization: Bearer <API_TOKEN>`.

## IOC records

### Create or update

`POST /iocs`

```json
{
  "value": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
  "type": "sha256",
  "source": "manual",
  "severity": "high"
}
```

Supported types: `auto`, `md5`, `sha1`, `sha256`, `url`, `domain`, `ip`, `email`, `filename`. Supported severities: `critical`, `high`, `medium`, `low`, `informational`, `unknown`.

### List and filter

`GET /iocs?limit=100&offset=0&type=domain&search=example`

Returns `{ "items": [...], "limit": 100, "offset": 0 }`.

### Match an indicator

`GET /iocs/lookup?type=auto&value=example.com`

Returns `{ "matched": true|false, "ioc": {...}|null }`.

### Import

`POST /iocs/import`

- JSON: `{ "items": [{ "value": "...", "type": "auto", "source": "feed", "severity": "medium" }] }`
- Multipart: upload a file in the `file` field.
- Supported files: CSV with `value` or `indicator` column, JSON IOC arrays, STIX JSON bundles, and newline-delimited text.
- Maximum: 1,000 indicators per import and 5 MiB per uploaded feed file.
- Response: `{ "imported": number, "rejected": number, "errors": [{ "index": number, "error": string }] }`.

`DELETE /iocs/:id` removes one IOC.

## File scans

### Submit

`POST /scans` with multipart field `file`.

The configured upload limit defaults to 20 MiB. The response is HTTP 202:

```json
{
  "scan_id": "uuid",
  "filename": "sample.bin",
  "size_bytes": 12345,
  "status": "queued"
}
```

### History and details

- `GET /scans?limit=25` — recent scan summaries.
- `GET /scans/:id` — scan metadata and structured result.
- `GET /scans/:id/report` — report containing indicator matches and static-analysis findings.
- `DELETE /scans/:id` — delete scan metadata and associated uploaded/quarantined objects.

Scan states: `queued`, `running`, `completed`, `failed`, `deleted`.

Verdicts:
- `malicious`: a local IOC matched.
- `suspicious`: static heuristics found a notable signal, such as high entropy or a file-extension/signature mismatch.
- `no_match`: no configured IOC or notable heuristic matched.
- `error`: analysis failed.

A `no_match` verdict does not establish that a file is safe. Entropy and file-signature findings are heuristic signals, not malware proof.

The cloud engine calculates SHA-1 and SHA-256, detects selected file signatures, estimates Shannon entropy, checks selected extension/signature pairs, and matches SHA-1/SHA-256/filename IOCs. The local Python engine also calculates MD5 and can scan local directories.

## Quarantine

Files with `malicious` or `suspicious` verdicts are moved into private R2 quarantine.

- `GET /quarantine` — list quarantined files.
- `GET /quarantine/:scan_id/download` — download a quarantined file as an attachment after authorization.
- `DELETE /quarantine/:scan_id` — permanently purge the quarantined file.

Quarantine download is intentionally explicit. The service never executes uploaded or quarantined files.

## Intelligence enrichment

`POST /intelligence/virustotal`

```json
{
  "type": "sha256",
  "indicator": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
}
```

Supported types: `hash`, `md5`, `sha1`, `sha256`, `url`, `ip`, `domain`.

This is an explicit lookup. The queried indicator is disclosed to VirusTotal; uploaded file bytes are never sent.

## Dashboard and audit

- `GET /health` — public health check and IOC count.
- `GET /stats` — IOC, scan, detection, and active-scan counters.
- `GET /audit?limit=50` — recent IOC and scan lifecycle events.

## Errors

API errors use JSON: `{ "error": "message" }`. Common statuses include 400 for invalid input, 401 for missing/invalid authentication, 404 for missing resources, 413 for oversized uploads, 429 for provider rate limiting, 500 for internal failures, and 503 when VirusTotal is not configured.
