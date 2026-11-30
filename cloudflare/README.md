# VT Inspector on Cloudflare

This is the Cloudflare-native application backend. It is intentionally separate from the Python engine because Workers do not have unrestricted access to a host machine's filesystem or a local SQLite database.

## Architecture

- **Workers:** authenticated JSON API and static dashboard delivery.
- **D1:** IOC records, scan jobs, scan results, and audit events.
- **R2:** uploaded file objects, private by default.
- **Queues:** asynchronous file-analysis jobs.
- **VirusTotal:** optional, explicit indicator enrichment. File bytes are never sent to VirusTotal.

The Python engine remains the local scanning companion for files and directories on a user's own device. Cloud scans analyze files explicitly uploaded by the user. The full request/response contract is in [docs/API.md](../docs/API.md).

## API

All routes below are under `/api/v1`. Except health, requests require a valid Cloudflare Access JWT (recommended for browser users) or `Authorization: Bearer <API_TOKEN>` (service/API clients).

| Method | Route | Purpose |
|---|---|---|
| GET | `/health` | Public service health and IOC count |
| GET | `/stats` | Dashboard counters |\n| GET | `/audit` | Recent IOC and scan audit events |
| GET | `/iocs` | List/filter indicators |\n| GET | `/iocs/lookup` | Match a normalized indicator |
| POST | `/iocs` | Add or update one indicator |
| POST | `/iocs/import` | Import 1–1000 indicators from JSON, STIX JSON, CSV, or text (multipart `file` or JSON body) |
| DELETE | `/iocs/:id` | Delete an indicator |
| POST | `/scans` | Upload a file as multipart field `file` and enqueue analysis |
| GET | `/scans` | Recent scan history |
| GET | `/scans/:id` | Scan detail and result |
| GET | `/scans/:id/report` | Scan report and indicator matches |
| DELETE | `/scans/:id` | Delete scan metadata and any associated private objects |\n| GET | `/quarantine` | List malicious and suspicious files held privately |\n| GET | `/quarantine/:id/download` | Download a quarantined object after authenticated review |\n| DELETE | `/quarantine/:id` | Permanently purge a quarantined object |
| POST | `/intelligence/virustotal` | Explicit VirusTotal lookup |

Cloud scans calculate SHA-1 and SHA-256, identify common file signatures, estimate Shannon entropy, flag extension/signature mismatches, and match hashes plus filename indicators against D1. Uploads with a `malicious` or `suspicious` verdict are moved to a private R2 quarantine for review. Other uploaded objects are deleted after successful analysis. Quarantine objects remain until explicitly purged. MD5 indicators remain importable and are matched by the local Python engine; the Workers Web Crypto runtime does not expose MD5 as a supported digest algorithm.

A result of `no_match` means no match in this application's current IOC database. It is not a clean bill of health and must not be presented as proof that a file is safe.

## Cloudflare resources

Create these resources in the Cloudflare dashboard and bind them using the names in `wrangler.jsonc`:

1. D1 database named `vt-inspector`; copy its database ID into `wrangler.jsonc`.
2. R2 bucket named `vt-inspector-files`.
3. Queue named `vt-inspector-scans`.
4. Configure a Cloudflare Access self-hosted application for the dashboard hostname and set Worker variables `CF_ACCESS_TEAM_DOMAIN` and `CF_ACCESS_AUD` to validate its JWTs.
5. Optional Worker secret `API_TOKEN` containing a long, randomly generated service token for non-browser API clients.
6. Optional Worker secret `VT_API_KEY` for explicit VirusTotal lookups.
7. Create the dead-letter queue `vt-inspector-scan-dead-letter` for jobs that exhaust retries.

Apply the checked-in D1 migration before using the API. The migration is in `cloudflare/migrations/0001_init.sql`.

For a browser dashboard, configure `ALLOWED_ORIGIN` to the exact deployed origin instead of `*`. Keep `API_TOKEN` and `VT_API_KEY` as Worker secrets; never put them in Vite variables or frontend bundles.

## Connect the Git repository to Workers Builds

- Repository: `deedadeveloper/vt-inspector`
- Production branch: `main`
- Root directory: repository root
- Build command: `npm run build`
- Deploy command: `npx wrangler deploy`

The build command compiles the existing React dashboard into `apps/dashboard/dist`; the Worker serves it as static assets and routes `/api/v1/*` to the API. Provision the bindings and secrets above before the first production deployment.

## Upload and privacy controls

- Scan uploads default to a 20 MiB maximum and are configurable with `MAX_UPLOAD_BYTES`. IOC feed files are limited to 5 MiB.
- Uploads are stored in a private R2 bucket; there is no public object URL.\n- Malicious and suspicious files are quarantined and require an authenticated download or purge action.
- Uploaded bytes are processed by the scan queue and are not forwarded to VirusTotal.
- VirusTotal lookups are explicit and may disclose the queried indicator to VirusTotal.
- Use a unique API token for each deployment and rotate it if exposed.
- Restrict the CORS origin before exposing the dashboard to users.

## Current scope and known boundaries

This Cloudflare service provides IOC management, asynchronous uploaded-file hashing, local IOC matching, scan history, reports, and optional VirusTotal lookups. It does not inspect a remote user's local disk, execute files, provide behavioral sandboxing, run YARA, unpack archives, or perform antivirus-grade detection. Those capabilities require additional engines and/or a trusted local agent. The Python scanner is the local-filesystem component.
