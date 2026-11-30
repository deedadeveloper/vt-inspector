# VT Inspector

VT Inspector is a graphical, cross-platform security intelligence and local file-inspection application. Its primary user experience is a visual dashboard: users should not need a terminal, shell commands, or programming knowledge to operate it.

## Product principles

- **GUI first:** everyday tasks are performed through the application interface.
- **Local by default:** file inspection and local IOC matching run against the user's local intelligence database.
- **Offline-capable core:** local scanning and IOC matching do not require an internet connection.
- **Explainable results:** detections should show what matched, where it was found, and what the result means.
- **Explicit external lookups:** VirusTotal enrichment is a deliberate action, never an automatic file upload.

## Current engine capabilities

- MD5, SHA1 and SHA256 calculation.
- Local IOC matching and SQLite storage.
- Text, CSV and JSON IOC ingestion.
- Basic STIX indicator pattern ingestion.
- Recursive directory scanning.
- VirusTotal API v3 lookup provider.
- REST API used by the graphical dashboard.

## Development setup

The Python backend provides the scanning and intelligence services. The React application is the user-facing product.

### Backend

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
uvicorn apps.api.main:app --host 127.0.0.1 --port 8000 --reload
```

API documentation during development: http://localhost:8000/docs

### Graphical application

```bash
cd apps/dashboard
npm install
npm run dev
```

For local Python API development, set `VITE_API_URL=http://localhost:8000` in the dashboard environment. The deployed Cloudflare dashboard uses the same-origin `/api/v1` API by default.

### Local API authentication (optional)

The local API binds to `127.0.0.1` only. To also require a token, set the
same value in both environments before starting the backend and dashboard:

```bash
export VT_INSPECTOR_API_TOKEN="a-long-random-token"
export VITE_API_TOKEN="$VT_INSPECTOR_API_TOKEN"
```

With no token set, the API accepts unauthenticated requests from the local
machine only. Never set `VITE_API_TOKEN` for the deployed Cloudflare
dashboard: it is served by the Worker, which uses Cloudflare Access JWT
validation instead (see `cloudflare/README.md`).

### Docker

```bash
docker build -f deployment/Dockerfile -t vt-inspector .
docker run --network host vt-inspector
```

The image listens on `127.0.0.1:8000` inside the container, so a published
port (`-p 8000:8000`) cannot reach it; use host networking on Linux or run
the API on the host for local development.

## Cloudflare deployment

The repository includes a Cloudflare Workers backend in `cloudflare/`, a D1 migration, R2 and Queue bindings, and a Workers Static Assets configuration for the React dashboard. See [Cloudflare deployment instructions](cloudflare/README.md) before connecting the repository to Workers Builds. The Worker API uses Cloudflare Access JWT validation for browser sessions; service clients may use a Worker secret.

## VirusTotal configuration

Set `VT_API_KEY` in the backend environment. Never place this key in frontend code or commit it to Git.

## Important limitations

A clean local scan means only that no matching indicator was found in the local IOC database. It does not prove a file is safe.

The current scanner does not execute files, inspect runtime behavior, or provide antivirus-grade protection. No files are uploaded to VirusTotal by the local scanner.

External IOC lookups may expose queried indicators to VirusTotal and its dataset. Do not query confidential or personally identifiable indicators without authorization. VirusTotal API access is subject to the account's license and usage terms.

## Interface direction

The graphical application is the product, not a wrapper around a command-line workflow. The interface is being developed around a security overview, guided file and folder scans, threat intelligence management, understandable detection details, scan history, quarantine, and settings.
