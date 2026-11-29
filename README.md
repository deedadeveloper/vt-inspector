# VT Inspector

Cross-platform IOC-driven security intelligence and local file scanning platform.

## Current capabilities

- MD5, SHA1 and SHA256 calculation.
- Local IOC matching.
- SQLite IOC storage.
- Text, CSV and JSON IOC ingestion.
- Basic STIX indicator pattern ingestion.
- Recursive directory scanning.
- VirusTotal API v3 lookup provider.
- REST API.
- React dashboard starter.

## Installation

```bash
python -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

## Commands

```bash
vtinspect --help
vtinspect ioc-import indicators.txt
vtinspect scan ./samples
vtinspect scan ./samples --json
vtinspect lookup hash SHA256_VALUE
```

## API

```bash
uvicorn apps.api.main:app --reload
```

API documentation: http://localhost:8000/docs

## Dashboard

```bash
cd apps/dashboard
npm install
npm run dev
```

Set `VITE_API_URL` to the API server URL when required.

## VirusTotal configuration

Set `VT_API_KEY` in the backend environment.

Never place this key in frontend code or commit it to Git.

## Important limitations

A clean local scan means only that no matching indicator was found in the
local IOC database. It does not prove a file is safe.

This initial scanner does not execute files, inspect their behavior,
or provide antivirus-grade protection.

No files are uploaded to VirusTotal by the local scanner.

External IOC lookups may expose queried indicators to VirusTotal and its
dataset. Do not query confidential or personally identifiable indicators
without authorization.

VirusTotal API access is subject to the account's license and usage terms.
