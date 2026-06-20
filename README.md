# CTlogger

Certificate Transparency domain scanner for marketing and research. CTlogger backfills recent domains from crt.sh (PostgreSQL replica) and monitors new certificates in real time via CertStream, with a local web dashboard.

## What it does

- **Backfill** — query crt.sh PostgreSQL in weekly date chunks for complete TLD coverage (avoids HTTP API truncation)
- **Monitor** — stream new certificates from CertStream and store matching domains
- **Dashboard** — browse stats, filter domains, watch a live feed, export CSV

## Important limitations

- CT shows when a domain received a **public TLS certificate**, not WHOIS registration date
- Only domains with HTTPS certificates appear
- Wildcard certs (`*.example.ai`) prove the base domain exists but not individual subdomains
- crt.sh PostgreSQL is a shared public resource with connection limits; large TLD backfills can take hours
- The crt.sh **HTTP API truncates large result sets** — use PostgreSQL backfill for completeness

## Setup

```bash
python -m venv .venv
.venv\Scripts\activate        # Windows
pip install -r requirements.txt
pip install -r requirements-dev.txt
copy config.sample.json config.json
```

Edit `config.json` and set your target TLDs (e.g. `"tlds": ["ai"]`).

## Usage

```bash
# Backfill last 6 months (PostgreSQL — complete data)
python ctlogger.py backfill

# Smoke test: fetch only 10 recent cert rows (fast, skips chunk tracking)
python ctlogger.py backfill --limit 10

# HTTP fallback (may truncate — not recommended)
python ctlogger.py backfill --source http

# Live monitor only (headless)
python ctlogger.py monitor

# Web dashboard + background monitor
python ctlogger.py serve

# Dashboard without monitor
python ctlogger.py serve --no-monitor

# Export and stats
python ctlogger.py export --output domains.csv
python ctlogger.py stats
```

Open `http://127.0.0.1:8080/` after running `serve`.

## Configuration

See [`config.sample.json`](config.sample.json). Key options:

| Key | Description |
|-----|-------------|
| `tlds` | List of TLDs to track (without dot) |
| `lookback_days` | Historical window for backfill (default 180) |
| `crtsh.source` | `postgresql` (default) or `http` |
| `crtsh.postgresql.chunk_days` | Date chunk size for resumable backfill |
| `web.host` / `web.port` | Dashboard bind address |
| `filters.exclude_wildcards` | Skip `*.domain` entries |

Environment override: set `CTLOGGER_CONFIG` to a JSON string.

## Tests

```bash
pytest
```

## Project layout

```
ctlogger/          Python package
ctlogger.py        CLI entry point
tests/             pytest suite
data/              SQLite database (created at runtime)
```

## Data sources

| Source | Use |
|--------|-----|
| crt.sh PostgreSQL (`crt.sh:5432`, user `guest`) | Complete historical backfill |
| CertStream | Real-time certificate firehose |
| crt.sh HTTP API | Optional fallback only |
