# CTlogger

Certificate Transparency domain scanner for marketing and research. CTlogger backfills recent domains from crt.sh (PostgreSQL replica), direct CT log APIs, or CertStream, with a local web dashboard.

## What it does

- **Backfill** — historical domains via crt.sh PostgreSQL (TLD-filtered), direct CT log tail crawl, or crt.sh HTTP fallback
- **Monitor** — stream new certificates from CertStream and store matching domains
- **Dashboard** — browse stats, filter domains, watch a live feed, export CSV
- **DNS parking filter** — skip parked/for-sale domains at ingest via DNS checks; `purge-parked` cleans existing rows

## Important limitations

- CT shows when a domain received a **public TLS certificate**, not WHOIS registration date
- Only domains with HTTPS certificates appear
- Wildcard certs (`*.example.ai`) prove the base domain exists but not individual subdomains
- crt.sh PostgreSQL is a shared public resource with connection limits; large TLD backfills can take hours
- The crt.sh **HTTP API truncates large result sets** — use PostgreSQL backfill for completeness
- **Direct CT log crawl** (`--source ctlogs`) cannot filter by TLD at the API — it scans log entries locally and is much slower than crt.sh PG for TLD-targeted history; storage for domain rows only is typically **~100 MB–1 GB** for `.ai` over 6 months
- CT log tail crawl for 180 days may scan millions of entries across 30+ logs and take hours or days depending on TLD popularity and rate limits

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
# Backfill last 6 months (PostgreSQL — complete TLD-filtered data)
python ctlogger.py backfill

# Direct CT log API tail crawl (no crt.sh dependency)
python ctlogger.py backfill --source ctlogs

# Smoke test: fetch only 10 recent cert rows (fast)
python ctlogger.py backfill --limit 10
python ctlogger.py backfill --source ctlogs --limit 10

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

# Remove infra noise already stored (uses filters.exclude_suffixes)
python ctlogger.py purge --dry-run
python ctlogger.py purge

# Remove parked/reseller domains (DNS check per apex; resumable via apex_dns cache)
python ctlogger.py purge-parked --dry-run
python ctlogger.py purge-parked
python ctlogger.py purge-parked --quiet   # no progress bar
python ctlogger.py purge-parked --dry-run --sample 100 --seed 42   # random subset for testing
```

Open `http://127.0.0.1:8080/` after running `serve`.

## Configuration

See [`config.sample.json`](config.sample.json). Key options:

| Key | Description |
|-----|-------------|
| `tlds` | List of TLDs to track (without dot) |
| `lookback_days` | Historical window for backfill (default 180) |
| `crtsh.source` | `postgresql` (default) or `http` |
| `crtsh.postgresql.chunk_days` | Date chunk size for resumable crt.sh backfill |
| `ctlogs.batch_size` | Entries per `get-entries` request (default 32) |
| `ctlogs.rate_limit_seconds` | Delay between CT log API requests |
| `ctlogs.log_ids` | Optional allowlist of log IDs/URLs (null = all usable logs) |
| `web.host` / `web.port` | Dashboard bind address |
| `filters.exclude_wildcards` | Skip `*.domain` entries |
| `filters.exclude_suffixes` | Drop hostnames under infra/platform suffixes (keeps netlify/vercel/heroku by default) |
| `dns_filter.enabled` | Skip parked domains on live CertStream ingest (default true) |
| `dns_filter.enabled_on_backfill` | Apply DNS filter during backfill (default false — use `purge-parked` instead) |
| `dns_filter.resolvers` | DNS resolver list; `["system"]` uses your router/ISP via OS defaults |
| `dns_filter.rate_limit_seconds` | Min delay between DNS lookups (default 0.1) |

Environment override: set `CTLOGGER_CONFIG` to a JSON string.

## Tests

```bash
pytest
```

## Project layout

```
ctlogger/          Python package
  ctlogs/          Direct CT log API client, parser, and crawler
  crtsh/           crt.sh backfill clients
  certstream/      Live CertStream monitor
ctlogger.py        CLI entry point
scripts/           Smoke tests (pg, certstream, ctlogs)
tests/             pytest suite
data/              SQLite database (created at runtime)
```

## Data sources

| Source | Use |
|--------|-----|
| crt.sh PostgreSQL (`crt.sh:5432`, user `guest`) | Complete TLD-filtered historical backfill |
| CT log APIs (`--source ctlogs`) | Direct RFC 6962 crawl; resumable per-log checkpoints |
| CertStream | Real-time certificate firehose |
| crt.sh HTTP API | Optional fallback only |
