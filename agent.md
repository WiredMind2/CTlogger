# CTlogger — Agent Guide

Quick reference for AI agents working in this repository.

## Project

Python CLI + FastAPI dashboard that scans Certificate Transparency logs for domains matching configured TLDs. Data lands in SQLite (`data/domains.db`).

## Architecture

| Layer | Path | Notes |
|-------|------|-------|
| CLI | `ctlogger.py` | `backfill`, `monitor`, `serve`, `export`, `stats`, `purge` |
| Config | `ctlogger/config.py`, `config.json` | TLDs, lookback, crt.sh / CT logs / DNS filter settings |
| Live ingest | `ctlogger/certstream/` | CertStream WebSocket monitor |
| Backfill | `ctlogger/crtsh/`, `ctlogger/ctlogs/` | crt.sh PG/HTTP or direct CT log crawl |
| Storage | `ctlogger/storage/db.py` | SQLite domain store + backfill checkpoints |
| Web UI | `ctlogger/web/` | Jinja2 templates, SSE live feed, dashboard controls API |
| Runtime toggles | `ctlogger/web/runtime_controls.py` | In-memory TLD/filter/source toggles for dashboard |

## Dashboard controls

The dashboard exposes POST/PATCH endpoints under `/api/controls/*` for starting/stopping CertStream and backfill, toggling TLDs, and changing filters at runtime. Changes are in-memory only (lost on restart).

## Conventions

- Match existing style: dataclasses for settings, minimal abstractions, focused diffs.
- TLD matching lives in `ctlogger/domains.py` — do not duplicate suffix logic elsewhere.
- Issuer (`issuer_ca`) is extracted from certs, not configured.
- Prefer crt.sh PostgreSQL for complete historical backfill; HTTP truncates large TLDs.
- Run `pytest` before finishing web or backfill changes.

## Local dev

```bash
python -m venv .venv
pip install -r requirements.txt -r requirements-dev.txt
copy config.sample.json config.json
python ctlogger.py serve
```

Dashboard: `http://127.0.0.1:8080/`

## Deployment (tetrazero)

Production runs on `ssh tetrazero` in `~/CTlogger` via Docker Compose.

```bash
# From dev machine — sync source (preserve server config.json and data volume)
rsync -avz --delete \
  --exclude data/ --exclude .git/ --exclude .venv/ --exclude __pycache__/ \
  --exclude "*.pyc" --exclude backfill.log --exclude config.json \
  ./ tetrazero:~/CTlogger/

# On server — rebuild and restart
ssh tetrazero "cd ~/CTlogger && docker compose build ctlogger && docker compose up -d ctlogger"
```

- Container: `ctlogger-ctlogger-1`, port **8080**
- Host config: `~/CTlogger/config.json` (not overwritten by rsync)
- Data: Docker volume `ctlogger-data` mounted at `/app/data`
- Override: `docker-compose.override.yml` on server may bind-mount config

Health check hits `http://127.0.0.1:8080/api/stats`.

## Useful commands

```bash
pytest
python ctlogger.py backfill --source ctlogs
python ctlogger.py serve --backfill --backfill-source ctlogs
docker compose up -d --build
```
