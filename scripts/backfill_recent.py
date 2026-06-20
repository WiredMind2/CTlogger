#!/usr/bin/env python3
"""Backfill recent domains by paginating crt.sh PG from newest to oldest."""

from __future__ import annotations

import argparse
import time
from datetime import datetime, timezone, timedelta

import psycopg
from psycopg.rows import dict_row

from ctlogger.config import load_settings
from ctlogger.domains import parse_name_value
from ctlogger.storage.db import DomainStore

RECENT_QUERY = """
SELECT
    ca.NAME AS issuer_name,
    cai.NAME_VALUE AS name_value,
    ctle.ENTRY_TIMESTAMP AS first_seen
FROM ct_log_entry ctle
JOIN certificate c ON c.ID = ctle.CERTIFICATE_ID
JOIN certificate_and_identities cai ON cai.CERTIFICATE_ID = c.ID
JOIN ca ON c.ISSUER_CA_ID = ca.ID
WHERE reverse(lower(cai.NAME_VALUE)) LIKE reverse(lower(%(pattern)s))
  AND ctle.ENTRY_TIMESTAMP < %(cursor)s
ORDER BY ctle.ENTRY_TIMESTAMP DESC
LIMIT %(limit)s
"""


def parse_ts(value: datetime | str) -> datetime:
    if isinstance(value, datetime):
        ts = value
    else:
        ts = datetime.fromisoformat(str(value))
    if ts.tzinfo is None:
        ts = ts.replace(tzinfo=timezone.utc)
    return ts.astimezone(timezone.utc)


def run(*, config: str, lookback_days: int, batch_size: int) -> dict[str, int]:
    settings = load_settings(config)
    store = DomainStore(settings.database)
    pg = settings.crtsh.postgresql
    cutoff = datetime.now(timezone.utc) - timedelta(days=lookback_days)
    cursor_ts = datetime.now(timezone.utc) + timedelta(seconds=1)
    totals = {"rows": 0, "domains": 0, "batches": 0}
    started = time.time()

    try:
        for attempt in range(pg.max_retries):
            try:
                conninfo = (
                    f"host={pg.host} port={pg.port} dbname={pg.database} "
                    f"user={pg.user} connect_timeout={pg.connect_timeout_seconds}"
                )
                with psycopg.connect(conninfo, row_factory=dict_row) as conn:
                    conn.autocommit = True
                    while True:
                        with conn.cursor() as cur:
                            cur.execute(
                                RECENT_QUERY,
                                {
                                    "pattern": f"%.{settings.tlds[0]}",
                                    "cursor": cursor_ts,
                                    "limit": batch_size,
                                },
                            )
                            batch = cur.fetchall()

                        if not batch:
                            break

                        oldest: datetime | None = None
                        for row in batch:
                            ts = parse_ts(row["first_seen"])
                            oldest = ts
                            if ts < cutoff:
                                continue
                            totals["rows"] += 1
                            parsed = parse_name_value(
                                str(row.get("name_value", "")),
                                tlds=settings.tlds,
                                exclude_wildcards=settings.filters.exclude_wildcards,
                                exclude_suffixes=settings.filters.exclude_suffixes,
                            )
                            for domain in parsed:
                                result = store.upsert_domain(
                                    domain=domain.domain,
                                    tld=domain.tld,
                                    first_seen=ts,
                                    source="crtsh",
                                    issuer_ca=row.get("issuer_name"),
                                    is_wildcard=domain.is_wildcard,
                                )
                                if result.is_new:
                                    totals["domains"] += 1

                        totals["batches"] += 1
                        elapsed = int(time.time() - started)
                        print(
                            f"batch {totals['batches']}: {len(batch)} rows, "
                            f"oldest={oldest}, new_domains={totals['domains']}, "
                            f"elapsed={elapsed}s"
                        )

                        if oldest is None or oldest < cutoff:
                            break
                        cursor_ts = oldest
                break
            except psycopg.Error as exc:
                if attempt + 1 >= pg.max_retries:
                    raise RuntimeError(
                        f"crt.sh PostgreSQL backfill failed after {pg.max_retries} attempts"
                    ) from exc
                delay = pg.retry_delay_seconds * (attempt + 1)
                print(f"Query failed ({exc}); retrying in {delay}s...")
                time.sleep(delay)
    finally:
        store.close()

    return totals


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", default="config.json")
    parser.add_argument("--days", type=int, default=30)
    parser.add_argument("--batch-size", type=int, default=2000)
    args = parser.parse_args()

    totals = run(config=args.config, lookback_days=args.days, batch_size=args.batch_size)
    print(
        f"Backfill complete: {totals['domains']} new domains from "
        f"{totals['rows']} cert rows in {totals['batches']} batches."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
