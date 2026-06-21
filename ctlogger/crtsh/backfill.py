from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import TYPE_CHECKING

from tqdm import tqdm

from ctlogger.config import Settings
from ctlogger.crtsh.http_client import CrtShHttpClient
from ctlogger.crtsh.pg_client import CrtShPgClient
from ctlogger.ctlogs.backfill import run_ctlogs_backfill
from ctlogger.dns.filter import ParkingFilter
from ctlogger.dns.ingest import upsert_domain_if_allowed
from ctlogger.domains import parse_name_value
from ctlogger.storage.db import DomainStore

if TYPE_CHECKING:
    from ctlogger.web.event_bus import DashboardEventBus
else:
    DashboardEventBus = object  # noqa: N806


def iter_date_chunks(
    *,
    lookback_days: int,
    chunk_days: int,
    end: datetime | None = None,
) -> list[tuple[datetime, datetime]]:
    end_dt = end or datetime.now(timezone.utc)
    start_dt = end_dt - timedelta(days=lookback_days)
    chunks: list[tuple[datetime, datetime]] = []
    cursor = start_dt
    while cursor < end_dt:
        chunk_end = min(cursor + timedelta(days=chunk_days), end_dt)
        chunks.append((cursor, chunk_end))
        cursor = chunk_end
    return chunks


def _chunk_iso(value: datetime) -> str:
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc).replace(microsecond=0).isoformat()


def run_backfill(
    settings: Settings,
    store: DomainStore,
    *,
    source: str | None = None,
    limit: int | None = None,
    event_bus: DashboardEventBus | None = None,
    tlds: list[str] | None = None,
    exclude_wildcards: bool | None = None,
    dns_filter_enabled: bool | None = None,
) -> dict[str, int]:
    source_name = source or settings.crtsh.source
    active_tlds = tlds if tlds is not None else settings.tlds
    wildcard_filter = (
        exclude_wildcards
        if exclude_wildcards is not None
        else settings.filters.exclude_wildcards
    )
    use_dns_filter = (
        dns_filter_enabled
        if dns_filter_enabled is not None
        else settings.dns_filter.enabled or settings.dns_filter.enabled_on_backfill
    )
    totals = {
        "rows": 0,
        "domains": 0,
        "skipped_chunks": 0,
        "failed_chunks": 0,
        "skipped_logs": 0,
        "failed_logs": 0,
        "skipped_parked": 0,
    }

    parking_filter: ParkingFilter | None = None
    if use_dns_filter:
        parking_filter = ParkingFilter(settings, store)

    try:
        if limit is not None:
            print(f"Smoke test mode: fetching at most {limit} certificate rows.")

        if source_name == "ctlogs":
            return run_ctlogs_backfill(
                settings,
                store,
                limit=limit,
                event_bus=event_bus,
                parking_filter=parking_filter,
                tlds=active_tlds,
                exclude_wildcards=wildcard_filter,
            )

        if source_name == "http":
            print(
                "WARNING: HTTP backfill may return truncated results for large TLDs. "
                "Use postgresql source for complete coverage."
            )
            return _run_http_backfill(
                settings,
                store,
                totals,
                limit=limit,
                parking_filter=parking_filter,
                tlds=active_tlds,
                exclude_wildcards=wildcard_filter,
            )

        return _run_pg_backfill(
            settings,
            store,
            totals,
            limit=limit,
            parking_filter=parking_filter,
            tlds=active_tlds,
            exclude_wildcards=wildcard_filter,
        )
    finally:
        if parking_filter is not None:
            parking_filter.close()


def _process_rows(
    settings: Settings,
    store: DomainStore,
    totals: dict[str, int],
    rows: list,
    *,
    parking_filter: ParkingFilter | None = None,
    tlds: list[str] | None = None,
    exclude_wildcards: bool | None = None,
) -> None:
    active_tlds = tlds if tlds is not None else settings.tlds
    wildcard_filter = (
        exclude_wildcards
        if exclude_wildcards is not None
        else settings.filters.exclude_wildcards
    )
    for row in rows:
        totals["rows"] += 1
        parsed = parse_name_value(
            row.name_value,
            tlds=active_tlds,
            exclude_wildcards=wildcard_filter,
            exclude_suffixes=settings.filters.exclude_suffixes,
        )
        for domain in parsed:
            upsert_domain_if_allowed(
                store,
                parking_filter,
                domain,
                first_seen=row.first_seen,
                source="crtsh",
                issuer_ca=row.issuer_name,
                totals=totals,
                for_backfill=True,
            )


def _run_pg_backfill(
    settings: Settings,
    store: DomainStore,
    totals: dict[str, int],
    *,
    limit: int | None = None,
    parking_filter: ParkingFilter | None = None,
    tlds: list[str] | None = None,
    exclude_wildcards: bool | None = None,
) -> dict[str, int]:
    active_tlds = tlds if tlds is not None else settings.tlds
    wildcard_filter = (
        exclude_wildcards
        if exclude_wildcards is not None
        else settings.filters.exclude_wildcards
    )
    pg = CrtShPgClient(settings.crtsh.postgresql)

    if limit is not None:
        for tld in active_tlds:
            try:
                rows = pg.fetch_sample(tld=tld, limit=limit - totals["rows"])
            except RuntimeError as exc:
                print(f"ERROR: {exc}")
                print("Tip: crt.sh PG may be blocked from your network. Try:")
                print("  python scripts/certstream_smoke.py 30")
                print("  python scripts/seed_sample.py")
                totals["failed_chunks"] += 1
                return totals
            _process_rows(
                settings,
                store,
                totals,
                rows,
                parking_filter=parking_filter,
                tlds=active_tlds,
                exclude_wildcards=wildcard_filter,
            )
            if totals["rows"] >= limit:
                break
        return totals

    chunks = iter_date_chunks(
        lookback_days=settings.lookback_days,
        chunk_days=settings.crtsh.postgresql.chunk_days,
    )

    for tld in active_tlds:
        for chunk_start, chunk_end in chunks:
            start_iso = _chunk_iso(chunk_start)
            end_iso = _chunk_iso(chunk_end)
            if store.is_chunk_completed(tld=tld, chunk_start=start_iso, chunk_end=end_iso):
                totals["skipped_chunks"] += 1
                continue

            store.mark_chunk_started(tld=tld, chunk_start=start_iso, chunk_end=end_iso)
            rows_processed = 0
            try:
                iterator = pg.iter_chunk(
                    tld=tld,
                    chunk_start=chunk_start,
                    chunk_end=chunk_end,
                )
                for row in tqdm(
                    iterator,
                    desc=f".{tld} {start_iso[:10]}",
                    unit="rows",
                    leave=False,
                ):
                    totals["rows"] += 1
                    rows_processed += 1
                    parsed = parse_name_value(
                        row.name_value,
                        tlds=active_tlds,
                        exclude_wildcards=wildcard_filter,
                        exclude_suffixes=settings.filters.exclude_suffixes,
                    )
                    for domain in parsed:
                        upsert_domain_if_allowed(
                            store,
                            parking_filter,
                            domain,
                            first_seen=row.first_seen,
                            source="crtsh",
                            issuer_ca=row.issuer_name,
                            totals=totals,
                            for_backfill=True,
                        )
                store.mark_chunk_completed(
                    tld=tld,
                    chunk_start=start_iso,
                    chunk_end=end_iso,
                    rows_processed=rows_processed,
                )
            except RuntimeError as exc:
                totals["failed_chunks"] += 1
                store.mark_chunk_failed(
                    tld=tld,
                    chunk_start=start_iso,
                    chunk_end=end_iso,
                    error_message=str(exc),
                )
                print(f"Chunk failed for .{tld} {start_iso}..{end_iso}: {exc}")

    return totals


def _run_http_backfill(
    settings: Settings,
    store: DomainStore,
    totals: dict[str, int],
    *,
    limit: int | None = None,
    parking_filter: ParkingFilter | None = None,
    tlds: list[str] | None = None,
    exclude_wildcards: bool | None = None,
) -> dict[str, int]:
    active_tlds = tlds if tlds is not None else settings.tlds
    wildcard_filter = (
        exclude_wildcards
        if exclude_wildcards is not None
        else settings.filters.exclude_wildcards
    )
    client = CrtShHttpClient(settings.crtsh.http)
    since = datetime.now(timezone.utc) - timedelta(days=settings.lookback_days)

    for tld in active_tlds:
        rows, truncated = client.fetch_tld(tld, since=since, limit=limit)
        if truncated:
            print(f"WARNING: crt.sh HTTP results for .{tld} may be truncated.")
        for row in tqdm(rows, desc=f".{tld} http", unit="rows"):
            totals["rows"] += 1
            parsed = parse_name_value(
                row.name_value,
                tlds=active_tlds,
                exclude_wildcards=wildcard_filter,
                exclude_suffixes=settings.filters.exclude_suffixes,
            )
            for domain in parsed:
                upsert_domain_if_allowed(
                    store,
                    parking_filter,
                    domain,
                    first_seen=row.entry_timestamp,
                    source="crtsh",
                    issuer_ca=row.issuer_name,
                    totals=totals,
                    for_backfill=True,
                )
            if limit is not None and totals["rows"] >= limit:
                return totals

    return totals
