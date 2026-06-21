from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import TYPE_CHECKING

from tqdm import tqdm

from ctlogger.config import Settings
from ctlogger.ctlogs.client import CTLogClient
from ctlogger.ctlogs.crawler import tail_crawl_log
from ctlogger.ctlogs.log_list import CTLogInfo, fetch_log_list
from ctlogger.dns.ingest import upsert_domain_if_allowed
from ctlogger.domains import parse_cert_domains
from ctlogger.storage.db import DomainStore
from ctlogger.web.event_bus import BackfillProgressEvent, LiveDomainEvent

if TYPE_CHECKING:
    from ctlogger.dns.filter import ParkingFilter
    from ctlogger.web.event_bus import DashboardEventBus

_PROGRESS_FLUSH_EVERY = 250


def run_ctlogs_backfill(
    settings: Settings,
    store: DomainStore,
    *,
    limit: int | None = None,
    event_bus: DashboardEventBus | None = None,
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
    totals = {
        "rows": 0,
        "domains": 0,
        "skipped_chunks": 0,
        "failed_chunks": 0,
        "skipped_logs": 0,
        "failed_logs": 0,
        "skipped_parked": 0,
    }
    cutoff = datetime.now(timezone.utc) - timedelta(days=settings.lookback_days)
    ct_settings = settings.ctlogs

    try:
        logs = fetch_log_list(ct_settings)
    except Exception as exc:
        print(f"ERROR: failed to load CT log list: {exc}")
        totals["failed_logs"] += 1
        return totals

    if not logs:
        print("WARNING: no usable CT logs found in log list.")
        return totals

    print(f"CT log backfill: {len(logs)} logs, cutoff {cutoff.date().isoformat()}")

    log_bar = tqdm(logs, desc="CT logs", unit="log", position=0, dynamic_ncols=True)
    for log_index, log in enumerate(log_bar, start=1):
        log_bar.set_postfix_str(log.description[:40], refresh=False)
        if limit is not None and totals["rows"] >= limit:
            break

        progress = store.get_ct_log_progress(log.log_id)
        client = CTLogClient(log.url, ct_settings)

        try:
            sth = client.get_sth()
        except RuntimeError as exc:
            totals["failed_logs"] += 1
            store.mark_ct_log_failed(
                log_id=log.log_id,
                log_url=log.url,
                log_description=log.description,
                lowest_index=progress["lowest_index"] if progress else 0,
                tree_size=progress["tree_size"] if progress else 0,
                entries_processed=progress["entries_processed"] if progress else 0,
                error_message=str(exc),
            )
            _publish_progress(
                event_bus,
                store,
                log=log,
                log_index=log_index,
                log_count=len(logs),
                entries_processed=progress["entries_processed"] if progress else 0,
                lowest_index=progress["lowest_index"] if progress else 0,
                tree_size=progress["tree_size"] if progress else 0,
                scan_span=0,
                domains_found=totals["domains"],
                status="failed",
            )
            print(f"Log failed {log.description}: {exc}")
            continue

        tree_size = sth.tree_size
        start_index: int | None = None
        min_index = 0

        if progress and progress["status"] == "completed":
            if tree_size <= progress["tree_size"]:
                totals["skipped_logs"] += 1
                continue
            start_index = tree_size - 1
            min_index = progress["tree_size"]
        elif progress and progress["status"] in {"running", "failed"}:
            start_index = max(progress["lowest_index"] - 1, 0)
            tree_size = max(tree_size, progress["tree_size"])
        else:
            start_index = tree_size - 1

        scan_start = start_index if start_index is not None else tree_size - 1
        scan_span = max(scan_start - min_index + 1, 1)

        store.mark_ct_log_started(
            log_id=log.log_id,
            log_url=log.url,
            log_description=log.description,
            lowest_index=scan_start,
            tree_size=tree_size,
            entries_processed=progress["entries_processed"] if progress else 0,
        )

        entries_processed = progress["entries_processed"] if progress else 0
        lowest_index = scan_start
        log_failed = False
        stopped_at_cutoff = False
        entries_in_log = 0

        entry_bar = tqdm(
            total=scan_span,
            desc=f"  {log.description[:38]}",
            unit="entry",
            position=1,
            leave=False,
            dynamic_ncols=True,
        )

        try:
            iterator = tail_crawl_log(
                client=client,
                log_id=log.log_id,
                cutoff=cutoff,
                tree_size=tree_size,
                start_index=start_index,
                min_index=min_index,
                settings=ct_settings,
            )
            for row, state in iterator:
                totals["rows"] += 1
                entries_processed = state.entries_processed
                entries_in_log = state.entries_processed
                lowest_index = state.lowest_index
                stopped_at_cutoff = state.stopped_at_cutoff

                scanned = max(scan_start - lowest_index + 1, 0)
                entry_bar.n = min(scanned, scan_span)
                entry_bar.set_postfix(
                    domains=totals["domains"],
                    idx=lowest_index,
                    refresh=False,
                )
                entry_bar.refresh()

                if row.dns_names:
                    parsed = parse_cert_domains(
                        row.dns_names,
                        tlds=active_tlds,
                        exclude_wildcards=wildcard_filter,
                        exclude_suffixes=settings.filters.exclude_suffixes,
                    )
                    for domain in parsed:
                        result = upsert_domain_if_allowed(
                            store,
                            parking_filter,
                            domain,
                            first_seen=row.not_before,
                            source="ctlogs",
                            issuer_ca=row.issuer_name,
                            totals=totals,
                            for_backfill=True,
                        )
                        if result is not None and result.is_new and event_bus is not None:
                            event_bus.publish_domain(
                                LiveDomainEvent(
                                    domain=domain.domain,
                                    tld=domain.tld,
                                    first_seen=result.first_seen,
                                    source="ctlogs",
                                    issuer_ca=row.issuer_name,
                                    is_wildcard=domain.is_wildcard,
                                )
                            )
                            event_bus.publish_stats(store.get_stats())

                if entries_in_log % _PROGRESS_FLUSH_EVERY == 0:
                    store.mark_ct_log_started(
                        log_id=log.log_id,
                        log_url=log.url,
                        log_description=log.description,
                        lowest_index=lowest_index,
                        tree_size=tree_size,
                        entries_processed=entries_processed,
                    )
                    _publish_progress(
                        event_bus,
                        store,
                        log=log,
                        log_index=log_index,
                        log_count=len(logs),
                        entries_processed=entries_processed,
                        lowest_index=lowest_index,
                        tree_size=tree_size,
                        scan_span=scan_span,
                        domains_found=totals["domains"],
                        status="running",
                    )

                if limit is not None and totals["rows"] >= limit:
                    store.mark_ct_log_started(
                        log_id=log.log_id,
                        log_url=log.url,
                        log_description=log.description,
                        lowest_index=lowest_index,
                        tree_size=tree_size,
                        entries_processed=entries_processed,
                    )
                    entry_bar.close()
                    return totals

                if stopped_at_cutoff:
                    break

            store.mark_ct_log_completed(
                log_id=log.log_id,
                log_url=log.url,
                log_description=log.description,
                lowest_index=lowest_index,
                tree_size=tree_size,
                entries_processed=entries_processed,
            )
            _publish_progress(
                event_bus,
                store,
                log=log,
                log_index=log_index,
                log_count=len(logs),
                entries_processed=entries_processed,
                lowest_index=lowest_index,
                tree_size=tree_size,
                scan_span=scan_span,
                domains_found=totals["domains"],
                status="completed",
            )
        except RuntimeError as exc:
            log_failed = True
            totals["failed_logs"] += 1
            store.mark_ct_log_failed(
                log_id=log.log_id,
                log_url=log.url,
                log_description=log.description,
                lowest_index=lowest_index,
                tree_size=tree_size,
                entries_processed=entries_processed,
                error_message=str(exc),
            )
            _publish_progress(
                event_bus,
                store,
                log=log,
                log_index=log_index,
                log_count=len(logs),
                entries_processed=entries_processed,
                lowest_index=lowest_index,
                tree_size=tree_size,
                scan_span=scan_span,
                domains_found=totals["domains"],
                status="failed",
            )
            print(f"Log failed {log.description}: {exc}")
        finally:
            entry_bar.close()

        if log_failed:
            continue

    if event_bus is not None:
        event_bus.publish_stats(store.get_stats())

    return totals


def _publish_progress(
    event_bus: DashboardEventBus | None,
    store: DomainStore,
    *,
    log: CTLogInfo,
    log_index: int,
    log_count: int,
    entries_processed: int,
    lowest_index: int,
    tree_size: int,
    scan_span: int,
    domains_found: int,
    status: str,
) -> None:
    if event_bus is None:
        return
    event_bus.publish_backfill(
        BackfillProgressEvent(
            source="ctlogs",
            log_description=log.description,
            log_index=log_index,
            log_count=log_count,
            entries_processed=entries_processed,
            lowest_index=lowest_index,
            tree_size=tree_size,
            scan_span=scan_span,
            domains_found=domains_found,
            status=status,
        )
    )
    event_bus.publish_stats(store.get_stats())
