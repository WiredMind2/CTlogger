from __future__ import annotations

import time
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Iterator

from ctlogger.config import CtLogsSettings
from ctlogger.ctlogs.client import CTLogClient, CTLogEntry
from ctlogger.ctlogs.parser import ParsedCert, parse_ct_entry


@dataclass
class CtLogCertRow:
    dns_names: list[str]
    issuer_name: str | None
    not_before: datetime
    log_id: str
    entry_index: int


@dataclass
class CrawlState:
    lowest_index: int
    entries_processed: int
    stopped_at_cutoff: bool


def tail_crawl_log(
    *,
    client: CTLogClient,
    log_id: str,
    cutoff: datetime,
    tree_size: int,
    start_index: int | None = None,
    min_index: int = 0,
    settings: CtLogsSettings,
) -> Iterator[tuple[CtLogCertRow, CrawlState]]:
    """Walk backward from tree head, yielding parsed certificates until cutoff."""
    if tree_size <= 0:
        return

    current_index = tree_size - 1 if start_index is None else start_index
    if current_index < min_index:
        return

    lowest_index = current_index + 1
    entries_processed = 0

    while current_index >= min_index:
        batch_start = max(min_index, current_index - settings.batch_size + 1)
        batch_end = current_index
        entries = client.get_entries(batch_start, batch_end)
        if settings.rate_limit_seconds > 0:
            time.sleep(settings.rate_limit_seconds)

        if not entries:
            break

        for offset in range(len(entries) - 1, -1, -1):
            entry_index = batch_start + offset
            entry = entries[offset]
            parsed = parse_ct_entry(entry.leaf_input, entry.extra_data)
            entries_processed += 1
            lowest_index = min(lowest_index, entry_index)

            if parsed is None:
                yield (
                    CtLogCertRow(
                        dns_names=[],
                        issuer_name=None,
                        not_before=cutoff,
                        log_id=log_id,
                        entry_index=entry_index,
                    ),
                    CrawlState(
                        lowest_index=lowest_index,
                        entries_processed=entries_processed,
                        stopped_at_cutoff=False,
                    ),
                )
                continue

            not_before = _normalize_dt(parsed.not_before)
            if not_before < _normalize_dt(cutoff):
                yield (
                    CtLogCertRow(
                        dns_names=parsed.dns_names,
                        issuer_name=parsed.issuer_name,
                        not_before=parsed.not_before,
                        log_id=log_id,
                        entry_index=entry_index,
                    ),
                    CrawlState(
                        lowest_index=lowest_index,
                        entries_processed=entries_processed,
                        stopped_at_cutoff=True,
                    ),
                )
                return

            yield (
                CtLogCertRow(
                    dns_names=parsed.dns_names,
                    issuer_name=parsed.issuer_name,
                    not_before=parsed.not_before,
                    log_id=log_id,
                    entry_index=entry_index,
                ),
                CrawlState(
                    lowest_index=lowest_index,
                    entries_processed=entries_processed,
                    stopped_at_cutoff=False,
                ),
            )

        current_index = batch_start - 1


def _normalize_dt(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)
