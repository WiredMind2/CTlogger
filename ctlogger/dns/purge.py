from __future__ import annotations

import random
import sys
from typing import TextIO

from tqdm import tqdm

from ctlogger.config import Settings
from ctlogger.dns.filter import ParkingFilter
from ctlogger.storage.db import DomainStore


def _sample_apexes(apexes: list[str], sample_size: int | None, *, seed: int | None) -> list[str]:
    if sample_size is None or sample_size >= len(apexes):
        return apexes
    if sample_size <= 0:
        raise ValueError("sample size must be positive")
    rng = random.Random(seed)
    return rng.sample(apexes, sample_size)


def purge_parked_domains(
    settings: Settings,
    store: DomainStore,
    *,
    dry_run: bool = False,
    show_progress: bool | None = None,
    progress_file: TextIO | None = None,
    sample_size: int | None = None,
    sample_seed: int | None = None,
    refresh_cache: bool = False,
) -> dict[str, int]:
    if refresh_cache:
        store.clear_apex_dns_cache()
    if show_progress is None:
        show_progress = sys.stderr.isatty()

    parking_filter = ParkingFilter(settings, store)
    parked_apexes: list[str] = []
    counts = {"parked": 0, "active": 0, "unknown": 0}

    all_apexes = list(store.iter_distinct_apexes(settings.tlds))
    total_apexes = len(all_apexes)
    apexes = _sample_apexes(all_apexes, sample_size, seed=sample_seed)
    iterator = apexes
    bar = None
    if show_progress and apexes:
        desc = "DNS scan"
        if sample_size is not None and sample_size < total_apexes:
            desc = f"DNS scan (sample {len(apexes)}/{total_apexes})"
        bar = tqdm(
            apexes,
            desc=desc,
            unit="apex",
            file=progress_file or sys.stderr,
            dynamic_ncols=True,
        )
        iterator = bar

    try:
        for apex in iterator:
            result = parking_filter.classify_apex(apex, force_refresh_parked=False)
            counts[result.classification] += 1
            if result.classification == "parked":
                parked_apexes.append(apex)
            if bar is not None:
                bar.set_postfix(
                    parked=counts["parked"],
                    active=counts["active"],
                    unknown=counts["unknown"],
                    refresh=False,
                )
    finally:
        if bar is not None:
            bar.close()
        parking_filter.close()

    if dry_run:
        deleted = store.count_domains_for_apexes(parked_apexes)
    else:
        deleted = store.delete_domains_for_apexes(parked_apexes)

    return {
        "scanned_apexes": len(apexes),
        "total_apexes": total_apexes,
        "sample_size": len(apexes) if sample_size is not None else None,
        "parked_apexes": len(parked_apexes),
        "active_apexes": counts["active"],
        "unknown_apexes": counts["unknown"],
        "deleted": deleted,
        "dry_run": dry_run,
    }