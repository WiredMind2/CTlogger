from __future__ import annotations

import json
import threading
import time
from concurrent.futures import Future, ThreadPoolExecutor
from datetime import datetime, timezone

from ctlogger.config import DnsFilterSettings, Settings
from ctlogger.dns.classifier import ClassifyResult, Classification, classify
from ctlogger.dns.resolver import ResolverPool, lookup_apex_with_retries
from ctlogger.domains import extract_apex
from ctlogger.storage.db import DomainStore


class ParkingFilter:
    def __init__(
        self,
        settings: Settings,
        store: DomainStore | None = None,
    ) -> None:
        self._settings = settings
        self._dns = settings.dns_filter
        self._store = store
        self._pool = ResolverPool(self._dns)
        self._live_cache: dict[str, tuple[Classification, float]] = {}
        self._live_lock = threading.Lock()
        self._rate_lock = threading.Lock()
        self._last_lookup_at = 0.0
        self._executor = ThreadPoolExecutor(
            max_workers=max(self._dns.concurrency, 1),
            thread_name_prefix="dns-filter",
        )

    def close(self) -> None:
        self._executor.shutdown(wait=False, cancel_futures=True)

    def _rate_limit(self) -> None:
        if self._dns.rate_limit_seconds <= 0:
            return
        with self._rate_lock:
            now = time.monotonic()
            wait = self._dns.rate_limit_seconds - (now - self._last_lookup_at)
            if wait > 0:
                time.sleep(wait)
            self._last_lookup_at = time.monotonic()

    def _cache_get_live(self, apex: str) -> Classification | None:
        with self._live_lock:
            entry = self._live_cache.get(apex)
            if entry is None:
                return None
            classification, expires_at = entry
            if time.monotonic() >= expires_at:
                del self._live_cache[apex]
                return None
            return classification

    def _cache_set_live(self, apex: str, classification: Classification) -> None:
        ttl = self._dns.live_cache_seconds
        if ttl <= 0:
            return
        with self._live_lock:
            self._live_cache[apex] = (classification, time.monotonic() + ttl)

    def _persistent_cache_get(self, apex: str, *, force_refresh_parked: bool) -> ClassifyResult | None:
        if self._store is None:
            return None
        row = self._store.get_apex_dns(apex)
        if row is None:
            return None
        checked_at = datetime.fromisoformat(row["checked_at"])
        if checked_at.tzinfo is None:
            checked_at = checked_at.replace(tzinfo=timezone.utc)
        age_seconds = (datetime.now(timezone.utc) - checked_at).total_seconds()
        classification: Classification = row["classification"]

        if classification == "parked" and force_refresh_parked:
            if age_seconds >= self._dns.recheck_parked_after_seconds:
                return None
        elif age_seconds >= self._dns.live_cache_seconds:
            return None

        signals = json.loads(row["signals"]) if row["signals"] else []
        return ClassifyResult(classification=classification, signals=signals)

    def _persistent_cache_set(self, apex: str, result: ClassifyResult) -> None:
        if self._store is None:
            return
        self._store.upsert_apex_dns(
            apex=apex,
            classification=result.classification,
            signals=result.signals,
        )

    def classify_apex(self, apex: str, *, force_refresh_parked: bool = True) -> ClassifyResult:
        cached = self._persistent_cache_get(apex, force_refresh_parked=force_refresh_parked)
        if cached is not None:
            return cached

        live = self._cache_get_live(apex)
        if live is not None:
            return ClassifyResult(classification=live, signals=["live_cache"])

        self._rate_limit()
        snapshot = lookup_apex_with_retries(apex, self._dns, pool=self._pool)
        result = classify(
            snapshot,
            parking_a_records=self._dns.parking_a_records,
            parking_ns_suffixes=self._dns.parking_ns_suffixes,
            parking_cname_suffixes=self._dns.parking_cname_suffixes,
        )
        self._cache_set_live(apex, result.classification)
        self._persistent_cache_set(apex, result)
        return result

    def should_skip(self, hostname: str, tld: str, *, for_backfill: bool = False) -> bool:
        if not self._dns.enabled:
            return False
        if for_backfill and not self._dns.enabled_on_backfill:
            return False

        apex = extract_apex(hostname, tld)
        result = self.classify_apex(apex, force_refresh_parked=not for_backfill)
        if result.classification == "parked":
            return True
        if result.classification == "unknown":
            return not self._dns.ingest_unknown
        return False

    def is_parked(self, hostname: str, tld: str, *, for_backfill: bool = False) -> bool:
        return self.should_skip(hostname, tld, for_backfill=for_backfill)

    def submit_classify_apex(self, apex: str) -> Future[ClassifyResult]:
        return self._executor.submit(self.classify_apex, apex)
