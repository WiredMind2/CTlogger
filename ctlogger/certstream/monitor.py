from __future__ import annotations

import threading
import time
from datetime import datetime, timezone
from typing import Callable

from ctlogger.config import Settings
from ctlogger.dns.filter import ParkingFilter
from ctlogger.web.runtime_controls import RuntimeControls
from ctlogger.dns.ingest import upsert_domain_if_allowed
from ctlogger.domains import parse_cert_domains
from ctlogger.storage.db import DomainStore
from ctlogger.web.event_bus import DashboardEventBus, LiveDomainEvent

CERTSTREAM_URL = "wss://certstream.calidog.io"

# Backward-compatible re-exports
LiveEventBus = DashboardEventBus

class CertStreamMonitor:
    def __init__(
        self,
        settings: Settings,
        store: DomainStore,
        *,
        event_bus: DashboardEventBus | None = None,
        listen_fn: Callable | None = None,
        controls: RuntimeControls | None = None,
    ) -> None:
        self.settings = settings
        self.store = store
        self.event_bus = event_bus
        self.controls = controls or RuntimeControls(settings)
        self._listen_fn = listen_fn
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._parking_filter: ParkingFilter | None = None
        if self.controls.dns_filter_enabled:
            self._parking_filter = ParkingFilter(settings, store)

    @property
    def is_running(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    def _handle_message(self, message: dict, _context: dict | None = None) -> None:
        if message.get("message_type") != "certificate_update":
            return
        data = message.get("data") or {}
        leaf = data.get("leaf_cert") or {}
        all_domains = leaf.get("all_domains") or []
        issuer = leaf.get("issuer") or {}
        issuer_ca = issuer.get("O") or issuer.get("CN")

        parsed = parse_cert_domains(
            all_domains,
            tlds=self.controls.active_tlds,
            exclude_wildcards=self.controls.exclude_wildcards,
            exclude_suffixes=self.settings.filters.exclude_suffixes,
        )
        if not parsed:
            return

        parking_filter = self._get_parking_filter()
        now = datetime.now(timezone.utc).replace(microsecond=0).isoformat()
        for domain in parsed:
            result = upsert_domain_if_allowed(
                self.store,
                parking_filter,
                domain,
                first_seen=now,
                source="certstream",
                issuer_ca=issuer_ca,
                totals={"domains": 0, "skipped_parked": 0},
                for_backfill=False,
            )
            if result is None or not result.is_new:
                continue
            if self.settings.certstream.log_new_domains:
                print(f"[certstream] new .{domain.tld}: {domain.domain}")

            if self.event_bus is not None:
                self.event_bus.publish_domain(
                    LiveDomainEvent(
                        domain=domain.domain,
                        tld=domain.tld,
                        first_seen=result.first_seen,
                        source="certstream",
                        issuer_ca=issuer_ca,
                        is_wildcard=domain.is_wildcard,
                    )
                )
                self.event_bus.publish_stats(self.store.get_stats())

    def _run(self) -> None:
        if self._listen_fn is not None:
            self._listen_fn(self._handle_message, url=CERTSTREAM_URL)
            return

        import certstream

        while not self._stop.is_set():
            try:
                certstream.listen_for_events(
                    self._handle_message,
                    url=CERTSTREAM_URL,
                )
            except Exception as exc:
                if self._stop.is_set():
                    break
                print(f"CertStream disconnected: {exc}")
                time.sleep(self.settings.certstream.reconnect_delay_seconds)

    def _get_parking_filter(self) -> ParkingFilter | None:
        if not self.controls.dns_filter_enabled:
            return None
        if self._parking_filter is None:
            self._parking_filter = ParkingFilter(self.settings, self.store)
        return self._parking_filter

    def start_background(self) -> None:
        if self.is_running:
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._run, name="certstream-monitor", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=2.0)
            self._thread = None
        if self._parking_filter is not None:
            self._parking_filter.close()
            self._parking_filter = None

    def run_foreground(self) -> None:
        print("Starting CertStream monitor (Ctrl+C to stop)...")
        try:
            self._run()
        except KeyboardInterrupt:
            print("\nStopping CertStream monitor.")
