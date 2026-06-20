from __future__ import annotations

import asyncio
import queue
import threading
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Callable

from ctlogger.config import CertStreamSettings, Settings
from ctlogger.domains import parse_cert_domains
from ctlogger.storage.db import DomainStore


@dataclass
class LiveDomainEvent:
    domain: str
    tld: str
    first_seen: str
    source: str
    issuer_ca: str | None
    is_wildcard: bool


class LiveEventBus:
    """Thread-safe bridge between CertStream callback and asyncio SSE consumers."""

    def __init__(self, maxsize: int = 1000) -> None:
        self._queue: queue.Queue[LiveDomainEvent | None] = queue.Queue(maxsize=maxsize)
        self._async_queues: list[asyncio.Queue[LiveDomainEvent | None]] = []
        self._lock = threading.Lock()

    def publish(self, event: LiveDomainEvent) -> None:
        try:
            self._queue.put_nowait(event)
        except queue.Full:
            pass
        with self._lock:
            subscribers = list(self._async_queues)
        for async_queue in subscribers:
            try:
                async_queue.put_nowait(event)
            except asyncio.QueueFull:
                pass

    def subscribe(self) -> asyncio.Queue[LiveDomainEvent | None]:
        async_queue: asyncio.Queue[LiveDomainEvent | None] = asyncio.Queue(maxsize=1000)
        with self._lock:
            self._async_queues.append(async_queue)
        return async_queue

    def unsubscribe(self, async_queue: asyncio.Queue[LiveDomainEvent | None]) -> None:
        with self._lock:
            if async_queue in self._async_queues:
                self._async_queues.remove(async_queue)

    def close(self) -> None:
        with self._lock:
            subscribers = list(self._async_queues)
        for async_queue in subscribers:
            try:
                async_queue.put_nowait(None)
            except asyncio.QueueFull:
                pass


class CertStreamMonitor:
    def __init__(
        self,
        settings: Settings,
        store: DomainStore,
        *,
        event_bus: LiveEventBus | None = None,
        listen_fn: Callable | None = None,
    ) -> None:
        self.settings = settings
        self.store = store
        self.event_bus = event_bus
        self._listen_fn = listen_fn
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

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
            tlds=self.settings.tlds,
            exclude_wildcards=self.settings.filters.exclude_wildcards,
        )
        if not parsed:
            return

        now = datetime.now(timezone.utc).replace(microsecond=0).isoformat()
        for domain in parsed:
            result = self.store.upsert_domain(
                domain=domain.domain,
                tld=domain.tld,
                first_seen=now,
                source="certstream",
                issuer_ca=issuer_ca,
                is_wildcard=domain.is_wildcard,
            )
            if result.is_new and self.settings.certstream.log_new_domains:
                print(f"[certstream] new .{domain.tld}: {domain.domain}")

            if self.event_bus is not None and result.is_new:
                self.event_bus.publish(
                    LiveDomainEvent(
                        domain=domain.domain,
                        tld=domain.tld,
                        first_seen=result.first_seen,
                        source="certstream",
                        issuer_ca=issuer_ca,
                        is_wildcard=domain.is_wildcard,
                    )
                )

    def _run(self) -> None:
        if self._listen_fn is not None:
            self._listen_fn(self._handle_message, url=None, skip_heartbeat=True)
            return

        import certstream

        while not self._stop.is_set():
            try:
                certstream.listen_for_events(
                    self._handle_message,
                    url=None,
                    skip_heartbeat=True,
                )
            except Exception as exc:
                if self._stop.is_set():
                    break
                print(f"CertStream disconnected: {exc}")
                time.sleep(self.settings.certstream.reconnect_delay_seconds)

    def start_background(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._run, name="certstream-monitor", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()

    def run_foreground(self) -> None:
        print("Starting CertStream monitor (Ctrl+C to stop)...")
        try:
            self._run()
        except KeyboardInterrupt:
            print("\nStopping CertStream monitor.")
