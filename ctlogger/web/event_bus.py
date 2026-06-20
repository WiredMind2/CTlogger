from __future__ import annotations

import asyncio
import queue
import threading
from dataclasses import asdict, dataclass
from typing import Any


@dataclass
class LiveDomainEvent:
    domain: str
    tld: str
    first_seen: str
    source: str
    issuer_ca: str | None
    is_wildcard: bool


@dataclass
class BackfillProgressEvent:
    source: str
    log_description: str
    log_index: int
    log_count: int
    entries_processed: int
    lowest_index: int
    tree_size: int
    scan_span: int
    domains_found: int
    status: str


class DashboardEventBus:
    """Thread-safe bridge for SSE consumers (domains + backfill progress)."""

    def __init__(self, maxsize: int = 1000) -> None:
        self._queue: queue.Queue[dict[str, Any] | None] = queue.Queue(maxsize=maxsize)
        self._async_queues: list[asyncio.Queue[dict[str, Any] | None]] = []
        self._lock = threading.Lock()

    def publish_domain(self, event: LiveDomainEvent) -> None:
        self._publish({"type": "domain", **asdict(event)})

    def publish_backfill(self, event: BackfillProgressEvent) -> None:
        self._publish({"type": "backfill", **asdict(event)})

    def publish_stats(self, stats: dict[str, Any]) -> None:
        self._publish({"type": "stats", **stats})

    def _publish(self, payload: dict[str, Any]) -> None:
        try:
            self._queue.put_nowait(payload)
        except queue.Full:
            pass
        with self._lock:
            subscribers = list(self._async_queues)
        for async_queue in subscribers:
            try:
                async_queue.put_nowait(payload)
            except asyncio.QueueFull:
                pass

    def subscribe(self) -> asyncio.Queue[dict[str, Any] | None]:
        async_queue: asyncio.Queue[dict[str, Any] | None] = asyncio.Queue(maxsize=1000)
        with self._lock:
            self._async_queues.append(async_queue)
        return async_queue

    def unsubscribe(self, async_queue: asyncio.Queue[dict[str, Any] | None]) -> None:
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


LiveEventBus = DashboardEventBus
