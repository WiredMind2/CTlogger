from __future__ import annotations

import threading
from typing import TYPE_CHECKING

from ctlogger.config import Settings
from ctlogger.crtsh.backfill import run_backfill
from ctlogger.web.runtime_controls import RuntimeControls

if TYPE_CHECKING:
    from ctlogger.storage.db import DomainStore
    from ctlogger.web.event_bus import DashboardEventBus


class BackfillRunner:
    """Run backfill in a background thread (used by web dashboard)."""

    def __init__(
        self,
        settings: Settings,
        store: DomainStore,
        *,
        source: str | None = None,
        event_bus: DashboardEventBus | None = None,
        controls: RuntimeControls | None = None,
    ) -> None:
        self.settings = settings
        self.store = store
        self.source = source
        self.event_bus = event_bus
        self.controls = controls or RuntimeControls(settings)
        self._thread: threading.Thread | None = None
        self._running = threading.Event()

    @property
    def is_running(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    def start(self, *, source: str | None = None) -> None:
        if self.is_running:
            return
        if source is not None:
            self.controls.set_backfill_source(source)
        self._running.set()
        self._thread = threading.Thread(
            target=self._run,
            name="backfill-runner",
            daemon=True,
        )
        self._thread.start()

    def stop(self) -> None:
        self._running.clear()

    def _run(self) -> None:
        try:
            run_backfill(
                self.settings,
                self.store,
                source=self.controls.backfill_source,
                event_bus=self.event_bus,
                tlds=self.controls.active_tlds,
                exclude_wildcards=self.controls.exclude_wildcards,
                dns_filter_enabled=self.controls.dns_filter_enabled,
            )
        finally:
            if self.event_bus is not None:
                self.event_bus.publish_stats(self.store.get_stats())
