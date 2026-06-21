from __future__ import annotations

import threading
from dataclasses import dataclass, field
from typing import Any, Literal

from ctlogger.config import Settings

BackfillSource = Literal["ctlogs", "postgresql", "http"]


@dataclass
class RuntimeControls:
    """Thread-safe runtime toggles for dashboard control."""

    settings: Settings
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False)
    _enabled_tlds: set[str] = field(default_factory=set, init=False)
    exclude_wildcards: bool = field(init=False)
    dns_filter_enabled: bool = field(init=False)
    backfill_source: BackfillSource = field(init=False)

    def __post_init__(self) -> None:
        self._enabled_tlds = set(self.settings.tlds)
        self.exclude_wildcards = self.settings.filters.exclude_wildcards
        self.dns_filter_enabled = self.settings.dns_filter.enabled
        configured = self.settings.crtsh.source
        if configured not in ("ctlogs", "postgresql", "http"):
            configured = "postgresql"
        self.backfill_source = configured  # type: ignore[assignment]

    @property
    def active_tlds(self) -> list[str]:
        with self._lock:
            return [tld for tld in self.settings.tlds if tld in self._enabled_tlds]

    def is_tld_enabled(self, tld: str) -> bool:
        normalized = tld.strip().lower().lstrip(".")
        with self._lock:
            return normalized in self._enabled_tlds

    def set_tld_enabled(self, tld: str, enabled: bool) -> None:
        normalized = tld.strip().lower().lstrip(".")
        if normalized not in self.settings.tlds:
            raise ValueError(f"Unknown TLD: {tld}")
        with self._lock:
            if enabled:
                self._enabled_tlds.add(normalized)
            else:
                self._enabled_tlds.discard(normalized)

    def set_backfill_source(self, source: str) -> None:
        if source not in ("ctlogs", "postgresql", "http"):
            raise ValueError("backfill_source must be ctlogs, postgresql, or http")
        with self._lock:
            self.backfill_source = source  # type: ignore[assignment]

    def to_dict(
        self,
        *,
        monitor_running: bool,
        backfill_running: bool,
    ) -> dict[str, Any]:
        with self._lock:
            return {
                "monitor_running": monitor_running,
                "backfill_running": backfill_running,
                "configured_tlds": list(self.settings.tlds),
                "enabled_tlds": [tld for tld in self.settings.tlds if tld in self._enabled_tlds],
                "exclude_wildcards": self.exclude_wildcards,
                "dns_filter_enabled": self.dns_filter_enabled,
                "backfill_source": self.backfill_source,
                "available_backfill_sources": ["ctlogs", "postgresql", "http"],
            }
