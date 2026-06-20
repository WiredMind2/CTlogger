from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


@dataclass
class CrtShPostgresSettings:
    host: str = "crt.sh"
    port: int = 5432
    database: str = "certwatch"
    user: str = "guest"
    chunk_days: int = 7
    max_retries: int = 5
    retry_delay_seconds: int = 30
    connect_timeout_seconds: int = 30
    statement_timeout_seconds: int = 600


@dataclass
class CrtShHttpSettings:
    base_url: str = "https://crt.sh"
    rate_limit_seconds: float = 3.0
    max_retries: int = 5
    timeout_seconds: int = 120


@dataclass
class CrtShSettings:
    source: str = "postgresql"
    postgresql: CrtShPostgresSettings = field(default_factory=CrtShPostgresSettings)
    http: CrtShHttpSettings = field(default_factory=CrtShHttpSettings)


@dataclass
class CertStreamSettings:
    log_new_domains: bool = True
    reconnect_delay_seconds: int = 5


@dataclass
class WebSettings:
    host: str = "127.0.0.1"
    port: int = 8080
    start_monitor: bool = True


@dataclass
class FilterSettings:
    exclude_wildcards: bool = False
    exclude_expired: bool = True


@dataclass
class Settings:
    tlds: list[str]
    lookback_days: int = 180
    database: str = "data/domains.db"
    crtsh: CrtShSettings = field(default_factory=CrtShSettings)
    certstream: CertStreamSettings = field(default_factory=CertStreamSettings)
    web: WebSettings = field(default_factory=WebSettings)
    filters: FilterSettings = field(default_factory=FilterSettings)


def _normalize_tlds(raw: Any) -> list[str]:
    if raw is None:
        raise ValueError("'tlds' must be a non-empty list of TLD names")
    if not isinstance(raw, list):
        raise ValueError("'tlds' must be a list of TLD names")
    tlds = [str(tld).strip().lower().lstrip(".") for tld in raw if str(tld).strip()]
    if not tlds:
        raise ValueError("'tlds' must contain at least one TLD")
    return tlds


def _build_crtsh(raw: dict[str, Any]) -> CrtShSettings:
    pg_raw = raw.get("postgresql", {})
    http_raw = raw.get("http", {})
    return CrtShSettings(
        source=str(raw.get("source", "postgresql")),
        postgresql=CrtShPostgresSettings(
            host=str(pg_raw.get("host", "crt.sh")),
            port=int(pg_raw.get("port", 5432)),
            database=str(pg_raw.get("database", "certwatch")),
            user=str(pg_raw.get("user", "guest")),
            chunk_days=int(pg_raw.get("chunk_days", 7)),
            max_retries=int(pg_raw.get("max_retries", 5)),
            retry_delay_seconds=int(pg_raw.get("retry_delay_seconds", 30)),
            connect_timeout_seconds=int(pg_raw.get("connect_timeout_seconds", 30)),
            statement_timeout_seconds=int(pg_raw.get("statement_timeout_seconds", 600)),
        ),
        http=CrtShHttpSettings(
            base_url=str(http_raw.get("base_url", "https://crt.sh")).rstrip("/"),
            rate_limit_seconds=float(http_raw.get("rate_limit_seconds", 3)),
            max_retries=int(http_raw.get("max_retries", 5)),
            timeout_seconds=int(http_raw.get("timeout_seconds", 120)),
        ),
    )


def load_settings(
    config_path: str | Path = "config.json",
    *,
    tlds: list[str] | None = None,
    database: str | None = None,
    lookback_days: int | None = None,
) -> Settings:
    """Load settings from config.json, CTLOGGER_CONFIG env var, and CLI overrides."""
    config: dict[str, Any] = {}

    if "CTLOGGER_CONFIG" in os.environ:
        config = json.loads(os.environ["CTLOGGER_CONFIG"])
    else:
        path = Path(config_path)
        if path.is_file():
            with path.open("r", encoding="utf-8") as handle:
                config = json.load(handle)

    resolved_tlds = _normalize_tlds(tlds if tlds is not None else config.get("tlds"))
    resolved_database = database or config.get("database") or "data/domains.db"
    resolved_lookback = (
        lookback_days if lookback_days is not None else int(config.get("lookback_days", 180))
    )

    certstream_raw = config.get("certstream", {})
    web_raw = config.get("web", {})
    filters_raw = config.get("filters", {})

    return Settings(
        tlds=resolved_tlds,
        lookback_days=resolved_lookback,
        database=resolved_database,
        crtsh=_build_crtsh(config.get("crtsh", {})),
        certstream=CertStreamSettings(
            log_new_domains=bool(certstream_raw.get("log_new_domains", True)),
            reconnect_delay_seconds=int(certstream_raw.get("reconnect_delay_seconds", 5)),
        ),
        web=WebSettings(
            host=str(web_raw.get("host", "127.0.0.1")),
            port=int(web_raw.get("port", 8080)),
            start_monitor=bool(web_raw.get("start_monitor", True)),
        ),
        filters=FilterSettings(
            exclude_wildcards=bool(filters_raw.get("exclude_wildcards", False)),
            exclude_expired=bool(filters_raw.get("exclude_expired", True)),
        ),
    )
