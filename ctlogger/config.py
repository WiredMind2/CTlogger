from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal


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
class CtLogsSettings:
    log_list_url: str = "https://www.gstatic.com/ct/log_list/v3/log_list.json"
    log_ids: list[str] | None = None
    batch_size: int = 32
    rate_limit_seconds: float = 1.0
    max_retries: int = 5
    timeout_seconds: int = 30
    include_readonly_logs: bool = False


@dataclass
class CertStreamSettings:
    log_new_domains: bool = True
    reconnect_delay_seconds: int = 5


@dataclass
class WebSettings:
    host: str = "127.0.0.1"
    port: int = 8080
    start_monitor: bool = True


DEFAULT_EXCLUDE_SUFFIXES: list[str] = [
    "amazonaws.com",
    "amplifyapp.com",
    "cloudfront.net",
    "dyingbirds.com",
    "azure.com",
    "windows.net",
    "blob.core.windows.net",
    "googleapis.com",
    "sslip.io",
    "nip.io",
    "xip.io",
]


DEFAULT_PARKING_A_RECORDS = [
    "34.102.136.180",
    "34.98.99.30",
    "184.168.131.241",
    "3.33.130.190",
    "15.197.148.33",
    "15.197.204.56",
    "3.33.243.145",
    "15.197.240.20",
    "76.223.67.189",
    "13.248.213.45",
    "76.223.105.230",
    "13.248.243.5",
    "76.223.54.146",
    "13.248.169.48",
]

DEFAULT_PARKING_NS_SUFFIXES = [
    "afternic.com",
    "cashparking.com",
    "sedoparking.com",
    "bodis.com",
]

DEFAULT_PARKING_CNAME_SUFFIXES = [
    "parked.godaddy.com",
]


@dataclass
class FilterSettings:
    exclude_wildcards: bool = False
    exclude_expired: bool = True
    exclude_suffixes: list[str] = field(default_factory=lambda: list(DEFAULT_EXCLUDE_SUFFIXES))


ResolverStrategy = Literal["round_robin", "random"]


@dataclass
class DnsFilterSettings:
    enabled: bool = True
    enabled_on_backfill: bool = False
    timeout_seconds: float = 3.0
    concurrency: int = 10
    rate_limit_seconds: float = 0.1
    resolvers: list[str] = field(default_factory=lambda: ["system"])
    resolver_strategy: ResolverStrategy = "round_robin"
    live_cache_seconds: int = 300
    recheck_parked_after_seconds: int = 3600
    ingest_unknown: bool = True
    parking_a_records: list[str] = field(default_factory=lambda: list(DEFAULT_PARKING_A_RECORDS))
    parking_ns_suffixes: list[str] = field(default_factory=lambda: list(DEFAULT_PARKING_NS_SUFFIXES))
    parking_cname_suffixes: list[str] = field(
        default_factory=lambda: list(DEFAULT_PARKING_CNAME_SUFFIXES)
    )


@dataclass
class Settings:
    tlds: list[str]
    lookback_days: int = 180
    database: str = "data/domains.db"
    crtsh: CrtShSettings = field(default_factory=CrtShSettings)
    ctlogs: CtLogsSettings = field(default_factory=CtLogsSettings)
    certstream: CertStreamSettings = field(default_factory=CertStreamSettings)
    web: WebSettings = field(default_factory=WebSettings)
    filters: FilterSettings = field(default_factory=FilterSettings)
    dns_filter: DnsFilterSettings = field(default_factory=DnsFilterSettings)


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


def _build_ctlogs(raw: dict[str, Any]) -> CtLogsSettings:
    log_ids = raw.get("log_ids")
    parsed_log_ids: list[str] | None = None
    if log_ids is not None:
        parsed_log_ids = [str(item) for item in log_ids]
    return CtLogsSettings(
        log_list_url=str(
            raw.get("log_list_url", "https://www.gstatic.com/ct/log_list/v3/log_list.json")
        ),
        log_ids=parsed_log_ids,
        batch_size=int(raw.get("batch_size", 32)),
        rate_limit_seconds=float(raw.get("rate_limit_seconds", 1.0)),
        max_retries=int(raw.get("max_retries", 5)),
        timeout_seconds=int(raw.get("timeout_seconds", 30)),
        include_readonly_logs=bool(raw.get("include_readonly_logs", False)),
    )


def _normalize_suffixes(raw: Any) -> list[str]:
    if raw is None:
        return list(DEFAULT_EXCLUDE_SUFFIXES)
    if not isinstance(raw, list):
        raise ValueError("'filters.exclude_suffixes' must be a list of suffix strings")
    suffixes = [str(item).strip().lower().lstrip(".") for item in raw if str(item).strip()]
    return suffixes


def _normalize_string_list(raw: Any, *, field_name: str) -> list[str]:
    if raw is None:
        return []
    if not isinstance(raw, list):
        raise ValueError(f"'{field_name}' must be a list of strings")
    return [str(item).strip() for item in raw if str(item).strip()]


def _build_dns_filter(raw: dict[str, Any]) -> DnsFilterSettings:
    strategy = str(raw.get("resolver_strategy", "round_robin"))
    if strategy not in ("round_robin", "random"):
        raise ValueError("'dns_filter.resolver_strategy' must be 'round_robin' or 'random'")
    resolvers = _normalize_string_list(raw.get("resolvers"), field_name="dns_filter.resolvers")
    return DnsFilterSettings(
        enabled=bool(raw.get("enabled", True)),
        enabled_on_backfill=bool(raw.get("enabled_on_backfill", False)),
        timeout_seconds=float(raw.get("timeout_seconds", 3.0)),
        concurrency=int(raw.get("concurrency", 10)),
        rate_limit_seconds=float(raw.get("rate_limit_seconds", 0.1)),
        resolvers=resolvers or ["system"],
        resolver_strategy=strategy,  # type: ignore[arg-type]
        live_cache_seconds=int(raw.get("live_cache_seconds", 300)),
        recheck_parked_after_seconds=int(raw.get("recheck_parked_after_seconds", 3600)),
        ingest_unknown=bool(raw.get("ingest_unknown", True)),
        parking_a_records=_normalize_string_list(
            raw.get("parking_a_records"), field_name="dns_filter.parking_a_records"
        )
        or list(DEFAULT_PARKING_A_RECORDS),
        parking_ns_suffixes=_normalize_string_list(
            raw.get("parking_ns_suffixes"), field_name="dns_filter.parking_ns_suffixes"
        )
        or list(DEFAULT_PARKING_NS_SUFFIXES),
        parking_cname_suffixes=_normalize_string_list(
            raw.get("parking_cname_suffixes"), field_name="dns_filter.parking_cname_suffixes"
        )
        or list(DEFAULT_PARKING_CNAME_SUFFIXES),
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
        ctlogs=_build_ctlogs(config.get("ctlogs", {})),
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
            exclude_suffixes=_normalize_suffixes(filters_raw.get("exclude_suffixes")),
        ),
        dns_filter=_build_dns_filter(config.get("dns_filter", {})),
    )
