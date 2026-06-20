from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime, timezone

_HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[a-z0-9-]{1,63}(?<!-)(\.(?!-)[a-z0-9-]{1,63}(?<!-))*$",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class ParsedDomain:
    domain: str
    tld: str
    is_wildcard: bool
    raw: str


def normalize_hostname(value: str) -> str | None:
    """Return a lowercase hostname or None if invalid."""
    cleaned = value.strip().lower().rstrip(".")
    if not cleaned or " " in cleaned or "@" in cleaned:
        return None
    if cleaned.startswith("*."):
        cleaned = cleaned[2:]
    if not cleaned or cleaned.startswith(".") or cleaned.endswith("."):
        return None
    if ":" in cleaned:
        return None
    if cleaned.replace(".", "").isdigit() and cleaned.count(".") == 3:
        return None
    if not _HOSTNAME_RE.match(cleaned):
        return None
    return cleaned


def match_tld(hostname: str, tlds: list[str]) -> str | None:
    """Return the configured TLD suffix that matches hostname."""
    for tld in sorted(tlds, key=len, reverse=True):
        if hostname == tld or hostname.endswith(f".{tld}"):
            return tld
    return None


def extract_apex(hostname: str, tld: str) -> str:
    """Return the registrable apex domain for a hostname and configured TLD."""
    host = hostname.lower().rstrip(".")
    suffix = f".{tld.lower().lstrip('.')}"
    if host == tld or host.endswith(suffix):
        if host == tld:
            return host
        prefix = host[: -len(suffix)]
        if not prefix:
            return host
        label = prefix.rsplit(".", 1)[-1]
        return f"{label}{suffix}"
    return host


def is_excluded_suffix(hostname: str, exclude_suffixes: list[str]) -> bool:
    """Return True if hostname matches a blocked suffix (exact or subdomain)."""
    if not exclude_suffixes:
        return False
    host = hostname.lower().rstrip(".")
    for suffix in sorted(exclude_suffixes, key=len, reverse=True):
        cleaned = suffix.strip().lower().lstrip(".")
        if not cleaned:
            continue
        if host == cleaned or host.endswith(f".{cleaned}"):
            return True
    return False


def parse_name_value(
    name_value: str,
    *,
    tlds: list[str],
    exclude_wildcards: bool = False,
    exclude_suffixes: list[str] | None = None,
) -> list[ParsedDomain]:
    """Parse a crt.sh NAME_VALUE field (may contain newlines) into domains."""
    results: list[ParsedDomain] = []
    seen: set[str] = set()

    for line in name_value.splitlines():
        raw = line.strip()
        if not raw:
            continue
        is_wildcard = raw.startswith("*.")
        if exclude_wildcards and is_wildcard:
            continue
        hostname = normalize_hostname(raw)
        if hostname is None:
            continue
        tld = match_tld(hostname, tlds)
        if tld is None:
            continue
        if exclude_suffixes and is_excluded_suffix(hostname, exclude_suffixes):
            continue
        if hostname in seen:
            continue
        seen.add(hostname)
        results.append(
            ParsedDomain(domain=hostname, tld=tld, is_wildcard=is_wildcard, raw=raw)
        )

    return results


def parse_cert_domains(
    domains: list[str],
    *,
    tlds: list[str],
    exclude_wildcards: bool = False,
    exclude_suffixes: list[str] | None = None,
) -> list[ParsedDomain]:
    """Parse domain names from a CertStream certificate update."""
    results: list[ParsedDomain] = []
    seen: set[str] = set()

    for raw in domains:
        raw = raw.strip()
        if not raw:
            continue
        is_wildcard = raw.startswith("*.")
        if exclude_wildcards and is_wildcard:
            continue
        hostname = normalize_hostname(raw)
        if hostname is None:
            continue
        tld = match_tld(hostname, tlds)
        if tld is None:
            continue
        if exclude_suffixes and is_excluded_suffix(hostname, exclude_suffixes):
            continue
        if hostname in seen:
            continue
        seen.add(hostname)
        results.append(
            ParsedDomain(domain=hostname, tld=tld, is_wildcard=is_wildcard, raw=raw)
        )

    return results


def parse_timestamp(value: datetime | str | None) -> datetime | None:
    if value is None:
        return None
    if isinstance(value, datetime):
        dt = value
    else:
        text = str(value).strip()
        if not text:
            return None
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"
        try:
            dt = datetime.fromisoformat(text)
        except ValueError:
            return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)
