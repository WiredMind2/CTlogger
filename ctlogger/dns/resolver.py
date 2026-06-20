from __future__ import annotations

import random
import time
from dataclasses import dataclass, field
from typing import Literal

import dns.exception
import dns.rdatatype
import dns.resolver

from ctlogger.config import DnsFilterSettings

ResolverStrategy = Literal["round_robin", "random"]

SYSTEM_RESOLVER = "system"


@dataclass
class DnsSnapshot:
    apex: str
    a_records: list[str] = field(default_factory=list)
    aaaa_records: list[str] = field(default_factory=list)
    mx_hosts: list[str] = field(default_factory=list)
    ns_hosts: list[str] = field(default_factory=list)
    cname_targets: list[str] = field(default_factory=list)
    error: str | None = None


def _normalize_rdata(value: str) -> str:
    return str(value).strip().lower().rstrip(".")


def _extract_answers(resolver: dns.resolver.Resolver, name: str, rdtype: str) -> list[str]:
    try:
        answer = resolver.resolve(name, rdtype, lifetime=resolver.lifetime)
    except (
        dns.resolver.NXDOMAIN,
        dns.resolver.NoAnswer,
        dns.resolver.NoNameservers,
        dns.resolver.NoMetaqueries,
    ):
        return []
    except dns.exception.Timeout:
        raise
    except dns.exception.DNSException as exc:
        raise dns.resolver.NoNameservers(str(exc)) from exc

    results: list[str] = []
    for item in answer:
        if rdtype == "A":
            results.append(item.address)
        elif rdtype == "AAAA":
            results.append(item.address)
        elif rdtype == "MX":
            results.append(_normalize_rdata(item.exchange))
        elif rdtype == "NS":
            results.append(_normalize_rdata(item.target))
        elif rdtype == "CNAME":
            results.append(_normalize_rdata(item.target))
    return results


def _build_resolver(settings: DnsFilterSettings, nameserver: str | None) -> dns.resolver.Resolver:
    if nameserver is None or nameserver == SYSTEM_RESOLVER:
        resolver = dns.resolver.Resolver(configure=True)
    else:
        resolver = dns.resolver.Resolver(configure=False)
        resolver.nameservers = [nameserver]
    resolver.lifetime = settings.timeout_seconds
    return resolver


class ResolverPool:
    def __init__(self, settings: DnsFilterSettings) -> None:
        self._settings = settings
        self._targets = self._normalize_targets(settings.resolvers)
        self._index = 0

    @staticmethod
    def _normalize_targets(resolvers: list[str]) -> list[str | None]:
        if not resolvers:
            return [None]
        targets: list[str | None] = []
        for item in resolvers:
            cleaned = item.strip()
            if not cleaned or cleaned == SYSTEM_RESOLVER:
                targets.append(None)
            else:
                targets.append(cleaned)
        return targets or [None]

    def pick(self) -> str | None:
        if len(self._targets) == 1:
            return self._targets[0]
        if self._settings.resolver_strategy == "random":
            return random.choice(self._targets)
        target = self._targets[self._index % len(self._targets)]
        self._index += 1
        return target

    def cycle(self, start: str | None) -> list[str | None]:
        if start not in self._targets:
            return list(self._targets)
        start_index = self._targets.index(start)
        return self._targets[start_index:] + self._targets[:start_index]


def lookup_apex(
    apex: str,
    settings: DnsFilterSettings,
    *,
    pool: ResolverPool | None = None,
) -> DnsSnapshot:
    resolver_pool = pool or ResolverPool(settings)
    first = resolver_pool.pick()
    errors: list[str] = []

    for nameserver in resolver_pool.cycle(first):
        resolver = _build_resolver(settings, nameserver)
        snapshot = DnsSnapshot(apex=apex)
        try:
            snapshot.a_records = _extract_answers(resolver, apex, "A")
            snapshot.aaaa_records = _extract_answers(resolver, apex, "AAAA")
            snapshot.mx_hosts = _extract_answers(resolver, apex, "MX")
            snapshot.ns_hosts = _extract_answers(resolver, apex, "NS")
            snapshot.cname_targets = _extract_answers(resolver, apex, "CNAME")
            return snapshot
        except dns.resolver.NoNameservers as exc:
            errors.append(str(exc))
        except dns.exception.Timeout:
            errors.append("timeout")
        except OSError as exc:
            errors.append(str(exc))

        if settings.rate_limit_seconds > 0:
            time.sleep(min(settings.rate_limit_seconds, 0.5))

    return DnsSnapshot(apex=apex, error=";".join(errors) if errors else "lookup_failed")


def lookup_apex_with_retries(
    apex: str,
    settings: DnsFilterSettings,
    *,
    pool: ResolverPool | None = None,
) -> DnsSnapshot:
    delay = max(settings.rate_limit_seconds, 0.05)
    last: DnsSnapshot | None = None
    for attempt in range(3):
        snapshot = lookup_apex(apex, settings, pool=pool)
        if not snapshot.error:
            return snapshot
        last = snapshot
        if attempt < 2:
            time.sleep(delay * (2**attempt))
    assert last is not None
    return last
