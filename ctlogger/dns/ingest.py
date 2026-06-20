from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from ctlogger.dns.filter import ParkingFilter
    from ctlogger.domains import ParsedDomain
    from ctlogger.storage.db import DomainStore, DomainUpsertResult


def upsert_domain_if_allowed(
    store: DomainStore,
    parking_filter: ParkingFilter | None,
    domain: ParsedDomain,
    *,
    first_seen: str,
    source: str,
    issuer_ca: str | None,
    totals: dict[str, int],
    for_backfill: bool = False,
) -> DomainUpsertResult | None:
    if parking_filter is not None and parking_filter.should_skip(
        domain.domain, domain.tld, for_backfill=for_backfill
    ):
        totals["skipped_parked"] = totals.get("skipped_parked", 0) + 1
        return None

    result = store.upsert_domain(
        domain=domain.domain,
        tld=domain.tld,
        first_seen=first_seen,
        source=source,
        issuer_ca=issuer_ca,
        is_wildcard=domain.is_wildcard,
    )
    if result.is_new:
        totals["domains"] += 1
    return result
