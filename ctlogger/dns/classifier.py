from __future__ import annotations

from dataclasses import dataclass, field
from typing import Literal

from ctlogger.dns.indicators import (
    all_hosts_match_suffixes,
    any_host_matches_suffix,
    ip_matches_parking,
)
from ctlogger.dns.resolver import DnsSnapshot

Classification = Literal["parked", "active", "unknown"]


@dataclass(frozen=True)
class ClassifyResult:
    classification: Classification
    signals: list[str] = field(default_factory=list)


def classify(
    snapshot: DnsSnapshot,
    *,
    parking_a_records: list[str],
    parking_ns_suffixes: list[str],
    parking_cname_suffixes: list[str],
) -> ClassifyResult:
    signals: list[str] = []

    if snapshot.error:
        signals.append(f"error:{snapshot.error}")
        return ClassifyResult(classification="unknown", signals=signals)

    # Marketplace / parking nameservers — skip even when MX exists (Afternic, CashParking, etc.)
    if snapshot.ns_hosts and all_hosts_match_suffixes(snapshot.ns_hosts, parking_ns_suffixes):
        signals.append("parking_ns")
        return ClassifyResult(classification="parked", signals=signals)

    parking_ips = [ip for ip in snapshot.a_records + snapshot.aaaa_records if ip_matches_parking(ip, parking_a_records)]
    if parking_ips:
        signals.append(f"parking_ip:{','.join(parking_ips)}")
        return ClassifyResult(classification="parked", signals=signals)

    if snapshot.cname_targets and any_host_matches_suffix(
        snapshot.cname_targets, parking_cname_suffixes
    ):
        signals.append("parking_cname")
        return ClassifyResult(classification="parked", signals=signals)

    if snapshot.mx_hosts:
        signals.append("mx_present")
        return ClassifyResult(classification="active", signals=signals)

    if snapshot.a_records or snapshot.aaaa_records:
        signals.append("non_parking_a")
        return ClassifyResult(classification="active", signals=signals)

    if snapshot.ns_hosts:
        signals.append("ns_only")
        return ClassifyResult(classification="unknown", signals=signals)

    signals.append("no_records")
    return ClassifyResult(classification="unknown", signals=signals)
