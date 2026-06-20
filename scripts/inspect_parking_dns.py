"""Inspect DNS parking detection vs raw DNS for sample domains."""
from __future__ import annotations

import sqlite3
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from ctlogger.config import load_settings
from ctlogger.dns.classifier import classify
from ctlogger.dns.resolver import lookup_apex_with_retries
from ctlogger.domains import extract_apex

DB = Path("data/domains.db")


def inspect_apex(apex: str, settings) -> dict:
    dns = settings.dns_filter
    snapshot = lookup_apex_with_retries(apex, dns)
    result = classify(
        snapshot,
        parking_a_records=dns.parking_a_records,
        parking_ns_suffixes=dns.parking_ns_suffixes,
        parking_cname_suffixes=dns.parking_cname_suffixes,
    )
    return {
        "apex": apex,
        "classification": result.classification,
        "signals": result.signals,
        "a": snapshot.a_records,
        "aaaa": snapshot.aaaa_records,
        "mx": snapshot.mx_hosts,
        "ns": snapshot.ns_hosts,
        "cname": snapshot.cname_targets,
        "error": snapshot.error,
    }


def main() -> None:
    settings = load_settings()
    conn = sqlite3.connect(DB)

    queries = [
        (
            "GoDaddy issuer",
            """
            SELECT DISTINCT domain, tld FROM domains
            WHERE lower(COALESCE(issuer_ca,'')) LIKE '%godaddy%'
            ORDER BY RANDOM() LIMIT 25
            """,
        ),
        (
            "random .com apex",
            """
            SELECT domain, tld FROM domains WHERE tld='com'
            ORDER BY RANDOM() LIMIT 15
            """,
        ),
    ]

    missed_parking: list[dict] = []
    detected_parking: list[dict] = []

    for label, sql in queries:
        print(f"\n{'='*60}\n{label}\n{'='*60}")
        rows = conn.execute(sql).fetchall()
        seen: set[str] = set()
        for domain, tld in rows:
            apex = extract_apex(domain, tld)
            if apex in seen:
                continue
            seen.add(apex)
            info = inspect_apex(apex, settings)
            godaddy_ns = any("domaincontrol.com" in (n or "") for n in info["ns"])
            parking_ips = {"34.102.136.180", "34.98.99.30", "184.168.131.241"}
            has_known_ip = any(ip in parking_ips for ip in info["a"] + info["aaaa"])
            suspicious = has_known_ip or (
                godaddy_ns and not info["mx"] and len(info["a"]) <= 2
            )
            line = (
                f"{info['classification']:8} {apex:40} "
                f"A={info['a'][:2]} MX={bool(info['mx'])} NS={info['ns'][:2]} "
                f"sig={info['signals']}"
            )
            print(line)
            if info["classification"] == "parked":
                detected_parking.append(info)
            elif suspicious and not info["mx"]:
                missed_parking.append(info)

    print(f"\n{'='*60}\nLikely missed (suspicious but not classified parked): {len(missed_parking)}")
    for info in missed_parking:
        print(f"  {info['apex']}: A={info['a']} NS={info['ns']} cname={info['cname']}")

    conn.close()


if __name__ == "__main__":
    main()
