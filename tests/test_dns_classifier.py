from __future__ import annotations

import pytest

from ctlogger.config import load_settings
from ctlogger.dns.classifier import classify
from ctlogger.dns.filter import ParkingFilter
from ctlogger.dns.indicators import (
    DEFAULT_PARKING_A_RECORDS,
    DEFAULT_PARKING_CNAME_SUFFIXES,
    DEFAULT_PARKING_NS_SUFFIXES,
)
from ctlogger.dns.resolver import DnsSnapshot
from ctlogger.domains import extract_apex


@pytest.mark.parametrize(
    ("hostname", "tld", "expected"),
    [
        ("foo.ai", "ai", "foo.ai"),
        ("www.foo.ai", "ai", "foo.ai"),
        ("api.staging.foo.ai", "ai", "foo.ai"),
    ],
)
def test_extract_apex(hostname: str, tld: str, expected: str) -> None:
    assert extract_apex(hostname, tld) == expected


def test_classify_parking_ip_without_mx_is_parked() -> None:
    result = classify(
        DnsSnapshot(apex="example.ai", a_records=["34.102.136.180"]),
        parking_a_records=DEFAULT_PARKING_A_RECORDS,
        parking_ns_suffixes=DEFAULT_PARKING_NS_SUFFIXES,
        parking_cname_suffixes=DEFAULT_PARKING_CNAME_SUFFIXES,
    )
    assert result.classification == "parked"
    assert any("parking_ip" in signal for signal in result.signals)


def test_classify_parking_ip_with_mx_is_still_parked() -> None:
    result = classify(
        DnsSnapshot(
            apex="example.ai",
            a_records=["34.102.136.180"],
            mx_hosts=["mail.example.ai"],
        ),
        parking_a_records=DEFAULT_PARKING_A_RECORDS,
        parking_ns_suffixes=DEFAULT_PARKING_NS_SUFFIXES,
        parking_cname_suffixes=DEFAULT_PARKING_CNAME_SUFFIXES,
    )
    assert result.classification == "parked"


def test_classify_afternic_ns_is_parked_even_with_mx() -> None:
    result = classify(
        DnsSnapshot(
            apex="example.com",
            ns_hosts=["ns1.afternic.com", "ns2.afternic.com"],
            mx_hosts=["mail.example.com"],
        ),
        parking_a_records=DEFAULT_PARKING_A_RECORDS,
        parking_ns_suffixes=DEFAULT_PARKING_NS_SUFFIXES,
        parking_cname_suffixes=DEFAULT_PARKING_CNAME_SUFFIXES,
    )
    assert result.classification == "parked"


def test_classify_godaddy_parking_ip_without_mx() -> None:
    result = classify(
        DnsSnapshot(apex="example.com", a_records=["15.197.148.33", "3.33.130.190"]),
        parking_a_records=DEFAULT_PARKING_A_RECORDS,
        parking_ns_suffixes=DEFAULT_PARKING_NS_SUFFIXES,
        parking_cname_suffixes=DEFAULT_PARKING_CNAME_SUFFIXES,
    )
    assert result.classification == "parked"
    assert any("parking_ip" in s for s in result.signals)


def test_classify_afternic_ns_is_parked() -> None:
    result = classify(
        DnsSnapshot(
            apex="example.com",
            ns_hosts=["ns1.afternic.com", "ns2.afternic.com"],
        ),
        parking_a_records=DEFAULT_PARKING_A_RECORDS,
        parking_ns_suffixes=DEFAULT_PARKING_NS_SUFFIXES,
        parking_cname_suffixes=DEFAULT_PARKING_CNAME_SUFFIXES,
    )
    assert result.classification == "parked"


def test_classify_non_parking_a_is_active() -> None:
    result = classify(
        DnsSnapshot(apex="example.ai", a_records=["93.184.216.34"]),
        parking_a_records=DEFAULT_PARKING_A_RECORDS,
        parking_ns_suffixes=DEFAULT_PARKING_NS_SUFFIXES,
        parking_cname_suffixes=DEFAULT_PARKING_CNAME_SUFFIXES,
    )
    assert result.classification == "active"


def test_classify_dns_error_is_unknown() -> None:
    result = classify(
        DnsSnapshot(apex="example.ai", error="timeout"),
        parking_a_records=DEFAULT_PARKING_A_RECORDS,
        parking_ns_suffixes=DEFAULT_PARKING_NS_SUFFIXES,
        parking_cname_suffixes=DEFAULT_PARKING_CNAME_SUFFIXES,
    )
    assert result.classification == "unknown"


def test_parking_filter_skips_parked_domain(sample_settings, store, monkeypatch) -> None:
    sample_settings.dns_filter.enabled = True

    def fake_classify_apex(self, apex: str, *, force_refresh_parked: bool = True):
        from ctlogger.dns.classifier import ClassifyResult

        if apex == "parked.ai":
            return ClassifyResult(classification="parked", signals=["parking_ip"])
        return ClassifyResult(classification="active", signals=["non_parking_a"])

    monkeypatch.setattr(ParkingFilter, "classify_apex", fake_classify_apex)
    parking_filter = ParkingFilter(sample_settings, store)
    assert parking_filter.should_skip("www.parked.ai", "ai") is True
    assert parking_filter.should_skip("www.real.ai", "ai") is False
    parking_filter.close()
