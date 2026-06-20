from ctlogger.config import DEFAULT_EXCLUDE_SUFFIXES
from ctlogger.domains import (
    is_excluded_suffix,
    match_tld,
    normalize_hostname,
    parse_cert_domains,
    parse_name_value,
    parse_timestamp,
)


def test_normalize_hostname_strips_wildcard_and_case():
    assert normalize_hostname("*.Example.AI.") == "example.ai"


def test_normalize_hostname_rejects_invalid():
    assert normalize_hostname("") is None
    assert normalize_hostname("not a domain") is None
    assert normalize_hostname("192.168.0.1") is None


def test_match_tld_prefers_longest_suffix():
    assert match_tld("app.example.ai", ["ai", "example.ai"]) == "example.ai"
    assert match_tld("foo.ai", ["ai"]) == "ai"


def test_parse_name_value_handles_newlines_and_filters_tld():
    rows = parse_name_value("foo.ai\nbar.com\n*.baz.ai", tlds=["ai"])
    domains = {row.domain for row in rows}
    assert domains == {"foo.ai", "baz.ai"}
    assert any(row.is_wildcard for row in rows if row.domain == "baz.ai")


def test_parse_name_value_exclude_wildcards():
    rows = parse_name_value("*.secret.ai\nplain.ai", tlds=["ai"], exclude_wildcards=True)
    assert [row.domain for row in rows] == ["plain.ai"]


def test_parse_cert_domains():
    rows = parse_cert_domains(["API.Example.AI", "other.com"], tlds=["ai"])
    assert len(rows) == 1
    assert rows[0].domain == "api.example.ai"


def test_parse_timestamp_accepts_iso_z():
    ts = parse_timestamp("2026-01-15T12:00:00Z")
    assert ts is not None
    assert ts.year == 2026


def test_is_excluded_suffix_blocks_infra():
    suffixes = DEFAULT_EXCLUDE_SUFFIXES
    assert is_excluded_suffix("foo.memorydb.eu-west-1.amazonaws.com", suffixes)
    assert is_excluded_suffix("uuid.vpn.azure.com", suffixes)
    assert is_excluded_suffix("hash.amdv.dyingbirds.com", suffixes)


def test_is_excluded_suffix_allows_personal_hosting():
    suffixes = DEFAULT_EXCLUDE_SUFFIXES
    assert not is_excluded_suffix("my-portfolio.netlify.app", suffixes)
    assert not is_excluded_suffix("my-app.vercel.app", suffixes)
    assert not is_excluded_suffix("my-api.herokuapp.com", suffixes)


def test_parse_cert_domains_applies_exclude_suffixes():
    suffixes = ["amazonaws.com"]
    rows = parse_cert_domains(
        ["startup.ai", "cache.foo.amazonaws.com"],
        tlds=["ai", "com"],
        exclude_suffixes=suffixes,
    )
    assert [row.domain for row in rows] == ["startup.ai"]
