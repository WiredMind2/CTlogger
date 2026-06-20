from __future__ import annotations

import base64
import json
from pathlib import Path

from asn1crypto import x509 as asn1_x509

from ctlogger.ctlogs.parser import _parse_tbs_certificate, parse_ct_entry

FIXTURES = Path(__file__).parent / "fixtures" / "ct"

def _load_fixture(name: str) -> dict:
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


def test_parse_x509_entry_fixture():
    entry = _load_fixture("x509_entry.json")
    parsed = parse_ct_entry(entry["leaf_input"], entry.get("extra_data", ""))
    assert parsed is not None
    assert "plexussecuritygroup.co.uk" in parsed.dns_names
    assert parsed.issuer_name is not None
    assert parsed.not_before.year == 2024


def test_parse_precert_entry_fixture():
    entry = _load_fixture("precert_entry.json")
    parsed = parse_ct_entry(entry["leaf_input"], entry.get("extra_data", ""))
    assert parsed is not None
    assert parsed.dns_names
    assert parsed.issuer_name is not None


def test_parse_precert_from_tbs_bytes():
    x509_entry = _load_fixture("x509_entry.json")
    leaf = base64.b64decode(x509_entry["leaf_input"])
    payload = leaf[12:]
    length = int.from_bytes(payload[:3], "big")
    cert_bytes = payload[3 : 3 + length]
    tbs = asn1_x509.Certificate.load(cert_bytes)["tbs_certificate"].dump()

    parsed = _parse_tbs_certificate(tbs)
    assert parsed is not None
    assert parsed.dns_names


def test_parse_invalid_leaf_returns_none():
    assert parse_ct_entry("not-base64!!!") is None
    assert parse_ct_entry(base64.b64encode(b"\xff\x01").decode()) is None
