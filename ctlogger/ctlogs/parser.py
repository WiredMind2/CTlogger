from __future__ import annotations

import base64
import struct
from dataclasses import dataclass
from datetime import datetime, timezone

from asn1crypto import x509 as asn1_x509
from cryptography import x509
from cryptography.hazmat.backends import default_backend
from cryptography.x509.oid import ExtensionOID, NameOID

# RFC 6962 MerkleLeafType
TIMESTAMPED_ENTRY = 0
PRECERT_ENTRY = 1

# RFC 6962 LogEntryType (inside timestamped_entry)
X509_ENTRY = 0
PRECERT_LOG_ENTRY = 1


@dataclass
class ParsedCert:
    dns_names: list[str]
    issuer_name: str | None
    not_before: datetime


def parse_ct_entry(leaf_input: str, extra_data: str = "") -> ParsedCert | None:
    """Decode a CT log entry leaf and extract certificate metadata."""
    try:
        leaf_bytes = base64.b64decode(leaf_input)
    except (ValueError, TypeError):
        return None
    if len(leaf_bytes) < 2:
        return None

    version = leaf_bytes[0]
    if version != 0:
        return None

    leaf_type = leaf_bytes[1]
    if leaf_type == TIMESTAMPED_ENTRY:
        return _parse_timestamped_entry(leaf_bytes)
    if leaf_type == PRECERT_ENTRY:
        return _parse_precert_leaf(leaf_bytes, extra_data)
    return None


def _read_length_prefixed(data: bytes, offset: int = 0) -> tuple[bytes, int] | None:
    """Read a 3-byte RFC 6962 length-prefixed opaque blob."""
    if len(data) - offset < 3:
        return None
    length = int.from_bytes(data[offset : offset + 3], "big")
    start = offset + 3
    end = start + length
    if end > len(data):
        return None
    return data[start:end], end


def _parse_timestamped_entry(data: bytes) -> ParsedCert | None:
    if len(data) < 12:
        return None
    entry_type = struct.unpack(">H", data[10:12])[0]
    payload = data[12:]
    if entry_type == X509_ENTRY:
        cert_result = _read_length_prefixed(payload)
        if cert_result is None:
            return _parse_x509_der(payload)
        cert_bytes, _ = cert_result
        return _parse_x509_der(cert_bytes)
    if entry_type == PRECERT_LOG_ENTRY:
        if len(payload) < 35:
            return None
        tbs_result = _read_length_prefixed(payload, offset=32)
        if tbs_result is None:
            return _parse_tbs_certificate(payload[32:])
        tbs_bytes, _ = tbs_result
        return _parse_tbs_certificate(tbs_bytes)
    return None


def _parse_precert_leaf(data: bytes, extra_data: str) -> ParsedCert | None:
    """Parse MerkleLeafType precert_entry using extra_data chain when available."""
    if len(data) < 10:
        return None
    info = data[10:]
    if len(info) >= 35:
        tbs_result = _read_length_prefixed(info, offset=32)
        if tbs_result is not None:
            tbs_bytes, _ = tbs_result
            parsed = _parse_tbs_certificate(tbs_bytes)
            if parsed is not None:
                return parsed
    if len(info) >= 32:
        parsed = _parse_tbs_certificate(info[32:])
        if parsed is not None:
            return parsed
    if extra_data:
        try:
            extra = base64.b64decode(extra_data)
            if len(extra) >= 35:
                tbs_result = _read_length_prefixed(extra, offset=32)
                if tbs_result is not None:
                    parsed = _parse_tbs_certificate(tbs_result[0])
                    if parsed is not None:
                        return parsed
        except (ValueError, TypeError):
            pass
    return None


def _parse_x509_der(cert_bytes: bytes) -> ParsedCert | None:
    try:
        cert = x509.load_der_x509_certificate(cert_bytes, default_backend())
    except ValueError:
        return None
    dns_names = _dns_names_from_crypto_cert(cert)
    issuer = _issuer_from_crypto_cert(cert)
    not_before = cert.not_valid_before_utc.replace(tzinfo=timezone.utc)
    return ParsedCert(dns_names=dns_names, issuer_name=issuer, not_before=not_before)


def _parse_tbs_certificate(tbs_bytes: bytes) -> ParsedCert | None:
    try:
        tbs = asn1_x509.TbsCertificate.load(tbs_bytes)
    except (ValueError, TypeError):
        return None

    dns_names = _dns_names_from_tbs(tbs)
    issuer = _issuer_from_tbs(tbs)
    not_before_raw = tbs["validity"]["not_before"].native
    if isinstance(not_before_raw, datetime):
        not_before = (
            not_before_raw.replace(tzinfo=timezone.utc)
            if not_before_raw.tzinfo is None
            else not_before_raw.astimezone(timezone.utc)
        )
    else:
        return None

    return ParsedCert(dns_names=dns_names, issuer_name=issuer, not_before=not_before)


def _dns_names_from_crypto_cert(cert: x509.Certificate) -> list[str]:
    names: list[str] = []
    try:
        san = cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME)
        names.extend(str(name.value) for name in san.value if isinstance(name, x509.DNSName))
    except x509.ExtensionNotFound:
        pass

    for attr in cert.subject:
        if attr.oid == NameOID.COMMON_NAME:
            names.append(str(attr.value))
    return _unique_preserve_order(names)


def _issuer_from_crypto_cert(cert: x509.Certificate) -> str | None:
    for attr in cert.issuer:
        if attr.oid == NameOID.ORGANIZATION_NAME:
            return str(attr.value)
    for attr in cert.issuer:
        if attr.oid == NameOID.COMMON_NAME:
            return str(attr.value)
    return None


def _dns_names_from_tbs(tbs: asn1_x509.TbsCertificate) -> list[str]:
    names: list[str] = []
    extensions = tbs["extensions"]
    if extensions is not None:
        for ext in extensions:
            if ext["extn_id"].native == "2.5.29.17":
                san = ext["extn_value"].parsed
                for name in san:
                    if name.name == "dns_name":
                        names.append(str(name.native))
    subject = tbs["subject"]
    if subject is not None:
        for rdn in subject.chosen:
            for attr in rdn:
                if attr["type"].native == "common_name":
                    names.append(str(attr["value"].native))
    return _unique_preserve_order(names)


def _issuer_from_tbs(tbs: asn1_x509.TbsCertificate) -> str | None:
    issuer = tbs["issuer"]
    if issuer is None:
        return None
    org = cn = None
    for rdn in issuer.chosen:
        for attr in rdn:
            if attr["type"].native == "organization_name":
                org = str(attr["value"].native)
            elif attr["type"].native == "common_name":
                cn = str(attr["value"].native)
    return org or cn


def _unique_preserve_order(values: list[str]) -> list[str]:
    seen: set[str] = set()
    result: list[str] = []
    for value in values:
        if value not in seen:
            seen.add(value)
            result.append(value)
    return result
