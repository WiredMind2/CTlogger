"""DNS parking detection for CTlogger."""

from ctlogger.dns.classifier import Classification, ClassifyResult, classify
from ctlogger.dns.filter import ParkingFilter
from ctlogger.dns.resolver import DnsSnapshot, lookup_apex, lookup_apex_with_retries

__all__ = [
    "Classification",
    "ClassifyResult",
    "DnsSnapshot",
    "ParkingFilter",
    "classify",
    "lookup_apex",
    "lookup_apex_with_retries",
]
