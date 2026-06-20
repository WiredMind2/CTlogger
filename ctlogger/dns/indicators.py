from __future__ import annotations

DEFAULT_PARKING_A_RECORDS = [
    # Legacy GoDaddy / Google parking frontends
    "34.102.136.180",
    "34.98.99.30",
    "184.168.131.241",
    # GoDaddy official "Park a domain" IPs (help.godaddy.com #23936)
    "3.33.130.190",
    "15.197.148.33",
    # GoDaddy CashParking / lander apex (not domain forwarding — see 15.197.225.x)
    "15.197.204.56",
    "3.33.243.145",
    # GoDaddy lander-only apex
    "15.197.240.20",
    # GoDaddy AWS-hosted lander / Website Builder placeholders
    "76.223.67.189",
    "13.248.213.45",
    "76.223.105.230",
    "13.248.243.5",
    # Afternic for-sale landing (when NS not delegated)
    "76.223.54.146",
    "13.248.169.48",
]

DEFAULT_PARKING_NS_SUFFIXES = [
    "afternic.com",
    "cashparking.com",
    "sedoparking.com",
    "bodis.com",
]

DEFAULT_PARKING_CNAME_SUFFIXES = [
    "parked.godaddy.com",
]


def _normalize_host(value: str) -> str:
    return value.strip().lower().rstrip(".")


def host_matches_suffix(hostname: str, suffix: str) -> bool:
    host = _normalize_host(hostname)
    suffix = _normalize_host(suffix)
    return host == suffix or host.endswith(f".{suffix}")


def any_host_matches_suffix(hostnames: list[str], suffixes: list[str]) -> bool:
    for hostname in hostnames:
        for suffix in suffixes:
            if host_matches_suffix(hostname, suffix):
                return True
    return False


def all_hosts_match_suffixes(hostnames: list[str], suffixes: list[str]) -> bool:
    if not hostnames:
        return False
    for hostname in hostnames:
        if not any(host_matches_suffix(hostname, suffix) for suffix in suffixes):
            return False
    return True


def ip_matches_parking(ip: str, parking_ips: list[str]) -> bool:
    return _normalize_host(ip) in {_normalize_host(item) for item in parking_ips}
