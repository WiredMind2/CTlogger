"""Insert sample domains when external CT sources are unavailable."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

from ctlogger.config import load_settings
from ctlogger.storage.db import DomainStore

SAMPLES = [
    ("alpha-startup.ai", "Let's Encrypt"),
    ("beta-labs.ai", "Google Trust Services"),
    ("gamma-app.ai", "ZeroSSL"),
    ("delta-io.ai", "Let's Encrypt"),
    ("epsilon-dev.ai", "Amazon"),
]


def main() -> int:
    settings = load_settings("config.json")
    store = DomainStore(settings.database)
    now = datetime.now(timezone.utc)
    added = 0

    for idx, (domain, issuer) in enumerate(SAMPLES):
        result = store.upsert_domain(
            domain=domain,
            tld="ai",
            first_seen=now - timedelta(hours=idx),
            source="sample",
            issuer_ca=issuer,
            is_wildcard=False,
        )
        if result.is_new:
            added += 1
            print(f"  + {domain}")

    stats = store.get_stats()
    print(f"Seeded {added} sample domains ({stats['total']} total in DB).")
    store.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
