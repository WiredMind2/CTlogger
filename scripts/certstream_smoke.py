"""Capture live domains from CertStream for a short period, then exit."""
from __future__ import annotations

import sys
import time

from ctlogger.certstream.monitor import CertStreamMonitor
from ctlogger.config import load_settings
from ctlogger.storage.db import DomainStore


def main() -> int:
    timeout = int(sys.argv[1]) if len(sys.argv) > 1 else 30

    settings = load_settings("config.json")
    store = DomainStore(settings.database)
    monitor = CertStreamMonitor(settings, store)

    before = store.get_stats()["total"]
    print(f"Listening on CertStream for {timeout}s...")
    monitor.start_background()
    time.sleep(timeout)
    monitor.stop()
    time.sleep(1)

    stats = store.get_stats()
    new_count = stats["total"] - before
    print(f"Captured {new_count} new domains ({stats['total']} total).")
    result = store.list_domains(page=1, page_size=10)
    for item in result["items"][:10]:
        print(f"  {item.domain}  first_seen={item.first_seen}  source={item.source}")
    store.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
