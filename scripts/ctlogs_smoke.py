"""Quick connectivity smoke test against a CT log API."""

from __future__ import annotations

import sys

from ctlogger.config import load_settings
from ctlogger.ctlogs.client import CTLogClient
from ctlogger.ctlogs.log_list import fetch_log_list
from ctlogger.ctlogs.parser import parse_ct_entry


def main() -> int:
    settings = load_settings()
    logs = fetch_log_list(settings.ctlogs)
    if not logs:
        print("No usable CT logs found.")
        return 1

    log = logs[0]
    print(f"Using log: {log.description} ({log.url})")
    client = CTLogClient(log.url, settings.ctlogs)
    sth = client.get_sth()
    print(f"tree_size={sth.tree_size}")

    start = max(0, sth.tree_size - 5)
    entries = client.get_entries(start, sth.tree_size - 1)
    print(f"Fetched {len(entries)} entries")

    parsed_count = 0
    for entry in entries:
        parsed = parse_ct_entry(entry.leaf_input, entry.extra_data)
        if parsed is None:
            continue
        parsed_count += 1
        sample = parsed.dns_names[0] if parsed.dns_names else "(no dns names)"
        print(f"  {sample} not_before={parsed.not_before.isoformat()}")

    print(f"Parsed {parsed_count}/{len(entries)} entries successfully.")
    return 0 if parsed_count > 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
