#!/usr/bin/env python3
"""CTlogger CLI — Certificate Transparency domain scanner."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

import uvicorn

from ctlogger.certstream.monitor import CertStreamMonitor
from ctlogger.config import load_settings
from ctlogger.crtsh.backfill import run_backfill
from ctlogger.dns.purge import purge_parked_domains
from ctlogger.storage.db import DomainStore
from ctlogger.web.app import create_app
from ctlogger.web.backfill_runner import BackfillRunner
from ctlogger.web.event_bus import DashboardEventBus
from ctlogger.web.runtime_controls import RuntimeControls


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Scan Certificate Transparency logs for newly certificated domains.",
    )
    parser.add_argument(
        "--config",
        default="config.json",
        help="Path to config.json (default: config.json)",
    )
    parser.add_argument(
        "--tld",
        action="append",
        dest="tlds",
        help="Override configured TLD(s); repeatable",
    )

    subparsers = parser.add_subparsers(dest="command", required=True)

    backfill = subparsers.add_parser("backfill", help="Backfill domains from crt.sh or CT logs")
    backfill.add_argument(
        "--source",
        choices=["postgresql", "http", "ctlogs"],
        help="Backfill source (default: from config)",
    )
    backfill.add_argument(
        "--limit",
        type=int,
        metavar="N",
        help="Smoke test: fetch at most N certificate rows (skips chunk tracking)",
    )

    subparsers.add_parser("monitor", help="Run CertStream monitor in the foreground")

    serve = subparsers.add_parser("serve", help="Start web dashboard")
    serve.add_argument("--host", help="Bind host (overrides config)")
    serve.add_argument("--port", type=int, help="Bind port (overrides config)")
    serve.add_argument(
        "--no-monitor",
        action="store_true",
        help="Do not start CertStream in the background",
    )
    serve.add_argument(
        "--backfill",
        action="store_true",
        help="Start CT/crt.sh backfill in the background",
    )
    serve.add_argument(
        "--backfill-source",
        choices=["postgresql", "http", "ctlogs"],
        help="Backfill source when using --backfill (default: ctlogs)",
    )

    export = subparsers.add_parser("export", help="Export domains to a file")
    export.add_argument("--format", choices=["csv"], default="csv")
    export.add_argument("--output", required=True, help="Output file path")
    export.add_argument("--since", help="Only export domains first seen since ISO date")
    export.add_argument("--query", help="Filter domains containing this substring")

    subparsers.add_parser("stats", help="Print domain statistics")

    purge = subparsers.add_parser("purge", help="Remove domains matching exclude_suffixes filters")
    purge.add_argument(
        "--dry-run",
        action="store_true",
        help="Report how many rows would be deleted without changing the database",
    )

    purge_parked = subparsers.add_parser(
        "purge-parked",
        help="Remove domains whose apex DNS indicates parking/reseller status",
    )
    purge_parked.add_argument(
        "--dry-run",
        action="store_true",
        help="Report how many rows would be deleted without changing the database",
    )
    purge_parked.add_argument(
        "--quiet",
        action="store_true",
        help="Disable progress bar",
    )
    purge_parked.add_argument(
        "--sample",
        type=int,
        metavar="N",
        help="Uniform random sample of N apex domains (for testing)",
    )
    purge_parked.add_argument(
        "--seed",
        type=int,
        help="Random seed for --sample (optional, for reproducible runs)",
    )
    purge_parked.add_argument(
        "--refresh",
        action="store_true",
        help="Clear cached DNS classifications before scanning",
    )

    return parser


def cmd_backfill(args: argparse.Namespace) -> int:
    settings = load_settings(args.config, tlds=args.tlds)
    store = DomainStore(settings.database)
    try:
        totals = run_backfill(settings, store, source=args.source, limit=args.limit)
        print(
            f"Backfill complete: {totals['domains']} new domains from "
            f"{totals['rows']} cert rows "
            f"({totals['skipped_chunks']} chunks skipped, "
            f"{totals['failed_chunks']} failed, "
            f"{totals.get('skipped_logs', 0)} logs skipped, "
            f"{totals.get('failed_logs', 0)} logs failed, "
            f"{totals.get('skipped_parked', 0)} parked skipped)."
        )
        failed = totals["failed_chunks"] + totals.get("failed_logs", 0)
        return 0 if failed == 0 else 1
    finally:
        store.close()


def cmd_monitor(args: argparse.Namespace) -> int:
    settings = load_settings(args.config, tlds=args.tlds)
    store = DomainStore(settings.database)
    monitor = CertStreamMonitor(settings, store)
    try:
        monitor.run_foreground()
        return 0
    finally:
        store.close()


def cmd_serve(args: argparse.Namespace) -> int:
    settings = load_settings(args.config, tlds=args.tlds)
    store = DomainStore(settings.database)
    event_bus = DashboardEventBus()
    controls = RuntimeControls(settings)
    monitor = CertStreamMonitor(settings, store, event_bus=event_bus, controls=controls)

    start_monitor = settings.web.start_monitor and not args.no_monitor
    if start_monitor:
        monitor.start_background()
        print("CertStream monitor started in background.")

    backfill_runner = BackfillRunner(
        settings,
        store,
        source=args.backfill_source if args.backfill else None,
        event_bus=event_bus,
        controls=controls,
    )
    if args.backfill:
        source = args.backfill_source or "ctlogs"
        backfill_runner.start(source=source)
        print(f"Backfill started in background (source={source}).")

    app = create_app(
        settings,
        store,
        event_bus=event_bus,
        monitor=monitor,
        backfill_runner=backfill_runner,
        controls=controls,
    )
    host = args.host or settings.web.host
    port = args.port or settings.web.port
    print(f"Dashboard available at http://{host}:{port}/")
    try:
        uvicorn.run(app, host=host, port=port, log_level="info")
        return 0
    finally:
        backfill_runner.stop()
        monitor.stop()
        store.close()


def cmd_export(args: argparse.Namespace) -> int:
    settings = load_settings(args.config, tlds=args.tlds)
    store = DomainStore(settings.database)
    try:
        tld = args.tlds[0] if args.tlds and len(args.tlds) == 1 else None
        csv_data = store.export_csv(tld=tld, query=args.query, since=args.since)
        output = Path(args.output)
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(csv_data, encoding="utf-8")
        print(f"Exported to {output}")
        return 0
    finally:
        store.close()


def cmd_stats(args: argparse.Namespace) -> int:
    settings = load_settings(args.config, tlds=args.tlds)
    store = DomainStore(settings.database)
    try:
        stats = store.get_stats()
        print(f"Total domains: {stats['total']}")
        print(f"New today: {stats['today']}")
        print("By TLD:")
        for tld, count in stats["by_tld"].items():
            print(f"  .{tld}: {count}")
        print("By source:")
        for source, count in stats["by_source"].items():
            print(f"  {source}: {count}")
        return 0
    finally:
        store.close()


def cmd_purge(args: argparse.Namespace) -> int:
    settings = load_settings(args.config, tlds=args.tlds)
    store = DomainStore(settings.database)
    try:
        result = store.purge_excluded_suffixes(
            settings.filters.exclude_suffixes,
            dry_run=args.dry_run,
        )
        action = "Would delete" if args.dry_run else "Deleted"
        print(
            f"{action} {result['deleted']} of {result['scanned']} domains "
            f"({result['remaining']} remaining)."
        )
        return 0
    finally:
        store.close()


def cmd_purge_parked(args: argparse.Namespace) -> int:
    settings = load_settings(args.config, tlds=args.tlds)
    store = DomainStore(settings.database)
    try:
        result = purge_parked_domains(
            settings,
            store,
            dry_run=args.dry_run,
            show_progress=not args.quiet,
            sample_size=args.sample,
            sample_seed=args.seed,
            refresh_cache=args.refresh,
        )
        action = "Would delete" if args.dry_run else "Deleted"
        sample_note = ""
        if result.get("sample_size") is not None:
            sample_note = f" (random sample of {result['scanned_apexes']}/{result['total_apexes']} apexes)"
        print(
            f"{action} {result['deleted']} domain rows across "
            f"{result['parked_apexes']} parked apexes "
            f"({result.get('active_apexes', 0)} active, "
            f"{result.get('unknown_apexes', 0)} unknown, "
            f"{result['scanned_apexes']} scanned){sample_note}."
        )
        return 0
    finally:
        store.close()


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    if not Path(args.config).is_file() and "CTLOGGER_CONFIG" not in __import__("os").environ:
        sample = Path("config.sample.json")
        if sample.is_file():
            print(
                f"Config not found: {args.config}\n"
                f"Copy {sample} to config.json and adjust settings.",
                file=sys.stderr,
            )
            return 2

    commands = {
        "backfill": cmd_backfill,
        "monitor": cmd_monitor,
        "serve": cmd_serve,
        "export": cmd_export,
        "stats": cmd_stats,
        "purge": cmd_purge,
        "purge-parked": cmd_purge_parked,
    }
    return commands[args.command](args)


if __name__ == "__main__":
    raise SystemExit(main())
