from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import MagicMock

import pytest

from ctlogger.config import Settings
from ctlogger.ctlogs.backfill import run_ctlogs_backfill
from ctlogger.ctlogs.client import CTLogEntry, SignedTreeHead
from ctlogger.ctlogs.crawler import tail_crawl_log
from ctlogger.ctlogs.log_list import CTLogInfo
from ctlogger.storage.db import DomainStore


FIXTURES = Path(__file__).parent / "fixtures" / "ct"


@pytest.fixture
def x509_entry() -> dict:
    return json.loads((FIXTURES / "x509_entry.json").read_text(encoding="utf-8"))


def test_tail_crawl_stops_at_cutoff(x509_entry):
    cutoff = datetime(2025, 1, 1, tzinfo=timezone.utc)
    recent = datetime(2025, 6, 1, tzinfo=timezone.utc)

    client = MagicMock()
    client.get_entries.return_value = [
        CTLogEntry(leaf_input=x509_entry["leaf_input"], extra_data=""),
    ]

    settings = MagicMock()
    settings.batch_size = 32
    settings.rate_limit_seconds = 0

    rows = list(
        tail_crawl_log(
            client=client,
            log_id="test-log",
            cutoff=cutoff,
            tree_size=1,
            start_index=0,
            settings=settings,
        )
    )

    assert len(rows) == 1
    row, state = rows[0]
    assert state.stopped_at_cutoff is True
    assert row.dns_names


def test_tail_crawl_continues_when_within_cutoff(x509_entry, monkeypatch):
    cutoff = datetime(2020, 1, 1, tzinfo=timezone.utc)

    client = MagicMock()
    client.get_entries.return_value = [
        CTLogEntry(leaf_input=x509_entry["leaf_input"], extra_data=""),
    ]

    settings = MagicMock()
    settings.batch_size = 32
    settings.rate_limit_seconds = 0

    rows = list(
        tail_crawl_log(
            client=client,
            log_id="test-log",
            cutoff=cutoff,
            tree_size=1,
            start_index=0,
            settings=settings,
        )
    )

    assert len(rows) == 1
    _, state = rows[0]
    assert state.stopped_at_cutoff is False


def test_ctlogs_backfill_upserts_matching_domain(tmp_path, x509_entry):
    settings = Settings(
        tlds=["co.uk"],
        lookback_days=3650,
        database=str(tmp_path / "test.db"),
    )
    store = DomainStore(settings.database)

    log = CTLogInfo(
        log_id="test-log",
        url="https://example.test/log/",
        description="Test Log",
        state="usable",
    )

    mock_client = MagicMock()
    mock_client.get_sth.return_value = SignedTreeHead(tree_size=1)
    mock_client.get_entries.return_value = [
        CTLogEntry(leaf_input=x509_entry["leaf_input"], extra_data=""),
    ]

    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(
            "ctlogger.ctlogs.backfill.fetch_log_list",
            lambda _settings: [log],
        )
        mp.setattr(
            "ctlogger.ctlogs.backfill.CTLogClient",
            lambda *_args, **_kwargs: mock_client,
        )
        totals = run_ctlogs_backfill(settings, store, limit=1)

    assert totals["rows"] == 1
    assert totals["domains"] >= 1
    stats = store.get_stats()
    assert stats["by_source"].get("ctlogs", 0) >= 1
    store.close()


def test_ctlogs_backfill_skips_completed_log(tmp_path):
    settings = Settings(
        tlds=["ai"],
        lookback_days=30,
        database=str(tmp_path / "test.db"),
    )
    store = DomainStore(settings.database)
    store.mark_ct_log_completed(
        log_id="done-log",
        log_url="https://example.test/log/",
        lowest_index=0,
        tree_size=100,
        entries_processed=100,
    )

    log = CTLogInfo(
        log_id="done-log",
        url="https://example.test/log/",
        description="Done Log",
        state="usable",
    )

    mock_client = MagicMock()
    mock_client.get_sth.return_value = SignedTreeHead(tree_size=100)

    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(
            "ctlogger.ctlogs.backfill.fetch_log_list",
            lambda _settings: [log],
        )
        mp.setattr(
            "ctlogger.ctlogs.backfill.CTLogClient",
            lambda *_args, **_kwargs: mock_client,
        )
        totals = run_ctlogs_backfill(settings, store)

    assert totals["skipped_logs"] == 1
    mock_client.get_entries.assert_not_called()
    store.close()
