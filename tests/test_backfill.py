from datetime import datetime, timezone
from unittest.mock import MagicMock, patch

import pytest

from ctlogger.config import DnsFilterSettings, Settings
from ctlogger.crtsh.backfill import iter_date_chunks, run_backfill
from ctlogger.crtsh.http_client import CrtShHttpClient
from ctlogger.crtsh.pg_client import PgCertRow
from ctlogger.storage.db import DomainStore


def test_iter_date_chunks_splits_window():
    end = datetime(2026, 1, 31, tzinfo=timezone.utc)
    chunks = iter_date_chunks(lookback_days=10, chunk_days=7, end=end)
    assert len(chunks) == 2
    assert chunks[0][0] < chunks[0][1] <= chunks[1][0] < chunks[1][1]


def test_http_backfill_warns_on_truncation(tmp_path, capsys):
    settings = Settings(
        tlds=["ai"],
        lookback_days=30,
        database=str(tmp_path / "test.db"),
        dns_filter=DnsFilterSettings(enabled=False),
    )
    settings.crtsh.source = "http"
    store = DomainStore(settings.database)

    mock_client = MagicMock()
    mock_client.fetch_tld.return_value = (
        [
            MagicMock(
                issuer_name="Test CA",
                name_value="sample.ai",
                entry_timestamp=datetime(2026, 1, 10, tzinfo=timezone.utc),
            )
        ],
        True,
    )

    with patch("ctlogger.crtsh.backfill.CrtShHttpClient", return_value=mock_client):
        totals = run_backfill(settings, store, source="http")

    assert totals["domains"] == 1
    captured = capsys.readouterr()
    assert "truncated" in captured.out.lower()
    store.close()


def test_pg_backfill_skips_completed_chunks(tmp_path):
    settings = Settings(
        tlds=["ai"],
        lookback_days=7,
        database=str(tmp_path / "test.db"),
        dns_filter=DnsFilterSettings(enabled=False),
    )
    settings.crtsh.postgresql.chunk_days = 7
    store = DomainStore(settings.database)

    chunks = iter_date_chunks(
        lookback_days=settings.lookback_days,
        chunk_days=settings.crtsh.postgresql.chunk_days,
    )
    start_iso = chunks[0][0].astimezone(timezone.utc).replace(microsecond=0).isoformat()
    end_iso = chunks[0][1].astimezone(timezone.utc).replace(microsecond=0).isoformat()
    store.mark_chunk_completed(
        tld="ai",
        chunk_start=start_iso,
        chunk_end=end_iso,
        rows_processed=10,
    )

    mock_pg = MagicMock()
    mock_pg.iter_chunk.return_value = iter(
        [
            PgCertRow(
                issuer_name="CA",
                name_value="fresh.ai",
                first_seen=datetime(2026, 1, 2, tzinfo=timezone.utc),
            )
        ]
    )

    with patch("ctlogger.crtsh.backfill.CrtShPgClient", return_value=mock_pg):
        totals = run_backfill(settings, store, source="postgresql")

    assert totals["skipped_chunks"] >= 1
    assert totals["domains"] == 0
    mock_pg.iter_chunk.assert_not_called()
    store.close()


def test_http_client_retries_on_502():
    settings = MagicMock()
    settings.base_url = "https://crt.sh"
    settings.timeout_seconds = 5
    settings.max_retries = 2
    settings.rate_limit_seconds = 0

    client = CrtShHttpClient(settings)
    response_ok = MagicMock()
    response_ok.status_code = 200
    response_ok.text = "[]"
    response_ok.json.return_value = []

    response_bad = MagicMock()
    response_bad.status_code = 502
    response_bad.raise_for_status.side_effect = lambda: (_ for _ in ()).throw(
        __import__("requests").HTTPError(response=response_bad)
    )

    client._session.get = MagicMock(side_effect=[response_bad, response_ok])
    rows, truncated = client.fetch_tld("ai")
    assert rows == []
    assert truncated is False
