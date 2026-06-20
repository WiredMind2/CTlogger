from datetime import datetime, timezone

from ctlogger.storage.db import DomainStore


def test_upsert_keeps_earliest_first_seen(store: DomainStore):
    first = store.upsert_domain(
        domain="alpha.ai",
        tld="ai",
        first_seen="2026-02-01T00:00:00+00:00",
        source="crtsh",
        issuer_ca="Let's Encrypt",
    )
    assert first.is_new is True

    second = store.upsert_domain(
        domain="alpha.ai",
        tld="ai",
        first_seen="2026-01-01T00:00:00+00:00",
        source="certstream",
        issuer_ca="Other CA",
    )
    assert second.is_new is False
    assert second.first_seen == "2026-01-01T00:00:00+00:00"

    later = store.upsert_domain(
        domain="alpha.ai",
        tld="ai",
        first_seen="2026-03-01T00:00:00+00:00",
        source="certstream",
    )
    assert later.first_seen == "2026-01-01T00:00:00+00:00"


def test_list_domains_filters_and_paginates(store: DomainStore):
    store.upsert_domain(
        domain="one.ai",
        tld="ai",
        first_seen=datetime(2026, 1, 1, tzinfo=timezone.utc),
        source="crtsh",
    )
    store.upsert_domain(
        domain="two.ai",
        tld="ai",
        first_seen=datetime(2026, 2, 1, tzinfo=timezone.utc),
        source="crtsh",
    )
    store.upsert_domain(
        domain="other.io",
        tld="io",
        first_seen=datetime(2026, 2, 1, tzinfo=timezone.utc),
        source="crtsh",
    )

    result = store.list_domains(tld="ai", query="two", page=1, page_size=10)
    assert result["total"] == 1
    assert result["items"][0].domain == "two.ai"


def test_backfill_progress_tracking(store: DomainStore):
    store.mark_chunk_started(tld="ai", chunk_start="2026-01-01", chunk_end="2026-01-08")
    assert store.is_chunk_completed(tld="ai", chunk_start="2026-01-01", chunk_end="2026-01-08") is False

    store.mark_chunk_completed(
        tld="ai",
        chunk_start="2026-01-01",
        chunk_end="2026-01-08",
        rows_processed=42,
    )
    assert store.is_chunk_completed(tld="ai", chunk_start="2026-01-01", chunk_end="2026-01-08") is True

    progress = store.get_backfill_progress()
    assert progress[0]["rows_processed"] == 42


def test_export_csv_contains_header(store: DomainStore):
    store.upsert_domain(
        domain="export.ai",
        tld="ai",
        first_seen=datetime(2026, 1, 1, tzinfo=timezone.utc),
        source="crtsh",
        issuer_ca="Test CA",
    )
    csv_data = store.export_csv()
    assert "domain,tld,first_seen" in csv_data.splitlines()[0]
    assert "export.ai" in csv_data


def test_purge_excluded_suffixes(store: DomainStore):
    store.upsert_domain(
        domain="good.ai",
        tld="ai",
        first_seen=datetime(2026, 1, 1, tzinfo=timezone.utc),
        source="ctlogs",
    )
    store.upsert_domain(
        domain="cache.foo.amazonaws.com",
        tld="com",
        first_seen=datetime(2026, 1, 1, tzinfo=timezone.utc),
        source="ctlogs",
    )
    store.upsert_domain(
        domain="my-site.netlify.app",
        tld="app",
        first_seen=datetime(2026, 1, 1, tzinfo=timezone.utc),
        source="ctlogs",
    )

    preview = store.purge_excluded_suffixes(["amazonaws.com"], dry_run=True)
    assert preview["deleted"] == 1
    assert store.get_stats()["total"] == 3

    result = store.purge_excluded_suffixes(["amazonaws.com"])
    assert result["deleted"] == 1
    assert store.get_stats()["total"] == 2
