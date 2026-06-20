from unittest.mock import MagicMock

import pytest

from ctlogger.dns.purge import _sample_apexes, purge_parked_domains


def test_sample_apexes_uniform_subset():
    apexes = [f"domain{i}.com" for i in range(100)]
    sample = _sample_apexes(apexes, 10, seed=42)
    assert len(sample) == 10
    assert len(set(sample)) == 10
    assert all(item in apexes for item in sample)
    assert _sample_apexes(apexes, 10, seed=42) == sample


def test_sample_apexes_returns_all_when_sample_exceeds_total():
    apexes = ["a.com", "b.com"]
    assert _sample_apexes(apexes, 10, seed=1) == apexes


def test_purge_parked_sample_dry_run(sample_settings, store, monkeypatch):
    store.upsert_domain(
        domain="one.com",
        tld="com",
        first_seen="2026-01-01T00:00:00+00:00",
        source="test",
    )
    store.upsert_domain(
        domain="two.com",
        tld="com",
        first_seen="2026-01-01T00:00:00+00:00",
        source="test",
    )

    mock_filter = MagicMock()
    mock_filter.classify_apex.side_effect = lambda apex, **_: MagicMock(
        classification="parked" if apex == "one.com" else "active",
        signals=["test"],
    )

    monkeypatch.setattr("ctlogger.dns.purge.ParkingFilter", lambda *a, **k: mock_filter)

    result = purge_parked_domains(
        sample_settings,
        store,
        dry_run=True,
        show_progress=False,
        sample_size=1,
        sample_seed=0,
    )
    assert result["scanned_apexes"] == 1
    assert result["total_apexes"] == 2
    assert mock_filter.classify_apex.call_count == 1
