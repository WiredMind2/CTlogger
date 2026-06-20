from datetime import datetime, timezone

import pytest
from fastapi.testclient import TestClient

from ctlogger.config import Settings
from ctlogger.storage.db import DomainStore
from ctlogger.web.app import create_app


@pytest.fixture
def web_client(tmp_path):
    settings = Settings(
        tlds=["ai"],
        lookback_days=30,
        database=str(tmp_path / "test.db"),
    )
    store = DomainStore(settings.database)
    store.upsert_domain(
        domain="web.ai",
        tld="ai",
        first_seen=datetime(2026, 1, 5, tzinfo=timezone.utc),
        source="crtsh",
        issuer_ca="Test CA",
    )
    app = create_app(settings, store)
    client = TestClient(app)
    yield client, store
    store.close()


def test_api_stats_shape(web_client):
    client, _ = web_client
    response = client.get("/api/stats")
    assert response.status_code == 200
    data = response.json()
    assert data["total"] == 1
    assert "by_tld" in data
    assert data["by_tld"]["ai"] == 1


def test_api_domains_pagination(web_client):
    client, store = web_client
    store.upsert_domain(
        domain="beta.ai",
        tld="ai",
        first_seen=datetime(2026, 2, 1, tzinfo=timezone.utc),
        source="certstream",
    )
    response = client.get("/api/domains", params={"q": "web"})
    assert response.status_code == 200
    data = response.json()
    assert data["total"] == 1
    assert data["items"][0]["domain"] == "web.ai"


def test_export_csv_headers(web_client):
    client, _ = web_client
    response = client.get("/export.csv")
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/csv")
    assert "domain,tld,first_seen" in response.text.splitlines()[0]


def test_dashboard_html(web_client):
    client, _ = web_client
    response = client.get("/")
    assert response.status_code == 200
    assert "Certificate Transparency Monitor" in response.text


def test_live_sse_content_type(web_client):
    client, _ = web_client
    with client.stream("GET", "/api/live") as response:
        assert response.status_code == 200
        assert response.headers["content-type"].startswith("text/event-stream")
        next(response.iter_lines(), None)


def test_api_backfill_status(web_client):
    client, store = web_client
    store.mark_ct_log_started(
        log_id="log-1",
        log_url="https://example.test/log/",
        log_description="Test Log",
        lowest_index=100,
        tree_size=1000,
        entries_processed=50,
    )
    response = client.get("/api/backfill/status")
    assert response.status_code == 200
    data = response.json()
    assert data["active"] is True
    assert len(data["ctlogs"]) == 1
    assert data["stats"]["total"] == 1
