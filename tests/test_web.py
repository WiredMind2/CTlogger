from datetime import datetime, timezone

import pytest
from fastapi.testclient import TestClient

from ctlogger.certstream.monitor import CertStreamMonitor
from ctlogger.config import Settings
from ctlogger.storage.db import DomainStore
from ctlogger.web.app import create_app
from ctlogger.web.backfill_runner import BackfillRunner
from ctlogger.web.runtime_controls import RuntimeControls


@pytest.fixture
def web_client(tmp_path):
    settings = Settings(
        tlds=["ai", "io"],
        lookback_days=30,
        database=str(tmp_path / "test.db"),
    )
    store = DomainStore(settings.database)
    controls = RuntimeControls(settings)
    monitor = CertStreamMonitor(settings, store, controls=controls)

    def fake_listen(_callback, url=None):
        import time

        while not monitor._stop.is_set():
            time.sleep(0.01)

    monitor._listen_fn = fake_listen
    backfill_runner = BackfillRunner(settings, store, controls=controls)
    store.upsert_domain(
        domain="web.ai",
        tld="ai",
        first_seen=datetime(2026, 1, 5, tzinfo=timezone.utc),
        source="crtsh",
        issuer_ca="Test CA",
    )
    app = create_app(
        settings,
        store,
        monitor=monitor,
        backfill_runner=backfill_runner,
        controls=controls,
    )
    client = TestClient(app)
    yield client, store, controls, monitor, backfill_runner
    store.close()

def test_api_stats_shape(web_client):
    client, *_ = web_client
    response = client.get("/api/stats")
    assert response.status_code == 200
    data = response.json()
    assert data["total"] == 1
    assert "by_tld" in data
    assert data["by_tld"]["ai"] == 1


def test_api_domains_pagination(web_client):
    client, store, *_ = web_client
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
    client, *_ = web_client
    response = client.get("/export.csv")
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/csv")
    assert "domain,tld,first_seen" in response.text.splitlines()[0]


def test_dashboard_html(web_client):
    client, *_ = web_client
    response = client.get("/")
    assert response.status_code == 200
    assert "Certificate Transparency Monitor" in response.text
    assert "Controls" in response.text


def test_domains_page(web_client):
    client, *_ = web_client
    response = client.get("/domains")
    assert response.status_code == 200
    assert "web.ai" in response.text


def test_live_sse_content_type(web_client):
    client, *_ = web_client
    with client.stream("GET", "/api/live") as response:
        assert response.status_code == 200
        assert response.headers["content-type"].startswith("text/event-stream")
        next(response.iter_lines(), None)


def test_api_backfill_status(web_client):
    client, store, *_ = web_client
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
    assert "controls" in data


def test_api_controls_shape(web_client):
    client, _, controls, monitor, runner = web_client
    response = client.get("/api/controls")
    assert response.status_code == 200
    data = response.json()
    assert data["monitor_running"] == monitor.is_running
    assert data["backfill_running"] == runner.is_running
    assert data["enabled_tlds"] == controls.active_tlds
    assert "ctlogs" in data["available_backfill_sources"]


def test_api_toggle_tld(web_client):
    client, _, controls, *_ = web_client
    response = client.patch("/api/controls/tlds/io", json={"enabled": False})
    assert response.status_code == 200
    assert "io" not in response.json()["enabled_tlds"]
    assert controls.active_tlds == ["ai"]

    response = client.patch("/api/controls/tlds/io", json={"enabled": True})
    assert response.status_code == 200
    assert "io" in response.json()["enabled_tlds"]


def test_api_update_settings(web_client):
    client, _, controls, *_ = web_client
    response = client.patch(
        "/api/controls/settings",
        json={"exclude_wildcards": True, "dns_filter_enabled": False, "backfill_source": "http"},
    )
    assert response.status_code == 200
    assert controls.exclude_wildcards is True
    assert controls.dns_filter_enabled is False
    assert controls.backfill_source == "http"


def test_api_monitor_start_stop(web_client):
    client, _, __, monitor, ___ = web_client
    assert monitor.is_running is False

    response = client.post("/api/controls/monitor/start")
    assert response.status_code == 200
    assert response.json()["monitor_running"] is True

    response = client.post("/api/controls/monitor/stop")
    assert response.status_code == 200
    assert response.json()["monitor_running"] is False


def test_api_backfill_start_requires_tld(web_client):
    client, _, controls, __, ___ = web_client
    controls.set_tld_enabled("ai", False)
    controls.set_tld_enabled("io", False)

    response = client.post("/api/controls/backfill/start", json={"source": "ctlogs"})
    assert response.status_code == 400
