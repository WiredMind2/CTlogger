import asyncio

from ctlogger.certstream.monitor import CertStreamMonitor
from ctlogger.config import DnsFilterSettings, Settings
from ctlogger.storage.db import DomainStore
from ctlogger.web.event_bus import DashboardEventBus


def test_certstream_callback_filters_and_publishes(tmp_path):
    settings = Settings(
        tlds=["ai"],
        lookback_days=30,
        database=str(tmp_path / "test.db"),
        dns_filter=DnsFilterSettings(enabled=False),
    )
    store = DomainStore(settings.database)
    bus = DashboardEventBus()
    monitor = CertStreamMonitor(settings, store, event_bus=bus)

    async def drain():
        queue = bus.subscribe()
        message = {
            "message_type": "certificate_update",
            "data": {
                "leaf_cert": {
                    "all_domains": ["new.ai", "ignored.com"],
                    "issuer": {"O": "Test CA"},
                }
            },
        }
        monitor._handle_message(message)
        event = await asyncio.wait_for(queue.get(), timeout=1)
        assert event is not None
        assert event["type"] == "domain"
        assert event["domain"] == "new.ai"
        bus.unsubscribe(queue)

    asyncio.run(drain())

    stats = store.get_stats()
    assert stats["total"] == 1
    store.close()


def test_certstream_ignores_non_certificate_messages(tmp_path):
    settings = Settings(tlds=["ai"], database=str(tmp_path / "test.db"), dns_filter=DnsFilterSettings(enabled=False))
    store = DomainStore(settings.database)
    monitor = CertStreamMonitor(settings, store)
    monitor._handle_message({"message_type": "heartbeat"})
    assert store.get_stats()["total"] == 0
    store.close()
