from ctlogger.config import load_settings


def test_load_settings_from_file(config_file):
    settings = load_settings(config_file)
    assert settings.tlds == ["ai"]
    assert settings.lookback_days == 90
    assert settings.database == "data/test.db"


def test_load_settings_ctlogs_defaults(config_file):
    settings = load_settings(config_file)
    assert settings.ctlogs.batch_size == 32
    assert settings.ctlogs.log_ids is None
    assert settings.ctlogs.include_readonly_logs is False


def test_load_settings_dns_filter_defaults(config_file):
    settings = load_settings(config_file)
    assert settings.dns_filter.enabled is True
    assert settings.dns_filter.enabled_on_backfill is False
    assert settings.dns_filter.resolvers == ["system"]
    assert "34.102.136.180" in settings.dns_filter.parking_a_records


def test_load_settings_dns_filter_from_file(tmp_path):
    config = tmp_path / "config.json"
    config.write_text(
        """
        {
          "tlds": ["ai"],
          "dns_filter": {
            "enabled": false,
            "concurrency": 5,
            "resolvers": ["192.168.1.1", "system"]
          }
        }
        """,
        encoding="utf-8",
    )
    settings = load_settings(config)
    assert settings.dns_filter.enabled is False
    assert settings.dns_filter.concurrency == 5
    assert settings.dns_filter.resolvers == ["192.168.1.1", "system"]


def test_load_settings_cli_override(config_file):
    settings = load_settings(config_file, tlds=["io", "ai"])
    assert settings.tlds == ["io", "ai"]
