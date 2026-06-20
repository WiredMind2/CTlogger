from ctlogger.config import load_settings


def test_load_settings_from_file(config_file):
    settings = load_settings(config_file)
    assert settings.tlds == ["ai"]
    assert settings.lookback_days == 90
    assert settings.database == "data/test.db"


def test_load_settings_cli_override(config_file):
    settings = load_settings(config_file, tlds=["io", "ai"])
    assert settings.tlds == ["io", "ai"]
