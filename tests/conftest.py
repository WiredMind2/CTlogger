from __future__ import annotations

from pathlib import Path

import pytest

from ctlogger.config import DnsFilterSettings, Settings, load_settings
from ctlogger.storage.db import DomainStore


@pytest.fixture
def sample_settings(tmp_path: Path) -> Settings:
    return Settings(
        tlds=["ai", "io"],
        lookback_days=30,
        database=str(tmp_path / "test.db"),
        dns_filter=DnsFilterSettings(enabled=False),
    )


@pytest.fixture
def store(tmp_path: Path) -> DomainStore:
    db = DomainStore(tmp_path / "test.db")
    yield db
    db.close()


@pytest.fixture
def config_file(tmp_path: Path) -> Path:
    config = tmp_path / "config.json"
    config.write_text(
        """
        {
          "tlds": ["ai"],
          "lookback_days": 90,
          "database": "data/test.db"
        }
        """,
        encoding="utf-8",
    )
    return config
