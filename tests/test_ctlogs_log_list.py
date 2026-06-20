from __future__ import annotations

import json
from pathlib import Path

import pytest

from ctlogger.ctlogs.log_list import CTLogInfo, parse_log_list


def test_parse_log_list_filters_rejected():
    payload = {
        "operators": [
            {
                "name": "Test Operator",
                "logs": [
                    {
                        "log_id": "good",
                        "url": "https://good.example/log/",
                        "description": "Good Log",
                        "state": {"usable": {"timestamp": "2024-01-01T00:00:00Z"}},
                    },
                    {
                        "log_id": "bad",
                        "url": "https://bad.example/log/",
                        "description": "Bad Log",
                        "state": {"rejected": {"timestamp": "2024-01-01T00:00:00Z"}},
                    },
                ],
            }
        ]
    }
    logs = parse_log_list(payload)
    assert len(logs) == 1
    assert logs[0].log_id == "good"


def test_parse_log_list_includes_readonly_when_requested():
    payload = {
        "operators": [
            {
                "name": "Test Operator",
                "logs": [
                    {
                        "log_id": "old",
                        "url": "https://old.example/log/",
                        "description": "Old Log",
                        "state": {"read_only": {"timestamp": "2024-01-01T00:00:00Z"}},
                    }
                ],
            }
        ]
    }
    assert parse_log_list(payload, include_readonly_logs=False) == []
    assert len(parse_log_list(payload, include_readonly_logs=True)) == 1
