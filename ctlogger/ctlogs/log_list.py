from __future__ import annotations

from dataclasses import dataclass

import requests

from ctlogger.config import CtLogsSettings

USABLE_STATES = frozenset({"usable", "qualified", "reserved"})


@dataclass(frozen=True)
class CTLogInfo:
    log_id: str
    url: str
    description: str
    state: str


def _log_state(log: dict) -> str:
    state = log.get("state") or {}
    if isinstance(state, dict):
        if "rejected" in state:
            return "rejected"
        if "read_only" in state:
            return "read_only"
        for name in ("usable", "qualified", "reserved", "pending"):
            if name in state:
                return name
    return "unknown"


def parse_log_list(payload: dict, *, include_readonly_logs: bool = False) -> list[CTLogInfo]:
    """Parse Google CT log list v3 JSON into log descriptors."""
    logs: list[CTLogInfo] = []
    for operator in payload.get("operators", []):
        for log in operator.get("logs", []):
            url = str(log.get("url", "")).strip()
            if not url:
                continue
            if not url.endswith("/"):
                url += "/"
            state = _log_state(log)
            if state == "rejected":
                continue
            if state == "read_only" and not include_readonly_logs:
                continue
            if state not in USABLE_STATES and state != "read_only":
                continue
            log_id = str(log.get("log_id", url))
            description = str(log.get("description", log_id))
            logs.append(
                CTLogInfo(
                    log_id=log_id,
                    url=url,
                    description=description,
                    state=state,
                )
            )
    return logs


def fetch_log_list(settings: CtLogsSettings) -> list[CTLogInfo]:
    response = requests.get(settings.log_list_url, timeout=settings.timeout_seconds)
    response.raise_for_status()
    logs = parse_log_list(
        response.json(),
        include_readonly_logs=settings.include_readonly_logs,
    )
    if settings.log_ids:
        allowed = set(settings.log_ids)
        logs = [log for log in logs if log.log_id in allowed or log.url in allowed]
    return logs
