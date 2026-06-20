from __future__ import annotations

import time
from dataclasses import dataclass

import requests

from ctlogger.config import CtLogsSettings


@dataclass
class SignedTreeHead:
    tree_size: int
    timestamp: int | None = None


@dataclass
class CTLogEntry:
    leaf_input: str
    extra_data: str


class CTLogClient:
    RETRYABLE_STATUS = {429, 502, 503, 504}

    def __init__(self, log_url: str, settings: CtLogsSettings) -> None:
        self.log_url = log_url if log_url.endswith("/") else log_url + "/"
        self.settings = settings
        self._session = requests.Session()

    def get_sth(self) -> SignedTreeHead:
        payload = self._get_json("ct/v1/get-sth")
        return SignedTreeHead(
            tree_size=int(payload["tree_size"]),
            timestamp=int(payload["timestamp"]) if "timestamp" in payload else None,
        )

    def get_entries(self, start: int, end: int) -> list[CTLogEntry]:
        if start < 0 or end < start:
            return []
        payload = self._get_json(
            "ct/v1/get-entries",
            params={"start": start, "end": end},
        )
        entries = payload.get("entries") or []
        return [
            CTLogEntry(
                leaf_input=str(item.get("leaf_input", "")),
                extra_data=str(item.get("extra_data", "")),
            )
            for item in entries
        ]

    def _get_json(self, path: str, *, params: dict | None = None) -> dict:
        url = self.log_url + path.lstrip("/")
        last_error: Exception | None = None
        for attempt in range(self.settings.max_retries):
            try:
                response = self._session.get(
                    url,
                    params=params,
                    timeout=self.settings.timeout_seconds,
                )
                if response.status_code in self.RETRYABLE_STATUS:
                    raise requests.HTTPError(
                        f"CT log HTTP {response.status_code}",
                        response=response,
                    )
                response.raise_for_status()
                return response.json()
            except (requests.RequestException, ValueError) as exc:
                last_error = exc
                if attempt + 1 < self.settings.max_retries:
                    delay = self.settings.rate_limit_seconds * (attempt + 1)
                    time.sleep(delay)
        raise RuntimeError(f"CT log request failed for {url}") from last_error
