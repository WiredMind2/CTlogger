from __future__ import annotations

import time
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Iterator

import requests

from ctlogger.config import CrtShHttpSettings
from ctlogger.domains import parse_name_value, parse_timestamp


@dataclass
class HttpCertRow:
    issuer_name: str | None
    name_value: str
    entry_timestamp: datetime


class CrtShHttpClient:
    TRUNCATION_WARNING = "truncated"

    def __init__(self, settings: CrtShHttpSettings) -> None:
        self.settings = settings
        self._session = requests.Session()

    def fetch_tld(
        self,
        tld: str,
        *,
        since: datetime | None = None,
        limit: int | None = None,
    ) -> tuple[list[HttpCertRow], bool]:
        """Return cert rows and whether the response may be truncated."""
        params = {"q": f"%.{tld}", "output": "json"}
        last_error: Exception | None = None

        for attempt in range(self.settings.max_retries):
            try:
                response = self._session.get(
                    self.settings.base_url + "/",
                    params=params,
                    timeout=self.settings.timeout_seconds,
                )
                if response.status_code in {429, 502, 503, 504}:
                    raise requests.HTTPError(
                        f"crt.sh HTTP {response.status_code}",
                        response=response,
                    )
                response.raise_for_status()
                text = response.text
                truncated = self.TRUNCATION_WARNING in text.lower()
                payload = response.json()
                rows: list[HttpCertRow] = []
                for item in payload:
                    entry_ts = parse_timestamp(item.get("entry_timestamp"))
                    if entry_ts is None:
                        continue
                    if since and entry_ts < since:
                        continue
                    rows.append(
                        HttpCertRow(
                            issuer_name=item.get("issuer_name"),
                            name_value=str(item.get("name_value", "")),
                            entry_timestamp=entry_ts,
                        )
                    )
                    if limit is not None and len(rows) >= limit:
                        break
                return rows, truncated
            except (requests.RequestException, ValueError) as exc:
                last_error = exc
                if attempt + 1 < self.settings.max_retries:
                    time.sleep(self.settings.rate_limit_seconds * (attempt + 1))

        raise RuntimeError(f"crt.sh HTTP request failed for .{tld}") from last_error
