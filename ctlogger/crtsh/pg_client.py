from __future__ import annotations

import time
from dataclasses import dataclass
from datetime import datetime
from typing import Iterator

import psycopg
from psycopg.rows import dict_row

from ctlogger.config import CrtShPostgresSettings


@dataclass
class PgCertRow:
    issuer_name: str | None
    name_value: str
    first_seen: datetime


CHUNK_QUERY = """
SELECT
    ca.NAME AS issuer_name,
    cai.NAME_VALUE AS name_value,
    MIN(ctle.ENTRY_TIMESTAMP) AS first_seen
FROM certificate_and_identities cai
JOIN certificate c ON cai.CERTIFICATE_ID = c.ID
JOIN ct_log_entry ctle ON c.ID = ctle.CERTIFICATE_ID
JOIN ca ON c.ISSUER_CA_ID = ca.ID
WHERE reverse(lower(cai.NAME_VALUE)) LIKE reverse(lower(%(pattern)s))
GROUP BY ca.NAME, cai.NAME_VALUE, c.CERTIFICATE
HAVING MIN(ctle.ENTRY_TIMESTAMP) >= %(chunk_start)s
   AND MIN(ctle.ENTRY_TIMESTAMP) < %(chunk_end)s
ORDER BY first_seen DESC
"""

SMOKE_QUERY = """
SELECT
    ca.NAME AS issuer_name,
    cai.NAME_VALUE AS name_value,
    ctle.ENTRY_TIMESTAMP AS first_seen
FROM ct_log_entry ctle
JOIN certificate c ON c.ID = ctle.CERTIFICATE_ID
JOIN certificate_and_identities cai ON cai.CERTIFICATE_ID = c.ID
JOIN ca ON c.ISSUER_CA_ID = ca.ID
WHERE reverse(lower(cai.NAME_VALUE)) LIKE reverse(lower(%(pattern)s))
ORDER BY ctle.ENTRY_TIMESTAMP DESC
LIMIT %(limit)s
"""


class CrtShPgClient:
    def __init__(self, settings: CrtShPostgresSettings) -> None:
        self.settings = settings

    def _connect(self) -> psycopg.Connection:
        conninfo = (
            f"host={self.settings.host} "
            f"port={self.settings.port} "
            f"dbname={self.settings.database} "
            f"user={self.settings.user} "
            f"connect_timeout={self.settings.connect_timeout_seconds}"
        )
        try:
            conn = psycopg.connect(conninfo, row_factory=dict_row)
        except psycopg.Error as exc:
            raise RuntimeError(
                f"Cannot connect to crt.sh PostgreSQL at "
                f"{self.settings.host}:{self.settings.port} — {exc}"
            ) from exc
        conn.autocommit = True
        return conn

    def iter_chunk(
        self,
        *,
        tld: str,
        chunk_start: datetime,
        chunk_end: datetime,
        limit: int | None = None,
    ) -> Iterator[PgCertRow]:
        pattern = f"%.{tld}"
        params: dict = {
            "pattern": pattern,
            "chunk_start": chunk_start,
            "chunk_end": chunk_end,
        }
        query = CHUNK_QUERY
        if limit is not None:
            query = CHUNK_QUERY + " LIMIT %(limit)s"
            params["limit"] = limit
        last_error: Exception | None = None

        for attempt in range(self.settings.max_retries):
            try:
                with self._connect() as conn:
                    with conn.cursor() as cur:
                        cur.execute(query, params)
                        count = 0
                        while True:
                            batch = cur.fetchmany(1000)
                            if not batch:
                                break
                            for row in batch:
                                first_seen = row["first_seen"]
                                if isinstance(first_seen, datetime):
                                    ts = first_seen
                                else:
                                    ts = datetime.fromisoformat(str(first_seen))
                                yield PgCertRow(
                                    issuer_name=row.get("issuer_name"),
                                    name_value=str(row.get("name_value", "")),
                                    first_seen=ts,
                                )
                                count += 1
                                if limit is not None and count >= limit:
                                    return
                return
            except psycopg.Error as exc:
                last_error = exc
                if attempt + 1 < self.settings.max_retries:
                    time.sleep(self.settings.retry_delay_seconds * (attempt + 1))

        raise RuntimeError(
            f"crt.sh PostgreSQL chunk query failed for .{tld} "
            f"{chunk_start.isoformat()}..{chunk_end.isoformat()}"
        ) from last_error

    def fetch_sample(self, *, tld: str, limit: int) -> list[PgCertRow]:
        """Fast path for smoke tests — recent rows without expensive grouping."""
        pattern = f"%.{tld}"
        params = {"pattern": pattern, "limit": limit}
        try:
            with self._connect() as conn:
                with conn.cursor() as cur:
                    cur.execute(SMOKE_QUERY, params)
                    rows: list[PgCertRow] = []
                    for row in cur.fetchall():
                        first_seen = row["first_seen"]
                        if isinstance(first_seen, datetime):
                            ts = first_seen
                        else:
                            ts = datetime.fromisoformat(str(first_seen))
                        rows.append(
                            PgCertRow(
                                issuer_name=row.get("issuer_name"),
                                name_value=str(row.get("name_value", "")),
                                first_seen=ts,
                            )
                        )
                    return rows
        except psycopg.Error as exc:
            raise RuntimeError(
                f"crt.sh PostgreSQL sample query failed for .{tld}: {exc}"
            ) from exc
