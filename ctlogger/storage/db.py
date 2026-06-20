from __future__ import annotations

import csv
import io
import sqlite3
import threading
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

SCHEMA = """
CREATE TABLE IF NOT EXISTS domains (
    domain TEXT PRIMARY KEY,
    tld TEXT NOT NULL,
    first_seen TEXT NOT NULL,
    source TEXT NOT NULL,
    issuer_ca TEXT,
    is_wildcard INTEGER NOT NULL DEFAULT 0,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_domains_tld ON domains(tld);
CREATE INDEX IF NOT EXISTS idx_domains_first_seen ON domains(first_seen);

CREATE TABLE IF NOT EXISTS backfill_progress (
    tld TEXT NOT NULL,
    chunk_start TEXT NOT NULL,
    chunk_end TEXT NOT NULL,
    status TEXT NOT NULL,
    rows_processed INTEGER NOT NULL DEFAULT 0,
    completed_at TEXT,
    error_message TEXT,
    PRIMARY KEY (tld, chunk_start, chunk_end)
);
"""


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def _to_iso(value: datetime | str) -> str:
    if isinstance(value, datetime):
        if value.tzinfo is None:
            value = value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc).replace(microsecond=0).isoformat()
    return str(value)


@dataclass
class DomainRecord:
    domain: str
    tld: str
    first_seen: str
    source: str
    issuer_ca: str | None
    is_wildcard: bool
    updated_at: str


@dataclass
class DomainUpsertResult:
    domain: str
    is_new: bool
    first_seen: str


class DomainStore:
    def __init__(self, database_path: str | Path) -> None:
        self.database_path = Path(database_path)
        self.database_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(self.database_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
        with self._lock:
            self._conn.executescript(SCHEMA)
            self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def upsert_domain(
        self,
        *,
        domain: str,
        tld: str,
        first_seen: datetime | str,
        source: str,
        issuer_ca: str | None = None,
        is_wildcard: bool = False,
    ) -> DomainUpsertResult:
        first_seen_iso = _to_iso(first_seen)
        now = _utc_now_iso()
        with self._lock:
            row = self._conn.execute(
                "SELECT first_seen FROM domains WHERE domain = ?",
                (domain,),
            ).fetchone()
            if row is None:
                self._conn.execute(
                    """
                    INSERT INTO domains (
                        domain, tld, first_seen, source, issuer_ca, is_wildcard, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        domain,
                        tld,
                        first_seen_iso,
                        source,
                        issuer_ca,
                        int(is_wildcard),
                        now,
                    ),
                )
                self._conn.commit()
                return DomainUpsertResult(domain=domain, is_new=True, first_seen=first_seen_iso)

            existing = row["first_seen"]
            if first_seen_iso < existing:
                self._conn.execute(
                    """
                    UPDATE domains
                    SET first_seen = ?, source = ?, issuer_ca = COALESCE(?, issuer_ca),
                        is_wildcard = ?, updated_at = ?
                    WHERE domain = ?
                    """,
                    (first_seen_iso, source, issuer_ca, int(is_wildcard), now, domain),
                )
                self._conn.commit()
                return DomainUpsertResult(domain=domain, is_new=False, first_seen=first_seen_iso)

            self._conn.execute(
                "UPDATE domains SET updated_at = ? WHERE domain = ?",
                (now, domain),
            )
            self._conn.commit()
            return DomainUpsertResult(domain=domain, is_new=False, first_seen=existing)

    def mark_chunk_started(self, *, tld: str, chunk_start: str, chunk_end: str) -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO backfill_progress (tld, chunk_start, chunk_end, status, rows_processed)
                VALUES (?, ?, ?, 'running', 0)
                ON CONFLICT(tld, chunk_start, chunk_end) DO UPDATE SET
                    status = 'running',
                    error_message = NULL
                """,
                (tld, chunk_start, chunk_end),
            )
            self._conn.commit()

    def mark_chunk_completed(
        self,
        *,
        tld: str,
        chunk_start: str,
        chunk_end: str,
        rows_processed: int,
    ) -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO backfill_progress (
                    tld, chunk_start, chunk_end, status, rows_processed, completed_at
                ) VALUES (?, ?, ?, 'completed', ?, ?)
                ON CONFLICT(tld, chunk_start, chunk_end) DO UPDATE SET
                    status = 'completed',
                    rows_processed = excluded.rows_processed,
                    completed_at = excluded.completed_at,
                    error_message = NULL
                """,
                (tld, chunk_start, chunk_end, rows_processed, _utc_now_iso()),
            )
            self._conn.commit()

    def mark_chunk_failed(
        self,
        *,
        tld: str,
        chunk_start: str,
        chunk_end: str,
        error_message: str,
    ) -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO backfill_progress (
                    tld, chunk_start, chunk_end, status, rows_processed, error_message
                ) VALUES (?, ?, ?, 'failed', 0, ?)
                ON CONFLICT(tld, chunk_start, chunk_end) DO UPDATE SET
                    status = 'failed',
                    error_message = excluded.error_message
                """,
                (tld, chunk_start, chunk_end, error_message),
            )
            self._conn.commit()

    def is_chunk_completed(self, *, tld: str, chunk_start: str, chunk_end: str) -> bool:
        with self._lock:
            row = self._conn.execute(
                """
                SELECT status FROM backfill_progress
                WHERE tld = ? AND chunk_start = ? AND chunk_end = ?
                """,
                (tld, chunk_start, chunk_end),
            ).fetchone()
        return row is not None and row["status"] == "completed"

    def get_backfill_progress(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT tld, chunk_start, chunk_end, status, rows_processed,
                       completed_at, error_message
                FROM backfill_progress
                ORDER BY tld, chunk_start
                """
            ).fetchall()
        return [dict(row) for row in rows]

    def get_stats(self) -> dict[str, Any]:
        with self._lock:
            total = self._conn.execute("SELECT COUNT(*) FROM domains").fetchone()[0]
            by_tld = self._conn.execute(
                "SELECT tld, COUNT(*) AS count FROM domains GROUP BY tld ORDER BY count DESC"
            ).fetchall()
            by_source = self._conn.execute(
                "SELECT source, COUNT(*) AS count FROM domains GROUP BY source"
            ).fetchall()
            today_prefix = datetime.now(timezone.utc).strftime("%Y-%m-%d")
            today_count = self._conn.execute(
                "SELECT COUNT(*) FROM domains WHERE first_seen LIKE ?",
                (f"{today_prefix}%",),
            ).fetchone()[0]
        return {
            "total": total,
            "today": today_count,
            "by_tld": {row["tld"]: row["count"] for row in by_tld},
            "by_source": {row["source"]: row["count"] for row in by_source},
        }

    def list_domains(
        self,
        *,
        tld: str | None = None,
        query: str | None = None,
        since: str | None = None,
        page: int = 1,
        page_size: int = 50,
    ) -> dict[str, Any]:
        clauses: list[str] = []
        params: list[Any] = []

        if tld:
            clauses.append("tld = ?")
            params.append(tld)
        if query:
            clauses.append("domain LIKE ?")
            params.append(f"%{query.lower()}%")
        if since:
            clauses.append("first_seen >= ?")
            params.append(since)

        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        offset = max(page - 1, 0) * page_size

        with self._lock:
            total = self._conn.execute(
                f"SELECT COUNT(*) FROM domains {where}",
                params,
            ).fetchone()[0]
            rows = self._conn.execute(
                f"""
                SELECT domain, tld, first_seen, source, issuer_ca, is_wildcard, updated_at
                FROM domains
                {where}
                ORDER BY first_seen DESC, domain ASC
                LIMIT ? OFFSET ?
                """,
                [*params, page_size, offset],
            ).fetchall()

        items = [
            DomainRecord(
                domain=row["domain"],
                tld=row["tld"],
                first_seen=row["first_seen"],
                source=row["source"],
                issuer_ca=row["issuer_ca"],
                is_wildcard=bool(row["is_wildcard"]),
                updated_at=row["updated_at"],
            )
            for row in rows
        ]
        return {
            "items": items,
            "total": total,
            "page": page,
            "page_size": page_size,
            "pages": max((total + page_size - 1) // page_size, 1),
        }

    def iter_domains_for_export(
        self,
        *,
        tld: str | None = None,
        query: str | None = None,
        since: str | None = None,
    ) -> Iterator[DomainRecord]:
        clauses: list[str] = []
        params: list[Any] = []

        if tld:
            clauses.append("tld = ?")
            params.append(tld)
        if query:
            clauses.append("domain LIKE ?")
            params.append(f"%{query.lower()}%")
        if since:
            clauses.append("first_seen >= ?")
            params.append(since)

        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""

        with self._lock:
            rows = self._conn.execute(
                f"""
                SELECT domain, tld, first_seen, source, issuer_ca, is_wildcard, updated_at
                FROM domains
                {where}
                ORDER BY first_seen DESC, domain ASC
                """,
                params,
            ).fetchall()

        for row in rows:
            yield DomainRecord(
                domain=row["domain"],
                tld=row["tld"],
                first_seen=row["first_seen"],
                source=row["source"],
                issuer_ca=row["issuer_ca"],
                is_wildcard=bool(row["is_wildcard"]),
                updated_at=row["updated_at"],
            )

    def export_csv(
        self,
        *,
        tld: str | None = None,
        query: str | None = None,
        since: str | None = None,
    ) -> str:
        buffer = io.StringIO()
        writer = csv.writer(buffer)
        writer.writerow(
            ["domain", "tld", "first_seen", "source", "issuer_ca", "is_wildcard", "updated_at"]
        )
        for record in self.iter_domains_for_export(tld=tld, query=query, since=since):
            writer.writerow(
                [
                    record.domain,
                    record.tld,
                    record.first_seen,
                    record.source,
                    record.issuer_ca or "",
                    record.is_wildcard,
                    record.updated_at,
                ]
            )
        return buffer.getvalue()
