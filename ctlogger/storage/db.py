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

CREATE TABLE IF NOT EXISTS ct_log_progress (
    log_id TEXT PRIMARY KEY,
    log_url TEXT NOT NULL,
    log_description TEXT,
    lowest_index INTEGER NOT NULL,
    tree_size INTEGER NOT NULL,
    status TEXT NOT NULL,
    entries_processed INTEGER NOT NULL DEFAULT 0,
    completed_at TEXT,
    error_message TEXT
);

CREATE TABLE IF NOT EXISTS apex_dns (
    apex TEXT PRIMARY KEY,
    classification TEXT NOT NULL,
    signals TEXT,
    checked_at TEXT NOT NULL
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
            self._migrate_schema()
            self._conn.commit()

    def _migrate_schema(self) -> None:
        columns = {
            row[1]
            for row in self._conn.execute("PRAGMA table_info(ct_log_progress)").fetchall()
        }
        if "log_description" not in columns:
            self._conn.execute(
                "ALTER TABLE ct_log_progress ADD COLUMN log_description TEXT"
            )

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

    def get_ct_log_progress(self, log_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                """
                SELECT log_id, log_url, log_description, lowest_index, tree_size, status,
                       entries_processed, completed_at, error_message
                FROM ct_log_progress
                WHERE log_id = ?
                """,
                (log_id,),
            ).fetchone()
        return dict(row) if row is not None else None

    def get_all_ct_log_progress(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT log_id, log_url, log_description, lowest_index, tree_size, status,
                       entries_processed, completed_at, error_message
                FROM ct_log_progress
                ORDER BY
                    CASE status WHEN 'running' THEN 0 WHEN 'failed' THEN 1 ELSE 2 END,
                    log_description,
                    log_id
                """
            ).fetchall()
        return [dict(row) for row in rows]

    def get_backfill_status(self) -> dict[str, Any]:
        ct_logs = self.get_all_ct_log_progress()
        crtsh = self.get_backfill_progress()
        running_ct = sum(1 for row in ct_logs if row["status"] == "running")
        running_crtsh = sum(1 for row in crtsh if row["status"] == "running")
        return {
            "active": running_ct > 0 or running_crtsh > 0,
            "ctlogs": ct_logs,
            "crtsh": crtsh,
            "stats": self.get_stats(),
        }

    def mark_ct_log_started(
        self,
        *,
        log_id: str,
        log_url: str,
        lowest_index: int,
        tree_size: int,
        entries_processed: int = 0,
        log_description: str | None = None,
    ) -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO ct_log_progress (
                    log_id, log_url, log_description, lowest_index, tree_size,
                    status, entries_processed
                ) VALUES (?, ?, ?, ?, ?, 'running', ?)
                ON CONFLICT(log_id) DO UPDATE SET
                    log_url = excluded.log_url,
                    log_description = COALESCE(excluded.log_description, ct_log_progress.log_description),
                    lowest_index = excluded.lowest_index,
                    tree_size = excluded.tree_size,
                    status = 'running',
                    entries_processed = excluded.entries_processed,
                    error_message = NULL
                """,
                (log_id, log_url, log_description, lowest_index, tree_size, entries_processed),
            )
            self._conn.commit()

    def mark_ct_log_completed(
        self,
        *,
        log_id: str,
        log_url: str,
        lowest_index: int,
        tree_size: int,
        entries_processed: int,
        log_description: str | None = None,
    ) -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO ct_log_progress (
                    log_id, log_url, log_description, lowest_index, tree_size, status,
                    entries_processed, completed_at
                ) VALUES (?, ?, ?, ?, ?, 'completed', ?, ?)
                ON CONFLICT(log_id) DO UPDATE SET
                    log_url = excluded.log_url,
                    log_description = COALESCE(excluded.log_description, ct_log_progress.log_description),
                    lowest_index = excluded.lowest_index,
                    tree_size = excluded.tree_size,
                    status = 'completed',
                    entries_processed = excluded.entries_processed,
                    completed_at = excluded.completed_at,
                    error_message = NULL
                """,
                (
                    log_id,
                    log_url,
                    log_description,
                    lowest_index,
                    tree_size,
                    entries_processed,
                    _utc_now_iso(),
                ),
            )
            self._conn.commit()

    def mark_ct_log_failed(
        self,
        *,
        log_id: str,
        log_url: str,
        lowest_index: int,
        tree_size: int,
        entries_processed: int,
        error_message: str,
        log_description: str | None = None,
    ) -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO ct_log_progress (
                    log_id, log_url, log_description, lowest_index, tree_size, status,
                    entries_processed, error_message
                ) VALUES (?, ?, ?, ?, ?, 'failed', ?, ?)
                ON CONFLICT(log_id) DO UPDATE SET
                    log_url = excluded.log_url,
                    log_description = COALESCE(excluded.log_description, ct_log_progress.log_description),
                    lowest_index = excluded.lowest_index,
                    tree_size = excluded.tree_size,
                    status = 'failed',
                    entries_processed = excluded.entries_processed,
                    error_message = excluded.error_message
                """,
                (
                    log_id,
                    log_url,
                    log_description,
                    lowest_index,
                    tree_size,
                    entries_processed,
                    error_message,
                ),
            )
            self._conn.commit()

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

    def purge_excluded_suffixes(
        self,
        exclude_suffixes: list[str],
        *,
        dry_run: bool = False,
    ) -> dict[str, Any]:
        from ctlogger.domains import is_excluded_suffix

        with self._lock:
            rows = self._conn.execute("SELECT domain FROM domains").fetchall()
            to_delete = [
                row["domain"]
                for row in rows
                if is_excluded_suffix(row["domain"], exclude_suffixes)
            ]
            if not dry_run and to_delete:
                self._conn.executemany(
                    "DELETE FROM domains WHERE domain = ?",
                    [(domain,) for domain in to_delete],
                )
                self._conn.commit()

        remaining = len(rows) - len(to_delete)
        return {
            "scanned": len(rows),
            "deleted": len(to_delete),
            "remaining": remaining,
            "dry_run": dry_run,
        }

    def get_apex_dns(self, apex: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT apex, classification, signals, checked_at FROM apex_dns WHERE apex = ?",
                (apex,),
            ).fetchone()
        return dict(row) if row is not None else None

    def upsert_apex_dns(
        self,
        *,
        apex: str,
        classification: str,
        signals: list[str],
    ) -> None:
        import json

        with self._lock:
            self._conn.execute(
                """
                INSERT INTO apex_dns (apex, classification, signals, checked_at)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(apex) DO UPDATE SET
                    classification = excluded.classification,
                    signals = excluded.signals,
                    checked_at = excluded.checked_at
                """,
                (apex, classification, json.dumps(signals), _utc_now_iso()),
            )
            self._conn.commit()

    def iter_distinct_apexes(self, tlds: list[str]) -> Iterator[str]:
        from ctlogger.domains import extract_apex

        with self._lock:
            rows = self._conn.execute("SELECT domain, tld FROM domains").fetchall()

        seen: set[str] = set()
        for row in rows:
            apex = extract_apex(row["domain"], row["tld"])
            if apex in seen:
                continue
            seen.add(apex)
            yield apex

    def delete_domains_for_apexes(self, apexes: list[str]) -> int:
        from ctlogger.domains import extract_apex

        if not apexes:
            return 0
        apex_set = set(apexes)
        with self._lock:
            rows = self._conn.execute("SELECT domain, tld FROM domains").fetchall()
            to_delete = [
                row["domain"]
                for row in rows
                if extract_apex(row["domain"], row["tld"]) in apex_set
            ]
            if to_delete:
                self._conn.executemany(
                    "DELETE FROM domains WHERE domain = ?",
                    [(domain,) for domain in to_delete],
                )
                self._conn.commit()
        return len(to_delete)

    def clear_apex_dns_cache(self) -> None:
        with self._lock:
            self._conn.execute("DELETE FROM apex_dns")
            self._conn.commit()

    def count_domains_for_apexes(self, apexes: list[str]) -> int:
        from ctlogger.domains import extract_apex

        if not apexes:
            return 0
        apex_set = set(apexes)
        with self._lock:
            rows = self._conn.execute("SELECT domain, tld FROM domains").fetchall()
        return sum(
            1 for row in rows if extract_apex(row["domain"], row["tld"]) in apex_set
        )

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
