"""Thread-safe SQLite repository for BlastGraph Cloud Mode 1 Offline persistence."""

from __future__ import annotations

import json
import sqlite3
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from blastgraph_cloud.processing.state_machine import (
    LeaseAcquireOutcome,
    NotificationStatus,
    ProcessingState,
    QuotaConsumeOutcome,
)
from blastgraph_cloud.security.redaction import sanitize_log_message

_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS version_jobs (
    idempotency_key TEXT PRIMARY KEY,
    upload_id TEXT NOT NULL,
    s3_key TEXT NOT NULL,
    version_id TEXT NOT NULL,
    state TEXT NOT NULL,
    notification_status TEXT NOT NULL,
    quota_charged INTEGER NOT NULL DEFAULT 0,
    lease_expires_at INTEGER NOT NULL DEFAULT 0,
    report_prefix TEXT,
    error_code TEXT,
    safe_reason TEXT,
    updated_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS jobs (
    upload_id TEXT PRIMARY KEY,
    filename TEXT NOT NULL,
    mode TEXT NOT NULL,
    operator_id TEXT,
    state TEXT NOT NULL,
    error_code TEXT,
    safe_reason TEXT,
    input_sha256 TEXT,
    report_sha256 TEXT,
    report_prefix TEXT,
    summary_json TEXT,
    stages_json TEXT,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    last_event_time_ms INTEGER NOT NULL,
    expires_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS presigned_jobs (
    upload_id TEXT PRIMARY KEY,
    s3_key TEXT NOT NULL,
    content_length INTEGER NOT NULL,
    expected_sha256_b64 TEXT NOT NULL,
    consumed INTEGER NOT NULL DEFAULT 0,
    first_version_id TEXT,
    created_at INTEGER NOT NULL,
    post_expires_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS quotas (
    month_pk TEXT PRIMARY KEY,
    used_count INTEGER NOT NULL DEFAULT 0,
    expires_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS operators (
    operator_id TEXT PRIMARY KEY,
    role TEXT NOT NULL,
    salt_hex TEXT NOT NULL,
    password_hash_hex TEXT NOT NULL,
    failed_attempts INTEGER NOT NULL DEFAULT 0,
    locked_until_epoch INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY,
    operator_id TEXT NOT NULL,
    role TEXT NOT NULL,
    expires_at INTEGER NOT NULL,
    created_at INTEGER NOT NULL,
    FOREIGN KEY (operator_id) REFERENCES operators(operator_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp_utc TEXT NOT NULL,
    operator_id TEXT NOT NULL,
    action TEXT NOT NULL,
    resource TEXT NOT NULL,
    outcome TEXT NOT NULL,
    detail TEXT NOT NULL
);
"""


class SqliteStateRepository:
    """Thread-safe local SQLite repository with WAL, corruption quarantine, and lease recovery."""

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self.recovered_from_corruption = False
        self.corruption_backup_path: str | None = None
        self._ensure_initialized()

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(str(self.db_path), timeout=5.0, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA journal_mode=WAL;")
            conn.execute("PRAGMA busy_timeout=5000;")
            conn.execute("PRAGMA foreign_keys=ON;")
            with conn:
                yield conn
        finally:
            conn.close()

    def _quarantine_corrupt_db(self) -> None:
        ts = int(time.time())
        backup = self.db_path.with_name(f"{self.db_path.name}.corrupt.{ts}.bak")
        if self.db_path.exists():
            self.db_path.replace(backup)
        for suffix in ("-wal", "-shm"):
            sidecar = Path(f"{self.db_path}{suffix}")
            if sidecar.exists():
                sidecar.unlink(missing_ok=True)
        self.recovered_from_corruption = True
        self.corruption_backup_path = str(backup)

    def _ensure_initialized(self) -> None:
        with self._lock:
            if self.db_path.exists() and self.db_path.stat().st_size > 0:
                needs_quarantine = False
                conn: sqlite3.Connection | None = None
                try:
                    conn = sqlite3.connect(str(self.db_path), timeout=5.0)
                    row = conn.execute("PRAGMA integrity_check;").fetchone()
                    if not row or str(row[0]).lower() != "ok":
                        needs_quarantine = True
                except sqlite3.DatabaseError:
                    needs_quarantine = True
                finally:
                    if conn is not None:
                        conn.close()
                if needs_quarantine:
                    self._quarantine_corrupt_db()

            with self._connect() as conn:
                conn.executescript(_SCHEMA_SQL)
                if self.recovered_from_corruption:
                    conn.execute(
                        "INSERT INTO audit_log (timestamp_utc, operator_id, action, resource, outcome, detail) "
                        "VALUES (?, ?, ?, ?, ?, ?)",
                        (
                            datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
                            "system",
                            "DB_CORRUPTION_RECOVERY",
                            str(self.db_path.name),
                            "RECOVERED",
                            sanitize_log_message(
                                f"Quarantined corrupt SQLite database to {self.corruption_backup_path}."
                            ),
                        ),
                    )
                conn.commit()

    # ------------------------------------------------------------------
    # StateRepository Protocol Implementation
    # ------------------------------------------------------------------
    def acquire_lease(
        self,
        idempotency_key: str,
        upload_id: str,
        s3_key: str,
        version_id: str,
        now_epoch: int,
        lease_seconds: int,
        ttl_epoch: int,
    ) -> LeaseAcquireOutcome:
        with self._lock, self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE;")
            row = conn.execute(
                "SELECT state, lease_expires_at, quota_charged FROM version_jobs WHERE idempotency_key = ?",
                (idempotency_key,),
            ).fetchone()
            if row:
                st = str(row["state"])
                if st in {
                    ProcessingState.COMPLETED.value,
                    ProcessingState.REJECTED.value,
                    ProcessingState.FAILED_PERMANENT.value,
                }:
                    conn.rollback()
                    return LeaseAcquireOutcome.ALREADY_TERMINAL
                if (
                    st == ProcessingState.PROCESSING.value
                    and int(row["lease_expires_at"]) >= now_epoch
                ):
                    conn.rollback()
                    return LeaseAcquireOutcome.LEASE_ACTIVE
            lease_exp = now_epoch + lease_seconds
            conn.execute(
                """
                INSERT INTO version_jobs (
                    idempotency_key, upload_id, s3_key, version_id, state,
                    notification_status, quota_charged, lease_expires_at, updated_at, expires_at
                ) VALUES (?, ?, ?, ?, ?, ?, 0, ?, ?, ?)
                ON CONFLICT(idempotency_key) DO UPDATE SET
                    state = excluded.state,
                    lease_expires_at = excluded.lease_expires_at,
                    updated_at = excluded.updated_at,
                    expires_at = excluded.expires_at
                """,
                (
                    idempotency_key,
                    upload_id,
                    s3_key,
                    version_id,
                    ProcessingState.PROCESSING.value,
                    NotificationStatus.PENDING.value,
                    lease_exp,
                    now_epoch,
                    ttl_epoch,
                ),
            )
            conn.commit()
            return LeaseAcquireOutcome.ACQUIRED

    def reserve_upload_job(
        self,
        upload_id: str,
        s3_key: str,
        content_length: int,
        expected_sha256_b64: str,
        month_pk: str,
        limit: int,
        now_epoch: int,
        post_ttl_seconds: int,
        ttl_epoch: int,
    ) -> bool:
        with self._lock, self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE;")
            existing = conn.execute(
                "SELECT 1 FROM presigned_jobs WHERE upload_id = ?", (upload_id,)
            ).fetchone()
            if existing:
                conn.rollback()
                return False
            qrow = conn.execute(
                "SELECT used_count FROM quotas WHERE month_pk = ?", (month_pk,)
            ).fetchone()
            used = int(qrow["used_count"]) if qrow else 0
            if used >= limit:
                conn.rollback()
                return False
            conn.execute(
                """
                INSERT INTO quotas (month_pk, used_count, expires_at)
                VALUES (?, 1, ?)
                ON CONFLICT(month_pk) DO UPDATE SET
                    used_count = quotas.used_count + 1,
                    expires_at = excluded.expires_at
                """,
                (month_pk, ttl_epoch),
            )
            conn.execute(
                """
                INSERT INTO presigned_jobs (
                    upload_id, s3_key, content_length, expected_sha256_b64,
                    consumed, created_at, post_expires_at, expires_at
                ) VALUES (?, ?, ?, ?, 0, ?, ?, ?)
                """,
                (
                    upload_id,
                    s3_key,
                    content_length,
                    expected_sha256_b64,
                    now_epoch,
                    now_epoch + post_ttl_seconds,
                    ttl_epoch,
                ),
            )
            conn.commit()
            return True

    def consume_monthly_quota(self, month_pk: str, limit: int, ttl_epoch: int) -> bool:
        with self._lock, self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE;")
            ok = self._consume_quota_in_tx(conn, month_pk, limit, ttl_epoch)
            if ok:
                conn.commit()
            else:
                conn.rollback()
            return ok

    def _consume_quota_in_tx(
        self, conn: sqlite3.Connection, month_pk: str, limit: int, ttl_epoch: int
    ) -> bool:
        qrow = conn.execute(
            "SELECT used_count FROM quotas WHERE month_pk = ?", (month_pk,)
        ).fetchone()
        used = int(qrow["used_count"]) if qrow else 0
        if used >= limit:
            return False
        conn.execute(
            """
            INSERT INTO quotas (month_pk, used_count, expires_at)
            VALUES (?, 1, ?)
            ON CONFLICT(month_pk) DO UPDATE SET
                used_count = quotas.used_count + 1,
                expires_at = excluded.expires_at
            """,
            (month_pk, ttl_epoch),
        )
        return True

    def consume_version_quota(
        self,
        idempotency_key: str,
        upload_id: str,
        version_id: str,
        month_pk: str,
        limit: int,
        now_epoch: int,
        ttl_epoch: int,
    ) -> QuotaConsumeOutcome:
        with self._lock, self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE;")
            vrow = conn.execute(
                "SELECT quota_charged FROM version_jobs WHERE idempotency_key = ?",
                (idempotency_key,),
            ).fetchone()
            if vrow and int(vrow["quota_charged"]) == 1:
                conn.commit()
                return QuotaConsumeOutcome.ALREADY_CHARGED

            jrow = conn.execute(
                "SELECT consumed, first_version_id FROM presigned_jobs WHERE upload_id = ?",
                (upload_id,),
            ).fetchone()
            if jrow is not None:
                if int(jrow["consumed"]) == 0:
                    conn.execute(
                        "UPDATE presigned_jobs SET consumed = 1, first_version_id = ? WHERE upload_id = ?",
                        (version_id, upload_id),
                    )
                    conn.execute(
                        "UPDATE version_jobs SET quota_charged = 1 WHERE idempotency_key = ?",
                        (idempotency_key,),
                    )
                    conn.commit()
                    return QuotaConsumeOutcome.RESERVED_CONSUMED
                if str(jrow["first_version_id"]) == version_id:
                    conn.execute(
                        "UPDATE version_jobs SET quota_charged = 1 WHERE idempotency_key = ?",
                        (idempotency_key,),
                    )
                    conn.commit()
                    return QuotaConsumeOutcome.ALREADY_CHARGED
                if not self._consume_quota_in_tx(conn, month_pk, limit, ttl_epoch):
                    conn.rollback()
                    return QuotaConsumeOutcome.REUSE_QUOTA_EXCEEDED
                conn.execute(
                    "UPDATE version_jobs SET quota_charged = 1 WHERE idempotency_key = ?",
                    (idempotency_key,),
                )
                conn.commit()
                return QuotaConsumeOutcome.REUSE_CHARGED

            if not self._consume_quota_in_tx(conn, month_pk, limit, ttl_epoch):
                conn.rollback()
                return QuotaConsumeOutcome.QUOTA_EXCEEDED
            conn.execute(
                "UPDATE version_jobs SET quota_charged = 1 WHERE idempotency_key = ?",
                (idempotency_key,),
            )
            conn.commit()
            return QuotaConsumeOutcome.DIRECT_CHARGED

    def mark_completed(
        self,
        idempotency_key: str,
        upload_id: str,
        report_prefix: str,
        summary: dict[str, Any],
        notification_needed: bool,
        event_time_ms: int,
        ttl_epoch: int,
    ) -> None:
        notif = (
            NotificationStatus.PENDING.value
            if notification_needed
            else NotificationStatus.NOT_NEEDED.value
        )
        now_ep = int(time.time())
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                UPDATE version_jobs
                SET state = ?, report_prefix = ?, notification_status = ?, updated_at = ?, expires_at = ?
                WHERE idempotency_key = ?
                """,
                (
                    ProcessingState.COMPLETED.value,
                    report_prefix,
                    notif,
                    now_ep,
                    ttl_epoch,
                    idempotency_key,
                ),
            )
            conn.execute(
                """
                UPDATE jobs
                SET state = ?, report_prefix = ?, report_sha256 = ?, input_sha256 = ?,
                    summary_json = ?, updated_at = ?, last_event_time_ms = ?, expires_at = ?
                WHERE upload_id = ? AND last_event_time_ms <= ?
                """,
                (
                    ProcessingState.COMPLETED.value,
                    report_prefix,
                    str(summary.get("report_sha256", "")),
                    str(summary.get("input_sha256", "")),
                    json.dumps(summary),
                    now_ep,
                    event_time_ms,
                    ttl_epoch,
                    upload_id,
                    event_time_ms,
                ),
            )
            conn.commit()

    def mark_rejected(
        self,
        idempotency_key: str,
        upload_id: str,
        error_code: str,
        safe_reason: str,
        event_time_ms: int,
        ttl_epoch: int,
    ) -> None:
        clean_reason = sanitize_log_message(safe_reason)
        now_ep = int(time.time())
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                UPDATE version_jobs
                SET state = ?, error_code = ?, safe_reason = ?, updated_at = ?, expires_at = ?
                WHERE idempotency_key = ?
                """,
                (
                    ProcessingState.REJECTED.value,
                    error_code,
                    clean_reason,
                    now_ep,
                    ttl_epoch,
                    idempotency_key,
                ),
            )
            conn.execute(
                """
                UPDATE jobs
                SET state = ?, error_code = ?, safe_reason = ?, updated_at = ?, last_event_time_ms = ?, expires_at = ?
                WHERE upload_id = ?
                """,
                (
                    ProcessingState.REJECTED.value,
                    error_code,
                    clean_reason,
                    now_ep,
                    event_time_ms,
                    ttl_epoch,
                    upload_id,
                ),
            )
            conn.commit()

    def mark_failed_transient(
        self,
        idempotency_key: str,
        upload_id: str,
        error_code: str,
        safe_reason: str,
        ttl_epoch: int,
    ) -> None:
        clean_reason = sanitize_log_message(safe_reason)
        now_ep = int(time.time())
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                UPDATE version_jobs
                SET state = ?, error_code = ?, safe_reason = ?, lease_expires_at = 0, updated_at = ?, expires_at = ?
                WHERE idempotency_key = ?
                """,
                (
                    ProcessingState.FAILED_TRANSIENT.value,
                    error_code,
                    clean_reason,
                    now_ep,
                    ttl_epoch,
                    idempotency_key,
                ),
            )
            conn.execute(
                """
                UPDATE jobs
                SET state = ?, error_code = ?, safe_reason = ?, updated_at = ?, expires_at = ?
                WHERE upload_id = ?
                """,
                (
                    ProcessingState.FAILED_TRANSIENT.value,
                    error_code,
                    clean_reason,
                    now_ep,
                    ttl_epoch,
                    upload_id,
                ),
            )
            conn.commit()

    def mark_failed_permanent(
        self,
        idempotency_key: str,
        upload_id: str,
        error_code: str,
        safe_reason: str,
        ttl_epoch: int,
    ) -> None:
        clean_reason = sanitize_log_message(safe_reason)
        now_ep = int(time.time())
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                UPDATE version_jobs
                SET state = ?, error_code = ?, safe_reason = ?, updated_at = ?, expires_at = ?
                WHERE idempotency_key = ?
                """,
                (
                    ProcessingState.FAILED_PERMANENT.value,
                    error_code,
                    clean_reason,
                    now_ep,
                    ttl_epoch,
                    idempotency_key,
                ),
            )
            conn.execute(
                """
                UPDATE jobs
                SET state = ?, error_code = ?, safe_reason = ?, updated_at = ?, expires_at = ?
                WHERE upload_id = ?
                """,
                (
                    ProcessingState.FAILED_PERMANENT.value,
                    error_code,
                    clean_reason,
                    now_ep,
                    ttl_epoch,
                    upload_id,
                ),
            )
            conn.commit()

    def claim_notification_send(self, idempotency_key: str) -> bool:
        with self._lock, self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE;")
            cur = conn.execute(
                """
                UPDATE version_jobs
                SET notification_status = ?
                WHERE idempotency_key = ? AND state = ? AND notification_status = ?
                """,
                (
                    NotificationStatus.SENT.value,
                    idempotency_key,
                    ProcessingState.COMPLETED.value,
                    NotificationStatus.PENDING.value,
                ),
            )
            changed = cur.rowcount == 1
            conn.commit()
            return changed

    def get_upload_status(self, upload_id: str) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT * FROM jobs WHERE upload_id = ?", (upload_id,)).fetchone()
            if not row:
                return None
            return self._row_to_job_dict(row)

    # ------------------------------------------------------------------
    # Offline Mode Extended Persistence, History, Recovery & Quotas
    # ------------------------------------------------------------------
    def _row_to_job_dict(self, row: sqlite3.Row) -> dict[str, Any]:
        summary = json.loads(row["summary_json"]) if row["summary_json"] else None
        stages = json.loads(row["stages_json"]) if row["stages_json"] else []
        return {
            "upload_id": row["upload_id"],
            "filename": row["filename"],
            "mode": row["mode"],
            "operator_id": row["operator_id"],
            "state": row["state"],
            "error_code": row["error_code"],
            "safe_reason": row["safe_reason"],
            "input_sha256": row["input_sha256"],
            "report_sha256": row["report_sha256"],
            "report_prefix": row["report_prefix"],
            "summary": summary,
            "stages": stages,
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
            "last_event_time_ms": row["last_event_time_ms"],
            "expires_at": row["expires_at"],
        }

    def create_or_update_job(
        self,
        *,
        upload_id: str,
        filename: str,
        mode: str,
        operator_id: str | None,
        state: str,
        now_epoch: int,
        ttl_epoch: int,
        input_sha256: str | None = None,
        stages: list[dict[str, Any]] | None = None,
    ) -> None:
        stages_text = json.dumps(stages or [])
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO jobs (
                    upload_id, filename, mode, operator_id, state,
                    input_sha256, stages_json, created_at, updated_at, last_event_time_ms, expires_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(upload_id) DO UPDATE SET
                    state = excluded.state,
                    input_sha256 = COALESCE(excluded.input_sha256, jobs.input_sha256),
                    stages_json = excluded.stages_json,
                    updated_at = excluded.updated_at
                """,
                (
                    upload_id,
                    filename,
                    mode,
                    operator_id,
                    state,
                    input_sha256,
                    stages_text,
                    now_epoch,
                    now_epoch,
                    now_epoch * 1000,
                    ttl_epoch,
                ),
            )
            conn.commit()

    def update_job_stages(
        self, upload_id: str, stages: list[dict[str, Any]], now_epoch: int
    ) -> None:
        with self._lock, self._connect() as conn:
            conn.execute(
                "UPDATE jobs SET stages_json = ?, updated_at = ? WHERE upload_id = ?",
                (json.dumps(stages), now_epoch, upload_id),
            )
            conn.commit()

    def list_jobs(
        self,
        *,
        limit: int = 50,
        offset: int = 0,
        state_filter: str | None = None,
        query: str | None = None,
    ) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        if state_filter and state_filter != "ALL":
            clauses.append("state = ?")
            params.append(state_filter)
        if query:
            clauses.append(
                "(filename LIKE ? OR upload_id LIKE ? OR COALESCE(input_sha256, '') LIKE ?)"
            )
            like = f"%{query}%"
            params.extend([like, like, like])
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = f"SELECT * FROM jobs {where} ORDER BY created_at DESC, rowid DESC LIMIT ? OFFSET ?"
        params.extend([int(limit), int(offset)])
        with self._lock, self._connect() as conn:
            rows = conn.execute(sql, params).fetchall()
            return [self._row_to_job_dict(r) for r in rows]

    def get_monthly_quota_usage(self, month_pk: str) -> int:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT used_count FROM quotas WHERE month_pk = ?", (month_pk,)
            ).fetchone()
            return int(row["used_count"]) if row else 0

    def get_dashboard_metrics(self, month_pk: str, monthly_limit: int) -> dict[str, Any]:
        with self._lock, self._connect() as conn:
            rows = conn.execute("SELECT state, summary_json FROM jobs").fetchall()
            total_jobs = len(rows)
            completed = 0
            failed = 0
            active = 0
            confirmed_paths = 0
            potential_paths = 0
            indeterminate_paths = 0
            sev_totals = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
            total_findings = 0

            for r in rows:
                st = str(r["state"])
                if st == ProcessingState.COMPLETED.value:
                    completed += 1
                elif st == ProcessingState.PROCESSING.value:
                    active += 1
                else:
                    failed += 1

                if r["summary_json"]:
                    s = json.loads(r["summary_json"])
                    confirmed_paths += int(s.get("confirmed_path_count", 0))
                    potential_paths += int(s.get("potential_path_count", 0))
                    indeterminate_paths += int(s.get("indeterminate_path_count", 0))
                    total_findings += int(s.get("total_findings", 0))
                    sc = s.get("severity_counts", {})
                    for sev_k in sev_totals:
                        sev_totals[sev_k] += int(sc.get(sev_k, 0))

            quota_used = self.get_monthly_quota_usage(month_pk)
            return {
                "total_jobs": total_jobs,
                "completed_jobs": completed,
                "active_jobs": active,
                "failed_or_rejected_jobs": failed,
                "total_findings": total_findings,
                "severity_totals": sev_totals,
                "confirmed_attack_paths": confirmed_paths,
                "potential_attack_paths": potential_paths,
                "indeterminate_attack_paths": indeterminate_paths,
                "quota": {
                    "month_pk": month_pk,
                    "used": quota_used,
                    "limit": monthly_limit,
                    "remaining": max(0, monthly_limit - quota_used),
                },
                "recovered_from_corruption": self.recovered_from_corruption,
            }

    def recover_stale_jobs(self, now_epoch: int) -> list[str]:
        """Mark stale interrupted PROCESSING jobs cleanly as FAILED_TRANSIENT on restart."""
        with self._lock, self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE;")
            stale_rows = conn.execute(
                "SELECT upload_id, idempotency_key FROM version_jobs WHERE state = ? AND lease_expires_at < ?",
                (ProcessingState.PROCESSING.value, now_epoch),
            ).fetchall()
            recovered_ids: list[str] = []
            for row in stale_rows:
                uid = str(row["upload_id"])
                ik = str(row["idempotency_key"])
                conn.execute(
                    "UPDATE version_jobs SET state = ?, error_code = ?, safe_reason = ?, lease_expires_at = 0, updated_at = ? WHERE idempotency_key = ?",
                    (
                        ProcessingState.FAILED_TRANSIENT.value,
                        "INTERRUPTED_LEASE_RECOVERED",
                        "Recovered interrupted job after local restart or expired lease.",
                        now_epoch,
                        ik,
                    ),
                )
                conn.execute(
                    "UPDATE jobs SET state = ?, error_code = ?, safe_reason = ?, updated_at = ? WHERE upload_id = ?",
                    (
                        ProcessingState.FAILED_TRANSIENT.value,
                        "INTERRUPTED_LEASE_RECOVERED",
                        "Recovered interrupted job after local restart or expired lease.",
                        now_epoch,
                        uid,
                    ),
                )
                recovered_ids.append(uid)
            conn.commit()
            return recovered_ids

    def purge_expired(self, now_epoch: int) -> list[str]:
        with self._lock, self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE;")
            expired = conn.execute(
                "SELECT upload_id FROM jobs WHERE expires_at <= ?", (now_epoch,)
            ).fetchall()
            purged_ids = [str(r["upload_id"]) for r in expired]
            conn.execute("DELETE FROM jobs WHERE expires_at <= ?", (now_epoch,))
            conn.execute("DELETE FROM version_jobs WHERE expires_at <= ?", (now_epoch,))
            conn.execute("DELETE FROM presigned_jobs WHERE expires_at <= ?", (now_epoch,))
            conn.execute("DELETE FROM sessions WHERE expires_at <= ?", (now_epoch,))
            conn.commit()
            return purged_ids

    def append_audit_event(
        self,
        *,
        operator_id: str,
        action: str,
        resource: str,
        outcome: str,
        detail: str = "",
    ) -> None:
        ts = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
        safe_detail = sanitize_log_message(detail)[:512]
        with self._lock, self._connect() as conn:
            conn.execute(
                "INSERT INTO audit_log (timestamp_utc, operator_id, action, resource, outcome, detail) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (ts, operator_id, action, resource, outcome, safe_detail),
            )
            conn.commit()

    def list_audit_events(self, limit: int = 100) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT id, timestamp_utc, operator_id, action, resource, outcome, detail "
                "FROM audit_log ORDER BY id DESC LIMIT ?",
                (int(limit),),
            ).fetchall()
            return [dict(r) for r in rows]

    # ------------------------------------------------------------------
    # Local Operator & Session Persistence
    # ------------------------------------------------------------------
    def upsert_operator(
        self,
        *,
        operator_id: str,
        role: str,
        salt_hex: str,
        password_hash_hex: str,
        now_epoch: int,
    ) -> None:
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO operators (operator_id, role, salt_hex, password_hash_hex, created_at)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(operator_id) DO UPDATE SET
                    role = excluded.role,
                    salt_hex = excluded.salt_hex,
                    password_hash_hex = excluded.password_hash_hex,
                    failed_attempts = 0,
                    locked_until_epoch = 0
                """,
                (operator_id, role, salt_hex, password_hash_hex, now_epoch),
            )
            conn.commit()

    def get_operator(self, operator_id: str) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM operators WHERE operator_id = ?", (operator_id,)
            ).fetchone()
            return dict(row) if row else None

    def record_login_failure(
        self, operator_id: str, *, max_attempts: int, lockout_seconds: int, now_epoch: int
    ) -> None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT failed_attempts FROM operators WHERE operator_id = ?", (operator_id,)
            ).fetchone()
            if not row:
                return
            attempts = int(row["failed_attempts"]) + 1
            locked_until = now_epoch + lockout_seconds if attempts >= max_attempts else 0
            conn.execute(
                "UPDATE operators SET failed_attempts = ?, locked_until_epoch = ? WHERE operator_id = ?",
                (attempts, locked_until, operator_id),
            )
            conn.commit()

    def reset_login_failures(self, operator_id: str) -> None:
        with self._lock, self._connect() as conn:
            conn.execute(
                "UPDATE operators SET failed_attempts = 0, locked_until_epoch = 0 WHERE operator_id = ?",
                (operator_id,),
            )
            conn.commit()

    def create_session(
        self, *, token_hash: str, operator_id: str, role: str, now_epoch: int, expires_at: int
    ) -> None:
        with self._lock, self._connect() as conn:
            conn.execute(
                "INSERT INTO sessions (token_hash, operator_id, role, expires_at, created_at) VALUES (?, ?, ?, ?, ?)",
                (token_hash, operator_id, role, expires_at, now_epoch),
            )
            conn.commit()

    def get_session(self, token_hash: str, now_epoch: int) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM sessions WHERE token_hash = ? AND expires_at > ?",
                (token_hash, now_epoch),
            ).fetchone()
            return dict(row) if row else None

    def delete_session(self, token_hash: str) -> None:
        with self._lock, self._connect() as conn:
            conn.execute("DELETE FROM sessions WHERE token_hash = ?", (token_hash,))
            conn.commit()
