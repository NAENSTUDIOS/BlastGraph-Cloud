"""Mode 1 Offline job orchestrator coordinating SQLite, local storage, and pinned core."""

from __future__ import annotations

import hashlib
import json
import sys
import time
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from blastgraph_cloud.adapters.local_storage import (
    LocalAuditAlertNotifier,
    LocalFilesystemArtifactStore,
    LocalFilesystemPlanReader,
    LocalFilesystemReportStore,
)
from blastgraph_cloud.adapters.sqlite_repository import SqliteStateRepository
from blastgraph_cloud.config import CloudConfig, OperatingMode
from blastgraph_cloud.processing.analyzer import analyze_with_pinned_core, simulate_with_pinned_core
from blastgraph_cloud.processing.idempotency import compute_idempotency_key, current_month_quota_pk
from blastgraph_cloud.processing.state_machine import (
    LeaseAcquireOutcome,
    ProcessingState,
    QuotaConsumeOutcome,
)
from blastgraph_cloud.security.input_validation import CloudInputError, validate_plan_bytes
from blastgraph_cloud.security.redaction import sanitize_log_message, structured_log_line


def _utc_iso(epoch: int | None = None) -> str:
    dt = datetime.fromtimestamp(epoch, tz=UTC) if epoch is not None else datetime.now(UTC)
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_optional_telemetry_bytes(raw_telemetry: bytes | None) -> dict[str, Any] | None:
    """Strictly parse optional synthetic telemetry JSON fixture bytes."""
    if raw_telemetry is None or len(raw_telemetry) == 0:
        return None
    try:
        decoded = raw_telemetry.decode("utf-8")
        obj = json.loads(decoded)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise CloudInputError(
            "INVALID_TELEMETRY_JSON", "Telemetry fixture must be valid UTF-8 JSON."
        ) from exc
    if not isinstance(obj, dict):
        raise CloudInputError(
            "INVALID_TELEMETRY_SCHEMA", "Telemetry fixture must be a JSON object."
        )
    return obj


class LocalOfflineRunner:
    """Self-contained Mode 1 Offline runner requiring zero AWS connectivity or SDKs."""

    def __init__(
        self,
        config: CloudConfig,
        *,
        data_dir: str | Path | None = None,
    ) -> None:
        if config.mode != OperatingMode.OFFLINE:
            raise RuntimeError("LocalOfflineRunner requires OperatingMode.OFFLINE.")
        self.config = config
        self.data_dir = Path(data_dir or config.local_data_dir)
        self.repo = SqliteStateRepository(self.data_dir / "blastgraph_cloud.db")
        self.store = LocalFilesystemArtifactStore(self.data_dir)
        self.recovered_job_ids = self.repo.recover_stale_jobs(int(time.time()))

    def submit_and_run_job(
        self,
        plan_bytes: bytes,
        *,
        filename: str = "plan.json",
        operator_id: str = "local-operator",
        telemetry_bytes: bytes | None = None,
        upload_id: str | None = None,
        now_epoch: int | None = None,
    ) -> dict[str, Any]:
        """Run a full offline job through validation, redaction, core analysis, persistence, and HTML export."""
        current_epoch = int(now_epoch if now_epoch is not None else time.time())
        ttl_epoch = current_epoch + (self.config.retention_days * 86400)
        uid = upload_id or str(uuid.uuid4())
        uuid.UUID(uid, version=4)
        safe_filename = Path(filename or "plan.json").name[:128]
        input_sha = hashlib.sha256(plan_bytes).hexdigest()
        s3_key = f"uploads/{uid}/plan.json"
        idemp_key = compute_idempotency_key("local", s3_key, input_sha[:16])

        stages: dict[str, dict[str, Any]] = {
            "file_received": {
                "stageId": "file_received",
                "order": 0,
                "label": "File Received (Local)",
                "status": "COMPLETED",
                "startedAtIso": _utc_iso(current_epoch),
                "finishedAtIso": _utc_iso(current_epoch),
                "durationMs": 0.0,
                "summary": f"Accepted '{safe_filename}' ({len(plan_bytes)} bytes) locally.",
                "metrics": {"size_bytes": len(plan_bytes)},
            }
        }

        def _upsert_stage(ev: dict[str, Any]) -> None:
            stages[str(ev["stageId"])] = dict(ev)

        def _ordered_stages() -> list[dict[str, Any]]:
            return sorted(stages.values(), key=lambda x: int(x.get("order", 99)))

        self.repo.create_or_update_job(
            upload_id=uid,
            filename=safe_filename,
            mode=self.config.mode.value,
            operator_id=operator_id,
            state=ProcessingState.PROCESSING.value,
            now_epoch=current_epoch,
            ttl_epoch=ttl_epoch,
            input_sha256=input_sha,
            stages=_ordered_stages(),
        )

        lease = self.repo.acquire_lease(
            idempotency_key=idemp_key,
            upload_id=uid,
            s3_key=s3_key,
            version_id=input_sha[:16],
            now_epoch=current_epoch,
            lease_seconds=self.config.lease_seconds,
            ttl_epoch=ttl_epoch,
        )
        if lease == LeaseAcquireOutcome.ALREADY_TERMINAL:
            existing = self.repo.get_upload_status(uid)
            return {
                "status": "SKIPPED_TERMINAL",
                "upload_id": uid,
                "job": existing,
            }
        if lease == LeaseAcquireOutcome.LEASE_ACTIVE:
            return {"status": "SKIPPED_LEASE_ACTIVE", "upload_id": uid}

        try:
            # Validate inputs strictly BEFORE consuming quota or writing artifacts
            telemetry_obj = parse_optional_telemetry_bytes(telemetry_bytes)
            validate_plan_bytes(plan_bytes, self.config)

            month_pk = current_month_quota_pk(datetime.fromtimestamp(current_epoch, tz=UTC))
            quota_outcome = self.repo.consume_version_quota(
                idempotency_key=idemp_key,
                upload_id=uid,
                version_id=input_sha[:16],
                month_pk=month_pk,
                limit=self.config.monthly_quota_limit,
                now_epoch=current_epoch,
                ttl_epoch=ttl_epoch,
            )
            if quota_outcome in {
                QuotaConsumeOutcome.QUOTA_EXCEEDED,
                QuotaConsumeOutcome.REUSE_QUOTA_EXCEEDED,
            }:
                msg = f"Local monthly quota limit ({self.config.monthly_quota_limit}) reached."
                _upsert_stage(
                    {
                        "stageId": "quota_check",
                        "order": 1,
                        "label": "Local Quota & Preflight",
                        "status": "FAILED",
                        "summary": msg,
                        "error": msg,
                    }
                )
                self.repo.update_job_stages(uid, _ordered_stages(), current_epoch)
                self.repo.mark_rejected(
                    idempotency_key=idemp_key,
                    upload_id=uid,
                    error_code="MONTHLY_QUOTA_EXCEEDED",
                    safe_reason=msg,
                    event_time_ms=current_epoch * 1000,
                    ttl_epoch=ttl_epoch,
                )
                self.repo.append_audit_event(
                    operator_id=operator_id,
                    action="LOCAL_ANALYZE",
                    resource=uid,
                    outcome="REJECTED_QUOTA",
                    detail=msg,
                )
                return {
                    "status": "REJECTED",
                    "upload_id": uid,
                    "error_code": "MONTHLY_QUOTA_EXCEEDED",
                }

            t_store_s = time.perf_counter_ns()
            self.store.save_upload_inputs(uid, plan_bytes, telemetry_bytes=telemetry_bytes)
            plan_reader = LocalFilesystemPlanReader(self.store)
            loaded_bytes = plan_reader.read_plan_bytes(
                bucket="local",
                key=s3_key,
                version_id=None,
                max_bytes=self.config.max_input_bytes,
            )
            store_in_ms = round((time.perf_counter_ns() - t_store_s) / 1_000_000.0, 3)
            _upsert_stage(
                {
                    "stageId": "local_artifact_store",
                    "order": 1,
                    "label": "Local Artifact Persistence",
                    "status": "COMPLETED",
                    "startedAtIso": _utc_iso(current_epoch),
                    "finishedAtIso": _utc_iso(),
                    "durationMs": store_in_ms,
                    "summary": f"Persisted redacted-ready upload bytes at uploads/{uid}/plan.json.",
                }
            )

            def _progress_cb(ev: dict[str, Any]) -> None:
                _upsert_stage(ev)

            bundle = analyze_with_pinned_core(
                loaded_bytes,
                self.config,
                telemetry_fixture=telemetry_obj,
                progress_callback=_progress_cb,
            )

            t_rep_s = time.perf_counter_ns()
            report_store = LocalFilesystemReportStore(
                self.store,
                filename=safe_filename,
                mode=self.config.mode.value,
                operator_id=operator_id,
            )
            report_prefix = report_store.write_bundle(bucket="local", upload_id=uid, bundle=bundle)
            rep_ms = round((time.perf_counter_ns() - t_rep_s) / 1_000_000.0, 3)
            _upsert_stage(
                {
                    "stageId": "local_report_export",
                    "order": 10,
                    "label": "Local JSON & HTML Persistence",
                    "status": "COMPLETED",
                    "startedAtIso": _utc_iso(),
                    "finishedAtIso": _utc_iso(),
                    "durationMs": rep_ms,
                    "summary": f"Saved report.json, manifest.json, report-summary.json, and report.html under {report_prefix}/.",
                }
            )

            self.repo.update_job_stages(uid, _ordered_stages(), current_epoch)
            confirmed_high = int(bundle["summary"].get("confirmed_high_critical_count", 0))
            self.repo.mark_completed(
                idempotency_key=idemp_key,
                upload_id=uid,
                report_prefix=report_prefix,
                summary=bundle["summary"],
                notification_needed=confirmed_high > 0,
                event_time_ms=current_epoch * 1000,
                ttl_epoch=ttl_epoch,
            )

            if confirmed_high > 0 and self.repo.claim_notification_send(idemp_key):
                LocalAuditAlertNotifier(self.repo).publish_if_confirmed_high(
                    upload_id=uid,
                    timestamp_iso=_utc_iso(current_epoch),
                    report=bundle["report"],
                    summary=bundle["summary"],
                )

            self.repo.append_audit_event(
                operator_id=operator_id,
                action="LOCAL_ANALYZE",
                resource=uid,
                outcome="COMPLETED",
                detail=f"findings={bundle['summary']['total_findings']} confirmed_paths={bundle['summary']['confirmed_path_count']}",
            )
            print(
                structured_log_line(
                    "LOCAL_ANALYSIS_COMPLETED",
                    upload_id=uid,
                    confirmed_high_critical=confirmed_high,
                ),
                file=sys.stderr,
            )
            return {
                "status": "COMPLETED",
                "upload_id": uid,
                "mode": self.config.mode.value,
                "report_prefix": report_prefix,
                "job": self.repo.get_upload_status(uid),
                "bundle": bundle,
            }
        except CloudInputError as exc:
            _upsert_stage(
                {
                    "stageId": "input_validation",
                    "order": 2,
                    "label": "Input Validation",
                    "status": "FAILED",
                    "summary": exc.safe_message,
                    "error": f"[{exc.error_code}] {exc.safe_message}",
                }
            )
            self.repo.update_job_stages(uid, _ordered_stages(), current_epoch)
            self.repo.mark_rejected(
                idempotency_key=idemp_key,
                upload_id=uid,
                error_code=exc.error_code,
                safe_reason=exc.safe_message,
                event_time_ms=current_epoch * 1000,
                ttl_epoch=ttl_epoch,
            )
            self.repo.append_audit_event(
                operator_id=operator_id,
                action="LOCAL_ANALYZE",
                resource=uid,
                outcome=f"REJECTED:{exc.error_code}",
                detail=exc.safe_message,
            )
            return {
                "status": "REJECTED",
                "upload_id": uid,
                "error_code": exc.error_code,
                "safe_message": exc.safe_message,
                "job": self.repo.get_upload_status(uid),
            }
        except Exception as exc:
            clean_msg = sanitize_log_message(str(exc))
            self.repo.mark_failed_transient(
                idempotency_key=idemp_key,
                upload_id=uid,
                error_code="LOCAL_RUNTIME_ERROR",
                safe_reason=clean_msg,
                ttl_epoch=ttl_epoch,
            )
            raise

    def load_persisted_bundle(self, upload_id: str) -> dict[str, Any] | None:
        uuid.UUID(upload_id, version=4)
        rep_b = self.store.read_report_artifact(upload_id, "report.json")
        man_b = self.store.read_report_artifact(upload_id, "manifest.json")
        sum_b = self.store.read_report_artifact(upload_id, "report-summary.json")
        if not rep_b or not man_b or not sum_b:
            return None
        return {
            "report": json.loads(rep_b.decode("utf-8")),
            "manifest": json.loads(man_b.decode("utf-8")),
            "summary": json.loads(sum_b.decode("utf-8")),
        }

    def simulate_job_remediation(
        self, upload_id: str, selected_control_ids: list[str]
    ) -> dict[str, Any]:
        uuid.UUID(upload_id, version=4)
        plan_bytes = self.store.read_saved_plan_bytes(upload_id, self.config.max_input_bytes)
        telemetry_obj = self.store.read_saved_telemetry_json(upload_id)
        return simulate_with_pinned_core(
            plan_bytes,
            selected_control_ids,
            self.config,
            telemetry_fixture=telemetry_obj,
        )

    def cleanup_expired_jobs(
        self, *, now_epoch: int | None = None, operator_id: str = "system"
    ) -> dict[str, Any]:
        now_ep = int(now_epoch if now_epoch is not None else time.time())
        purged_ids = self.repo.purge_expired(now_ep)
        for uid in purged_ids:
            self.store.purge_upload_directory(uid)
        self.repo.append_audit_event(
            operator_id=operator_id,
            action="RETENTION_CLEANUP",
            resource="local_store",
            outcome="COMPLETED",
            detail=f"purged_count={len(purged_ids)}",
        )
        return {"purged_count": len(purged_ids), "purged_upload_ids": purged_ids}
