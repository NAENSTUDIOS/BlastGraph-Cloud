"""Local filesystem plan/report storage and redacted local alert adapter (zero AWS calls)."""

from __future__ import annotations

import json
import shutil
import sys
from pathlib import Path
from typing import Any

from blastgraph.evidence.reporter import canonical_json_bytes

from blastgraph_cloud.adapters.sqlite_repository import SqliteStateRepository
from blastgraph_cloud.reporting.html_exporter import build_cloud_html_report
from blastgraph_cloud.security.input_validation import CloudInputError
from blastgraph_cloud.security.redaction import build_sns_alert_payload, structured_log_line


def _safe_confined_path(root: Path, rel_path: str) -> Path:
    if "\x00" in rel_path or "\\" in rel_path:
        raise ValueError("Invalid characters in local artifact path.")
    resolved_root = root.resolve()
    candidate = (resolved_root / rel_path).resolve()
    if not candidate.is_relative_to(resolved_root):
        raise ValueError("Path traversal outside local artifact root is forbidden.")
    return candidate


class LocalFilesystemArtifactStore:
    """Manages uploads/<upload_id>/ and reports/<upload_id>/ safely under a local root directory."""

    def __init__(self, root_dir: str | Path) -> None:
        self.root_dir = Path(root_dir)
        (self.root_dir / "uploads").mkdir(parents=True, exist_ok=True)
        (self.root_dir / "reports").mkdir(parents=True, exist_ok=True)

    def save_upload_inputs(
        self,
        upload_id: str,
        plan_bytes: bytes,
        telemetry_bytes: bytes | None = None,
    ) -> str:
        rel_key = f"uploads/{upload_id}/plan.json"
        dest = _safe_confined_path(self.root_dir, rel_key)
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(plan_bytes)
        if telemetry_bytes is not None:
            tel_dest = _safe_confined_path(self.root_dir, f"uploads/{upload_id}/telemetry.json")
            tel_dest.write_bytes(telemetry_bytes)
        return rel_key

    def read_saved_plan_bytes(self, upload_id: str, max_bytes: int) -> bytes:
        target = _safe_confined_path(self.root_dir, f"uploads/{upload_id}/plan.json")
        if not target.is_file():
            raise CloudInputError("EMPTY_OR_MISSING_OBJECT", "Saved local plan file was not found.")
        size = target.stat().st_size
        if size > max_bytes:
            raise CloudInputError(
                "PAYLOAD_TOO_LARGE",
                f"Local plan size ({size} bytes) exceeds limit ({max_bytes} bytes).",
            )
        if size == 0:
            raise CloudInputError("EMPTY_OR_MISSING_OBJECT", "Local plan file is empty.")
        return target.read_bytes()

    def read_saved_telemetry_json(self, upload_id: str) -> dict[str, Any] | None:
        target = _safe_confined_path(self.root_dir, f"uploads/{upload_id}/telemetry.json")
        if not target.is_file():
            return None
        return json.loads(target.read_text(encoding="utf-8"))

    def read_report_artifact(self, upload_id: str, filename: str) -> bytes | None:
        if filename not in {"report.json", "manifest.json", "report-summary.json", "report.html"}:
            raise ValueError(f"Unsupported report artifact name: {filename}")
        target = _safe_confined_path(self.root_dir, f"reports/{upload_id}/{filename}")
        if not target.is_file():
            return None
        return target.read_bytes()

    def write_bundle_with_meta(
        self,
        upload_id: str,
        bundle: dict[str, Any],
        *,
        filename: str = "plan.json",
        mode: str = "OFFLINE",
        operator_id: str | None = None,
    ) -> str:
        prefix = f"reports/{upload_id}"
        report_dir = _safe_confined_path(self.root_dir, prefix)
        report_dir.mkdir(parents=True, exist_ok=True)
        artifacts: dict[str, bytes] = {
            "report.json": canonical_json_bytes(bundle["report"]),
            "manifest.json": canonical_json_bytes(bundle["manifest"]),
            "report-summary.json": canonical_json_bytes(bundle["summary"]),
            "report.html": build_cloud_html_report(
                bundle,
                upload_id=upload_id,
                filename=filename,
                mode=mode,
                operator_id=operator_id,
            ).encode("utf-8"),
        }
        for fname, content in artifacts.items():
            target = _safe_confined_path(self.root_dir, f"{prefix}/{fname}")
            target.write_bytes(content)
        return prefix

    def purge_upload_directory(self, upload_id: str) -> None:
        for base in ("uploads", "reports"):
            target = _safe_confined_path(self.root_dir, f"{base}/{upload_id}")
            if target.exists():
                shutil.rmtree(target, ignore_errors=True)


class LocalFilesystemPlanReader:
    """PlanReaderPort implementation backed by LocalFilesystemArtifactStore."""

    def __init__(self, store: LocalFilesystemArtifactStore) -> None:
        self._store = store

    def read_plan_bytes(
        self,
        bucket: str,
        key: str,
        version_id: str | None,
        max_bytes: int,
    ) -> bytes:
        target = _safe_confined_path(self._store.root_dir, key)
        if not target.is_file():
            raise CloudInputError("EMPTY_OR_MISSING_OBJECT", f"Local object not found: {key}")
        size = target.stat().st_size
        if size <= 0:
            raise CloudInputError("EMPTY_OR_MISSING_OBJECT", "Local plan object is empty.")
        if size > max_bytes:
            raise CloudInputError(
                "PAYLOAD_TOO_LARGE",
                f"Local object ({size} bytes) exceeds limit ({max_bytes} bytes).",
            )
        return target.read_bytes()


class LocalFilesystemReportStore:
    """ReportStorePort implementation persisting JSON and HTML reports locally."""

    def __init__(
        self,
        store: LocalFilesystemArtifactStore,
        *,
        filename: str = "plan.json",
        mode: str = "OFFLINE",
        operator_id: str | None = None,
    ) -> None:
        self._store = store
        self._filename = filename
        self._mode = mode
        self._operator_id = operator_id

    def write_bundle(
        self,
        bucket: str,
        upload_id: str,
        bundle: dict[str, Any],
    ) -> str:
        return self._store.write_bundle_with_meta(
            upload_id,
            bundle,
            filename=self._filename,
            mode=self._mode,
            operator_id=self._operator_id,
        )


class LocalAuditAlertNotifier:
    """AlertNotifierPort implementation logging strictly redacted alerts into local SQLite audit log."""

    def __init__(self, repo: SqliteStateRepository) -> None:
        self._repo = repo
        self.published: list[dict[str, Any]] = []

    def publish_if_confirmed_high(
        self,
        upload_id: str,
        timestamp_iso: str,
        report: dict[str, Any],
        summary: dict[str, Any],
    ) -> bool:
        confirmed = int(summary.get("confirmed_high_critical_count", 0))
        if confirmed <= 0:
            return False
        payload = build_sns_alert_payload(
            upload_id=upload_id,
            timestamp_iso=timestamp_iso,
            report=report,
            summary=summary,
        )
        self.published.append(payload)
        self._repo.append_audit_event(
            operator_id="system",
            action="LOCAL_HIGH_CRITICAL_ALERT",
            resource=f"uploads/{upload_id}",
            outcome="RECORDED",
            detail=f"confirmed_high_critical={confirmed}; rules={','.join(payload.get('rule_ids', []))}",
        )
        print(
            structured_log_line(
                "LOCAL_HIGH_CRITICAL_ALERT",
                upload_id=upload_id,
                confirmed=confirmed,
            ),
            file=sys.stderr,
        )
        return True
