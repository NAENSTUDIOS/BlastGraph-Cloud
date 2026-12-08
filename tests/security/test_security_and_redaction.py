"""Security tests for key validation, HeadObject bounds, redaction, SNS gate, and CLI."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import boto3
import pytest
from botocore.exceptions import NoCredentialsError
from botocore.stub import Stubber

from blastgraph_cloud.adapters.s3_reader import S3PlanReader
from blastgraph_cloud.adapters.s3_report_store import S3ReportStore
from blastgraph_cloud.adapters.sns_notifier import SnsAlertNotifier
from blastgraph_cloud.cli import (
    EXIT_AWS_OR_AUTH_ERROR,
    EXIT_OK,
    EXIT_QUOTA_OR_REJECTED,
    EXIT_VALIDATION_ERROR,
    _build_multipart_form_body,
    _post_presigned_s3_form,
)
from blastgraph_cloud.cli import main as cloud_cli_main
from blastgraph_cloud.config import CloudConfig
from blastgraph_cloud.handlers.analyze_upload import process_s3_record
from blastgraph_cloud.processing.state_machine import (
    LeaseAcquireOutcome,
    NotificationStatus,
    ProcessingState,
    QuotaConsumeOutcome,
)
from blastgraph_cloud.security.input_validation import (
    CloudInputError,
    validate_head_size,
    validate_plan_bytes,
)
from blastgraph_cloud.security.object_key_validation import validate_upload_object_key
from blastgraph_cloud.security.redaction import build_sns_alert_payload, structured_log_line


class _IsolatedRepo:
    def __init__(self) -> None:
        self.items: dict[str, dict[str, Any]] = {}
        self.count = 0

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
        pk = f"VER#{idempotency_key}"
        self.items[pk] = {
            "PK": pk,
            "state": ProcessingState.PROCESSING.value,
            "notification_status": NotificationStatus.PENDING.value,
        }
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
        return True

    def consume_monthly_quota(self, month_pk: str, limit: int, ttl_epoch: int) -> bool:
        self.count += 1
        return self.count <= limit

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
        if not self.consume_monthly_quota(month_pk, limit, ttl_epoch):
            return QuotaConsumeOutcome.QUOTA_EXCEEDED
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
        self.items[f"VER#{idempotency_key}"]["state"] = ProcessingState.COMPLETED.value

    def mark_rejected(
        self,
        idempotency_key: str,
        upload_id: str,
        error_code: str,
        safe_reason: str,
        event_time_ms: int,
        ttl_epoch: int,
    ) -> None:
        self.items[f"VER#{idempotency_key}"]["state"] = ProcessingState.REJECTED.value

    def mark_failed_transient(
        self,
        idempotency_key: str,
        upload_id: str,
        error_code: str,
        safe_reason: str,
        ttl_epoch: int,
    ) -> None:
        pass

    def mark_failed_permanent(
        self,
        idempotency_key: str,
        upload_id: str,
        error_code: str,
        safe_reason: str,
        ttl_epoch: int,
    ) -> None:
        pass

    def claim_notification_send(self, idempotency_key: str) -> bool:
        return True

    def get_upload_status(self, upload_id: str) -> dict[str, Any] | None:
        return None


class _IsolatedStore(S3ReportStore):
    def __init__(self) -> None:
        self.written: dict[str, bytes] = {}

    def write_bundle(self, bucket: str, upload_id: str, bundle: dict[str, Any]) -> str:
        prefix = f"reports/{upload_id}"
        self.written[f"{prefix}/report.json"] = json.dumps(bundle["report"]).encode()
        return prefix


class _IsolatedReader(S3PlanReader):
    def __init__(self, data: bytes) -> None:
        self.data = data

    def read_plan_bytes(
        self, bucket: str, key: str, version_id: str | None, max_bytes: int
    ) -> bytes:
        return self.data


class _IsolatedNotifier(SnsAlertNotifier):
    def __init__(self) -> None:
        self.published: list[dict[str, Any]] = []

    def publish_if_confirmed_high(
        self, upload_id: str, timestamp_iso: str, report: dict[str, Any], summary: dict[str, Any]
    ) -> bool:
        self.published.append({"upload_id": upload_id, "summary": summary})
        return True


def test_object_key_rejects_traversal_and_recursive_reports_prefix() -> None:
    valid = validate_upload_object_key("uploads/123e4567-e89b-42d3-a456-426614174000/plan.json")
    assert valid.upload_id == "123e4567-e89b-42d3-a456-426614174000"

    for bad_key in (
        "reports/123e4567-e89b-42d3-a456-426614174000/report.json",
        "uploads/../etc/passwd",
        "uploads/123e4567-e89b-42d3-a456-426614174000/plan.json\n",
        "uploads/%2e%2e/plan.json",
        "uploads\\123e4567-e89b-42d3-a456-426614174000\\plan.json",
        "uploads/not-a-uuid/plan.json",
    ):
        with pytest.raises(ValueError):
            validate_upload_object_key(bad_key)


def test_head_object_oversized_and_duplicate_json_rejected_without_echo() -> None:
    with pytest.raises(CloudInputError) as exc_head:
        validate_head_size(6 * 1024 * 1024, 5 * 1024 * 1024)
    assert exc_head.value.error_code == "PAYLOAD_TOO_LARGE"

    cfg = CloudConfig(
        bucket_name="b", table_name="t", topic_arn="arn:aws:sns:ap-south-1:000000000000:t"
    )
    secret_dup = (
        b'{"format_version":"1.2","secret_token":"SUPER_RAW_SECRET_999","secret_token":"dup"}'
    )
    with pytest.raises(CloudInputError) as exc_dup:
        validate_plan_bytes(secret_dup, cfg)
    assert exc_dup.value.error_code == "DUPLICATE_JSON_KEY"
    assert "SUPER_RAW_SECRET_999" not in str(exc_dup.value)


def test_secrets_absent_from_logs_dynamodb_reports_and_sns() -> None:
    raw = (
        Path(__file__).resolve().parents[1] / "fixtures" / "scenario_1_bastion_to_rds.json"
    ).read_bytes()
    cfg = CloudConfig(
        bucket_name="bg-bucket",
        table_name="bg-tbl",
        topic_arn="arn:aws:sns:ap-south-1:000000000000:t",
    )
    repo = _IsolatedRepo()
    store = _IsolatedStore()
    notifier = _IsolatedNotifier()
    uid = "77777777-7777-4777-8777-777777777777"

    res = process_s3_record(
        {
            "eventTime": "2026-12-08T10:00:00Z",
            "s3": {
                "bucket": {"name": "bg-bucket"},
                "object": {"key": f"uploads/{uid}/plan.json", "versionId": "v1"},
            },
        },
        config=cfg,
        s3_reader=_IsolatedReader(raw),
        report_store=store,
        repo=repo,
        notifier=notifier,
        now_epoch=1000,
    )
    assert res["status"] == "COMPLETED"
    all_artifacts_text = (
        json.dumps(repo.items)
        + "".join(v.decode("utf-8") for v in store.written.values())
        + json.dumps(notifier.published)
    )
    assert "SYNTHETIC_DEMO_PASSWORD_DO_NOT_LEAK" not in all_artifacts_text

    mock_report = {
        "findings": [
            {
                "classification": "CONFIRMED_IN_MODEL",
                "severity": "CRITICAL",
                "rule_id": "R1",
                "affected_addresses": [f"aws_instance.n_{i}" for i in range(15)],
            }
        ]
    }
    sns_payload = build_sns_alert_payload(
        uid, "2026-12-08T10:00:00Z", mock_report, {"confirmed_high_critical_count": 1}
    )
    assert len(sns_payload["affected_addresses"]) == 10
    sample_access_key = "AKIA" + "IOSFODNN7EXAMPLE"
    assert "AKIA" not in structured_log_line("TEST", detail=f"key={sample_access_key}")


def test_cli_validate_and_upload_review_gate(tmp_path: Path) -> None:
    import io

    from botocore.response import StreamingBody

    fixture = Path(__file__).resolve().parents[1] / "fixtures" / "scenario_1_bastion_to_rds.json"
    assert cloud_cli_main(["validate", str(fixture)]) == EXIT_OK
    assert (
        cloud_cli_main(["upload", str(fixture), "--authorizer", "bg-upload-authorizer"])
        == EXIT_VALIDATION_ERROR
    )

    uid = "123e4567-e89b-42d3-a456-426614174000"
    auth_response = json.dumps(
        {
            "authorized": True,
            "upload_id": uid,
            "bucket": "bg-bucket",
            "s3_key": f"uploads/{uid}/plan.json",
            "expires_in_seconds": 300,
            "presigned_post": {
                "url": "https://bg-bucket.s3.ap-south-1.amazonaws.com/",
                "fields": {
                    "key": f"uploads/{uid}/plan.json",
                    "Content-Type": "application/json",
                    "x-amz-server-side-encryption": "AES256",
                    "policy": "cG9saWN5",
                },
            },
        }
    ).encode("utf-8")

    lmb = boto3.client("lambda", region_name="ap-south-1")
    uploaded_forms: list[tuple[str, dict[str, str], int]] = []

    def _fake_post(url: str, fields: dict[str, str], payload: bytes) -> str | None:
        uploaded_forms.append((url, fields, len(payload)))
        return "v-presigned-1"

    with Stubber(lmb) as stub:
        stub.add_response(
            "invoke",
            {
                "StatusCode": 200,
                "Payload": StreamingBody(io.BytesIO(auth_response), len(auth_response)),
            },
        )

        class FakeSession:
            def client(self, service: str, **_kwargs: object) -> object:
                assert service == "lambda"
                return lmb

        rc = cloud_cli_main(
            [
                "upload",
                str(fixture),
                "--authorizer",
                "bg-upload-authorizer",
                "--confirm-reviewed",
            ],
            session_factory=lambda _p, _r: FakeSession(),
            post_uploader=_fake_post,
        )
        assert rc == EXIT_OK
        assert len(uploaded_forms) == 1
        assert uploaded_forms[0][0].startswith("https://bg-bucket.s3.ap-south-1.amazonaws.com/")
        assert uploaded_forms[0][1]["x-amz-server-side-encryption"] == "AES256"

        quota_rej = json.dumps(
            {
                "authorized": False,
                "error_code": "MONTHLY_QUOTA_EXCEEDED",
                "safe_message": "Monthly quota limit (100) reached.",
            }
        ).encode("utf-8")
        stub.add_response(
            "invoke",
            {
                "StatusCode": 200,
                "Payload": StreamingBody(io.BytesIO(quota_rej), len(quota_rej)),
            },
        )
        rc_quota = cloud_cli_main(
            [
                "upload",
                str(fixture),
                "--authorizer",
                "bg-upload-authorizer",
                "--confirm-reviewed",
            ],
            session_factory=lambda _p, _r: FakeSession(),
            post_uploader=_fake_post,
        )
        assert rc_quota == EXIT_QUOTA_OR_REJECTED

    # Multipart field ordering: all policy fields MUST precede file field, and plain http is rejected
    ct, body = _build_multipart_form_body(
        {"key": f"uploads/{uid}/plan.json", "x-amz-server-side-encryption": "AES256"},
        b'{"ok":true}',
        boundary="test-boundary",
    )
    assert ct == "multipart/form-data; boundary=test-boundary"
    assert body.index(b'name="x-amz-server-side-encryption"') < body.index(b'name="file"')
    with pytest.raises(CloudInputError) as exc_url:
        _post_presigned_s3_form("http://bg-bucket.s3.ap-south-1.amazonaws.com/", {}, b"{}")
    assert exc_url.value.error_code == "INVALID_UPLOAD_URL"
    with pytest.raises(CloudInputError) as exc_host:
        _post_presigned_s3_form("https://evil.example.com/", {}, b"{}")
    assert exc_host.value.error_code == "INVALID_UPLOAD_URL"

    assert cloud_cli_main(["status", "not-a-uuid", "--table", "bg-tbl"]) == EXIT_VALIDATION_ERROR
    assert cloud_cli_main(["validate", str(tmp_path / "missing.json")]) == EXIT_VALIDATION_ERROR

    class BadSession:
        def client(self, *_a: object, **_kw: object) -> object:
            raise NoCredentialsError()

    assert (
        cloud_cli_main(
            [
                "upload",
                str(fixture),
                "--authorizer",
                "bg-upload-authorizer",
                "--confirm-reviewed",
            ],
            session_factory=lambda _p, _r: BadSession(),
        )
        == EXIT_AWS_OR_AUTH_ERROR
    )
