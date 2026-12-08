"""Idempotency, stale lease recovery, SNS suppression, and retry routing tests."""

from __future__ import annotations

import io
import json
from pathlib import Path
from typing import Any

import boto3
import pytest
from botocore.exceptions import ClientError
from botocore.response import StreamingBody
from botocore.stub import Stubber

from blastgraph_cloud.adapters.dynamodb_repository import DynamoDbStateRepository
from blastgraph_cloud.adapters.s3_reader import S3PlanReader
from blastgraph_cloud.adapters.s3_report_store import S3ReportStore
from blastgraph_cloud.adapters.sns_notifier import SnsAlertNotifier
from blastgraph_cloud.config import CloudConfig
from blastgraph_cloud.handlers.analyze_upload import process_s3_record
from blastgraph_cloud.handlers.authorize_upload import authorize_upload_request
from blastgraph_cloud.processing.state_machine import (
    LeaseAcquireOutcome,
    NotificationStatus,
    ProcessingState,
    QuotaConsumeOutcome,
)


class FakeRepo:
    """In-memory conditional DynamoDB double modeling atomic leases & quotas."""

    def __init__(self, monthly_limit: int = 2000) -> None:
        self.items: dict[str, dict[str, Any]] = {}
        self.quota_limit = monthly_limit
        self.quota_counts: dict[str, int] = {}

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
        existing = self.items.get(pk)
        if existing:
            st = existing["state"]
            if st in {
                ProcessingState.COMPLETED.value,
                ProcessingState.REJECTED.value,
                ProcessingState.FAILED_PERMANENT.value,
            }:
                return LeaseAcquireOutcome.ALREADY_TERMINAL
            if st == ProcessingState.PROCESSING.value and existing["lease_expires_at"] >= now_epoch:
                return LeaseAcquireOutcome.LEASE_ACTIVE
        prev_charged = bool(existing.get("quota_charged")) if existing else False
        self.items[pk] = {
            "PK": pk,
            "upload_id": upload_id,
            "s3_key": s3_key,
            "version_id": version_id,
            "state": ProcessingState.PROCESSING.value,
            "notification_status": (existing or {}).get(
                "notification_status", NotificationStatus.PENDING.value
            ),
            "quota_charged": prev_charged,
            "lease_expires_at": now_epoch + lease_seconds,
            "expires_at": ttl_epoch,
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
        job_pk = f"JOB#{upload_id}"
        if job_pk in self.items:
            return False
        if not self.consume_monthly_quota(month_pk, limit, ttl_epoch):
            return False
        self.items[job_pk] = {
            "PK": job_pk,
            "record_type": "UPLOAD_JOB",
            "upload_id": upload_id,
            "s3_key": s3_key,
            "content_length": content_length,
            "expected_sha256_b64": expected_sha256_b64,
            "consumed": False,
            "created_at": now_epoch,
            "post_expires_at": now_epoch + post_ttl_seconds,
            "expires_at": ttl_epoch,
        }
        return True

    def consume_monthly_quota(self, month_pk: str, limit: int, ttl_epoch: int) -> bool:
        curr = self.quota_counts.get(month_pk, 0)
        if curr >= limit:
            return False
        self.quota_counts[month_pk] = curr + 1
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
        ver_pk = f"VER#{idempotency_key}"
        ver_item = self.items.get(ver_pk)
        if ver_item and ver_item.get("quota_charged") is True:
            return QuotaConsumeOutcome.ALREADY_CHARGED

        job_pk = f"JOB#{upload_id}"
        job = self.items.get(job_pk)
        if job is not None:
            if not job.get("consumed"):
                job["consumed"] = True
                job["first_version_id"] = version_id
                job["consumed_at"] = now_epoch
                if ver_item is not None:
                    ver_item["quota_charged"] = True
                return QuotaConsumeOutcome.RESERVED_CONSUMED
            if job.get("first_version_id") == version_id:
                if ver_item is not None:
                    ver_item["quota_charged"] = True
                return QuotaConsumeOutcome.ALREADY_CHARGED
            if not self.consume_monthly_quota(month_pk, limit, ttl_epoch):
                return QuotaConsumeOutcome.REUSE_QUOTA_EXCEEDED
            if ver_item is not None:
                ver_item["quota_charged"] = True
            return QuotaConsumeOutcome.REUSE_CHARGED

        if not self.consume_monthly_quota(month_pk, limit, ttl_epoch):
            return QuotaConsumeOutcome.QUOTA_EXCEEDED
        if ver_item is not None:
            ver_item["quota_charged"] = True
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
        pk = f"VER#{idempotency_key}"
        self.items[pk]["state"] = ProcessingState.COMPLETED.value
        self.items[pk]["report_prefix"] = report_prefix
        self.items[pk]["notification_status"] = (
            NotificationStatus.PENDING.value
            if notification_needed
            else NotificationStatus.NOT_NEEDED.value
        )
        upk = f"UPLOAD#{upload_id}"
        existing_up = self.items.get(upk)
        if not existing_up or existing_up["last_event_time_ms"] <= event_time_ms:
            self.items[upk] = {
                "PK": upk,
                "state": ProcessingState.COMPLETED.value,
                "report_prefix": report_prefix,
                "summary": summary,
                "last_event_time_ms": event_time_ms,
            }

    def mark_rejected(
        self,
        idempotency_key: str,
        upload_id: str,
        error_code: str,
        safe_reason: str,
        event_time_ms: int,
        ttl_epoch: int,
    ) -> None:
        pk = f"VER#{idempotency_key}"
        self.items[pk]["state"] = ProcessingState.REJECTED.value
        self.items[pk]["error_code"] = error_code
        upk = f"UPLOAD#{upload_id}"
        self.items[upk] = {
            "PK": upk,
            "state": ProcessingState.REJECTED.value,
            "error_code": error_code,
            "last_event_time_ms": event_time_ms,
        }

    def mark_failed_transient(
        self,
        idempotency_key: str,
        upload_id: str,
        error_code: str,
        safe_reason: str,
        ttl_epoch: int,
    ) -> None:
        self.items[f"VER#{idempotency_key}"]["state"] = ProcessingState.FAILED_TRANSIENT.value

    def mark_failed_permanent(
        self,
        idempotency_key: str,
        upload_id: str,
        error_code: str,
        safe_reason: str,
        ttl_epoch: int,
    ) -> None:
        self.items[f"VER#{idempotency_key}"]["state"] = ProcessingState.FAILED_PERMANENT.value

    def claim_notification_send(self, idempotency_key: str) -> bool:
        item = self.items[f"VER#{idempotency_key}"]
        if (
            item["state"] == ProcessingState.COMPLETED.value
            and item["notification_status"] == NotificationStatus.PENDING.value
        ):
            item["notification_status"] = NotificationStatus.SENT.value
            return True
        return False

    def get_upload_status(self, upload_id: str) -> dict[str, Any] | None:
        return self.items.get(f"UPLOAD#{upload_id}")


class FakeStore(S3ReportStore):
    def __init__(self) -> None:
        self.written: dict[str, bytes] = {}

    def write_bundle(self, bucket: str, upload_id: str, bundle: dict[str, Any]) -> str:
        prefix = f"reports/{upload_id}"
        self.written[f"{prefix}/report.json"] = json.dumps(bundle["report"]).encode("utf-8")
        self.written[f"{prefix}/manifest.json"] = json.dumps(bundle["manifest"]).encode("utf-8")
        self.written[f"{prefix}/report-summary.json"] = json.dumps(bundle["summary"]).encode(
            "utf-8"
        )
        return prefix


class FakeReader(S3PlanReader):
    def __init__(self, payload: bytes, exc: Exception | None = None) -> None:
        self.payload = payload
        self.exc = exc

    def read_plan_bytes(
        self, bucket: str, key: str, version_id: str | None, max_bytes: int
    ) -> bytes:
        if self.exc:
            raise self.exc
        return self.payload


class FakeNotifier(SnsAlertNotifier):
    def __init__(self) -> None:
        self.published: list[dict[str, Any]] = []

    def publish_if_confirmed_high(
        self, upload_id: str, timestamp_iso: str, report: dict[str, Any], summary: dict[str, Any]
    ) -> bool:
        if summary.get("confirmed_high_critical_count", 0) <= 0:
            return False
        self.published.append({"upload_id": upload_id, "summary": summary})
        return True


def _sample_record(
    upload_id: str = "11111111-1111-4111-8111-111111111111", version_id: str = "v1"
) -> dict[str, Any]:
    return {
        "eventTime": "2026-12-08T10:00:00Z",
        "s3": {
            "bucket": {"name": "bg-private-bucket"},
            "object": {"key": f"uploads/{upload_id}/plan.json", "versionId": version_id},
        },
    }


def test_duplicate_s3_event_skipped_and_sns_fires_once() -> None:
    raw = (
        Path(__file__).resolve().parents[1] / "fixtures" / "scenario_1_bastion_to_rds.json"
    ).read_bytes()
    cfg = CloudConfig(
        bucket_name="bg-private-bucket",
        table_name="bg-table",
        topic_arn="arn:aws:sns:ap-south-1:000000000000:t",
    )
    repo = FakeRepo()
    store = FakeStore()
    reader = FakeReader(raw)
    notifier = FakeNotifier()

    r1 = process_s3_record(
        _sample_record(),
        config=cfg,
        s3_reader=reader,
        report_store=store,
        repo=repo,
        notifier=notifier,
        now_epoch=1000,
    )
    assert r1["status"] == "COMPLETED"
    assert r1["notified"] is True
    assert len(notifier.published) == 1

    # Duplicate at-least-once S3 delivery -> skipped cleanly, no duplicate email
    r2 = process_s3_record(
        _sample_record(),
        config=cfg,
        s3_reader=reader,
        report_store=store,
        repo=repo,
        notifier=notifier,
        now_epoch=1005,
    )
    assert r2["status"] == "SKIPPED_TERMINAL"
    assert len(notifier.published) == 1


def test_stale_lease_reclaimed_and_active_lease_skipped() -> None:
    raw = (
        Path(__file__).resolve().parents[1] / "fixtures" / "scenario_3_hardened_baseline.json"
    ).read_bytes()
    cfg = CloudConfig(
        bucket_name="bg-private-bucket",
        table_name="bg-table",
        topic_arn="arn:aws:sns:ap-south-1:000000000000:t",
        lease_seconds=30,
    )
    repo = FakeRepo()
    store = FakeStore()
    reader = FakeReader(raw)
    notifier = FakeNotifier()

    # Simulate crashed worker holding an active lease
    from blastgraph_cloud.processing.idempotency import compute_idempotency_key

    uid = "22222222-2222-4222-8222-222222222222"
    ikey = compute_idempotency_key("bg-private-bucket", f"uploads/{uid}/plan.json", "v1")
    repo.acquire_lease(
        ikey,
        uid,
        f"uploads/{uid}/plan.json",
        "v1",
        now_epoch=1000,
        lease_seconds=30,
        ttl_epoch=2000,
    )

    # Concurrent invocation while lease active -> skipped
    r_active = process_s3_record(
        _sample_record(uid),
        config=cfg,
        s3_reader=reader,
        report_store=store,
        repo=repo,
        notifier=notifier,
        now_epoch=1010,
    )
    assert r_active["status"] == "SKIPPED_LEASE_ACTIVE"

    # After lease expiration (now_epoch=1040 > 1030) -> reclaimed & completed!
    r_reclaimed = process_s3_record(
        _sample_record(uid),
        config=cfg,
        s3_reader=reader,
        report_store=store,
        repo=repo,
        notifier=notifier,
        now_epoch=1040,
    )
    assert r_reclaimed["status"] == "COMPLETED"
    assert len(notifier.published) == 0  # Hardened baseline has 0 confirmed HIGH/CRITICAL


def test_transient_vs_permanent_and_quota_enforcement() -> None:
    raw = b'{"format_version":"1.2","resource_changes":[]}'
    cfg = CloudConfig(
        bucket_name="bg-private-bucket",
        table_name="bg-table",
        topic_arn="arn:aws:sns:ap-south-1:000000000000:t",
        monthly_quota_limit=1,
    )
    repo = FakeRepo(monthly_limit=1)
    store = FakeStore()
    notifier = FakeNotifier()

    # Transient throttling raises so Lambda retries
    throttled_err = ClientError(
        {"Error": {"Code": "ThrottlingException", "Message": "Slow down"}}, "GetObject"
    )
    with pytest.raises(ClientError):
        process_s3_record(
            _sample_record("33333333-3333-4333-8333-333333333333"),
            config=cfg,
            s3_reader=FakeReader(raw, exc=throttled_err),
            report_store=store,
            repo=repo,
            notifier=notifier,
            now_epoch=1000,
        )

    # Permanent NoSuchKey routes cleanly without raising
    no_key_err = ClientError({"Error": {"Code": "NoSuchKey", "Message": "Missing"}}, "GetObject")
    r_perm = process_s3_record(
        _sample_record("44444444-4444-4444-8444-444444444444"),
        config=cfg,
        s3_reader=FakeReader(raw, exc=no_key_err),
        report_store=store,
        repo=repo,
        notifier=notifier,
        now_epoch=1000,
    )
    assert r_perm["status"] == "FAILED_PERMANENT"

    # Quota exceeded on second upload
    r_ok = process_s3_record(
        _sample_record("55555555-5555-4555-8555-555555555555"),
        config=cfg,
        s3_reader=FakeReader(raw),
        report_store=store,
        repo=repo,
        notifier=notifier,
        now_epoch=1000,
    )
    assert r_ok["status"] == "COMPLETED"

    r_quota = process_s3_record(
        _sample_record("66666666-6666-4666-8666-666666666666"),
        config=cfg,
        s3_reader=FakeReader(raw),
        report_store=store,
        repo=repo,
        notifier=notifier,
        now_epoch=1000,
    )
    assert r_quota["status"] == "REJECTED"
    assert r_quota["error_code"] == "MONTHLY_QUOTA_EXCEEDED"


def test_botocore_stubber_s3_head_get_and_report_put() -> None:
    s3 = boto3.client("s3", region_name="ap-south-1")
    with Stubber(s3) as stub:
        payload = b'{"format_version":"1.2","resource_changes":[]}'
        stub.add_response(
            "head_object",
            {"ContentLength": len(payload)},
            {"Bucket": "bkt", "Key": "uploads/id/plan.json", "VersionId": "v1"},
        )
        stub.add_response(
            "get_object",
            {"Body": StreamingBody(io.BytesIO(payload), len(payload))},
            {"Bucket": "bkt", "Key": "uploads/id/plan.json", "VersionId": "v1"},
        )
        reader = S3PlanReader(s3)
        out = reader.read_plan_bytes("bkt", "uploads/id/plan.json", "v1", 5242880)
        assert out == payload


class _FakePresignS3:
    def __init__(self) -> None:
        self.calls: list[dict[str, Any]] = []

    def generate_presigned_post(self, **kwargs: Any) -> dict[str, Any]:
        self.calls.append(kwargs)
        key = kwargs["Key"]
        bucket = kwargs["Bucket"]
        return {
            "url": f"https://{bucket}.s3.ap-south-1.amazonaws.com/",
            "fields": {"key": key, **kwargs["Fields"], "policy": "cG9saWN5"},
        }


def test_authorizer_presigned_post_single_use_and_reuse_quota() -> None:
    import base64
    import hashlib
    import uuid

    raw = (
        Path(__file__).resolve().parents[1] / "fixtures" / "scenario_3_hardened_baseline.json"
    ).read_bytes()
    sha_b64 = base64.b64encode(hashlib.sha256(raw).digest()).decode("ascii")
    cfg = CloudConfig(
        bucket_name="bg-private-bucket",
        table_name="bg-table",
        topic_arn="arn:aws:sns:ap-south-1:000000000000:t",
        monthly_quota_limit=2,
        presigned_post_ttl_seconds=300,
    )
    repo = FakeRepo(monthly_limit=2)
    store = FakeStore()
    notifier = FakeNotifier()
    s3_presign = _FakePresignS3()
    fixed_uid = uuid.UUID("77777777-7777-4777-8777-777777777777")

    # Reject bad metadata cleanly without spending quota
    bad_ext = authorize_upload_request(
        {"filename": "../evil.json", "content_length": len(raw), "sha256_base64": sha_b64},
        config=cfg,
        s3_client=s3_presign,
        repo=repo,
    )
    assert bad_ext["authorized"] is False
    assert bad_ext["error_code"] == "INVALID_FILENAME"
    assert repo.quota_counts == {}

    # Valid authorization issues 5-min HTTPS presigned POST & consumes 1 quota slot
    auth = authorize_upload_request(
        {"filename": "plan.json", "content_length": len(raw), "sha256_base64": sha_b64},
        config=cfg,
        s3_client=s3_presign,
        repo=repo,
        now_epoch=1765188000,
        upload_id_factory=lambda: fixed_uid,
    )
    assert auth["authorized"] is True
    assert auth["expires_in_seconds"] == 300
    assert s3_presign.calls[0]["ExpiresIn"] == 300
    assert s3_presign.calls[0]["Fields"]["x-amz-server-side-encryption"] == "AES256"
    assert s3_presign.calls[0]["Fields"]["x-amz-checksum-sha256"] == sha_b64
    assert ["content-length-range", 1, cfg.max_input_bytes] in s3_presign.calls[0]["Conditions"]
    assert repo.quota_counts["QUOTA#2025-12"] == 1 or sum(repo.quota_counts.values()) == 1

    # First uploaded S3 version claims JOB reservation without double-charging quota
    r_v1 = process_s3_record(
        _sample_record(str(fixed_uid), version_id="v1"),
        config=cfg,
        s3_reader=FakeReader(raw),
        report_store=store,
        repo=repo,
        notifier=notifier,
        now_epoch=1765188010,
    )
    assert r_v1["status"] == "COMPLETED"
    assert sum(repo.quota_counts.values()) == 1

    # Reused presigned POST before expiry creates v2 -> charges slot #2
    r_v2 = process_s3_record(
        _sample_record(str(fixed_uid), version_id="v2"),
        config=cfg,
        s3_reader=FakeReader(raw),
        report_store=store,
        repo=repo,
        notifier=notifier,
        now_epoch=1765188050,
    )
    assert r_v2["status"] == "COMPLETED"
    assert sum(repo.quota_counts.values()) == 2

    # Third version reusing same presigned POST hits quota limit -> rejected explicitly
    r_v3 = process_s3_record(
        _sample_record(str(fixed_uid), version_id="v3"),
        config=cfg,
        s3_reader=FakeReader(raw),
        report_store=store,
        repo=repo,
        notifier=notifier,
        now_epoch=1765188080,
    )
    assert r_v3["status"] == "REJECTED"
    assert r_v3["error_code"] == "PRESIGNED_POST_REUSE_QUOTA_EXCEEDED"
    assert sum(repo.quota_counts.values()) == 2


def test_dynamodb_repository_reserve_upload_job_stubbed() -> None:
    ddb = boto3.resource("dynamodb", region_name="ap-south-1")
    repo = DynamoDbStateRepository(ddb, "bg-state-table")

    with Stubber(ddb.meta.client) as stub:
        stub.add_response("transact_write_items", {})
        ok = repo.reserve_upload_job(
            upload_id="88888888-8888-4888-8888-888888888888",
            s3_key="uploads/88888888-8888-4888-8888-888888888888/plan.json",
            content_length=1024,
            expected_sha256_b64="A" * 43 + "=",
            month_pk="QUOTA#2026-12",
            limit=100,
            now_epoch=1765188000,
            post_ttl_seconds=300,
            ttl_epoch=1765792800,
        )
        assert ok is True

        stub.add_client_error(
            "transact_write_items",
            service_error_code="TransactionCanceledException",
            service_message="Transaction cancelled",
            http_status_code=400,
            response_meta={},
            modeled_fields={
                "CancellationReasons": [{"Code": "ConditionalCheckFailed"}, {"Code": "None"}]
            },
        )
        blocked = repo.reserve_upload_job(
            upload_id="99999999-9999-4999-8999-999999999999",
            s3_key="uploads/99999999-9999-4999-8999-999999999999/plan.json",
            content_length=1024,
            expected_sha256_b64="A" * 43 + "=",
            month_pk="QUOTA#2026-12",
            limit=100,
            now_epoch=1765188000,
            post_ttl_seconds=300,
            ttl_epoch=1765792800,
        )
        assert blocked is False


def test_end_to_end_cli_authorizer_multipart_upload_analyzer_store_and_sns_pipeline(
    capsys: pytest.CaptureFixture[str],
) -> None:
    import uuid

    from blastgraph_cloud import cli

    plan_path = Path(__file__).resolve().parents[1] / "fixtures" / "scenario_1_bastion_to_rds.json"
    raw = plan_path.read_bytes()
    cfg = CloudConfig(
        bucket_name="bg-private-bucket",
        table_name="bg-state-table",
        topic_arn="arn:aws:sns:ap-south-1:000000000000:alerts",
        monthly_quota_limit=100,
        presigned_post_ttl_seconds=300,
    )
    repo = FakeRepo(monthly_limit=100)
    store = FakeStore()
    notifier = FakeNotifier()
    s3_presign = _FakePresignS3()
    fixed_uid = uuid.UUID("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa")

    class _FakeLambdaClient:
        def invoke(self, **kwargs: Any) -> dict[str, Any]:
            assert kwargs["FunctionName"] == "blastgraph-cloud-dev-upload-authorizer"
            payload = json.loads(kwargs["Payload"].decode("utf-8"))
            auth_resp = authorize_upload_request(
                payload,
                config=cfg,
                s3_client=s3_presign,
                repo=repo,
                now_epoch=1765188000,
                upload_id_factory=lambda: fixed_uid,
            )
            return {"Payload": io.BytesIO(json.dumps(auth_resp).encode("utf-8"))}

    class _FakeSession:
        def client(self, service_name: str, **_kwargs: Any) -> Any:
            if service_name == "lambda":
                return _FakeLambdaClient()
            raise AssertionError(f"Unexpected boto3 client call: {service_name}")

    def _mock_post_uploader(url: str, fields: dict[str, str], body_bytes: bytes) -> str:
        assert url.startswith("https://")
        assert ".amazonaws.com" in url
        ctype, multipart_payload = cli._build_multipart_form_body(
            fields, body_bytes, boundary="----E2EBoundary"
        )
        assert ctype == "multipart/form-data; boundary=----E2EBoundary"
        # Signed policy fields must precede the uploaded file payload in S3 POST bodies
        key_pos = multipart_payload.index(b'name="key"')
        file_pos = multipart_payload.index(b'name="file"')
        assert key_pos < file_pos

        res = process_s3_record(
            {
                "eventTime": "2026-12-08T10:05:00Z",
                "s3": {
                    "bucket": {"name": "bg-private-bucket"},
                    "object": {"key": fields["key"], "versionId": "ver-e2e-1"},
                },
            },
            config=cfg,
            s3_reader=FakeReader(raw),
            report_store=store,
            repo=repo,
            notifier=notifier,
            now_epoch=1765188010,
        )
        assert res["status"] == "COMPLETED"
        lambda_logs = capsys.readouterr().out
        assert "UPLOAD_AUTHORIZED" in lambda_logs
        assert "SYNTHETIC_DEMO_PASSWORD_DO_NOT_LEAK" not in lambda_logs
        return "ver-e2e-1"

    rc = cli.main(
        [
            "upload",
            str(plan_path),
            "--authorizer",
            "blastgraph-cloud-dev-upload-authorizer",
            "--confirm-reviewed",
        ],
        session_factory=lambda _p, _r: _FakeSession(),
        post_uploader=_mock_post_uploader,
    )
    assert rc == cli.EXIT_OK
    out = json.loads(capsys.readouterr().out)
    assert out["status"] == "UPLOADED"
    assert out["upload_id"] == str(fixed_uid)
    assert out["version_id"] == "ver-e2e-1"

    prefix = f"reports/{fixed_uid}"
    assert f"{prefix}/report.json" in store.written
    assert f"{prefix}/manifest.json" in store.written
    assert f"{prefix}/report-summary.json" in store.written
    assert len(notifier.published) == 1
    assert notifier.published[0]["summary"]["confirmed_high_critical_count"] >= 1
    assert "SYNTHETIC_DEMO_PASSWORD_DO_NOT_LEAK" not in json.dumps(notifier.published)
    assert all(b"SYNTHETIC_DEMO_PASSWORD_DO_NOT_LEAK" not in v for v in store.written.values())
    status_item = repo.get_upload_status(str(fixed_uid))
    assert status_item is not None
    assert status_item["state"] == ProcessingState.COMPLETED.value
    assert sum(repo.quota_counts.values()) == 1
