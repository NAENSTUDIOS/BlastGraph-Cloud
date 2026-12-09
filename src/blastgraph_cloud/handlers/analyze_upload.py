"""Lambda handler for S3 uploads/<uuid>/plan.json ObjectCreated events."""

from __future__ import annotations

import time
from datetime import UTC, datetime
from typing import Any
from urllib.parse import unquote_plus

from blastgraph_cloud.config import CloudConfig, OperatingMode, load_config_from_env
from blastgraph_cloud.processing.analyzer import analyze_with_pinned_core
from blastgraph_cloud.processing.idempotency import (
    compute_idempotency_key,
    current_month_quota_pk,
)
from blastgraph_cloud.processing.ports import (
    AlertNotifierPort,
    PlanReaderPort,
    ReportStorePort,
)
from blastgraph_cloud.processing.state_machine import (
    LeaseAcquireOutcome,
    QuotaConsumeOutcome,
    StateRepository,
)
from blastgraph_cloud.security.input_validation import CloudInputError, validate_plan_bytes
from blastgraph_cloud.security.object_key_validation import validate_upload_object_key
from blastgraph_cloud.security.redaction import structured_log_line

TRANSIENT_BOTO_CODES: frozenset[str] = frozenset(
    {
        "Throttling",
        "ThrottlingException",
        "ProvisionedThroughputExceededException",
        "RequestLimitExceeded",
        "ServiceUnavailable",
        "InternalError",
        "SlowDown",
    }
)


def _parse_event_time_ms(event_time: str | None, fallback_epoch: int) -> int:
    if not event_time:
        return fallback_epoch * 1000
    try:
        dt = datetime.fromisoformat(event_time.replace("Z", "+00:00"))
        return int(dt.timestamp() * 1000)
    except ValueError:
        return fallback_epoch * 1000


def _client_error_code(exc: Exception) -> str | None:
    mro_names = {cls.__name__ for cls in type(exc).__mro__}
    if "ClientError" not in mro_names:
        return None
    resp = getattr(exc, "response", None)
    if isinstance(resp, dict):
        return str(resp.get("Error", {}).get("Code", "AWSClientError"))
    return "AWSClientError"


def _is_botocore_error(exc: Exception) -> bool:
    return "BotoCoreError" in {cls.__name__ for cls in type(exc).__mro__}


def process_s3_record(
    record: dict[str, Any],
    *,
    config: CloudConfig,
    s3_reader: PlanReaderPort,
    report_store: ReportStorePort,
    repo: StateRepository,
    notifier: AlertNotifierPort,
    now_epoch: int | None = None,
) -> dict[str, Any]:
    """Process one S3 event record through validation, lease, pinned core, S3, and SNS."""
    s3_info = record.get("s3", {})
    bucket = str(s3_info.get("bucket", {}).get("name", ""))
    raw_key = unquote_plus(str(s3_info.get("object", {}).get("key", "")))
    version_id = str(s3_info.get("object", {}).get("versionId") or "null")
    current_epoch = int(now_epoch if now_epoch is not None else time.time())
    ttl_epoch = current_epoch + (config.retention_days * 86400)
    event_time_ms = _parse_event_time_ms(record.get("eventTime"), current_epoch)

    if config.bucket_name and bucket != config.bucket_name:
        print(structured_log_line("REJECTED_UNEXPECTED_BUCKET", bucket=bucket))
        return {"status": "IGNORED", "reason": "unexpected_bucket"}

    try:
        validated_key = validate_upload_object_key(raw_key)
    except ValueError as exc:
        print(structured_log_line("REJECTED_KEY", error_code="INVALID_OBJECT_KEY", detail=str(exc)))
        return {"status": "REJECTED", "error_code": "INVALID_OBJECT_KEY"}

    upload_id = validated_key.upload_id
    idempotency_key = compute_idempotency_key(bucket, validated_key.raw_key, version_id)

    lease_outcome = repo.acquire_lease(
        idempotency_key=idempotency_key,
        upload_id=upload_id,
        s3_key=validated_key.raw_key,
        version_id=version_id,
        now_epoch=current_epoch,
        lease_seconds=config.lease_seconds,
        ttl_epoch=ttl_epoch,
    )

    if lease_outcome == LeaseAcquireOutcome.ALREADY_TERMINAL:
        print(
            structured_log_line(
                "DUPLICATE_EVENT_SKIPPED",
                upload_id=upload_id,
                idempotency_key=idempotency_key[:16],
            )
        )
        return {"status": "SKIPPED_TERMINAL", "upload_id": upload_id}

    if lease_outcome == LeaseAcquireOutcome.LEASE_ACTIVE:
        print(
            structured_log_line(
                "CONCURRENT_LEASE_ACTIVE",
                upload_id=upload_id,
                idempotency_key=idempotency_key[:16],
            )
        )
        return {"status": "SKIPPED_LEASE_ACTIVE", "upload_id": upload_id}

    try:
        raw_bytes = s3_reader.read_plan_bytes(
            bucket=bucket,
            key=validated_key.raw_key,
            version_id=None if version_id == "null" else version_id,
            max_bytes=config.max_input_bytes,
        )

        month_pk = current_month_quota_pk(datetime.fromtimestamp(current_epoch, tz=UTC))
        quota_outcome = repo.consume_version_quota(
            idempotency_key=idempotency_key,
            upload_id=upload_id,
            version_id=version_id,
            month_pk=month_pk,
            limit=config.monthly_quota_limit,
            now_epoch=current_epoch,
            ttl_epoch=ttl_epoch,
        )
        if quota_outcome == QuotaConsumeOutcome.REUSE_QUOTA_EXCEEDED:
            repo.mark_rejected(
                idempotency_key=idempotency_key,
                upload_id=upload_id,
                error_code="PRESIGNED_POST_REUSE_QUOTA_EXCEEDED",
                safe_reason=(
                    "Presigned POST reused after first version and monthly quota limit "
                    f"({config.monthly_quota_limit}) reached."
                ),
                event_time_ms=event_time_ms,
                ttl_epoch=ttl_epoch,
            )
            print(structured_log_line("REJECTED_PRESIGNED_POST_REUSE_QUOTA", upload_id=upload_id))
            return {
                "status": "REJECTED",
                "upload_id": upload_id,
                "error_code": "PRESIGNED_POST_REUSE_QUOTA_EXCEEDED",
            }
        if quota_outcome == QuotaConsumeOutcome.QUOTA_EXCEEDED:
            repo.mark_rejected(
                idempotency_key=idempotency_key,
                upload_id=upload_id,
                error_code="MONTHLY_QUOTA_EXCEEDED",
                safe_reason=f"Monthly quota limit ({config.monthly_quota_limit}) reached.",
                event_time_ms=event_time_ms,
                ttl_epoch=ttl_epoch,
            )
            print(structured_log_line("REJECTED_QUOTA", upload_id=upload_id))
            return {
                "status": "REJECTED",
                "upload_id": upload_id,
                "error_code": "MONTHLY_QUOTA_EXCEEDED",
            }
        if quota_outcome == QuotaConsumeOutcome.REUSE_CHARGED:
            print(
                structured_log_line(
                    "PRESIGNED_POST_REUSE_CHARGED",
                    upload_id=upload_id,
                    version_id=version_id,
                )
            )

        validate_plan_bytes(raw_bytes, config)

        bundle = analyze_with_pinned_core(raw_bytes, config)
        report_prefix = report_store.write_bundle(bucket=bucket, upload_id=upload_id, bundle=bundle)
        confirmed_high = int(bundle["summary"].get("confirmed_high_critical_count", 0))

        repo.mark_completed(
            idempotency_key=idempotency_key,
            upload_id=upload_id,
            report_prefix=report_prefix,
            summary=bundle["summary"],
            notification_needed=confirmed_high > 0,
            event_time_ms=event_time_ms,
            ttl_epoch=ttl_epoch,
        )

        notified = False
        if confirmed_high > 0 and repo.claim_notification_send(idempotency_key):
            ts_iso = datetime.fromtimestamp(current_epoch, tz=UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
            notified = notifier.publish_if_confirmed_high(
                upload_id=upload_id,
                timestamp_iso=ts_iso,
                report=bundle["report"],
                summary=bundle["summary"],
            )

        print(
            structured_log_line(
                "ANALYSIS_COMPLETED",
                upload_id=upload_id,
                confirmed_high_critical=confirmed_high,
                notified=notified,
            )
        )
        return {
            "status": "COMPLETED",
            "upload_id": upload_id,
            "report_prefix": report_prefix,
            "notified": notified,
        }

    except CloudInputError as exc:
        repo.mark_rejected(
            idempotency_key=idempotency_key,
            upload_id=upload_id,
            error_code=exc.error_code,
            safe_reason=exc.safe_message,
            event_time_ms=event_time_ms,
            ttl_epoch=ttl_epoch,
        )
        print(
            structured_log_line(
                "INPUT_REJECTED",
                upload_id=upload_id,
                error_code=exc.error_code,
                detail=exc.safe_message,
            )
        )
        return {"status": "REJECTED", "upload_id": upload_id, "error_code": exc.error_code}

    except Exception as exc:
        code = _client_error_code(exc)
        if code is not None:
            if code in TRANSIENT_BOTO_CODES:
                repo.mark_failed_transient(
                    idempotency_key=idempotency_key,
                    upload_id=upload_id,
                    error_code=code,
                    safe_reason="Transient AWS service error; eligible for retry.",
                    ttl_epoch=ttl_epoch,
                )
                print(structured_log_line("FAILED_TRANSIENT", upload_id=upload_id, error_code=code))
                raise
            if code in {"NoSuchKey", "NoSuchVersion"}:
                repo.mark_failed_permanent(
                    idempotency_key=idempotency_key,
                    upload_id=upload_id,
                    error_code=code,
                    safe_reason="Referenced S3 upload object or version no longer exists.",
                    ttl_epoch=ttl_epoch,
                )
                print(structured_log_line("FAILED_PERMANENT", upload_id=upload_id, error_code=code))
                return {"status": "FAILED_PERMANENT", "upload_id": upload_id, "error_code": code}
            repo.mark_failed_transient(
                idempotency_key=idempotency_key,
                upload_id=upload_id,
                error_code=code,
                safe_reason="Unhandled AWS client error.",
                ttl_epoch=ttl_epoch,
            )
            raise

        if _is_botocore_error(exc):
            repo.mark_failed_transient(
                idempotency_key=idempotency_key,
                upload_id=upload_id,
                error_code="BOTOCORE_TRANSIENT",
                safe_reason=str(exc),
                ttl_epoch=ttl_epoch,
            )
            print(
                structured_log_line(
                    "FAILED_TRANSIENT", upload_id=upload_id, error_code="BOTOCORE_TRANSIENT"
                )
            )
            raise

        raise


def lambda_handler(event: dict[str, Any], _context: Any) -> dict[str, Any]:
    """AWS Lambda entrypoint processing S3 ObjectCreated events."""
    config = load_config_from_env(default_mode=OperatingMode.AWS_CONNECTED)
    if config.mode != OperatingMode.AWS_CONNECTED:
        raise RuntimeError("Analyzer Lambda requires OperatingMode.AWS_CONNECTED.")

    import boto3

    from blastgraph_cloud.adapters.dynamodb_repository import DynamoDbStateRepository
    from blastgraph_cloud.adapters.s3_reader import S3PlanReader
    from blastgraph_cloud.adapters.s3_report_store import S3ReportStore
    from blastgraph_cloud.adapters.sns_notifier import SnsAlertNotifier

    s3_client = boto3.client("s3", region_name=config.region)
    ddb_resource = boto3.resource("dynamodb", region_name=config.region)
    sns_client = boto3.client("sns", region_name=config.region)

    reader = S3PlanReader(s3_client)
    store = S3ReportStore(s3_client)
    repo = DynamoDbStateRepository(ddb_resource, config.table_name)
    notifier = SnsAlertNotifier(sns_client, config.topic_arn)

    results = []
    for record in event.get("Records", []):
        res = process_s3_record(
            record,
            config=config,
            s3_reader=reader,
            report_store=store,
            repo=repo,
            notifier=notifier,
        )
        results.append(res)

    return {"processed": len(results), "results": results}
