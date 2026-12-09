"""IAM-invoked Lambda authorizer vending constrained 5-minute S3 presigned POST URLs."""

from __future__ import annotations

import base64
import binascii
import time
import uuid
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any

from blastgraph_cloud.config import CloudConfig, OperatingMode, load_config_from_env
from blastgraph_cloud.processing.idempotency import current_month_quota_pk
from blastgraph_cloud.processing.state_machine import StateRepository
from blastgraph_cloud.security.object_key_validation import validate_upload_object_key
from blastgraph_cloud.security.redaction import structured_log_line


def _validate_sha256_b64(value: Any) -> str:
    if not isinstance(value, str) or len(value) != 44:
        raise ValueError("sha256_base64 must be a 44-character base64-encoded SHA-256 digest.")
    try:
        decoded = base64.b64decode(value.encode("ascii"), validate=True)
    except (UnicodeEncodeError, binascii.Error) as exc:
        raise ValueError("sha256_base64 is not valid strict base64.") from exc
    if len(decoded) != 32:
        raise ValueError("sha256_base64 must decode to exactly 32 bytes.")
    return base64.b64encode(decoded).decode("ascii")


def authorize_upload_request(
    event: dict[str, Any],
    *,
    config: CloudConfig,
    s3_client: Any,
    repo: StateRepository,
    now_epoch: int | None = None,
    upload_id_factory: Callable[[], uuid.UUID] | None = None,
) -> dict[str, Any]:
    """Validate upload metadata, reserve monthly quota + JOB#<uuid>, and issue 5-min S3 POST."""
    if not isinstance(event, dict):
        return {
            "authorized": False,
            "error_code": "INVALID_REQUEST",
            "safe_message": "Authorizer event payload must be a JSON object.",
        }

    if not config.bucket_name:
        raise RuntimeError("BUCKET_NAME environment configuration is missing.")

    filename = event.get("filename", "plan.json")
    if not isinstance(filename, str) or filename.strip() != "plan.json":
        print(structured_log_line("AUTHORIZE_REJECTED", error_code="INVALID_FILENAME"))
        return {
            "authorized": False,
            "error_code": "INVALID_FILENAME",
            "safe_message": "Only filename 'plan.json' is permitted for authorized uploads.",
        }

    raw_len = event.get("content_length")
    if isinstance(raw_len, bool) or not isinstance(raw_len, int):
        print(structured_log_line("AUTHORIZE_REJECTED", error_code="INVALID_CONTENT_LENGTH"))
        return {
            "authorized": False,
            "error_code": "INVALID_CONTENT_LENGTH",
            "safe_message": "content_length must be a positive integer.",
        }
    if raw_len <= 0:
        print(structured_log_line("AUTHORIZE_REJECTED", error_code="EMPTY_OR_MISSING_OBJECT"))
        return {
            "authorized": False,
            "error_code": "EMPTY_OR_MISSING_OBJECT",
            "safe_message": "Uploaded plan must be at least 1 byte.",
        }
    if raw_len > config.max_input_bytes:
        print(structured_log_line("AUTHORIZE_REJECTED", error_code="PAYLOAD_TOO_LARGE"))
        return {
            "authorized": False,
            "error_code": "PAYLOAD_TOO_LARGE",
            "safe_message": f"Plan size ({raw_len} bytes) exceeds limit ({config.max_input_bytes} bytes).",
        }

    try:
        canonical_sha256_b64 = _validate_sha256_b64(event.get("sha256_base64"))
    except ValueError as exc:
        print(structured_log_line("AUTHORIZE_REJECTED", error_code="INVALID_CHECKSUM"))
        return {
            "authorized": False,
            "error_code": "INVALID_CHECKSUM",
            "safe_message": str(exc),
        }

    current_epoch = int(now_epoch if now_epoch is not None else time.time())
    ttl_epoch = current_epoch + (config.retention_days * 86400)
    post_ttl = min(300, max(60, int(config.presigned_post_ttl_seconds)))

    uid_fn = upload_id_factory or uuid.uuid4
    upload_id = str(uid_fn())
    s3_key = f"uploads/{upload_id}/plan.json"
    validate_upload_object_key(s3_key)

    month_pk = current_month_quota_pk(datetime.fromtimestamp(current_epoch, tz=UTC))
    reserved = repo.reserve_upload_job(
        upload_id=upload_id,
        s3_key=s3_key,
        content_length=raw_len,
        expected_sha256_b64=canonical_sha256_b64,
        month_pk=month_pk,
        limit=config.monthly_quota_limit,
        now_epoch=current_epoch,
        post_ttl_seconds=post_ttl,
        ttl_epoch=ttl_epoch,
    )
    if not reserved:
        print(structured_log_line("AUTHORIZE_REJECTED_QUOTA", upload_id=upload_id))
        return {
            "authorized": False,
            "error_code": "MONTHLY_QUOTA_EXCEEDED",
            "safe_message": f"Monthly quota limit ({config.monthly_quota_limit}) reached.",
        }

    presigned = s3_client.generate_presigned_post(
        Bucket=config.bucket_name,
        Key=s3_key,
        Fields={
            "Content-Type": "application/json",
            "x-amz-server-side-encryption": "AES256",
            "x-amz-checksum-sha256": canonical_sha256_b64,
        },
        Conditions=[
            {"Content-Type": "application/json"},
            {"x-amz-server-side-encryption": "AES256"},
            {"x-amz-checksum-sha256": canonical_sha256_b64},
            ["content-length-range", 1, config.max_input_bytes],
        ],
        ExpiresIn=post_ttl,
    )
    post_url = str(presigned.get("url", ""))
    if not post_url.startswith("https://"):
        raise RuntimeError("Generated presigned S3 POST URL must enforce HTTPS TLS.")

    print(
        structured_log_line(
            "UPLOAD_AUTHORIZED",
            upload_id=upload_id,
            content_length=raw_len,
            expires_in_seconds=post_ttl,
        )
    )
    return {
        "authorized": True,
        "upload_id": upload_id,
        "bucket": config.bucket_name,
        "s3_key": s3_key,
        "expires_in_seconds": post_ttl,
        "expires_at": current_epoch + post_ttl,
        "max_input_bytes": config.max_input_bytes,
        "presigned_post": presigned,
    }


def lambda_handler(event: dict[str, Any], _context: Any) -> dict[str, Any]:
    """IAM-invoked Lambda entrypoint vending 5-minute presigned S3 POST forms."""
    config = load_config_from_env(default_mode=OperatingMode.AWS_CONNECTED)
    if config.mode != OperatingMode.AWS_CONNECTED:
        raise RuntimeError("UploadAuthorizer Lambda requires OperatingMode.AWS_CONNECTED.")

    import boto3
    from botocore.config import Config as BotoConfig

    from blastgraph_cloud.adapters.dynamodb_repository import DynamoDbStateRepository

    s3_client = boto3.client(
        "s3",
        region_name=config.region,
        config=BotoConfig(signature_version="s3v4", s3={"addressing_style": "virtual"}),
    )
    ddb_resource = boto3.resource("dynamodb", region_name=config.region)
    repo = DynamoDbStateRepository(ddb_resource, config.table_name)
    return authorize_upload_request(event, config=config, s3_client=s3_client, repo=repo)
