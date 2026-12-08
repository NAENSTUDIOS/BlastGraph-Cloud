"""Deterministic idempotency keys and DynamoDB PK helpers."""

from __future__ import annotations

import hashlib
from datetime import UTC, datetime


def compute_idempotency_key(bucket: str, key: str, version_id: str) -> str:
    """Compute SHA-256 idempotency key over bucket, object key, and S3 VersionId."""
    raw = f"{bucket}/{key}#{version_id}".encode()
    return hashlib.sha256(raw).hexdigest()


def version_record_pk(idempotency_key: str) -> str:
    """Primary key for version-scoped lease and terminal state."""
    return f"VER#{idempotency_key}"


def upload_lookup_pk(upload_id: str) -> str:
    """Primary key for CLI status/report lookup by upload UUID."""
    return f"UPLOAD#{upload_id}"


def upload_job_pk(upload_id: str) -> str:
    """Primary key for presigned-POST upload reservation & reuse tracking."""
    return f"JOB#{upload_id}"


def current_month_quota_pk(now_utc: datetime | None = None) -> str:
    """Primary key for monthly accepted-upload quota counter."""
    dt = now_utc or datetime.now(UTC)
    return f"QUOTA#{dt.strftime('%Y-%m')}"
