"""Reliable upload state machine, lease contracts, and terminal-state guards."""

from __future__ import annotations

from enum import StrEnum
from typing import Any, Protocol, runtime_checkable


class ProcessingState(StrEnum):
    PROCESSING = "PROCESSING"
    COMPLETED = "COMPLETED"
    REJECTED = "REJECTED"
    FAILED_TRANSIENT = "FAILED_TRANSIENT"
    FAILED_PERMANENT = "FAILED_PERMANENT"

    @property
    def is_terminal(self) -> bool:
        return self in {
            ProcessingState.COMPLETED,
            ProcessingState.REJECTED,
            ProcessingState.FAILED_PERMANENT,
        }


class NotificationStatus(StrEnum):
    PENDING = "PENDING"
    SENT = "SENT"
    NOT_NEEDED = "NOT_NEEDED"


class LeaseAcquireOutcome(StrEnum):
    ACQUIRED = "ACQUIRED"
    ALREADY_TERMINAL = "ALREADY_TERMINAL"
    LEASE_ACTIVE = "LEASE_ACTIVE"


class QuotaConsumeOutcome(StrEnum):
    RESERVED_CONSUMED = "RESERVED_CONSUMED"
    REUSE_CHARGED = "REUSE_CHARGED"
    DIRECT_CHARGED = "DIRECT_CHARGED"
    ALREADY_CHARGED = "ALREADY_CHARGED"
    QUOTA_EXCEEDED = "QUOTA_EXCEEDED"
    REUSE_QUOTA_EXCEEDED = "REUSE_QUOTA_EXCEEDED"


@runtime_checkable
class StateRepository(Protocol):
    """Abstract storage contract implemented by DynamoDbRepository and test doubles."""

    def acquire_lease(
        self,
        idempotency_key: str,
        upload_id: str,
        s3_key: str,
        version_id: str,
        now_epoch: int,
        lease_seconds: int,
        ttl_epoch: int,
    ) -> LeaseAcquireOutcome: ...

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
    ) -> bool: ...

    def consume_monthly_quota(self, month_pk: str, limit: int, ttl_epoch: int) -> bool: ...

    def consume_version_quota(
        self,
        idempotency_key: str,
        upload_id: str,
        version_id: str,
        month_pk: str,
        limit: int,
        now_epoch: int,
        ttl_epoch: int,
    ) -> QuotaConsumeOutcome: ...

    def mark_completed(
        self,
        idempotency_key: str,
        upload_id: str,
        report_prefix: str,
        summary: dict[str, Any],
        notification_needed: bool,
        event_time_ms: int,
        ttl_epoch: int,
    ) -> None: ...

    def mark_rejected(
        self,
        idempotency_key: str,
        upload_id: str,
        error_code: str,
        safe_reason: str,
        event_time_ms: int,
        ttl_epoch: int,
    ) -> None: ...

    def mark_failed_transient(
        self,
        idempotency_key: str,
        upload_id: str,
        error_code: str,
        safe_reason: str,
        ttl_epoch: int,
    ) -> None: ...

    def mark_failed_permanent(
        self,
        idempotency_key: str,
        upload_id: str,
        error_code: str,
        safe_reason: str,
        ttl_epoch: int,
    ) -> None: ...

    def claim_notification_send(self, idempotency_key: str) -> bool: ...

    def get_upload_status(self, upload_id: str) -> dict[str, Any] | None: ...
