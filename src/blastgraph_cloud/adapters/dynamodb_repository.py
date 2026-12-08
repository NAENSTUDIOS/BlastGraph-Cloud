"""DynamoDB conditional state, lease, monthly quota, and notification guard adapter."""

from __future__ import annotations

from typing import Any

from botocore.exceptions import ClientError

from blastgraph_cloud.processing.idempotency import (
    upload_job_pk,
    upload_lookup_pk,
    version_record_pk,
)
from blastgraph_cloud.processing.state_machine import (
    LeaseAcquireOutcome,
    NotificationStatus,
    ProcessingState,
    QuotaConsumeOutcome,
)


def _is_conditional_failed(exc: ClientError) -> bool:
    code = exc.response.get("Error", {}).get("Code", "")
    return code == "ConditionalCheckFailedException"


class DynamoDbStateRepository:
    """Conditional DynamoDB state repository using single-table PK + TTL."""

    def __init__(self, dynamodb_resource: Any, table_name: str) -> None:
        self._table = dynamodb_resource.Table(table_name)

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
        pk = version_record_pk(idempotency_key)
        lease_expires = now_epoch + lease_seconds
        try:
            self._table.update_item(
                Key={"PK": pk},
                UpdateExpression=(
                    "SET record_type = :rt, idempotency_key = :ik, upload_id = :uid, "
                    "s3_key = :sk, version_id = :vid, #st = :processing, "
                    "notification_status = if_not_exists(notification_status, :pending), "
                    "quota_charged = if_not_exists(quota_charged, :false), "
                    "lease_expires_at = :le, updated_at = :now, expires_at = :ttl"
                ),
                ConditionExpression=(
                    "attribute_not_exists(PK) OR (#st = :transient) "
                    "OR (#st = :processing AND lease_expires_at < :now)"
                ),
                ExpressionAttributeNames={"#st": "state"},
                ExpressionAttributeValues={
                    ":rt": "VERSION_JOB",
                    ":ik": idempotency_key,
                    ":uid": upload_id,
                    ":sk": s3_key,
                    ":vid": version_id,
                    ":pending": NotificationStatus.PENDING.value,
                    ":false": False,
                    ":transient": ProcessingState.FAILED_TRANSIENT.value,
                    ":processing": ProcessingState.PROCESSING.value,
                    ":le": lease_expires,
                    ":now": now_epoch,
                    ":ttl": ttl_epoch,
                },
            )
            return LeaseAcquireOutcome.ACQUIRED
        except ClientError as exc:
            if not _is_conditional_failed(exc):
                raise
            existing = self._table.get_item(Key={"PK": pk}, ConsistentRead=True).get("Item")
            if existing:
                st = existing.get("state", "")
                if st in {
                    ProcessingState.COMPLETED.value,
                    ProcessingState.REJECTED.value,
                    ProcessingState.FAILED_PERMANENT.value,
                }:
                    return LeaseAcquireOutcome.ALREADY_TERMINAL
            return LeaseAcquireOutcome.LEASE_ACTIVE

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
        """Atomically charge monthly quota and create a single-use presigned-POST JOB record."""
        job_pk = upload_job_pk(upload_id)
        try:
            self._table.meta.client.transact_write_items(
                TransactItems=[
                    {
                        "Update": {
                            "TableName": self._table.name,
                            "Key": {"PK": {"S": month_pk}},
                            "UpdateExpression": (
                                "SET record_type = :rt, expires_at = if_not_exists(expires_at, :ttl) "
                                "ADD accepted_count :one"
                            ),
                            "ConditionExpression": (
                                "attribute_not_exists(accepted_count) OR accepted_count < :limit"
                            ),
                            "ExpressionAttributeValues": {
                                ":rt": {"S": "MONTHLY_QUOTA"},
                                ":ttl": {"N": str(ttl_epoch)},
                                ":one": {"N": "1"},
                                ":limit": {"N": str(limit)},
                            },
                        }
                    },
                    {
                        "Put": {
                            "TableName": self._table.name,
                            "Item": {
                                "PK": {"S": job_pk},
                                "record_type": {"S": "UPLOAD_JOB"},
                                "upload_id": {"S": upload_id},
                                "s3_key": {"S": s3_key},
                                "content_length": {"N": str(content_length)},
                                "expected_sha256_b64": {"S": expected_sha256_b64},
                                "consumed": {"BOOL": False},
                                "created_at": {"N": str(now_epoch)},
                                "post_expires_at": {"N": str(now_epoch + post_ttl_seconds)},
                                "expires_at": {"N": str(ttl_epoch)},
                            },
                            "ConditionExpression": "attribute_not_exists(PK)",
                        }
                    },
                ]
            )
            return True
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code", "")
            if code == "TransactionCanceledException":
                reasons = exc.response.get("CancellationReasons", [])
                if reasons and reasons[0].get("Code") == "ConditionalCheckFailed":
                    return False
                if len(reasons) > 1 and reasons[1].get("Code") == "ConditionalCheckFailed":
                    return False
            if _is_conditional_failed(exc):
                return False
            raise

    def consume_monthly_quota(self, month_pk: str, limit: int, ttl_epoch: int) -> bool:
        try:
            self._table.update_item(
                Key={"PK": month_pk},
                UpdateExpression=(
                    "SET record_type = :rt, expires_at = if_not_exists(expires_at, :ttl) "
                    "ADD accepted_count :one"
                ),
                ConditionExpression="attribute_not_exists(accepted_count) OR accepted_count < :limit",
                ExpressionAttributeValues={
                    ":rt": "MONTHLY_QUOTA",
                    ":ttl": ttl_epoch,
                    ":one": 1,
                    ":limit": limit,
                },
            )
            return True
        except ClientError as exc:
            if _is_conditional_failed(exc):
                return False
            raise

    def _mark_version_quota_charged(self, idempotency_key: str) -> None:
        pk = version_record_pk(idempotency_key)
        try:
            self._table.update_item(
                Key={"PK": pk},
                UpdateExpression="SET quota_charged = :true",
                ConditionExpression="attribute_exists(PK)",
                ExpressionAttributeValues={":true": True},
            )
        except ClientError as exc:
            if not _is_conditional_failed(exc):
                raise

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
        """Consume reserved JOB slot on first version, or charge extra quota on presigned-POST reuse."""
        ver_item = self._table.get_item(
            Key={"PK": version_record_pk(idempotency_key)}, ConsistentRead=True
        ).get("Item")
        if ver_item and ver_item.get("quota_charged") is True:
            return QuotaConsumeOutcome.ALREADY_CHARGED

        job_pk = upload_job_pk(upload_id)
        try:
            self._table.update_item(
                Key={"PK": job_pk},
                UpdateExpression=(
                    "SET consumed = :true, first_version_id = :vid, "
                    "consumed_at = :now, expires_at = :ttl"
                ),
                ConditionExpression="attribute_exists(PK) AND consumed = :false",
                ExpressionAttributeValues={
                    ":true": True,
                    ":false": False,
                    ":vid": version_id,
                    ":now": now_epoch,
                    ":ttl": ttl_epoch,
                },
            )
            self._mark_version_quota_charged(idempotency_key)
            return QuotaConsumeOutcome.RESERVED_CONSUMED
        except ClientError as exc:
            if not _is_conditional_failed(exc):
                raise

        job_item = self._table.get_item(Key={"PK": job_pk}, ConsistentRead=True).get("Item")
        if job_item is not None:
            if job_item.get("first_version_id") == version_id:
                self._mark_version_quota_charged(idempotency_key)
                return QuotaConsumeOutcome.ALREADY_CHARGED
            if not self.consume_monthly_quota(month_pk, limit, ttl_epoch):
                return QuotaConsumeOutcome.REUSE_QUOTA_EXCEEDED
            self._mark_version_quota_charged(idempotency_key)
            return QuotaConsumeOutcome.REUSE_CHARGED

        if not self.consume_monthly_quota(month_pk, limit, ttl_epoch):
            return QuotaConsumeOutcome.QUOTA_EXCEEDED
        self._mark_version_quota_charged(idempotency_key)
        return QuotaConsumeOutcome.DIRECT_CHARGED

    def _update_upload_pointer(
        self,
        upload_id: str,
        state: ProcessingState,
        event_time_ms: int,
        ttl_epoch: int,
        extra: dict[str, Any],
    ) -> None:
        pk = upload_lookup_pk(upload_id)
        item = {
            "PK": pk,
            "record_type": "UPLOAD_LOOKUP",
            "upload_id": upload_id,
            "state": state.value,
            "last_event_time_ms": event_time_ms,
            "expires_at": ttl_epoch,
            **extra,
        }
        try:
            self._table.put_item(
                Item=item,
                ConditionExpression="attribute_not_exists(PK) OR last_event_time_ms <= :evt",
                ExpressionAttributeValues={":evt": event_time_ms},
            )
        except ClientError as exc:
            if not _is_conditional_failed(exc):
                raise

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
        pk = version_record_pk(idempotency_key)
        notif_state = (
            NotificationStatus.PENDING.value
            if notification_needed
            else NotificationStatus.NOT_NEEDED.value
        )
        # Keep stored summary strictly compact & safe (<400 KB DDB limit)
        compact_summary = {
            "confirmed_high_critical_count": int(summary.get("confirmed_high_critical_count", 0)),
            "confirmed_attack_path_count": int(summary.get("confirmed_attack_path_count", 0)),
            "total_findings": int(summary.get("total_findings", 0)),
            "remediation_status": str(summary.get("remediation_status", "")),
            "input_sha256": str(summary.get("input_sha256", "")),
            "report_sha256": str(summary.get("report_sha256", "")),
        }
        try:
            self._table.update_item(
                Key={"PK": pk},
                UpdateExpression=(
                    "SET #st = :completed, report_prefix = :rp, summary = :sum, "
                    "notification_status = :ns, expires_at = :ttl"
                ),
                ConditionExpression="#st = :processing",
                ExpressionAttributeNames={"#st": "state"},
                ExpressionAttributeValues={
                    ":completed": ProcessingState.COMPLETED.value,
                    ":processing": ProcessingState.PROCESSING.value,
                    ":rp": report_prefix,
                    ":sum": compact_summary,
                    ":ns": notif_state,
                    ":ttl": ttl_epoch,
                },
            )
        except ClientError as exc:
            if not _is_conditional_failed(exc):
                raise
        self._update_upload_pointer(
            upload_id=upload_id,
            state=ProcessingState.COMPLETED,
            event_time_ms=event_time_ms,
            ttl_epoch=ttl_epoch,
            extra={
                "latest_idempotency_key": idempotency_key,
                "report_prefix": report_prefix,
                "summary": compact_summary,
            },
        )

    def mark_rejected(
        self,
        idempotency_key: str,
        upload_id: str,
        error_code: str,
        safe_reason: str,
        event_time_ms: int,
        ttl_epoch: int,
    ) -> None:
        pk = version_record_pk(idempotency_key)
        try:
            self._table.update_item(
                Key={"PK": pk},
                UpdateExpression=(
                    "SET #st = :rej, error_code = :ec, safe_reason = :sr, "
                    "notification_status = :ns, expires_at = :ttl"
                ),
                ConditionExpression="#st = :processing",
                ExpressionAttributeNames={"#st": "state"},
                ExpressionAttributeValues={
                    ":rej": ProcessingState.REJECTED.value,
                    ":processing": ProcessingState.PROCESSING.value,
                    ":ec": error_code[:64],
                    ":sr": safe_reason[:256],
                    ":ns": NotificationStatus.NOT_NEEDED.value,
                    ":ttl": ttl_epoch,
                },
            )
        except ClientError as exc:
            if not _is_conditional_failed(exc):
                raise
        self._update_upload_pointer(
            upload_id=upload_id,
            state=ProcessingState.REJECTED,
            event_time_ms=event_time_ms,
            ttl_epoch=ttl_epoch,
            extra={
                "latest_idempotency_key": idempotency_key,
                "error_code": error_code[:64],
                "safe_reason": safe_reason[:256],
            },
        )

    def mark_failed_transient(
        self,
        idempotency_key: str,
        upload_id: str,
        error_code: str,
        safe_reason: str,
        ttl_epoch: int,
    ) -> None:
        pk = version_record_pk(idempotency_key)
        try:
            self._table.update_item(
                Key={"PK": pk},
                UpdateExpression="SET #st = :ft, error_code = :ec, safe_reason = :sr, expires_at = :ttl",
                ConditionExpression="#st = :processing",
                ExpressionAttributeNames={"#st": "state"},
                ExpressionAttributeValues={
                    ":ft": ProcessingState.FAILED_TRANSIENT.value,
                    ":processing": ProcessingState.PROCESSING.value,
                    ":ec": error_code[:64],
                    ":sr": safe_reason[:256],
                    ":ttl": ttl_epoch,
                },
            )
        except ClientError as exc:
            if not _is_conditional_failed(exc):
                raise

    def mark_failed_permanent(
        self,
        idempotency_key: str,
        upload_id: str,
        error_code: str,
        safe_reason: str,
        ttl_epoch: int,
    ) -> None:
        pk = version_record_pk(idempotency_key)
        try:
            self._table.update_item(
                Key={"PK": pk},
                UpdateExpression=(
                    "SET #st = :fp, error_code = :ec, safe_reason = :sr, "
                    "notification_status = :ns, expires_at = :ttl"
                ),
                ConditionExpression="#st = :processing",
                ExpressionAttributeNames={"#st": "state"},
                ExpressionAttributeValues={
                    ":fp": ProcessingState.FAILED_PERMANENT.value,
                    ":processing": ProcessingState.PROCESSING.value,
                    ":ec": error_code[:64],
                    ":sr": safe_reason[:256],
                    ":ns": NotificationStatus.NOT_NEEDED.value,
                    ":ttl": ttl_epoch,
                },
            )
        except ClientError as exc:
            if not _is_conditional_failed(exc):
                raise

    def claim_notification_send(self, idempotency_key: str) -> bool:
        pk = version_record_pk(idempotency_key)
        try:
            self._table.update_item(
                Key={"PK": pk},
                UpdateExpression="SET notification_status = :sent",
                ConditionExpression="#st = :completed AND notification_status = :pending",
                ExpressionAttributeNames={"#st": "state"},
                ExpressionAttributeValues={
                    ":sent": NotificationStatus.SENT.value,
                    ":completed": ProcessingState.COMPLETED.value,
                    ":pending": NotificationStatus.PENDING.value,
                },
            )
            return True
        except ClientError as exc:
            if _is_conditional_failed(exc):
                return False
            raise

    def get_upload_status(self, upload_id: str) -> dict[str, Any] | None:
        resp = self._table.get_item(Key={"PK": upload_lookup_pk(upload_id)})
        return resp.get("Item")
