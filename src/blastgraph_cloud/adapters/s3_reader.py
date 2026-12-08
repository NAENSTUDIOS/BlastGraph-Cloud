"""S3 upload reader enforcing HeadObject size verification and exact VersionId reads."""

from __future__ import annotations

from typing import Any

from blastgraph_cloud.security.input_validation import CloudInputError, validate_head_size


class S3PlanReader:
    """Read uploaded Terraform plans safely in memory via exact VersionId."""

    def __init__(self, s3_client: Any) -> None:
        self._s3 = s3_client

    def read_plan_bytes(
        self,
        bucket: str,
        key: str,
        version_id: str | None,
        max_bytes: int,
    ) -> bytes:
        """Check HeadObject size first, then stream exact VersionId bytes with hard ceiling."""
        kwargs: dict[str, Any] = {"Bucket": bucket, "Key": key}
        if version_id:
            kwargs["VersionId"] = version_id

        head = self._s3.head_object(**kwargs)
        validate_head_size(head.get("ContentLength"), max_bytes=max_bytes)

        obj = self._s3.get_object(**kwargs)
        body = obj["Body"]
        try:
            data = body.read(max_bytes + 1)
        finally:
            close_fn = getattr(body, "close", None)
            if callable(close_fn):
                close_fn()

        if len(data) > max_bytes:
            raise CloudInputError(
                "PAYLOAD_TOO_LARGE",
                f"Streamed object exceeds maximum allowed {max_bytes} bytes.",
            )
        if len(data) == 0:
            raise CloudInputError("EMPTY_OR_MISSING_OBJECT", "Uploaded plan object is empty.")
        return bytes(data)
