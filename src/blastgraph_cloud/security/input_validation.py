"""HeadObject size checks and strict preflight validation delegating to pinned blastgraph-core."""

from __future__ import annotations

from typing import Any

from blastgraph.api import preflight_plan_bytes
from blastgraph.models import AnalysisConfig, BlastGraphValidationError

from blastgraph_cloud.config import CloudConfig


class CloudInputError(Exception):
    """Safe, secret-free validation error never echoing raw input plan payloads."""

    def __init__(self, error_code: str, safe_message: str) -> None:
        self.error_code = error_code
        self.safe_message = safe_message
        super().__init__(f"[{error_code}] {safe_message}")


def validate_head_size(content_length: int | None, max_bytes: int) -> int:
    """Verify object ContentLength via HeadObject before streaming bytes into memory."""
    if content_length is None or content_length <= 0:
        raise CloudInputError(
            "EMPTY_OR_MISSING_OBJECT", "Uploaded object is empty or missing size metadata."
        )
    if content_length > max_bytes:
        raise CloudInputError(
            "PAYLOAD_TOO_LARGE",
            f"Uploaded object size ({content_length} bytes) exceeds max limit of {max_bytes} bytes.",
        )
    return int(content_length)


def validate_plan_bytes(raw_bytes: bytes, config: CloudConfig) -> dict[str, Any]:
    """Validate uploaded bytes strictly using pinned blastgraph-core preflight."""
    if len(raw_bytes) > config.max_input_bytes:
        raise CloudInputError(
            "PAYLOAD_TOO_LARGE",
            f"Payload size ({len(raw_bytes)} bytes) exceeds max limit of {config.max_input_bytes} bytes.",
        )
    core_cfg = AnalysisConfig(
        max_input_bytes=config.max_input_bytes,
        max_json_depth=config.max_json_depth,
        max_resource_changes=config.max_resource_changes,
    )
    try:
        return preflight_plan_bytes(raw_bytes, core_cfg)
    except BlastGraphValidationError as exc:
        raise CloudInputError(exc.error_code.value, exc.message) from exc
