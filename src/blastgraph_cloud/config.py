"""Typed runtime configuration for BlastGraph Cloud handlers and CLI."""

from __future__ import annotations

import os
from dataclasses import dataclass
from enum import StrEnum

PINNED_CORE_VERSION = "1.0.0"
PINNED_CORE_WHEEL_SHA256 = "fa2ea3bdb7e01d0c7e19cb9b150ae1dbcee0110ad94e37bebb3c97c4d94734ae"


class OperatingMode(StrEnum):
    """Explicit execution mode separating Mode 1 (Complete Offline) from Mode 2 (AWS Connected)."""

    OFFLINE = "OFFLINE"
    AWS_CONNECTED = "AWS_CONNECTED"


def parse_operating_mode(
    raw: str | OperatingMode | None,
    *,
    default: OperatingMode = OperatingMode.OFFLINE,
) -> OperatingMode:
    """Parse an explicit operating mode without implicit fallback between modes."""
    if raw is None or (isinstance(raw, str) and not raw.strip()):
        return default
    if isinstance(raw, OperatingMode):
        return raw
    normalized = str(raw).strip().upper()
    try:
        return OperatingMode(normalized)
    except ValueError as exc:
        raise ValueError(
            f"Unsupported operating mode '{raw}'. Expected 'OFFLINE' or 'AWS_CONNECTED'."
        ) from exc


@dataclass(frozen=True)
class CloudConfig:
    """Immutable configuration loaded from explicit CLI flags or environment variables."""

    bucket_name: str
    table_name: str
    topic_arn: str
    region: str = "ap-south-1"
    mode: OperatingMode = OperatingMode.OFFLINE
    local_data_dir: str = ".blastgraph-cloud"
    max_input_bytes: int = 5 * 1024 * 1024  # 5 MiB
    max_json_depth: int = 64
    max_resource_changes: int = 2000
    monthly_quota_limit: int = 100
    presigned_post_ttl_seconds: int = 300
    retention_days: int = 7
    lease_seconds: int = 45
    authorizer_function_name: str = ""
    expected_core_version: str = PINNED_CORE_VERSION


def load_config_from_env(*, default_mode: OperatingMode = OperatingMode.OFFLINE) -> CloudConfig:
    """Load CloudConfig strictly from environment variables (never hardcoding credentials)."""
    mode = parse_operating_mode(os.environ.get("BLASTGRAPH_CLOUD_MODE"), default=default_mode)
    return CloudConfig(
        bucket_name=os.environ.get("BUCKET_NAME", ""),
        table_name=os.environ.get("TABLE_NAME", ""),
        topic_arn=os.environ.get("TOPIC_ARN", ""),
        region=os.environ.get("AWS_REGION", os.environ.get("AWS_DEFAULT_REGION", "ap-south-1")),
        mode=mode,
        local_data_dir=os.environ.get("BLASTGRAPH_CLOUD_LOCAL_DIR", ".blastgraph-cloud"),
        max_input_bytes=int(os.environ.get("MAX_INPUT_BYTES", str(5 * 1024 * 1024))),
        max_json_depth=int(os.environ.get("MAX_JSON_DEPTH", "64")),
        max_resource_changes=int(os.environ.get("MAX_RESOURCE_CHANGES", "2000")),
        monthly_quota_limit=int(os.environ.get("MONTHLY_QUOTA_LIMIT", "100")),
        presigned_post_ttl_seconds=int(os.environ.get("PRESIGNED_POST_TTL_SECONDS", "300")),
        retention_days=int(os.environ.get("RETENTION_DAYS", "7")),
        lease_seconds=int(os.environ.get("LEASE_SECONDS", "45")),
        authorizer_function_name=os.environ.get("AUTHORIZER_FUNCTION_NAME", ""),
    )
