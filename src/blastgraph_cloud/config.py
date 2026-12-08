"""Typed runtime configuration for BlastGraph Cloud handlers and CLI."""

from __future__ import annotations

import os
from dataclasses import dataclass

PINNED_CORE_VERSION = "1.0.0"
PINNED_CORE_WHEEL_SHA256 = "def00b29b2948c6b12053d1a8112f9c187611f2d976bc6bf40b13389f8f6a3d5"


@dataclass(frozen=True)
class CloudConfig:
    """Immutable configuration loaded from environment variables."""

    bucket_name: str
    table_name: str
    topic_arn: str
    region: str = "ap-south-1"
    max_input_bytes: int = 5 * 1024 * 1024  # 5 MiB
    max_json_depth: int = 64
    max_resource_changes: int = 2000
    monthly_quota_limit: int = 100
    presigned_post_ttl_seconds: int = 300
    retention_days: int = 7
    lease_seconds: int = 45
    authorizer_function_name: str = ""
    expected_core_version: str = PINNED_CORE_VERSION


def load_config_from_env() -> CloudConfig:
    """Load CloudConfig strictly from environment variables (never hardcoding credentials)."""
    return CloudConfig(
        bucket_name=os.environ.get("BUCKET_NAME", ""),
        table_name=os.environ.get("TABLE_NAME", ""),
        topic_arn=os.environ.get("TOPIC_ARN", ""),
        region=os.environ.get("AWS_REGION", os.environ.get("AWS_DEFAULT_REGION", "ap-south-1")),
        max_input_bytes=int(os.environ.get("MAX_INPUT_BYTES", str(5 * 1024 * 1024))),
        max_json_depth=int(os.environ.get("MAX_JSON_DEPTH", "64")),
        max_resource_changes=int(os.environ.get("MAX_RESOURCE_CHANGES", "2000")),
        monthly_quota_limit=int(os.environ.get("MONTHLY_QUOTA_LIMIT", "100")),
        presigned_post_ttl_seconds=int(os.environ.get("PRESIGNED_POST_TTL_SECONDS", "300")),
        retention_days=int(os.environ.get("RETENTION_DAYS", "7")),
        lease_seconds=int(os.environ.get("LEASE_SECONDS", "45")),
        authorizer_function_name=os.environ.get("AUTHORIZER_FUNCTION_NAME", ""),
    )
