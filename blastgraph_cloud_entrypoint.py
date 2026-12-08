"""AWS SAM Lambda root entrypoint resolving src/ cleanly inside /var/task."""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

_SRC_DIR = str(Path(__file__).resolve().parent / "src")
if _SRC_DIR not in sys.path:
    sys.path.insert(0, _SRC_DIR)

from blastgraph_cloud.handlers.analyze_upload import lambda_handler as _analyze_handler  # noqa: E402
from blastgraph_cloud.handlers.authorize_upload import lambda_handler as _authorize_handler  # noqa: E402


def analyze_handler(event: dict[str, Any], context: Any) -> dict[str, Any]:
    """AWS Lambda entrypoint for S3 ObjectCreated plan analysis."""
    return _analyze_handler(event, context)


def authorize_handler(event: dict[str, Any], context: Any) -> dict[str, Any]:
    """AWS Lambda entrypoint for IAM-invoked 5-minute presigned S3 POST authorizer."""
    return _authorize_handler(event, context)
