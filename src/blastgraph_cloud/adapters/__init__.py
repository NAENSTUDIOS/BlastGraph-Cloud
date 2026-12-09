"""Storage, execution, and notification adapters (lazy-loaded to protect offline mode)."""

from __future__ import annotations

import importlib
from typing import Any

_AWS_ADAPTER_MODULES: dict[str, tuple[str, str]] = {
    "DynamoDbStateRepository": (
        "blastgraph_cloud.adapters.dynamodb_repository",
        "DynamoDbStateRepository",
    ),
    "S3PlanReader": ("blastgraph_cloud.adapters.s3_reader", "S3PlanReader"),
    "S3ReportStore": ("blastgraph_cloud.adapters.s3_report_store", "S3ReportStore"),
    "SnsAlertNotifier": ("blastgraph_cloud.adapters.sns_notifier", "SnsAlertNotifier"),
}

__all__ = list(_AWS_ADAPTER_MODULES.keys())


def __getattr__(name: str) -> Any:
    target = _AWS_ADAPTER_MODULES.get(name)
    if target is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    mod_name, attr_name = target
    return getattr(importlib.import_module(mod_name), attr_name)
