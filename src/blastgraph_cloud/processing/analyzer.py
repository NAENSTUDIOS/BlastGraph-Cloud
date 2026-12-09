"""Thin in-memory invocation of pinned blastgraph-core (zero duplicated security logic)."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

import blastgraph
from blastgraph.api import analyze_plan_bytes, simulate_remediation_bytes
from blastgraph.models import AnalysisConfig, AnalysisMode, BlastGraphValidationError

from blastgraph_cloud.config import CloudConfig
from blastgraph_cloud.security.input_validation import CloudInputError


def analyze_with_pinned_core(
    raw_bytes: bytes,
    config: CloudConfig,
    *,
    telemetry_fixture: dict[str, Any] | None = None,
    progress_callback: Callable[[dict[str, Any]], None] | None = None,
) -> dict[str, Any]:
    """Run pinned blastgraph-core analyzer purely in memory."""
    if blastgraph.CORE_VERSION != config.expected_core_version:
        raise RuntimeError(
            f"Pinned core mismatch: expected {config.expected_core_version}, got {blastgraph.CORE_VERSION}."
        )

    core_cfg = AnalysisConfig(
        mode=AnalysisMode.OFFLINE,
        max_input_bytes=config.max_input_bytes,
        max_json_depth=config.max_json_depth,
        max_resource_changes=config.max_resource_changes,
        telemetry_fixture=telemetry_fixture,
    )
    try:
        return analyze_plan_bytes(raw_bytes, core_cfg, progress_callback=progress_callback)
    except BlastGraphValidationError as exc:
        raise CloudInputError(exc.error_code.value, exc.message) from exc


def simulate_with_pinned_core(
    raw_bytes: bytes,
    selected_control_ids: list[str],
    config: CloudConfig,
    *,
    telemetry_fixture: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Simulate user-selected Engine 5 controls in memory via pinned blastgraph-core."""
    if blastgraph.CORE_VERSION != config.expected_core_version:
        raise RuntimeError(
            f"Pinned core mismatch: expected {config.expected_core_version}, got {blastgraph.CORE_VERSION}."
        )

    core_cfg = AnalysisConfig(
        mode=AnalysisMode.SIMULATED,
        max_input_bytes=config.max_input_bytes,
        max_json_depth=config.max_json_depth,
        max_resource_changes=config.max_resource_changes,
        telemetry_fixture=telemetry_fixture,
    )
    try:
        return simulate_remediation_bytes(raw_bytes, selected_control_ids, core_cfg)
    except BlastGraphValidationError as exc:
        raise CloudInputError(exc.error_code.value, exc.message) from exc
