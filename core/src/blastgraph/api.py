"""Unified in-memory public API consumed identically by CLI, Pyodide, and BlastGraph Cloud."""

from __future__ import annotations

import time
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any

from blastgraph.compiler.compiler import compile_parsed_plan
from blastgraph.compiler.parser import parse_and_validate_plan_bytes
from blastgraph.detection.coverage import evaluate_detection_coverage
from blastgraph.evidence.reporter import build_analysis_bundle, sha256_hex
from blastgraph.graph.builder import build_attack_graph
from blastgraph.iam.evaluator import analyze_iam_governance
from blastgraph.models import AnalysisConfig, AnalysisMode
from blastgraph.remediation.solver import solve_and_simulate_remediation
from blastgraph.vpc.reachability import build_vpc_topology


def _coerce_config(config: AnalysisConfig | dict[str, Any] | None) -> AnalysisConfig:
    if config is None:
        return AnalysisConfig()
    if isinstance(config, AnalysisConfig):
        return config
    if isinstance(config, dict):
        mode_val = config.get("mode", AnalysisMode.OFFLINE.value)
        mode = AnalysisMode(mode_val) if not isinstance(mode_val, AnalysisMode) else mode_val
        scp_raw = config.get("scp_policies", ())
        return AnalysisConfig(
            mode=mode,
            max_input_bytes=int(config.get("max_input_bytes", 5 * 1024 * 1024)),
            max_json_depth=int(config.get("max_json_depth", 64)),
            max_resource_changes=int(config.get("max_resource_changes", 2000)),
            max_graph_nodes=int(config.get("max_graph_nodes", 2000)),
            max_graph_edges=int(config.get("max_graph_edges", 10000)),
            max_paths=int(config.get("max_paths", 200)),
            max_hops=int(config.get("max_hops", 8)),
            exact_solver_max_controls=int(config.get("exact_solver_max_controls", 16)),
            exact_solver_max_paths=int(config.get("exact_solver_max_paths", 64)),
            exact_solver_max_steps=int(config.get("exact_solver_max_steps", 50000)),
            telemetry_fixture=config.get("telemetry_fixture"),
            scp_policies=tuple(scp_raw) if isinstance(scp_raw, (list, tuple)) else (),
        )
    raise TypeError("config must be AnalysisConfig, dict, or None.")


def preflight_plan_bytes(
    raw_bytes: bytes,
    config: AnalysisConfig | dict[str, Any] | None = None,
    progress_callback: Callable[[dict[str, Any]], None] | None = None,
) -> dict[str, Any]:
    """Validate, redact, and summarize sensitive/unknown fields before full graph analysis."""
    cfg = _coerce_config(config)

    def _emit(
        stage_id: str,
        order: int,
        label: str,
        status: str,
        *,
        started_at: str | None = None,
        finished_at: str | None = None,
        duration_ms: float | None = None,
        summary: str | None = None,
        metrics: dict[str, Any] | None = None,
    ) -> None:
        if progress_callback is None:
            return
        payload: dict[str, Any] = {
            "stageId": stage_id,
            "order": order,
            "label": label,
            "status": status,
        }
        if started_at is not None:
            payload["startedAtIso"] = started_at
        if finished_at is not None:
            payload["finishedAtIso"] = finished_at
        if duration_ms is not None:
            payload["durationMs"] = duration_ms
        if summary is not None:
            payload["summary"] = summary
        if metrics is not None:
            payload["metrics"] = metrics
        progress_callback(payload)

    t0_iso = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    t0 = time.perf_counter_ns()
    _emit(
        "input_validation",
        2,
        "Input Validation",
        "RUNNING",
        started_at=t0_iso,
        summary=f"Checking UTF-8, size bounds ({len(raw_bytes)} bytes), depth, and Terraform schema.",
    )
    parsed = parse_and_validate_plan_bytes(raw_bytes, config=cfg)
    val_ms = round((time.perf_counter_ns() - t0) / 1_000_000.0, 3)
    _emit(
        "input_validation",
        2,
        "Input Validation",
        "COMPLETED",
        started_at=t0_iso,
        finished_at=datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        duration_ms=val_ms,
        summary=f"Validated Terraform format v{parsed.format_version} (tf v{parsed.terraform_version}).",
        metrics={
            "size_bytes": len(raw_bytes),
            "resource_changes": parsed.resource_changes_count,
        },
    )

    t1_iso = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    t1 = time.perf_counter_ns()
    _emit(
        "sensitive_redaction",
        3,
        "Sensitive Redaction & Normalization",
        "RUNNING",
        started_at=t1_iso,
        summary="Redacting flagged secrets and compiling normalized resource IR with RFC 6901 pointers.",
    )
    compiled = compile_parsed_plan(parsed, config=cfg)
    comp_ms = round((time.perf_counter_ns() - t1) / 1_000_000.0, 3)
    _emit(
        "sensitive_redaction",
        3,
        "Sensitive Redaction & Normalization",
        "COMPLETED",
        started_at=t1_iso,
        finished_at=datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        duration_ms=comp_ms,
        summary=(
            f"Compiled {compiled.resource_changes_count} resource change(s); "
            f"redacted {len(compiled.redacted_paths)} sensitive field(s), "
            f"preserved {len(compiled.unknown_paths)} after_unknown field(s)."
        ),
        metrics={
            "assets": len(compiled.assets),
            "identities": len(compiled.identities),
            "network_nodes": len(compiled.network_nodes),
            "redacted": len(compiled.redacted_paths),
            "unknown": len(compiled.unknown_paths),
        },
    )
    return {
        "valid": True,
        "format_version": compiled.format_version,
        "terraform_version": compiled.terraform_version,
        "input_sha256": sha256_hex(bytes(raw_bytes)),
        "size_bytes": len(raw_bytes),
        "resource_changes_count": compiled.resource_changes_count,
        "assets_count": len(compiled.assets),
        "identities_count": len(compiled.identities),
        "network_nodes_count": len(compiled.network_nodes),
        "redacted_count": len(compiled.redacted_paths),
        "unknown_count": len(compiled.unknown_paths),
        "redacted_paths": list(compiled.redacted_paths),
        "unknown_paths": list(compiled.unknown_paths),
        "secret_detection_notice": (
            "Sensitive markers and common secret keys are redacted, but automated secret detection "
            "is non-exhaustive. Review plan contents before sharing or uploading."
        ),
    }


def _run_pipeline(
    raw_bytes: bytes,
    cfg: AnalysisConfig,
    selected_control_ids: list[str] | tuple[str, ...] | None = None,
    progress_callback: Callable[[dict[str, Any]], None] | None = None,
) -> dict[str, Any]:
    def _emit(
        stage_id: str,
        order: int,
        label: str,
        status: str,
        *,
        started_at: str | None = None,
        finished_at: str | None = None,
        duration_ms: float | None = None,
        summary: str | None = None,
        metrics: dict[str, Any] | None = None,
    ) -> None:
        if progress_callback is None:
            return
        payload: dict[str, Any] = {
            "stageId": stage_id,
            "order": order,
            "label": label,
            "status": status,
        }
        if started_at is not None:
            payload["startedAtIso"] = started_at
        if finished_at is not None:
            payload["finishedAtIso"] = finished_at
        if duration_ms is not None:
            payload["durationMs"] = duration_ms
        if summary is not None:
            payload["summary"] = summary
        if metrics is not None:
            payload["metrics"] = metrics
        progress_callback(payload)

    def _ts() -> str:
        return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")

    # Measure each of the 7 engines via perf_counter_ns() outside deterministic report body
    s0 = _ts()
    t0 = time.perf_counter_ns()
    _emit(
        "input_validation",
        2,
        "Input Validation",
        "RUNNING",
        started_at=s0,
        summary=f"Validating {len(raw_bytes)} bytes, JSON depth <= {cfg.max_json_depth}, duplicate keys.",
    )
    parsed = parse_and_validate_plan_bytes(raw_bytes, config=cfg)
    parse_ms = round((time.perf_counter_ns() - t0) / 1_000_000.0, 3)
    _emit(
        "input_validation",
        2,
        "Input Validation",
        "COMPLETED",
        started_at=s0,
        finished_at=_ts(),
        duration_ms=parse_ms,
        summary=f"Validated Terraform format v{parsed.format_version} (tf v{parsed.terraform_version}).",
        metrics={
            "size_bytes": len(raw_bytes),
            "resource_changes": parsed.resource_changes_count,
        },
    )

    s_comp = _ts()
    t_comp = time.perf_counter_ns()
    _emit(
        "terraform_normalization",
        3,
        "Sensitive Redaction & Normalization",
        "RUNNING",
        started_at=s_comp,
        summary="Redacting sensitive fields and normalizing Terraform changes with RFC 6901 pointers.",
    )
    compiled = compile_parsed_plan(parsed, config=cfg)
    compiler_ms = round((time.perf_counter_ns() - t0) / 1_000_000.0, 3)
    norm_ms = round((time.perf_counter_ns() - t_comp) / 1_000_000.0, 3)
    _emit(
        "terraform_normalization",
        3,
        "Sensitive Redaction & Normalization",
        "COMPLETED",
        started_at=s_comp,
        finished_at=_ts(),
        duration_ms=norm_ms,
        summary=(
            f"Normalized {compiled.resource_changes_count} change(s); "
            f"{len(compiled.redacted_paths)} redacted, {len(compiled.unknown_paths)} after_unknown."
        ),
        metrics={
            "assets": len(compiled.assets),
            "identities": len(compiled.identities),
            "network_nodes": len(compiled.network_nodes),
            "redacted": len(compiled.redacted_paths),
            "unknown": len(compiled.unknown_paths),
        },
    )

    s1 = _ts()
    t1 = time.perf_counter_ns()
    _emit(
        "iam_analysis",
        4,
        "IAM Policy & Governance Evaluation",
        "RUNNING",
        started_at=s1,
        summary=f"Evaluating {len(compiled.identities)} identity/policy object(s).",
    )
    iam_gov = analyze_iam_governance(compiled)
    iam_ms = round((time.perf_counter_ns() - t1) / 1_000_000.0, 3)
    iam_status = "COMPLETED" if compiled.identities else "NOT_APPLICABLE"
    _emit(
        "iam_analysis",
        4,
        "IAM Policy & Governance Evaluation",
        iam_status,
        started_at=s1,
        finished_at=_ts(),
        duration_ms=iam_ms,
        summary=(
            f"Evaluated {len(compiled.identities)} IAM identit(ies); "
            f"{len(iam_gov.hygiene_findings)} hygiene finding(s)."
            if compiled.identities
            else "Plan contains 0 IAM identities/policies; marked NOT_APPLICABLE."
        ),
        metrics={
            "identities": len(compiled.identities),
            "iam_hygiene_findings": len(iam_gov.hygiene_findings),
        },
    )

    s2 = _ts()
    t2 = time.perf_counter_ns()
    _emit(
        "vpc_reachability",
        5,
        "VPC & Network Reachability Analysis",
        "RUNNING",
        started_at=s2,
        summary=f"Solving routes, security groups, and NACLs across {len(compiled.network_nodes)} network node(s).",
    )
    topo = build_vpc_topology(compiled)
    vpc_ms = round((time.perf_counter_ns() - t2) / 1_000_000.0, 3)
    vpc_status = "COMPLETED" if compiled.network_nodes else "NOT_APPLICABLE"
    _emit(
        "vpc_reachability",
        5,
        "VPC & Network Reachability Analysis",
        vpc_status,
        started_at=s2,
        finished_at=_ts(),
        duration_ms=vpc_ms,
        summary=(
            f"Indexed {len(topo.vpc_cidrs)} VPC(s), {len(topo.subnet_cidrs)} subnet(s), "
            f"{len(topo.sg_rules)} security group rule set(s)."
            if compiled.network_nodes
            else "Plan contains 0 VPC/network resources; marked NOT_APPLICABLE."
        ),
        metrics={
            "vpcs": len(topo.vpc_cidrs),
            "subnets": len(topo.subnet_cidrs),
            "sg_sets": len(topo.sg_rules),
        },
    )

    s3 = _ts()
    t3 = time.perf_counter_ns()
    _emit(
        "attack_graph",
        6,
        "Attack Graph & Risk Path Compilation",
        "RUNNING",
        started_at=s3,
        summary="Compiling multi-hop attack paths and separating Confirmed vs Potential vs Indeterminate.",
    )
    graph = build_attack_graph(compiled, config=cfg, topology=topo)
    graph_ms = round((time.perf_counter_ns() - t3) / 1_000_000.0, 3)
    _emit(
        "attack_graph",
        6,
        "Attack Graph & Risk Path Compilation",
        "COMPLETED",
        started_at=s3,
        finished_at=_ts(),
        duration_ms=graph_ms,
        summary=f"Built {len(graph.nodes)} nodes, {len(graph.edges)} edges, {len(graph.paths)} attack path(s).",
        metrics={
            "nodes": len(graph.nodes),
            "edges": len(graph.edges),
            "paths": len(graph.paths),
        },
    )

    s4 = _ts()
    t4 = time.perf_counter_ns()
    _emit(
        "remediation_optimization",
        7,
        "Remediation Optimization",
        "RUNNING",
        started_at=s4,
        summary="Running weighted hitting-set solver and simulated re-verification.",
    )
    rem = solve_and_simulate_remediation(
        compiled,
        graph,
        config=cfg,
        selected_control_ids=selected_control_ids,
        topology=topo,
    )
    remediation_ms = round((time.perf_counter_ns() - t4) / 1_000_000.0, 3)
    _emit(
        "remediation_optimization",
        7,
        "Remediation Optimization",
        "COMPLETED" if rem.plan.candidates else "NOT_APPLICABLE",
        started_at=s4,
        finished_at=_ts(),
        duration_ms=remediation_ms,
        summary=(
            f"Solver {rem.plan.status.value}: {len(rem.plan.selected_control_ids)} control(s) selected, "
            f"{len(rem.plan.broken_path_ids)} path(s) broken in simulation."
            if rem.plan.candidates
            else "Zero confirmed/potential attack paths require remediation."
        ),
        metrics={
            "solver_status": rem.plan.status.value,
            "candidates": len(rem.plan.candidates),
            "broken_paths": len(rem.plan.broken_path_ids),
        },
    )

    s5 = _ts()
    t5 = time.perf_counter_ns()
    _emit(
        "detection_coverage",
        8,
        "Detection Telemetry Coverage",
        "RUNNING",
        started_at=s5,
        summary="Checking edges against synthetic CloudTrail, Flow Log, and detection rules.",
    )
    det = evaluate_detection_coverage(graph, config=cfg)
    detection_ms = round((time.perf_counter_ns() - t5) / 1_000_000.0, 3)
    det_stage_status = "COMPLETED" if det.evaluated else "NOT_EVALUATED"
    _emit(
        "detection_coverage",
        8,
        "Detection Telemetry Coverage",
        det_stage_status,
        started_at=s5,
        finished_at=_ts(),
        duration_ms=detection_ms,
        summary=(
            f"Evaluated {len(det.rows)} attack edge(s) against supplied telemetry fixture."
            if det.evaluated
            else "No synthetic telemetry fixture supplied; marked NOT_EVALUATED."
        ),
        metrics={"evaluated": det.evaluated, "rows": len(det.rows)},
    )

    s6 = _ts()
    _emit(
        "evidence_manifest",
        9,
        "Evidence, Service Rules & RFC 8785 Manifest",
        "RUNNING",
        started_at=s6,
        summary="Generating provenance pointers, service-level checks, and canonical SHA-256 digests.",
    )
    bundle = build_analysis_bundle(
        raw_bytes=raw_bytes,
        compiled=compiled,
        iam_gov=iam_gov,
        graph=graph,
        remediation=rem,
        detection=det,
        config=cfg,
        timings_ms={
            "compiler_ms": compiler_ms,
            "iam_ms": iam_ms,
            "vpc_ms": vpc_ms,
            "graph_ms": graph_ms,
            "remediation_ms": remediation_ms,
            "detection_ms": detection_ms,
        },
    )
    bundle["timings_ms"] = bundle["runtime_diagnostics"]["engine_timings_ms"]
    _emit(
        "evidence_manifest",
        9,
        "Evidence, Service Rules & RFC 8785 Manifest",
        "COMPLETED",
        started_at=s6,
        finished_at=_ts(),
        duration_ms=float(bundle["timings_ms"].get("evidence_ms", 0.0)),
        summary=(
            f"Generated {bundle['summary']['total_findings']} finding(s); "
            f"report_sha256 {bundle['manifest']['report_sha256'][:12]}..."
        ),
        metrics={
            "total_findings": bundle["summary"]["total_findings"],
            "confirmed_paths": bundle["summary"]["confirmed_path_count"],
            "indeterminate_paths": bundle["summary"]["indeterminate_path_count"],
            "total_ms": bundle["timings_ms"].get("total_ms", 0.0),
        },
    )
    return bundle


def analyze_plan_bytes(
    raw_bytes: bytes,
    config: AnalysisConfig | dict[str, Any] | None = None,
    progress_callback: Callable[[dict[str, Any]], None] | None = None,
) -> dict[str, Any]:
    """Run all 7 BlastGraph engines in memory and return deterministic report/manifest/summary."""
    cfg = _coerce_config(config)
    return _run_pipeline(
        raw_bytes,
        cfg,
        selected_control_ids=None,
        progress_callback=progress_callback,
    )


def simulate_remediation_bytes(
    raw_bytes: bytes,
    selected_control_ids: list[str] | tuple[str, ...],
    config: AnalysisConfig | dict[str, Any] | None = None,
    progress_callback: Callable[[dict[str, Any]], None] | None = None,
) -> dict[str, Any]:
    """Simulate user-selected Engine 5 controls in SIMULATED mode and verify broken/residual paths."""
    base_cfg = _coerce_config(config)
    sim_cfg = AnalysisConfig(
        mode=AnalysisMode.SIMULATED,
        max_input_bytes=base_cfg.max_input_bytes,
        max_json_depth=base_cfg.max_json_depth,
        max_resource_changes=base_cfg.max_resource_changes,
        max_graph_nodes=base_cfg.max_graph_nodes,
        max_graph_edges=base_cfg.max_graph_edges,
        max_paths=base_cfg.max_paths,
        max_hops=base_cfg.max_hops,
        exact_solver_max_controls=base_cfg.exact_solver_max_controls,
        exact_solver_max_paths=base_cfg.exact_solver_max_paths,
        exact_solver_max_steps=base_cfg.exact_solver_max_steps,
        telemetry_fixture=base_cfg.telemetry_fixture,
        scp_policies=base_cfg.scp_policies,
    )
    return _run_pipeline(
        raw_bytes,
        sim_cfg,
        selected_control_ids=list(selected_control_ids),
        progress_callback=progress_callback,
    )
