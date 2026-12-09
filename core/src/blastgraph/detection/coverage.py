"""Synthetic CloudTrail, Flow Log, and detection rule coverage evaluation."""

from __future__ import annotations

import fnmatch
from dataclasses import dataclass
from typing import Any

from blastgraph.graph.builder import AttackGraph
from blastgraph.models import (
    AnalysisConfig,
    DetectionMatrixRow,
    DetectionStatus,
    Diagnostic,
    EngineExecutionStatus,
    Relationship,
    is_unknown_value,
)

REQUIRED_CLOUDTRAIL_FIELDS: frozenset[str] = frozenset(
    {"userIdentity", "sourceIPAddress", "requestParameters", "eventTime"}
)


@dataclass(frozen=True)
class DetectionReport:
    """Detection matrix and diagnostics emitted by Engine 6."""

    evaluated: bool
    rows: tuple[DetectionMatrixRow, ...]
    diagnostics: tuple[Diagnostic, ...]
    status: EngineExecutionStatus = EngineExecutionStatus.NOT_EVALUATED
    status_reason: str = ""


def _action_matches(pattern: str, target_action: str) -> bool:
    return fnmatch.fnmatchcase(target_action.lower(), pattern.lower())


def _evaluate_edge_against_fixture(
    rel: Relationship,
    fixture: dict[str, Any],
) -> DetectionMatrixRow:
    if is_unknown_value(fixture):
        return DetectionMatrixRow(
            edge_id=rel.id,
            relation_type=rel.relation_type,
            action_or_protocol=rel.action or f"{rel.protocol}/{rel.port}",
            management_event_status=DetectionStatus.INDETERMINATE,
            data_event_status=DetectionStatus.INDETERMINATE,
            required_fields_status=DetectionStatus.INDETERMINATE,
            rule_status=DetectionStatus.INDETERMINATE,
            overall_status=DetectionStatus.INDETERMINATE,
            notes="Telemetry fixture contains unknown attributes.",
        )

    trails = fixture.get("cloudtrail_trails", [])
    flow_logs = fixture.get("vpc_flow_logs", [])
    logged_fields = set(str(f) for f in fixture.get("required_fields_logged", []))
    rules = fixture.get("detection_rules", [])

    if not isinstance(trails, list) or not isinstance(rules, list):
        return DetectionMatrixRow(
            edge_id=rel.id,
            relation_type=rel.relation_type,
            action_or_protocol=rel.action or f"{rel.protocol}/{rel.port}",
            management_event_status=DetectionStatus.INDETERMINATE,
            data_event_status=DetectionStatus.INDETERMINATE,
            required_fields_status=DetectionStatus.INDETERMINATE,
            rule_status=DetectionStatus.INDETERMINATE,
            overall_status=DetectionStatus.INDETERMINATE,
            notes="Malformed synthetic telemetry fixture lists.",
        )

    mgmt_enabled = any(isinstance(t, dict) and t.get("management_events") is True for t in trails)
    mgmt_reads_logged = any(
        isinstance(t, dict)
        and t.get("management_events") is True
        and str(t.get("read_write_type", "All")).lower() in {"all", "readonly", "read_only"}
        for t in trails
    )
    s3_data_enabled = any(
        isinstance(t, dict)
        and t.get("data_events_s3") is True
        and str(t.get("read_write_type", "All")).lower() in {"all", "readonly", "read_only"}
        for t in trails
    )
    dynamo_data_enabled = any(
        isinstance(t, dict)
        and t.get("data_events_dynamodb") is True
        and str(t.get("read_write_type", "All")).lower() in {"all", "readonly", "read_only"}
        for t in trails
    )
    flow_enabled = any(
        isinstance(fl, dict)
        and fl.get("enabled") is True
        and str(fl.get("traffic_type", "ALL")).upper() in {"ALL", "ACCEPT"}
        for fl in flow_logs
    )
    reject_only_flow = not flow_enabled and any(
        isinstance(fl, dict) and fl.get("enabled") is True for fl in flow_logs
    )

    fields_missing = REQUIRED_CLOUDTRAIL_FIELDS - logged_fields
    if not logged_fields:
        fields_status = DetectionStatus.NOT_COVERED
    elif not fields_missing:
        fields_status = DetectionStatus.COVERED
    else:
        fields_status = DetectionStatus.PARTIAL

    action_label = rel.action or f"{rel.protocol or 'tcp'}/{rel.port or '*'}"

    if rel.relation_type == "NETWORK_REACHABLE":
        mgmt_status = DetectionStatus.COVERED if flow_enabled else DetectionStatus.NOT_COVERED
        data_status = DetectionStatus.NOT_EVALUATED
        matched_rules = [
            str(r.get("rule_id"))
            for r in rules
            if isinstance(r, dict)
            and r.get("status", "ACTIVE") == "ACTIVE"
            and (
                "network:*" in [str(x).lower() for x in r.get("matches_actions", [])]
                or f"tcp/{rel.port}" in [str(x).lower() for x in r.get("matches_actions", [])]
            )
        ]
        rule_status = DetectionStatus.COVERED if matched_rules else DetectionStatus.NOT_COVERED
        req_fields_net = (
            DetectionStatus.COVERED
            if flow_enabled and {"srcaddr", "dstport"}.issubset(logged_fields)
            else (DetectionStatus.PARTIAL if flow_enabled else DetectionStatus.NOT_COVERED)
        )
        if flow_enabled and matched_rules and req_fields_net == DetectionStatus.COVERED:
            overall = DetectionStatus.COVERED
        elif flow_enabled or matched_rules:
            overall = DetectionStatus.PARTIAL
        else:
            overall = DetectionStatus.NOT_COVERED
        return DetectionMatrixRow(
            edge_id=rel.id,
            relation_type=rel.relation_type,
            action_or_protocol=action_label,
            management_event_status=mgmt_status,
            data_event_status=data_status,
            required_fields_status=req_fields_net,
            rule_status=rule_status,
            overall_status=overall,
            matched_rules=tuple(matched_rules),
            notes=(
                "Flow log captures REJECT traffic only and misses allowed connection path telemetry."
                if reject_only_flow
                else "Evaluated against synthetic VPC Flow Log + network rule telemetry."
            ),
        )

    # IAM / AssumeRole / Data Access edges
    act = rel.action or "sts:AssumeRole"
    act_low = act.lower()
    is_s3_data = act_low.startswith("s3:get") or act_low.startswith("s3:put")
    is_dynamo_data = act_low.startswith("dynamodb:")
    is_read_mgmt = any(k in act_low for k in ("getsecretvalue", "decrypt", "describe", "list"))

    effective_mgmt = mgmt_reads_logged if is_read_mgmt else mgmt_enabled
    mgmt_status = DetectionStatus.COVERED if effective_mgmt else DetectionStatus.NOT_COVERED
    if is_s3_data:
        data_status = DetectionStatus.COVERED if s3_data_enabled else DetectionStatus.NOT_COVERED
        stream_ok = s3_data_enabled
    elif is_dynamo_data:
        data_status = (
            DetectionStatus.COVERED if dynamo_data_enabled else DetectionStatus.NOT_COVERED
        )
        stream_ok = dynamo_data_enabled
    else:
        data_status = DetectionStatus.NOT_EVALUATED
        stream_ok = effective_mgmt

    matched_rules = [
        str(r.get("rule_id"))
        for r in rules
        if isinstance(r, dict)
        and r.get("status", "ACTIVE") == "ACTIVE"
        and any(_action_matches(str(pat), act) for pat in r.get("matches_actions", []))
    ]
    rule_status = DetectionStatus.COVERED if matched_rules else DetectionStatus.NOT_COVERED

    if stream_ok and fields_status == DetectionStatus.COVERED and matched_rules:
        overall = DetectionStatus.COVERED
    elif stream_ok or matched_rules or mgmt_enabled:
        overall = DetectionStatus.PARTIAL
    else:
        overall = DetectionStatus.NOT_COVERED

    return DetectionMatrixRow(
        edge_id=rel.id,
        relation_type=rel.relation_type,
        action_or_protocol=action_label,
        management_event_status=mgmt_status,
        data_event_status=data_status,
        required_fields_status=fields_status,
        rule_status=rule_status,
        overall_status=overall,
        matched_rules=tuple(matched_rules),
        notes=(
            f"Missing CloudTrail fields: {sorted(fields_missing)}"
            if fields_missing
            else "Required CloudTrail fields present in synthetic telemetry."
        ),
    )


def evaluate_detection_coverage(
    graph: AttackGraph,
    config: AnalysisConfig | None = None,
) -> DetectionReport:
    """Evaluate attack graph edges against optional synthetic CloudTrail/Config telemetry."""
    cfg = config or AnalysisConfig()
    fixture = cfg.telemetry_fixture

    if fixture is None:
        reason = (
            "No synthetic CloudTrail/Config telemetry fixture supplied; detection status is "
            "NOT_EVALUATED (never treated as covered/safe)."
        )
        rows = tuple(
            DetectionMatrixRow(
                edge_id=rel.id,
                relation_type=rel.relation_type,
                action_or_protocol=rel.action or f"{rel.protocol or 'tcp'}/{rel.port or '*'}",
                management_event_status=DetectionStatus.NOT_EVALUATED,
                data_event_status=DetectionStatus.NOT_EVALUATED,
                required_fields_status=DetectionStatus.NOT_EVALUATED,
                rule_status=DetectionStatus.NOT_EVALUATED,
                overall_status=DetectionStatus.NOT_EVALUATED,
                notes="Telemetry fixture omitted; detection blind spots cannot be ruled out.",
            )
            for rel in sorted(graph.edges, key=lambda r: r.id)
        )
        return DetectionReport(
            evaluated=False,
            rows=rows,
            diagnostics=(
                Diagnostic(
                    code="TELEMETRY_NOT_EVALUATED",
                    engine="detection",
                    message=reason,
                ),
            ),
            status=EngineExecutionStatus.NOT_EVALUATED,
            status_reason=reason,
        )

    if not isinstance(fixture, dict) or is_unknown_value(fixture):
        fail_reason = (
            "Telemetry fixture is malformed or contains unknown attributes; evaluation failed."
        )
        return DetectionReport(
            evaluated=False,
            rows=(),
            diagnostics=(
                Diagnostic(
                    code="TELEMETRY_FAILED",
                    engine="detection",
                    message=fail_reason,
                ),
            ),
            status=EngineExecutionStatus.FAILED,
            status_reason=fail_reason,
        )

    trails = fixture.get("cloudtrail_trails", [])
    rules = fixture.get("detection_rules", [])
    if not isinstance(trails, list) or not isinstance(rules, list):
        fail_reason = "Telemetry fixture lists (cloudtrail_trails/detection_rules) are malformed."
        return DetectionReport(
            evaluated=False,
            rows=(),
            diagnostics=(
                Diagnostic(
                    code="TELEMETRY_FAILED",
                    engine="detection",
                    message=fail_reason,
                ),
            ),
            status=EngineExecutionStatus.FAILED,
            status_reason=fail_reason,
        )

    rows = tuple(
        _evaluate_edge_against_fixture(rel, fixture)
        for rel in sorted(graph.edges, key=lambda r: r.id)
    )
    if not rows:
        return DetectionReport(
            evaluated=True,
            rows=rows,
            diagnostics=(),
            status=EngineExecutionStatus.NOT_APPLICABLE,
            status_reason="Telemetry fixture supplied, and attack graph has 0 edges to score.",
        )
    return DetectionReport(
        evaluated=True,
        rows=rows,
        diagnostics=(),
        status=EngineExecutionStatus.EVALUATED,
        status_reason=f"Evaluated {len(rows)} modeled relationship(s) against synthetic telemetry.",
    )
