"""Deterministic RFC 8785 JCS serializer, finding synthesis, report/manifest/summary."""

from __future__ import annotations

import hashlib
import json
import math
import time
from datetime import UTC, datetime
from typing import Any

from blastgraph.compiler.compiler import SUPPORTED_RESOURCE_TYPES, CompiledPlan
from blastgraph.detection.coverage import DetectionReport
from blastgraph.graph.builder import AttackGraph
from blastgraph.iam.evaluator import SUPPORTED_IAM_SEMANTIC_SUBSET, IamGovernanceReport
from blastgraph.models import (
    CORE_VERSION,
    MANIFEST_SCHEMA_VERSION,
    REPORT_SCHEMA_VERSION,
    AnalysisConfig,
    AttackPath,
    Classification,
    Confidence,
    DetectionStatus,
    Diagnostic,
    EngineExecutionStatus,
    Finding,
    Provenance,
    Relationship,
    Severity,
)
from blastgraph.remediation.solver import RemediationOutcome
from blastgraph.rules import RULE_REGISTRY_VERSION, evaluate_service_checks

CHECKSUM_SCOPE_NOTICE = (
    "SHA-256 digests verify exact byte-level correspondence between the submitted input/report "
    "and this manifest only. They do NOT prove input authenticity, live AWS state accuracy, "
    "real-world exploitability, or that the uploaded Terraform plan is free of undisclosed secrets."
)


def sha256_hex(data: bytes) -> str:
    """Compute lowercase hexadecimal SHA-256 digest."""
    return hashlib.sha256(data).hexdigest()


def _format_jcs_number(val: int | float) -> str:
    if isinstance(val, bool):
        return "true" if val else "false"
    if isinstance(val, int):
        return str(val)
    if not math.isfinite(val):
        raise ValueError("RFC 8785 does not permit non-finite float values (NaN/Inf).")
    if val == 0.0:
        return "0"
    if val.is_integer() and abs(val) < (1 << 53):
        return str(int(val))
    return json.dumps(val)


def _encode_jcs(value: Any) -> str:
    """Serialize Python objects into RFC 8785 JSON Canonicalization Scheme (JCS) text."""
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return _format_jcs_number(value)
    if isinstance(value, str):
        return json.dumps(value, ensure_ascii=False)
    if isinstance(value, (list, tuple)):
        return "[" + ",".join(_encode_jcs(item) for item in value) + "]"
    if isinstance(value, dict):
        # RFC 8785 requires sorting keys by UTF-16 code units
        sorted_items = sorted(value.items(), key=lambda kv: str(kv[0]).encode("utf-16-be"))
        parts = [
            f"{json.dumps(str(k), ensure_ascii=False)}:{_encode_jcs(v)}" for k, v in sorted_items
        ]
        return "{" + ",".join(parts) + "}"
    raise TypeError(f"Unsupported type for canonical JSON serialization: {type(value).__name__}")


def canonical_json_bytes(obj: Any) -> bytes:
    """Encode object into deterministic UTF-8 RFC 8785 canonical JSON bytes."""
    return _encode_jcs(obj).encode("utf-8")


HASHED_REPORT_EXCLUDED_FIELDS: tuple[str, ...] = (
    "metadata.engine_timings_ms",
    "metadata.timings_ms",
    "manifest.timestamp",
    "manifest.runtime_diagnostics",
)


def canonical_hashable_report_bytes(report: dict[str, Any]) -> bytes:
    """Return RFC 8785 canonical bytes of report excluding declared volatile timing metadata."""
    clean = dict(report)
    meta = clean.get("metadata")
    if isinstance(meta, dict):
        clean_meta = {k: v for k, v in meta.items() if k not in {"engine_timings_ms", "timings_ms"}}
        clean["metadata"] = clean_meta
    return canonical_json_bytes(clean)


def _port_service_label(port: int | None, protocol: str | None) -> str:
    proto = protocol or "tcp"
    well_known = {
        22: "SSH (tcp/22)",
        3389: "RDP (tcp/3389)",
        5432: "PostgreSQL (tcp/5432)",
        3306: "MySQL (tcp/3306)",
        1433: "SQL Server (tcp/1433)",
        1521: "Oracle DB (tcp/1521)",
        6379: "Redis (tcp/6379)",
        27017: "MongoDB (tcp/27017)",
        80: "HTTP (tcp/80)",
        443: "HTTPS (tcp/443)",
    }
    if port in well_known:
        return well_known[port]
    return f"{proto}/{port}" if port is not None else proto


def _extract_sg_rule_tokens(rule_trace: tuple[str, ...]) -> list[str]:
    tokens: list[str] = []
    for item in rule_trace:
        if (
            ":" in item
            and (
                item.startswith("aws_security_group.")
                or item.startswith("aws_vpc_security_group_")
                or item.startswith("aws_security_group_rule.")
            )
            and not item.startswith(
                ("src_sg_egress_allow:", "dst_sg_ingress_allow:", "sg_ingress_allow:")
            )
        ):
            tokens.append(item)
    return list(dict.fromkeys(tokens))


def _build_context_aware_path_recommendation(
    path_edges: list[Relationship],
    node_by_id: dict[str, Any],
) -> str:
    """Build edge-specific, zero-noise remediation guidance grounded in modeled relationships."""
    steps: list[str] = []
    edge_evidence: list[str] = []

    for edge in path_edges:
        src_node = node_by_id.get(edge.source_id)
        tgt_node = node_by_id.get(edge.target_id)
        src_label = src_node.resource_address if src_node else edge.source_id
        tgt_label = tgt_node.resource_address if tgt_node else edge.target_id
        tgt_type = tgt_node.resource_type if tgt_node else ""
        sg_tokens = _extract_sg_rule_tokens(edge.rule_trace)
        sg_text = ", ".join(sg_tokens) if sg_tokens else tgt_label

        if edge.relation_type == "NETWORK_REACHABLE":
            svc_label = _port_service_label(edge.port, edge.protocol)
            edge_evidence.append(f"{edge.id} [{', '.join(edge.rule_trace[:4])}]")
            if edge.source_id == "internet:public":
                if edge.port in {22, 3389}:
                    proto_word = "SSH" if edge.port == 22 else "RDP"
                    steps.append(
                        f"Restrict unrestricted {proto_word} ingress ({svc_label}) on bastion security group "
                        f"rule(s) [{sg_text}] serving '{tgt_label}', and consider AWS Systems Manager Session "
                        "Manager (SSM) as a no-ingress administrative access alternative."
                    )
                else:
                    steps.append(
                        f"Restrict permissive public ingress ({svc_label}) on security group rule(s) [{sg_text}] "
                        f"or remove direct public IP/IGW reachability to '{tgt_label}'."
                    )
            else:
                if tgt_type in {"aws_db_instance", "aws_rds_cluster"} or edge.port in {
                    5432,
                    3306,
                    1433,
                    1521,
                    6379,
                    27017,
                }:
                    steps.append(
                        f"Restrict {svc_label} ingress on database security group rule(s) [{sg_text}] "
                        f"protecting '{tgt_label}' strictly to intended application security groups instead of "
                        f"broad ingress from '{src_label}'."
                    )
                else:
                    steps.append(
                        f"Scope internal {svc_label} reachability from '{src_label}' to '{tgt_label}' "
                        f"via security group/NACL rules [{sg_text}]."
                    )
        elif edge.relation_type == "CAN_ACCESS":
            edge_evidence.append(f"{edge.id} ({edge.action or 'access'})")
            if edge.source_id == "internet:public":
                steps.append(
                    f"Enable all S3 Public Access Block flags and remove public ACL/wildcard bucket policy "
                    f"statements exposing '{tgt_label}'."
                )
            else:
                steps.append(
                    f"Scope least-privilege IAM permissions on '{src_label}' to exclude '{edge.action}' "
                    f"on '{tgt_label}' or enforce an explicit permissions boundary."
                )
        elif edge.relation_type == "TRUSTS":
            edge_evidence.append(f"{edge.id} (sts:AssumeRole trust)")
            steps.append(
                f"Restrict AssumeRole trust policy on '{tgt_label}' to explicit workload principals with "
                "SourceArn/ExternalId conditions."
            )
        elif edge.relation_type in {"EXECUTES_AS", "ASSUMES"}:
            edge_evidence.append(f"{edge.id} ({edge.relation_type})")

    if not steps:
        return "Tighten the permissive network or IAM relationships recorded in this attack path before provisioning."

    dedup_steps = list(dict.fromkeys(steps))
    if edge_evidence:
        dedup_steps.append(f"Affected edge evidence: {'; '.join(edge_evidence)}.")
    return " ".join(dedup_steps)


def _resolve_target_provenance(
    target_addr: str,
    path: AttackPath,
    path_edges: list[Relationship],
    asset_by_addr: dict[str, Any],
    ident_by_addr: dict[str, Any],
    net_by_addr: dict[str, Any],
) -> tuple[Provenance, list[str], list[dict[str, Any]]]:
    """Ensure primary finding provenance points to the exact target resource while keeping all hops."""
    primary_prov: Provenance | None = None
    if target_addr in asset_by_addr:
        primary_prov = asset_by_addr[target_addr].provenance
    elif target_addr in ident_by_addr:
        primary_prov = ident_by_addr[target_addr].provenance
    elif target_addr in net_by_addr:
        primary_prov = net_by_addr[target_addr].provenance
    else:
        for edge in reversed(path_edges):
            if (
                edge.target_id == path.target_node_id
                or edge.provenance.resource_address == target_addr
            ):
                primary_prov = Provenance(
                    target_addr, edge.provenance.json_pointer, edge.provenance.source_fixture
                )
                break
        if primary_prov is None:
            fallback_ptr = (
                path_edges[-1].provenance.json_pointer if path_edges else "/resource_changes"
            )
            primary_prov = Provenance(target_addr, fallback_ptr)

    supporting_pointers = list(dict.fromkeys(e.provenance.json_pointer for e in path_edges))
    if primary_prov.json_pointer not in supporting_pointers:
        supporting_pointers.append(primary_prov.json_pointer)

    hop_provenance = [
        {
            "edge_id": e.id,
            "source_id": e.source_id,
            "target_id": e.target_id,
            "relation_type": e.relation_type,
            "resource_address": e.provenance.resource_address,
            "json_pointer": e.provenance.json_pointer,
            "protocol": e.protocol,
            "port": e.port,
            "action": e.action,
            "rule_trace": list(e.rule_trace),
            "evidence_summary": e.evidence_summary,
        }
        for e in path_edges
    ]
    return primary_prov, supporting_pointers, hop_provenance


def _synthesize_findings(
    compiled: CompiledPlan,
    iam_gov: IamGovernanceReport,
    graph: AttackGraph,
    detection: DetectionReport,
) -> list[Finding]:
    """Synthesize deterministic findings with strictly decoupled severity and confidence."""
    findings: list[Finding] = []
    edge_by_id = {e.id: e for e in graph.edges}
    node_by_id = {n.id: n for n in graph.nodes}
    asset_by_addr = {a.address: a for a in compiled.assets}
    ident_by_addr = {i.address: i for i in compiled.identities}
    net_by_addr = {n.address: n for n in compiled.network_nodes}

    # 1. Attack Path findings (Confirmed / Potential / Indeterminate separated)
    for path in graph.paths:
        path_edges = [edge_by_id[eid] for eid in path.edge_ids if eid in edge_by_id]
        affected = tuple(
            dict.fromkeys(
                node_by_id[nid].resource_address
                for nid in path.node_ids
                if nid in node_by_id and nid != "internet:public"
            )
        )
        target_addr = (
            node_by_id[path.target_node_id].resource_address
            if path.target_node_id in node_by_id
            else path.target_node_id
        )
        primary_prov, pointers, hop_provenance = _resolve_target_provenance(
            target_addr, path, path_edges, asset_by_addr, ident_by_addr, net_by_addr
        )

        if path.classification == Classification.CONFIRMED_IN_MODEL:
            severity = (
                Severity.CRITICAL
                if path.entry_node_id == "internet:public" and len(path.edge_ids) <= 3
                else Severity.HIGH
            )
            rule_id = "BG-PATH-CONFIRMED-001"
            title = f"Confirmed attack path reaches critical asset '{target_addr}'"
            hop_desc = ", ".join(
                f"{e.source_id} -> {e.target_id} ({e.action or _port_service_label(e.port, e.protocol)})"
                for e in path_edges
            )
            explanation = (
                f"Deterministic model confirmed {len(path.edge_ids)}-hop path ({path.summary}) "
                f"via edges [{hop_desc}]."
            )
            recommendation = _build_context_aware_path_recommendation(path_edges, node_by_id)
        elif path.classification == Classification.INDETERMINATE:
            severity = Severity.MEDIUM
            rule_id = "BG-PATH-INDET-001"
            title = f"Indeterminate path toward '{target_addr}' requires verification"
            explanation = (
                f"Path {path.summary} depends on after_unknown or unmodeled attributes and is NOT "
                "confirmed safe or confirmed exploitable."
            )
            recommendation = "Resolve unknown Terraform plan attributes or provide explicit policy/network values."
        else:
            severity = Severity.HIGH
            rule_id = "BG-PATH-POTENTIAL-001"
            title = f"Potential attack path toward '{target_addr}'"
            explanation = f"Path {path.summary} relies on modeled heuristic assumptions."
            recommendation = _build_context_aware_path_recommendation(path_edges, node_by_id)

        findings.append(
            Finding(
                finding_id=f"FND-{path.path_id}",
                engine="graph",
                rule_id=rule_id,
                title=title,
                severity=severity,
                confidence=path.confidence,
                classification=path.classification,
                explanation=explanation,
                recommendation=recommendation,
                evidence={
                    "path_id": path.path_id,
                    "node_ids": list(path.node_ids),
                    "edge_ids": list(path.edge_ids),
                    "json_pointers": pointers,
                    "hop_provenance": hop_provenance,
                    "assumptions": list(path.assumptions),
                },
                provenance=primary_prov,
                affected_addresses=affected,
                unknown=(path.classification == Classification.INDETERMINATE),
            )
        )

    # 1b. Direct internet exposure findings (reachability does not require a critical target)
    exposed_seen: set[str] = set()
    for edge in graph.edges:
        if edge.source_id != "internet:public" or edge.relation_type != "NETWORK_REACHABLE":
            continue
        target = node_by_id.get(edge.target_id)
        if target is None or target.node_type not in {"compute", "database", "lambda"}:
            continue
        if edge.target_id in exposed_seen:
            continue
        exposed_seen.add(edge.target_id)
        indeterminate = edge.classification == Classification.INDETERMINATE
        admin_port = edge.port in {22, 3389}
        db_port = edge.port in {3306, 5432, 1433, 1521, 6379, 27017}
        severity = (
            Severity.MEDIUM
            if indeterminate
            else (Severity.HIGH if (admin_port or db_port) else Severity.MEDIUM)
        )
        svc = _port_service_label(edge.port, edge.protocol)
        findings.append(
            Finding(
                finding_id=f"FND-NET-{len(exposed_seen):03d}",
                engine="vpc",
                rule_id="BG-NET-EXPOSE-001",
                title=(
                    f"'{target.resource_address}' may be reachable from the internet ({svc})"
                    if indeterminate
                    else f"'{target.resource_address}' is reachable from the internet ({svc})"
                ),
                severity=severity,
                confidence=edge.confidence,
                classification=edge.classification,
                explanation=edge.evidence_summary,
                recommendation=(
                    "Restrict the security group source CIDR, remove the 0.0.0.0/0 route, "
                    "or move the asset to a private subnet."
                ),
                evidence={
                    "edge_id": edge.id,
                    "protocol": edge.protocol,
                    "port": edge.port,
                    "rule_trace": list(edge.rule_trace),
                    "json_pointers": [edge.provenance.json_pointer],
                },
                provenance=edge.provenance,
                affected_addresses=(target.resource_address,),
                unknown=indeterminate,
            )
        )

    # 1c. Coverage honesty: resource types no engine models are never implied safe
    unsupported: dict[str, list[str]] = {}
    for asset in compiled.assets:
        if asset.resource_type not in SUPPORTED_RESOURCE_TYPES and "delete" not in asset.actions:
            unsupported.setdefault(asset.resource_type, []).append(asset.address)
    if unsupported:
        first_addr = sorted(next(iter(unsupported.values())))[0]
        findings.append(
            Finding(
                finding_id="FND-COV-001",
                engine="compiler",
                rule_id="BG-COV-UNSUPPORTED-001",
                title=(
                    f"{sum(len(v) for v in unsupported.values())} resource(s) of "
                    f"{len(unsupported)} unsupported type(s) were NOT analyzed"
                ),
                severity=Severity.INFO,
                confidence=Confidence.HIGH,
                classification=Classification.INDETERMINATE,
                explanation=(
                    "No BlastGraph engine models these resource types: "
                    f"{', '.join(sorted(unsupported))}. Zero findings for them is not clearance."
                ),
                recommendation="Review these resources with another tool or extend BlastGraph coverage.",
                evidence={
                    "unsupported_types": {k: sorted(v)[:20] for k, v in sorted(unsupported.items())}
                },
                provenance=Provenance(first_addr, ""),
                affected_addresses=tuple(sorted(a for v in unsupported.values() for a in v))[:50],
                unknown=True,
            )
        )

    # 2. IAM Hygiene findings from Engine 2
    for idx, hyg in enumerate(iam_gov.hygiene_findings, start=1):
        classification = (
            Classification.INDETERMINATE
            if hyg.is_indeterminate
            else Classification.CONFIRMED_IN_MODEL
        )
        findings.append(
            Finding(
                finding_id=f"FND-IAM-{idx:03d}",
                engine="iam",
                rule_id=hyg.rule_id,
                title=hyg.title,
                severity=hyg.severity,
                confidence=hyg.confidence,
                classification=classification,
                explanation=hyg.explanation,
                recommendation=hyg.recommendation,
                evidence={"json_pointers": [hyg.json_pointer]},
                provenance=Provenance(hyg.resource_address, hyg.json_pointer),
                affected_addresses=(hyg.resource_address,),
                unknown=hyg.is_indeterminate,
            )
        )

    # 3. Detection blind spot findings (only when telemetry fixture WAS provided)
    if detection.evaluated:
        blind_idx = 0
        for row in detection.rows:
            if row.overall_status in {DetectionStatus.NOT_COVERED, DetectionStatus.PARTIAL}:
                blind_idx += 1
                findings.append(
                    Finding(
                        finding_id=f"FND-DET-{blind_idx:03d}",
                        engine="detection",
                        rule_id="BG-DET-GAP-001",
                        title=f"Detection gap ({row.overall_status.value}) on {row.action_or_protocol}",
                        severity=(
                            Severity.MEDIUM
                            if row.overall_status == DetectionStatus.NOT_COVERED
                            else Severity.LOW
                        ),
                        confidence=Confidence.HIGH,
                        classification=Classification.CONFIRMED_IN_MODEL,
                        explanation=f"Edge '{row.edge_id}' ({row.relation_type}) has telemetry status {row.overall_status.value}. {row.notes}",
                        recommendation="Enable CloudTrail management/data events, VPC Flow Logs, and matching detection rules.",
                        evidence={
                            "edge_id": row.edge_id,
                            "overall_status": row.overall_status.value,
                            "matched_rules": list(row.matched_rules),
                        },
                        provenance=Provenance(
                            row.edge_id, "/telemetry_fixture", "telemetry_fixture"
                        ),
                        affected_addresses=(row.edge_id,),
                    )
                )

    # 3b. Deep Service-Specific Configuration Findings (RDS encryption, KMS rotation, EC2 IMDSv2, S3 HTTPS)
    findings.extend(evaluate_service_checks(compiled))

    # 4. Plan-level unknown inventory notice if unknown paths exist without path finding
    if compiled.unknown_paths and not any(
        f.classification == Classification.INDETERMINATE for f in findings
    ):
        findings.append(
            Finding(
                finding_id="FND-PLAN-UNK-001",
                engine="compiler",
                rule_id="BG-PLAN-UNK-001",
                title="Plan contains unresolved after_unknown attributes",
                severity=Severity.INFO,
                confidence=Confidence.LOW,
                classification=Classification.INDETERMINATE,
                explanation=(
                    f"{len(compiled.unknown_paths)} attribute path(s) are after_unknown; "
                    "unresolved attributes are never treated as safe defaults."
                ),
                recommendation="Review unknown fields after Terraform apply or provide concrete inputs.",
                evidence={"unknown_paths": list(compiled.unknown_paths[:20])},
                provenance=Provenance("terraform_plan", compiled.unknown_paths[0]),
                affected_addresses=(),
                unknown=True,
            )
        )

    sev_rank = {
        Severity.CRITICAL: 0,
        Severity.HIGH: 1,
        Severity.MEDIUM: 2,
        Severity.LOW: 3,
        Severity.INFO: 4,
    }
    findings.sort(
        key=lambda f: (sev_rank[f.severity], f.classification.value, f.rule_id, f.finding_id)
    )
    return findings


def _build_engine_statuses(
    compiled: CompiledPlan,
    iam_gov: IamGovernanceReport,
    graph: AttackGraph,
    remediation: RemediationOutcome,
    detection: DetectionReport,
) -> dict[str, dict[str, Any]]:
    has_iam_inputs = bool(compiled.identities) or any(
        p.policy_kind in {"identity_inline", "identity_managed", "resource", "boundary", "scp"}
        for p in compiled.permissions
    )
    has_vpc_inputs = bool(compiled.network_nodes) or any(
        bool(a.subnet_id or a.vpc_id) for a in compiled.assets
    )
    has_graph_inputs = bool(compiled.assets or compiled.identities)
    has_rem_targets = bool(remediation.plan.targeted_paths_before)

    return {
        "compiler": {
            "engine": "Engine 1: Terraform Plan Compiler",
            "status": EngineExecutionStatus.EVALUATED.value,
            "reason": (
                f"Parsed and normalized {compiled.resource_changes_count} resource change(s) "
                f"({len(compiled.assets)} asset(s), {len(compiled.identities)} identity/identities)."
            ),
            "evaluated_items_count": compiled.resource_changes_count,
        },
        "iam": {
            "engine": "Engine 2: IAM Governance",
            "status": (
                EngineExecutionStatus.EVALUATED.value
                if has_iam_inputs
                else EngineExecutionStatus.NOT_APPLICABLE.value
            ),
            "reason": (
                f"Evaluated {len(compiled.identities)} IAM principal(s) and {len(compiled.permissions)} policy document(s)."
                if has_iam_inputs
                else (
                    "Plan contains zero IAM principals and zero IAM/resource policies; IAM evaluation "
                    "was NOT_APPLICABLE (zero IAM findings must never be interpreted as IAM clearance)."
                )
            ),
            "evaluated_items_count": len(compiled.identities) + len(compiled.permissions),
        },
        "vpc": {
            "engine": "Engine 3: VPC Reachability",
            "status": (
                EngineExecutionStatus.EVALUATED.value
                if has_vpc_inputs
                else EngineExecutionStatus.NOT_APPLICABLE.value
            ),
            "reason": (
                f"Evaluated {len(compiled.network_nodes)} VPC/subnet/SG/NACL construct(s)."
                if has_vpc_inputs
                else "Plan contains zero VPC subnets, routes, or security groups; VPC evaluation did not apply."
            ),
            "evaluated_items_count": len(compiled.network_nodes),
        },
        "graph": {
            "engine": "Engine 4: Attack Graph",
            "status": (
                EngineExecutionStatus.EVALUATED.value
                if has_graph_inputs
                else EngineExecutionStatus.NOT_APPLICABLE.value
            ),
            "reason": (
                f"Modeled {len(graph.nodes)} node(s), {len(graph.edges)} active edge(s), "
                f"{len(graph.blocked_edges)} blocked edge(s), and {len(graph.paths)} bounded path(s)."
                if has_graph_inputs
                else "Plan contains zero compiled assets or identities; graph construction did not apply."
            ),
            "evaluated_items_count": len(graph.edges) + len(graph.blocked_edges),
        },
        "remediation": {
            "engine": "Engine 5: Remediation Solver",
            "status": (
                EngineExecutionStatus.EVALUATED.value
                if has_rem_targets
                else EngineExecutionStatus.NOT_APPLICABLE.value
            ),
            "reason": (
                remediation.plan.status_reason
                if has_rem_targets
                else "Zero confirmed or potential attack paths required remediation controls."
            ),
            "evaluated_items_count": len(remediation.plan.candidates),
        },
        "detection": {
            "engine": "Engine 6: Detection Coverage",
            "status": detection.status.value,
            "reason": detection.status_reason
            or (
                f"Evaluated {len(detection.rows)} graph relationship(s) against synthetic telemetry."
                if detection.evaluated
                else "No synthetic telemetry fixture supplied; blind spots remain unverified."
            ),
            "evaluated_items_count": len(detection.rows) if detection.evaluated else 0,
        },
        "evidence": {
            "engine": "Engine 7: Evidence & Manifest",
            "status": EngineExecutionStatus.EVALUATED.value,
            "reason": "Synthesized redacted findings, RFC 6901 provenance, and RFC 8785 JCS integrity digests.",
            "evaluated_items_count": len(graph.paths) + len(iam_gov.hygiene_findings),
        },
    }


def build_analysis_bundle(
    raw_bytes: bytes,
    compiled: CompiledPlan,
    iam_gov: IamGovernanceReport,
    graph: AttackGraph,
    remediation: RemediationOutcome,
    detection: DetectionReport,
    config: AnalysisConfig | None = None,
    timings_ms: dict[str, float] | None = None,
) -> dict[str, Any]:
    """Assemble deterministic report.json, manifest.json, and report-summary.json."""
    t_ev_start = time.perf_counter_ns()
    cfg = config or AnalysisConfig()
    input_digest = sha256_hex(raw_bytes)
    findings = _synthesize_findings(compiled, iam_gov, graph, detection)
    engine_statuses = _build_engine_statuses(compiled, iam_gov, graph, remediation, detection)

    extra_diags: list[Diagnostic] = []
    if engine_statuses["iam"]["status"] == EngineExecutionStatus.NOT_APPLICABLE.value:
        extra_diags.append(
            Diagnostic(
                code="IAM_NOT_APPLICABLE",
                engine="iam",
                message=engine_statuses["iam"]["reason"],
            )
        )
    if engine_statuses["vpc"]["status"] == EngineExecutionStatus.NOT_APPLICABLE.value:
        extra_diags.append(
            Diagnostic(
                code="VPC_NOT_APPLICABLE",
                engine="vpc",
                message=engine_statuses["vpc"]["reason"],
            )
        )

    all_diagnostics: list[Diagnostic] = [
        *compiled.diagnostics,
        *graph.diagnostics,
        *extra_diags,
        *detection.diagnostics,
    ]

    confirmed_path_count = sum(
        1 for p in graph.paths if p.classification == Classification.CONFIRMED_IN_MODEL
    )
    potential_path_count = sum(
        1 for p in graph.paths if p.classification == Classification.POTENTIAL
    )
    indeterminate_path_count = sum(
        1 for p in graph.paths if p.classification == Classification.INDETERMINATE
    )

    sim_confirmed_count = sum(
        1
        for p in remediation.simulated_graph.paths
        if p.classification == Classification.CONFIRMED_IN_MODEL
    )
    sim_potential_count = sum(
        1 for p in remediation.simulated_graph.paths if p.classification == Classification.POTENTIAL
    )
    sim_indet_count = sum(
        1
        for p in remediation.simulated_graph.paths
        if p.classification == Classification.INDETERMINATE
    )

    # Deterministic report payload (engine_timings_ms added immediately after canonical hashing)
    report: dict[str, Any] = {
        "schema_version": REPORT_SCHEMA_VERSION,
        "core_version": CORE_VERSION,
        "metadata": {
            "mode": cfg.mode.value,
            "rule_registry_version": RULE_REGISTRY_VERSION,
            "terraform_format_version": compiled.format_version,
            "terraform_version": compiled.terraform_version,
            "input_sha256": input_digest,
            "determinism_boundary": (
                "Canonical report_sha256 hashes the RFC 8785 deterministic analysis payload excluding "
                "wall-clock metadata (metadata.engine_timings_ms, metadata.timings_ms)."
            ),
            "non_exhaustive_redaction_notice": (
                "Sensitive attribute markers and common secret key patterns are redacted; "
                "automated secret detection is non-exhaustive."
            ),
        },
        "engine_statuses": engine_statuses,
        "resource_summary": {
            "total_resource_changes": compiled.resource_changes_count,
            "assets_count": len(compiled.assets),
            "identities_count": len(compiled.identities),
            "network_nodes_count": len(compiled.network_nodes),
            "redacted_count": len(compiled.redacted_paths),
            "unknown_count": len(compiled.unknown_paths),
            "redacted_paths": list(compiled.redacted_paths),
            "unknown_paths": list(compiled.unknown_paths),
        },
        "iam_governance": {
            "status": engine_statuses["iam"]["status"],
            "status_reason": engine_statuses["iam"]["reason"],
            "supported_semantic_subset": SUPPORTED_IAM_SEMANTIC_SUBSET,
            "non_human_identities": list(iam_gov.non_human_identities),
        },
        "graph": {
            "nodes": [n.to_dict() for n in graph.nodes],
            "edges": [e.to_dict() for e in graph.edges],
            "blocked_edges": [e.to_dict() for e in graph.blocked_edges],
            "containers": list(graph.containers),
            "paths": [p.to_dict() for p in graph.paths],
            "confirmed_path_count": confirmed_path_count,
            "potential_path_count": potential_path_count,
            "indeterminate_path_count": indeterminate_path_count,
            "critical_asset_ids": list(graph.critical_asset_ids),
        },
        "findings": [f.to_dict() for f in findings],
        "remediation": {
            **remediation.plan.to_dict(),
            "simulated_graph": {
                "edges": [e.to_dict() for e in remediation.simulated_graph.edges],
                "simulated_blocked_edges": [
                    b.to_dict() for b in remediation.simulated_blocked_edges
                ],
                "paths": [p.to_dict() for p in remediation.simulated_graph.paths],
                "confirmed_path_count": sim_confirmed_count,
                "potential_path_count": sim_potential_count,
                "indeterminate_path_count": sim_indet_count,
            },
        },
        "detection_matrix": {
            "status": engine_statuses["detection"]["status"],
            "status_reason": engine_statuses["detection"]["reason"],
            "evaluated": detection.evaluated,
            "rows": [r.to_dict() for r in detection.rows],
        },
        "diagnostics": [d.to_dict() for d in all_diagnostics],
    }

    report_bytes = canonical_hashable_report_bytes(report)
    report_digest = sha256_hex(report_bytes)
    evidence_ms = round((time.perf_counter_ns() - t_ev_start) / 1_000_000.0, 3)

    merged_timings: dict[str, float] = dict(timings_ms or {})
    merged_timings["evidence_ms"] = evidence_ms
    merged_timings["total_ms"] = round(
        sum(v for k, v in merged_timings.items() if k != "total_ms"), 3
    )

    # Populate actual measured per-engine execution timings inside report.json cleanly
    report["metadata"]["engine_timings_ms"] = merged_timings
    serialized_report_digest = sha256_hex(canonical_json_bytes(report))

    runtime_diagnostics: dict[str, Any] = {
        "engine_timings_ms": merged_timings,
        "hashed": False,
    }

    manifest: dict[str, Any] = {
        "schema_version": MANIFEST_SCHEMA_VERSION,
        "core_version": CORE_VERSION,
        "report_schema_version": REPORT_SCHEMA_VERSION,
        "input_sha256": input_digest,
        "report_sha256": report_digest,
        "serialized_report_sha256": serialized_report_digest,
        "canonicalization": "RFC8785-JCS",
        "hashed_payload_excludes": list(HASHED_REPORT_EXCLUDED_FIELDS),
        "timestamp": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "checksum_scope": CHECKSUM_SCOPE_NOTICE,
        "runtime_diagnostics": runtime_diagnostics,
    }

    severity_counts = {s.value: 0 for s in Severity}
    classification_counts = {c.value: 0 for c in Classification}
    confirmed_high_critical = 0
    safe_addresses: list[str] = []

    for f in findings:
        severity_counts[f.severity.value] += 1
        classification_counts[f.classification.value] += 1
        if f.classification == Classification.CONFIRMED_IN_MODEL and f.severity in {
            Severity.CRITICAL,
            Severity.HIGH,
        }:
            confirmed_high_critical += 1
            for addr in f.affected_addresses:
                if addr not in safe_addresses and len(safe_addresses) < 20:
                    safe_addresses.append(addr[:128])

    summary: dict[str, Any] = {
        "schema_version": REPORT_SCHEMA_VERSION,
        "core_version": CORE_VERSION,
        "mode": cfg.mode.value,
        "status": "COMPLETED",
        "input_sha256": input_digest,
        "report_sha256": report_digest,
        "severity_counts": severity_counts,
        "classification_counts": classification_counts,
        "confirmed_high_critical_count": confirmed_high_critical,
        "total_findings": len(findings),
        "attack_path_count": len(graph.paths),
        "confirmed_path_count": confirmed_path_count,
        "potential_path_count": potential_path_count,
        "indeterminate_path_count": indeterminate_path_count,
        "confirmed_attack_path_count": confirmed_path_count,
        "remediation_status": remediation.plan.status.value,
        "detection_evaluated": detection.evaluated,
        "engine_statuses": {k: v["status"] for k, v in engine_statuses.items()},
        "safe_resource_addresses": safe_addresses,
    }

    return {
        "report": report,
        "manifest": manifest,
        "summary": summary,
        "runtime_diagnostics": runtime_diagnostics,
    }
