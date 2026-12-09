"""Canonical Intermediate Representation (IR), enums, and errors for blastgraph-core."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any

CORE_VERSION = "1.0.0"
REPORT_SCHEMA_VERSION = "1.0.0"
MANIFEST_SCHEMA_VERSION = "1.0.0"
SUPPORTED_TERRAFORM_FORMAT_VERSIONS: frozenset[str] = frozenset({"1.0", "1.1", "1.2"})

REDACTED_SENTINEL = "[REDACTED]"
UNKNOWN_SENTINEL_KEY = "__blastgraph_unknown__"


def make_unknown_marker() -> dict[str, bool]:
    """Return a structured marker representing an unresolved after_unknown attribute."""
    return {UNKNOWN_SENTINEL_KEY: True}


def is_unknown_value(value: Any) -> bool:
    """Return True if value is a BlastGraph unknown marker."""
    return isinstance(value, dict) and value.get(UNKNOWN_SENTINEL_KEY) is True


def is_redacted_value(value: Any) -> bool:
    """Return True if value has been replaced by the redaction sentinel."""
    return value == REDACTED_SENTINEL


class AnalysisMode(StrEnum):
    OFFLINE = "OFFLINE"
    SIMULATED = "SIMULATED"


class Severity(StrEnum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


class Confidence(StrEnum):
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"


class Classification(StrEnum):
    CONFIRMED_IN_MODEL = "CONFIRMED_IN_MODEL"
    POTENTIAL = "POTENTIAL"
    INDETERMINATE = "INDETERMINATE"


class IamDecision(StrEnum):
    ALLOW = "ALLOW"
    EXPLICIT_DENY = "EXPLICIT_DENY"
    IMPLICIT_DENY = "IMPLICIT_DENY"
    INDETERMINATE = "INDETERMINATE"


class VpcDecision(StrEnum):
    REACHABLE = "REACHABLE"
    BLOCKED = "BLOCKED"
    INDETERMINATE = "INDETERMINATE"


class SolverStatus(StrEnum):
    OPTIMAL = "OPTIMAL"
    APPROXIMATE = "APPROXIMATE"
    INCOMPLETE = "INCOMPLETE"


class DetectionStatus(StrEnum):
    COVERED = "COVERED"
    PARTIAL = "PARTIAL"
    NOT_COVERED = "NOT_COVERED"
    INDETERMINATE = "INDETERMINATE"
    NOT_EVALUATED = "NOT_EVALUATED"


class EngineExecutionStatus(StrEnum):
    EVALUATED = "EVALUATED"
    NOT_APPLICABLE = "NOT_APPLICABLE"
    NOT_EVALUATED = "NOT_EVALUATED"
    FAILED = "FAILED"


class ErrorCode(StrEnum):
    INVALID_UTF8 = "INVALID_UTF8"
    MALFORMED_JSON = "MALFORMED_JSON"
    DUPLICATE_JSON_KEY = "DUPLICATE_JSON_KEY"
    PAYLOAD_TOO_LARGE = "PAYLOAD_TOO_LARGE"
    DEPTH_LIMIT_EXCEEDED = "DEPTH_LIMIT_EXCEEDED"
    RESOURCE_LIMIT_EXCEEDED = "RESOURCE_LIMIT_EXCEEDED"
    UNSUPPORTED_FORMAT_VERSION = "UNSUPPORTED_FORMAT_VERSION"
    INVALID_PLAN_SCHEMA = "INVALID_PLAN_SCHEMA"
    INVALID_CONFIG = "INVALID_CONFIG"


class BlastGraphValidationError(Exception):
    """Typed, secret-free validation error raised during strict input ingestion."""

    def __init__(self, error_code: ErrorCode, message: str) -> None:
        self.error_code = error_code
        self.message = message
        super().__init__(f"[{error_code.value}] {message}")


@dataclass(frozen=True)
class AnalysisConfig:
    """Bounded configuration controlling offline and simulated execution."""

    mode: AnalysisMode = AnalysisMode.OFFLINE
    max_input_bytes: int = 5 * 1024 * 1024  # 5 MiB
    max_json_depth: int = 64
    max_resource_changes: int = 2000
    max_graph_nodes: int = 2000
    max_graph_edges: int = 10000
    max_paths: int = 200
    max_hops: int = 8
    exact_solver_max_controls: int = 16
    exact_solver_max_paths: int = 64
    exact_solver_max_steps: int = 50000
    telemetry_fixture: dict[str, Any] | None = None
    scp_policies: tuple[dict[str, Any], ...] = ()

    def __post_init__(self) -> None:
        if self.max_input_bytes <= 0:
            raise BlastGraphValidationError(
                ErrorCode.INVALID_CONFIG, "max_input_bytes must be positive."
            )
        if self.max_json_depth <= 0:
            raise BlastGraphValidationError(
                ErrorCode.INVALID_CONFIG, "max_json_depth must be positive."
            )
        if self.max_resource_changes <= 0:
            raise BlastGraphValidationError(
                ErrorCode.INVALID_CONFIG, "max_resource_changes must be positive."
            )
        if self.max_hops <= 0 or self.max_paths <= 0:
            raise BlastGraphValidationError(
                ErrorCode.INVALID_CONFIG, "max_hops and max_paths must be positive."
            )


@dataclass(frozen=True)
class Provenance:
    """Source location metadata linking IR artifacts back to plan JSON."""

    resource_address: str
    json_pointer: str
    source_fixture: str = "terraform_plan"

    def to_dict(self) -> dict[str, Any]:
        return {
            "resource_address": self.resource_address,
            "json_pointer": self.json_pointer,
            "source_fixture": self.source_fixture,
        }


@dataclass(frozen=True)
class Asset:
    """Normalized infrastructure asset in the canonical IR."""

    id: str
    address: str
    resource_type: str
    name: str
    actions: tuple[str, ...]
    attributes: dict[str, Any]
    provenance: Provenance
    sensitive: bool = False
    unknown: bool = False
    sensitive_paths: tuple[str, ...] = ()
    unknown_paths: tuple[str, ...] = ()
    vpc_id: str | None = None
    subnet_id: str | None = None
    is_critical: bool = False
    is_entry_candidate: bool = False
    unknown_field_pointers: dict[str, str] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "address": self.address,
            "resource_type": self.resource_type,
            "name": self.name,
            "actions": list(self.actions),
            "attributes": self.attributes,
            "provenance": self.provenance.to_dict(),
            "sensitive": self.sensitive,
            "unknown": self.unknown,
            "sensitive_paths": list(self.sensitive_paths),
            "unknown_paths": list(self.unknown_paths),
            "vpc_id": self.vpc_id,
            "subnet_id": self.subnet_id,
            "is_critical": self.is_critical,
            "is_entry_candidate": self.is_entry_candidate,
        }


@dataclass(frozen=True)
class Identity:
    """Normalized IAM principal / non-human identity in the canonical IR."""

    id: str
    address: str
    principal_type: str
    name: str
    is_non_human: bool
    trust_policy: dict[str, Any] | None
    permission_boundary_ref: str | None
    inline_policy_refs: tuple[str, ...]
    attached_policy_refs: tuple[str, ...]
    provenance: Provenance
    sensitive: bool = False
    unknown: bool = False
    arn: str | None = None
    unknown_field_pointers: dict[str, str] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "address": self.address,
            "principal_type": self.principal_type,
            "name": self.name,
            "is_non_human": self.is_non_human,
            "trust_policy": self.trust_policy,
            "permission_boundary_ref": self.permission_boundary_ref,
            "inline_policy_refs": list(self.inline_policy_refs),
            "attached_policy_refs": list(self.attached_policy_refs),
            "provenance": self.provenance.to_dict(),
            "sensitive": self.sensitive,
            "unknown": self.unknown,
            "arn": self.arn,
        }


@dataclass(frozen=True)
class Permission:
    """Normalized IAM or resource-based policy attachment in the canonical IR."""

    id: str
    address: str
    policy_kind: str  # identity_inline | identity_managed | resource | boundary | scp
    target_ref: str
    document: dict[str, Any] | None
    provenance: Provenance
    sensitive: bool = False
    unknown: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "address": self.address,
            "policy_kind": self.policy_kind,
            "target_ref": self.target_ref,
            "document": self.document,
            "provenance": self.provenance.to_dict(),
            "sensitive": self.sensitive,
            "unknown": self.unknown,
        }


@dataclass(frozen=True)
class NetworkNode:
    """Normalized VPC network construct (VPC, subnet, SG, NACL, route table, GW)."""

    id: str
    address: str
    kind: str  # vpc | subnet | igw | nat_gw | route_table | security_group | nacl | vpc_endpoint
    attributes: dict[str, Any]
    provenance: Provenance
    vpc_id: str | None = None
    subnet_id: str | None = None
    sensitive: bool = False
    unknown: bool = False
    unknown_field_pointers: dict[str, str] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "address": self.address,
            "kind": self.kind,
            "attributes": self.attributes,
            "provenance": self.provenance.to_dict(),
            "vpc_id": self.vpc_id,
            "subnet_id": self.subnet_id,
            "sensitive": self.sensitive,
            "unknown": self.unknown,
        }


@dataclass(frozen=True)
class Relationship:
    """Directed edge in the attack/dependency graph with full evidence."""

    id: str
    source_id: str
    target_id: str
    relation_type: str  # NETWORK_REACHABLE | ASSUMES | EXECUTES_AS | CAN_ACCESS | TRUSTS
    decision: str
    classification: Classification
    confidence: Confidence
    provenance: Provenance
    evidence_summary: str
    rule_trace: tuple[str, ...] = ()
    assumptions: tuple[str, ...] = ()
    protocol: str | None = None
    port: int | None = None
    action: str | None = None
    sensitive: bool = False
    unknown: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "source_id": self.source_id,
            "target_id": self.target_id,
            "relation_type": self.relation_type,
            "decision": self.decision,
            "classification": self.classification.value,
            "confidence": self.confidence.value,
            "provenance": self.provenance.to_dict(),
            "evidence_summary": self.evidence_summary,
            "rule_trace": list(self.rule_trace),
            "assumptions": list(self.assumptions),
            "protocol": self.protocol,
            "port": self.port,
            "action": self.action,
            "sensitive": self.sensitive,
            "unknown": self.unknown,
        }


@dataclass(frozen=True)
class TelemetryRecord:
    """Synthetic CloudTrail/Config telemetry rule or event stream entry."""

    id: str
    event_source: str
    event_names: tuple[str, ...]
    category: str  # management | data
    required_fields_present: bool
    rule_ids: tuple[str, ...]
    provenance: Provenance
    sensitive: bool = False
    unknown: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "event_source": self.event_source,
            "event_names": list(self.event_names),
            "category": self.category,
            "required_fields_present": self.required_fields_present,
            "rule_ids": list(self.rule_ids),
            "provenance": self.provenance.to_dict(),
            "sensitive": self.sensitive,
            "unknown": self.unknown,
        }


@dataclass(frozen=True)
class AttackPath:
    """Bounded multi-hop attack chain from entry to critical target."""

    path_id: str
    node_ids: tuple[str, ...]
    edge_ids: tuple[str, ...]
    classification: Classification
    confidence: Confidence
    entry_node_id: str
    target_node_id: str
    summary: str
    assumptions: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "path_id": self.path_id,
            "node_ids": list(self.node_ids),
            "edge_ids": list(self.edge_ids),
            "classification": self.classification.value,
            "confidence": self.confidence.value,
            "entry_node_id": self.entry_node_id,
            "target_node_id": self.target_node_id,
            "summary": self.summary,
            "assumptions": list(self.assumptions),
        }


@dataclass(frozen=True)
class RemediationCandidate:
    """Proposed simulated security control with deterministic cost weight."""

    control_id: str
    title: str
    control_type: str
    target_resource: str
    cost_weight: int
    covered_path_ids: tuple[str, ...]
    target_edge_ids: tuple[str, ...]
    simulated_patch: dict[str, Any]
    rationale: str
    json_pointer: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "control_id": self.control_id,
            "title": self.title,
            "control_type": self.control_type,
            "target_resource": self.target_resource,
            "cost_weight": self.cost_weight,
            "covered_path_ids": list(self.covered_path_ids),
            "target_edge_ids": list(self.target_edge_ids),
            "simulated_patch": self.simulated_patch,
            "rationale": self.rationale,
            "json_pointer": self.json_pointer,
        }


@dataclass(frozen=True)
class RemediationPlan:
    """Output of Engine 5 weighted hitting-set solver and re-simulation."""

    status: SolverStatus
    status_reason: str
    total_cost: int
    selected_control_ids: tuple[str, ...]
    candidates: tuple[RemediationCandidate, ...]
    broken_path_ids: tuple[str, ...]
    residual_path_ids: tuple[str, ...]
    re_simulation_verified: bool
    limitations: tuple[str, ...] = ()
    optimization_scope: str = "CONFIRMED_AND_POTENTIAL_PATHS"
    targeted_paths_before: tuple[str, ...] = ()
    residual_targeted_paths: tuple[str, ...] = ()
    residual_indeterminate_paths: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status.value,
            "status_reason": self.status_reason,
            "total_cost": self.total_cost,
            "selected_control_ids": list(self.selected_control_ids),
            "candidates": [c.to_dict() for c in self.candidates],
            "broken_path_ids": list(self.broken_path_ids),
            "residual_path_ids": list(self.residual_path_ids),
            "re_simulation_verified": self.re_simulation_verified,
            "limitations": list(self.limitations),
            "optimization_scope": self.optimization_scope,
            "targeted_paths_before": list(self.targeted_paths_before),
            "residual_targeted_paths": list(self.residual_targeted_paths),
            "residual_indeterminate_paths": list(self.residual_indeterminate_paths),
        }


@dataclass(frozen=True)
class DetectionMatrixRow:
    """Engine 6 detection telemetry evaluation for a graph hop."""

    edge_id: str
    relation_type: str
    action_or_protocol: str
    management_event_status: DetectionStatus
    data_event_status: DetectionStatus
    required_fields_status: DetectionStatus
    rule_status: DetectionStatus
    overall_status: DetectionStatus
    matched_rules: tuple[str, ...] = ()
    notes: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "edge_id": self.edge_id,
            "relation_type": self.relation_type,
            "action_or_protocol": self.action_or_protocol,
            "management_event_status": self.management_event_status.value,
            "data_event_status": self.data_event_status.value,
            "required_fields_status": self.required_fields_status.value,
            "rule_status": self.rule_status.value,
            "overall_status": self.overall_status.value,
            "matched_rules": list(self.matched_rules),
            "notes": self.notes,
        }


@dataclass(frozen=True)
class Finding:
    """Stable security finding emitted by Engine 7."""

    finding_id: str
    engine: str
    rule_id: str
    title: str
    severity: Severity
    confidence: Confidence
    classification: Classification
    explanation: str
    recommendation: str
    evidence: dict[str, Any]
    provenance: Provenance
    affected_addresses: tuple[str, ...]
    sensitive: bool = False
    unknown: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "finding_id": self.finding_id,
            "engine": self.engine,
            "rule_id": self.rule_id,
            "title": self.title,
            "severity": self.severity.value,
            "confidence": self.confidence.value,
            "classification": self.classification.value,
            "explanation": self.explanation,
            "recommendation": self.recommendation,
            "evidence": self.evidence,
            "provenance": self.provenance.to_dict(),
            "affected_addresses": list(self.affected_addresses),
            "sensitive": self.sensitive,
            "unknown": self.unknown,
        }


@dataclass(frozen=True)
class Diagnostic:
    """Non-fatal diagnostic/caveat emitted during compilation or analysis."""

    code: str
    engine: str
    message: str
    json_pointer: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "code": self.code,
            "engine": self.engine,
            "message": self.message,
            "json_pointer": self.json_pointer,
        }


@dataclass(frozen=True)
class SimulatedBlockedEdge:
    """Explicit simulation record preserving removed edge identity and remediation proof."""

    id: str
    source_id: str
    target_id: str
    relation_type: str
    original_decision: str
    simulated_decision: str
    applied_control_id: str
    applied_control_ids: tuple[str, ...]
    provenance: Provenance
    supporting_evidence: dict[str, Any]
    classification: Classification = Classification.CONFIRMED_IN_MODEL
    confidence: Confidence = Confidence.HIGH
    protocol: str | None = None
    port: int | None = None
    action: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "source_id": self.source_id,
            "target_id": self.target_id,
            "relation_type": self.relation_type,
            "original_decision": self.original_decision,
            "simulated_decision": self.simulated_decision,
            "decision": self.simulated_decision,
            "classification": self.classification.value,
            "confidence": self.confidence.value,
            "applied_control_id": self.applied_control_id,
            "applied_control_ids": list(self.applied_control_ids),
            "provenance": self.provenance.to_dict(),
            "supporting_evidence": self.supporting_evidence,
            "protocol": self.protocol,
            "port": self.port,
            "action": self.action,
        }


@dataclass(frozen=True)
class RemediationPatch:
    """Virtual simulation override instructions passed during Engine 5 re-sim."""

    blocked_sg_rules: frozenset[str] = frozenset()
    blocked_nacl_paths: frozenset[str] = frozenset()
    restricted_iam_policies: frozenset[str] = frozenset()
    restricted_public_ips: frozenset[str] = frozenset()
    blocked_s3_public_buckets: frozenset[str] = frozenset()
    blocked_assume_roles: frozenset[str] = frozenset()
    added_boundary_principals: frozenset[str] = frozenset()
