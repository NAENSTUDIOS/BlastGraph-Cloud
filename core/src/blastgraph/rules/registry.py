"""Deterministic, versioned AWS service security rule registry & coverage catalog."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from blastgraph.models import Confidence, Severity

RULE_REGISTRY_VERSION = "1.0.0"


@dataclass(frozen=True)
class SecurityRule:
    """Versioned service-specific security rule contract."""

    rule_id: str
    version: str
    aws_service: str
    terraform_resource_type: str
    control_category: str
    attributes: tuple[str, ...]
    severity: Severity
    confidence: Confidence
    evidence_requirements: tuple[str, ...]
    context_aware_recommendation: str
    remediation_eligibility: str
    documented_limitations: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "version": self.version,
            "aws_service": self.aws_service,
            "terraform_resource_type": self.terraform_resource_type,
            "control_category": self.control_category,
            "attributes": list(self.attributes),
            "severity": self.severity.value,
            "confidence": self.confidence.value,
            "evidence_requirements": list(self.evidence_requirements),
            "context_aware_recommendation": self.context_aware_recommendation,
            "remediation_eligibility": self.remediation_eligibility,
            "documented_limitations": self.documented_limitations,
        }


_RULES: tuple[SecurityRule, ...] = (
    SecurityRule(
        rule_id="BG-PATH-CONFIRMED-001",
        version="1.0.0",
        aws_service="Attack Graph (Cross-Service)",
        terraform_resource_type="multi-resource-path",
        control_category="attack_path_exposure",
        attributes=("route_table", "network_acl", "security_group", "iam_policy", "trust_policy"),
        severity=Severity.CRITICAL,
        confidence=Confidence.HIGH,
        evidence_requirements=(
            "ordered node_ids",
            "edge_ids",
            "per-hop rule_trace & json_pointers",
        ),
        context_aware_recommendation="Synthesized dynamically from affected path edges and rule traces.",
        remediation_eligibility="ELIGIBLE_ENGINE_5",
        documented_limitations="Models static Terraform plan subset only; never claims live AWS exploitability.",
    ),
    SecurityRule(
        rule_id="BG-PATH-POTENTIAL-001",
        version="1.0.0",
        aws_service="Attack Graph (Cross-Service)",
        terraform_resource_type="multi-resource-path",
        control_category="attack_path_exposure",
        attributes=("condition", "wildcard_principal", "heuristic_assumption"),
        severity=Severity.HIGH,
        confidence=Confidence.MEDIUM,
        evidence_requirements=("assumptions", "edge_ids", "json_pointers"),
        context_aware_recommendation="Verify scoped IAM/resource policy conditions before provisioning.",
        remediation_eligibility="ELIGIBLE_ENGINE_5",
        documented_limitations="Relies on static assumptions where runtime condition values are external.",
    ),
    SecurityRule(
        rule_id="BG-PATH-INDET-001",
        version="1.0.0",
        aws_service="Attack Graph (Cross-Service)",
        terraform_resource_type="multi-resource-path",
        control_category="uncertainty_boundary",
        attributes=("after_unknown", "sensitive_marker"),
        severity=Severity.MEDIUM,
        confidence=Confidence.LOW,
        evidence_requirements=("unknown_paths", "assumptions"),
        context_aware_recommendation="Resolve after_unknown attributes or inspect redacted policies offline.",
        remediation_eligibility="EXCLUDED_FROM_OPTIMIZATION_SCOPE",
        documented_limitations="Indeterminate paths are never promoted to confirmed or silently cleared.",
    ),
    SecurityRule(
        rule_id="BG-IAM-WILD-001",
        version="1.0.0",
        aws_service="AWS IAM",
        terraform_resource_type="aws_iam_role_policy | aws_iam_user_policy | aws_iam_policy",
        control_category="least_privilege",
        attributes=(
            "policy.Statement[].Effect",
            "policy.Statement[].Action",
            "policy.Statement[].Resource",
        ),
        severity=Severity.CRITICAL,
        confidence=Confidence.HIGH,
        evidence_requirements=(
            "policy JSON Pointer",
            "statement index with Action='*' and Resource='*'",
        ),
        context_aware_recommendation="Replace full wildcard Action/Resource Allow with explicit least-privilege statements.",
        remediation_eligibility="ELIGIBLE_ENGINE_5",
        documented_limitations="Evaluates static JSON policy documents only.",
    ),
    SecurityRule(
        rule_id="BG-IAM-WILD-002",
        version="1.0.0",
        aws_service="AWS IAM",
        terraform_resource_type="aws_iam_role_policy | aws_iam_user_policy | aws_iam_policy",
        control_category="least_privilege",
        attributes=("policy.Statement[].Action", "policy.Statement[].Resource"),
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        evidence_requirements=("policy JSON Pointer", "service wildcard action list"),
        context_aware_recommendation="Scope IAM actions to required verbs and target specific resource ARNs.",
        remediation_eligibility="ELIGIBLE_ENGINE_5",
        documented_limitations="Evaluates supported static IAM subset only.",
    ),
    SecurityRule(
        rule_id="BG-IAM-ESC-001",
        version="1.0.0",
        aws_service="AWS IAM",
        terraform_resource_type="aws_iam_role_policy | aws_iam_user_policy | aws_iam_policy",
        control_category="privilege_escalation",
        attributes=("policy.Statement[].Action", "policy.Statement[].Resource"),
        severity=Severity.HIGH,
        confidence=Confidence.MEDIUM,
        evidence_requirements=("escalation action match", "policy JSON Pointer"),
        context_aware_recommendation="Restrict iam:PassRole and role/policy mutation verbs with explicit ARNs and iam:PassedToService.",
        remediation_eligibility="MANUAL_OR_BOUNDARY",
        documented_limitations="Heuristic static detection of escalation-capable IAM verbs.",
    ),
    SecurityRule(
        rule_id="BG-IAM-TRUST-001",
        version="1.0.0",
        aws_service="AWS IAM",
        terraform_resource_type="aws_iam_role",
        control_category="trust_policy",
        attributes=("assume_role_policy.Statement[].Principal",),
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        evidence_requirements=("assume_role_policy JSON Pointer", "wildcard/root Principal"),
        context_aware_recommendation="Restrict trust Principal to exact workload identities and require ExternalId/SourceArn conditions.",
        remediation_eligibility="ELIGIBLE_ENGINE_5",
        documented_limitations="Account root trust with custom dynamic conditions may mark INDETERMINATE.",
    ),
    SecurityRule(
        rule_id="BG-IAM-UNK-002",
        version="1.0.0",
        aws_service="AWS IAM",
        terraform_resource_type="aws_iam_*",
        control_category="uncertainty_boundary",
        attributes=("policy (after_unknown/sensitive)",),
        severity=Severity.MEDIUM,
        confidence=Confidence.LOW,
        evidence_requirements=("unknown/redacted JSON Pointer",),
        context_aware_recommendation="Inspect concrete policy JSON offline before deploying.",
        remediation_eligibility="MANUAL_INSPECTION",
        documented_limitations="Redacted or after_unknown policy documents are never assumed safe.",
    ),
    SecurityRule(
        rule_id="BG-RDS-UNENC-001",
        version="1.0.0",
        aws_service="Amazon RDS",
        terraform_resource_type="aws_db_instance | aws_rds_cluster",
        control_category="data_encryption_at_rest",
        attributes=("storage_encrypted", "kms_key_id"),
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        evidence_requirements=("resource address", "storage_encrypted attribute pointer"),
        context_aware_recommendation="Enable RDS encryption at rest (storage_encrypted = true) using a dedicated KMS CMK.",
        remediation_eligibility="MANUAL_TERRAFORM_CHANGE",
        documented_limitations="Evaluated when storage_encrypted is explicitly false or after_unknown; omitted attributes depend on AWS defaults.",
    ),
    SecurityRule(
        rule_id="BG-KMS-ROT-001",
        version="1.0.0",
        aws_service="AWS KMS",
        terraform_resource_type="aws_kms_key",
        control_category="cryptographic_hygiene",
        attributes=("enable_key_rotation",),
        severity=Severity.MEDIUM,
        confidence=Confidence.HIGH,
        evidence_requirements=("aws_kms_key address", "enable_key_rotation JSON Pointer"),
        context_aware_recommendation="Set enable_key_rotation = true on symmetric AWS KMS CMKs.",
        remediation_eligibility="MANUAL_TERRAFORM_CHANGE",
        documented_limitations="Asymmetric/HMAC KMS keys do not support automatic AWS key rotation; check key_spec if non-symmetric.",
    ),
    SecurityRule(
        rule_id="BG-EC2-IMDS-001",
        version="1.0.0",
        aws_service="Amazon EC2",
        terraform_resource_type="aws_instance | aws_launch_template",
        control_category="instance_metadata_hardening",
        attributes=("metadata_options.http_endpoint", "metadata_options.http_tokens"),
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        evidence_requirements=("metadata_options block", "http_tokens == 'optional'"),
        context_aware_recommendation="Require IMDSv2 session tokens by setting metadata_options.http_tokens = 'required'.",
        remediation_eligibility="MANUAL_TERRAFORM_CHANGE",
        documented_limitations="Checked when metadata_options is explicitly configured in the Terraform plan.",
    ),
    SecurityRule(
        rule_id="BG-S3-HTTP-001",
        version="1.0.0",
        aws_service="Amazon S3",
        terraform_resource_type="aws_s3_bucket_policy",
        control_category="transport_encryption",
        attributes=("policy.Statement[].Condition.Bool['aws:SecureTransport']",),
        severity=Severity.MEDIUM,
        confidence=Confidence.HIGH,
        evidence_requirements=(
            "aws_s3_bucket_policy JSON Pointer",
            "absence of SecureTransport deny",
        ),
        context_aware_recommendation="Add an explicit Effect='Deny' statement with Bool {'aws:SecureTransport': 'false'} to S3 bucket policy.",
        remediation_eligibility="MANUAL_TERRAFORM_CHANGE",
        documented_limitations="Checked when an explicit aws_s3_bucket_policy resource is present in the plan.",
    ),
    SecurityRule(
        rule_id="BG-DET-GAP-001",
        version="1.0.0",
        aws_service="AWS CloudTrail / VPC Flow Logs",
        terraform_resource_type="telemetry_fixture",
        control_category="detection_coverage",
        attributes=(
            "cloudtrail_trails",
            "vpc_flow_logs",
            "required_fields_logged",
            "detection_rules",
        ),
        severity=Severity.MEDIUM,
        confidence=Confidence.HIGH,
        evidence_requirements=("edge_id", "overall_status", "matched_rules"),
        context_aware_recommendation="Enable CloudTrail management/data events, VPC Flow Logs, and matching detection rules.",
        remediation_eligibility="TELEMETRY_CONFIGURATION",
        documented_limitations="Evaluated strictly against user-supplied synthetic telemetry fixtures.",
    ),
    SecurityRule(
        rule_id="BG-PLAN-UNK-001",
        version="1.0.0",
        aws_service="Terraform Compiler",
        terraform_resource_type="plan_wide",
        control_category="uncertainty_boundary",
        attributes=("change.after_unknown",),
        severity=Severity.INFO,
        confidence=Confidence.LOW,
        evidence_requirements=("unknown_paths list",),
        context_aware_recommendation="Review unresolved after_unknown attributes via concrete variables or post-apply validation.",
        remediation_eligibility="INFORMATIONAL",
        documented_limitations="Unknown values are never defaulted to safe or false.",
    ),
)

RULE_REGISTRY: dict[str, SecurityRule] = {r.rule_id: r for r in _RULES}


def get_rule(rule_id: str) -> SecurityRule | None:
    """Return versioned rule definition by ID."""
    return RULE_REGISTRY.get(rule_id)


SERVICE_COVERAGE_CATALOG: tuple[dict[str, Any], ...] = (
    {
        "aws_service": "Amazon VPC (Networking)",
        "resource_types": [
            "aws_vpc",
            "aws_subnet",
            "aws_internet_gateway",
            "aws_nat_gateway",
            "aws_route_table",
            "aws_main_route_table_association",
            "aws_route",
            "aws_route_table_association",
        ],
        "support_status": "FULLY_IMPLEMENTED_IN_SCOPE",
        "analyzed_attributes": [
            "cidr_block",
            "vpc_id",
            "map_public_ip_on_launch",
            "route / destination_cidr_block",
            "gateway_id",
            "nat_gateway_id",
            "subnet_id",
            "route_table_id",
        ],
        "limitations": "Static CIDR overlap routing & explicit IGW/NAT/local targets only; BGP/TGW peering requires explicit route entries.",
    },
    {
        "aws_service": "Amazon VPC Security Groups & NACLs",
        "resource_types": [
            "aws_security_group",
            "aws_security_group_rule",
            "aws_vpc_security_group_ingress_rule",
            "aws_vpc_security_group_egress_rule",
            "aws_network_acl",
            "aws_network_acl_rule",
            "aws_network_acl_association",
        ],
        "support_status": "FULLY_IMPLEMENTED_IN_SCOPE",
        "analyzed_attributes": [
            "ingress",
            "egress",
            "protocol/ip_protocol",
            "from_port",
            "to_port",
            "cidr_blocks/cidr_ipv4/cidr_ipv6",
            "security_groups/referenced_security_group_id",
            "rule_number",
            "rule_action",
            "subnet_id / network_acl_id",
        ],
        "limitations": "Evaluates stateless NACL forward + 1024-65535 ephemeral return traffic and stateful SG ingress/egress.",
    },
    {
        "aws_service": "Amazon VPC Endpoints",
        "resource_types": ["aws_vpc_endpoint"],
        "support_status": "RECOGNIZED_ONLY",
        "analyzed_attributes": ["vpc_id", "subnet_ids", "security_group_ids"],
        "limitations": "Indexed in IR for placement/topology; custom endpoint policy intersections not yet evaluated as data gates.",
    },
    {
        "aws_service": "AWS IAM Identities & Policies",
        "resource_types": [
            "aws_iam_role",
            "aws_iam_user",
            "aws_iam_role_policy",
            "aws_iam_user_policy",
            "aws_iam_policy",
            "aws_iam_role_policy_attachment",
            "aws_iam_user_policy_attachment",
            "aws_organizations_policy",
        ],
        "support_status": "FULLY_IMPLEMENTED_IN_SCOPE",
        "analyzed_attributes": [
            "assume_role_policy",
            "permissions_boundary",
            "inline_policy",
            "managed_policy",
            "Effect",
            "Action/NotAction",
            "Resource/NotResource",
            "Principal/NotPrincipal",
            "Condition subset",
            "SCP",
        ],
        "limitations": "Supports Bool(aws:SecureTransport), StringEquals/StringLike(static), IpAddress(CIDR); unsupported conditions/variables return INDETERMINATE.",
    },
    {
        "aws_service": "Amazon EC2 Compute",
        "resource_types": ["aws_instance", "aws_launch_template"],
        "support_status": "FULLY_IMPLEMENTED_IN_SCOPE",
        "analyzed_attributes": [
            "subnet_id",
            "associate_public_ip_address",
            "vpc_security_group_ids",
            "metadata_options.http_tokens",
            "metadata_options.http_endpoint",
        ],
        "limitations": "IMDS check applies when metadata_options is present; instance profiles via IAM roles require explicit IAM linkage.",
    },
    {
        "aws_service": "AWS Lambda",
        "resource_types": ["aws_lambda_function"],
        "support_status": "PARTIAL",
        "analyzed_attributes": [
            "role",
            "vpc_config.subnet_ids",
            "vpc_config.security_group_ids",
            "function_name",
            "runtime",
        ],
        "limitations": "Models execution role attachment and VPC lateral reachability; Function URLs/event-source invoke permissions are not yet modeled as public ingress.",
    },
    {
        "aws_service": "Amazon RDS",
        "resource_types": ["aws_db_instance", "aws_rds_cluster", "aws_db_subnet_group"],
        "support_status": "FULLY_IMPLEMENTED_IN_SCOPE",
        "analyzed_attributes": [
            "publicly_accessible",
            "db_subnet_group_name",
            "vpc_security_group_ids",
            "engine",
            "port",
            "storage_encrypted",
            "password (redacted)",
        ],
        "limitations": "Models DB port reachability, encryption check on explicit storage_encrypted, and password redaction; parameter group SSL enforcement not yet parsed.",
    },
    {
        "aws_service": "Amazon S3",
        "resource_types": [
            "aws_s3_bucket",
            "aws_s3_bucket_acl",
            "aws_s3_bucket_public_access_block",
            "aws_s3_bucket_policy",
        ],
        "support_status": "FULLY_IMPLEMENTED_IN_SCOPE",
        "analyzed_attributes": [
            "acl",
            "block_public_acls",
            "ignore_public_acls",
            "block_public_policy",
            "restrict_public_buckets",
            "policy (Principal, Effect, Condition, SecureTransport)",
        ],
        "limitations": "Separate aws_s3_bucket_server_side_encryption_configuration resource not yet required when omitted.",
    },
    {
        "aws_service": "AWS KMS",
        "resource_types": ["aws_kms_key"],
        "support_status": "FULLY_IMPLEMENTED_IN_SCOPE",
        "analyzed_attributes": ["policy", "enable_key_rotation"],
        "limitations": "Rotation check assumes symmetric CMK when enable_key_rotation is explicitly false.",
    },
    {
        "aws_service": "Secrets / DynamoDB / SQS Targets",
        "resource_types": ["aws_secretsmanager_secret", "aws_dynamodb_table", "aws_sqs_queue"],
        "support_status": "PARTIAL",
        "analyzed_attributes": ["policy (SQS)", "IAM target actions", "critical asset flagging"],
        "limitations": "Evaluated as critical data targets via Engine 2/4 IAM & resource policies; table/secret CMK & PITR attributes not yet independently flagged.",
    },
)
