"""Deterministic IAM evaluator for BlastGraph's documented AWS IAM subset."""

from __future__ import annotations

import fnmatch
import ipaddress
from dataclasses import dataclass
from typing import Any

from blastgraph.compiler.compiler import CompiledPlan
from blastgraph.models import (
    Confidence,
    IamDecision,
    Identity,
    Permission,
    RemediationPatch,
    Severity,
    is_unknown_value,
)

SUPPORTED_IAM_SEMANTIC_SUBSET: dict[str, Any] = {
    "policy_types": [
        "identity_inline",
        "identity_managed",
        "resource_policy (S3, KMS, SQS)",
        "trust_policy (AssumeRole)",
        "permissions_boundary",
        "scp (Organization Service Control Policy)",
    ],
    "supported_elements": [
        "Effect (Allow / Deny)",
        "Action / NotAction (case-insensitive glob wildcard matching)",
        "Resource / NotResource (glob wildcard matching)",
        "Principal / NotPrincipal (trust & resource policies)",
        "Condition subset: Bool(aws:SecureTransport), StringEquals/StringLike(static context), IpAddress(static CIDR)",
    ],
    "explicit_deny_precedence": True,
    "unsupported_or_unknown_behavior": "Returns INDETERMINATE; never claims full AWS IAM parity.",
}

KNOWN_AWS_MANAGED_POLICIES: dict[str, dict[str, Any]] = {
    "arn:aws:iam::aws:policy/AdministratorAccess": {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}],
    },
    "arn:aws:iam::aws:policy/PowerUserAccess": {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "NotAction": ["iam:*", "organizations:*", "account:*"],
                "Resource": "*",
            }
        ],
    },
    "arn:aws:iam::aws:policy/ReadOnlyAccess": {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": [
                    "s3:Get*",
                    "s3:List*",
                    "ec2:Describe*",
                    "rds:Describe*",
                    "secretsmanager:Describe*",
                ],
                "Resource": "*",
            }
        ],
    },
    "arn:aws:iam::aws:policy/AmazonS3FullAccess": {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "s3:*", "Resource": "*"}],
    },
    "arn:aws:iam::aws:policy/AmazonS3ReadOnlyAccess": {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": ["s3:Get*", "s3:List*"], "Resource": "*"}],
    },
    "arn:aws:iam::aws:policy/IAMFullAccess": {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "iam:*", "Resource": "*"}],
    },
    "arn:aws:iam::aws:policy/SecretsManagerReadWrite": {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "secretsmanager:*", "Resource": "*"}],
    },
    "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole": {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"],
                "Resource": "*",
            }
        ],
    },
}

ESCALATION_ACTIONS: frozenset[str] = frozenset(
    {
        "iam:passrole",
        "iam:putrolepolicy",
        "iam:attachrolepolicy",
        "iam:createpolicyversion",
        "iam:setdefaultpolicyversion",
        "iam:updateassumerolepolicy",
        "sts:assumerole",
    }
)


@dataclass(frozen=True)
class IamEvaluation:
    """Result of evaluating one IAM principal -> action -> resource access request."""

    principal_id: str
    action: str
    resource: str
    decision: IamDecision
    rule_trace: tuple[str, ...]
    json_pointers: tuple[str, ...]
    assumptions: tuple[str, ...] = ()
    excessive_privileges: tuple[str, ...] = ()


@dataclass(frozen=True)
class IamHygieneFinding:
    """Excessive privilege or non-human identity risk detected directly by Engine 2."""

    rule_id: str
    title: str
    severity: Severity
    confidence: Confidence
    resource_address: str
    json_pointer: str
    explanation: str
    recommendation: str
    is_indeterminate: bool = False


@dataclass(frozen=True)
class IamGovernanceReport:
    """Aggregate IAM governance analysis over a CompiledPlan."""

    hygiene_findings: tuple[IamHygieneFinding, ...]
    non_human_identities: tuple[str, ...]


def _as_str_list(val: Any) -> list[str]:
    if isinstance(val, str):
        return [val]
    if isinstance(val, list):
        return [str(x) for x in val if isinstance(x, str)]
    return []


def _match_action(patterns: list[str], action: str, negated: bool = False) -> bool:
    act_low = action.lower()
    matched = any(fnmatch.fnmatchcase(act_low, pat.lower()) for pat in patterns)
    return (not matched) if negated else matched


def _match_resource(
    patterns: list[str], resource_candidates: tuple[str, ...], negated: bool = False
) -> bool:
    matched = any(
        fnmatch.fnmatchcase(res.lower(), pat.lower())
        for pat in patterns
        for res in resource_candidates
    )
    return (not matched) if negated else matched


def _fully_denied_in_document(stmts: list[Any], actions: list[str]) -> bool:
    """True when an unconditional Deny on Resource '*' in the same document covers every action."""
    if not actions:
        return False
    for other in stmts:
        if not isinstance(other, dict) or other.get("Effect") != "Deny" or other.get("Condition"):
            continue
        if "NotAction" in other or "NotResource" in other:
            continue
        if "*" not in _as_str_list(other.get("Resource")):
            continue
        d_acts = _as_str_list(other.get("Action"))
        if d_acts and all(_match_action(d_acts, a) for a in actions):
            return True
    return False


def _extract_principals(stmt: dict[str, Any]) -> tuple[list[str], bool]:
    """Return (principal_patterns, is_not_principal)."""
    if "NotPrincipal" in stmt:
        raw = stmt["NotPrincipal"]
        neg = True
    elif "Principal" in stmt:
        raw = stmt["Principal"]
        neg = False
    else:
        return ["*"], False

    if raw == "*":
        return ["*"], neg
    if isinstance(raw, str):
        return [raw], neg
    if isinstance(raw, dict):
        items: list[str] = []
        for vals in raw.values():
            items.extend(_as_str_list(vals))
        return items, neg
    return [], neg


def _match_principal(stmt: dict[str, Any], principal_candidates: tuple[str, ...]) -> bool:
    patterns, negated = _extract_principals(stmt)
    if not patterns:
        return False
    matched = any(
        pat == "*" or fnmatch.fnmatchcase(cand.lower(), pat.lower())
        for pat in patterns
        for cand in principal_candidates
    )
    return (not matched) if negated else matched


def _evaluate_condition(condition: Any, context: dict[str, Any] | None = None) -> tuple[str, str]:
    """Evaluate supported IAM condition subset.

    Returns ("MATCH" | "NO_MATCH" | "INDETERMINATE", reason).
    """
    if not condition:
        return "MATCH", "unconditional"
    if not isinstance(condition, dict):
        return "INDETERMINATE", "malformed_condition_block"

    ctx = context or {}
    for op, cond_map in condition.items():
        if not isinstance(cond_map, dict):
            return "INDETERMINATE", f"unsupported_condition_operator:{op}"

        if op == "Bool":
            for key, expected in cond_map.items():
                if key not in ctx:
                    return "INDETERMINATE", f"missing_condition_context:{key}"
                exp_val = str(expected).lower() == "true"
                if bool(ctx[key]) != exp_val:
                    return "NO_MATCH", f"bool_mismatch:{key}"
        elif op in {"StringEquals", "StringLike"}:
            for key, expected in cond_map.items():
                if key not in ctx:
                    return "INDETERMINATE", f"missing_condition_context:{key}"
                actual = str(ctx[key])
                candidates = _as_str_list(expected)
                if op == "StringEquals":
                    if actual not in candidates:
                        return "NO_MATCH", f"string_equals_mismatch:{key}"
                else:
                    if not any(fnmatch.fnmatchcase(actual, c) for c in candidates):
                        return "NO_MATCH", f"string_like_mismatch:{key}"
        elif op == "IpAddress":
            for key, expected in cond_map.items():
                if key not in ctx:
                    return "INDETERMINATE", f"missing_condition_context:{key}"
                try:
                    src_ip = ipaddress.ip_address(str(ctx[key]))
                    nets = [ipaddress.ip_network(c, strict=False) for c in _as_str_list(expected)]
                    if not any(src_ip in n for n in nets):
                        return "NO_MATCH", f"ip_mismatch:{key}"
                except ValueError:
                    return "INDETERMINATE", f"invalid_ip_condition:{key}"
        else:
            return "INDETERMINATE", f"unsupported_condition_operator:{op}"

    return "MATCH", "supported_conditions_satisfied"


def _evaluate_policy_doc(
    doc: dict[str, Any],
    action: str,
    resource_candidates: tuple[str, ...],
    principal_candidates: tuple[str, ...] | None,
    check_principal: bool,
    label: str,
    pointer: str,
    context: dict[str, Any] | None = None,
) -> tuple[bool, bool, bool, list[str], list[str], list[str]]:
    """Evaluate a single policy document.

    Returns (has_explicit_deny, has_allow, has_indeterminate, trace, pointers, assumptions).
    """
    stmts_raw = doc.get("Statement", [])
    stmts = [stmts_raw] if isinstance(stmts_raw, dict) else stmts_raw
    if not isinstance(stmts, list):
        return (
            False,
            False,
            True,
            [f"{label}:malformed_statements"],
            [pointer],
            ["Malformed IAM Statement"],
        )

    has_deny = False
    has_allow = False
    has_indet = False
    trace: list[str] = []
    pointers: list[str] = []
    assumptions: list[str] = []

    for idx, stmt in enumerate(stmts):
        if not isinstance(stmt, dict):
            has_indet = True
            trace.append(f"{label}[{idx}]:non_dict_statement")
            pointers.append(pointer)
            continue

        effect = str(stmt.get("Effect", "")).strip()
        if effect not in {"Allow", "Deny"}:
            has_indet = True
            trace.append(f"{label}[{idx}]:unknown_effect")
            pointers.append(pointer)
            continue

        if check_principal and principal_candidates is not None:
            if not _match_principal(stmt, principal_candidates):
                continue

        if "Action" in stmt:
            act_match = _match_action(_as_str_list(stmt["Action"]), action, negated=False)
        elif "NotAction" in stmt:
            act_match = _match_action(_as_str_list(stmt["NotAction"]), action, negated=True)
        else:
            act_match = False
        if not act_match:
            continue

        if "Resource" in stmt:
            res_match = _match_resource(
                _as_str_list(stmt["Resource"]), resource_candidates, negated=False
            )
        elif "NotResource" in stmt:
            res_match = _match_resource(
                _as_str_list(stmt["NotResource"]), resource_candidates, negated=True
            )
        else:
            # Trust policies frequently omit Resource
            res_match = check_principal
        if not res_match:
            continue

        cond_status, cond_reason = _evaluate_condition(stmt.get("Condition"), context=context)
        if cond_status == "NO_MATCH":
            continue
        if cond_status == "INDETERMINATE":
            has_indet = True
            trace.append(f"{label}[{idx}]:{effect}:INDETERMINATE({cond_reason})")
            pointers.append(pointer)
            assumptions.append(
                f"Condition '{cond_reason}' on {label}[{idx}] requires runtime context."
            )
            continue

        sid = stmt.get("Sid") or f"stmt_{idx}"
        if effect == "Deny":
            has_deny = True
            trace.append(f"{label}[{sid}]:EXPLICIT_DENY")
            pointers.append(pointer)
        else:
            has_allow = True
            trace.append(f"{label}[{sid}]:ALLOW")
            pointers.append(pointer)

    return has_deny, has_allow, has_indet, trace, pointers, assumptions


def _resolve_identity_policies(
    identity: Identity,
    compiled: CompiledPlan,
    patch: RemediationPatch | None,
) -> tuple[list[Permission], list[Permission], list[str], list[str]]:
    """Return (identity_policies, boundary_policies, unknown_reasons, pointers)."""
    perm_by_addr = {p.address: p for p in compiled.permissions}
    id_policies: list[Permission] = []
    boundary_policies: list[Permission] = []
    unknown_reasons: list[str] = []
    pointers: list[str] = []

    for ref in identity.inline_policy_refs:
        if patch and ref in patch.restricted_iam_policies:
            continue
        if ref in perm_by_addr:
            id_policies.append(perm_by_addr[ref])
        else:
            unknown_reasons.append(f"missing_inline_policy:{ref}")
            pointers.append(identity.provenance.json_pointer)

    for ref in identity.attached_policy_refs:
        if patch and ref in patch.restricted_iam_policies:
            continue
        if ref in perm_by_addr:
            id_policies.append(perm_by_addr[ref])
        elif ref in KNOWN_AWS_MANAGED_POLICIES:
            id_policies.append(
                Permission(
                    id=f"perm:aws_managed:{ref}",
                    address=ref,
                    policy_kind="identity_managed",
                    target_ref=identity.address,
                    document=KNOWN_AWS_MANAGED_POLICIES[ref],
                    provenance=identity.provenance,
                )
            )
        else:
            unknown_reasons.append(f"unmodeled_managed_policy:{ref}")
            pointers.append(identity.provenance.json_pointer)

    if identity.permission_boundary_ref:
        bref = identity.permission_boundary_ref
        if bref == "__UNKNOWN_BOUNDARY__":
            unknown_reasons.append("after_unknown_permission_boundary")
            pointers.append(identity.provenance.json_pointer)
        elif bref in perm_by_addr:
            boundary_policies.append(perm_by_addr[bref])
        elif bref in KNOWN_AWS_MANAGED_POLICIES:
            boundary_policies.append(
                Permission(
                    id=f"perm:boundary:{bref}",
                    address=bref,
                    policy_kind="boundary",
                    target_ref=identity.address,
                    document=KNOWN_AWS_MANAGED_POLICIES[bref],
                    provenance=identity.provenance,
                )
            )
        else:
            unknown_reasons.append(f"unmodeled_permission_boundary:{bref}")
            pointers.append(identity.provenance.json_pointer)

    if patch and identity.address in patch.added_boundary_principals:
        boundary_policies.append(
            Permission(
                id=f"perm:simulated_boundary:{identity.address}",
                address=f"simulated.boundary.{identity.address}",
                policy_kind="boundary",
                target_ref=identity.address,
                document={
                    "Version": "2012-10-17",
                    "Statement": [
                        {
                            "Sid": "SimulatedLeastPrivilegeDenySensitiveData",
                            "Effect": "Deny",
                            "Action": [
                                "s3:GetObject",
                                "s3:PutObject",
                                "secretsmanager:GetSecretValue",
                                "kms:Decrypt",
                                "iam:PassRole",
                                "iam:PutRolePolicy",
                                "iam:AttachRolePolicy",
                            ],
                            "Resource": "*",
                        }
                    ],
                },
                provenance=identity.provenance,
            )
        )

    return id_policies, boundary_policies, unknown_reasons, pointers


def _asset_resource_candidates(asset_address: str, compiled: CompiledPlan) -> tuple[str, ...]:
    candidates = [asset_address, "*"]
    for a in compiled.assets:
        if a.address == asset_address:
            for key in ("arn", "bucket", "id", "name"):
                v = a.attributes.get(key)
                if isinstance(v, str) and v and not is_unknown_value(v):
                    candidates.append(v)
                    if a.resource_type == "aws_s3_bucket":
                        candidates.append(f"arn:aws:s3:::{v}")
                        candidates.append(f"arn:aws:s3:::{v}/*")
            if a.resource_type == "aws_s3_bucket" and a.name:
                candidates.append(f"arn:aws:s3:::{a.name}")
                candidates.append(f"arn:aws:s3:::{a.name}/*")
    return tuple(dict.fromkeys(candidates))


def evaluate_iam_access(
    identity: Identity,
    action: str,
    target_resource: str,
    compiled: CompiledPlan,
    context: dict[str, Any] | None = None,
    patch: RemediationPatch | None = None,
) -> IamEvaluation:
    """Evaluate effective IAM decision across identity, resource, boundary, and SCP layers."""
    id_policies, boundary_policies, unknown_reasons, pointers = _resolve_identity_policies(
        identity, compiled, patch
    )
    if patch and identity.address in patch.restricted_iam_policies:
        id_policies = []
        unknown_reasons = [
            u
            for u in unknown_reasons
            if not u.startswith(("missing_inline_policy:", "unmodeled_managed_policy:"))
        ]
    resource_policies = [
        p
        for p in compiled.permissions
        if p.policy_kind == "resource" and p.target_ref == target_resource
    ]
    scp_policies = [p for p in compiled.permissions if p.policy_kind == "scp"]

    res_candidates = _asset_resource_candidates(target_resource, compiled)
    principal_candidates_list = [
        identity.address,
        identity.name,
        f"arn:aws:iam::123456789012:role/{identity.name}",
        f"arn:aws:iam::123456789012:user/{identity.name}",
    ]
    if identity.arn:
        principal_candidates_list.append(identity.arn)
    principal_candidates = tuple(dict.fromkeys(principal_candidates_list))

    trace: list[str] = []
    assumptions: list[str] = []
    all_pointers: list[str] = list(pointers)

    def _eval_layer(
        policies: list[Permission],
        check_principal: bool,
        layer_name: str,
    ) -> tuple[bool, bool, bool]:
        deny = False
        allow = False
        indet = False
        for pol in policies:
            if pol.unknown or pol.sensitive or pol.document is None:
                indet = True
                reason = "sensitive_redacted" if pol.sensitive else "after_unknown_or_unparsed"
                trace.append(f"{layer_name}({pol.address}):INDETERMINATE({reason})")
                all_pointers.append(pol.provenance.json_pointer)
                assumptions.append(f"Policy {pol.address} is {reason}.")
                continue
            d, a, i, t, pts, asmp = _evaluate_policy_doc(
                pol.document,
                action=action,
                resource_candidates=res_candidates,
                principal_candidates=principal_candidates,
                check_principal=check_principal,
                label=pol.address,
                pointer=pol.provenance.json_pointer,
                context=context,
            )
            deny = deny or d
            allow = allow or a
            indet = indet or i
            trace.extend(t)
            all_pointers.extend(pts)
            assumptions.extend(asmp)
        return deny, allow, indet

    id_deny, id_allow, id_indet = _eval_layer(id_policies, False, "identity")
    res_deny, res_allow, res_indet = _eval_layer(resource_policies, True, "resource")
    bnd_deny, bnd_allow, bnd_indet = _eval_layer(boundary_policies, False, "boundary")
    scp_deny, scp_allow, scp_indet = _eval_layer(scp_policies, False, "scp")

    # 1. Explicit Deny across ANY layer unconditionally overrides everything
    if id_deny or res_deny or bnd_deny or scp_deny:
        return IamEvaluation(
            principal_id=identity.id,
            action=action,
            resource=target_resource,
            decision=IamDecision.EXPLICIT_DENY,
            rule_trace=tuple(trace),
            json_pointers=tuple(dict.fromkeys(all_pointers)),
            assumptions=tuple(dict.fromkeys(assumptions)),
        )

    # 2. Unknown/indeterminate policies or unmodeled managed ARNs prevent safe ALLOW/DENY certainty
    if unknown_reasons or id_indet or res_indet or bnd_indet or scp_indet:
        for u in unknown_reasons:
            trace.append(f"INDETERMINATE:{u}")
            assumptions.append(f"Unresolved IAM artifact: {u}")
        return IamEvaluation(
            principal_id=identity.id,
            action=action,
            resource=target_resource,
            decision=IamDecision.INDETERMINATE,
            rule_trace=tuple(trace),
            json_pointers=tuple(dict.fromkeys(all_pointers)),
            assumptions=tuple(dict.fromkeys(assumptions)),
        )

    # 3. Check Permission Boundary if attached
    if boundary_policies and not bnd_allow:
        trace.append("boundary:IMPLICIT_DENY")
        return IamEvaluation(
            principal_id=identity.id,
            action=action,
            resource=target_resource,
            decision=IamDecision.IMPLICIT_DENY,
            rule_trace=tuple(trace),
            json_pointers=tuple(dict.fromkeys(all_pointers)),
            assumptions=tuple(dict.fromkeys(assumptions)),
        )

    # 4. Check SCPs if modeled
    if scp_policies and not scp_allow:
        trace.append("scp:IMPLICIT_DENY")
        return IamEvaluation(
            principal_id=identity.id,
            action=action,
            resource=target_resource,
            decision=IamDecision.IMPLICIT_DENY,
            rule_trace=tuple(trace),
            json_pointers=tuple(dict.fromkeys(all_pointers)),
            assumptions=tuple(dict.fromkeys(assumptions)),
        )

    # 5. Effective identity or resource allow
    if id_allow or res_allow:
        return IamEvaluation(
            principal_id=identity.id,
            action=action,
            resource=target_resource,
            decision=IamDecision.ALLOW,
            rule_trace=tuple(trace),
            json_pointers=tuple(dict.fromkeys(all_pointers)),
            assumptions=tuple(dict.fromkeys(assumptions)),
        )

    trace.append("no_matching_allow:IMPLICIT_DENY")
    return IamEvaluation(
        principal_id=identity.id,
        action=action,
        resource=target_resource,
        decision=IamDecision.IMPLICIT_DENY,
        rule_trace=tuple(trace),
        json_pointers=tuple(dict.fromkeys(all_pointers or [identity.provenance.json_pointer])),
        assumptions=tuple(dict.fromkeys(assumptions)),
    )


def evaluate_trust_policy(
    identity: Identity,
    patch: RemediationPatch | None = None,
) -> tuple[IamDecision, tuple[str, ...], tuple[str, ...]]:
    """Inspect an IAM Role assume_role_policy for wildcard or broad trust."""
    if patch and identity.address in patch.blocked_assume_roles:
        return (
            IamDecision.EXPLICIT_DENY,
            (f"simulated_fix:trust_restricted:{identity.address}",),
            ("Simulated restriction narrowed trust policy.",),
        )
    if identity.unknown or identity.trust_policy is None:
        if identity.principal_type == "user":
            return IamDecision.IMPLICIT_DENY, ("iam_user_no_assume_role",), ()
        return (
            IamDecision.INDETERMINATE,
            ("trust_policy_unknown_or_missing",),
            ("assume_role_policy is after_unknown or unreadable.",),
        )

    stmts_raw = identity.trust_policy.get("Statement", [])
    stmts = [stmts_raw] if isinstance(stmts_raw, dict) else stmts_raw
    if not isinstance(stmts, list):
        return IamDecision.INDETERMINATE, ("malformed_trust_policy",), ()

    wildcard_allow = False
    service_principals: list[str] = []
    has_indet = False

    for idx, stmt in enumerate(stmts):
        if not isinstance(stmt, dict):
            has_indet = True
            continue
        effect = stmt.get("Effect")
        acts = _as_str_list(stmt.get("Action"))
        if not any(fnmatch.fnmatchcase(a.lower(), "sts:assumerole*") or a == "*" for a in acts):
            continue
        patterns, neg = _extract_principals(stmt)
        if effect == "Deny" and not neg and "*" in patterns and not stmt.get("Condition"):
            return IamDecision.EXPLICIT_DENY, (f"trust[{idx}]:EXPLICIT_DENY_ALL",), ()
        if effect == "Allow":
            cond_status, _ = _evaluate_condition(stmt.get("Condition"))
            if cond_status == "INDETERMINATE":
                has_indet = True
            if not neg:
                for p in patterns:
                    if p == "*" or p.endswith(":root"):
                        wildcard_allow = True
                    elif p.endswith(".amazonaws.com"):
                        service_principals.append(p)

    if wildcard_allow:
        return (
            IamDecision.ALLOW,
            ("trust_allows_wildcard_or_account_root",),
            ("Broad trust policy permits AssumeRole without external constraint.",),
        )
    if has_indet:
        return (
            IamDecision.INDETERMINATE,
            ("trust_condition_indeterminate",),
            ("Trust policy condition requires runtime context.",),
        )
    if service_principals:
        return (
            IamDecision.ALLOW,
            tuple(f"trust_service:{sp}" for sp in service_principals),
            (),
        )
    return IamDecision.IMPLICIT_DENY, ("trust_no_matching_broad_principal",), ()


def analyze_iam_governance(compiled: CompiledPlan) -> IamGovernanceReport:
    """Detect wildcard rights, escalation paths, and non-human identity exposures."""
    findings: list[IamHygieneFinding] = []
    non_human: list[str] = []

    for ident in compiled.identities:
        if ident.is_non_human:
            non_human.append(ident.address)
        if ident.unknown:
            findings.append(
                IamHygieneFinding(
                    rule_id="BG-IAM-UNK-001",
                    title="IAM identity attributes or trust policy unresolved (after_unknown)",
                    severity=Severity.MEDIUM,
                    confidence=Confidence.LOW,
                    resource_address=ident.address,
                    json_pointer=ident.provenance.json_pointer,
                    explanation=(
                        f"Identity '{ident.address}' contains unresolved after_unknown fields; "
                        "effective privileges cannot be confirmed safe."
                    ),
                    recommendation="Verify resolved IAM policy/boundary documents after plan apply or supply concrete values.",
                    is_indeterminate=True,
                )
            )
        if ident.trust_policy:
            dec, trace, _ = evaluate_trust_policy(ident)
            if dec == IamDecision.ALLOW and "trust_allows_wildcard_or_account_root" in trace:
                findings.append(
                    IamHygieneFinding(
                        rule_id="BG-IAM-TRUST-001",
                        title="Overly broad IAM role trust policy",
                        severity=Severity.HIGH,
                        confidence=Confidence.HIGH,
                        resource_address=ident.address,
                        json_pointer=f"{ident.provenance.json_pointer}/assume_role_policy",
                        explanation=(
                            f"Role '{ident.address}' trusts wildcard or broad root principal for sts:AssumeRole."
                        ),
                        recommendation="Restrict trust Principal to exact workload identities and require ExternalId/SourceArn conditions.",
                    )
                )

    boundary_refs = {
        i.permission_boundary_ref for i in compiled.identities if i.permission_boundary_ref
    }
    attached_refs = {ref for i in compiled.identities for ref in i.attached_policy_refs}
    boundary_only_addrs = boundary_refs - attached_refs

    for perm in compiled.permissions:
        if perm.unknown or perm.sensitive or perm.document is None:
            findings.append(
                IamHygieneFinding(
                    rule_id="BG-IAM-UNK-002",
                    title="IAM policy document unknown or redacted",
                    severity=Severity.MEDIUM,
                    confidence=Confidence.LOW,
                    resource_address=perm.address,
                    json_pointer=perm.provenance.json_pointer,
                    explanation=f"Policy '{perm.address}' is unresolved or redacted; permissions are INDETERMINATE.",
                    recommendation="Inspect concrete policy JSON offline before deploying.",
                    is_indeterminate=True,
                )
            )
            continue

        if perm.policy_kind in {"scp", "boundary"} or perm.address in boundary_only_addrs:
            continue

        stmts_raw = perm.document.get("Statement", [])
        stmts = [stmts_raw] if isinstance(stmts_raw, dict) else stmts_raw
        if not isinstance(stmts, list):
            continue
        for idx, stmt in enumerate(stmts):
            if not isinstance(stmt, dict) or stmt.get("Effect") != "Allow":
                continue
            if "NotAction" in stmt and "Action" not in stmt:
                # Allow + NotAction grants everything EXCEPT the listed actions: near-admin
                # when the resource scope is '*'.
                na_resources = _as_str_list(stmt.get("Resource"))
                if "*" in na_resources and "NotResource" not in stmt:
                    conditioned = bool(stmt.get("Condition"))
                    findings.append(
                        IamHygieneFinding(
                            rule_id="BG-IAM-NOTACTION-001",
                            title="Allow with NotAction on Resource '*' (near-admin grant)",
                            severity=Severity.HIGH,
                            confidence=Confidence.MEDIUM if conditioned else Confidence.HIGH,
                            resource_address=perm.address,
                            json_pointer=perm.provenance.json_pointer,
                            explanation=(
                                f"Statement {idx} in '{perm.address}' allows every action except "
                                f"{_as_str_list(stmt.get('NotAction'))} on Resource '*'."
                            ),
                            recommendation="Replace Allow+NotAction with an explicit allow-list of required actions and scoped resource ARNs.",
                        )
                    )
                continue
            actions = _as_str_list(stmt.get("Action"))
            resources = _as_str_list(stmt.get("Resource"))
            if _fully_denied_in_document(stmts, actions):
                continue  # unconditional same-document Deny negates this Allow
            acts_low = {a.lower() for a in actions}
            has_wildcard_action = "*" in acts_low or any(a.endswith(":*") for a in acts_low)
            has_wildcard_resource = "*" in resources
            has_esc = any(a in ESCALATION_ACTIONS for a in acts_low)

            if "*" in acts_low and has_wildcard_resource:
                findings.append(
                    IamHygieneFinding(
                        rule_id="BG-IAM-WILD-001",
                        title="Full wildcard IAM Allow (* on *)",
                        severity=Severity.CRITICAL,
                        confidence=Confidence.HIGH,
                        resource_address=perm.address,
                        json_pointer=perm.provenance.json_pointer,
                        explanation=f"Statement {idx} in '{perm.address}' grants Action '*' on Resource '*'.",
                        recommendation="Replace wildcard actions and resources with explicit least-privilege scopes.",
                    )
                )
            elif has_wildcard_action and has_wildcard_resource:
                findings.append(
                    IamHygieneFinding(
                        rule_id="BG-IAM-WILD-002",
                        title="Service wildcard IAM Allow on Resource '*'",
                        severity=Severity.HIGH,
                        confidence=Confidence.HIGH,
                        resource_address=perm.address,
                        json_pointer=perm.provenance.json_pointer,
                        explanation=f"Statement {idx} in '{perm.address}' grants service wildcard {actions} on Resource '*'.",
                        recommendation="Scope IAM actions to required verbs and target specific resource ARNs.",
                    )
                )
            elif has_esc:
                findings.append(
                    IamHygieneFinding(
                        rule_id="BG-IAM-ESC-001",
                        title="Potential IAM privilege-escalation action granted",
                        severity=Severity.HIGH,
                        confidence=Confidence.MEDIUM,
                        resource_address=perm.address,
                        json_pointer=perm.provenance.json_pointer,
                        explanation=f"Statement {idx} in '{perm.address}' allows escalation-capable action(s) {actions}.",
                        recommendation="Constrain PassRole/role-mutation actions with Resource ARNs and iam:PassedToService conditions.",
                    )
                )

    return IamGovernanceReport(
        hygiene_findings=tuple(findings),
        non_human_identities=tuple(dict.fromkeys(non_human)),
    )
