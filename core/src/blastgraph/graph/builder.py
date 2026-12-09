"""Build bounded directed asset/identity/network attack graphs from IR and Engines 2-3."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Any

from blastgraph.compiler.compiler import CompiledPlan
from blastgraph.iam.evaluator import evaluate_iam_access, evaluate_trust_policy
from blastgraph.models import (
    REDACTED_SENTINEL,
    AnalysisConfig,
    Asset,
    AttackPath,
    Classification,
    Confidence,
    Diagnostic,
    IamDecision,
    Identity,
    Provenance,
    Relationship,
    RemediationPatch,
    VpcDecision,
    is_unknown_value,
)
from blastgraph.vpc.reachability import (
    VpcEvaluation,
    VpcTopology,
    build_vpc_topology,
    evaluate_internet_to_asset,
    evaluate_workload_to_asset,
)

DEFAULT_PORT_PROBES: dict[str, tuple[tuple[str, int], ...]] = {
    "aws_instance": (("tcp", 22), ("tcp", 3389), ("tcp", 80), ("tcp", 443)),
    "aws_launch_template": (("tcp", 22), ("tcp", 443)),
    "aws_db_instance": (("tcp", 5432), ("tcp", 3306), ("tcp", 1433)),
    "aws_rds_cluster": (("tcp", 5432), ("tcp", 3306)),
}

IAM_TARGET_ACTIONS: dict[str, tuple[str, ...]] = {
    "aws_s3_bucket": ("s3:GetObject", "s3:PutObject"),
    "aws_secretsmanager_secret": ("secretsmanager:GetSecretValue",),
    "aws_kms_key": ("kms:Decrypt",),
    "aws_dynamodb_table": ("dynamodb:Scan", "dynamodb:GetItem"),
    "aws_db_instance": ("rds-db:connect",),
    "aws_rds_cluster": ("rds-db:connect",),
    "aws_sqs_queue": ("sqs:ReceiveMessage",),
}


@dataclass(frozen=True)
class GraphNode:
    """Visual + semantic node in the AttackGraph (supports VPC/Subnet grouping)."""

    id: str
    label: str
    node_type: str  # internet | compute | lambda | database | storage | secret | identity | kms
    resource_address: str
    resource_type: str
    vpc_id: str | None = None
    subnet_id: str | None = None
    is_critical: bool = False
    is_entry: bool = False
    sensitive: bool = False
    unknown: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "label": self.label,
            "node_type": self.node_type,
            "resource_address": self.resource_address,
            "resource_type": self.resource_type,
            "vpc_id": self.vpc_id,
            "subnet_id": self.subnet_id,
            "is_critical": self.is_critical,
            "is_entry": self.is_entry,
            "sensitive": self.sensitive,
            "unknown": self.unknown,
        }


@dataclass(frozen=True)
class AttackGraph:
    """Complete deterministic directed graph with bounded paths and diagnostics."""

    nodes: tuple[GraphNode, ...]
    edges: tuple[Relationship, ...]
    blocked_edges: tuple[Relationship, ...]
    paths: tuple[AttackPath, ...]
    critical_asset_ids: tuple[str, ...]
    containers: tuple[dict[str, Any], ...]
    diagnostics: tuple[Diagnostic, ...]


def _classify_node_type(rtype: str) -> str:
    if rtype in {"aws_instance", "aws_launch_template"}:
        return "compute"
    if rtype == "aws_lambda_function":
        return "lambda"
    if rtype in {"aws_db_instance", "aws_rds_cluster"}:
        return "database"
    if rtype in {"aws_s3_bucket", "aws_dynamodb_table", "aws_sqs_queue"}:
        return "storage"
    if rtype in {"aws_secretsmanager_secret"}:
        return "secret"
    if rtype == "aws_kms_key":
        return "kms"
    if rtype in {"aws_iam_role", "aws_iam_user"}:
        return "identity"
    return "asset"


def _resolve_ref_from_plan(
    raw_val: Any,
    owner_addr: str,
    attr_key: str,
    compiled: CompiledPlan,
    id_lookup: dict[str, str],
) -> str | None:
    if isinstance(raw_val, str) and raw_val and raw_val != REDACTED_SENTINEL:
        if raw_val in id_lookup:
            return id_lookup[raw_val]
        return raw_val
    refs = compiled.configuration_refs.get(owner_addr, {}).get(attr_key, ())
    for r in refs:
        parts = r.split(".")
        cand = ".".join(parts[:-1]) if len(parts) >= 2 else r
        if cand in id_lookup:
            return id_lookup[cand]
        return cand
    return None


def _is_db_target_port(asset: Asset, port: int) -> bool:
    engine = str(asset.attributes.get("engine", "")).lower()
    explicit_port = asset.attributes.get("port")
    if isinstance(explicit_port, int):
        return port == explicit_port
    if "postgres" in engine:
        return port == 5432
    if "mysql" in engine or "mariadb" in engine or "aurora" in engine:
        return port == 3306
    if "sqlserver" in engine:
        return port == 1433
    return port in {5432, 3306}


def _evaluate_s3_public_exposure(
    bucket: Asset,
    compiled: CompiledPlan,
    patch: RemediationPatch | None,
) -> Relationship | None:
    if patch and bucket.address in patch.blocked_s3_public_buckets:
        return None

    pab_assets = [
        a for a in compiled.assets if a.resource_type == "aws_s3_bucket_public_access_block"
    ]
    bucket_lookup: dict[str, str] = {
        bucket.address: bucket.address,
        bucket.name: bucket.address,
    }
    for key_attr in ("bucket", "id", "arn"):
        raw_k = bucket.attributes.get(key_attr)
        if isinstance(raw_k, str) and raw_k and raw_k != REDACTED_SENTINEL:
            bucket_lookup[raw_k] = bucket.address

    acls_blocked = False
    policies_blocked = False
    pab_unknown = False
    for pab in pab_assets:
        b_ref = _resolve_ref_from_plan(
            pab.attributes.get("bucket"),
            pab.address,
            "bucket",
            compiled,
            bucket_lookup,
        )
        if b_ref == bucket.address or b_ref == bucket.attributes.get("bucket"):
            bpa = pab.attributes.get("block_public_acls")
            ipa = pab.attributes.get("ignore_public_acls")
            bpp = pab.attributes.get("block_public_policy")
            rpb = pab.attributes.get("restrict_public_buckets")
            if any(is_unknown_value(f) for f in (bpa, ipa, bpp, rpb)):
                pab_unknown = True
            if bpa is True and ipa is True:
                acls_blocked = True
            if bpp is True and rpb is True:
                policies_blocked = True

    if acls_blocked and policies_blocked:
        return None

    acl = bucket.attributes.get("acl")
    acl_source_prov = bucket.provenance
    for acl_asset in compiled.assets:
        if acl_asset.resource_type != "aws_s3_bucket_acl":
            continue
        acl_target = _resolve_ref_from_plan(
            acl_asset.attributes.get("bucket"),
            acl_asset.address,
            "bucket",
            compiled,
            bucket_lookup,
        )
        if acl_target in {bucket.address, bucket.attributes.get("bucket"), bucket.name}:
            standalone_acl = acl_asset.attributes.get("acl")
            if is_unknown_value(standalone_acl) or isinstance(standalone_acl, str):
                acl = standalone_acl
                acl_source_prov = acl_asset.provenance
                break

    if (is_unknown_value(acl) and not acls_blocked) or pab_unknown:
        return Relationship(
            id=f"edge:internet->s3:{bucket.address}",
            source_id="internet:public",
            target_id=bucket.id,
            relation_type="CAN_ACCESS",
            decision="INDETERMINATE",
            classification=Classification.INDETERMINATE,
            confidence=Confidence.LOW,
            provenance=acl_source_prov,
            evidence_summary=f"Public exposure of S3 bucket '{bucket.address}' is INDETERMINATE due to after_unknown ACL or PublicAccessBlock.",
            rule_trace=("s3_public_exposure:after_unknown",),
            assumptions=("S3 Public Access Block or ACL is unknown until apply.",),
            unknown=True,
        )

    if not acls_blocked and isinstance(acl, str) and acl in {"public-read", "public-read-write"}:
        return Relationship(
            id=f"edge:internet->s3:{bucket.address}",
            source_id="internet:public",
            target_id=bucket.id,
            relation_type="CAN_ACCESS",
            decision="ALLOW",
            classification=Classification.CONFIRMED_IN_MODEL,
            confidence=Confidence.HIGH,
            provenance=acl_source_prov,
            evidence_summary=f"S3 bucket '{bucket.address}' sets public ACL '{acl}' without Public Access Block.",
            rule_trace=(f"s3_acl:{acl}",),
            action="s3:GetObject",
        )

    def _is_wildcard_principal(principal: Any) -> bool:
        if isinstance(principal, str):
            return principal in {"*", "arn:aws:iam::*:root"}
        if isinstance(principal, dict):
            aws_val = principal.get("AWS")
            if isinstance(aws_val, str) and aws_val in {"*", "arn:aws:iam::*:root"}:
                return True
            if isinstance(aws_val, list) and any(
                isinstance(x, str) and x in {"*", "arn:aws:iam::*:root"} for x in aws_val
            ):
                return True
        return False

    # Check resource policy granting Principal "*" with explicit-Deny & Condition awareness
    if not policies_blocked:
        for perm in compiled.permissions:
            if perm.policy_kind == "resource" and perm.target_ref in {
                bucket.address,
                bucket.attributes.get("bucket"),
            }:
                if perm.unknown or perm.document is None:
                    return Relationship(
                        id=f"edge:internet->s3:{bucket.address}",
                        source_id="internet:public",
                        target_id=bucket.id,
                        relation_type="CAN_ACCESS",
                        decision="INDETERMINATE",
                        classification=Classification.INDETERMINATE,
                        confidence=Confidence.LOW,
                        provenance=perm.provenance,
                        evidence_summary=f"S3 bucket policy for '{bucket.address}' is unknown or redacted.",
                        rule_trace=("s3_policy:unknown",),
                        unknown=True,
                    )
                stmts_raw = perm.document.get("Statement", [])
                stmts = [stmts_raw] if isinstance(stmts_raw, dict) else stmts_raw
                if isinstance(stmts, list):
                    unconditional_public_deny = any(
                        isinstance(s, dict)
                        and s.get("Effect") == "Deny"
                        and _is_wildcard_principal(s.get("Principal"))
                        and not s.get("Condition")
                        for s in stmts
                    )
                    if unconditional_public_deny:
                        continue
                    for stmt in stmts:
                        if (
                            isinstance(stmt, dict)
                            and stmt.get("Effect") == "Allow"
                            and _is_wildcard_principal(stmt.get("Principal"))
                        ):
                            has_cond = bool(stmt.get("Condition"))
                            cls = (
                                Classification.POTENTIAL
                                if has_cond
                                else Classification.CONFIRMED_IN_MODEL
                            )
                            conf = Confidence.MEDIUM if has_cond else Confidence.HIGH
                            asmp = (
                                (
                                    f"Wildcard S3 bucket policy includes Condition keys {sorted(stmt['Condition'].keys())}; verify runtime source constraint.",
                                )
                                if has_cond
                                else ()
                            )
                            return Relationship(
                                id=f"edge:internet->s3:{bucket.address}",
                                source_id="internet:public",
                                target_id=bucket.id,
                                relation_type="CAN_ACCESS",
                                decision="ALLOW",
                                classification=cls,
                                confidence=conf,
                                provenance=perm.provenance,
                                evidence_summary=(
                                    f"S3 bucket policy '{perm.address}' grants Principal '*' Allow"
                                    + (" (condition-scoped)." if has_cond else ".")
                                ),
                                rule_trace=(f"s3_public_policy:{perm.address}",),
                                assumptions=asmp,
                                action="s3:GetObject",
                            )
    return None


def build_attack_graph(
    compiled: CompiledPlan,
    config: AnalysisConfig | None = None,
    patch: RemediationPatch | None = None,
    topology: VpcTopology | None = None,
) -> AttackGraph:
    """Build deterministic AttackGraph with bounded node/edge/path/depth guarantees."""
    cfg = config or AnalysisConfig()
    topo = topology or build_vpc_topology(compiled)
    diagnostics: list[Diagnostic] = []

    id_lookup: dict[str, str] = {}
    for a in compiled.assets:
        id_lookup[a.address] = a.address
        for k in ("id", "arn", "name", "bucket"):
            v = a.attributes.get(k)
            if isinstance(v, str) and v and v != REDACTED_SENTINEL:
                id_lookup.setdefault(v, a.address)
    for ident in compiled.identities:
        id_lookup[ident.address] = ident.address
        id_lookup.setdefault(ident.name, ident.address)

    # Instance profiles map profile_addr/name -> role_addr
    instance_profile_role: dict[str, str] = {}
    for a in compiled.assets:
        if a.resource_type == "aws_iam_instance_profile":
            r_ref = _resolve_ref_from_plan(
                a.attributes.get("role"), a.address, "role", compiled, id_lookup
            )
            if r_ref:
                instance_profile_role[a.address] = r_ref
                if isinstance(a.attributes.get("name"), str):
                    instance_profile_role[a.attributes["name"]] = r_ref

    nodes: list[GraphNode] = [
        GraphNode(
            id="internet:public",
            label="Public Internet",
            node_type="internet",
            resource_address="internet:public",
            resource_type="external_internet",
            is_entry=True,
        )
    ]

    seen_node_ids: set[str] = {"internet:public"}
    identity_by_addr: dict[str, Identity] = {i.address: i for i in compiled.identities}
    compute_and_data_assets: list[Asset] = []

    relevant_asset_types = {
        "aws_instance",
        "aws_launch_template",
        "aws_lambda_function",
        "aws_db_instance",
        "aws_rds_cluster",
        "aws_s3_bucket",
        "aws_secretsmanager_secret",
        "aws_kms_key",
        "aws_dynamodb_table",
        "aws_sqs_queue",
    }

    for asset in compiled.assets:
        if asset.resource_type not in relevant_asset_types:
            continue
        if len(nodes) >= cfg.max_graph_nodes:
            diagnostics.append(
                Diagnostic(
                    code="GRAPH_NODE_LIMIT_REACHED",
                    engine="graph",
                    message=f"Graph node count capped at {cfg.max_graph_nodes}.",
                )
            )
            break
        compute_and_data_assets.append(asset)
        if asset.id not in seen_node_ids:
            seen_node_ids.add(asset.id)
            subs = topo.asset_subnets.get(asset.address, ())
            sub_id = asset.subnet_id or (subs[0] if subs else None)
            vpc_id = asset.vpc_id or (topo.subnet_vpcs.get(sub_id) if sub_id else None)
            is_entry = asset.resource_type in {"aws_lambda_function"}
            nodes.append(
                GraphNode(
                    id=asset.id,
                    label=asset.address,
                    node_type=_classify_node_type(asset.resource_type),
                    resource_address=asset.address,
                    resource_type=asset.resource_type,
                    vpc_id=vpc_id,
                    subnet_id=sub_id,
                    is_critical=asset.is_critical,
                    is_entry=is_entry,
                    sensitive=asset.sensitive,
                    unknown=asset.unknown,
                )
            )

    for ident in compiled.identities:
        if len(nodes) >= cfg.max_graph_nodes:
            break
        if ident.id not in seen_node_ids:
            seen_node_ids.add(ident.id)
            nodes.append(
                GraphNode(
                    id=ident.id,
                    label=ident.address,
                    node_type="identity",
                    resource_address=ident.address,
                    resource_type=f"aws_iam_{ident.principal_type}",
                    is_critical=False,
                    is_entry=(ident.principal_type == "user"),
                    sensitive=ident.sensitive,
                    unknown=ident.unknown,
                )
            )

    # Export VPC & Subnet compound container metadata for ELK/React Flow grouping
    containers: list[dict[str, Any]] = []
    for n in compiled.network_nodes:
        if n.kind == "vpc":
            containers.append(
                {
                    "id": f"vpc:{n.address}",
                    "address": n.address,
                    "kind": "vpc",
                    "label": n.address,
                    "cidr": n.attributes.get("cidr_block"),
                    "parent_id": None,
                }
            )
        elif n.kind == "subnet":
            parent_vpc = topo.subnet_vpcs.get(n.address) or n.vpc_id
            containers.append(
                {
                    "id": f"subnet:{n.address}",
                    "address": n.address,
                    "kind": "subnet",
                    "label": n.address,
                    "cidr": n.attributes.get("cidr_block"),
                    "parent_id": f"vpc:{parent_vpc}" if parent_vpc else None,
                }
            )

    edges: list[Relationship] = []
    blocked_edges: list[Relationship] = []

    def _add_edge(rel: Relationship, is_blocked: bool = False) -> None:
        if is_blocked:
            blocked_edges.append(rel)
            return
        if len(edges) >= cfg.max_graph_edges:
            diagnostics.append(
                Diagnostic(
                    code="GRAPH_EDGE_LIMIT_REACHED",
                    engine="graph",
                    message=f"Graph edge count capped at {cfg.max_graph_edges}.",
                )
            )
            return
        edges.append(rel)

    def _vpc_eval_to_edge(
        ev: VpcEvaluation, edge_id: str, provenance: Provenance
    ) -> tuple[Relationship, bool]:
        resolved_prov = (
            Provenance(provenance.resource_address, ev.json_pointers[0], provenance.source_fixture)
            if ev.json_pointers
            else provenance
        )
        if ev.decision == VpcDecision.REACHABLE:
            return (
                Relationship(
                    id=edge_id,
                    source_id=ev.source_id,
                    target_id=ev.target_id,
                    relation_type="NETWORK_REACHABLE",
                    decision=ev.decision.value,
                    classification=Classification.CONFIRMED_IN_MODEL,
                    confidence=Confidence.HIGH,
                    provenance=resolved_prov,
                    evidence_summary=ev.explanation,
                    rule_trace=ev.rule_trace + ev.matching_sg_rule_ids,
                    assumptions=ev.assumptions,
                    protocol=ev.protocol,
                    port=ev.port,
                ),
                False,
            )
        if ev.decision == VpcDecision.INDETERMINATE:
            return (
                Relationship(
                    id=edge_id,
                    source_id=ev.source_id,
                    target_id=ev.target_id,
                    relation_type="NETWORK_REACHABLE",
                    decision=ev.decision.value,
                    classification=Classification.INDETERMINATE,
                    confidence=Confidence.LOW,
                    provenance=resolved_prov,
                    evidence_summary=ev.explanation,
                    rule_trace=ev.rule_trace,
                    assumptions=ev.assumptions,
                    protocol=ev.protocol,
                    port=ev.port,
                    unknown=True,
                ),
                False,
            )
        return (
            Relationship(
                id=edge_id,
                source_id=ev.source_id,
                target_id=ev.target_id,
                relation_type="NETWORK_REACHABLE",
                decision=ev.decision.value,
                classification=Classification.CONFIRMED_IN_MODEL,
                confidence=Confidence.HIGH,
                provenance=resolved_prov,
                evidence_summary=ev.explanation,
                rule_trace=ev.rule_trace,
                protocol=ev.protocol,
                port=ev.port,
            ),
            True,
        )

    # 1. Internet -> Compute/Database & Internet -> S3 & Internet -> Broadly Trusted Roles
    for asset in compute_and_data_assets:
        if asset.resource_type in DEFAULT_PORT_PROBES:
            probes = DEFAULT_PORT_PROBES[asset.resource_type]
            if asset.resource_type in {"aws_db_instance", "aws_rds_cluster"}:
                probes = tuple(p for p in probes if _is_db_target_port(asset, p[1])) or (
                    ("tcp", 5432),
                )
            reachable_hit = False
            indet_hit: VpcEvaluation | None = None
            last_blocked: VpcEvaluation | None = None
            for proto, port in probes:
                ev = evaluate_internet_to_asset(asset, topo, protocol=proto, port=port, patch=patch)
                if ev.decision == VpcDecision.REACHABLE:
                    rel, is_blk = _vpc_eval_to_edge(
                        ev, f"edge:internet->{asset.address}:{proto}:{port}", asset.provenance
                    )
                    _add_edge(rel, is_blk)
                    reachable_hit = True
                    break
                if ev.decision == VpcDecision.INDETERMINATE and indet_hit is None:
                    indet_hit = ev
                elif ev.decision == VpcDecision.BLOCKED:
                    last_blocked = ev
            if not reachable_hit:
                if indet_hit is not None:
                    rel, is_blk = _vpc_eval_to_edge(
                        indet_hit, f"edge:internet->{asset.address}:indet", asset.provenance
                    )
                    _add_edge(rel, is_blk)
                elif last_blocked is not None:
                    rel, is_blk = _vpc_eval_to_edge(
                        last_blocked, f"edge:internet->{asset.address}:blocked", asset.provenance
                    )
                    _add_edge(rel, is_blk)
        elif asset.resource_type == "aws_s3_bucket":
            s3_rel = _evaluate_s3_public_exposure(asset, compiled, patch)
            if s3_rel is not None:
                _add_edge(s3_rel, False)

    for ident in compiled.identities:
        if ident.principal_type != "role":
            continue
        dec, trace, asmp = evaluate_trust_policy(ident, patch=patch)
        if dec == IamDecision.ALLOW and "trust_allows_wildcard_or_account_root" in trace:
            _add_edge(
                Relationship(
                    id=f"edge:internet->trust:{ident.address}",
                    source_id="internet:public",
                    target_id=ident.id,
                    relation_type="TRUSTS",
                    decision=dec.value,
                    classification=Classification.CONFIRMED_IN_MODEL,
                    confidence=Confidence.HIGH,
                    provenance=ident.provenance,
                    evidence_summary=f"Role '{ident.address}' allows broad/wildcard sts:AssumeRole trust.",
                    rule_trace=trace,
                    assumptions=asmp,
                    action="sts:AssumeRole",
                ),
                False,
            )
        elif dec == IamDecision.INDETERMINATE:
            _add_edge(
                Relationship(
                    id=f"edge:internet->trust:{ident.address}",
                    source_id="internet:public",
                    target_id=ident.id,
                    relation_type="TRUSTS",
                    decision=dec.value,
                    classification=Classification.INDETERMINATE,
                    confidence=Confidence.LOW,
                    provenance=ident.provenance,
                    evidence_summary=f"Role '{ident.address}' trust policy is indeterminate.",
                    rule_trace=trace,
                    assumptions=asmp,
                    action="sts:AssumeRole",
                    unknown=True,
                ),
                False,
            )

    # 2. Lateral Workload -> Workload / Database Network Reachability
    workloads = [
        a
        for a in compute_and_data_assets
        if a.resource_type in {"aws_instance", "aws_lambda_function", "aws_launch_template"}
    ]
    net_targets = [
        a
        for a in compute_and_data_assets
        if a.resource_type in {"aws_db_instance", "aws_rds_cluster", "aws_instance"}
    ]
    for src in workloads:
        if not topo.asset_subnets.get(src.address):
            continue
        for dst in net_targets:
            if src.address == dst.address:
                continue
            probes = (
                tuple(
                    p
                    for p in DEFAULT_PORT_PROBES.get(dst.resource_type, (("tcp", 5432),))
                    if _is_db_target_port(dst, p[1])
                )
                if dst.resource_type in {"aws_db_instance", "aws_rds_cluster"}
                else (("tcp", 22), ("tcp", 443))
            )
            if not probes:
                probes = (("tcp", 5432),)
            hit = False
            indet_ev: VpcEvaluation | None = None
            blk_ev: VpcEvaluation | None = None
            for proto, port in probes:
                ev = evaluate_workload_to_asset(
                    src, dst, topo, protocol=proto, port=port, patch=patch
                )
                if ev.decision == VpcDecision.REACHABLE:
                    rel, is_blk = _vpc_eval_to_edge(
                        ev, f"edge:{src.address}->{dst.address}:{proto}:{port}", dst.provenance
                    )
                    _add_edge(rel, is_blk)
                    hit = True
                    break
                if ev.decision == VpcDecision.INDETERMINATE and indet_ev is None:
                    indet_ev = ev
                elif ev.decision == VpcDecision.BLOCKED:
                    blk_ev = ev
            if not hit and indet_ev is not None:
                rel, is_blk = _vpc_eval_to_edge(
                    indet_ev, f"edge:{src.address}->{dst.address}:indet", dst.provenance
                )
                _add_edge(rel, is_blk)
            elif not hit and blk_ev is not None:
                rel, is_blk = _vpc_eval_to_edge(
                    blk_ev, f"edge:{src.address}->{dst.address}:blocked", dst.provenance
                )
                _add_edge(rel, is_blk)

    # 3. Compute -> Execution Role (`EXECUTES_AS`) & Role -> Role (`ASSUMES`)
    for asset in compute_and_data_assets:
        if asset.resource_type == "aws_lambda_function":
            raw_role = asset.attributes.get("role")
            if is_unknown_value(raw_role):
                # Check static config refs before marking unresolved
                resolved_role = _resolve_ref_from_plan(
                    raw_role, asset.address, "role", compiled, id_lookup
                )
            else:
                resolved_role = _resolve_ref_from_plan(
                    raw_role, asset.address, "role", compiled, id_lookup
                )

            if resolved_role and resolved_role in identity_by_addr:
                _add_edge(
                    Relationship(
                        id=f"edge:{asset.address}->role:{resolved_role}",
                        source_id=asset.id,
                        target_id=identity_by_addr[resolved_role].id,
                        relation_type="EXECUTES_AS",
                        decision="ALLOW",
                        classification=Classification.CONFIRMED_IN_MODEL,
                        confidence=Confidence.HIGH,
                        provenance=asset.provenance,
                        evidence_summary=f"Lambda '{asset.address}' executes with IAM role '{resolved_role}'.",
                        rule_trace=(f"lambda_role:{resolved_role}",),
                        action="sts:AssumeRole",
                    ),
                    False,
                )
            elif is_unknown_value(raw_role):
                # Unknown role target
                unk_id = f"identity:unknown:{asset.address}"
                if unk_id not in seen_node_ids:
                    seen_node_ids.add(unk_id)
                    nodes.append(
                        GraphNode(
                            id=unk_id,
                            label=f"unknown_role({asset.address})",
                            node_type="identity",
                            resource_address=unk_id,
                            resource_type="aws_iam_role",
                            unknown=True,
                        )
                    )
                _add_edge(
                    Relationship(
                        id=f"edge:{asset.address}->unknown_role",
                        source_id=asset.id,
                        target_id=unk_id,
                        relation_type="EXECUTES_AS",
                        decision="INDETERMINATE",
                        classification=Classification.INDETERMINATE,
                        confidence=Confidence.LOW,
                        provenance=asset.provenance,
                        evidence_summary=f"Lambda '{asset.address}' role reference is after_unknown.",
                        rule_trace=("lambda_role:after_unknown",),
                        unknown=True,
                    ),
                    False,
                )

        elif asset.resource_type == "aws_instance":
            prof_ref = _resolve_ref_from_plan(
                asset.attributes.get("iam_instance_profile"),
                asset.address,
                "iam_instance_profile",
                compiled,
                id_lookup,
            )
            role_addr = instance_profile_role.get(prof_ref or "")
            if role_addr and role_addr in identity_by_addr:
                _add_edge(
                    Relationship(
                        id=f"edge:{asset.address}->role:{role_addr}",
                        source_id=asset.id,
                        target_id=identity_by_addr[role_addr].id,
                        relation_type="EXECUTES_AS",
                        decision="ALLOW",
                        classification=Classification.CONFIRMED_IN_MODEL,
                        confidence=Confidence.HIGH,
                        provenance=asset.provenance,
                        evidence_summary=f"Instance '{asset.address}' uses instance profile attached to '{role_addr}'.",
                        rule_trace=(f"instance_profile:{prof_ref}->{role_addr}",),
                        action="sts:AssumeRole",
                    ),
                    False,
                )

    # Role -> Role AssumeRole edges
    for src_ident in compiled.identities:
        for dst_ident in compiled.identities:
            if src_ident.address == dst_ident.address or dst_ident.principal_type != "role":
                continue
            ev = evaluate_iam_access(
                src_ident, "sts:AssumeRole", dst_ident.address, compiled, patch=patch
            )
            if ev.decision == IamDecision.ALLOW:
                _add_edge(
                    Relationship(
                        id=f"edge:{src_ident.address}->assumes:{dst_ident.address}",
                        source_id=src_ident.id,
                        target_id=dst_ident.id,
                        relation_type="ASSUMES",
                        decision=ev.decision.value,
                        classification=Classification.CONFIRMED_IN_MODEL,
                        confidence=Confidence.HIGH,
                        provenance=src_ident.provenance,
                        evidence_summary=f"'{src_ident.address}' can assume '{dst_ident.address}' via sts:AssumeRole.",
                        rule_trace=ev.rule_trace,
                        assumptions=ev.assumptions,
                        action="sts:AssumeRole",
                    ),
                    False,
                )
            elif ev.decision == IamDecision.INDETERMINATE:
                _add_edge(
                    Relationship(
                        id=f"edge:{src_ident.address}->assumes:{dst_ident.address}:indet",
                        source_id=src_ident.id,
                        target_id=dst_ident.id,
                        relation_type="ASSUMES",
                        decision=ev.decision.value,
                        classification=Classification.INDETERMINATE,
                        confidence=Confidence.LOW,
                        provenance=src_ident.provenance,
                        evidence_summary=f"AssumeRole from '{src_ident.address}' to '{dst_ident.address}' is INDETERMINATE.",
                        rule_trace=ev.rule_trace,
                        assumptions=ev.assumptions,
                        action="sts:AssumeRole",
                        unknown=True,
                    ),
                    False,
                )

    # 4. Identity -> Critical Data Assets (`CAN_ACCESS`)
    critical_targets = [a for a in compute_and_data_assets if a.is_critical]
    for ident in compiled.identities:
        for target in critical_targets:
            actions = IAM_TARGET_ACTIONS.get(target.resource_type, ())
            if not actions:
                continue
            allowed_ev = None
            indet_ev = None
            denied_ev = None
            for act in actions:
                ev = evaluate_iam_access(ident, act, target.address, compiled, patch=patch)
                if ev.decision == IamDecision.ALLOW and allowed_ev is None:
                    allowed_ev = ev
                    break
                if ev.decision == IamDecision.INDETERMINATE and indet_ev is None:
                    indet_ev = ev
                elif ev.decision == IamDecision.EXPLICIT_DENY and denied_ev is None:
                    denied_ev = ev

            if allowed_ev is not None:
                _add_edge(
                    Relationship(
                        id=f"edge:{ident.address}->{target.address}:{allowed_ev.action}",
                        source_id=ident.id,
                        target_id=target.id,
                        relation_type="CAN_ACCESS",
                        decision=allowed_ev.decision.value,
                        classification=Classification.CONFIRMED_IN_MODEL,
                        confidence=Confidence.HIGH,
                        provenance=ident.provenance,
                        evidence_summary=(
                            f"Identity '{ident.address}' has IAM ALLOW for '{allowed_ev.action}' "
                            f"on '{target.address}'."
                        ),
                        rule_trace=allowed_ev.rule_trace,
                        assumptions=allowed_ev.assumptions,
                        action=allowed_ev.action,
                    ),
                    False,
                )
            elif indet_ev is not None:
                _add_edge(
                    Relationship(
                        id=f"edge:{ident.address}->{target.address}:indet",
                        source_id=ident.id,
                        target_id=target.id,
                        relation_type="CAN_ACCESS",
                        decision=indet_ev.decision.value,
                        classification=Classification.INDETERMINATE,
                        confidence=Confidence.LOW,
                        provenance=ident.provenance,
                        evidence_summary=(
                            f"IAM access '{indet_ev.action}' from '{ident.address}' to '{target.address}' "
                            "is INDETERMINATE."
                        ),
                        rule_trace=indet_ev.rule_trace,
                        assumptions=indet_ev.assumptions,
                        action=indet_ev.action,
                        unknown=True,
                    ),
                    False,
                )
            elif denied_ev is not None:
                _add_edge(
                    Relationship(
                        id=f"edge:{ident.address}->{target.address}:explicit_deny",
                        source_id=ident.id,
                        target_id=target.id,
                        relation_type="CAN_ACCESS",
                        decision=denied_ev.decision.value,
                        classification=Classification.CONFIRMED_IN_MODEL,
                        confidence=Confidence.HIGH,
                        provenance=ident.provenance,
                        evidence_summary=(
                            f"Explicit IAM Deny blocks '{ident.address}' from '{denied_ev.action}' on '{target.address}'."
                        ),
                        rule_trace=denied_ev.rule_trace,
                        action=denied_ev.action,
                    ),
                    True,
                )

    # 5. Bounded Simple Path Enumeration (cycle-safe, max_hops, max_paths)
    adj: dict[str, list[Relationship]] = {}
    for rel in sorted(edges, key=lambda r: r.id):
        adj.setdefault(rel.source_id, []).append(rel)

    critical_ids = {n.id for n in nodes if n.is_critical}
    entry_ids = [n.id for n in nodes if n.is_entry]
    edge_by_id = {e.id: e for e in edges}

    raw_paths: list[tuple[tuple[str, ...], tuple[str, ...]]] = []
    truncated = False

    def _dfs(curr: str, visited: set[str], node_seq: list[str], edge_seq: list[str]) -> None:
        nonlocal truncated
        if len(raw_paths) >= cfg.max_paths:
            truncated = True
            return
        if len(edge_seq) > 0 and curr in critical_ids:
            raw_paths.append((tuple(node_seq), tuple(edge_seq)))
        if len(edge_seq) >= cfg.max_hops:
            return
        for rel in adj.get(curr, ()):
            if rel.target_id in visited:
                continue  # Cycle protection
            visited.add(rel.target_id)
            node_seq.append(rel.target_id)
            edge_seq.append(rel.id)
            _dfs(rel.target_id, visited, node_seq, edge_seq)
            edge_seq.pop()
            node_seq.pop()
            visited.remove(rel.target_id)

    for entry in entry_ids:
        if len(raw_paths) >= cfg.max_paths:
            truncated = True
            break
        _dfs(entry, {entry}, [entry], [])

    if truncated:
        diagnostics.append(
            Diagnostic(
                code="ATTACK_PATH_LIMIT_REACHED",
                engine="graph",
                message=f"Attack path enumeration capped at {cfg.max_paths} paths (max_hops={cfg.max_hops}).",
            )
        )

    # Deduplicate and build AttackPath objects with deterministic structural IDs;
    # never promote INDETERMINATE edges into CONFIRMED_IN_MODEL
    attack_paths: list[AttackPath] = []
    seen_path_sigs: set[tuple[str, ...]] = set()
    for node_seq, edge_seq in raw_paths:
        if edge_seq in seen_path_sigs:
            continue
        seen_path_sigs.add(edge_seq)
        path_edges = [edge_by_id[eid] for eid in edge_seq]
        if any(e.classification == Classification.INDETERMINATE for e in path_edges):
            p_class = Classification.INDETERMINATE
            p_conf = Confidence.LOW
        elif any(e.classification == Classification.POTENTIAL for e in path_edges):
            p_class = Classification.POTENTIAL
            p_conf = Confidence.MEDIUM
        else:
            p_class = Classification.CONFIRMED_IN_MODEL
            p_conf = Confidence.HIGH

        sig_payload = "||".join(
            [
                ",".join(node_seq),
                ",".join(f"{e.relation_type}:{e.id}" for e in path_edges),
            ]
        )
        path_digest = hashlib.sha256(sig_payload.encode("utf-8")).hexdigest()[:10].upper()
        assumptions = tuple(dict.fromkeys(a for e in path_edges for a in e.assumptions))
        attack_paths.append(
            AttackPath(
                path_id=f"PATH-{path_digest}",
                node_ids=node_seq,
                edge_ids=edge_seq,
                classification=p_class,
                confidence=p_conf,
                entry_node_id=node_seq[0],
                target_node_id=node_seq[-1],
                summary=" -> ".join(node_seq),
                assumptions=assumptions,
            )
        )

    return AttackGraph(
        nodes=tuple(nodes),
        edges=tuple(edges),
        blocked_edges=tuple(blocked_edges),
        paths=tuple(attack_paths),
        critical_asset_ids=tuple(sorted(critical_ids)),
        containers=tuple(containers),
        diagnostics=tuple(diagnostics),
    )
