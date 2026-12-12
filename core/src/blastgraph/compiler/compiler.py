"""Compile validated Terraform saved plan JSON into BlastGraph's canonical IR."""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any

from blastgraph.compiler.parser import (
    ParsedPlanDocument,
    format_json_pointer,
    parse_and_validate_plan_bytes,
)
from blastgraph.compiler.redactor import redact_and_mark_unknowns
from blastgraph.models import (
    REDACTED_SENTINEL,
    AnalysisConfig,
    Asset,
    Diagnostic,
    Identity,
    NetworkNode,
    Permission,
    Provenance,
    is_unknown_value,
)

CRITICAL_ASSET_TYPES: frozenset[str] = frozenset(
    {
        "aws_db_instance",
        "aws_rds_cluster",
        "aws_s3_bucket",
        "aws_secretsmanager_secret",
        "aws_kms_key",
        "aws_dynamodb_table",
        "aws_sqs_queue",
    }
)

ENTRY_CANDIDATE_TYPES: frozenset[str] = frozenset(
    {
        "aws_instance",
        "aws_launch_template",
        "aws_lambda_function",
        "aws_iam_user",
        "aws_iam_role",
        "aws_s3_bucket",
    }
)

NETWORK_RESOURCE_KIND_MAP: dict[str, str] = {
    "aws_vpc": "vpc",
    "aws_subnet": "subnet",
    "aws_internet_gateway": "igw",
    "aws_nat_gateway": "nat_gw",
    "aws_route_table": "route_table",
    "aws_route": "route",
    "aws_route_table_association": "route_table_association",
    "aws_main_route_table_association": "main_route_table_association",
    "aws_security_group": "security_group",
    "aws_security_group_rule": "security_group_rule",
    "aws_vpc_security_group_ingress_rule": "vpc_sg_ingress_rule",
    "aws_vpc_security_group_egress_rule": "vpc_sg_egress_rule",
    "aws_network_acl": "nacl",
    "aws_network_acl_rule": "nacl_rule",
    "aws_network_acl_association": "nacl_association",
    "aws_vpc_endpoint": "vpc_endpoint",
}

IDENTITY_RESOURCE_TYPES: frozenset[str] = frozenset({"aws_iam_role", "aws_iam_user"})

# Resource types for which at least one engine has modeled semantics. Any other type is
# carried as an opaque asset and MUST be reported as unsupported (never implied safe).
SUPPORTED_RESOURCE_TYPES: frozenset[str] = frozenset(
    {
        "aws_db_instance",
        "aws_db_subnet_group",
        "aws_dynamodb_table",
        "aws_iam_instance_profile",
        "aws_iam_policy",
        "aws_iam_role",
        "aws_iam_role_policy",
        "aws_iam_role_policy_attachment",
        "aws_iam_user",
        "aws_iam_user_policy",
        "aws_iam_user_policy_attachment",
        "aws_instance",
        "aws_internet_gateway",
        "aws_kms_key",
        "aws_lambda_function",
        "aws_launch_template",
        "aws_main_route_table_association",
        "aws_nat_gateway",
        "aws_network_acl",
        "aws_network_acl_association",
        "aws_network_acl_rule",
        "aws_organizations_policy",
        "aws_rds_cluster",
        "aws_route",
        "aws_route_table",
        "aws_route_table_association",
        "aws_s3_bucket",
        "aws_s3_bucket_acl",
        "aws_s3_bucket_policy",
        "aws_s3_bucket_public_access_block",
        "aws_secretsmanager_secret",
        "aws_security_group",
        "aws_security_group_rule",
        "aws_sqs_queue",
        "aws_subnet",
        "aws_vpc",
        "aws_vpc_endpoint",
        "aws_vpc_security_group_egress_rule",
        "aws_vpc_security_group_ingress_rule",
    }
)


@dataclass(frozen=True)
class CompiledPlan:
    """Compiled IR extracted purely from local Terraform plan JSON."""

    format_version: str
    terraform_version: str
    resource_changes_count: int
    assets: tuple[Asset, ...]
    identities: tuple[Identity, ...]
    permissions: tuple[Permission, ...]
    network_nodes: tuple[NetworkNode, ...]
    configuration_refs: dict[str, dict[str, tuple[str, ...]]]
    redacted_paths: tuple[str, ...]
    unknown_paths: tuple[str, ...]
    diagnostics: tuple[Diagnostic, ...]


def _parse_policy_json(raw_policy: Any) -> tuple[dict[str, Any] | None, bool, bool]:
    """Return (parsed_doc, is_sensitive, is_unknown)."""
    if is_unknown_value(raw_policy):
        return None, False, True
    if raw_policy == REDACTED_SENTINEL:
        return None, True, False
    if isinstance(raw_policy, dict):
        return raw_policy, False, False
    if isinstance(raw_policy, str) and raw_policy.strip():
        try:
            doc = json.loads(raw_policy)
            if isinstance(doc, dict):
                return doc, False, False
        except json.JSONDecodeError:
            return None, False, True
    return None, False, False


def _extract_configuration_references(doc: dict[str, Any]) -> dict[str, dict[str, tuple[str, ...]]]:
    """Extract Terraform static expression references per resource address."""
    refs_by_address: dict[str, dict[str, tuple[str, ...]]] = {}
    config = doc.get("configuration")
    if not isinstance(config, dict):
        return refs_by_address

    def _walk_module(mod: Any, prefix: str = "") -> None:
        if not isinstance(mod, dict):
            return
        for res in mod.get("resources", []) if isinstance(mod.get("resources"), list) else []:
            if not isinstance(res, dict):
                continue
            addr = res.get("address")
            if not isinstance(addr, str):
                continue
            full_addr = f"{prefix}{addr}" if prefix and not addr.startswith(prefix) else addr
            exprs = res.get("expressions")
            attr_refs: dict[str, tuple[str, ...]] = {}
            if isinstance(exprs, dict):
                for attr_name, expr_val in exprs.items():
                    collected: list[str] = []
                    _collect_refs(expr_val, collected)
                    if collected:
                        attr_refs[attr_name] = tuple(dict.fromkeys(collected))
            if "depends_on" in res and isinstance(res["depends_on"], list):
                attr_refs["depends_on"] = tuple(str(x) for x in res["depends_on"])
            refs_by_address[full_addr] = attr_refs

        calls = mod.get("module_calls")
        if isinstance(calls, dict):
            for mod_name, call in calls.items():
                if isinstance(call, dict) and isinstance(call.get("module"), dict):
                    _walk_module(call["module"], prefix=f"{prefix}module.{mod_name}.")

    _walk_module(config.get("root_module"))
    return refs_by_address


def _collect_refs(node: Any, out: list[str]) -> None:
    if isinstance(node, dict):
        if "references" in node and isinstance(node["references"], list):
            for r in node["references"]:
                if isinstance(r, str):
                    out.append(r)
        for v in node.values():
            _collect_refs(v, out)
    elif isinstance(node, list):
        for item in node:
            _collect_refs(item, out)


def _extract_ref_str(
    attrs: dict[str, Any], key: str, config_refs: dict[str, tuple[str, ...]]
) -> str | None:
    val = attrs.get(key)
    if isinstance(val, str) and val and val != REDACTED_SENTINEL:
        return val
    if key in config_refs and config_refs[key]:
        return config_refs[key][0]
    return None


def _collect_planned_fallback_resources(
    doc: dict[str, Any], seen_addresses: set[str]
) -> list[tuple[str, dict[str, Any]]]:
    """Collect resources from planned_values/prior_state not present in resource_changes."""
    fallback: list[tuple[str, dict[str, Any]]] = []

    def _walk_mod(mod: Any, pointer_prefix: tuple[str | int, ...]) -> None:
        if not isinstance(mod, dict):
            return
        resources = mod.get("resources")
        if isinstance(resources, list):
            for idx, res in enumerate(resources):
                if isinstance(res, dict):
                    addr = res.get("address")
                    if isinstance(addr, str) and addr not in seen_addresses:
                        seen_addresses.add(addr)
                        ptr = format_json_pointer(pointer_prefix + ("resources", idx, "values"))
                        fallback.append((ptr, res))
        children = mod.get("child_modules")
        if isinstance(children, list):
            for idx, child in enumerate(children):
                _walk_mod(child, pointer_prefix + ("child_modules", idx))

    pv = doc.get("planned_values")
    if isinstance(pv, dict):
        _walk_mod(pv.get("root_module"), ("planned_values", "root_module"))
    ps = doc.get("prior_state")
    if isinstance(ps, dict) and isinstance(ps.get("values"), dict):
        _walk_mod(ps["values"].get("root_module"), ("prior_state", "values", "root_module"))
    return fallback


def compile_parsed_plan(
    parsed_doc: ParsedPlanDocument,
    config: AnalysisConfig | None = None,
) -> CompiledPlan:
    """Compile a pre-validated ParsedPlanDocument into canonical IR collections."""
    cfg = config or AnalysisConfig()
    doc = parsed_doc.raw_document
    config_refs = _extract_configuration_references(doc)

    assets: list[Asset] = []
    identities: list[Identity] = []
    permissions: list[Permission] = []
    network_nodes: list[NetworkNode] = []
    redacted_all: list[str] = []
    unknown_all: list[str] = []
    diagnostics: list[Diagnostic] = []

    # First pass collect normalized resource dicts from resource_changes + fallback
    normalized_entries: list[
        tuple[
            str,
            str,
            str,
            tuple[str, ...],
            dict[str, Any],
            str,
            tuple[str, ...],
            tuple[str, ...],
            dict[str, str],
        ]
    ] = []
    seen_addresses: set[str] = set()

    resource_changes = doc.get("resource_changes", [])
    for idx, rc in enumerate(resource_changes):
        address = rc["address"]
        rtype = rc["type"]
        name = rc.get("name") or address.split(".")[-1]
        change = rc["change"]
        actions = tuple(change.get("actions", []))
        seen_addresses.add(address)

        if actions == ("delete",):
            diagnostics.append(
                Diagnostic(
                    code="RESOURCE_DELETED_IN_PLAN",
                    engine="compiler",
                    message=f"Resource '{address}' is scheduled for deletion and excluded from post-apply state.",
                    json_pointer=format_json_pointer(("resource_changes", idx)),
                )
            )
            continue

        target_obj = change.get("after")
        sens_obj = change.get("after_sensitive")
        unk_obj = change.get("after_unknown")
        base_tokens: tuple[str | int, ...] = ("resource_changes", idx, "change", "after")
        unk_base_tokens: tuple[str | int, ...] | None = (
            ("resource_changes", idx, "change", "after_unknown")
            if isinstance(unk_obj, dict)
            else None
        )

        if target_obj is None and change.get("before") is not None:
            target_obj = change.get("before")
            sens_obj = change.get("before_sensitive")
            unk_obj = None
            base_tokens = ("resource_changes", idx, "change", "before")
            unk_base_tokens = None

        red = redact_and_mark_unknowns(
            target_obj if target_obj is not None else {},
            sensitive_mask=sens_obj,
            unknown_mask=unk_obj,
            pointer_tokens=base_tokens,
            unknown_pointer_tokens=unk_base_tokens,
        )
        attrs = red.value if isinstance(red.value, dict) else {}
        redacted_all.extend(red.redacted_paths)
        unknown_all.extend(red.unknown_paths)

        normalized_entries.append(
            (
                address,
                rtype,
                str(name),
                actions,
                attrs,
                format_json_pointer(base_tokens),
                red.redacted_paths,
                red.unknown_paths,
                red.unknown_field_pointers,
            )
        )

    for fallback_ptr, res in _collect_planned_fallback_resources(doc, seen_addresses):
        address = str(res["address"])
        rtype = str(res.get("type", "unknown"))
        name = str(res.get("name", address.split(".")[-1]))
        values = res.get("values") if isinstance(res.get("values"), dict) else {}
        sens_vals = res.get("sensitive_values")
        tokens = tuple(p for p in fallback_ptr.split("/") if p)
        red = redact_and_mark_unknowns(values, sensitive_mask=sens_vals, pointer_tokens=tokens)
        attrs = red.value if isinstance(red.value, dict) else {}
        redacted_all.extend(red.redacted_paths)
        normalized_entries.append(
            (
                address,
                rtype,
                name,
                ("no-op",),
                attrs,
                fallback_ptr,
                red.redacted_paths,
                (),
                {},
            )
        )

    # Index known resources for cross-reference resolution
    id_to_address: dict[str, str] = {}
    name_to_address: dict[tuple[str, str], str] = {}
    for address, rtype, _name, _actions, attrs, _ptr, _sens, _unk, _unk_ptrs in normalized_entries:
        for id_key in ("id", "arn", "bucket", "name"):
            v = attrs.get(id_key)
            if isinstance(v, str) and v and v != REDACTED_SENTINEL:
                id_to_address.setdefault(v, address)
                name_to_address.setdefault((rtype, v), address)
        id_to_address.setdefault(address, address)

    def _resolve_ref(raw_ref: str | None, expected_types: tuple[str, ...] = ()) -> str | None:
        if not raw_ref or is_unknown_value(raw_ref) or raw_ref == REDACTED_SENTINEL:
            return None
        if raw_ref in id_to_address:
            return id_to_address[raw_ref]
        # Terraform configuration reference like "aws_vpc.main.id" -> "aws_vpc.main"
        parts = raw_ref.split(".")
        if len(parts) >= 2:
            candidate = ".".join(parts[:-1])
            if candidate in id_to_address:
                return id_to_address[candidate]
        for et in expected_types:
            if (et, raw_ref) in name_to_address:
                return name_to_address[(et, raw_ref)]
        return raw_ref

    # Second pass build IR objects
    role_inline_map: dict[str, list[str]] = {}
    role_attach_map: dict[str, list[str]] = {}

    # Pre-scan policy attachments to link onto identities
    for (
        address,
        rtype,
        _name,
        _actions,
        attrs,
        ptr,
        sens_paths,
        unk_paths,
        unk_ptrs,
    ) in normalized_entries:
        r_refs = config_refs.get(address, {})
        pol_ptr = unk_ptrs.get("policy", f"{ptr}/policy" if "policy" in attrs else ptr)
        if rtype == "aws_iam_role_policy":
            role_ref = _resolve_ref(_extract_ref_str(attrs, "role", r_refs), ("aws_iam_role",))
            if role_ref:
                role_inline_map.setdefault(role_ref, []).append(address)
            doc_parsed, doc_sens, doc_unk = _parse_policy_json(attrs.get("policy"))
            permissions.append(
                Permission(
                    id=f"perm:{address}",
                    address=address,
                    policy_kind="identity_inline",
                    target_ref=role_ref or "",
                    document=doc_parsed,
                    provenance=Provenance(address, pol_ptr),
                    sensitive=doc_sens or bool(sens_paths),
                    unknown=doc_unk or bool(unk_paths),
                )
            )
        elif rtype == "aws_iam_user_policy":
            user_ref = _resolve_ref(_extract_ref_str(attrs, "user", r_refs), ("aws_iam_user",))
            if user_ref:
                role_inline_map.setdefault(user_ref, []).append(address)
            doc_parsed, doc_sens, doc_unk = _parse_policy_json(attrs.get("policy"))
            permissions.append(
                Permission(
                    id=f"perm:{address}",
                    address=address,
                    policy_kind="identity_inline",
                    target_ref=user_ref or "",
                    document=doc_parsed,
                    provenance=Provenance(address, pol_ptr),
                    sensitive=doc_sens or bool(sens_paths),
                    unknown=doc_unk or bool(unk_paths),
                )
            )
        elif rtype == "aws_iam_role_policy_attachment":
            role_ref = _resolve_ref(_extract_ref_str(attrs, "role", r_refs), ("aws_iam_role",))
            pol_ref = _resolve_ref(
                _extract_ref_str(attrs, "policy_arn", r_refs), ("aws_iam_policy",)
            )
            if role_ref and pol_ref:
                role_attach_map.setdefault(role_ref, []).append(pol_ref)
        elif rtype == "aws_iam_user_policy_attachment":
            user_ref = _resolve_ref(_extract_ref_str(attrs, "user", r_refs), ("aws_iam_user",))
            pol_ref = _resolve_ref(
                _extract_ref_str(attrs, "policy_arn", r_refs), ("aws_iam_policy",)
            )
            if user_ref and pol_ref:
                role_attach_map.setdefault(user_ref, []).append(pol_ref)
        elif rtype == "aws_iam_policy":
            doc_parsed, doc_sens, doc_unk = _parse_policy_json(attrs.get("policy"))
            permissions.append(
                Permission(
                    id=f"perm:{address}",
                    address=address,
                    policy_kind="identity_managed",
                    target_ref=address,
                    document=doc_parsed,
                    provenance=Provenance(address, f"{ptr}/policy"),
                    sensitive=doc_sens or bool(sens_paths),
                    unknown=doc_unk or bool(unk_paths),
                )
            )
        elif rtype == "aws_s3_bucket_policy":
            bucket_ref = _resolve_ref(_extract_ref_str(attrs, "bucket", r_refs), ("aws_s3_bucket",))
            doc_parsed, doc_sens, doc_unk = _parse_policy_json(attrs.get("policy"))
            permissions.append(
                Permission(
                    id=f"perm:{address}",
                    address=address,
                    policy_kind="resource",
                    target_ref=bucket_ref or "",
                    document=doc_parsed,
                    provenance=Provenance(address, f"{ptr}/policy"),
                    sensitive=doc_sens or bool(sens_paths),
                    unknown=doc_unk or bool(unk_paths),
                )
            )
        elif rtype == "aws_kms_key" and "policy" in attrs:
            doc_parsed, doc_sens, doc_unk = _parse_policy_json(attrs.get("policy"))
            permissions.append(
                Permission(
                    id=f"perm:{address}",
                    address=address,
                    policy_kind="resource",
                    target_ref=address,
                    document=doc_parsed,
                    provenance=Provenance(address, f"{ptr}/policy"),
                    sensitive=doc_sens or bool(sens_paths),
                    unknown=doc_unk or bool(unk_paths),
                )
            )
        elif rtype == "aws_sqs_queue" and "policy" in attrs:
            doc_parsed, doc_sens, doc_unk = _parse_policy_json(attrs.get("policy"))
            permissions.append(
                Permission(
                    id=f"perm:{address}",
                    address=address,
                    policy_kind="resource",
                    target_ref=address,
                    document=doc_parsed,
                    provenance=Provenance(address, f"{ptr}/policy"),
                    sensitive=doc_sens or bool(sens_paths),
                    unknown=doc_unk or bool(unk_paths),
                )
            )
        elif rtype == "aws_organizations_policy":
            doc_parsed, doc_sens, doc_unk = _parse_policy_json(attrs.get("content"))
            permissions.append(
                Permission(
                    id=f"perm:{address}",
                    address=address,
                    policy_kind="scp",
                    target_ref="org_scp",
                    document=doc_parsed,
                    provenance=Provenance(address, f"{ptr}/content"),
                    sensitive=doc_sens or bool(sens_paths),
                    unknown=doc_unk or bool(unk_paths),
                )
            )

    # Optional SCP policies supplied via AnalysisConfig
    for idx, scp_doc in enumerate(cfg.scp_policies):
        permissions.append(
            Permission(
                id=f"perm:config_scp_{idx}",
                address=f"config.scp[{idx}]",
                policy_kind="scp",
                target_ref="org_scp",
                document=scp_doc,
                provenance=Provenance(f"config.scp[{idx}]", f"/scp_policies/{idx}", "config"),
                sensitive=False,
                unknown=False,
            )
        )

    # Build subnet->vpc mapping to enrich resources inside subnets
    subnet_to_vpc: dict[str, str] = {}
    for address, rtype, _name, _actions, attrs, _ptr, _sens, _unk, _unk_ptrs in normalized_entries:
        if rtype == "aws_subnet":
            r_refs = config_refs.get(address, {})
            vpc_ref = _resolve_ref(_extract_ref_str(attrs, "vpc_id", r_refs), ("aws_vpc",))
            if vpc_ref:
                subnet_to_vpc[address] = vpc_ref

    for (
        address,
        rtype,
        name,
        actions,
        attrs,
        ptr,
        sens_paths,
        unk_paths,
        unk_ptrs,
    ) in normalized_entries:
        r_refs = config_refs.get(address, {})
        subnet_ref = _resolve_ref(_extract_ref_str(attrs, "subnet_id", r_refs), ("aws_subnet",))
        vpc_ref = _resolve_ref(_extract_ref_str(attrs, "vpc_id", r_refs), ("aws_vpc",))
        if not vpc_ref and subnet_ref and subnet_ref in subnet_to_vpc:
            vpc_ref = subnet_to_vpc[subnet_ref]

        assets.append(
            Asset(
                id=f"asset:{address}",
                address=address,
                resource_type=rtype,
                name=name,
                actions=actions,
                attributes=attrs,
                provenance=Provenance(address, ptr),
                sensitive=bool(sens_paths),
                unknown=bool(unk_paths),
                sensitive_paths=sens_paths,
                unknown_paths=unk_paths,
                vpc_id=vpc_ref,
                subnet_id=subnet_ref,
                is_critical=rtype in CRITICAL_ASSET_TYPES,
                is_entry_candidate=rtype in ENTRY_CANDIDATE_TYPES,
                unknown_field_pointers=unk_ptrs,
            )
        )

        if rtype in IDENTITY_RESOURCE_TYPES:
            trust_doc = None
            trust_sens = False
            trust_unk = False
            if rtype == "aws_iam_role":
                trust_doc, trust_sens, trust_unk = _parse_policy_json(
                    attrs.get("assume_role_policy")
                )
            boundary_ref = _resolve_ref(
                _extract_ref_str(attrs, "permissions_boundary", r_refs), ("aws_iam_policy",)
            )
            if is_unknown_value(attrs.get("permissions_boundary")):
                boundary_ref = "__UNKNOWN_BOUNDARY__"

            inline_refs = list(role_inline_map.get(address, []))
            inline_blocks = attrs.get("inline_policy")
            if isinstance(inline_blocks, list):
                for b_idx, block in enumerate(inline_blocks):
                    if isinstance(block, dict):
                        doc_p, d_sens, d_unk = _parse_policy_json(block.get("policy"))
                        block_id = f"{address}#inline_policy[{b_idx}]"
                        inline_refs.append(block_id)
                        permissions.append(
                            Permission(
                                id=f"perm:{block_id}",
                                address=block_id,
                                policy_kind="identity_inline",
                                target_ref=address,
                                document=doc_p,
                                provenance=Provenance(
                                    address, f"{ptr}/inline_policy/{b_idx}/policy"
                                ),
                                sensitive=d_sens,
                                unknown=d_unk,
                            )
                        )

            attached_refs = list(role_attach_map.get(address, []))
            managed_arns = attrs.get("managed_policy_arns")
            if isinstance(managed_arns, list):
                for m_arn in managed_arns:
                    if isinstance(m_arn, str):
                        resolved = _resolve_ref(m_arn, ("aws_iam_policy",))
                        if resolved:
                            attached_refs.append(resolved)

            raw_arn = attrs.get("arn")
            known_arn = (
                str(raw_arn)
                if isinstance(raw_arn, str) and raw_arn and not is_unknown_value(raw_arn)
                else None
            )
            identities.append(
                Identity(
                    id=f"identity:{address}",
                    address=address,
                    principal_type="role" if rtype == "aws_iam_role" else "user",
                    name=str(attrs.get("name") or name),
                    is_non_human=True,
                    trust_policy=trust_doc,
                    permission_boundary_ref=boundary_ref,
                    inline_policy_refs=tuple(dict.fromkeys(inline_refs)),
                    attached_policy_refs=tuple(dict.fromkeys(attached_refs)),
                    provenance=Provenance(address, ptr),
                    sensitive=bool(sens_paths) or trust_sens,
                    unknown=bool(unk_paths) or trust_unk,
                    arn=known_arn,
                    unknown_field_pointers=unk_ptrs,
                )
            )

        if rtype in NETWORK_RESOURCE_KIND_MAP:
            kind = NETWORK_RESOURCE_KIND_MAP[rtype]
            if rtype == "aws_vpc":
                vpc_ref = address
            elif rtype == "aws_subnet":
                subnet_ref = address
            network_nodes.append(
                NetworkNode(
                    id=f"net:{address}",
                    address=address,
                    kind=kind,
                    attributes=attrs,
                    provenance=Provenance(address, ptr),
                    vpc_id=vpc_ref,
                    subnet_id=subnet_ref,
                    sensitive=bool(sens_paths),
                    unknown=bool(unk_paths),
                    unknown_field_pointers=unk_ptrs,
                )
            )

    return CompiledPlan(
        format_version=parsed_doc.format_version,
        terraform_version=parsed_doc.terraform_version,
        resource_changes_count=parsed_doc.resource_changes_count,
        assets=tuple(assets),
        identities=tuple(identities),
        permissions=tuple(permissions),
        network_nodes=tuple(network_nodes),
        configuration_refs=config_refs,
        redacted_paths=tuple(dict.fromkeys(redacted_all)),
        unknown_paths=tuple(dict.fromkeys(unknown_all)),
        diagnostics=tuple(diagnostics),
    )


def compile_plan_bytes(
    raw_bytes: bytes,
    config: AnalysisConfig | None = None,
) -> CompiledPlan:
    """Validate, redact, and compile raw Terraform saved plan bytes into IR."""
    parsed = parse_and_validate_plan_bytes(raw_bytes, config=config)
    return compile_parsed_plan(parsed, config=config)
