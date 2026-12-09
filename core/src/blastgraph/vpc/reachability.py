"""Deterministic IP/CIDR routing, stateless NACL, and stateful Security Group evaluator."""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from typing import Any

from blastgraph.compiler.compiler import CompiledPlan
from blastgraph.models import (
    REDACTED_SENTINEL,
    Asset,
    RemediationPatch,
    VpcDecision,
    is_unknown_value,
)

IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network


@dataclass(frozen=True)
class SgRule:
    rule_id: str
    direction: str  # ingress | egress
    protocol: str
    from_port: int | None
    to_port: int | None
    cidrs: tuple[str, ...]
    referenced_sg_ids: tuple[str, ...]
    unknown: bool
    pointer: str


@dataclass(frozen=True)
class NaclRule:
    rule_number: int
    direction: str  # ingress | egress
    action: str  # allow | deny
    protocol: str
    from_port: int | None
    to_port: int | None
    cidr: str
    unknown: bool
    pointer: str


@dataclass(frozen=True)
class RouteEntry:
    cidr: str
    target: str  # local | igw:<addr> | nat:<addr> | other:<str>
    unknown: bool
    pointer: str


@dataclass(frozen=True)
class VpcTopology:
    """Normalized VPC routing, subnet, SG, and NACL index compiled from IR."""

    vpc_cidrs: dict[str, IPNetwork | None]
    subnet_cidrs: dict[str, IPNetwork | None]
    subnet_vpcs: dict[str, str]
    subnet_public_ip_flag: dict[str, bool | None]
    subnet_routes: dict[str, tuple[RouteEntry, ...]]
    subnet_nacls: dict[str, tuple[NaclRule, ...]]
    sg_rules: dict[str, tuple[SgRule, ...]]
    igw_addresses: frozenset[str]
    nat_addresses: frozenset[str]
    db_subnet_groups: dict[str, tuple[str, ...]]
    asset_sgs: dict[str, tuple[str, ...]]
    asset_subnets: dict[str, tuple[str, ...]]


@dataclass(frozen=True)
class VpcEvaluation:
    """Reachability result for a specific source -> destination -> protocol:port query."""

    source_id: str
    target_id: str
    protocol: str
    port: int
    decision: VpcDecision
    explanation: str
    rule_trace: tuple[str, ...]
    json_pointers: tuple[str, ...]
    assumptions: tuple[str, ...] = ()
    blocking_sg_rule_ids: tuple[str, ...] = ()
    matching_sg_rule_ids: tuple[str, ...] = ()


def _parse_network(raw: Any) -> IPNetwork | None:
    if is_unknown_value(raw) or not isinstance(raw, str) or not raw or raw == REDACTED_SENTINEL:
        return None
    try:
        return ipaddress.ip_network(raw.strip(), strict=False)
    except ValueError:
        return None


def _normalize_proto(raw: Any) -> str:
    if is_unknown_value(raw):
        return "__unknown__"
    s = str(raw).strip().lower()
    if s in {"-1", "all"}:
        return "-1"
    if s in {"6", "tcp"}:
        return "tcp"
    if s in {"17", "udp"}:
        return "udp"
    return s


def _proto_matches(rule_proto: str, query_proto: str) -> bool:
    return rule_proto == "-1" or rule_proto == query_proto


def _parse_port(val: Any) -> int | None:
    if is_unknown_value(val) or val is None:
        return None
    try:
        return int(val)
    except (TypeError, ValueError):
        return None


def _port_matches(rule_proto: str, from_p: int | None, to_p: int | None, port: int) -> bool:
    if rule_proto == "-1":
        return True
    if from_p is None or to_p is None:
        return False
    if from_p == 0 and to_p == 0:
        return True
    lo, hi = (from_p, to_p) if from_p <= to_p else (to_p, from_p)
    return lo <= port <= hi


def _port_range_overlaps(
    rule_proto: str, from_p: int | None, to_p: int | None, q_lo: int, q_hi: int
) -> bool:
    if rule_proto == "-1":
        return True
    if from_p is None or to_p is None:
        return False
    if from_p == 0 and to_p == 0:
        return True
    lo, hi = (from_p, to_p) if from_p <= to_p else (to_p, from_p)
    return not (hi < q_lo or lo > q_hi)


def _cidr_overlaps(cidr_a: str, net_b: IPNetwork) -> bool:
    net_a = _parse_network(cidr_a)
    if net_a is None or net_a.version != net_b.version:
        return False
    return net_a.overlaps(net_b)


def _extract_list_refs(
    attrs: dict[str, Any],
    key: str,
    config_refs: dict[str, tuple[str, ...]],
    id_lookup: dict[str, str],
) -> tuple[str, ...]:
    items: list[str] = []
    raw = attrs.get(key)
    if isinstance(raw, list):
        for entry in raw:
            if isinstance(entry, str) and entry and entry != REDACTED_SENTINEL:
                items.append(id_lookup.get(entry, entry))
    elif isinstance(raw, str) and raw and raw != REDACTED_SENTINEL:
        items.append(id_lookup.get(raw, raw))

    for ref in config_refs.get(key, ()):
        parts = ref.split(".")
        candidate = ".".join(parts[:-1]) if len(parts) >= 2 else ref
        items.append(id_lookup.get(candidate, candidate))
    return tuple(dict.fromkeys(items))


def build_vpc_topology(compiled: CompiledPlan) -> VpcTopology:
    """Index VPC CIDRs, subnets, route tables, NACLs, and Security Groups from IR."""
    # Map known resource IDs/names to addresses
    id_lookup: dict[str, str] = {}
    for n in compiled.network_nodes:
        id_lookup[n.address] = n.address
        for k in ("id", "arn", "name"):
            v = n.attributes.get(k)
            if isinstance(v, str) and v and v != REDACTED_SENTINEL:
                id_lookup.setdefault(v, n.address)
    for a in compiled.assets:
        id_lookup.setdefault(a.address, a.address)
        for k in ("id", "arn", "name"):
            v = a.attributes.get(k)
            if isinstance(v, str) and v and v != REDACTED_SENTINEL:
                id_lookup.setdefault(v, a.address)

    def _resolve_one(raw: Any, addr: str, attr_key: str) -> str | None:
        if isinstance(raw, str) and raw and raw != REDACTED_SENTINEL:
            return id_lookup.get(raw, raw)
        refs = compiled.configuration_refs.get(addr, {}).get(attr_key, ())
        for r in refs:
            parts = r.split(".")
            cand = ".".join(parts[:-1]) if len(parts) >= 2 else r
            return id_lookup.get(cand, cand)
        return None

    vpc_cidrs: dict[str, IPNetwork | None] = {}
    subnet_cidrs: dict[str, IPNetwork | None] = {}
    subnet_vpcs: dict[str, str] = {}
    subnet_public_ip_flag: dict[str, bool | None] = {}
    igw_addresses: set[str] = set()
    nat_addresses: set[str] = set()
    rt_routes: dict[str, list[RouteEntry]] = {}
    rt_vpcs: dict[str, str] = {}
    subnet_rt_map: dict[str, str] = {}
    vpc_main_rt_map: dict[str, str] = {}
    nacl_rules_by_addr: dict[str, list[NaclRule]] = {}
    nacl_vpcs: dict[str, str] = {}
    subnet_nacl_map: dict[str, str] = {}
    sg_rules_map: dict[str, list[SgRule]] = {}
    db_subnet_groups: dict[str, tuple[str, ...]] = {}

    for node in compiled.network_nodes:
        attrs = node.attributes
        if node.kind == "vpc":
            vpc_cidrs[node.address] = _parse_network(attrs.get("cidr_block"))
        elif node.kind == "subnet":
            subnet_cidrs[node.address] = _parse_network(attrs.get("cidr_block"))
            vref = _resolve_one(attrs.get("vpc_id"), node.address, "vpc_id") or node.vpc_id
            if vref:
                subnet_vpcs[node.address] = vref
            mp = attrs.get("map_public_ip_on_launch")
            subnet_public_ip_flag[node.address] = None if is_unknown_value(mp) else bool(mp)
        elif node.kind == "igw":
            igw_addresses.add(node.address)
        elif node.kind == "nat_gw":
            nat_addresses.add(node.address)
        elif node.kind == "route_table":
            vref = _resolve_one(attrs.get("vpc_id"), node.address, "vpc_id") or node.vpc_id
            if vref:
                rt_vpcs[node.address] = vref
            entries = rt_routes.setdefault(node.address, [])
            if vref and vref in vpc_cidrs and vpc_cidrs[vref] is not None:
                entries.append(
                    RouteEntry(
                        cidr=str(vpc_cidrs[vref]),
                        target="local",
                        unknown=False,
                        pointer=node.provenance.json_pointer,
                    )
                )
            raw_routes = attrs.get("route")
            if isinstance(raw_routes, list):
                for r_idx, r in enumerate(raw_routes):
                    if not isinstance(r, dict):
                        continue
                    r_ptr = f"{node.provenance.json_pointer}/route/{r_idx}"
                    cidr_val = r.get("cidr_block") or r.get("ipv6_cidr_block")
                    if is_unknown_value(cidr_val):
                        entries.append(RouteEntry("", "unknown", True, r_ptr))
                        continue
                    gw = _resolve_one(r.get("gateway_id"), node.address, "route")
                    nat = _resolve_one(r.get("nat_gateway_id"), node.address, "route")
                    tgt = "other"
                    unk = False
                    if gw and gw in igw_addresses:
                        tgt = f"igw:{gw}"
                    elif nat and nat in nat_addresses:
                        tgt = f"nat:{nat}"
                    elif gw == "local":
                        tgt = "local"
                    elif is_unknown_value(r.get("gateway_id")) or is_unknown_value(
                        r.get("nat_gateway_id")
                    ):
                        unk = True
                        tgt = "unknown"
                    elif gw or nat:
                        tgt = f"gw:{gw or nat}"
                    entries.append(RouteEntry(str(cidr_val or ""), tgt, unk, r_ptr))
        elif node.kind == "route_table_association":
            sref = _resolve_one(attrs.get("subnet_id"), node.address, "subnet_id")
            rtref = _resolve_one(attrs.get("route_table_id"), node.address, "route_table_id")
            if sref and rtref:
                subnet_rt_map[sref] = rtref
        elif node.kind == "main_route_table_association":
            vref = _resolve_one(attrs.get("vpc_id"), node.address, "vpc_id") or node.vpc_id
            rtref = _resolve_one(attrs.get("route_table_id"), node.address, "route_table_id")
            if vref and rtref:
                vpc_main_rt_map[vref] = rtref
        elif node.kind == "security_group":
            sg_rules_map.setdefault(node.address, [])
            for direction in ("ingress", "egress"):
                blocks = attrs.get(direction)
                if is_unknown_value(blocks):
                    sg_rules_map[node.address].append(
                        SgRule(
                            rule_id=f"{node.address}:{direction}:unknown",
                            direction=direction,
                            protocol="-1",
                            from_port=None,
                            to_port=None,
                            cidrs=(),
                            referenced_sg_ids=(),
                            unknown=True,
                            pointer=f"{node.provenance.json_pointer}/{direction}",
                        )
                    )
                    continue
                if isinstance(blocks, list):
                    for idx, blk in enumerate(blocks):
                        if not isinstance(blk, dict):
                            continue
                        ptr = f"{node.provenance.json_pointer}/{direction}/{idx}"
                        proto = _normalize_proto(blk.get("protocol", "-1"))
                        fp = _parse_port(blk.get("from_port"))
                        tp = _parse_port(blk.get("to_port"))
                        cidrs_raw = blk.get("cidr_blocks") or []
                        ipv6_raw = blk.get("ipv6_cidr_blocks") or []
                        cidrs = tuple(
                            str(c)
                            for c in (list(cidrs_raw) if isinstance(cidrs_raw, list) else [])
                            + (list(ipv6_raw) if isinstance(ipv6_raw, list) else [])
                            if isinstance(c, str)
                        )
                        sgs_raw = blk.get("security_groups") or []
                        ref_sgs = tuple(
                            id_lookup.get(str(s), str(s))
                            for s in (sgs_raw if isinstance(sgs_raw, list) else [])
                            if isinstance(s, str)
                        )
                        unk = (
                            proto == "__unknown__"
                            or is_unknown_value(blk.get("cidr_blocks"))
                            or is_unknown_value(blk.get("from_port"))
                            or is_unknown_value(blk.get("to_port"))
                        )
                        sg_rules_map[node.address].append(
                            SgRule(
                                rule_id=f"{node.address}:{direction}:{idx}",
                                direction=direction,
                                protocol=proto,
                                from_port=fp,
                                to_port=tp,
                                cidrs=cidrs,
                                referenced_sg_ids=ref_sgs,
                                unknown=unk,
                                pointer=ptr,
                            )
                        )
        elif node.kind == "nacl":
            vref = _resolve_one(attrs.get("vpc_id"), node.address, "vpc_id") or node.vpc_id
            if vref:
                nacl_vpcs[node.address] = vref
            nrules = nacl_rules_by_addr.setdefault(node.address, [])
            for direction in ("ingress", "egress"):
                blocks = attrs.get(direction)
                if isinstance(blocks, list):
                    for idx, blk in enumerate(blocks):
                        if not isinstance(blk, dict):
                            continue
                        ptr = f"{node.provenance.json_pointer}/{direction}/{idx}"
                        nrules.append(
                            NaclRule(
                                rule_number=int(blk.get("rule_no", blk.get("rule_number", 100))),
                                direction=direction,
                                action=str(blk.get("action", "allow")).lower(),
                                protocol=_normalize_proto(blk.get("protocol", "-1")),
                                from_port=_parse_port(blk.get("from_port")),
                                to_port=_parse_port(blk.get("to_port")),
                                cidr=str(blk.get("cidr_block") or blk.get("ipv6_cidr_block") or ""),
                                unknown=is_unknown_value(blk.get("cidr_block"))
                                or is_unknown_value(blk.get("action")),
                                pointer=ptr,
                            )
                        )
            s_ids = _extract_list_refs(
                attrs, "subnet_ids", compiled.configuration_refs.get(node.address, {}), id_lookup
            )
            for sid in s_ids:
                subnet_nacl_map[sid] = node.address

    # Second pass: standalone aws_route, aws_security_group_rule, aws_vpc_security_group_*_rule, aws_network_acl_rule
    for node in compiled.network_nodes:
        attrs = node.attributes
        if node.kind == "route":
            rtref = _resolve_one(attrs.get("route_table_id"), node.address, "route_table_id")
            if rtref:
                gw = _resolve_one(attrs.get("gateway_id"), node.address, "gateway_id")
                nat = _resolve_one(attrs.get("nat_gateway_id"), node.address, "nat_gateway_id")
                cidr_val = attrs.get("destination_cidr_block") or attrs.get(
                    "destination_ipv6_cidr_block"
                )
                tgt = "other"
                unk = is_unknown_value(cidr_val)
                if gw and gw in igw_addresses:
                    tgt = f"igw:{gw}"
                elif nat and nat in nat_addresses:
                    tgt = f"nat:{nat}"
                elif gw or nat:
                    tgt = f"gw:{gw or nat}"
                elif is_unknown_value(attrs.get("gateway_id")) or is_unknown_value(
                    attrs.get("nat_gateway_id")
                ):
                    unk = True
                rt_routes.setdefault(rtref, []).append(
                    RouteEntry(str(cidr_val or ""), tgt, unk, node.provenance.json_pointer)
                )
        elif node.kind in {"security_group_rule", "vpc_sg_ingress_rule", "vpc_sg_egress_rule"}:
            sgref = _resolve_one(attrs.get("security_group_id"), node.address, "security_group_id")
            if sgref:
                if node.kind == "vpc_sg_ingress_rule":
                    direction = "ingress"
                elif node.kind == "vpc_sg_egress_rule":
                    direction = "egress"
                else:
                    direction = str(attrs.get("type", "ingress")).lower()
                proto = _normalize_proto(attrs.get("ip_protocol", attrs.get("protocol", "-1")))
                fp = _parse_port(attrs.get("from_port"))
                tp = _parse_port(attrs.get("to_port"))
                cidrs: list[str] = []
                if isinstance(attrs.get("cidr_ipv4"), str):
                    cidrs.append(attrs["cidr_ipv4"])
                if isinstance(attrs.get("cidr_ipv6"), str):
                    cidrs.append(attrs["cidr_ipv6"])
                if isinstance(attrs.get("cidr_blocks"), list):
                    cidrs.extend(str(c) for c in attrs["cidr_blocks"] if isinstance(c, str))
                if isinstance(attrs.get("ipv6_cidr_blocks"), list):
                    cidrs.extend(str(c) for c in attrs["ipv6_cidr_blocks"] if isinstance(c, str))
                ref_sgs: list[str] = []
                src_sg = _resolve_one(
                    attrs.get("source_security_group_id")
                    or attrs.get("referenced_security_group_id"),
                    node.address,
                    "source_security_group_id",
                )
                if src_sg:
                    ref_sgs.append(src_sg)
                sg_rules_map.setdefault(sgref, []).append(
                    SgRule(
                        rule_id=node.address,
                        direction=direction,
                        protocol=proto,
                        from_port=fp,
                        to_port=tp,
                        cidrs=tuple(cidrs),
                        referenced_sg_ids=tuple(ref_sgs),
                        unknown=proto == "__unknown__"
                        or is_unknown_value(attrs.get("cidr_blocks")),
                        pointer=node.provenance.json_pointer,
                    )
                )
        elif node.kind == "nacl_rule":
            nref = _resolve_one(attrs.get("network_acl_id"), node.address, "network_acl_id")
            if nref:
                direction = "egress" if bool(attrs.get("egress")) else "ingress"
                nacl_rules_by_addr.setdefault(nref, []).append(
                    NaclRule(
                        rule_number=int(attrs.get("rule_number", 100)),
                        direction=direction,
                        action=str(attrs.get("rule_action", "allow")).lower(),
                        protocol=_normalize_proto(attrs.get("protocol", "-1")),
                        from_port=_parse_port(attrs.get("from_port")),
                        to_port=_parse_port(attrs.get("to_port")),
                        cidr=str(attrs.get("cidr_block") or attrs.get("ipv6_cidr_block") or ""),
                        unknown=is_unknown_value(attrs.get("cidr_block")),
                        pointer=node.provenance.json_pointer,
                    )
                )
        elif node.kind == "nacl_association":
            sref = _resolve_one(attrs.get("subnet_id"), node.address, "subnet_id")
            nref = _resolve_one(attrs.get("network_acl_id"), node.address, "network_acl_id")
            if sref and nref:
                subnet_nacl_map[sref] = nref

    # DB subnet groups + asset SG/subnet associations
    for a in compiled.assets:
        if a.resource_type == "aws_db_subnet_group":
            s_ids = _extract_list_refs(
                a.attributes,
                "subnet_ids",
                compiled.configuration_refs.get(a.address, {}),
                id_lookup,
            )
            db_subnet_groups[a.address] = s_ids
            if isinstance(a.attributes.get("name"), str):
                db_subnet_groups[a.attributes["name"]] = s_ids

    asset_sgs: dict[str, tuple[str, ...]] = {}
    asset_subnets: dict[str, tuple[str, ...]] = {}
    for a in compiled.assets:
        r_refs = compiled.configuration_refs.get(a.address, {})
        sgs: list[str] = []
        for sg_key in ("vpc_security_group_ids", "security_groups"):
            sgs.extend(_extract_list_refs(a.attributes, sg_key, r_refs, id_lookup))
        vpc_cfg = a.attributes.get("vpc_config")
        if isinstance(vpc_cfg, dict):
            sgs.extend(_extract_list_refs(vpc_cfg, "security_group_ids", r_refs, id_lookup))
        asset_sgs[a.address] = tuple(dict.fromkeys(sgs))

        subs: list[str] = []
        if a.subnet_id:
            subs.append(a.subnet_id)
        if isinstance(vpc_cfg, dict):
            subs.extend(_extract_list_refs(vpc_cfg, "subnet_ids", r_refs, id_lookup))
        db_sg_name = _resolve_one(
            a.attributes.get("db_subnet_group_name"), a.address, "db_subnet_group_name"
        )
        if db_sg_name and db_sg_name in db_subnet_groups:
            subs.extend(db_subnet_groups[db_sg_name])
        asset_subnets[a.address] = tuple(dict.fromkeys(subs))

    # Map subnets to routes and NACLs (explicit association, then VPC route table with local route)
    subnet_routes: dict[str, tuple[RouteEntry, ...]] = {}
    for s_addr, v_addr in subnet_vpcs.items():
        if s_addr in subnet_rt_map:
            subnet_routes[s_addr] = tuple(rt_routes.get(subnet_rt_map[s_addr], []))
        elif v_addr in vpc_main_rt_map:
            subnet_routes[s_addr] = tuple(rt_routes.get(vpc_main_rt_map[v_addr], []))
        else:
            # Ensure VPC local route is known if VPC CIDR exists, else empty
            vpc_rts = [rt for rt, rv in rt_vpcs.items() if rv == v_addr]
            if len(vpc_rts) == 1:
                subnet_routes[s_addr] = tuple(rt_routes.get(vpc_rts[0], []))
            elif v_addr in vpc_cidrs and vpc_cidrs[v_addr] is not None:
                subnet_routes[s_addr] = (
                    RouteEntry(str(vpc_cidrs[v_addr]), "local", False, f"implied_local:{v_addr}"),
                )
            else:
                subnet_routes[s_addr] = ()

    subnet_nacls: dict[str, tuple[NaclRule, ...]] = {}
    for s_addr in subnet_vpcs:
        if s_addr in subnet_nacl_map:
            rules = sorted(
                nacl_rules_by_addr.get(subnet_nacl_map[s_addr], []),
                key=lambda r: r.rule_number,
            )
            subnet_nacls[s_addr] = tuple(rules)
        else:
            subnet_nacls[s_addr] = ()

    return VpcTopology(
        vpc_cidrs=vpc_cidrs,
        subnet_cidrs=subnet_cidrs,
        subnet_vpcs=subnet_vpcs,
        subnet_public_ip_flag=subnet_public_ip_flag,
        subnet_routes=subnet_routes,
        subnet_nacls=subnet_nacls,
        sg_rules={k: tuple(v) for k, v in sg_rules_map.items()},
        igw_addresses=frozenset(igw_addresses),
        nat_addresses=frozenset(nat_addresses),
        db_subnet_groups=db_subnet_groups,
        asset_sgs=asset_sgs,
        asset_subnets=asset_subnets,
    )


def _evaluate_nacl(
    rules: tuple[NaclRule, ...],
    direction: str,
    src_or_dst_net: IPNetwork,
    protocol: str,
    port_lo: int,
    port_hi: int,
) -> tuple[VpcDecision, str, list[str]]:
    """Evaluate stateless NACL rules in ascending rule_number order."""
    if not rules:
        return (
            VpcDecision.REACHABLE,
            f"default_nacl_{direction}_allow",
            [],
        )

    for rule in sorted((r for r in rules if r.direction == direction), key=lambda x: x.rule_number):
        if rule.unknown:
            return (
                VpcDecision.INDETERMINATE,
                f"nacl_rule_{rule.rule_number}_{direction}_unknown",
                [rule.pointer],
            )
        if not _proto_matches(rule.protocol, protocol):
            continue
        if not _port_range_overlaps(rule.protocol, rule.from_port, rule.to_port, port_lo, port_hi):
            continue
        if not _cidr_overlaps(rule.cidr, src_or_dst_net):
            continue
        if rule.action == "deny":
            return (
                VpcDecision.BLOCKED,
                f"nacl_{direction}_rule_{rule.rule_number}_DENY",
                [rule.pointer],
            )
        return (
            VpcDecision.REACHABLE,
            f"nacl_{direction}_rule_{rule.rule_number}_ALLOW",
            [rule.pointer],
        )

    return (
        VpcDecision.BLOCKED,
        f"nacl_{direction}_implicit_DENY",
        [rules[0].pointer],
    )


def evaluate_internet_to_asset(
    target: Asset,
    topology: VpcTopology,
    protocol: str = "tcp",
    port: int = 22,
    patch: RemediationPatch | None = None,
) -> VpcEvaluation:
    """Determine if public Internet can reach target asset on protocol:port."""
    trace: list[str] = []
    pointers: list[str] = [target.provenance.json_pointer]
    assumptions: list[str] = []

    if patch and target.address in patch.restricted_public_ips:
        return VpcEvaluation(
            source_id="internet:public",
            target_id=target.id,
            protocol=protocol,
            port=port,
            decision=VpcDecision.BLOCKED,
            explanation=f"Simulated fix disabled public IP exposure on '{target.address}'.",
            rule_trace=("simulated_fix:public_ip_disabled",),
            json_pointers=(target.provenance.json_pointer,),
        )

    if target.resource_type == "aws_instance":
        pub_flag = target.attributes.get("associate_public_ip_address")
        if is_unknown_value(pub_flag):
            ptr = target.unknown_field_pointers.get(
                "associate_public_ip_address", target.provenance.json_pointer
            )
            return VpcEvaluation(
                source_id="internet:public",
                target_id=target.id,
                protocol=protocol,
                port=port,
                decision=VpcDecision.INDETERMINATE,
                explanation=f"associate_public_ip_address on '{target.address}' is after_unknown.",
                rule_trace=("associate_public_ip_address:after_unknown",),
                json_pointers=(ptr,),
                assumptions=("Public IP assignment is unknown until apply.",),
            )
        subnets = topology.asset_subnets.get(target.address, ())
        subnet_map_pub = any(topology.subnet_public_ip_flag.get(s) is True for s in subnets)
        if pub_flag is False or (pub_flag is None and not subnet_map_pub):
            return VpcEvaluation(
                source_id="internet:public",
                target_id=target.id,
                protocol=protocol,
                port=port,
                decision=VpcDecision.BLOCKED,
                explanation=f"Instance '{target.address}' has no public IP assignment.",
                rule_trace=("no_public_ip_assigned",),
                json_pointers=(target.provenance.json_pointer,),
            )

    if target.resource_type in {"aws_db_instance", "aws_rds_cluster"}:
        pub_acc = target.attributes.get("publicly_accessible")
        if is_unknown_value(pub_acc):
            ptr = target.unknown_field_pointers.get(
                "publicly_accessible", target.provenance.json_pointer
            )
            return VpcEvaluation(
                source_id="internet:public",
                target_id=target.id,
                protocol=protocol,
                port=port,
                decision=VpcDecision.INDETERMINATE,
                explanation=f"publicly_accessible on '{target.address}' is after_unknown.",
                rule_trace=("publicly_accessible:after_unknown",),
                json_pointers=(ptr,),
            )
        if not pub_acc:
            return VpcEvaluation(
                source_id="internet:public",
                target_id=target.id,
                protocol=protocol,
                port=port,
                decision=VpcDecision.BLOCKED,
                explanation=f"Database '{target.address}' has publicly_accessible=false.",
                rule_trace=("db_not_publicly_accessible",),
                json_pointers=(target.provenance.json_pointer,),
            )

    subnets = topology.asset_subnets.get(target.address, ())
    if not subnets:
        return VpcEvaluation(
            source_id="internet:public",
            target_id=target.id,
            protocol=protocol,
            port=port,
            decision=VpcDecision.INDETERMINATE,
            explanation=f"Subnet placement for '{target.address}' is missing or unresolved.",
            rule_trace=("missing_target_subnet",),
            json_pointers=(target.provenance.json_pointer,),
        )

    # Verify at least one subnet routes 0.0.0.0/0 -> IGW
    igw_route_found = False
    unknown_route = False
    for s_addr in subnets:
        routes = topology.subnet_routes.get(s_addr, ())
        for rt in routes:
            pointers.append(rt.pointer)
            if rt.unknown:
                unknown_route = True
            elif rt.cidr in {"0.0.0.0/0", "::/0"} and rt.target.startswith("igw:"):
                igw_route_found = True
                trace.append(f"route({s_addr}):0.0.0.0/0->{rt.target}")

    if not igw_route_found:
        if unknown_route:
            return VpcEvaluation(
                source_id="internet:public",
                target_id=target.id,
                protocol=protocol,
                port=port,
                decision=VpcDecision.INDETERMINATE,
                explanation=f"Route table for '{target.address}' contains unresolved route attributes.",
                rule_trace=tuple(trace or ["route:after_unknown"]),
                json_pointers=tuple(dict.fromkeys(pointers)),
            )
        return VpcEvaluation(
            source_id="internet:public",
            target_id=target.id,
            protocol=protocol,
            port=port,
            decision=VpcDecision.BLOCKED,
            explanation=f"Target subnet(s) for '{target.address}' have no route to an Internet Gateway.",
            rule_trace=("no_igw_route_in_subnet",),
            json_pointers=tuple(dict.fromkeys(pointers)),
        )

    # Check NACL ingress + ephemeral egress return on target subnet
    internet_net = ipaddress.ip_network("0.0.0.0/0")
    for s_addr in subnets:
        if patch and f"{s_addr}:{protocol}:{port}" in patch.blocked_nacl_paths:
            return VpcEvaluation(
                source_id="internet:public",
                target_id=target.id,
                protocol=protocol,
                port=port,
                decision=VpcDecision.BLOCKED,
                explanation=f"Simulated NACL deny blocks {protocol}/{port} into '{s_addr}'.",
                rule_trace=(f"simulated_nacl_deny:{s_addr}:{protocol}:{port}",),
                json_pointers=tuple(dict.fromkeys(pointers)),
            )
        nacls = topology.subnet_nacls.get(s_addr, ())
        in_dec, in_msg, in_ptrs = _evaluate_nacl(
            nacls, "ingress", internet_net, protocol, port, port
        )
        trace.append(in_msg)
        pointers.extend(in_ptrs)
        if in_dec != VpcDecision.REACHABLE:
            return VpcEvaluation(
                source_id="internet:public",
                target_id=target.id,
                protocol=protocol,
                port=port,
                decision=in_dec,
                explanation=f"Target subnet NACL ingress check for '{s_addr}' returned {in_dec.value}: {in_msg}.",
                rule_trace=tuple(trace),
                json_pointers=tuple(dict.fromkeys(pointers)),
            )
        if nacls:
            ephem_dec, ephem_msg, ephem_ptrs = _evaluate_nacl(
                nacls, "egress", internet_net, protocol, 1024, 65535
            )
            trace.append(f"return:{ephem_msg}")
            pointers.extend(ephem_ptrs)
            if ephem_dec != VpcDecision.REACHABLE:
                return VpcEvaluation(
                    source_id="internet:public",
                    target_id=target.id,
                    protocol=protocol,
                    port=port,
                    decision=ephem_dec,
                    explanation=f"Stateless NACL egress return traffic blocked on '{s_addr}': {ephem_msg}.",
                    rule_trace=tuple(trace),
                    json_pointers=tuple(dict.fromkeys(pointers)),
                )

    # Check stateful SG ingress on target SGs
    sgs = topology.asset_sgs.get(target.address, ())
    if not sgs:
        return VpcEvaluation(
            source_id="internet:public",
            target_id=target.id,
            protocol=protocol,
            port=port,
            decision=VpcDecision.INDETERMINATE,
            explanation=f"No Security Groups resolved for '{target.address}'.",
            rule_trace=tuple(trace + ["missing_target_sg"]),
            json_pointers=tuple(dict.fromkeys(pointers)),
        )

    matched_rules: list[str] = []
    sg_unknown = False
    for sg_addr in sgs:
        for rule in topology.sg_rules.get(sg_addr, ()):
            if rule.direction != "ingress":
                continue
            if patch and rule.rule_id in patch.blocked_sg_rules:
                continue
            if rule.unknown:
                sg_unknown = True
                pointers.append(rule.pointer)
                continue
            if not _proto_matches(rule.protocol, protocol):
                continue
            if not _port_matches(rule.protocol, rule.from_port, rule.to_port, port):
                continue
            if any(
                (_cidr_overlaps(c, internet_net) or _cidr_overlaps(c, ipaddress.ip_network("::/0")))
                and c in {"0.0.0.0/0", "::/0"}
                for c in rule.cidrs
            ):
                matched_rules.append(rule.rule_id)
                trace.append(f"sg_ingress_allow:{rule.rule_id}")
                pointers.append(rule.pointer)

    if matched_rules:
        return VpcEvaluation(
            source_id="internet:public",
            target_id=target.id,
            protocol=protocol,
            port=port,
            decision=VpcDecision.REACHABLE,
            explanation=(
                f"Public Internet reaches '{target.address}' via IGW route, NACL, and SG ingress rule(s) "
                f"on {protocol}/{port}."
            ),
            rule_trace=tuple(trace),
            json_pointers=tuple(dict.fromkeys(pointers)),
            assumptions=tuple(assumptions),
            matching_sg_rule_ids=tuple(matched_rules),
        )

    if sg_unknown:
        return VpcEvaluation(
            source_id="internet:public",
            target_id=target.id,
            protocol=protocol,
            port=port,
            decision=VpcDecision.INDETERMINATE,
            explanation=f"Security Group ingress rules for '{target.address}' contain after_unknown fields.",
            rule_trace=tuple(trace + ["sg_ingress:after_unknown"]),
            json_pointers=tuple(dict.fromkeys(pointers)),
        )

    return VpcEvaluation(
        source_id="internet:public",
        target_id=target.id,
        protocol=protocol,
        port=port,
        decision=VpcDecision.BLOCKED,
        explanation=f"Security Groups on '{target.address}' do not permit public {protocol}/{port} ingress.",
        rule_trace=tuple(trace + ["sg_ingress_blocked"]),
        json_pointers=tuple(dict.fromkeys(pointers)),
    )


def evaluate_workload_to_asset(
    source: Asset,
    target: Asset,
    topology: VpcTopology,
    protocol: str = "tcp",
    port: int = 5432,
    patch: RemediationPatch | None = None,
) -> VpcEvaluation:
    """Evaluate reachability between two workloads; VPC membership alone is NEVER sufficient."""
    trace: list[str] = []
    pointers: list[str] = [source.provenance.json_pointer, target.provenance.json_pointer]

    src_subs = topology.asset_subnets.get(source.address, ())
    dst_subs = topology.asset_subnets.get(target.address, ())
    if not src_subs or not dst_subs:
        return VpcEvaluation(
            source_id=source.id,
            target_id=target.id,
            protocol=protocol,
            port=port,
            decision=VpcDecision.INDETERMINATE,
            explanation=f"Missing subnet placement for '{source.address}' or '{target.address}'.",
            rule_trace=("missing_subnet_placement",),
            json_pointers=tuple(dict.fromkeys(pointers)),
        )

    src_sub = src_subs[0]
    dst_sub = dst_subs[0]
    src_cidr = topology.subnet_cidrs.get(src_sub)
    dst_cidr = topology.subnet_cidrs.get(dst_sub)
    if src_cidr is None or dst_cidr is None:
        return VpcEvaluation(
            source_id=source.id,
            target_id=target.id,
            protocol=protocol,
            port=port,
            decision=VpcDecision.INDETERMINATE,
            explanation="Source or target subnet CIDR is missing or after_unknown.",
            rule_trace=("subnet_cidr_unknown",),
            json_pointers=tuple(dict.fromkeys(pointers)),
        )

    src_vpc = topology.subnet_vpcs.get(src_sub)
    dst_vpc = topology.subnet_vpcs.get(dst_sub)
    same_vpc = not (src_vpc and dst_vpc and src_vpc != dst_vpc)

    # Check actual route table reachability (local route within same VPC; never IGW/NAT across isolated VPCs)
    src_routes = topology.subnet_routes.get(src_sub, ())
    routed = False
    unknown_route = False
    for rt in src_routes:
        if rt.unknown:
            unknown_route = True
            pointers.append(rt.pointer)
            continue
        if not same_vpc and (rt.target == "local" or rt.target.startswith(("igw:", "nat:"))):
            continue
        if _cidr_overlaps(rt.cidr, dst_cidr):
            routed = True
            trace.append(f"route({src_sub})->{dst_cidr}:{rt.target}")
            pointers.append(rt.pointer)
            break

    if not routed:
        if unknown_route:
            return VpcEvaluation(
                source_id=source.id,
                target_id=target.id,
                protocol=protocol,
                port=port,
                decision=VpcDecision.INDETERMINATE,
                explanation=f"Route table for '{src_sub}' has unresolved route entries.",
                rule_trace=("route_unknown",),
                json_pointers=tuple(dict.fromkeys(pointers)),
            )
        return VpcEvaluation(
            source_id=source.id,
            target_id=target.id,
            protocol=protocol,
            port=port,
            decision=VpcDecision.BLOCKED,
            explanation=(
                f"No route from '{src_sub}' ({src_cidr}) to '{dst_sub}' ({dst_cidr}); "
                "VPC membership alone does not establish connectivity."
            ),
            rule_trace=("no_route_between_subnets",),
            json_pointers=tuple(dict.fromkeys(pointers)),
        )

    # Check NACLs on source (egress + ephemeral ingress return) and destination (ingress + ephemeral egress return)
    if patch and f"{dst_sub}:{protocol}:{port}" in patch.blocked_nacl_paths:
        return VpcEvaluation(
            source_id=source.id,
            target_id=target.id,
            protocol=protocol,
            port=port,
            decision=VpcDecision.BLOCKED,
            explanation=f"Simulated NACL deny blocks {protocol}/{port} into '{dst_sub}'.",
            rule_trace=(f"simulated_nacl_deny:{dst_sub}:{protocol}:{port}",),
            json_pointers=tuple(dict.fromkeys(pointers)),
        )

    src_nacls = topology.subnet_nacls.get(src_sub, ())
    dst_nacls = topology.subnet_nacls.get(dst_sub, ())
    for label, nacls, dir_name, net, p_lo, p_hi in (
        ("src_nacl_egress", src_nacls, "egress", dst_cidr, port, port),
        ("src_nacl_return", src_nacls, "ingress", dst_cidr, 1024, 65535),
        ("dst_nacl_ingress", dst_nacls, "ingress", src_cidr, port, port),
        ("dst_nacl_return", dst_nacls, "egress", src_cidr, 1024, 65535),
    ):
        if not nacls and label.endswith("return"):
            continue
        dec, msg, ptrs = _evaluate_nacl(nacls, dir_name, net, protocol, p_lo, p_hi)
        trace.append(f"{label}:{msg}")
        pointers.extend(ptrs)
        if dec != VpcDecision.REACHABLE:
            return VpcEvaluation(
                source_id=source.id,
                target_id=target.id,
                protocol=protocol,
                port=port,
                decision=dec,
                explanation=f"Stateless NACL check ({label}) returned {dec.value}: {msg}.",
                rule_trace=tuple(trace),
                json_pointers=tuple(dict.fromkeys(pointers)),
            )

    # Check source SG egress and destination SG ingress
    src_sgs = topology.asset_sgs.get(source.address, ())
    dst_sgs = topology.asset_sgs.get(target.address, ())
    if not src_sgs or not dst_sgs:
        return VpcEvaluation(
            source_id=source.id,
            target_id=target.id,
            protocol=protocol,
            port=port,
            decision=VpcDecision.INDETERMINATE,
            explanation=f"Missing Security Group attachment on '{source.address}' or '{target.address}'.",
            rule_trace=tuple(trace + ["missing_sg_attachment"]),
            json_pointers=tuple(dict.fromkeys(pointers)),
        )

    egress_ok = False
    egress_unknown = False
    for sg_addr in src_sgs:
        rules = topology.sg_rules.get(sg_addr, ())
        if not rules:
            continue
        for rule in rules:
            if rule.direction != "egress":
                continue
            if patch and rule.rule_id in patch.blocked_sg_rules:
                continue
            if rule.unknown:
                egress_unknown = True
                continue
            if not _proto_matches(rule.protocol, protocol):
                continue
            if not _port_matches(rule.protocol, rule.from_port, rule.to_port, port):
                continue
            if any(_cidr_overlaps(c, dst_cidr) for c in rule.cidrs) or any(
                dsg in rule.referenced_sg_ids for dsg in dst_sgs
            ):
                egress_ok = True
                trace.append(f"src_sg_egress_allow:{rule.rule_id}")
                pointers.append(rule.pointer)
                break

    if not egress_ok:
        if egress_unknown:
            return VpcEvaluation(
                source_id=source.id,
                target_id=target.id,
                protocol=protocol,
                port=port,
                decision=VpcDecision.INDETERMINATE,
                explanation=f"Source SG egress rules on '{source.address}' contain after_unknown values.",
                rule_trace=tuple(trace + ["src_sg_egress:after_unknown"]),
                json_pointers=tuple(dict.fromkeys(pointers)),
            )
        return VpcEvaluation(
            source_id=source.id,
            target_id=target.id,
            protocol=protocol,
            port=port,
            decision=VpcDecision.BLOCKED,
            explanation=f"Source Security Groups on '{source.address}' block egress to {protocol}/{port}.",
            rule_trace=tuple(trace + ["src_sg_egress_blocked"]),
            json_pointers=tuple(dict.fromkeys(pointers)),
        )

    matched_dst_rules: list[str] = []
    dst_unknown = False
    for sg_addr in dst_sgs:
        for rule in topology.sg_rules.get(sg_addr, ()):
            if rule.direction != "ingress":
                continue
            if patch and rule.rule_id in patch.blocked_sg_rules:
                continue
            if rule.unknown:
                dst_unknown = True
                pointers.append(rule.pointer)
                continue
            if not _proto_matches(rule.protocol, protocol):
                continue
            if not _port_matches(rule.protocol, rule.from_port, rule.to_port, port):
                continue
            cidr_hit = any(_cidr_overlaps(c, src_cidr) for c in rule.cidrs)
            sg_hit = any(ssg in rule.referenced_sg_ids for ssg in src_sgs)
            if cidr_hit or sg_hit:
                matched_dst_rules.append(rule.rule_id)
                trace.append(f"dst_sg_ingress_allow:{rule.rule_id}")
                pointers.append(rule.pointer)

    if matched_dst_rules:
        return VpcEvaluation(
            source_id=source.id,
            target_id=target.id,
            protocol=protocol,
            port=port,
            decision=VpcDecision.REACHABLE,
            explanation=(
                f"'{source.address}' reaches '{target.address}' over {protocol}/{port} via verified route, "
                f"NACL, source SG egress, and target SG ingress."
            ),
            rule_trace=tuple(trace),
            json_pointers=tuple(dict.fromkeys(pointers)),
            matching_sg_rule_ids=tuple(matched_dst_rules),
        )

    if dst_unknown:
        return VpcEvaluation(
            source_id=source.id,
            target_id=target.id,
            protocol=protocol,
            port=port,
            decision=VpcDecision.INDETERMINATE,
            explanation=f"Destination SG ingress rules on '{target.address}' contain after_unknown values.",
            rule_trace=tuple(trace + ["dst_sg_ingress:after_unknown"]),
            json_pointers=tuple(dict.fromkeys(pointers)),
        )

    return VpcEvaluation(
        source_id=source.id,
        target_id=target.id,
        protocol=protocol,
        port=port,
        decision=VpcDecision.BLOCKED,
        explanation=f"Destination SG ingress on '{target.address}' blocks '{source.address}' on {protocol}/{port}.",
        rule_trace=tuple(trace + ["dst_sg_ingress_blocked"]),
        json_pointers=tuple(dict.fromkeys(pointers)),
    )
