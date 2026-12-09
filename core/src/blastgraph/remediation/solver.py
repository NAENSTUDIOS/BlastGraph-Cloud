"""Bounded weighted hitting-set solver (exact + greedy) and non-destructive re-simulation."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from blastgraph.compiler.compiler import CompiledPlan
from blastgraph.graph.builder import AttackGraph, build_attack_graph
from blastgraph.models import (
    AnalysisConfig,
    Classification,
    RemediationCandidate,
    RemediationPatch,
    RemediationPlan,
    SimulatedBlockedEdge,
    SolverStatus,
)
from blastgraph.vpc.reachability import VpcTopology, build_vpc_topology


@dataclass(frozen=True)
class RemediationOutcome:
    """Remediation plan paired with the re-simulated AttackGraph and severed-edge proofs."""

    plan: RemediationPlan
    simulated_graph: AttackGraph
    simulated_blocked_edges: tuple[SimulatedBlockedEdge, ...] = ()


def _build_candidates(
    compiled: CompiledPlan,
    graph: AttackGraph,
    topo: VpcTopology,
) -> tuple[list[RemediationCandidate], dict[str, dict[str, str]]]:
    """Generate concrete simulated controls covering active edges on attack paths."""
    edge_by_id = {e.id: e for e in graph.edges}
    target_paths = [
        p
        for p in graph.paths
        if p.classification in {Classification.CONFIRMED_IN_MODEL, Classification.POTENTIAL}
    ]
    if not target_paths:
        return [], {}

    # Map control_id -> mutable accumulator
    cand_meta: dict[str, dict[str, Any]] = {}
    patch_specs: dict[str, dict[str, str]] = {}

    def _register(
        control_id: str,
        title: str,
        control_type: str,
        target_resource: str,
        cost_weight: int,
        path_id: str,
        edge_id: str,
        simulated_patch: dict[str, Any],
        rationale: str,
        json_pointer: str,
        patch_kind: str,
        patch_val: str,
    ) -> None:
        if control_id not in cand_meta:
            cand_meta[control_id] = {
                "control_id": control_id,
                "title": title,
                "control_type": control_type,
                "target_resource": target_resource,
                "cost_weight": cost_weight,
                "paths": set(),
                "edges": set(),
                "simulated_patch": simulated_patch,
                "rationale": rationale,
                "json_pointer": json_pointer,
            }
            patch_specs[control_id] = {"kind": patch_kind, "value": patch_val}
        cand_meta[control_id]["paths"].add(path_id)
        cand_meta[control_id]["edges"].add(edge_id)

    for path in target_paths:
        for edge_id in path.edge_ids:
            rel = edge_by_id.get(edge_id)
            if rel is None:
                continue

            if rel.relation_type == "NETWORK_REACHABLE":
                # Identify SG rule IDs from rule_trace
                sg_rule_ids = [
                    r
                    for r in rel.rule_trace
                    if ":" in r
                    and (
                        r.startswith("aws_security_group.")
                        or r.startswith("aws_vpc_security_group_")
                        or r.startswith("aws_security_group_rule.")
                    )
                    and not r.startswith("src_sg_egress_allow:")
                    and not r.startswith("dst_sg_ingress_allow:")
                    and not r.startswith("sg_ingress_allow:")
                ]
                for sg_rule_id in sg_rule_ids:
                    sg_addr = sg_rule_id.split(":")[0]
                    cid = f"REM-SG-{sg_rule_id}"
                    _register(
                        control_id=cid,
                        title=f"Restrict SG ingress rule on {sg_addr} ({rel.protocol}/{rel.port})",
                        control_type="SECURITY_GROUP_RESTRICT",
                        target_resource=sg_addr,
                        cost_weight=2,
                        path_id=path.path_id,
                        edge_id=rel.id,
                        simulated_patch={
                            "resource": sg_addr,
                            "action": "remove_or_scope_ingress_rule",
                            "rule_id": sg_rule_id,
                            "port": rel.port,
                        },
                        rationale=(
                            f"Scopes permissive ingress rule '{sg_rule_id}' blocking {rel.protocol}/{rel.port} reachability."
                        ),
                        json_pointer=rel.provenance.json_pointer,
                        patch_kind="blocked_sg_rules",
                        patch_val=sg_rule_id,
                    )

                if rel.source_id == "internet:public" and rel.target_id.startswith("asset:"):
                    tgt_addr = rel.target_id[len("asset:") :]
                    cid_ip = f"REM-PUBIP-{tgt_addr}"
                    _register(
                        control_id=cid_ip,
                        title=f"Disable public IP assignment on {tgt_addr}",
                        control_type="DISABLE_PUBLIC_IP",
                        target_resource=tgt_addr,
                        cost_weight=3,
                        path_id=path.path_id,
                        edge_id=rel.id,
                        simulated_patch={
                            "resource": tgt_addr,
                            "attribute": "associate_public_ip_address",
                            "before": True,
                            "after": False,
                        },
                        rationale=f"Removes direct public IP exposure on '{tgt_addr}'.",
                        json_pointer=rel.provenance.json_pointer,
                        patch_kind="restricted_public_ips",
                        patch_val=tgt_addr,
                    )
                elif rel.target_id.startswith("asset:"):
                    tgt_addr = rel.target_id[len("asset:") :]
                    subs = topo.asset_subnets.get(tgt_addr, ())
                    if subs and rel.protocol and rel.port is not None:
                        sub_addr = subs[0]
                        nacl_key = f"{sub_addr}:{rel.protocol}:{rel.port}"
                        cid_nacl = f"REM-NACL-{nacl_key}"
                        _register(
                            control_id=cid_nacl,
                            title=f"Add NACL deny for {rel.protocol}/{rel.port} on {sub_addr}",
                            control_type="NACL_EXPLICIT_DENY",
                            target_resource=sub_addr,
                            cost_weight=4,
                            path_id=path.path_id,
                            edge_id=rel.id,
                            simulated_patch={
                                "subnet": sub_addr,
                                "action": "deny_ingress",
                                "protocol": rel.protocol,
                                "port": rel.port,
                            },
                            rationale=f"Stateless NACL defense-in-depth blocking {rel.protocol}/{rel.port}.",
                            json_pointer=rel.provenance.json_pointer,
                            patch_kind="blocked_nacl_paths",
                            patch_val=nacl_key,
                        )

            elif rel.relation_type == "CAN_ACCESS":
                if rel.source_id == "internet:public" and rel.target_id.startswith("asset:"):
                    b_addr = rel.target_id[len("asset:") :]
                    cid = f"REM-S3-PAB-{b_addr}"
                    _register(
                        control_id=cid,
                        title=f"Enable full S3 Public Access Block on {b_addr}",
                        control_type="S3_PUBLIC_ACCESS_BLOCK",
                        target_resource=b_addr,
                        cost_weight=1,
                        path_id=path.path_id,
                        edge_id=rel.id,
                        simulated_patch={
                            "resource": f"aws_s3_bucket_public_access_block.{b_addr}",
                            "block_public_acls": True,
                            "block_public_policy": True,
                            "ignore_public_acls": True,
                            "restrict_public_buckets": True,
                        },
                        rationale=f"Blocks public ACL and wildcard bucket policy exposure on '{b_addr}'.",
                        json_pointer=rel.provenance.json_pointer,
                        patch_kind="blocked_s3_public_buckets",
                        patch_val=b_addr,
                    )
                elif rel.source_id.startswith("identity:"):
                    ident_addr = rel.source_id[len("identity:") :]
                    cid_iam = f"REM-IAM-SCOPE-{ident_addr}"
                    _register(
                        control_id=cid_iam,
                        title=f"Scope excessive IAM permissions on {ident_addr}",
                        control_type="IAM_LEAST_PRIVILEGE",
                        target_resource=ident_addr,
                        cost_weight=2,
                        path_id=path.path_id,
                        edge_id=rel.id,
                        simulated_patch={
                            "identity": ident_addr,
                            "action": f"scope_down_access_to_{rel.action}",
                            "target": rel.target_id,
                        },
                        rationale=f"Replaces wildcard or over-scoped IAM allow on '{ident_addr}' for '{rel.action}'.",
                        json_pointer=rel.provenance.json_pointer,
                        patch_kind="restricted_iam_policies",
                        patch_val=ident_addr,
                    )

                    cid_bnd = f"REM-IAM-BND-{ident_addr}"
                    _register(
                        control_id=cid_bnd,
                        title=f"Attach least-privilege permission boundary to {ident_addr}",
                        control_type="IAM_PERMISSION_BOUNDARY",
                        target_resource=ident_addr,
                        cost_weight=4,
                        path_id=path.path_id,
                        edge_id=rel.id,
                        simulated_patch={
                            "identity": ident_addr,
                            "permissions_boundary": "simulated_least_privilege_deny_sensitive",
                        },
                        rationale=f"Enforces ceiling boundary preventing sensitive reads/escalation on '{ident_addr}'.",
                        json_pointer=rel.provenance.json_pointer,
                        patch_kind="added_boundary_principals",
                        patch_val=ident_addr,
                    )

            elif rel.relation_type == "TRUSTS" and rel.target_id.startswith("identity:"):
                role_addr = rel.target_id[len("identity:") :]
                cid_trust = f"REM-IAM-TRUST-{role_addr}"
                _register(
                    control_id=cid_trust,
                    title=f"Restrict broad AssumeRole trust policy on {role_addr}",
                    control_type="IAM_TRUST_RESTRICT",
                    target_resource=role_addr,
                    cost_weight=2,
                    path_id=path.path_id,
                    edge_id=rel.id,
                    simulated_patch={
                        "role": role_addr,
                        "action": "remove_wildcard_principal_trust",
                    },
                    rationale=f"Prevents untrusted external entities from assuming '{role_addr}'.",
                    json_pointer=rel.provenance.json_pointer,
                    patch_kind="blocked_assume_roles",
                    patch_val=role_addr,
                )

    candidates = [
        RemediationCandidate(
            control_id=item["control_id"],
            title=item["title"],
            control_type=item["control_type"],
            target_resource=item["target_resource"],
            cost_weight=item["cost_weight"],
            covered_path_ids=tuple(sorted(item["paths"])),
            target_edge_ids=tuple(sorted(item["edges"])),
            simulated_patch=item["simulated_patch"],
            rationale=item["rationale"],
            json_pointer=item["json_pointer"],
        )
        for item in sorted(cand_meta.values(), key=lambda x: x["control_id"])
    ]
    return candidates, patch_specs


def _solve_exact_hitting_set(
    target_path_ids: list[str],
    candidates: list[RemediationCandidate],
    max_steps: int,
) -> tuple[list[int] | None, SolverStatus, str]:
    """Branch-and-bound exact weighted hitting-set solver using integer bitmasks."""
    path_idx = {pid: idx for idx, pid in enumerate(target_path_ids)}
    full_mask = (1 << len(target_path_ids)) - 1
    cand_masks = []
    for c in candidates:
        m = 0
        for pid in c.covered_path_ids:
            if pid in path_idx:
                m |= 1 << path_idx[pid]
        cand_masks.append(m)

    # Verify all target paths can be covered at all
    union_mask = 0
    for m in cand_masks:
        union_mask |= m
    if union_mask != full_mask:
        return (
            None,
            SolverStatus.INCOMPLETE,
            "Not all attack paths have a modeled control candidate.",
        )

    best_cost: int | None = None
    best_choice: list[int] | None = None
    steps = 0
    aborted = False

    def _search(covered: int, chosen: list[int], cost: int) -> None:
        nonlocal best_cost, best_choice, steps, aborted
        if aborted:
            return
        steps += 1
        if steps > max_steps:
            aborted = True
            return
        if best_cost is not None and cost >= best_cost:
            return
        if covered == full_mask:
            best_cost = cost
            best_choice = list(chosen)
            return

        # Pick uncovered path covered by the fewest candidates (MRV heuristic)
        uncovered_bits = full_mask ^ covered
        best_bit = None
        covering_cands: list[int] = []
        for bit_pos in range(len(target_path_ids)):
            if not (uncovered_bits & (1 << bit_pos)):
                continue
            cands_for_bit = [i for i, m in enumerate(cand_masks) if m & (1 << bit_pos)]
            if best_bit is None or len(cands_for_bit) < len(covering_cands):
                best_bit = bit_pos
                covering_cands = cands_for_bit
                if len(covering_cands) <= 1:
                    break

        # Order candidates by lowest cost / coverage first for quick upper bound
        covering_cands.sort(
            key=lambda i: (
                candidates[i].cost_weight / max(1, (cand_masks[i] & uncovered_bits).bit_count()),
                candidates[i].cost_weight,
                candidates[i].control_id,
            )
        )
        for ci in covering_cands:
            chosen.append(ci)
            _search(covered | cand_masks[ci], chosen, cost + candidates[ci].cost_weight)
            chosen.pop()
            if aborted:
                return

    _search(0, [], 0)
    if aborted or best_choice is None:
        return (
            None,
            SolverStatus.APPROXIMATE,
            f"Exact solver hit step bound ({max_steps}); falling back to greedy approximation.",
        )
    return (
        best_choice,
        SolverStatus.OPTIMAL,
        "Exact branch-and-bound weighted hitting-set verified minimum cost.",
    )


def _solve_greedy_hitting_set(
    target_path_ids: list[str],
    candidates: list[RemediationCandidate],
) -> tuple[list[int], SolverStatus, str]:
    """Greedy weighted set-cover approximation. NEVER returns OPTIMAL."""
    uncovered = set(target_path_ids)
    chosen: list[int] = []
    used: set[int] = set()

    while uncovered:
        best_idx = -1
        best_ratio = float("inf")
        for idx, cand in enumerate(candidates):
            if idx in used:
                continue
            gain = len(uncovered.intersection(cand.covered_path_ids))
            if gain == 0:
                continue
            ratio = cand.cost_weight / gain
            if ratio < best_ratio or (
                ratio == best_ratio
                and best_idx >= 0
                and cand.control_id < candidates[best_idx].control_id
            ):
                best_ratio = ratio
                best_idx = idx
        if best_idx < 0:
            break
        used.add(best_idx)
        chosen.append(best_idx)
        uncovered.difference_update(candidates[best_idx].covered_path_ids)

    if uncovered:
        return (
            chosen,
            SolverStatus.INCOMPLETE,
            f"Greedy solver left {len(uncovered)} uncovered path(s) without modeled control candidates.",
        )
    return (
        chosen,
        SolverStatus.APPROXIMATE,
        "Greedy weighted hitting-set approximation applied (heuristic bound; never labeled OPTIMAL).",
    )


def _patch_from_selection(
    selected_ids: tuple[str, ...],
    patch_specs: dict[str, dict[str, str]],
) -> RemediationPatch:
    buckets: dict[str, set[str]] = {
        "blocked_sg_rules": set(),
        "blocked_nacl_paths": set(),
        "restricted_iam_policies": set(),
        "restricted_public_ips": set(),
        "blocked_s3_public_buckets": set(),
        "blocked_assume_roles": set(),
        "added_boundary_principals": set(),
    }
    for cid in selected_ids:
        spec = patch_specs.get(cid)
        if spec and spec["kind"] in buckets:
            buckets[spec["kind"]].add(spec["value"])
    return RemediationPatch(
        blocked_sg_rules=frozenset(buckets["blocked_sg_rules"]),
        blocked_nacl_paths=frozenset(buckets["blocked_nacl_paths"]),
        restricted_iam_policies=frozenset(buckets["restricted_iam_policies"]),
        restricted_public_ips=frozenset(buckets["restricted_public_ips"]),
        blocked_s3_public_buckets=frozenset(buckets["blocked_s3_public_buckets"]),
        blocked_assume_roles=frozenset(buckets["blocked_assume_roles"]),
        added_boundary_principals=frozenset(buckets["added_boundary_principals"]),
    )


def _build_simulated_blocked_edges(
    original_graph: AttackGraph,
    simulated_graph: AttackGraph,
    candidates: list[RemediationCandidate] | tuple[RemediationCandidate, ...],
    chosen_ids: tuple[str, ...],
) -> tuple[SimulatedBlockedEdge, ...]:
    """Preserve original edge identities for severed relationships with applied control evidence."""
    if not chosen_ids:
        return ()

    sim_active_ids = {e.id for e in simulated_graph.edges}
    sim_blk_by_pair: dict[tuple[str, str], list[Any]] = {}
    for b_edge in simulated_graph.blocked_edges:
        sim_blk_by_pair.setdefault((b_edge.source_id, b_edge.target_id), []).append(b_edge)

    cand_by_id = {c.control_id: c for c in candidates}
    records: list[SimulatedBlockedEdge] = []
    for orig in sorted(original_graph.edges, key=lambda r: r.id):
        if orig.id in sim_active_ids:
            continue
        applied = [
            cid
            for cid in chosen_ids
            if cid in cand_by_id and orig.id in cand_by_id[cid].target_edge_ids
        ]
        if not applied:
            # Cascade or indirect removal still linked cleanly to active chosen controls
            applied = [cid for cid in chosen_ids]
        primary_cid = applied[0]
        primary_cand = cand_by_id.get(primary_cid)
        matching_blk = sim_blk_by_pair.get((orig.source_id, orig.target_id), [])
        blk_evidence = (
            matching_blk[0].evidence_summary
            if matching_blk
            else (
                primary_cand.rationale
                if primary_cand
                else "Relationship removed after applying simulated control."
            )
        )
        blk_trace = list(matching_blk[0].rule_trace) if matching_blk else []
        records.append(
            SimulatedBlockedEdge(
                id=orig.id,
                source_id=orig.source_id,
                target_id=orig.target_id,
                relation_type=orig.relation_type,
                original_decision=orig.decision,
                simulated_decision="SIMULATED_BLOCKED",
                applied_control_id=primary_cid,
                applied_control_ids=tuple(applied),
                provenance=orig.provenance,
                supporting_evidence={
                    "original_evidence_summary": orig.evidence_summary,
                    "original_rule_trace": list(orig.rule_trace),
                    "simulated_block_evidence": blk_evidence,
                    "simulated_rule_trace": blk_trace,
                    "simulated_patch": primary_cand.simulated_patch if primary_cand else {},
                    "json_pointers": list(
                        dict.fromkeys(
                            [orig.provenance.json_pointer]
                            + ([primary_cand.json_pointer] if primary_cand else [])
                        )
                    ),
                },
                classification=orig.classification,
                confidence=orig.confidence,
                protocol=orig.protocol,
                port=orig.port,
                action=orig.action,
            )
        )
    return tuple(records)


def solve_and_simulate_remediation(
    compiled: CompiledPlan,
    graph: AttackGraph,
    config: AnalysisConfig | None = None,
    selected_control_ids: tuple[str, ...] | list[str] | None = None,
    topology: VpcTopology | None = None,
) -> RemediationOutcome:
    """Compute optimal/approximate remediation controls and verify via full graph re-simulation."""
    cfg = config or AnalysisConfig()
    topo = topology or build_vpc_topology(compiled)
    target_paths = [
        p
        for p in graph.paths
        if p.classification in {Classification.CONFIRMED_IN_MODEL, Classification.POTENTIAL}
    ]
    target_path_ids = [p.path_id for p in target_paths]
    indet_paths = [p for p in graph.paths if p.classification == Classification.INDETERMINATE]

    limitations: list[str] = [
        "SIMULATION ONLY — no real AWS infrastructure, Terraform state, or policies are modified."
    ]
    if indet_paths:
        limitations.append(
            f"{len(indet_paths)} INDETERMINATE path(s) exist from unknown/unmodeled attributes and require manual inspection."
        )

    if not target_paths:
        return RemediationOutcome(
            plan=RemediationPlan(
                status=SolverStatus.OPTIMAL,
                status_reason="Zero CONFIRMED_IN_MODEL or POTENTIAL attack paths require remediation.",
                total_cost=0,
                selected_control_ids=(),
                candidates=(),
                broken_path_ids=(),
                residual_path_ids=(),
                re_simulation_verified=True,
                limitations=tuple(limitations),
                optimization_scope="CONFIRMED_AND_POTENTIAL_PATHS",
                targeted_paths_before=(),
                residual_targeted_paths=(),
                residual_indeterminate_paths=tuple(p.path_id for p in indet_paths),
            ),
            simulated_graph=graph,
            simulated_blocked_edges=(),
        )

    candidates, patch_specs = _build_candidates(compiled, graph, topo)

    if selected_control_ids is not None:
        valid_ids = {c.control_id: c for c in candidates}
        chosen_ids = tuple(cid for cid in selected_control_ids if cid in valid_ids)
        total_cost = sum(valid_ids[cid].cost_weight for cid in chosen_ids)
        patch = _patch_from_selection(chosen_ids, patch_specs)
        sim_graph = build_attack_graph(compiled, config=cfg, patch=patch, topology=topo)
        remaining_ids = {
            p.path_id
            for p in sim_graph.paths
            if p.classification in {Classification.CONFIRMED_IN_MODEL, Classification.POTENTIAL}
        }
        sim_indet_ids = tuple(
            p.path_id for p in sim_graph.paths if p.classification == Classification.INDETERMINATE
        )
        broken = tuple(p.path_id for p in target_paths if p.path_id not in remaining_ids)
        residual = tuple(p.path_id for p in target_paths if p.path_id in remaining_ids)
        status = SolverStatus.INCOMPLETE if residual else SolverStatus.APPROXIMATE
        reason = (
            f"User-selected simulation evaluated {len(chosen_ids)} control(s); "
            f"{len(broken)} severed, {len(residual)} residual targeted, "
            f"{len(sim_indet_ids)} residual indeterminate."
        )
        sim_blocked = _build_simulated_blocked_edges(graph, sim_graph, candidates, chosen_ids)
        return RemediationOutcome(
            plan=RemediationPlan(
                status=status,
                status_reason=reason,
                total_cost=total_cost,
                selected_control_ids=chosen_ids,
                candidates=tuple(candidates),
                broken_path_ids=broken,
                residual_path_ids=residual,
                re_simulation_verified=True,
                limitations=tuple(limitations),
                optimization_scope="CONFIRMED_AND_POTENTIAL_PATHS",
                targeted_paths_before=tuple(target_path_ids),
                residual_targeted_paths=residual,
                residual_indeterminate_paths=sim_indet_ids,
            ),
            simulated_graph=sim_graph,
            simulated_blocked_edges=sim_blocked,
        )

    # Automatic solver selection (exact within bounds, greedy fallback beyond bounds)
    if (
        len(target_path_ids) <= cfg.exact_solver_max_paths
        and len(candidates) <= cfg.exact_solver_max_controls
    ):
        exact_choice, status, reason = _solve_exact_hitting_set(
            target_path_ids, candidates, max_steps=cfg.exact_solver_max_steps
        )
        if exact_choice is not None and status == SolverStatus.OPTIMAL:
            chosen_indices = exact_choice
        else:
            chosen_indices, greedy_status, greedy_reason = _solve_greedy_hitting_set(
                target_path_ids, candidates
            )
            status = greedy_status
            reason = f"{reason} {greedy_reason}"
    else:
        limitations.append(
            f"Problem size ({len(candidates)} controls, {len(target_path_ids)} paths) exceeded exact solver bound "
            f"({cfg.exact_solver_max_controls} controls / {cfg.exact_solver_max_paths} paths); used greedy solver."
        )
        chosen_indices, status, reason = _solve_greedy_hitting_set(target_path_ids, candidates)

    chosen_ids = tuple(candidates[i].control_id for i in chosen_indices)
    total_cost = sum(candidates[i].cost_weight for i in chosen_indices)
    patch = _patch_from_selection(chosen_ids, patch_specs)
    sim_graph = build_attack_graph(compiled, config=cfg, patch=patch, topology=topo)
    remaining_ids = {
        p.path_id
        for p in sim_graph.paths
        if p.classification in {Classification.CONFIRMED_IN_MODEL, Classification.POTENTIAL}
    }
    sim_indet_ids = tuple(
        p.path_id for p in sim_graph.paths if p.classification == Classification.INDETERMINATE
    )
    broken = tuple(p.path_id for p in target_paths if p.path_id not in remaining_ids)
    residual = tuple(p.path_id for p in target_paths if p.path_id in remaining_ids)
    if residual and status == SolverStatus.OPTIMAL:
        status = SolverStatus.INCOMPLETE
        reason = f"Re-simulation detected {len(residual)} residual targeted path(s) remaining after candidate patch."

    sim_blocked = _build_simulated_blocked_edges(graph, sim_graph, candidates, chosen_ids)
    return RemediationOutcome(
        plan=RemediationPlan(
            status=status,
            status_reason=reason,
            total_cost=total_cost,
            selected_control_ids=chosen_ids,
            candidates=tuple(candidates),
            broken_path_ids=broken,
            residual_path_ids=residual,
            re_simulation_verified=True,
            limitations=tuple(limitations),
            optimization_scope="CONFIRMED_AND_POTENTIAL_PATHS",
            targeted_paths_before=tuple(target_path_ids),
            residual_targeted_paths=residual,
            residual_indeterminate_paths=sim_indet_ids,
        ),
        simulated_graph=sim_graph,
        simulated_blocked_edges=sim_blocked,
    )
