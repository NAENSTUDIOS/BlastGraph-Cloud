"""QA regression tests verifying path IDs, counters, pointers, redaction, and timings."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from blastgraph.api import analyze_plan_bytes, simulate_remediation_bytes
from blastgraph.cli import main as cli_main
from blastgraph.evidence.reporter import (
    canonical_hashable_report_bytes,
    canonical_json_bytes,
    sha256_hex,
)

FIXTURES_DIR = Path(__file__).resolve().parents[1] / "fixtures"


def _resolve_rfc6901(doc: Any, pointer: str) -> Any:
    """Resolve an RFC 6901 JSON Pointer strictly against a parsed JSON document."""
    if pointer == "":
        return doc
    assert pointer.startswith("/"), f"Invalid JSON Pointer format: {pointer}"
    curr = doc
    for raw_token in pointer[1:].split("/"):
        token = raw_token.replace("~1", "/").replace("~0", "~")
        if isinstance(curr, list):
            curr = curr[int(token)]
        elif isinstance(curr, dict):
            assert token in curr, f"Pointer token '{token}' missing in pointer '{pointer}'"
            curr = curr[token]
        else:
            raise AssertionError(f"Cannot traverse scalar at token '{token}' in '{pointer}'")
    return curr


def test_deterministic_unique_path_ids_across_initial_and_simulated_graphs() -> None:
    raw = (FIXTURES_DIR / "scenario_1_bastion_to_rds.json").read_bytes()
    bundle = analyze_plan_bytes(raw)
    rep = bundle["report"]

    init_paths = {p["path_id"]: p for p in rep["graph"]["paths"]}
    assert len(init_paths) == len(rep["graph"]["paths"]) == 3

    # Every path ID is structural hash-based (never positional PATH-001)
    assert all(pid.startswith("PATH-") and len(pid) == len("PATH-") + 10 for pid in init_paths)

    # Simulated graph paths retain identical structural path IDs without colliding with broken paths
    sim_paths = {p["path_id"]: p for p in rep["remediation"]["simulated_graph"]["paths"]}
    broken = set(rep["remediation"]["broken_path_ids"])
    assert broken.isdisjoint(set(sim_paths.keys()))
    for pid, spath in sim_paths.items():
        assert pid in init_paths
        assert spath["summary"] == init_paths[pid]["summary"]


def test_separated_path_counters_and_optimization_scope_accounting() -> None:
    raw_s1 = (FIXTURES_DIR / "scenario_1_bastion_to_rds.json").read_bytes()
    b1 = analyze_plan_bytes(raw_s1)
    g1 = b1["report"]["graph"]
    s1 = b1["summary"]
    rem1 = b1["report"]["remediation"]

    assert g1["confirmed_path_count"] == 1
    assert g1["potential_path_count"] == 0
    assert g1["indeterminate_path_count"] == 2
    assert s1["confirmed_path_count"] == 1
    assert s1["potential_path_count"] == 0
    assert s1["indeterminate_path_count"] == 2
    assert s1["attack_path_count"] == 3

    assert rem1["optimization_scope"] == "CONFIRMED_AND_POTENTIAL_PATHS"
    assert len(rem1["targeted_paths_before"]) == 1
    assert rem1["residual_targeted_paths"] == []
    assert len(rem1["residual_indeterminate_paths"]) == 1
    sim_indet_ids = [
        p["path_id"]
        for p in rem1["simulated_graph"]["paths"]
        if p["classification"] == "INDETERMINATE"
    ]
    assert rem1["residual_indeterminate_paths"] == sim_indet_ids


def test_scenario_2_cross_view_consistency_and_partial_simulation() -> None:
    raw_s2 = (FIXTURES_DIR / "scenario_2_wildcard_iam_s3.json").read_bytes()
    b2 = analyze_plan_bytes(raw_s2)
    rem2 = b2["report"]["remediation"]
    assert b2["summary"]["confirmed_path_count"] == 5
    assert b2["summary"]["indeterminate_path_count"] == 0
    assert len(rem2["targeted_paths_before"]) == 5
    assert len(rem2["broken_path_ids"]) == 5
    assert rem2["residual_targeted_paths"] == []
    assert rem2["residual_indeterminate_paths"] == []
    assert rem2["simulated_graph"]["paths"] == []

    # Re-simulating selected controls yields consistent severed/residual sets
    sim = simulate_remediation_bytes(raw_s2, rem2["selected_control_ids"])
    assert sim["report"]["remediation"]["broken_path_ids"] == rem2["broken_path_ids"]
    assert sim["report"]["remediation"]["residual_targeted_paths"] == []


def test_scenario_3_baseline_and_partial_s3_pab_edge_case() -> None:
    raw_s3 = (FIXTURES_DIR / "scenario_3_hardened_baseline.json").read_bytes()
    b3 = analyze_plan_bytes(raw_s3)
    assert b3["summary"]["confirmed_path_count"] == 0
    assert b3["summary"]["indeterminate_path_count"] == 0
    assert b3["summary"]["total_findings"] == 0

    # Partial S3 Public Access Block (block_public_acls=False) on a public-read bucket MUST flag
    partial_pab = json.dumps(
        {
            "format_version": "1.2",
            "terraform_version": "1.9.5",
            "resource_changes": [
                {
                    "address": "aws_s3_bucket.exposed",
                    "type": "aws_s3_bucket",
                    "change": {
                        "actions": ["create"],
                        "after": {"bucket": "my-exposed-bucket", "acl": "public-read"},
                    },
                },
                {
                    "address": "aws_s3_bucket_public_access_block.partial",
                    "type": "aws_s3_bucket_public_access_block",
                    "change": {
                        "actions": ["create"],
                        "after": {
                            "bucket": "my-exposed-bucket",
                            "block_public_acls": False,
                            "ignore_public_acls": False,
                            "block_public_policy": True,
                            "restrict_public_buckets": True,
                        },
                    },
                },
            ],
        }
    ).encode("utf-8")
    b_partial = analyze_plan_bytes(partial_pab)
    assert b_partial["summary"]["confirmed_path_count"] == 1


def test_genuine_per_engine_timings_excluded_from_deterministic_report_hash() -> None:
    raw = (FIXTURES_DIR / "scenario_1_bastion_to_rds.json").read_bytes()
    r1 = analyze_plan_bytes(raw)
    r2 = analyze_plan_bytes(raw)

    expected_keys = {
        "compiler_ms",
        "iam_ms",
        "vpc_ms",
        "graph_ms",
        "remediation_ms",
        "detection_ms",
        "evidence_ms",
        "total_ms",
    }
    for run in (r1, r2):
        rep_timings = run["report"]["metadata"]["engine_timings_ms"]
        timings = run["manifest"]["runtime_diagnostics"]["engine_timings_ms"]
        assert expected_keys.issubset(rep_timings.keys())
        assert expected_keys.issubset(timings.keys())
        assert rep_timings == timings
        assert all(isinstance(v, float) and v >= 0.0 for v in rep_timings.values())
        assert run["manifest"]["runtime_diagnostics"]["hashed"] is False
        assert "runtime_diagnostics" not in run["report"]

    assert canonical_hashable_report_bytes(r1["report"]) == canonical_hashable_report_bytes(
        r2["report"]
    )
    assert r1["manifest"]["report_sha256"] == r2["manifest"]["report_sha256"]
    assert (
        sha256_hex(canonical_hashable_report_bytes(r1["report"])) == r1["manifest"]["report_sha256"]
    )
    assert (
        sha256_hex(canonical_json_bytes(r1["report"])) == r1["manifest"]["serialized_report_sha256"]
    )


def test_phase1_provenance_recommendations_engine_statuses_and_simulated_blocked_edges() -> None:
    """Regression suite covering Issues 1-5 on an 11-resource bastion-to-RDS synthetic plan."""
    # Indices: 0 vpc, 1 pub_subnet, 2 db_subnet, 3 igw, 4 pub_rt, 5 rta,
    # 6 bastion_sg, 7 db_sg, 8 bastion, 9 db_subnet_group, 10 aws_db_instance.core
    plan_bytes = json.dumps(
        {
            "format_version": "1.2",
            "terraform_version": "1.9.5",
            "resource_changes": [
                {
                    "address": "aws_vpc.demo",
                    "type": "aws_vpc",
                    "change": {"actions": ["create"], "after": {"cidr_block": "10.42.0.0/16"}},
                },
                {
                    "address": "aws_subnet.public",
                    "type": "aws_subnet",
                    "change": {
                        "actions": ["create"],
                        "after": {
                            "vpc_id": "aws_vpc.demo",
                            "cidr_block": "10.42.1.0/24",
                            "map_public_ip_on_launch": True,
                        },
                    },
                },
                {
                    "address": "aws_subnet.private_db",
                    "type": "aws_subnet",
                    "change": {
                        "actions": ["create"],
                        "after": {"vpc_id": "aws_vpc.demo", "cidr_block": "10.42.2.0/24"},
                    },
                },
                {
                    "address": "aws_internet_gateway.demo",
                    "type": "aws_internet_gateway",
                    "change": {"actions": ["create"], "after": {"vpc_id": "aws_vpc.demo"}},
                },
                {
                    "address": "aws_route_table.public",
                    "type": "aws_route_table",
                    "change": {
                        "actions": ["create"],
                        "after": {
                            "vpc_id": "aws_vpc.demo",
                            "route": [
                                {
                                    "cidr_block": "0.0.0.0/0",
                                    "gateway_id": "aws_internet_gateway.demo",
                                }
                            ],
                        },
                    },
                },
                {
                    "address": "aws_route_table_association.public",
                    "type": "aws_route_table_association",
                    "change": {
                        "actions": ["create"],
                        "after": {
                            "subnet_id": "aws_subnet.public",
                            "route_table_id": "aws_route_table.public",
                        },
                    },
                },
                {
                    "address": "aws_security_group.bastion",
                    "type": "aws_security_group",
                    "change": {
                        "actions": ["create"],
                        "after": {
                            "vpc_id": "aws_vpc.demo",
                            "ingress": [
                                {
                                    "from_port": 22,
                                    "to_port": 22,
                                    "protocol": "tcp",
                                    "cidr_blocks": ["0.0.0.0/0"],
                                }
                            ],
                            "egress": [
                                {
                                    "from_port": 0,
                                    "to_port": 0,
                                    "protocol": "-1",
                                    "cidr_blocks": ["0.0.0.0/0"],
                                }
                            ],
                        },
                    },
                },
                {
                    "address": "aws_security_group.database",
                    "type": "aws_security_group",
                    "change": {
                        "actions": ["create"],
                        "after": {
                            "vpc_id": "aws_vpc.demo",
                            "ingress": [
                                {
                                    "from_port": 5432,
                                    "to_port": 5432,
                                    "protocol": "tcp",
                                    "security_groups": ["aws_security_group.bastion"],
                                }
                            ],
                        },
                    },
                },
                {
                    "address": "aws_instance.bastion",
                    "type": "aws_instance",
                    "change": {
                        "actions": ["create"],
                        "after": {
                            "subnet_id": "aws_subnet.public",
                            "vpc_security_group_ids": ["aws_security_group.bastion"],
                            "associate_public_ip_address": True,
                        },
                    },
                },
                {
                    "address": "aws_db_subnet_group.db",
                    "type": "aws_db_subnet_group",
                    "change": {
                        "actions": ["create"],
                        "after": {"subnet_ids": ["aws_subnet.private_db"]},
                    },
                },
                {
                    "address": "aws_db_instance.core",
                    "type": "aws_db_instance",
                    "change": {
                        "actions": ["create"],
                        "after": {
                            "engine": "postgres",
                            "port": 5432,
                            "publicly_accessible": False,
                            "db_subnet_group_name": "aws_db_subnet_group.db",
                            "vpc_security_group_ids": ["aws_security_group.database"],
                            "password": "SYNTHETIC_DEMO_PASSWORD_DO_NOT_LEAK",
                        },
                    },
                },
            ],
        }
    ).encode("utf-8")

    bundle = analyze_plan_bytes(plan_bytes)
    rep = bundle["report"]
    raw_doc = json.loads(plan_bytes.decode("utf-8"))

    # Secrets & redaction
    assert "SYNTHETIC_DEMO_PASSWORD_DO_NOT_LEAK" not in json.dumps(bundle)
    assert "/resource_changes/10/change/after/password" in rep["resource_summary"]["redacted_paths"]

    # 1 confirmed path: internet -> bastion -> database
    assert rep["graph"]["confirmed_path_count"] == 1
    assert rep["graph"]["indeterminate_path_count"] == 0
    path = rep["graph"]["paths"][0]
    assert path["node_ids"] == [
        "internet:public",
        "asset:aws_instance.bastion",
        "asset:aws_db_instance.core",
    ]

    # Issue 1: Finding provenance MUST point to aws_db_instance.core (/resource_changes/10/change/after),
    # NOT bastion (/resource_changes/8/change/after), while preserving BOTH hop pointers!
    db_finding = rep["findings"][0]
    assert db_finding["provenance"]["resource_address"] == "aws_db_instance.core"
    assert db_finding["provenance"]["json_pointer"] == "/resource_changes/10/change/after"
    assert (
        _resolve_rfc6901(raw_doc, db_finding["provenance"]["json_pointer"])["engine"] == "postgres"
    )
    assert db_finding["evidence"]["json_pointers"] == [
        "/resource_changes/8/change/after",
        "/resource_changes/10/change/after",
    ]
    assert len(db_finding["evidence"]["hop_provenance"]) == 2

    # Issue 2: Context-aware recommendations only (NO S3 PAB / IAM boilerplate on VPC path!)
    rec = db_finding["recommendation"]
    assert "SSH ingress" in rec and "Session Manager" in rec
    assert "PostgreSQL" in rec and "security group" in rec.lower()
    assert "S3 Public Access Block" not in rec
    assert "IAM" not in rec

    # Issue 3: Explicit engine statuses across all 7 engines
    es = rep["engine_statuses"]
    assert es["compiler"]["status"] == "EVALUATED"
    assert es["iam"]["status"] == "NOT_APPLICABLE"
    assert es["vpc"]["status"] == "EVALUATED"
    assert es["graph"]["status"] == "EVALUATED"
    assert es["remediation"]["status"] == "EVALUATED"
    assert es["detection"]["status"] == "NOT_EVALUATED"
    assert es["evidence"]["status"] == "EVALUATED"

    # Malformed telemetry fixture explicitly yields FAILED status
    failed_det = analyze_plan_bytes(plan_bytes, {"telemetry_fixture": {"cloudtrail_trails": "bad"}})
    assert failed_det["report"]["engine_statuses"]["detection"]["status"] == "FAILED"
    assert failed_det["report"]["detection_matrix"]["evaluated"] is False

    # Issue 4: Genuine non-empty timings in report.json and manifest matching report SHA
    expected_keys = {
        "compiler_ms",
        "iam_ms",
        "vpc_ms",
        "graph_ms",
        "remediation_ms",
        "detection_ms",
        "evidence_ms",
        "total_ms",
    }
    timings = rep["metadata"]["engine_timings_ms"]
    assert expected_keys.issubset(timings.keys())
    assert sha256_hex(canonical_hashable_report_bytes(rep)) == bundle["manifest"]["report_sha256"]

    # Issue 5: Cost-2 remediation severs path, leaves internal bastion->db REACHABLE,
    # and explicitly records removed edge as SIMULATED_BLOCKED with applied_control_id & evidence
    rem = rep["remediation"]
    assert rem["status"] == "OPTIMAL"
    assert rem["total_cost"] == 2
    assert rem["broken_path_ids"] == [path["path_id"]]
    assert rem["residual_targeted_paths"] == []
    sim_graph = rem["simulated_graph"]
    assert sim_graph["confirmed_path_count"] == 0
    assert sim_graph["paths"] == []
    sim_edge_ids = {e["id"] for e in sim_graph["edges"]}
    assert "edge:aws_instance.bastion->aws_db_instance.core:tcp:5432" in sim_edge_ids
    blocked_sim = sim_graph["simulated_blocked_edges"]
    assert len(blocked_sim) == 1
    assert blocked_sim[0]["id"] == "edge:internet->aws_instance.bastion:tcp:22"
    assert blocked_sim[0]["original_decision"] == "REACHABLE"
    assert blocked_sim[0]["simulated_decision"] == "SIMULATED_BLOCKED"
    assert blocked_sim[0]["applied_control_id"] == rem["selected_control_ids"][0]
    assert blocked_sim[0]["supporting_evidence"]["original_rule_trace"]


def test_all_emitted_json_pointers_resolve_against_raw_fixtures_and_secrets_redacted(
    tmp_path: Path, capsys: Any
) -> None:
    for fixture_path in sorted(FIXTURES_DIR.glob("*.json")):
        raw_bytes = fixture_path.read_bytes()
        raw_doc = json.loads(raw_bytes.decode("utf-8"))
        bundle = analyze_plan_bytes(raw_bytes)
        rep = bundle["report"]

        for ptr in rep["resource_summary"]["redacted_paths"]:
            _resolve_rfc6901(raw_doc, ptr)
        for ptr in rep["resource_summary"]["unknown_paths"]:
            _resolve_rfc6901(raw_doc, ptr)

        for finding in rep["findings"]:
            prov = finding["provenance"]
            if prov["source_fixture"] == "terraform_plan":
                _resolve_rfc6901(raw_doc, prov["json_pointer"])
            for p in finding.get("evidence", {}).get("json_pointers", []):
                if prov["source_fixture"] == "terraform_plan":
                    _resolve_rfc6901(raw_doc, p)

        out_dir = tmp_path / fixture_path.stem
        assert cli_main(["analyze", str(fixture_path), "--out", str(out_dir)]) == 0
        stdout_text = capsys.readouterr().out
        for fname in ("report.json", "manifest.json", "report-summary.json"):
            content = (out_dir / fname).read_text(encoding="utf-8")
            assert "SYNTHETIC_DEMO_PASSWORD_DO_NOT_LEAK" not in content
        assert "SYNTHETIC_DEMO_PASSWORD_DO_NOT_LEAK" not in stdout_text
