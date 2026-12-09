"""Unit and verification tests for Engines 5-7, RFC 8785 JCS, API, and CLI."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from blastgraph.api import analyze_plan_bytes, preflight_plan_bytes, simulate_remediation_bytes
from blastgraph.cli import main as cli_main
from blastgraph.evidence.reporter import (
    canonical_hashable_report_bytes,
    canonical_json_bytes,
    sha256_hex,
)
from blastgraph.models import DetectionStatus, SolverStatus

FIXTURES_DIR = Path(__file__).resolve().parents[1] / "fixtures"


def test_rfc8785_canonical_json_matches_reference_oracle() -> None:
    rfc8785 = pytest.importorskip("rfc8785")
    # Test pure-Python UTF-16 key sort & float formatting against rfc8785 reference
    clean_sample = {
        "z": 1,
        "a": [1.0, 0.0, 3.14159, "hello\nworld", {"b": True, "a": None}],
        "\u20ac": "euro",
        "key_astral_\U00010400": 42,
    }
    assert canonical_json_bytes(clean_sample) == rfc8785.dumps(clean_sample)


def test_scenario_1_bastion_rds_redaction_and_remediation() -> None:
    raw = (FIXTURES_DIR / "scenario_1_bastion_to_rds.json").read_bytes()
    pre = preflight_plan_bytes(raw)
    assert pre["valid"] is True
    assert pre["redacted_count"] >= 1
    assert pre["unknown_count"] >= 1
    assert "SYNTHETIC_DEMO_PASSWORD_DO_NOT_LEAK" not in json.dumps(pre)

    bundle = analyze_plan_bytes(raw)
    report = bundle["report"]
    assert "SYNTHETIC_DEMO_PASSWORD_DO_NOT_LEAK" not in json.dumps(bundle)
    assert bundle["summary"]["confirmed_attack_path_count"] >= 1
    assert any(p["classification"] == "INDETERMINATE" for p in report["graph"]["paths"])

    # Detection matrix without telemetry fixture must be NOT_EVALUATED
    assert report["detection_matrix"]["evaluated"] is False
    assert all(
        r["overall_status"] == DetectionStatus.NOT_EVALUATED.value
        for r in report["detection_matrix"]["rows"]
    )

    # Remediation removes confirmed bastion path via SG restriction
    rem = report["remediation"]
    assert rem["status"] == SolverStatus.OPTIMAL.value
    assert len(rem["broken_path_ids"]) >= 1
    assert len(rem["residual_path_ids"]) == 0


def test_scenario_2_wildcard_iam_optimal_hitting_set_and_detection_matrix() -> None:
    raw = (FIXTURES_DIR / "scenario_2_wildcard_iam_s3.json").read_bytes()
    telemetry = {
        "cloudtrail_trails": [
            {
                "name": "org-trail",
                "management_events": True,
                "data_events_s3": False,
            }
        ],
        "required_fields_logged": ["userIdentity", "sourceIPAddress", "eventTime"],
        "detection_rules": [
            {"rule_id": "DET-IAM-ASSUME", "matches_actions": ["sts:AssumeRole"], "status": "ACTIVE"}
        ],
    }
    bundle = analyze_plan_bytes(raw, {"telemetry_fixture": telemetry})
    report = bundle["report"]
    assert bundle["summary"]["confirmed_attack_path_count"] >= 2
    assert report["remediation"]["status"] == SolverStatus.OPTIMAL.value
    assert report["remediation"]["total_cost"] <= 4
    assert len(report["remediation"]["residual_path_ids"]) == 0

    # Detection evaluated: S3 data events disabled -> PARTIAL/NOT_COVERED gap reported
    assert report["detection_matrix"]["evaluated"] is True
    statuses = {r["overall_status"] for r in report["detection_matrix"]["rows"]}
    assert (
        DetectionStatus.PARTIAL.value in statuses or DetectionStatus.NOT_COVERED.value in statuses
    )

    # Simulate partial vs full control selection
    sim_empty = simulate_remediation_bytes(raw, [])
    assert len(sim_empty["report"]["remediation"]["residual_path_ids"]) >= 2
    assert sim_empty["report"]["remediation"]["status"] == SolverStatus.INCOMPLETE.value


def test_greedy_solver_never_labeled_optimal() -> None:
    raw = (FIXTURES_DIR / "scenario_2_wildcard_iam_s3.json").read_bytes()
    # Force exact_solver_max_controls=0 so greedy fallback runs
    bundle = analyze_plan_bytes(raw, {"exact_solver_max_controls": 0})
    assert bundle["report"]["remediation"]["status"] == SolverStatus.APPROXIMATE.value


def test_scenario_3_hardened_baseline_has_zero_confirmed_paths() -> None:
    raw = (FIXTURES_DIR / "scenario_3_hardened_baseline.json").read_bytes()
    bundle = analyze_plan_bytes(raw)
    assert bundle["summary"]["confirmed_attack_path_count"] == 0
    assert bundle["summary"]["attack_path_count"] == 0
    assert bundle["report"]["remediation"]["status"] == SolverStatus.OPTIMAL.value
    assert bundle["report"]["remediation"]["total_cost"] == 0


def test_offline_cli_validate_and_analyze(tmp_path: Path) -> None:
    s1 = FIXTURES_DIR / "scenario_1_bastion_to_rds.json"
    assert cli_main(["validate", str(s1)]) == 0
    out_dir = tmp_path / "out_s1"
    assert cli_main(["analyze", str(s1), "--out", str(out_dir)]) == 0
    assert (out_dir / "report.json").is_file()
    assert (out_dir / "manifest.json").is_file()
    assert (out_dir / "report-summary.json").is_file()
    manifest = json.loads((out_dir / "manifest.json").read_text(encoding="utf-8"))
    report_obj = json.loads((out_dir / "report.json").read_text(encoding="utf-8"))
    assert manifest["serialized_report_sha256"] == sha256_hex(
        (out_dir / "report.json").read_bytes()
    )
    assert manifest["report_sha256"] == sha256_hex(canonical_hashable_report_bytes(report_obj))


def test_progress_callback_emits_authentic_stage_events_without_altering_hash() -> None:
    raw = (FIXTURES_DIR / "scenario_1_bastion_to_rds.json").read_bytes()
    events: list[dict] = []
    baseline = analyze_plan_bytes(raw)
    streamed = analyze_plan_bytes(raw, progress_callback=events.append)

    assert streamed["manifest"]["report_sha256"] == baseline["manifest"]["report_sha256"]
    stage_ids = [ev["stageId"] for ev in events]
    assert "input_validation" in stage_ids
    assert "terraform_normalization" in stage_ids
    assert "iam_analysis" in stage_ids
    assert "vpc_reachability" in stage_ids
    assert "attack_graph" in stage_ids
    assert "remediation_optimization" in stage_ids
    assert "detection_coverage" in stage_ids
    assert "evidence_manifest" in stage_ids
    # Scenario 1 has 0 IAM identities and no telemetry fixture
    assert any(
        ev["stageId"] == "iam_analysis" and ev["status"] == "NOT_APPLICABLE" for ev in events
    )
    assert any(
        ev["stageId"] == "detection_coverage" and ev["status"] == "NOT_EVALUATED" for ev in events
    )
