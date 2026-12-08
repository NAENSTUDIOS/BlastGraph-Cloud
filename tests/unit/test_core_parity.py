"""Core parity tests verifying BlastGraph Cloud uses pinned blastgraph-core directly."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from blastgraph.api import analyze_plan_bytes
from blastgraph.evidence.reporter import canonical_hashable_report_bytes

from blastgraph_cloud.config import PINNED_CORE_WHEEL_SHA256, CloudConfig
from blastgraph_cloud.processing.analyzer import analyze_with_pinned_core


def test_pinned_core_wheel_sha256_matches_vendor_artifact() -> None:
    wheel_path = (
        Path(__file__).resolve().parents[2] / "vendor" / "blastgraph_core-1.0.0-py3-none-any.whl"
    )
    assert wheel_path.is_file()
    actual = hashlib.sha256(wheel_path.read_bytes()).hexdigest()
    assert actual == PINNED_CORE_WHEEL_SHA256


def test_cloud_analyzer_matches_blastgraph_core_byte_for_byte() -> None:
    fixtures_dir = Path(__file__).resolve().parents[1] / "fixtures"
    cfg = CloudConfig(
        bucket_name="b", table_name="t", topic_arn="arn:aws:sns:ap-south-1:000000000000:t"
    )
    for scenario in (
        "scenario_1_bastion_to_rds.json",
        "scenario_2_wildcard_iam_s3.json",
        "scenario_3_hardened_baseline.json",
    ):
        fixture_bytes = (fixtures_dir / scenario).read_bytes()
        cloud_bundle = analyze_with_pinned_core(fixture_bytes, cfg)
        core_bundle = analyze_plan_bytes(fixture_bytes)

        assert canonical_hashable_report_bytes(
            cloud_bundle["report"]
        ) == canonical_hashable_report_bytes(core_bundle["report"])
        assert cloud_bundle["manifest"]["report_sha256"] == core_bundle["manifest"]["report_sha256"]
        assert cloud_bundle["report"]["findings"] == core_bundle["report"]["findings"]
        assert (
            cloud_bundle["summary"]["confirmed_path_count"]
            == core_bundle["summary"]["confirmed_path_count"]
        )
        assert (
            cloud_bundle["summary"]["indeterminate_path_count"]
            == core_bundle["summary"]["indeterminate_path_count"]
        )
        assert cloud_bundle["report"]["metadata"]["engine_timings_ms"]["total_ms"] >= 0.0
        assert "SYNTHETIC_DEMO_PASSWORD_DO_NOT_LEAK" not in json.dumps(cloud_bundle)


def test_sam_entrypoint_resolves_both_lambda_handlers() -> None:
    import sys

    root = str(Path(__file__).resolve().parents[2])
    if root not in sys.path:
        sys.path.insert(0, root)
    import blastgraph_cloud_entrypoint as entry

    assert callable(entry.analyze_handler)
    assert callable(entry.authorize_handler)
