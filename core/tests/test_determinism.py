"""Determinism and non-leakage tests across all curated fixtures."""

from __future__ import annotations

import json
from pathlib import Path

from blastgraph.api import analyze_plan_bytes
from blastgraph.evidence.reporter import canonical_hashable_report_bytes, sha256_hex

FIXTURES_DIR = Path(__file__).resolve().parents[1] / "fixtures"


def test_repeated_analysis_yields_identical_report_hashes_across_all_fixtures() -> None:
    fixtures = sorted(FIXTURES_DIR.glob("*.json"))
    assert len(fixtures) == 3

    for fixture_path in fixtures:
        raw = fixture_path.read_bytes()
        run1 = analyze_plan_bytes(raw)
        run2 = analyze_plan_bytes(raw)

        bytes1 = canonical_hashable_report_bytes(run1["report"])
        bytes2 = canonical_hashable_report_bytes(run2["report"])
        assert bytes1 == bytes2
        assert sha256_hex(bytes1) == run1["manifest"]["report_sha256"]
        assert run1["manifest"]["report_sha256"] == run2["manifest"]["report_sha256"]
        assert run1["manifest"]["input_sha256"] == run2["manifest"]["input_sha256"]
        assert "SYNTHETIC_DEMO_PASSWORD_DO_NOT_LEAK" not in json.dumps(run1)
