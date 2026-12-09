"""Offline CLI for validating and analyzing local Terraform plan JSON files."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path

from blastgraph.api import analyze_plan_bytes, preflight_plan_bytes, simulate_remediation_bytes
from blastgraph.evidence.reporter import canonical_json_bytes
from blastgraph.models import BlastGraphValidationError


def _write_json(path: Path, obj: dict) -> None:
    path.write_bytes(canonical_json_bytes(obj))


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="blastgraph",
        description="NAENSTUDIOS BlastGraph offline Terraform plan security analyzer.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_val = sub.add_parser("validate", help="Validate and preflight a local Terraform plan JSON.")
    p_val.add_argument("plan_path", type=Path, help="Path to Terraform plan JSON file.")

    p_ana = sub.add_parser("analyze", help="Analyze a local Terraform plan JSON offline.")
    p_ana.add_argument("plan_path", type=Path, help="Path to Terraform plan JSON file.")
    p_ana.add_argument(
        "--out", type=Path, required=True, help="Output directory for report artifacts."
    )
    p_ana.add_argument(
        "--telemetry",
        type=Path,
        default=None,
        help="Optional synthetic CloudTrail/Config telemetry JSON fixture.",
    )
    p_ana.add_argument(
        "--select-controls",
        type=str,
        default=None,
        help="Comma-separated remediation control IDs to simulate.",
    )

    args = parser.parse_args(list(argv) if argv is not None else None)
    plan_path: Path = args.plan_path
    if not plan_path.is_file():
        print(f"ERROR: Plan file not found: {plan_path}", file=sys.stderr)
        return 2

    raw_bytes = plan_path.read_bytes()

    try:
        if args.command == "validate":
            info = preflight_plan_bytes(raw_bytes)
            print(json.dumps(info, indent=2))
            return 0

        config_dict: dict = {}
        if args.telemetry is not None:
            if not args.telemetry.is_file():
                print(f"ERROR: Telemetry fixture not found: {args.telemetry}", file=sys.stderr)
                return 2
            config_dict["telemetry_fixture"] = json.loads(
                args.telemetry.read_text(encoding="utf-8")
            )

        if args.select_controls:
            controls = [c.strip() for c in args.select_controls.split(",") if c.strip()]
            bundle = simulate_remediation_bytes(raw_bytes, controls, config=config_dict or None)
        else:
            bundle = analyze_plan_bytes(raw_bytes, config=config_dict or None)

        out_dir: Path = args.out
        out_dir.mkdir(parents=True, exist_ok=True)
        _write_json(out_dir / "report.json", bundle["report"])
        _write_json(out_dir / "manifest.json", bundle["manifest"])
        _write_json(out_dir / "report-summary.json", bundle["summary"])

        print(
            json.dumps(
                {
                    "status": "OK",
                    "out_dir": str(out_dir),
                    "input_sha256": bundle["manifest"]["input_sha256"],
                    "report_sha256": bundle["manifest"]["report_sha256"],
                    "confirmed_path_count": bundle["summary"]["confirmed_path_count"],
                    "potential_path_count": bundle["summary"]["potential_path_count"],
                    "indeterminate_path_count": bundle["summary"]["indeterminate_path_count"],
                    "total_findings": bundle["summary"]["total_findings"],
                    "remediation_status": bundle["summary"]["remediation_status"],
                },
                indent=2,
            )
        )
        return 0
    except BlastGraphValidationError as exc:
        print(f"VALIDATION_ERROR [{exc.error_code.value}]: {exc.message}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
