"""Enforce zero AWS/network/process imports inside BlastGraph offline core."""

from __future__ import annotations

import ast
from pathlib import Path

FORBIDDEN_ROOT_MODULES: frozenset[str] = frozenset(
    {
        "boto3",
        "botocore",
        "awscli",
        "requests",
        "urllib",
        "urllib3",
        "socket",
        "subprocess",
        "http",
        "httpx",
        "aiohttp",
    }
)


def test_zero_cloud_and_network_imports_in_blastgraph_core() -> None:
    src_root = Path(__file__).resolve().parents[1] / "src" / "blastgraph"
    py_files = sorted(src_root.rglob("*.py"))
    assert py_files, "Expected Python files under src/blastgraph"

    violations: list[str] = []
    for py_file in py_files:
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    root = alias.name.split(".")[0]
                    if root in FORBIDDEN_ROOT_MODULES:
                        violations.append(f"{py_file.name}:{node.lineno}: import {alias.name}")
            elif isinstance(node, ast.ImportFrom):
                if node.module:
                    root = node.module.split(".")[0]
                    if root in FORBIDDEN_ROOT_MODULES:
                        violations.append(f"{py_file.name}:{node.lineno}: from {node.module}")

    assert not violations, f"Forbidden imports detected in BlastGraph core: {violations}"
