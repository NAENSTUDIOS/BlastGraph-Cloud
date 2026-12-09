"""Strict UTF-8, duplicate-key, depth-bounded Terraform plan JSON parser."""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any

from blastgraph.models import (
    SUPPORTED_TERRAFORM_FORMAT_VERSIONS,
    AnalysisConfig,
    BlastGraphValidationError,
    ErrorCode,
)


def format_json_pointer(tokens: tuple[str | int, ...] | list[str | int]) -> str:
    """Encode path tokens according to RFC 6901 JSON Pointer."""
    if not tokens:
        return ""
    escaped = [str(tok).replace("~", "~0").replace("/", "~1") for tok in tokens]
    return "/" + "/".join(escaped)


@dataclass(frozen=True)
class ParsedPlanDocument:
    """Validated Terraform plan document ready for redaction and IR extraction."""

    format_version: str
    terraform_version: str
    raw_document: dict[str, Any]
    resource_changes_count: int


def _measure_max_json_depth(text: str, max_depth: int) -> None:
    """Iteratively validate JSON bracket nesting depth without recursion."""
    depth = 0
    in_string = False
    escape = False

    for ch in text:
        if in_string:
            if escape:
                escape = False
            elif ch == "\\":
                escape = True
            elif ch == '"':
                in_string = False
            continue

        if ch == '"':
            in_string = True
        elif ch in "{[":
            depth += 1
            if depth > max_depth:
                raise BlastGraphValidationError(
                    ErrorCode.DEPTH_LIMIT_EXCEEDED,
                    f"JSON nesting depth exceeds configured maximum of {max_depth}.",
                )
        elif ch in "}]":
            depth = max(0, depth - 1)


def _reject_duplicate_keys_hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """object_pairs_hook rejecting duplicate object keys at any JSON nesting level."""
    obj: dict[str, Any] = {}
    for key, value in pairs:
        if key in obj:
            raise BlastGraphValidationError(
                ErrorCode.DUPLICATE_JSON_KEY,
                f"Duplicate JSON object key detected: '{key[:48]}'.",
            )
        obj[key] = value
    return obj


def parse_json_strict_bytes(
    raw_bytes: bytes,
    max_bytes: int,
    max_depth: int,
) -> Any:
    """Validate size, UTF-8 encoding, nesting depth, and duplicate JSON keys."""
    if not isinstance(raw_bytes, (bytes, bytearray)):
        raise BlastGraphValidationError(
            ErrorCode.MALFORMED_JSON,
            "Input payload must be raw bytes.",
        )

    raw_data = bytes(raw_bytes)
    if len(raw_data) == 0:
        raise BlastGraphValidationError(
            ErrorCode.MALFORMED_JSON,
            "Input payload is empty.",
        )
    if len(raw_data) > max_bytes:
        raise BlastGraphValidationError(
            ErrorCode.PAYLOAD_TOO_LARGE,
            f"Input payload ({len(raw_data)} bytes) exceeds max limit of {max_bytes} bytes.",
        )

    try:
        text = raw_data.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise BlastGraphValidationError(
            ErrorCode.INVALID_UTF8,
            "Input payload is not valid UTF-8.",
        ) from exc

    _measure_max_json_depth(text, max_depth)

    try:
        parsed = json.loads(text, object_pairs_hook=_reject_duplicate_keys_hook)
    except BlastGraphValidationError:
        raise
    except (json.JSONDecodeError, ValueError, RecursionError) as exc:
        raise BlastGraphValidationError(
            ErrorCode.MALFORMED_JSON,
            "Input payload is not valid JSON syntax.",
        ) from exc

    return parsed


def _validate_resource_change_entry(entry: Any, idx: int) -> None:
    if not isinstance(entry, dict):
        raise BlastGraphValidationError(
            ErrorCode.INVALID_PLAN_SCHEMA,
            f"resource_changes[{idx}] must be a JSON object.",
        )
    address = entry.get("address")
    rtype = entry.get("type")
    change = entry.get("change")
    if not isinstance(address, str) or not address:
        raise BlastGraphValidationError(
            ErrorCode.INVALID_PLAN_SCHEMA,
            f"resource_changes[{idx}].address must be a non-empty string.",
        )
    if not isinstance(rtype, str) or not rtype:
        raise BlastGraphValidationError(
            ErrorCode.INVALID_PLAN_SCHEMA,
            f"resource_changes[{idx}].type must be a non-empty string.",
        )
    if not isinstance(change, dict):
        raise BlastGraphValidationError(
            ErrorCode.INVALID_PLAN_SCHEMA,
            f"resource_changes[{idx}].change must be an object.",
        )
    actions = change.get("actions")
    if not isinstance(actions, list) or not all(isinstance(a, str) for a in actions):
        raise BlastGraphValidationError(
            ErrorCode.INVALID_PLAN_SCHEMA,
            f"resource_changes[{idx}].change.actions must be a list of strings.",
        )


def parse_and_validate_plan_bytes(
    raw_bytes: bytes,
    config: AnalysisConfig | None = None,
) -> ParsedPlanDocument:
    """Parse raw Terraform saved plan JSON bytes and enforce schema/bounds invariants."""
    cfg = config or AnalysisConfig()
    parsed = parse_json_strict_bytes(
        raw_bytes,
        max_bytes=cfg.max_input_bytes,
        max_depth=cfg.max_json_depth,
    )

    if not isinstance(parsed, dict):
        raise BlastGraphValidationError(
            ErrorCode.INVALID_PLAN_SCHEMA,
            "Terraform plan JSON root must be an object.",
        )

    format_version = parsed.get("format_version")
    if not isinstance(format_version, str) or not format_version:
        raise BlastGraphValidationError(
            ErrorCode.INVALID_PLAN_SCHEMA,
            "Missing or non-string Terraform 'format_version'.",
        )
    if format_version not in SUPPORTED_TERRAFORM_FORMAT_VERSIONS:
        supported = ", ".join(sorted(SUPPORTED_TERRAFORM_FORMAT_VERSIONS))
        raise BlastGraphValidationError(
            ErrorCode.UNSUPPORTED_FORMAT_VERSION,
            f"Unsupported Terraform format_version '{format_version}'. Supported: {supported}.",
        )

    terraform_version = parsed.get("terraform_version", "unknown")
    if not isinstance(terraform_version, str):
        raise BlastGraphValidationError(
            ErrorCode.INVALID_PLAN_SCHEMA,
            "Terraform 'terraform_version' must be a string when present.",
        )

    resource_changes = parsed.get("resource_changes")
    if resource_changes is None:
        if "planned_values" not in parsed and "prior_state" not in parsed:
            raise BlastGraphValidationError(
                ErrorCode.INVALID_PLAN_SCHEMA,
                "Terraform plan must contain 'resource_changes', 'planned_values', or 'prior_state'.",
            )
        resource_changes = []
    if not isinstance(resource_changes, list):
        raise BlastGraphValidationError(
            ErrorCode.INVALID_PLAN_SCHEMA,
            "'resource_changes' must be a JSON array.",
        )
    if len(resource_changes) > cfg.max_resource_changes:
        raise BlastGraphValidationError(
            ErrorCode.RESOURCE_LIMIT_EXCEEDED,
            f"resource_changes count ({len(resource_changes)}) exceeds max limit "
            f"of {cfg.max_resource_changes}.",
        )

    for idx, entry in enumerate(resource_changes):
        _validate_resource_change_entry(entry, idx)

    return ParsedPlanDocument(
        format_version=format_version,
        terraform_version=terraform_version,
        raw_document=parsed,
        resource_changes_count=len(resource_changes),
    )
