"""Redaction and strictly minimized SNS / CloudWatch payload builders."""

from __future__ import annotations

import json
import re
from typing import Any

SECRET_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"(?i)(password|passwd|secret|token|private_key)\s*[:=]\s*\S+"),
)

MAX_SNS_ADDRESSES = 10
MAX_ADDRESS_LEN = 96


def sanitize_log_message(text: str) -> str:
    """Scrub potential secret tokens before emitting CloudWatch structured logs."""
    cleaned = text
    for pat in SECRET_PATTERNS:
        cleaned = pat.sub("[REDACTED]", cleaned)
    return cleaned[:512]


def structured_log_line(event_type: str, **fields: Any) -> str:
    """Emit secret-free single-line JSON for CloudWatch Logs."""
    safe_fields: dict[str, Any] = {"event": event_type}
    forbidden_keys = {"raw_plan", "plan", "password", "secret", "token", "private_key", "body"}
    for key, val in fields.items():
        if key.lower() in forbidden_keys:
            safe_fields[key] = "[REDACTED]"
        elif isinstance(val, str):
            safe_fields[key] = sanitize_log_message(val)
        else:
            safe_fields[key] = val
    return json.dumps(safe_fields, sort_keys=True, separators=(",", ":"))


def build_sns_alert_payload(
    upload_id: str,
    timestamp_iso: str,
    report: dict[str, Any],
    summary: dict[str, Any],
) -> dict[str, Any]:
    """Build strictly minimized SNS notification payload for confirmed HIGH/CRITICAL findings.

    Includes ONLY upload_id, timestamp, confirmed count, rule IDs, and at most 10 truncated
    safe resource addresses. Never includes secrets, explanations, or raw attributes.
    """
    confirmed_findings = [
        f
        for f in report.get("findings", [])
        if f.get("classification") == "CONFIRMED_IN_MODEL"
        and f.get("severity") in {"CRITICAL", "HIGH"}
    ]
    rule_ids = sorted({str(f.get("rule_id", "")) for f in confirmed_findings if f.get("rule_id")})

    addresses: list[str] = []
    for f in confirmed_findings:
        for addr in f.get("affected_addresses", []):
            safe_addr = sanitize_log_message(str(addr))[:MAX_ADDRESS_LEN]
            if safe_addr and safe_addr not in addresses:
                addresses.append(safe_addr)
            if len(addresses) >= MAX_SNS_ADDRESSES:
                break
        if len(addresses) >= MAX_SNS_ADDRESSES:
            break

    return {
        "service": "BlastGraph-Cloud",
        "upload_id": upload_id,
        "timestamp": timestamp_iso,
        "confirmed_high_critical_count": int(
            summary.get("confirmed_high_critical_count", len(confirmed_findings))
        ),
        "rule_ids": rule_ids,
        "affected_addresses": addresses,
        "notice": "Redacted summary only. Download full report via blastgraph-cloud CLI.",
    }
