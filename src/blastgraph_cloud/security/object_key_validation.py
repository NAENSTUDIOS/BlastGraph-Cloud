"""Strict S3 object key validation preventing traversal and recursive triggers."""

from __future__ import annotations

import re
from dataclasses import dataclass
from urllib.parse import unquote

UPLOAD_KEY_PATTERN = re.compile(
    r"^uploads/([0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12})/plan\.json$"
)


@dataclass(frozen=True)
class ValidatedUploadKey:
    """Validated S3 upload object key and extracted UUID upload identifier."""

    raw_key: str
    upload_id: str


def validate_upload_object_key(raw_key: str) -> ValidatedUploadKey:
    """Validate that an S3 event key strictly targets uploads/<uuid4>/plan.json.

    Rejects path traversal, control characters, percent-encoded escapes, and any
    key under reports/ to eliminate recursive Lambda triggers.
    """
    if not isinstance(raw_key, str) or not raw_key:
        raise ValueError("INVALID_OBJECT_KEY: Empty or non-string object key.")

    if any(ord(ch) < 32 or ord(ch) == 127 for ch in raw_key):
        raise ValueError("INVALID_OBJECT_KEY: Control characters are not permitted in S3 keys.")

    decoded = unquote(raw_key)
    if "\\" in raw_key or "\\" in decoded or ".." in raw_key or ".." in decoded:
        raise ValueError("INVALID_OBJECT_KEY: Path traversal sequence rejected.")

    if decoded.startswith("reports/") or raw_key.startswith("reports/"):
        raise ValueError("INVALID_OBJECT_KEY: Recursive reports/ prefix is forbidden for triggers.")

    match = UPLOAD_KEY_PATTERN.fullmatch(decoded)
    if not match or raw_key != decoded:
        raise ValueError(
            "INVALID_OBJECT_KEY: Object key must match exact uploads/<uuid4>/plan.json format."
        )

    return ValidatedUploadKey(raw_key=raw_key, upload_id=match.group(1))
