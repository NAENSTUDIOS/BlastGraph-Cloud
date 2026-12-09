"""Sensitive value redactor and after_unknown annotator preserving RFC 6901 JSON Pointers."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from blastgraph.compiler.parser import format_json_pointer
from blastgraph.models import REDACTED_SENTINEL, make_unknown_marker

SENSITIVE_KEY_TOKENS: tuple[str, ...] = (
    "password",
    "passwd",
    "secret",
    "token",
    "api_key",
    "apikey",
    "access_key",
    "secret_key",
    "private_key",
    "credential",
    "connection_string",
    "user_data",
    "session_key",
    "encryption_key",
    "db_pass",
    "auth_header",
    "master_password",
    "signing_key",
)

SECRET_VALUE_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"\bghp_[A-Za-z0-9]{20,}\b"),
)


@dataclass(frozen=True)
class RedactionResult:
    """Sanitized value alongside tracked JSON Pointers for redactions and unknowns."""

    value: Any
    redacted_paths: tuple[str, ...]
    unknown_paths: tuple[str, ...]
    unknown_field_pointers: dict[str, str] = field(default_factory=dict)


def _is_sensitive_key(key: str) -> bool:
    lowered = key.lower()
    if lowered in {"assume_role_policy", "policy", "inline_policy", "http_tokens"}:
        return False
    return any(token in lowered for token in SENSITIVE_KEY_TOKENS)


def _contains_secret_pattern(value: Any) -> bool:
    if not isinstance(value, str):
        return False
    return any(pattern.search(value) is not None for pattern in SECRET_VALUE_PATTERNS)


def redact_and_mark_unknowns(
    value: Any,
    sensitive_mask: Any = None,
    unknown_mask: Any = None,
    pointer_tokens: tuple[str | int, ...] = (),
    unknown_pointer_tokens: tuple[str | int, ...] | None = None,
) -> RedactionResult:
    """Recursively redact sensitive attributes and explicitly tag unknown attributes.

    Unknown values are never coerced to safe, empty, or false defaults.
    """
    redacted: list[str] = []
    unknown: list[str] = []
    unk_field_map: dict[str, str] = {}

    def _walk(
        val: Any,
        sens: Any,
        unk: Any,
        tokens: tuple[str | int, ...],
        unk_tokens: tuple[str | int, ...] | None,
        rel_parts: tuple[str, ...],
        exists_in_val: bool,
        parent_key: str | None = None,
    ) -> Any:
        pointer = format_json_pointer(tokens)
        unk_ptr = (
            format_json_pointer(unk_tokens)
            if unk_tokens is not None and not exists_in_val
            else pointer
        )

        if unk is True:
            unknown.append(unk_ptr)
            if rel_parts:
                unk_field_map[".".join(rel_parts)] = unk_ptr
            if sens is True or (parent_key is not None and _is_sensitive_key(parent_key)):
                redacted.append(pointer if exists_in_val else unk_ptr)
            return make_unknown_marker()

        if sens is True or (parent_key is not None and _is_sensitive_key(parent_key)):
            if exists_in_val:
                redacted.append(pointer)
            return REDACTED_SENTINEL

        if isinstance(val, str) and _contains_secret_pattern(val):
            redacted.append(pointer)
            return REDACTED_SENTINEL

        if isinstance(val, dict):
            sens_dict = sens if isinstance(sens, dict) else {}
            unk_dict = unk if isinstance(unk, dict) else {}
            all_keys = list(val.keys())
            for k in unk_dict:
                if k not in val:
                    all_keys.append(k)
            out: dict[str, Any] = {}
            for key in all_keys:
                key_in_val = key in val
                child_val = val.get(key)
                child_sens = sens_dict.get(key)
                child_unk = unk_dict.get(key)
                child_unk_tokens = (unk_tokens + (key,)) if unk_tokens is not None else None
                out[key] = _walk(
                    child_val,
                    child_sens,
                    child_unk,
                    tokens + (key,),
                    child_unk_tokens,
                    rel_parts + (str(key),),
                    key_in_val,
                    parent_key=key,
                )
            return out

        if isinstance(val, list):
            sens_list = sens if isinstance(sens, list) else []
            unk_list = unk if isinstance(unk, list) else []
            max_len = max(len(val), len(unk_list))
            out_list: list[Any] = []
            for idx in range(max_len):
                idx_in_val = idx < len(val)
                child_val = val[idx] if idx_in_val else None
                child_sens = sens_list[idx] if idx < len(sens_list) else None
                child_unk = unk_list[idx] if idx < len(unk_list) else None
                child_unk_tokens = (unk_tokens + (idx,)) if unk_tokens is not None else None
                out_list.append(
                    _walk(
                        child_val,
                        child_sens,
                        child_unk,
                        tokens + (idx,),
                        child_unk_tokens,
                        rel_parts + (str(idx),),
                        idx_in_val,
                    )
                )
            return out_list

        return val

    sanitized = _walk(
        value,
        sensitive_mask,
        unknown_mask,
        pointer_tokens,
        unknown_pointer_tokens,
        (),
        True,
    )
    return RedactionResult(
        value=sanitized,
        redacted_paths=tuple(dict.fromkeys(redacted)),
        unknown_paths=tuple(dict.fromkeys(unknown)),
        unknown_field_pointers=unk_field_map,
    )
