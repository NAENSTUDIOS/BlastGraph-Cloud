"""Mode-neutral storage, artifact, notification, and auth session port contracts."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Protocol, runtime_checkable

from blastgraph_cloud.processing.state_machine import StateRepository


@dataclass(frozen=True)
class AuthenticatedOperator:
    """Resolved operator identity and RBAC role independent of auth provider."""

    operator_id: str
    role: str
    auth_method: str
    mode: str


@runtime_checkable
class PlanReaderPort(Protocol):
    """Read uploaded Terraform plan bytes from either local storage or S3."""

    def read_plan_bytes(
        self,
        bucket: str,
        key: str,
        version_id: str | None,
        max_bytes: int,
    ) -> bytes: ...


@runtime_checkable
class ReportStorePort(Protocol):
    """Persist redacted analysis bundles (report, manifest, summary) by upload ID."""

    def write_bundle(
        self,
        bucket: str,
        upload_id: str,
        bundle: dict[str, Any],
    ) -> str: ...


@runtime_checkable
class AlertNotifierPort(Protocol):
    """Emit redacted high/critical finding alerts cleanly per completed upload."""

    def publish_if_confirmed_high(
        self,
        upload_id: str,
        timestamp_iso: str,
        report: dict[str, Any],
        summary: dict[str, Any],
    ) -> bool: ...


@runtime_checkable
class AuthSessionPort(Protocol):
    """Pluggable operator authentication and RBAC authorization contract."""

    def authenticate(self, identifier: str, credential: str) -> AuthenticatedOperator | None: ...

    def validate_session(self, token: str) -> AuthenticatedOperator | None: ...

    def authorize_action(self, operator: AuthenticatedOperator | None, action: str) -> bool: ...


__all__ = [
    "AlertNotifierPort",
    "AuthSessionPort",
    "AuthenticatedOperator",
    "PlanReaderPort",
    "ReportStorePort",
    "StateRepository",
]
