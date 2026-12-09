"""Local PBKDF2 authentication, opaque session tokens, and RBAC for Mode 1 Offline."""

from __future__ import annotations

import hashlib
import hmac
import secrets
import time

from blastgraph_cloud.adapters.sqlite_repository import SqliteStateRepository
from blastgraph_cloud.config import OperatingMode
from blastgraph_cloud.processing.ports import AuthenticatedOperator

ROLE_PERMISSIONS: dict[str, frozenset[str]] = {
    "ADMIN": frozenset(
        {"analyze", "view", "export", "simulate", "cleanup", "manage_users", "audit"}
    ),
    "ANALYST": frozenset({"analyze", "view", "export", "simulate", "audit"}),
    "AUDITOR": frozenset({"view", "export", "audit"}),
}

_PBKDF2_ITERATIONS = 310_000


def hash_password(password: str, salt_hex: str | None = None) -> tuple[str, str]:
    """Return (salt_hex, pbkdf2_hash_hex) using random 16-byte salt."""
    salt = bytes.fromhex(salt_hex) if salt_hex else secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, _PBKDF2_ITERATIONS)
    return salt.hex(), digest.hex()


def hash_session_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


class LocalAuthManager:
    """Offline operator authentication, session tokens, lockout, and RBAC enforcement."""

    def __init__(
        self,
        repo: SqliteStateRepository,
        *,
        max_failed_attempts: int = 5,
        lockout_seconds: int = 300,
        session_ttl_seconds: int = 28800,
    ) -> None:
        self._repo = repo
        self._max_attempts = max_failed_attempts
        self._lockout_seconds = lockout_seconds
        self._session_ttl = session_ttl_seconds

    def create_operator(self, operator_id: str, password: str, *, role: str = "ANALYST") -> None:
        normalized_role = role.upper()
        if normalized_role not in ROLE_PERMISSIONS:
            raise ValueError(
                f"Unsupported role '{role}'. Expected one of {sorted(ROLE_PERMISSIONS)}."
            )
        if len(password) < 8:
            raise ValueError("Password must be at least 8 characters.")
        salt_hex, pw_hash_hex = hash_password(password)
        now_ep = int(time.time())
        self._repo.upsert_operator(
            operator_id=operator_id.strip(),
            role=normalized_role,
            salt_hex=salt_hex,
            password_hash_hex=pw_hash_hex,
            now_epoch=now_ep,
        )
        self._repo.append_audit_event(
            operator_id="system",
            action="OPERATOR_PROVISIONED",
            resource=operator_id.strip(),
            outcome="OK",
            detail=f"role={normalized_role}",
        )

    def authenticate(
        self, identifier: str, credential: str, *, now_epoch: int | None = None
    ) -> AuthenticatedOperator | None:
        now_ep = int(now_epoch if now_epoch is not None else time.time())
        op = self._repo.get_operator(identifier.strip())
        if not op:
            self._repo.append_audit_event(
                operator_id=identifier.strip() or "unknown",
                action="LOGIN",
                resource="local_session",
                outcome="DENIED_UNKNOWN_OPERATOR",
            )
            return None

        if int(op["locked_until_epoch"]) > now_ep:
            self._repo.append_audit_event(
                operator_id=op["operator_id"],
                action="LOGIN",
                resource="local_session",
                outcome="DENIED_LOCKED",
            )
            return None

        _, candidate_hash = hash_password(credential, op["salt_hex"])
        if not hmac.compare_digest(candidate_hash, str(op["password_hash_hex"])):
            self._repo.record_login_failure(
                op["operator_id"],
                max_attempts=self._max_attempts,
                lockout_seconds=self._lockout_seconds,
                now_epoch=now_ep,
            )
            self._repo.append_audit_event(
                operator_id=op["operator_id"],
                action="LOGIN",
                resource="local_session",
                outcome="DENIED_INVALID_CREDENTIAL",
            )
            return None

        self._repo.reset_login_failures(op["operator_id"])
        self._repo.append_audit_event(
            operator_id=op["operator_id"],
            action="LOGIN",
            resource="local_session",
            outcome="ALLOWED",
        )
        return AuthenticatedOperator(
            operator_id=str(op["operator_id"]),
            role=str(op["role"]),
            auth_method="local_pbkdf2",
            mode=OperatingMode.OFFLINE.value,
        )

    def issue_session(
        self, operator: AuthenticatedOperator, *, now_epoch: int | None = None
    ) -> str:
        now_ep = int(now_epoch if now_epoch is not None else time.time())
        raw_token = secrets.token_urlsafe(32)
        self._repo.create_session(
            token_hash=hash_session_token(raw_token),
            operator_id=operator.operator_id,
            role=operator.role,
            now_epoch=now_ep,
            expires_at=now_ep + self._session_ttl,
        )
        return raw_token

    def validate_session(
        self, token: str, *, now_epoch: int | None = None
    ) -> AuthenticatedOperator | None:
        if not token:
            return None
        now_ep = int(now_epoch if now_epoch is not None else time.time())
        sess = self._repo.get_session(hash_session_token(token), now_ep)
        if not sess:
            return None
        return AuthenticatedOperator(
            operator_id=str(sess["operator_id"]),
            role=str(sess["role"]),
            auth_method="local_session_token",
            mode=OperatingMode.OFFLINE.value,
        )

    def revoke_session(self, token: str) -> None:
        if token:
            self._repo.delete_session(hash_session_token(token))

    def authorize_action(self, operator: AuthenticatedOperator | None, action: str) -> bool:
        if operator is None:
            return False
        perms = ROLE_PERMISSIONS.get(operator.role.upper(), frozenset())
        allowed = action in perms
        if not allowed:
            self._repo.append_audit_event(
                operator_id=operator.operator_id,
                action=f"RBAC_CHECK:{action}",
                resource="local_api",
                outcome="DENIED",
                detail=f"role={operator.role}",
            )
        return allowed
