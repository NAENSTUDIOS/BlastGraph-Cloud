"""Loopback-only Python stdlib HTTP server for BlastGraph Cloud Mode 1 Offline."""

from __future__ import annotations

import base64
import json
import mimetypes
from datetime import UTC, datetime
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

from blastgraph_cloud.adapters.local_auth import LocalAuthManager
from blastgraph_cloud.config import (
    PINNED_CORE_VERSION,
    PINNED_CORE_WHEEL_SHA256,
    CloudConfig,
    OperatingMode,
)
from blastgraph_cloud.processing.idempotency import current_month_quota_pk
from blastgraph_cloud.processing.local_runner import LocalOfflineRunner
from blastgraph_cloud.processing.ports import AuthenticatedOperator
from blastgraph_cloud.security.input_validation import CloudInputError, validate_plan_bytes

_ALLOWED_LOOPBACK_HOSTS: frozenset[str] = frozenset({"127.0.0.1", "localhost", "::1"})
_STATIC_MIME_OVERRIDES: dict[str, str] = {
    ".js": "application/javascript; charset=utf-8",
    ".mjs": "application/javascript; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".html": "text/html; charset=utf-8",
    ".svg": "image/svg+xml",
    ".json": "application/json; charset=utf-8",
    ".webmanifest": "application/manifest+json; charset=utf-8",
    ".wasm": "application/wasm",
}


def _read_json_body(handler: BaseHTTPRequestHandler, max_bytes: int) -> dict[str, Any]:
    raw_len = handler.headers.get("Content-Length")
    if raw_len is None:
        raise ValueError("Missing Content-Length header.")
    content_length = int(raw_len)
    if content_length <= 0 or content_length > max_bytes:
        raise ValueError(
            f"Request body size ({content_length}) outside allowed bounds (1..{max_bytes})."
        )
    raw = handler.rfile.read(content_length)
    obj = json.loads(raw.decode("utf-8"))
    if not isinstance(obj, dict):
        raise ValueError("JSON request body must be an object.")
    return obj


class LocalCloudAppContext:
    """Shared state and RBAC context injected into HTTP request handler instances."""

    def __init__(
        self,
        runner: LocalOfflineRunner,
        *,
        require_auth: bool = False,
        static_dir: Path | None = None,
    ) -> None:
        self.runner = runner
        self.auth = LocalAuthManager(runner.repo)
        self.require_auth = require_auth
        self.static_dir = static_dir


def create_offline_http_server(
    config: CloudConfig,
    *,
    host: str = "127.0.0.1",
    port: int = 8765,
    data_dir: str | Path | None = None,
    require_auth: bool = False,
    static_dir: str | Path | None = None,
) -> tuple[ThreadingHTTPServer, LocalCloudAppContext]:
    """Create a loopback-bound ThreadingHTTPServer for Mode 1 Offline operations."""
    if config.mode != OperatingMode.OFFLINE:
        raise RuntimeError("Local HTTP server runs strictly in OperatingMode.OFFLINE.")
    if host not in _ALLOWED_LOOPBACK_HOSTS:
        raise ValueError(
            f"Refusing non-loopback bind host '{host}'. Mode 1 Offline server binds strictly to loopback."
        )

    runner = LocalOfflineRunner(config, data_dir=data_dir)
    repo_static = Path(__file__).resolve().parents[2] / "web" / "dist"
    cwd_static = Path.cwd() / "web" / "dist"
    default_static = repo_static if repo_static.is_dir() else cwd_static
    resolved_static = Path(static_dir) if static_dir else default_static
    ctx = LocalCloudAppContext(runner, require_auth=require_auth, static_dir=resolved_static)

    class _Handler(BaseHTTPRequestHandler):
        server_version = "BlastGraphCloudOffline/1.0"

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            # Suppress raw URL/query echoing; application writes redacted audit_log entries
            return

        def _send_json(self, status: int, payload: Any) -> None:
            body = json.dumps(payload).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(body)

        def _send_bytes(
            self, status: int, body: bytes, content_type: str, download_name: str | None = None
        ) -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            if download_name:
                self.send_header("Content-Disposition", f'attachment; filename="{download_name}"')
            self.end_headers()
            self.wfile.write(body)

        def _resolve_operator(self) -> AuthenticatedOperator | None:
            auth_hdr = self.headers.get("Authorization", "")
            token = auth_hdr[7:].strip() if auth_hdr.startswith("Bearer ") else ""
            if token:
                return ctx.auth.validate_session(token)
            if not ctx.require_auth:
                return AuthenticatedOperator(
                    operator_id="local-operator",
                    role="ADMIN",
                    auth_method="local_default",
                    mode=OperatingMode.OFFLINE.value,
                )
            return None

        def _require_perm(self, action: str) -> AuthenticatedOperator | None:
            op = self._resolve_operator()
            if op is None:
                self._send_json(HTTPStatus.UNAUTHORIZED, {"error": "AUTHENTICATION_REQUIRED"})
                return None
            if not ctx.auth.authorize_action(op, action):
                self._send_json(HTTPStatus.FORBIDDEN, {"error": "FORBIDDEN", "action": action})
                return None
            return op

        def do_GET(self) -> None:  # noqa: N802
            parsed = urlparse(self.path)
            path = parsed.path
            qs = parse_qs(parsed.query)

            try:
                if path == "/api/health":
                    month_pk = current_month_quota_pk(datetime.now(UTC))
                    metrics = ctx.runner.repo.get_dashboard_metrics(
                        month_pk, ctx.runner.config.monthly_quota_limit
                    )
                    self._send_json(
                        HTTPStatus.OK,
                        {
                            "status": "OK",
                            "mode": OperatingMode.OFFLINE.value,
                            "aws_connected": False,
                            "core_version": PINNED_CORE_VERSION,
                            "core_wheel_sha256": PINNED_CORE_WHEEL_SHA256,
                            "auth_mode": "LOCAL_RBAC_ENFORCED"
                            if ctx.require_auth
                            else "LOCAL_OPTIONAL",
                            "storage": {
                                "sqlite_path": str(ctx.runner.repo.db_path.name),
                                "recovered_from_corruption": metrics["recovered_from_corruption"],
                                "recovered_stale_jobs": len(ctx.runner.recovered_job_ids),
                            },
                        },
                    )
                    return

                if path == "/api/auth/session":
                    op = self._resolve_operator()
                    self._send_json(
                        HTTPStatus.OK,
                        {
                            "authenticated": op is not None,
                            "require_auth": ctx.require_auth,
                            "operator": (
                                {
                                    "operator_id": op.operator_id,
                                    "role": op.role,
                                    "auth_method": op.auth_method,
                                    "mode": op.mode,
                                }
                                if op
                                else None
                            ),
                        },
                    )
                    return

                if path == "/api/dashboard":
                    if self._require_perm("view") is None:
                        return
                    month_pk = current_month_quota_pk(datetime.now(UTC))
                    metrics = ctx.runner.repo.get_dashboard_metrics(
                        month_pk, ctx.runner.config.monthly_quota_limit
                    )
                    recent = ctx.runner.repo.list_jobs(limit=10)
                    self._send_json(
                        HTTPStatus.OK,
                        {
                            "mode": OperatingMode.OFFLINE.value,
                            "aws_connected": False,
                            "metrics": metrics,
                            "recent_jobs": recent,
                        },
                    )
                    return

                if path == "/api/jobs":
                    if self._require_perm("view") is None:
                        return
                    limit = min(200, max(1, int(qs.get("limit", ["50"])[0])))
                    offset = max(0, int(qs.get("offset", ["0"])[0]))
                    state_f = qs.get("state", [None])[0]
                    query_f = qs.get("q", [None])[0]
                    jobs = ctx.runner.repo.list_jobs(
                        limit=limit, offset=offset, state_filter=state_f, query=query_f
                    )
                    self._send_json(HTTPStatus.OK, {"jobs": jobs})
                    return

                if path == "/api/audit":
                    if self._require_perm("audit") is None:
                        return
                    limit = min(200, max(1, int(qs.get("limit", ["100"])[0])))
                    self._send_json(
                        HTTPStatus.OK, {"events": ctx.runner.repo.list_audit_events(limit=limit)}
                    )
                    return

                if path.startswith("/api/jobs/"):
                    parts = [p for p in path.split("/") if p]
                    if len(parts) == 3:
                        if self._require_perm("view") is None:
                            return
                        uid = parts[2]
                        job = ctx.runner.repo.get_upload_status(uid)
                        if not job:
                            self._send_json(HTTPStatus.NOT_FOUND, {"error": "JOB_NOT_FOUND"})
                            return
                        self._send_json(HTTPStatus.OK, {"job": job})
                        return
                    if len(parts) == 4 and parts[3] == "report":
                        if self._require_perm("view") is None:
                            return
                        uid = parts[2]
                        bundle = ctx.runner.load_persisted_bundle(uid)
                        if not bundle:
                            self._send_json(HTTPStatus.NOT_FOUND, {"error": "REPORT_NOT_FOUND"})
                            return
                        self._send_json(HTTPStatus.OK, {"bundle": bundle})
                        return
                    if len(parts) == 4 and parts[3] == "export":
                        if self._require_perm("export") is None:
                            return
                        uid = parts[2]
                        fmt = qs.get("format", ["json"])[0].lower()
                        fname_map = {
                            "json": ("report.json", "application/json; charset=utf-8"),
                            "manifest": ("manifest.json", "application/json; charset=utf-8"),
                            "summary": ("report-summary.json", "application/json; charset=utf-8"),
                            "html": ("report.html", "text/html; charset=utf-8"),
                        }
                        if fmt not in fname_map:
                            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "INVALID_FORMAT"})
                            return
                        fname, ctype = fname_map[fmt]
                        data = ctx.runner.store.read_report_artifact(uid, fname)
                        if data is None:
                            self._send_json(HTTPStatus.NOT_FOUND, {"error": "ARTIFACT_NOT_FOUND"})
                            return
                        self._send_bytes(HTTPStatus.OK, data, ctype, download_name=f"{uid}-{fname}")
                        return

                # Serve static UI bundle if built in web/dist/
                if ctx.static_dir and ctx.static_dir.is_dir():
                    rel = path.lstrip("/") or "index.html"
                    root_resolved = ctx.static_dir.resolve()
                    target = (root_resolved / rel).resolve()
                    if not target.is_relative_to(root_resolved) or not target.is_file():
                        target = root_resolved / "index.html"
                    if target.is_file():
                        ext = target.suffix.lower()
                        mime = (
                            _STATIC_MIME_OVERRIDES.get(ext) or mimetypes.guess_type(str(target))[0]
                        )
                        self._send_bytes(
                            HTTPStatus.OK,
                            target.read_bytes(),
                            mime or "application/octet-stream",
                        )
                        return

                self._send_json(HTTPStatus.NOT_FOUND, {"error": "NOT_FOUND"})
            except ValueError as exc:
                self._send_json(
                    HTTPStatus.BAD_REQUEST, {"error": "BAD_REQUEST", "detail": str(exc)}
                )

        def do_POST(self) -> None:  # noqa: N802
            parsed = urlparse(self.path)
            path = parsed.path
            max_http_bytes = ctx.runner.config.max_input_bytes + (1024 * 1024)

            try:
                if path == "/api/auth/login":
                    body = _read_json_body(self, 8192)
                    op = ctx.auth.authenticate(
                        str(body.get("operator_id", "")),
                        str(body.get("password", "")),
                    )
                    if op is None:
                        self._send_json(HTTPStatus.UNAUTHORIZED, {"error": "INVALID_CREDENTIALS"})
                        return
                    token = ctx.auth.issue_session(op)
                    self._send_json(
                        HTTPStatus.OK,
                        {
                            "token": token,
                            "operator": {
                                "operator_id": op.operator_id,
                                "role": op.role,
                                "mode": op.mode,
                            },
                        },
                    )
                    return

                if path == "/api/auth/logout":
                    auth_hdr = self.headers.get("Authorization", "")
                    token = auth_hdr[7:].strip() if auth_hdr.startswith("Bearer ") else ""
                    ctx.auth.revoke_session(token)
                    self._send_json(HTTPStatus.OK, {"logged_out": True})
                    return

                if path == "/api/jobs/preflight":
                    if self._require_perm("analyze") is None:
                        return
                    body = _read_json_body(self, max_http_bytes)
                    raw_plan = base64.b64decode(str(body.get("plan_base64", "")), validate=True)
                    info = validate_plan_bytes(raw_plan, ctx.runner.config)
                    self._send_json(HTTPStatus.OK, {"preflight": info})
                    return

                if path == "/api/jobs":
                    op = self._require_perm("analyze")
                    if op is None:
                        return
                    body = _read_json_body(self, max_http_bytes)
                    if "plan_base64" in body:
                        raw_plan = base64.b64decode(str(body["plan_base64"]), validate=True)
                    elif isinstance(body.get("plan_text"), str):
                        raw_plan = body["plan_text"].encode("utf-8")
                    else:
                        raise ValueError("Provide plan_base64 or plan_text.")

                    tel_bytes: bytes | None = None
                    if isinstance(body.get("telemetry_base64"), str) and body["telemetry_base64"]:
                        tel_bytes = base64.b64decode(body["telemetry_base64"], validate=True)
                    elif isinstance(body.get("telemetry_text"), str) and body["telemetry_text"]:
                        tel_bytes = body["telemetry_text"].encode("utf-8")

                    res = ctx.runner.submit_and_run_job(
                        raw_plan,
                        filename=str(body.get("filename", "plan.json")),
                        operator_id=op.operator_id,
                        telemetry_bytes=tel_bytes,
                    )
                    status_code = (
                        HTTPStatus.OK
                        if res["status"] == "COMPLETED"
                        else HTTPStatus.UNPROCESSABLE_ENTITY
                    )
                    self._send_json(status_code, res)
                    return

                if path.startswith("/api/jobs/") and path.endswith("/simulate"):
                    if self._require_perm("simulate") is None:
                        return
                    parts = [p for p in path.split("/") if p]
                    if len(parts) != 4:
                        self._send_json(HTTPStatus.NOT_FOUND, {"error": "NOT_FOUND"})
                        return
                    uid = parts[2]
                    body = _read_json_body(self, 65536)
                    controls = body.get("selected_control_ids", [])
                    if not isinstance(controls, list):
                        raise ValueError("selected_control_ids must be a list.")
                    sim_bundle = ctx.runner.simulate_job_remediation(
                        uid, [str(c) for c in controls]
                    )
                    self._send_json(HTTPStatus.OK, {"bundle": sim_bundle})
                    return

                if path == "/api/retention/cleanup":
                    op = self._require_perm("cleanup")
                    if op is None:
                        return
                    res = ctx.runner.cleanup_expired_jobs(operator_id=op.operator_id)
                    self._send_json(HTTPStatus.OK, res)
                    return

                self._send_json(HTTPStatus.NOT_FOUND, {"error": "NOT_FOUND"})
            except CloudInputError as exc:
                self._send_json(
                    HTTPStatus.BAD_REQUEST,
                    {"error": exc.error_code, "message": exc.safe_message},
                )
            except (ValueError, KeyError) as exc:
                self._send_json(
                    HTTPStatus.BAD_REQUEST, {"error": "BAD_REQUEST", "detail": str(exc)}
                )

    httpd = ThreadingHTTPServer((host, int(port)), _Handler)
    return httpd, ctx


def run_offline_server(
    config: CloudConfig,
    *,
    host: str = "127.0.0.1",
    port: int = 8765,
    data_dir: str | Path | None = None,
    require_auth: bool = False,
    static_dir: str | Path | None = None,
) -> None:
    httpd, ctx = create_offline_http_server(
        config,
        host=host,
        port=port,
        data_dir=data_dir,
        require_auth=require_auth,
        static_dir=static_dir,
    )
    bound_host, bound_port = httpd.server_address[:2]
    print(
        json.dumps(
            {
                "status": "LISTENING",
                "mode": OperatingMode.OFFLINE.value,
                "url": f"http://{bound_host}:{bound_port}",
                "data_dir": str(ctx.runner.data_dir),
                "require_auth": require_auth,
            }
        )
    )
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()
