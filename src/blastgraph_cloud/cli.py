"""Authenticated CLI for BlastGraph Cloud (validate, upload, status, report, download)."""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import secrets
import ssl
import sys
import uuid
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from blastgraph_cloud.config import CloudConfig, OperatingMode, parse_operating_mode
from blastgraph_cloud.security.input_validation import CloudInputError, validate_plan_bytes
from blastgraph_cloud.security.object_key_validation import validate_upload_object_key

EXIT_OK = 0
EXIT_VALIDATION_ERROR = 2
EXIT_QUOTA_OR_REJECTED = 3
EXIT_AWS_OR_AUTH_ERROR = 4

_AWS_ONLY_COMMANDS: frozenset[str] = frozenset({"upload", "status", "report", "download"})
_OFFLINE_ONLY_COMMANDS: frozenset[str] = frozenset(
    {
        "validate",
        "analyze",
        "history",
        "local-status",
        "local-export",
        "cleanup",
        "create-operator",
        "serve",
    }
)


def _is_aws_sdk_error(exc: Exception) -> bool:
    mro_names = {cls.__name__ for cls in type(exc).__mro__}
    return bool(mro_names & {"NoCredentialsError", "ClientError", "BotoCoreError"})


def _make_session(profile: str | None, region: str) -> Any:
    import boto3

    if profile:
        return boto3.Session(profile_name=profile, region_name=region)
    return boto3.Session(region_name=region)


def _load_plan_file(plan_path: Path, config: CloudConfig) -> tuple[bytes, dict[str, Any]]:
    if not plan_path.is_file():
        raise CloudInputError("FILE_NOT_FOUND", f"Local plan file not found: {plan_path.name}")
    raw = plan_path.read_bytes()
    info = validate_plan_bytes(raw, config)
    return raw, info


def _build_multipart_form_body(
    fields: dict[str, str],
    file_bytes: bytes,
    *,
    filename: str = "plan.json",
    boundary: str | None = None,
) -> tuple[str, bytes]:
    """Encode S3 presigned POST fields strictly before the file part."""
    sep = boundary or f"----BlastGraphBoundary{secrets.token_hex(16)}"
    chunks: list[bytes] = []
    for k, v in fields.items():
        chunks.append(
            (f'--{sep}\r\nContent-Disposition: form-data; name="{k}"\r\n\r\n{v}\r\n').encode()
        )
    chunks.append(
        (
            f"--{sep}\r\n"
            f'Content-Disposition: form-data; name="file"; filename="{filename}"\r\n'
            f"Content-Type: application/json\r\n\r\n"
        ).encode()
    )
    chunks.append(file_bytes)
    chunks.append(f"\r\n--{sep}--\r\n".encode())
    return f"multipart/form-data; boundary={sep}", b"".join(chunks)


def _post_presigned_s3_form(url: str, fields: dict[str, str], file_bytes: bytes) -> str | None:
    """POST multipart/form-data strictly over HTTPS TLS to an AWS S3 regional URL."""
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    if parsed.scheme != "https" or not host.endswith(".amazonaws.com"):
        raise CloudInputError(
            "INVALID_UPLOAD_URL",
            "Authorizer returned a non-HTTPS or non-AWS upload URL.",
        )

    import urllib.error
    import urllib.request

    content_type, body = _build_multipart_form_body(fields, file_bytes)
    req = urllib.request.Request(
        url=url,
        data=body,
        method="POST",
        headers={
            "Content-Type": content_type,
            "Content-Length": str(len(body)),
        },
    )
    ctx = ssl.create_default_context()
    try:
        with urllib.request.urlopen(req, timeout=30, context=ctx) as resp:  # noqa: S310
            if not (200 <= resp.status < 300):
                raise CloudInputError(
                    "UPLOAD_FAILED", f"S3 POST rejected upload with HTTP {resp.status}."
                )
            return resp.headers.get("x-amz-version-id")
    except urllib.error.HTTPError as exc:
        raise CloudInputError(
            "UPLOAD_FAILED", f"S3 presigned POST failed with HTTP {exc.code}."
        ) from exc
    except urllib.error.URLError as exc:
        raise CloudInputError("UPLOAD_FAILED", "S3 presigned POST TLS network failure.") from exc


def main(
    argv: Sequence[str] | None = None,
    *,
    session_factory: Any = None,
    post_uploader: Callable[[str, dict[str, str], bytes], str | None] | None = None,
) -> int:
    parser = argparse.ArgumentParser(
        prog="blastgraph-cloud",
        description="NAENSTUDIOS BlastGraph Cloud authenticated CLI (uses local AWS profile/SSO session).",
    )
    parser.add_argument(
        "--mode",
        default=None,
        choices=[OperatingMode.OFFLINE.value, OperatingMode.AWS_CONNECTED.value],
        help="Explicit operating mode (OFFLINE or AWS_CONNECTED; no automatic fallback).",
    )
    parser.add_argument(
        "--profile", default=None, help="Optional AWS CLI profile name (short-lived SSO/STS)."
    )
    parser.add_argument(
        "--region", default="ap-south-1", help="Target AWS Region (default: ap-south-1)."
    )

    sub = parser.add_subparsers(dest="command", required=True)

    p_val = sub.add_parser("validate", help="Run local preflight using pinned blastgraph-core.")
    p_val.add_argument("plan_file", type=Path)

    p_loc = sub.add_parser(
        "analyze",
        help="Mode 1 Offline: Analyze plan locally, persist to SQLite, and export JSON/HTML.",
    )
    p_loc.add_argument("plan_file", type=Path)
    p_loc.add_argument("--telemetry", type=Path, default=None)
    p_loc.add_argument("--data-dir", type=Path, default=Path(".blastgraph-cloud"))
    p_loc.add_argument("--out", type=Path, default=None)
    p_loc.add_argument("--operator", type=str, default="local-operator")

    p_hist = sub.add_parser("history", help="Mode 1 Offline: List persisted SQLite analysis jobs.")
    p_hist.add_argument("--data-dir", type=Path, default=Path(".blastgraph-cloud"))
    p_hist.add_argument("--limit", type=int, default=20)
    p_hist.add_argument("--state", type=str, default="ALL")

    p_lst = sub.add_parser("local-status", help="Mode 1 Offline: Inspect a persisted local job.")
    p_lst.add_argument("upload_id", type=str)
    p_lst.add_argument("--data-dir", type=Path, default=Path(".blastgraph-cloud"))

    p_lex = sub.add_parser(
        "local-export", help="Mode 1 Offline: Export report JSON or HTML locally."
    )
    p_lex.add_argument("upload_id", type=str)
    p_lex.add_argument("--format", choices=["json", "manifest", "summary", "html"], default="json")
    p_lex.add_argument("--out", type=Path, required=True)
    p_lex.add_argument("--data-dir", type=Path, default=Path(".blastgraph-cloud"))

    p_cln = sub.add_parser(
        "cleanup", help="Mode 1 Offline: Purge expired jobs and local artifacts."
    )
    p_cln.add_argument("--data-dir", type=Path, default=Path(".blastgraph-cloud"))

    p_op = sub.add_parser(
        "create-operator", help="Mode 1 Offline: Provision a local RBAC operator."
    )
    p_op.add_argument("operator_id", type=str)
    p_op.add_argument("--role", choices=["ADMIN", "ANALYST", "AUDITOR"], default="ANALYST")
    p_op.add_argument("--password-env", required=True, help="Env var holding operator password.")
    p_op.add_argument("--data-dir", type=Path, default=Path(".blastgraph-cloud"))

    p_srv = sub.add_parser("serve", help="Mode 1 Offline: Start local 127.0.0.1 HTTP server & UI.")
    p_srv.add_argument("--host", default="127.0.0.1")
    p_srv.add_argument("--port", type=int, default=8765)
    p_srv.add_argument("--data-dir", type=Path, default=Path(".blastgraph-cloud"))
    p_srv.add_argument("--web-dist", type=Path, default=None)
    p_srv.add_argument("--require-auth", action="store_true")

    p_up = sub.add_parser(
        "upload",
        help="Validate locally, request 5-min presigned POST via IAM Lambda, and upload to S3.",
    )
    p_up.add_argument("plan_file", type=Path)
    p_up.add_argument(
        "--authorizer",
        required=True,
        help="BlastGraph Cloud UploadAuthorizer Lambda function name or ARN.",
    )
    p_up.add_argument(
        "--confirm-reviewed",
        action="store_true",
        help="Confirm plan was reviewed manually because automated secret detection is non-exhaustive.",
    )

    p_st = sub.add_parser("status", help="Query upload processing state from DynamoDB.")
    p_st.add_argument("upload_id", type=str)
    p_st.add_argument("--table", required=True, help="BlastGraph Cloud DynamoDB table name.")

    p_rep = sub.add_parser("report", help="Print redacted report summary for a completed upload.")
    p_rep.add_argument("upload_id", type=str)
    p_rep.add_argument("--bucket", required=True, help="Private BlastGraph Cloud S3 bucket name.")

    p_dl = sub.add_parser("download", help="Download report.json and manifest.json locally.")
    p_dl.add_argument("upload_id", type=str)
    p_dl.add_argument("--bucket", required=True, help="Private BlastGraph Cloud S3 bucket name.")
    p_dl.add_argument(
        "--out", type=Path, required=True, help="Local directory for downloaded report artifacts."
    )

    args = parser.parse_args(list(argv) if argv is not None else None)
    default_mode = (
        OperatingMode.OFFLINE
        if args.command not in _AWS_ONLY_COMMANDS
        else OperatingMode.AWS_CONNECTED
    )
    try:
        mode = parse_operating_mode(
            args.mode or os.environ.get("BLASTGRAPH_CLOUD_MODE"),
            default=default_mode,
        )
    except ValueError as exc:
        print(f"VALIDATION_ERROR: {exc}", file=sys.stderr)
        return EXIT_VALIDATION_ERROR

    if args.command in _AWS_ONLY_COMMANDS and mode != OperatingMode.AWS_CONNECTED:
        print(
            f"MODE_MISMATCH: Command '{args.command}' requires AWS_CONNECTED mode; "
            "offline mode never invokes AWS APIs or resolves credentials.",
            file=sys.stderr,
        )
        return EXIT_VALIDATION_ERROR

    if args.command in _OFFLINE_ONLY_COMMANDS and mode != OperatingMode.OFFLINE:
        print(
            f"MODE_MISMATCH: '{args.command}' runs strictly in OFFLINE mode with local persistence.",
            file=sys.stderr,
        )
        return EXIT_VALIDATION_ERROR

    cfg = CloudConfig(
        bucket_name=getattr(args, "bucket", ""),
        table_name=getattr(args, "table", ""),
        topic_arn="",
        region=args.region,
        mode=mode,
        local_data_dir=str(getattr(args, "data_dir", ".blastgraph-cloud")),
    )

    try:
        if args.command == "validate":
            _raw, info = _load_plan_file(args.plan_file, cfg)
            print(json.dumps({**info, "mode": cfg.mode.value}, indent=2))
            return EXIT_OK

        if args.command == "analyze":
            from blastgraph_cloud.processing.local_runner import LocalOfflineRunner

            if not args.plan_file.is_file():
                raise CloudInputError(
                    "FILE_NOT_FOUND", f"Local plan file not found: {args.plan_file.name}"
                )
            raw_plan = args.plan_file.read_bytes()
            tel_bytes: bytes | None = None
            if args.telemetry is not None:
                if not args.telemetry.is_file():
                    raise CloudInputError("FILE_NOT_FOUND", "Telemetry file not found.")
                tel_bytes = args.telemetry.read_bytes()
            runner = LocalOfflineRunner(cfg, data_dir=args.data_dir)
            res = runner.submit_and_run_job(
                raw_plan,
                filename=args.plan_file.name,
                operator_id=args.operator,
                telemetry_bytes=tel_bytes,
            )
            if res["status"] != "COMPLETED":
                print(json.dumps(res, indent=2))
                return (
                    EXIT_QUOTA_OR_REJECTED
                    if res.get("error_code") == "MONTHLY_QUOTA_EXCEEDED"
                    else EXIT_VALIDATION_ERROR
                )
            if args.out is not None:
                args.out.mkdir(parents=True, exist_ok=True)
                uid = res["upload_id"]
                for fname in ("report.json", "manifest.json", "report-summary.json", "report.html"):
                    data = runner.store.read_report_artifact(uid, fname)
                    if data is not None:
                        (args.out / fname).write_bytes(data)
            print(
                json.dumps(
                    {
                        "status": res["status"],
                        "mode": res["mode"],
                        "upload_id": res["upload_id"],
                        "report_prefix": res["report_prefix"],
                        "summary": res["bundle"]["summary"],
                    },
                    indent=2,
                )
            )
            return EXIT_OK

        if args.command == "history":
            from blastgraph_cloud.processing.local_runner import LocalOfflineRunner

            runner = LocalOfflineRunner(cfg, data_dir=args.data_dir)
            jobs = runner.repo.list_jobs(limit=args.limit, state_filter=args.state)
            print(json.dumps({"mode": cfg.mode.value, "jobs": jobs}, indent=2))
            return EXIT_OK

        if args.command == "local-status":
            from blastgraph_cloud.processing.local_runner import LocalOfflineRunner

            uuid.UUID(args.upload_id, version=4)
            runner = LocalOfflineRunner(cfg, data_dir=args.data_dir)
            job = runner.repo.get_upload_status(args.upload_id)
            if not job:
                print(json.dumps({"upload_id": args.upload_id, "state": "NOT_FOUND"}, indent=2))
                return EXIT_QUOTA_OR_REJECTED
            print(json.dumps(job, indent=2))
            return EXIT_OK

        if args.command == "local-export":
            from blastgraph_cloud.processing.local_runner import LocalOfflineRunner

            uuid.UUID(args.upload_id, version=4)
            runner = LocalOfflineRunner(cfg, data_dir=args.data_dir)
            fname_map = {
                "json": "report.json",
                "manifest": "manifest.json",
                "summary": "report-summary.json",
                "html": "report.html",
            }
            data = runner.store.read_report_artifact(args.upload_id, fname_map[args.format])
            if data is None:
                print(json.dumps({"error": "ARTIFACT_NOT_FOUND"}, indent=2), file=sys.stderr)
                return EXIT_VALIDATION_ERROR
            args.out.parent.mkdir(parents=True, exist_ok=True)
            args.out.write_bytes(data)
            print(json.dumps({"exported": str(args.out), "format": args.format}, indent=2))
            return EXIT_OK

        if args.command == "cleanup":
            from blastgraph_cloud.processing.local_runner import LocalOfflineRunner

            runner = LocalOfflineRunner(cfg, data_dir=args.data_dir)
            print(json.dumps(runner.cleanup_expired_jobs(operator_id="cli-cleanup"), indent=2))
            return EXIT_OK

        if args.command == "create-operator":
            from blastgraph_cloud.adapters.local_auth import LocalAuthManager
            from blastgraph_cloud.processing.local_runner import LocalOfflineRunner

            pw = os.environ.get(args.password_env, "")
            if not pw:
                raise CloudInputError(
                    "MISSING_PASSWORD_ENV",
                    f"Environment variable '{args.password_env}' is empty or unset.",
                )
            runner = LocalOfflineRunner(cfg, data_dir=args.data_dir)
            auth = LocalAuthManager(runner.repo)
            auth.create_operator(args.operator_id, pw, role=args.role)
            print(json.dumps({"created": args.operator_id, "role": args.role}, indent=2))
            return EXIT_OK

        if args.command == "serve":
            from blastgraph_cloud.web_server import run_offline_server

            run_offline_server(
                cfg,
                host=args.host,
                port=args.port,
                data_dir=args.data_dir,
                require_auth=args.require_auth,
                static_dir=args.web_dist,
            )
            return EXIT_OK

        if args.command == "upload":
            raw, info = _load_plan_file(args.plan_file, cfg)
            if not args.confirm_reviewed:
                print(
                    "REVIEW_REQUIRED: "
                    + info["secret_detection_notice"]
                    + " Re-run with --confirm-reviewed.",
                    file=sys.stderr,
                )
                return EXIT_VALIDATION_ERROR

            sha256_b64 = base64.b64encode(hashlib.sha256(raw).digest()).decode("ascii")
            sess = (session_factory or _make_session)(args.profile, args.region)
            lmb = sess.client("lambda", region_name=args.region)
            invoke_resp = lmb.invoke(
                FunctionName=args.authorizer,
                InvocationType="RequestResponse",
                Payload=json.dumps(
                    {
                        "filename": "plan.json",
                        "content_length": len(raw),
                        "sha256_base64": sha256_b64,
                    }
                ).encode("utf-8"),
            )
            if invoke_resp.get("FunctionError"):
                print("AWS_OR_AUTH_ERROR: UploadAuthorizer invocation failed.", file=sys.stderr)
                return EXIT_AWS_OR_AUTH_ERROR

            auth_raw = invoke_resp["Payload"].read()
            auth_payload = json.loads(auth_raw.decode("utf-8"))
            if not auth_payload.get("authorized"):
                err_code = str(auth_payload.get("error_code", "AUTHORIZE_REJECTED"))
                safe_msg = str(auth_payload.get("safe_message", "Upload authorization declined."))
                print(f"{err_code}: {safe_msg}", file=sys.stderr)
                return (
                    EXIT_QUOTA_OR_REJECTED
                    if err_code == "MONTHLY_QUOTA_EXCEEDED"
                    else EXIT_VALIDATION_ERROR
                )

            upload_id = str(auth_payload["upload_id"])
            key = str(auth_payload["s3_key"])
            validate_upload_object_key(key)
            presigned = auth_payload["presigned_post"]
            uploader = post_uploader or _post_presigned_s3_form
            version_id = uploader(
                str(presigned["url"]),
                {str(k): str(v) for k, v in presigned["fields"].items()},
                raw,
            )
            print(
                json.dumps(
                    {
                        "status": "UPLOADED",
                        "upload_id": upload_id,
                        "bucket": auth_payload.get("bucket"),
                        "s3_key": key,
                        "version_id": version_id,
                        "input_sha256": info["input_sha256"],
                        "sha256_base64": sha256_b64,
                        "expires_in_seconds": auth_payload.get("expires_in_seconds", 300),
                        "redacted_preview_count": info["redacted_count"],
                        "unknown_preview_count": info["unknown_count"],
                        "next_steps": [
                            f"Check processing state: blastgraph-cloud status {upload_id} --table <StateTable>",
                            f"Download evidence bundle: blastgraph-cloud download {upload_id} --bucket {auth_payload.get('bucket')} --out ./out",
                        ],
                    },
                    indent=2,
                )
            )
            return EXIT_OK

        if args.command == "status":
            from blastgraph_cloud.adapters.dynamodb_repository import DynamoDbStateRepository

            uuid.UUID(args.upload_id, version=4)
            sess = (session_factory or _make_session)(args.profile, args.region)
            ddb = sess.resource("dynamodb", region_name=args.region)
            repo = DynamoDbStateRepository(ddb, args.table)
            item = repo.get_upload_status(args.upload_id)
            if not item:
                print(json.dumps({"upload_id": args.upload_id, "state": "NOT_FOUND"}, indent=2))
                return EXIT_QUOTA_OR_REJECTED
            print(json.dumps(item, indent=2, default=str))
            if item.get("state") in {"REJECTED", "FAILED_PERMANENT"}:
                return EXIT_QUOTA_OR_REJECTED
            return EXIT_OK

        if args.command == "report":
            uuid.UUID(args.upload_id, version=4)
            sess = (session_factory or _make_session)(args.profile, args.region)
            s3 = sess.client("s3", region_name=args.region)
            obj = s3.get_object(
                Bucket=args.bucket, Key=f"reports/{args.upload_id}/report-summary.json"
            )
            summary_bytes = obj["Body"].read()
            print(summary_bytes.decode("utf-8"))
            return EXIT_OK

        if args.command == "download":
            uuid.UUID(args.upload_id, version=4)
            sess = (session_factory or _make_session)(args.profile, args.region)
            s3 = sess.client("s3", region_name=args.region)
            out_dir: Path = args.out
            out_dir.mkdir(parents=True, exist_ok=True)
            downloaded: list[str] = []
            for fname in ("report.json", "manifest.json", "report-summary.json"):
                obj = s3.get_object(Bucket=args.bucket, Key=f"reports/{args.upload_id}/{fname}")
                (out_dir / fname).write_bytes(obj["Body"].read())
                downloaded.append(str(out_dir / fname))
            print(
                json.dumps(
                    {
                        "status": "DOWNLOADED",
                        "upload_id": args.upload_id,
                        "out_dir": str(out_dir),
                        "downloaded_files": downloaded,
                    },
                    indent=2,
                )
            )
            return EXIT_OK

    except (CloudInputError, ValueError) as exc:
        print(f"VALIDATION_ERROR: {exc}", file=sys.stderr)
        return EXIT_VALIDATION_ERROR
    except Exception as exc:
        if _is_aws_sdk_error(exc):
            print(f"AWS_OR_AUTH_ERROR: {type(exc).__name__}", file=sys.stderr)
            return EXIT_AWS_OR_AUTH_ERROR
        raise

    return EXIT_OK


if __name__ == "__main__":
    raise SystemExit(main())
