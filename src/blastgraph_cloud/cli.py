"""Authenticated CLI for BlastGraph Cloud (validate, upload, status, report, download)."""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import secrets
import ssl
import sys
import urllib.error
import urllib.request
import uuid
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import boto3
from botocore.exceptions import BotoCoreError, ClientError, NoCredentialsError

from blastgraph_cloud.adapters.dynamodb_repository import DynamoDbStateRepository
from blastgraph_cloud.config import CloudConfig
from blastgraph_cloud.security.input_validation import CloudInputError, validate_plan_bytes
from blastgraph_cloud.security.object_key_validation import validate_upload_object_key

EXIT_OK = 0
EXIT_VALIDATION_ERROR = 2
EXIT_QUOTA_OR_REJECTED = 3
EXIT_AWS_OR_AUTH_ERROR = 4


def _make_session(profile: str | None, region: str) -> boto3.Session:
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
        "--profile", default=None, help="Optional AWS CLI profile name (short-lived SSO/STS)."
    )
    parser.add_argument(
        "--region", default="ap-south-1", help="Target AWS Region (default: ap-south-1)."
    )

    sub = parser.add_subparsers(dest="command", required=True)

    p_val = sub.add_parser("validate", help="Run local preflight using pinned blastgraph-core.")
    p_val.add_argument("plan_file", type=Path)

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
    cfg = CloudConfig(
        bucket_name=getattr(args, "bucket", ""),
        table_name=getattr(args, "table", ""),
        topic_arn="",
        region=args.region,
    )

    try:
        if args.command == "validate":
            _raw, info = _load_plan_file(args.plan_file, cfg)
            print(json.dumps(info, indent=2))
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
    except (NoCredentialsError, ClientError, BotoCoreError) as exc:
        print(f"AWS_OR_AUTH_ERROR: {type(exc).__name__}", file=sys.stderr)
        return EXIT_AWS_OR_AUTH_ERROR

    return EXIT_OK


if __name__ == "__main__":
    raise SystemExit(main())
