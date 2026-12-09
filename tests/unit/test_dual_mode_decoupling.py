"""Dual-mode architecture and strict offline AWS-SDK isolation tests (Phase 1 / BG-M6-01)."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest

from blastgraph_cloud.adapters import (
    DynamoDbStateRepository,
    S3PlanReader,
    S3ReportStore,
    SnsAlertNotifier,
)
from blastgraph_cloud.config import (
    CloudConfig,
    OperatingMode,
    load_config_from_env,
    parse_operating_mode,
)
from blastgraph_cloud.handlers.analyze_upload import lambda_handler as analyze_lambda_handler
from blastgraph_cloud.handlers.authorize_upload import lambda_handler as authorize_lambda_handler
from blastgraph_cloud.processing.ports import (
    AlertNotifierPort,
    AuthenticatedOperator,
    AuthSessionPort,
    PlanReaderPort,
    ReportStorePort,
    StateRepository,
)


def test_operating_mode_parsing_and_env_defaults(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("BLASTGRAPH_CLOUD_MODE", raising=False)
    monkeypatch.delenv("BLASTGRAPH_CLOUD_LOCAL_DIR", raising=False)

    assert parse_operating_mode(None) == OperatingMode.OFFLINE
    assert parse_operating_mode("offline") == OperatingMode.OFFLINE
    assert parse_operating_mode("AWS_CONNECTED") == OperatingMode.AWS_CONNECTED
    with pytest.raises(ValueError, match="Unsupported operating mode"):
        parse_operating_mode("AUTO")

    cfg_default = load_config_from_env()
    assert cfg_default.mode == OperatingMode.OFFLINE
    assert cfg_default.local_data_dir == ".blastgraph-cloud"

    monkeypatch.setenv("BLASTGRAPH_CLOUD_MODE", "AWS_CONNECTED")
    monkeypatch.setenv("BLASTGRAPH_CLOUD_LOCAL_DIR", "D:/tmp/bg-data")
    cfg_aws = load_config_from_env()
    assert cfg_aws.mode == OperatingMode.AWS_CONNECTED
    assert cfg_aws.local_data_dir == "D:/tmp/bg-data"


def test_ports_match_aws_adapters_and_pure_doubles() -> None:
    class _DummyClient:
        def Table(self, _name: str) -> object:  # noqa: N802
            return object()

    assert isinstance(S3PlanReader(_DummyClient()), PlanReaderPort)
    assert isinstance(S3ReportStore(_DummyClient()), ReportStorePort)
    assert isinstance(
        SnsAlertNotifier(_DummyClient(), "arn:aws:sns:ap-south-1:0:t"), AlertNotifierPort
    )
    assert isinstance(DynamoDbStateRepository(_DummyClient(), "tbl"), StateRepository)

    class _LocalAuth:
        def authenticate(self, identifier: str, credential: str) -> AuthenticatedOperator | None:
            return AuthenticatedOperator(
                operator_id=identifier,
                role="ADMIN",
                auth_method="local_password",
                mode=OperatingMode.OFFLINE.value,
            )

        def validate_session(self, token: str) -> AuthenticatedOperator | None:
            return None

        def authorize_action(self, operator: AuthenticatedOperator | None, action: str) -> bool:
            return operator is not None and operator.role == "ADMIN"

    assert isinstance(_LocalAuth(), AuthSessionPort)


def test_lambda_handlers_refuse_explicit_offline_mode(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("BLASTGRAPH_CLOUD_MODE", "OFFLINE")
    with pytest.raises(RuntimeError, match="OperatingMode.AWS_CONNECTED"):
        analyze_lambda_handler({"Records": []}, None)
    with pytest.raises(RuntimeError, match="OperatingMode.AWS_CONNECTED"):
        authorize_lambda_handler({}, None)


def test_offline_mode_succeeds_with_boto3_and_botocore_completely_blocked() -> None:
    """Prove in a fresh interpreter with AWS SDK blocked that offline mode never imports boto3/botocore."""
    repo_root = Path(__file__).resolve().parents[2]
    fixture = repo_root / "tests" / "fixtures" / "scenario_1_bastion_to_rds.json"
    src_dir = repo_root / "src"

    probe_script = r"""
import importlib.abc
import json
import os
import sys
from pathlib import Path

class _BlockAwsSdkFinder(importlib.abc.MetaPathFinder):
    def find_spec(self, fullname, path=None, target=None):
        root = fullname.split(".")[0]
        if root in {"boto3", "botocore"}:
            raise AssertionError(f"FORBIDDEN_AWS_SDK_IMPORT:{fullname}")
        return None

sys.meta_path.insert(0, _BlockAwsSdkFinder())
sys.modules["boto3"] = None
sys.modules["botocore"] = None

import blastgraph_cloud
import blastgraph_cloud.adapters
import blastgraph_cloud.cli as cli
import blastgraph_cloud.config as cfg_mod
import blastgraph_cloud.handlers.analyze_upload as analyze_mod
import blastgraph_cloud.handlers.authorize_upload as auth_mod
import blastgraph_cloud.processing
import blastgraph_cloud.processing.ports
import blastgraph_cloud.security

fixture_path = Path(sys.argv[1])
raw = fixture_path.read_bytes()

# 1. CLI validate works strictly offline with mode=OFFLINE
rc = cli.main(["--mode", "OFFLINE", "validate", str(fixture_path)])
assert rc == cli.EXIT_OK, f"Expected 0 from offline validate, got {rc}"

# 2. Explicit OFFLINE mode strictly rejects AWS-connected commands without importing boto3/botocore
for aws_cmd in (
    ["--mode", "OFFLINE", "upload", str(fixture_path), "--authorizer", "auth-fn", "--confirm-reviewed"],
    ["--mode", "OFFLINE", "status", "11111111-1111-4111-8111-111111111111", "--table", "tbl"],
    ["--mode", "OFFLINE", "report", "11111111-1111-4111-8111-111111111111", "--bucket", "bkt"],
    ["--mode", "OFFLINE", "download", "11111111-1111-4111-8111-111111111111", "--bucket", "bkt", "--out", "."],
):
    rc_rej = cli.main(aws_cmd)
    assert rc_rej == cli.EXIT_VALIDATION_ERROR, f"Expected EXIT_VALIDATION_ERROR for {aws_cmd}, got {rc_rej}"

# 3. Validate rejects explicit AWS_CONNECTED mode mismatch cleanly
rc_val_mismatch = cli.main(["--mode", "AWS_CONNECTED", "validate", str(fixture_path)])
assert rc_val_mismatch == cli.EXIT_VALIDATION_ERROR

# 4. Pure-Python in-memory processing via ports runs cleanly without AWS SDK
cfg = cfg_mod.CloudConfig(
    bucket_name="local-root",
    table_name="local-sqlite",
    topic_arn="",
    mode=cfg_mod.OperatingMode.OFFLINE,
)
bundle = blastgraph_cloud.processing.analyze_with_pinned_core(raw, cfg)
assert bundle["summary"]["confirmed_path_count"] >= 1
assert "SYNTHETIC_DEMO_PASSWORD_DO_NOT_LEAK" not in json.dumps(bundle)

class _MemReader:
    def read_plan_bytes(self, bucket, key, version_id, max_bytes):
        return raw

class _MemStore:
    def __init__(self):
        self.saved = {}
    def write_bundle(self, bucket, upload_id, bundle):
        self.saved[upload_id] = bundle
        return f"local/{upload_id}"

class _MemRepo:
    def __init__(self):
        self.completed = False
    def acquire_lease(self, *a, **kw):
        return blastgraph_cloud.processing.LeaseAcquireOutcome.ACQUIRED
    def reserve_upload_job(self, *a, **kw):
        return True
    def consume_monthly_quota(self, *a, **kw):
        return True
    def consume_version_quota(self, *a, **kw):
        from blastgraph_cloud.processing.state_machine import QuotaConsumeOutcome
        return QuotaConsumeOutcome.DIRECT_CHARGED
    def mark_completed(self, *a, **kw):
        self.completed = True
    def mark_rejected(self, *a, **kw):
        raise AssertionError("Should not reject")
    def mark_failed_transient(self, *a, **kw):
        raise AssertionError("Should not fail transient")
    def mark_failed_permanent(self, *a, **kw):
        raise AssertionError("Should not fail permanent")
    def claim_notification_send(self, *a, **kw):
        return False
    def get_upload_status(self, upload_id):
        return None

class _NullNotifier:
    def publish_if_confirmed_high(self, *a, **kw):
        return False

repo = _MemRepo()
store = _MemStore()
res = analyze_mod.process_s3_record(
    {
        "eventTime": "2026-12-08T10:00:00Z",
        "s3": {
            "bucket": {"name": "local-root"},
            "object": {"key": "uploads/22222222-2222-4222-8222-222222222222/plan.json", "versionId": "v1"},
        },
    },
    config=cfg,
    s3_reader=_MemReader(),
    report_store=store,
    repo=repo,
    notifier=_NullNotifier(),
    now_epoch=1765188000,
)
assert res["status"] == "COMPLETED"
assert repo.completed is True
assert "22222222-2222-4222-8222-222222222222" in store.saved
assert "boto3" not in {k for k, v in sys.modules.items() if v is not None}
assert "botocore" not in {k for k, v in sys.modules.items() if v is not None}
print("OFFLINE_ISOLATION_VERIFIED")
"""

    env = dict(os.environ)
    env["PYTHONPATH"] = str(src_dir)
    proc = subprocess.run(
        [sys.executable, "-c", probe_script, str(fixture)],
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )
    assert proc.returncode == 0, (
        f"Subprocess failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
    )
    assert "OFFLINE_ISOLATION_VERIFIED" in proc.stdout
    assert "MODE_MISMATCH" in proc.stderr
    assert CloudConfig(bucket_name="b", table_name="t", topic_arn="a").mode == OperatingMode.OFFLINE
