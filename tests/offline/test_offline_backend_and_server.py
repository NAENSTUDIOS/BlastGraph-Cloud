"""Comprehensive verification suite for BlastGraph Cloud Mode 1 Offline backend."""

from __future__ import annotations

import base64
import json
import os
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
import uuid
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

import pytest

from blastgraph_cloud.adapters.local_auth import LocalAuthManager
from blastgraph_cloud.adapters.local_storage import LocalFilesystemArtifactStore
from blastgraph_cloud.adapters.sqlite_repository import SqliteStateRepository
from blastgraph_cloud.cli import (
    EXIT_OK,
    EXIT_QUOTA_OR_REJECTED,
    EXIT_VALIDATION_ERROR,
)
from blastgraph_cloud.cli import (
    main as cli_main,
)
from blastgraph_cloud.config import CloudConfig, OperatingMode
from blastgraph_cloud.processing.local_runner import LocalOfflineRunner
from blastgraph_cloud.processing.state_machine import LeaseAcquireOutcome, ProcessingState
from blastgraph_cloud.reporting.html_exporter import build_cloud_html_report
from blastgraph_cloud.web_server import create_offline_http_server

_REPO_ROOT = Path(__file__).resolve().parents[2]
_FIXTURE_1 = _REPO_ROOT / "tests" / "fixtures" / "scenario_1_bastion_to_rds.json"


def _make_offline_config(
    tmp_path: Path, *, quota_limit: int = 50, retention_days: int = 30
) -> CloudConfig:
    return CloudConfig(
        bucket_name="",
        table_name="",
        topic_arn="",
        region="ap-south-1",
        mode=OperatingMode.OFFLINE,
        local_data_dir=str(tmp_path),
        monthly_quota_limit=quota_limit,
        retention_days=retention_days,
    )


def _http_json(
    base_url: str,
    path: str,
    *,
    method: str = "GET",
    payload: dict[str, Any] | None = None,
    token: str | None = None,
) -> tuple[int, Any, Any]:
    headers: dict[str, str] = {}
    data: bytes | None = None
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        headers["Content-Type"] = "application/json"
        headers["Content-Length"] = str(len(data))
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(f"{base_url}{path}", data=data, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            raw = resp.read()
            ctype = resp.headers.get("Content-Type", "")
            parsed = json.loads(raw.decode("utf-8")) if "application/json" in ctype else raw
            return int(resp.status), parsed, resp.headers
    except urllib.error.HTTPError as exc:
        raw = exc.read()
        parsed = json.loads(raw.decode("utf-8")) if raw else {}
        return int(exc.code), parsed, exc.headers


def test_sqlite_persistence_restart_corruption_recovery_and_concurrency(tmp_path: Path) -> None:
    db_path = tmp_path / "state" / "blastgraph_cloud.db"
    repo = SqliteStateRepository(db_path)
    assert repo.recovered_from_corruption is False

    # Concurrent multi-threaded job creation
    def _create(idx: int) -> None:
        uid = str(uuid.uuid4())
        repo.create_or_update_job(
            upload_id=uid,
            filename=f"plan-{idx}.json",
            mode="OFFLINE",
            operator_id="analyst-1",
            state=ProcessingState.PROCESSING.value,
            now_epoch=1_700_000_000 + idx,
            ttl_epoch=1_800_000_000,
            input_sha256=f"{idx:064x}",
        )
        repo.mark_completed(
            idempotency_key=f"ik-{idx}",
            upload_id=uid,
            report_prefix=f"reports/{uid}",
            summary={
                "total_findings": 2,
                "confirmed_path_count": 1,
                "potential_path_count": 0,
                "indeterminate_path_count": 0,
                "severity_counts": {"CRITICAL": 1, "HIGH": 1, "MEDIUM": 0, "LOW": 0, "INFO": 0},
            },
            notification_needed=False,
            event_time_ms=(1_700_000_000 + idx) * 1000,
            ttl_epoch=1_800_000_000,
        )

    with ThreadPoolExecutor(max_workers=6) as pool:
        list(pool.map(_create, range(12)))

    jobs = repo.list_jobs(limit=50)
    assert len(jobs) == 12
    filtered = repo.list_jobs(query="plan-11.json")
    assert len(filtered) == 1
    assert filtered[0]["filename"] == "plan-11.json"

    # Restart simulation: open a fresh repository instance on the same file
    repo_reopened = SqliteStateRepository(db_path)
    assert len(repo_reopened.list_jobs(limit=50)) == 12
    metrics = repo_reopened.get_dashboard_metrics("2026-12", 100)
    assert metrics["total_jobs"] == 12
    assert metrics["completed_jobs"] == 12
    assert metrics["confirmed_attack_paths"] == 12

    # Stale interrupted PROCESSING job recovery
    stale_uid = str(uuid.uuid4())
    repo_reopened.create_or_update_job(
        upload_id=stale_uid,
        filename="interrupted.json",
        mode="OFFLINE",
        operator_id="analyst-1",
        state=ProcessingState.PROCESSING.value,
        now_epoch=1_000,
        ttl_epoch=1_800_000_000,
    )
    lease = repo_reopened.acquire_lease(
        idempotency_key="stale-key",
        upload_id=stale_uid,
        s3_key=f"uploads/{stale_uid}/plan.json",
        version_id="v1",
        now_epoch=1_000,
        lease_seconds=30,
        ttl_epoch=1_800_000_000,
    )
    assert lease == LeaseAcquireOutcome.ACQUIRED
    recovered = repo_reopened.recover_stale_jobs(now_epoch=2_000)
    assert stale_uid in recovered
    stale_row = repo_reopened.get_upload_status(stale_uid)
    assert stale_row is not None
    assert stale_row["state"] == ProcessingState.FAILED_TRANSIENT.value
    assert stale_row["error_code"] == "INTERRUPTED_LEASE_RECOVERED"

    # Purge expired job
    exp_uid = str(uuid.uuid4())
    repo_reopened.create_or_update_job(
        upload_id=exp_uid,
        filename="expired.json",
        mode="OFFLINE",
        operator_id="analyst-1",
        state=ProcessingState.COMPLETED.value,
        now_epoch=1_000,
        ttl_epoch=1_500,
    )
    purged = repo_reopened.purge_expired(now_epoch=2_000)
    assert exp_uid in purged
    assert repo_reopened.get_upload_status(exp_uid) is None

    # Corrupt SQLite file recovery
    corrupt_db = tmp_path / "corrupt_state" / "blastgraph_cloud.db"
    corrupt_db.parent.mkdir(parents=True, exist_ok=True)
    corrupt_db.write_bytes(b"NOT_A_VALID_SQLITE_DATABASE_HEADER_000000")
    recovered_repo = SqliteStateRepository(corrupt_db)
    assert recovered_repo.recovered_from_corruption is True
    assert recovered_repo.corruption_backup_path is not None
    assert Path(recovered_repo.corruption_backup_path).is_file()
    audit = recovered_repo.list_audit_events(limit=10)
    assert any(ev["action"] == "DB_CORRUPTION_RECOVERY" for ev in audit)


def test_local_auth_pbkdf2_lockout_sessions_and_rbac(tmp_path: Path) -> None:
    repo = SqliteStateRepository(tmp_path / "auth.db")
    auth = LocalAuthManager(
        repo, max_failed_attempts=5, lockout_seconds=300, session_ttl_seconds=60
    )
    auth.create_operator("alice-admin", "StrongPass!123", role="ADMIN")
    auth.create_operator("bob-analyst", "StrongPass!456", role="ANALYST")
    auth.create_operator("carol-auditor", "StrongPass!789", role="AUDITOR")

    with pytest.raises(ValueError, match="Unsupported role"):
        auth.create_operator("bad", "StrongPass!000", role="SUPERUSER")
    with pytest.raises(ValueError, match="at least 8"):
        auth.create_operator("short", "1234", role="ANALYST")

    # 5 failed logins lock account even if 6th uses correct password
    for attempt in range(5):
        assert auth.authenticate("bob-analyst", "WrongPass!", now_epoch=10_000 + attempt) is None
    assert auth.authenticate("bob-analyst", "StrongPass!456", now_epoch=10_010) is None
    # After lockout expires (10_004 + 300 = 10_304), login works again
    op_bob = auth.authenticate("bob-analyst", "StrongPass!456", now_epoch=10_400)
    assert op_bob is not None and op_bob.role == "ANALYST"

    # Session issuance, validation, expiry, and revocation
    tok = auth.issue_session(op_bob, now_epoch=10_400)
    assert auth.validate_session(tok, now_epoch=10_410) is not None
    assert auth.validate_session(tok, now_epoch=10_500) is None
    auth.revoke_session(tok)
    assert auth.validate_session(tok, now_epoch=10_410) is None

    # RBAC matrix
    op_alice = auth.authenticate("alice-admin", "StrongPass!123", now_epoch=10_400)
    op_carol = auth.authenticate("carol-auditor", "StrongPass!789", now_epoch=10_400)
    assert auth.authorize_action(op_alice, "cleanup") is True
    assert auth.authorize_action(op_alice, "manage_users") is True
    assert auth.authorize_action(op_bob, "analyze") is True
    assert auth.authorize_action(op_bob, "simulate") is True
    assert auth.authorize_action(op_bob, "cleanup") is False
    assert auth.authorize_action(op_carol, "view") is True
    assert auth.authorize_action(op_carol, "export") is True
    assert auth.authorize_action(op_carol, "analyze") is False
    assert auth.authorize_action(op_carol, "cleanup") is False
    assert auth.authorize_action(None, "view") is False


def test_local_storage_confinement_xss_and_html_export(tmp_path: Path) -> None:
    store = LocalFilesystemArtifactStore(tmp_path / "artifacts")
    with pytest.raises(ValueError, match="traversal"):
        store.save_upload_inputs("../../evil", b"{}")
    with pytest.raises(ValueError, match="Invalid characters"):
        store.save_upload_inputs("bad\\path", b"{}")

    xss_bundle = {
        "report": {
            "schema_version": "1.0.0",
            "report_sha256": "abc123",
            "metadata": {"scenario_name": '<script>alert("xss")</script>'},
            "resource_summary": {"total_resources": 1, "evaluated_resources": 1},
            "graph": {
                "paths": [
                    {
                        "path_id": "PATH-001",
                        "classification": "CONFIRMED_IN_MODEL",
                        "confidence": "HIGH",
                        "severity": "CRITICAL",
                        "nodes": ["internet", "<img src=x onerror=alert(1)>"],
                        "path_risk_score": 9.8,
                    }
                ]
            },
            "findings": [
                {
                    "finding_id": "F-1",
                    "rule_id": "NET-001",
                    "severity": "CRITICAL",
                    "confidence": "HIGH",
                    "classification": "CONFIRMED_IN_MODEL",
                    "title": '<svg onload="alert(1)">Title',
                    "explanation": "Explains <script>bad</script>",
                    "recommendation": "Restrict ingress",
                    "provenance": {
                        "resource_address": "aws_security_group.pub",
                        "json_pointer": "/resource_changes/0",
                    },
                }
            ],
            "remediation": {"candidates": []},
            "detection_matrix": {"rows": []},
            "engine_statuses": {},
        },
        "manifest": {"runtime_diagnostics": {"engine_timings_ms": {"graph": 1.2}}},
        "summary": {
            "confirmed_path_count": 1,
            "potential_path_count": 0,
            "indeterminate_path_count": 0,
        },
    }
    html_text = build_cloud_html_report(
        xss_bundle,
        upload_id=str(uuid.uuid4()),
        filename='<img onerror="alert(1)">.json',
        mode="OFFLINE",
        operator_id="analyst-1",
    )
    assert "<script>alert" not in html_text
    assert 'onerror="alert(1)"' not in html_text
    assert "&lt;script&gt;" in html_text
    assert "http://" not in html_text and "https://" not in html_text


def test_local_runner_end_to_end_idempotency_quota_telemetry_and_redaction(tmp_path: Path) -> None:
    plan_bytes = _FIXTURE_1.read_bytes()
    cfg = _make_offline_config(tmp_path / "runner_data", quota_limit=2)
    runner = LocalOfflineRunner(cfg)

    uid = str(uuid.uuid4())
    telemetry_bytes = json.dumps(
        {
            "cloudtrail_events": [
                {
                    "eventName": "AuthorizeSecurityGroupIngress",
                    "principalArn": "arn:aws:iam::111122223333:role/admin-role",
                    "sourceIpAddress": "203.0.113.10",
                }
            ]
        }
    ).encode("utf-8")

    res = runner.submit_and_run_job(
        plan_bytes,
        filename="scenario_1_bastion_to_rds.json",
        operator_id="sec-analyst",
        telemetry_bytes=telemetry_bytes,
        upload_id=uid,
    )
    assert res["status"] == "COMPLETED"
    assert res["mode"] == "OFFLINE"
    assert res["job"]["state"] == "COMPLETED"
    assert len(res["job"]["stages"]) >= 5
    assert res["bundle"]["summary"]["confirmed_high_critical_count"] >= 1

    # Persisted bundle + local HTML artifact check + secret redaction check
    loaded = runner.load_persisted_bundle(uid)
    assert loaded is not None
    assert loaded["manifest"]["report_sha256"] == res["bundle"]["manifest"]["report_sha256"]
    html_bytes = runner.store.read_report_artifact(uid, "report.html")
    assert html_bytes is not None
    html_str = html_bytes.decode("utf-8")
    assert "SYNTHETIC_DEMO_PASSWORD_DO_NOT_LEAK" not in html_str
    assert "http://" not in html_str and "https://" not in html_str

    # Re-submitting same upload_id must return SKIPPED_TERMINAL without charging quota a 2nd time
    dup = runner.submit_and_run_job(plan_bytes, filename="dup.json", upload_id=uid)
    assert dup["status"] == "SKIPPED_TERMINAL"

    # Simulate remediation using persisted upload + saved telemetry
    candidates = loaded["report"].get("remediation", {}).get("candidates", [])
    assert len(candidates) >= 1
    sim_bundle = runner.simulate_job_remediation(uid, [candidates[0]["control_id"]])
    assert sim_bundle["report"]["metadata"]["mode"] == "SIMULATED"

    # Bad telemetry JSON rejected cleanly WITHOUT burning quota slot #2
    bad_tel = runner.submit_and_run_job(plan_bytes, telemetry_bytes=b"{not-json")
    assert bad_tel["status"] == "REJECTED"
    assert bad_tel["error_code"] == "INVALID_TELEMETRY_JSON"

    # Quota exhaustion check (quota_limit=2: 2nd valid upload succeeds, 3rd hits MONTHLY_QUOTA_EXCEEDED)
    res2 = runner.submit_and_run_job(
        plan_bytes, filename="slot-2.json", upload_id=str(uuid.uuid4())
    )
    assert res2["status"] == "COMPLETED"
    over_quota = runner.submit_and_run_job(plan_bytes, upload_id=str(uuid.uuid4()))
    assert over_quota["status"] == "REJECTED"
    assert over_quota["error_code"] == "MONTHLY_QUOTA_EXCEEDED"


def test_offline_http_server_loopback_rbac_and_full_api(tmp_path: Path) -> None:
    cfg = _make_offline_config(tmp_path / "http_data", quota_limit=20, retention_days=0)

    # Non-loopback host binding must be strictly refused
    with pytest.raises(ValueError, match="non-loopback"):
        create_offline_http_server(cfg, host="0.0.0.0", port=0)

    httpd, ctx = create_offline_http_server(
        cfg,
        host="127.0.0.1",
        port=0,
        require_auth=True,
    )
    ctx.auth.create_operator("admin1", "AdminPass!123", role="ADMIN")
    ctx.auth.create_operator("analyst1", "AnalystPass!123", role="ANALYST")
    ctx.auth.create_operator("auditor1", "AuditorPass!123", role="AUDITOR")

    port = int(httpd.server_address[1])
    base_url = f"http://127.0.0.1:{port}"
    srv_thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    srv_thread.start()

    try:
        # Health works without credentials and truthfully reports OFFLINE & aws_connected=False
        st, health, _ = _http_json(base_url, "/api/health")
        assert st == 200
        assert health["mode"] == "OFFLINE"
        assert health["aws_connected"] is False

        # Protected endpoints require auth when require_auth=True
        st_unauth, _, _ = _http_json(base_url, "/api/dashboard")
        assert st_unauth == 401

        # Login as AUDITOR -> can view/export, forbidden from analyze & cleanup
        st_aud, aud_login, _ = _http_json(
            base_url,
            "/api/auth/login",
            method="POST",
            payload={"operator_id": "auditor1", "password": "AuditorPass!123"},
        )
        assert st_aud == 200
        aud_tok = aud_login["token"]

        st_aud_post, _, _ = _http_json(
            base_url,
            "/api/jobs",
            method="POST",
            payload={"plan_text": "{}", "filename": "x.json"},
            token=aud_tok,
        )
        assert st_aud_post == 403

        # Login as ANALYST -> can preflight, submit job, simulate, fetch report & export HTML, denied cleanup
        st_an, an_login, _ = _http_json(
            base_url,
            "/api/auth/login",
            method="POST",
            payload={"operator_id": "analyst1", "password": "AnalystPass!123"},
        )
        assert st_an == 200
        an_tok = an_login["token"]

        plan_b64 = base64.b64encode(_FIXTURE_1.read_bytes()).decode("ascii")
        st_pre, pre_res, _ = _http_json(
            base_url,
            "/api/jobs/preflight",
            method="POST",
            payload={"plan_base64": plan_b64},
            token=an_tok,
        )
        assert st_pre == 200
        assert pre_res["preflight"]["resource_changes_count"] > 0

        st_job, job_res, _ = _http_json(
            base_url,
            "/api/jobs",
            method="POST",
            payload={"plan_base64": plan_b64, "filename": "scenario_1_bastion_to_rds.json"},
            token=an_tok,
        )
        assert st_job == 200
        uid = job_res["upload_id"]

        st_dash, dash, _ = _http_json(base_url, "/api/dashboard", token=an_tok)
        assert st_dash == 200
        assert dash["mode"] == "OFFLINE"
        assert dash["aws_connected"] is False
        assert dash["metrics"]["completed_jobs"] >= 1

        st_rep, rep_res, _ = _http_json(base_url, f"/api/jobs/{uid}/report", token=an_tok)
        assert st_rep == 200
        controls = rep_res["bundle"]["report"]["remediation"]["candidates"]
        assert len(controls) >= 1

        st_sim, sim_res, _ = _http_json(
            base_url,
            f"/api/jobs/{uid}/simulate",
            method="POST",
            payload={"selected_control_ids": [controls[0]["control_id"]]},
            token=an_tok,
        )
        assert st_sim == 200
        assert sim_res["bundle"]["report"]["metadata"]["mode"] == "SIMULATED"

        st_html, html_raw, _ = _http_json(
            base_url, f"/api/jobs/{uid}/export?format=html", token=aud_tok
        )
        assert st_html == 200
        assert b"BlastGraph Cloud Report" in html_raw

        # Malformed plan returns clean 422 JSON error without crashing server
        st_bad, bad_res, _ = _http_json(
            base_url,
            "/api/jobs",
            method="POST",
            payload={"plan_text": "{not valid json", "filename": "broken.json"},
            token=an_tok,
        )
        assert st_bad == 422
        assert bad_res["status"] == "REJECTED"

        # Analyst cannot invoke retention cleanup (403); Admin can (200)
        st_cln_an, _, _ = _http_json(
            base_url, "/api/retention/cleanup", method="POST", payload={}, token=an_tok
        )
        assert st_cln_an == 403

        _, adm_login, _ = _http_json(
            base_url,
            "/api/auth/login",
            method="POST",
            payload={"operator_id": "admin1", "password": "AdminPass!123"},
        )
        # retention_days=0 means expires_at == now_epoch; wait 1s or verify cleanup call succeeds
        time.sleep(1.1)
        st_cln_adm, cln_res, _ = _http_json(
            base_url,
            "/api/retention/cleanup",
            method="POST",
            payload={},
            token=adm_login["token"],
        )
        assert st_cln_adm == 200
        assert cln_res["purged_count"] >= 1
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_offline_cli_workflow_and_socket_network_isolation(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    data_dir = tmp_path / "cli_data"
    out_dir = tmp_path / "cli_out"

    rc = cli_main(
        [
            "analyze",
            str(_FIXTURE_1),
            "--data-dir",
            str(data_dir),
            "--out",
            str(out_dir),
            "--operator",
            "cli-tester",
        ]
    )
    assert rc == EXIT_OK
    out_json = json.loads(capsys.readouterr().out)
    uid = out_json["upload_id"]
    assert (out_dir / "report.html").is_file()
    assert (out_dir / "report.json").is_file()

    assert cli_main(["history", "--data-dir", str(data_dir)]) == EXIT_OK
    hist = json.loads(capsys.readouterr().out)
    assert len(hist["jobs"]) == 1

    assert cli_main(["local-status", uid, "--data-dir", str(data_dir)]) == EXIT_OK
    st_out = json.loads(capsys.readouterr().out)
    assert st_out["upload_id"] == uid

    exp_html = tmp_path / "exported.html"
    assert (
        cli_main(
            [
                "local-export",
                uid,
                "--format",
                "html",
                "--out",
                str(exp_html),
                "--data-dir",
                str(data_dir),
            ]
        )
        == EXIT_OK
    )
    assert exp_html.is_file()
    capsys.readouterr()

    monkeypatch.setenv("TEST_OP_PW", "CliOperator!99")
    assert (
        cli_main(
            [
                "create-operator",
                "cli-op",
                "--role",
                "ANALYST",
                "--password-env",
                "TEST_OP_PW",
                "--data-dir",
                str(data_dir),
            ]
        )
        == EXIT_OK
    )
    capsys.readouterr()

    # Non-existent local-status returns EXIT_QUOTA_OR_REJECTED cleanly
    assert (
        cli_main(["local-status", str(uuid.uuid4()), "--data-dir", str(data_dir)])
        == EXIT_QUOTA_OR_REJECTED
    )
    capsys.readouterr()

    # Reject analyze when explicitly forcing AWS_CONNECTED mode
    assert (
        cli_main(
            ["--mode", "AWS_CONNECTED", "analyze", str(_FIXTURE_1), "--data-dir", str(data_dir)]
        )
        == EXIT_VALIDATION_ERROR
    )
    capsys.readouterr()

    # Subprocess proof: BOTH boto3/botocore AND any non-loopback network socket connection blocked!
    iso_code = f"""
import builtins, socket, sys, threading, urllib.request, json
real_import = builtins.__import__
def blocked_import(name, globals=None, locals=None, fromlist=(), level=0):
    if name == "boto3" or name.startswith("boto3.") or name == "botocore" or name.startswith("botocore."):
        raise AssertionError(f"Blocked AWS SDK import: {{name}}")
    return real_import(name, globals, locals, fromlist, level)
builtins.__import__ = blocked_import

real_connect = socket.socket.connect
def loopback_only_connect(self, address):
    host = address[0] if isinstance(address, tuple) else str(address)
    if host not in ("127.0.0.1", "localhost", "::1"):
        raise AssertionError(f"Blocked outbound network connect to {{host}}")
    return real_connect(self, address)
socket.socket.connect = loopback_only_connect

from pathlib import Path
from blastgraph_cloud.config import CloudConfig, OperatingMode
from blastgraph_cloud.web_server import create_offline_http_server

cfg = CloudConfig(bucket_name="", table_name="", topic_arn="", region="ap-south-1", mode=OperatingMode.OFFLINE, local_data_dir={str(tmp_path / "iso_data")!r})
httpd, _ = create_offline_http_server(cfg, host="127.0.0.1", port=0)
port = httpd.server_address[1]
t = threading.Thread(target=httpd.serve_forever, daemon=True)
t.start()
try:
    with urllib.request.urlopen(f"http://127.0.0.1:{{port}}/api/health", timeout=5) as r:
        data = json.loads(r.read().decode("utf-8"))
        assert data["mode"] == "OFFLINE"
        assert data["aws_connected"] is False
finally:
    httpd.shutdown()
    httpd.server_close()
print("ISOLATED_LOOPBACK_SERVER_OK")
"""
    env = dict(os.environ)
    env["PYTHONPATH"] = str(_REPO_ROOT / "src")
    proc = subprocess.run(
        [sys.executable, "-c", iso_code],
        env=env,
        capture_output=True,
        text=True,
        check=True,
    )
    assert "ISOLATED_LOOPBACK_SERVER_OK" in proc.stdout
