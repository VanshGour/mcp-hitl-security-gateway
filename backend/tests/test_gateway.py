from datetime import datetime, timedelta, timezone
import asyncio
from fastapi.testclient import TestClient
import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.config import settings
from app.database import Base, get_db
from app.main import app
from app.mcp_server import mcp_server
from app.models import AuditLogEntry
from app.services.audit import verify_audit_chain
from app.services.security import canonical_args_hash, sign_approval_token, verify_approval_token
from app.services.seeder import seed_gateway_and_sandbox


def test_toctou_argument_hash_and_token_verification():
    now = datetime(2026, 12, 18, 12, 0, tzinfo=timezone.utc)
    exp = now + timedelta(minutes=5)
    orig_args = {"query": "DELETE FROM users WHERE status = 'inactive'"}
    orig_hash = canonical_args_hash(orig_args)

    token = sign_approval_token("apr-123", orig_hash, "security-lead", exp)
    ok, _ = verify_approval_token(token, "apr-123", orig_hash, now=now)
    assert ok is True

    # Tamper with arguments after approval (TOCTOU attack) -> must fail
    tampered_hash = canonical_args_hash({"query": "DROP TABLE users"})
    ok_tamper, msg = verify_approval_token(token, "apr-123", tampered_hash, now=now)
    assert ok_tamper is False
    assert "TOCTOU" in msg

    # Expired token -> must fail
    ok_exp, msg_exp = verify_approval_token(token, "apr-123", orig_hash, now=exp + timedelta(seconds=1))
    assert ok_exp is False
    assert "expired" in msg_exp.lower()


def test_mcp_sdk_v2_registers_all_tools():
    tools = asyncio.run(mcp_server.list_tools())
    names = {t.name for t in tools}
    assert {
        "github_list_issues",
        "github_create_issue",
        "github_create_pull_request",
        "github_merge_pull_request",
        "db_list_tables",
        "db_query_readonly",
        "db_execute_sql",
        "fs_list_files",
        "fs_read_file",
        "fs_write_file",
        "fs_delete_file",
        "sys_run_command",
    }.issubset(names)


@pytest.fixture()
def client(tmp_path, monkeypatch):
    gateway_db = tmp_path / "test_gateway.db"
    target_db = tmp_path / "test_target.db"
    sandbox = tmp_path / "sandbox"
    sandbox.mkdir(parents=True, exist_ok=True)

    monkeypatch.setattr(settings, "target_db_path", target_db)
    monkeypatch.setattr(settings, "sandbox_root", sandbox)

    test_engine = create_engine(f"sqlite:///{gateway_db.as_posix()}", connect_args={"check_same_thread": False})
    TestingSession = sessionmaker(autocommit=False, autoflush=False, bind=test_engine)
    Base.metadata.create_all(bind=test_engine)

    with TestingSession() as seed_db:
        seed_gateway_and_sandbox(seed_db)

    def override_get_db():
        db = TestingSession()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_get_db
    with TestClient(app) as c:
        yield c, TestingSession
    app.dependency_overrides.clear()


def test_full_hitl_workflow_and_audit_integrity(client):
    tc, TestingSession = client

    # 1. Low-risk read tool auto-executes
    read_res = tc.post(
        "/api/mcp/invoke",
        json={"tool_name": "db_query_readonly", "arguments": {"query": "SELECT email FROM users"}},
    )
    assert read_res.status_code == 200
    assert read_res.json()["status"] == "EXECUTED"
    assert len(read_res.json()["result"]["rows"]) == 3

    # 2. Path traversal attempt is hard-DENIED
    deny_res = tc.post(
        "/api/mcp/invoke",
        json={"tool_name": "fs_read_file", "arguments": {"path": "../../.env"}},
    )
    assert deny_res.status_code == 200
    assert deny_res.json()["status"] == "DENIED"

    # 3. Mutating SQL pauses for HITL approval
    mut_res = tc.post(
        "/api/mcp/invoke",
        json={"tool_name": "db_execute_sql", "arguments": {"query": "DELETE FROM users WHERE status = 'inactive'"}},
    )
    assert mut_res.status_code == 200
    mut_body = mut_res.json()
    assert mut_body["status"] == "PENDING_APPROVAL"
    approval_id = mut_body["approval_id"]

    # 4. Unauthenticated approval attempt is rejected (401)
    unauth = tc.post(f"/api/approvals/{approval_id}/decide", json={"decision": "APPROVE"})
    assert unauth.status_code == 401

    # 5. Authenticated reviewer logs in and approves
    login = tc.post(
        "/api/auth/login",
        json={"username": settings.demo_reviewer_username, "password": settings.demo_reviewer_password},
    )
    assert login.status_code == 200
    jwt_token = login.json()["access_token"]

    # Tampered argument check at execution gate blocks TOCTOU
    tamper_attempt = tc.post(
        f"/api/approvals/{approval_id}/decide",
        headers={"Authorization": f"Bearer {jwt_token}"},
        json={"decision": "APPROVE", "tampered_arguments": {"query": "DROP TABLE users"}},
    )
    assert tamper_attempt.status_code == 400
    assert "TOCTOU" in tamper_attempt.json()["detail"]

    # Re-submit clean mutation and approve legitimately
    mut_res2 = tc.post(
        "/api/mcp/invoke",
        json={"tool_name": "db_execute_sql", "arguments": {"query": "DELETE FROM users WHERE status = 'inactive'"}},
    )
    apr_id2 = mut_res2.json()["approval_id"]
    ok_decide = tc.post(
        f"/api/approvals/{apr_id2}/decide",
        headers={"Authorization": f"Bearer {jwt_token}"},
        json={"decision": "APPROVE", "note": "Verified inactive test user cleanup"},
    )
    assert ok_decide.status_code == 200
    assert ok_decide.json()["status"] == "EXECUTED"
    assert ok_decide.json()["result"]["affected_rows"] == 1

    # 6. Audit log hash-chain verification passes, and tampering is detected
    verify_ok = tc.get("/api/audit/verify").json()
    assert verify_ok["valid"] is True
    assert verify_ok["total_entries"] >= 4

    with TestingSession() as db:
        first_entry = db.query(AuditLogEntry).order_by(AuditLogEntry.id.asc()).first()
        first_entry.result_summary = "tampered-summary"
        db.commit()
        broken = verify_audit_chain(db)
        assert broken["valid"] is False
        assert broken["broken_at_id"] == first_entry.id
