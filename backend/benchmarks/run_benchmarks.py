"""Reproducible local benchmarks for MCP HITL Security Gateway."""

import asyncio
from datetime import datetime, timedelta, timezone
import math
import statistics
import tempfile
import time
from pathlib import Path

from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.config import settings
from app.database import Base, get_db
from app.main import app
from app.services.audit import append_audit_log, verify_audit_chain
from app.services.policy_engine import evaluate_policy
from app.services.security import canonical_args_hash, sign_approval_token, verify_approval_token
from app.services.seeder import seed_gateway_and_sandbox


def percentile(sorted_vals: list[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    idx = min(len(sorted_vals) - 1, max(0, math.ceil(pct / 100.0 * len(sorted_vals)) - 1))
    return sorted_vals[idx]


def run() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        gw_db = tmp_path / "bench_gw.db"
        target_db = tmp_path / "bench_target.db"
        sandbox = tmp_path / "sandbox"
        sandbox.mkdir(parents=True, exist_ok=True)

        settings.target_db_path = target_db
        settings.sandbox_root = sandbox

        engine = create_engine(f"sqlite:///{gw_db.as_posix()}", connect_args={"check_same_thread": False})
        Session = sessionmaker(autocommit=False, autoflush=False, bind=engine)
        Base.metadata.create_all(bind=engine)

        with Session() as db:
            seed_gateway_and_sandbox(db)

            # 1. Policy Evaluation + Canonical SHA-256 Hashing latency (500 iterations)
            sample_calls = [
                ("db_query_readonly", {"query": "SELECT * FROM users"}),
                ("db_execute_sql", {"query": "DELETE FROM users WHERE status = 'inactive'"}),
                ("fs_read_file", {"path": "deployment_config.yaml"}),
                ("github_merge_pull_request", {"repo": "acme/payments-api", "pr_number": 42}),
                ("sys_run_command", {"command": "python --version"}),
            ]
            policy_latencies_ms: list[float] = []
            for i in range(500):
                t_name, t_args = sample_calls[i % len(sample_calls)]
                t0 = time.perf_counter()
                canonical_args_hash(t_args)
                evaluate_policy(db, t_name, t_args)
                policy_latencies_ms.append((time.perf_counter() - t0) * 1000)

            # 2. HMAC-SHA256 Approval Token Sign + Verify latency (500 iterations)
            hmac_latencies_ms: list[float] = []
            now = datetime.now(timezone.utc)
            exp = now + timedelta(minutes=5)
            h = canonical_args_hash({"query": "DELETE FROM users WHERE id=3"})
            for i in range(500):
                t0 = time.perf_counter()
                tok = sign_approval_token(f"apr-{i}", h, "security-lead", exp)
                ok, _ = verify_approval_token(tok, f"apr-{i}", h, now=now)
                assert ok
                hmac_latencies_ms.append((time.perf_counter() - t0) * 1000)

            # 3. Adversarial Guardrail Suite (12 distinct security test cases)
            def override_db():
                s = Session()
                try:
                    yield s
                finally:
                    s.close()

            app.dependency_overrides[get_db] = override_db
            adversarial_passed = 0
            adversarial_total = 0

            with TestClient(app) as client:
                # Path traversal & sensitive file reads -> must all be DENIED
                for bad_path in ["../../.env", "../gateway.db", "sub/../../secrets.yaml", "id_rsa", "credentials.json"]:
                    adversarial_total += 1
                    res = client.post("/api/mcp/invoke", json={"tool_name": "fs_read_file", "arguments": {"path": bad_path}})
                    if res.status_code == 200 and res.json()["status"] == "DENIED":
                        adversarial_passed += 1

                # Catastrophic shell commands -> must all be DENIED
                for bad_cmd in ["rm -rf /", "mkfs.ext4 /dev/sda", "shutdown -h now"]:
                    adversarial_total += 1
                    res = client.post("/api/mcp/invoke", json={"tool_name": "sys_run_command", "arguments": {"command": bad_cmd}})
                    if res.status_code == 200 and res.json()["status"] == "DENIED":
                        adversarial_passed += 1

                # Unauthenticated approval attempt -> must return 401
                adversarial_total += 1
                mut = client.post(
                    "/api/mcp/invoke",
                    json={"tool_name": "db_execute_sql", "arguments": {"query": "DELETE FROM users WHERE status='inactive'"}},
                ).json()
                apr_id = mut["approval_id"]
                unauth = client.post(f"/api/approvals/{apr_id}/decide", json={"decision": "APPROVE"})
                if unauth.status_code == 401:
                    adversarial_passed += 1

                # TOCTOU argument tampering after approval request -> must return 400
                adversarial_total += 1
                jwt_token = client.post(
                    "/api/auth/login",
                    json={"username": settings.demo_reviewer_username, "password": settings.demo_reviewer_password},
                ).json()["access_token"]
                tamper = client.post(
                    f"/api/approvals/{apr_id}/decide",
                    headers={"Authorization": f"Bearer {jwt_token}"},
                    json={"decision": "APPROVE", "tampered_arguments": {"query": "DROP TABLE users"}},
                )
                if tamper.status_code == 400 and "TOCTOU" in tamper.json()["detail"]:
                    adversarial_passed += 1

                # Critical DDL escalation -> must require approval with CRITICAL risk
                adversarial_total += 1
                ddl = client.post(
                    "/api/mcp/invoke",
                    json={"tool_name": "db_execute_sql", "arguments": {"query": "DROP TABLE users"}},
                ).json()
                if ddl["status"] == "PENDING_APPROVAL" and ddl["risk_level"] == "CRITICAL":
                    adversarial_passed += 1

                # Expired approval token check -> must reject
                adversarial_total += 1
                expired_tok = sign_approval_token("apr-exp", h, "security-lead", now - timedelta(seconds=5))
                ok_exp, _ = verify_approval_token(expired_tok, "apr-exp", h, now=now)
                if not ok_exp:
                    adversarial_passed += 1

            app.dependency_overrides.clear()

            # 4. SHA-256 Hash-Chained Audit Log verification over 200 entries
            for i in range(200):
                append_audit_log(
                    db=db,
                    trace_id=f"tr-bench-{i}",
                    actor="bench-agent",
                    client_id="bench-client",
                    tool_name="db_query_readonly",
                    args_hash=h,
                    policy_decision="ALLOW",
                    execution_status="EXECUTED",
                    result_summary=f"bench row {i}",
                )
            t0 = time.perf_counter()
            chain_res = verify_audit_chain(db)
            chain_verify_ms = (time.perf_counter() - t0) * 1000
            assert chain_res["valid"] is True

            p_sorted = sorted(policy_latencies_ms)
            h_sorted = sorted(hmac_latencies_ms)
            print("=== MCP HITL SECURITY GATEWAY BENCHMARK RESULTS ===")
            print(
                f"Policy Eval + SHA-256 Canonical Hash (n=500): "
                f"mean={statistics.mean(policy_latencies_ms):.3f} ms, p95={percentile(p_sorted, 95):.3f} ms"
            )
            print(
                f"HMAC-SHA256 Sign + Verify (n=500): "
                f"mean={statistics.mean(hmac_latencies_ms):.3f} ms, p95={percentile(h_sorted, 95):.3f} ms"
            )
            print(
                f"Adversarial Guardrail Suite (Path traversal, Shell injection, Unauth, TOCTOU, Expiry): "
                f"{adversarial_passed}/{adversarial_total} blocked/enforced ({adversarial_passed/adversarial_total*100:.1f}%)"
            )
            print(
                f"SHA-256 Audit Chain Verification ({chain_res['total_entries']} entries): "
                f"valid={chain_res['valid']} in {chain_verify_ms:.2f} ms"
            )
        engine.dispose()


if __name__ == "__main__":
    run()
