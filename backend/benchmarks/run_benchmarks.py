"""Reproducible scale benchmarks for MCP HITL Security Gateway."""

from contextlib import ExitStack
from datetime import datetime, timedelta, timezone
import json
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

            # 2. Concurrent WebSocket fan-out (50 connected reviewer clients receiving live approval pushes)
            def override_db():
                s = Session()
                try:
                    yield s
                finally:
                    s.close()

            app.dependency_overrides[get_db] = override_db
            ws_broadcast_ms: list[float] = []
            concurrent_clients = 50
            with TestClient(app) as client:
                with ExitStack() as stack:
                    sockets = [stack.enter_context(client.websocket_connect("/ws/approvals")) for _ in range(concurrent_clients)]
                    for idx in range(5):
                        t0 = time.perf_counter()
                        res = client.post(
                            "/api/mcp/invoke",
                            json={
                                "tool_name": "db_execute_sql",
                                "arguments": {"query": f"DELETE FROM users WHERE id = {100 + idx}"},
                                "client_id": f"bench-agent-{idx}",
                            },
                        )
                        assert res.status_code == 200
                        for ws in sockets:
                            msg = json.loads(ws.receive_text())
                            assert msg["event"] == "approval_created"
                        ws_broadcast_ms.append((time.perf_counter() - t0) * 1000)

            app.dependency_overrides.clear()

            # 3. SHA-256 Hash-Chained Audit Log verification over 1,000 entries
            h = canonical_args_hash({"query": "SELECT * FROM users"})
            for i in range(1000):
                append_audit_log(
                    db=db,
                    trace_id=f"tr-scale-{i}",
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
            print("=== MCP HITL SECURITY GATEWAY SCALE BENCHMARK RESULTS ===")
            print(
                f"Policy Eval + SHA-256 Canonical Hash (n=500): "
                f"mean={statistics.mean(policy_latencies_ms):.2f} ms, p95={percentile(p_sorted, 95):.2f} ms"
            )
            print(
                f"Live WebSocket Fan-Out ({concurrent_clients} concurrent clients, 5 broadcasts): "
                f"mean={statistics.mean(ws_broadcast_ms):.2f} ms per 50-client broadcast"
            )
            print(
                f"SHA-256 Audit Chain Verification ({chain_res['total_entries']} entries): "
                f"valid={chain_res['valid']} in {chain_verify_ms:.2f} ms"
            )
        engine.dispose()


if __name__ == "__main__":
    run()
