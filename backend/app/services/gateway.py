import asyncio
from datetime import datetime, timedelta, timezone
import json
import uuid
from typing import Any, Optional
from fastapi import WebSocket
from sqlalchemy.orm import Session

from app.config import settings
from app.database import SessionLocal
from app.models import ApprovalRequest
from app.services.audit import append_audit_log
from app.services.policy_engine import evaluate_policy
from app.services.security import (
    canonical_args_hash,
    sign_approval_token,
    verify_approval_token,
)
from app.tools.registry import execute_tool_handler, validate_and_normalize_args


class ApprovalBroadcaster:
    """Manages active WebSocket subscribers for real-time HITL approval notifications."""

    def __init__(self) -> None:
        self._connections: set[WebSocket] = set()

    async def connect(self, ws: WebSocket) -> None:
        await ws.accept()
        self._connections.add(ws)

    def disconnect(self, ws: WebSocket) -> None:
        self._connections.discard(ws)

    async def broadcast(self, event_type: str, payload: dict[str, Any]) -> None:
        if not self._connections:
            return
        message = json.dumps({"event": event_type, "data": payload}, default=str)
        dead: list[WebSocket] = []
        for ws in list(self._connections):
            try:
                await ws.send_text(message)
            except Exception:
                dead.append(ws)
        for ws in dead:
            self._connections.discard(ws)


broadcaster = ApprovalBroadcaster()


def serialize_approval(req: ApprovalRequest) -> dict[str, Any]:
    return {
        "id": req.id,
        "trace_id": req.trace_id,
        "client_id": req.client_id,
        "tool_name": req.tool_name,
        "category": req.category,
        "arguments": json.loads(req.arguments_json or "{}"),
        "args_hash": req.args_hash,
        "risk_level": req.risk_level,
        "policy_reason": req.policy_reason,
        "preview_summary": req.preview_summary,
        "status": req.status,
        "decided_by": req.decided_by,
        "decision_note": req.decision_note,
        "decided_at": req.decided_at.isoformat() if req.decided_at else None,
        "expires_at": req.expires_at.isoformat() if req.expires_at else None,
        "executed_at": req.executed_at.isoformat() if req.executed_at else None,
        "result": json.loads(req.result_json) if req.result_json else None,
        "created_at": req.created_at.isoformat() if req.created_at else None,
    }


async def submit_tool_request(
    db: Session,
    client_id: str,
    tool_name: str,
    arguments: dict[str, Any],
    actor: str = "ai-agent",
    await_decision: bool = False,
    wait_timeout_seconds: int = 120,
) -> dict[str, Any]:
    """Execute the 6-step MCP Human-in-the-Loop workflow."""
    trace_id = f"tr-{uuid.uuid4().hex[:10]}"

    # Step 2: Validate tool & Pydantic arguments
    spec, normalized_args = validate_and_normalize_args(tool_name, arguments)
    args_hash = canonical_args_hash(normalized_args)

    # Step 3: Risk policy evaluation
    policy = evaluate_policy(db, tool_name, normalized_args)

    if policy.action == "DENY":
        append_audit_log(
            db=db,
            trace_id=trace_id,
            actor=actor,
            client_id=client_id,
            tool_name=tool_name,
            args_hash=args_hash,
            policy_decision="DENY",
            execution_status="BLOCKED",
            result_summary=policy.reason,
        )
        await broadcaster.broadcast("audit_updated", {"trace_id": trace_id})
        return {
            "trace_id": trace_id,
            "status": "DENIED",
            "tool_name": tool_name,
            "risk_level": policy.risk_level,
            "policy_reason": policy.reason,
            "matched_rule": policy.matched_rule,
            "args_hash": args_hash,
        }

    if policy.action == "ALLOW":
        result = await execute_tool_handler(db, spec, normalized_args)
        append_audit_log(
            db=db,
            trace_id=trace_id,
            actor=actor,
            client_id=client_id,
            tool_name=tool_name,
            args_hash=args_hash,
            policy_decision="ALLOW",
            execution_status="EXECUTED",
            result_summary=json.dumps(result)[:300],
        )
        await broadcaster.broadcast("audit_updated", {"trace_id": trace_id})
        return {
            "trace_id": trace_id,
            "status": "EXECUTED",
            "tool_name": tool_name,
            "risk_level": policy.risk_level,
            "policy_reason": policy.reason,
            "matched_rule": policy.matched_rule,
            "args_hash": args_hash,
            "result": result,
        }

    # Step 4: Create HITL Approval Request
    now = datetime.now(timezone.utc)
    expires_at = now + timedelta(seconds=settings.approval_ttl_seconds)
    req = ApprovalRequest(
        id=f"apr-{uuid.uuid4().hex[:12]}",
        trace_id=trace_id,
        client_id=client_id,
        tool_name=tool_name,
        category=spec.category,
        arguments_json=json.dumps(normalized_args, sort_keys=True),
        args_hash=args_hash,
        risk_level=policy.risk_level,
        policy_reason=policy.reason,
        preview_summary=policy.preview_summary,
        status="PENDING",
        expires_at=expires_at,
    )
    db.add(req)
    db.commit()
    db.refresh(req)

    serialized = serialize_approval(req)
    await broadcaster.broadcast("approval_created", serialized)

    if not await_decision:
        return {
            "trace_id": trace_id,
            "status": "PENDING_APPROVAL",
            "approval_id": req.id,
            "tool_name": tool_name,
            "risk_level": policy.risk_level,
            "policy_reason": policy.reason,
            "matched_rule": policy.matched_rule,
            "args_hash": args_hash,
            "expires_at": expires_at.isoformat(),
        }

    # Blocking wait for MCP stdio / synchronous agent callers until UI human approves or rejects
    deadline = datetime.now(timezone.utc) + timedelta(seconds=wait_timeout_seconds)
    while datetime.now(timezone.utc) < deadline:
        await asyncio.sleep(0.5)
        with SessionLocal() as poll_db:
            latest = poll_db.get(ApprovalRequest, req.id)
            if not latest:
                break
            if latest.status in {"EXECUTED", "REJECTED", "FAILED", "EXPIRED"}:
                return {
                    "trace_id": latest.trace_id,
                    "status": latest.status,
                    "approval_id": latest.id,
                    "tool_name": latest.tool_name,
                    "risk_level": latest.risk_level,
                    "decided_by": latest.decided_by,
                    "decision_note": latest.decision_note,
                    "result": json.loads(latest.result_json) if latest.result_json else None,
                }

    req.status = "EXPIRED"
    db.commit()
    append_audit_log(
        db=db,
        trace_id=trace_id,
        actor=actor,
        client_id=client_id,
        tool_name=tool_name,
        args_hash=args_hash,
        policy_decision="REQUIRE_APPROVAL",
        approval_id=req.id,
        execution_status="EXPIRED",
        result_summary="Approval request timed out waiting for human decision.",
    )
    return {
        "trace_id": trace_id,
        "status": "EXPIRED",
        "approval_id": req.id,
        "tool_name": tool_name,
        "policy_reason": "Timed out waiting for human decision.",
    }


async def decide_approval(
    db: Session,
    approval_id: str,
    decision: str,  # APPROVE | REJECT
    approver: str,
    note: str = "",
    tampered_args: Optional[dict[str, Any]] = None,
) -> dict[str, Any]:
    """Steps 4, 5, 6: Record authenticated decision, verify signed token & args hash, execute, audit."""
    req = db.get(ApprovalRequest, approval_id)
    if not req:
        raise ValueError("Approval request not found.")
    if req.status != "PENDING":
        raise ValueError(f"Approval request is already '{req.status}' (single-use gate).")

    now = datetime.now(timezone.utc)
    exp = req.expires_at.replace(tzinfo=timezone.utc) if req.expires_at.tzinfo is None else req.expires_at
    if now > exp:
        req.status = "EXPIRED"
        req.decided_at = now
        db.commit()
        append_audit_log(
            db=db,
            trace_id=req.trace_id,
            actor="system",
            client_id=req.client_id,
            tool_name=req.tool_name,
            args_hash=req.args_hash,
            policy_decision="REQUIRE_APPROVAL",
            approval_id=req.id,
            execution_status="EXPIRED",
            result_summary="Approval window expired before decision.",
        )
        await broadcaster.broadcast("approval_updated", serialize_approval(req))
        raise ValueError("Approval request expired.")

    req.decided_by = approver
    req.decision_note = note
    req.decided_at = now

    if decision.upper() == "REJECT":
        req.status = "REJECTED"
        db.commit()
        append_audit_log(
            db=db,
            trace_id=req.trace_id,
            actor=approver,
            client_id=req.client_id,
            tool_name=req.tool_name,
            args_hash=req.args_hash,
            policy_decision="REQUIRE_APPROVAL",
            approval_id=req.id,
            approver=approver,
            execution_status="REJECTED",
            result_summary=note or "Rejected by authenticated reviewer.",
        )
        serialized = serialize_approval(req)
        await broadcaster.broadcast("approval_updated", serialized)
        return serialized

    # Issue signed single-use approval token bound to req.args_hash
    signed_token = sign_approval_token(
        request_id=req.id,
        args_hash=req.args_hash,
        approver=approver,
        expires_at=exp,
    )
    req.approval_token = signed_token

    # Step 5: Verify token signature + canonical argument hash before execution (TOCTOU protection)
    exec_args = tampered_args if tampered_args is not None else json.loads(req.arguments_json)
    exec_args_hash = canonical_args_hash(exec_args)
    verified, verify_msg = verify_approval_token(
        token=signed_token,
        expected_request_id=req.id,
        expected_args_hash=exec_args_hash,
        now=now,
    )
    if not verified:
        req.status = "FAILED"
        req.result_json = json.dumps({"error": verify_msg})
        db.commit()
        append_audit_log(
            db=db,
            trace_id=req.trace_id,
            actor=approver,
            client_id=req.client_id,
            tool_name=req.tool_name,
            args_hash=exec_args_hash,
            policy_decision="REQUIRE_APPROVAL",
            approval_id=req.id,
            approver=approver,
            execution_status="TAMPER_BLOCKED",
            result_summary=verify_msg,
        )
        await broadcaster.broadcast("approval_updated", serialize_approval(req))
        raise ValueError(verify_msg)

    spec, normalized = validate_and_normalize_args(req.tool_name, exec_args)
    try:
        result = await execute_tool_handler(db, spec, normalized)
        req.status = "EXECUTED"
        req.executed_at = datetime.now(timezone.utc)
        req.result_json = json.dumps(result)
        db.commit()

        # Step 6: Record immutable audit log
        append_audit_log(
            db=db,
            trace_id=req.trace_id,
            actor=approver,
            client_id=req.client_id,
            tool_name=req.tool_name,
            args_hash=req.args_hash,
            policy_decision="REQUIRE_APPROVAL",
            approval_id=req.id,
            approver=approver,
            execution_status="EXECUTED",
            result_summary=json.dumps(result)[:300],
        )
    except Exception as exc:
        req.status = "FAILED"
        req.executed_at = datetime.now(timezone.utc)
        req.result_json = json.dumps({"error": str(exc)})
        db.commit()
        append_audit_log(
            db=db,
            trace_id=req.trace_id,
            actor=approver,
            client_id=req.client_id,
            tool_name=req.tool_name,
            args_hash=req.args_hash,
            policy_decision="REQUIRE_APPROVAL",
            approval_id=req.id,
            approver=approver,
            execution_status="FAILED",
            result_summary=str(exc),
        )

    serialized = serialize_approval(req)
    await broadcaster.broadcast("approval_updated", serialized)
    return serialized
