from contextlib import asynccontextmanager
import json
from typing import Any, Literal, Optional
from fastapi import Depends, FastAPI, Header, HTTPException, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.config import settings
from app.database import Base, SessionLocal, engine, get_db
from app.mcp_server import mcp_server
from app.models import ApprovalRequest, AuditLogEntry, PolicyRule
from app.services.agent_simulator import SCENARIOS, run_agent_workflow
from app.services.audit import verify_audit_chain
from app.services.gateway import (
    broadcaster,
    decide_approval,
    serialize_approval,
    submit_tool_request,
)
from app.services.policy_engine import evaluate_policy
from app.services.rate_limit import rate_limiter
from app.services.security import create_user_jwt, decode_user_jwt
from app.services.seeder import seed_gateway_and_sandbox
from app.tools.registry import TOOL_REGISTRY


@asynccontextmanager
async def lifespan(_app: FastAPI):
    Base.metadata.create_all(bind=engine)
    with SessionLocal() as db:
        seed_gateway_and_sandbox(db)
    yield


app = FastAPI(title=settings.app_name, version="1.0.0", lifespan=lifespan)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


class LoginRequest(BaseModel):
    username: str
    password: str


class McpInvokeRequest(BaseModel):
    tool_name: str = Field(..., min_length=1)
    arguments: dict[str, Any] = Field(default_factory=dict)
    client_id: str = Field(default="mcp-web-client")
    actor: str = Field(default="ai-assistant")


class AgentRunRequest(BaseModel):
    scenario_id: Optional[str] = None
    custom_prompt: Optional[str] = None


class DecisionRequest(BaseModel):
    decision: Literal["APPROVE", "REJECT"]
    note: str = ""
    tampered_arguments: Optional[dict[str, Any]] = None


class PolicyUpdateRequest(BaseModel):
    action: Optional[Literal["ALLOW", "REQUIRE_APPROVAL", "DENY"]] = None
    risk_level: Optional[Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]] = None
    enabled: Optional[bool] = None
    description: Optional[str] = None


class PolicyCreateRequest(BaseModel):
    name: str = Field(..., min_length=2, max_length=128)
    tool_pattern: str = Field(..., min_length=1, max_length=128)
    action: Literal["ALLOW", "REQUIRE_APPROVAL", "DENY"]
    risk_level: Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]
    description: str = ""
    priority: int = 50


def require_authenticated_reviewer(authorization: Optional[str] = Header(default=None)) -> dict[str, Any]:
    """Enforce JWT authentication on Human-in-the-Loop approval decisions."""
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Authentication required to approve or reject MCP tool calls.")
    token = authorization.split(" ", 1)[1].strip()
    try:
        claims = decode_user_jwt(token)
        if claims.get("role") not in {"reviewer", "admin"}:
            raise HTTPException(status_code=403, detail="Insufficient role for HITL approval.")
        return claims
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(status_code=401, detail=f"Invalid or expired session token: {exc}") from exc


@app.get("/api/health")
def health_check():
    return {
        "status": "ok",
        "service": settings.app_name,
        "mcp_tools": len(TOOL_REGISTRY),
        "rate_limiter": rate_limiter.backend_name,
    }


@app.post("/api/auth/login")
def login(payload: LoginRequest):
    if (
        payload.username != settings.demo_reviewer_username
        or payload.password != settings.demo_reviewer_password
    ):
        raise HTTPException(status_code=401, detail="Invalid reviewer credentials.")
    token = create_user_jwt(username=payload.username, role="reviewer")
    return {"access_token": token, "token_type": "bearer", "username": payload.username, "role": "reviewer"}


@app.get("/api/tools")
def list_mcp_tools():
    return [
        {
            "name": spec.name,
            "category": spec.category,
            "description": spec.description,
            "default_risk": spec.default_risk,
            "input_schema": spec.args_model.model_json_schema(),
        }
        for spec in TOOL_REGISTRY.values()
    ]


@app.post("/api/mcp/invoke")
async def invoke_mcp_tool(payload: McpInvokeRequest, db: Session = Depends(get_db)):
    allowed, _remaining = rate_limiter.allow(payload.client_id)
    if not allowed:
        raise HTTPException(status_code=429, detail="Rate limit exceeded for MCP client.")
    try:
        return await submit_tool_request(
            db=db,
            client_id=payload.client_id,
            tool_name=payload.tool_name,
            arguments=payload.arguments,
            actor=payload.actor,
            await_decision=False,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.get("/api/agent/scenarios")
def list_agent_scenarios():
    return [
        {"id": sid, "title": info["title"], "prompt": info["prompt"], "step_count": len(info["steps"])}
        for sid, info in SCENARIOS.items()
    ]


@app.post("/api/agent/run")
async def run_agent(payload: AgentRunRequest, db: Session = Depends(get_db)):
    try:
        return await run_agent_workflow(
            db=db,
            scenario_id=payload.scenario_id,
            custom_prompt=payload.custom_prompt,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.get("/api/approvals")
def list_approvals(status: Optional[str] = None, db: Session = Depends(get_db)):
    q = db.query(ApprovalRequest)
    if status:
        q = q.filter(ApprovalRequest.status == status.upper())
    rows = q.order_by(ApprovalRequest.created_at.desc()).limit(100).all()
    return [serialize_approval(r) for r in rows]


@app.post("/api/approvals/{approval_id}/decide")
async def decide_approval_endpoint(
    approval_id: str,
    payload: DecisionRequest,
    reviewer: dict[str, Any] = Depends(require_authenticated_reviewer),
    db: Session = Depends(get_db),
):
    try:
        return await decide_approval(
            db=db,
            approval_id=approval_id,
            decision=payload.decision,
            approver=str(reviewer["sub"]),
            note=payload.note,
            tampered_args=payload.tampered_arguments,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.get("/api/policies")
def list_policies(db: Session = Depends(get_db)):
    rules = db.query(PolicyRule).order_by(PolicyRule.priority.asc(), PolicyRule.id.asc()).all()
    return [
        {
            "id": r.id,
            "name": r.name,
            "tool_pattern": r.tool_pattern,
            "action": r.action,
            "risk_level": r.risk_level,
            "description": r.description,
            "priority": r.priority,
            "enabled": r.enabled,
        }
        for r in rules
    ]


@app.post("/api/policies")
def create_policy(payload: PolicyCreateRequest, db: Session = Depends(get_db)):
    rule = PolicyRule(
        name=payload.name,
        tool_pattern=payload.tool_pattern,
        action=payload.action,
        risk_level=payload.risk_level,
        description=payload.description,
        priority=payload.priority,
        enabled=True,
    )
    db.add(rule)
    db.commit()
    db.refresh(rule)
    return {
        "id": rule.id,
        "name": rule.name,
        "tool_pattern": rule.tool_pattern,
        "action": rule.action,
        "risk_level": rule.risk_level,
        "description": rule.description,
        "priority": rule.priority,
        "enabled": rule.enabled,
    }


@app.patch("/api/policies/{policy_id}")
def update_policy(policy_id: int, payload: PolicyUpdateRequest, db: Session = Depends(get_db)):
    rule = db.get(PolicyRule, policy_id)
    if not rule:
        raise HTTPException(status_code=404, detail="Policy rule not found")
    for field, val in payload.model_dump(exclude_none=True).items():
        setattr(rule, field, val)
    db.commit()
    db.refresh(rule)
    return {
        "id": rule.id,
        "name": rule.name,
        "tool_pattern": rule.tool_pattern,
        "action": rule.action,
        "risk_level": rule.risk_level,
        "description": rule.description,
        "priority": rule.priority,
        "enabled": rule.enabled,
    }


@app.get("/api/audit")
def list_audit_logs(limit: int = 100, db: Session = Depends(get_db)):
    entries = db.query(AuditLogEntry).order_by(AuditLogEntry.id.desc()).limit(limit).all()
    return [
        {
            "id": e.id,
            "trace_id": e.trace_id,
            "timestamp": e.timestamp,
            "actor": e.actor,
            "client_id": e.client_id,
            "tool_name": e.tool_name,
            "args_hash": e.args_hash,
            "policy_decision": e.policy_decision,
            "approval_id": e.approval_id,
            "approver": e.approver,
            "execution_status": e.execution_status,
            "result_summary": e.result_summary,
            "prev_hash": e.prev_hash,
            "entry_hash": e.entry_hash,
        }
        for e in entries
    ]


@app.get("/api/audit/verify")
def verify_audit_integrity(db: Session = Depends(get_db)):
    return verify_audit_chain(db)


@app.get("/api/metrics")
def get_metrics(db: Session = Depends(get_db)):
    pending = db.query(ApprovalRequest).filter(ApprovalRequest.status == "PENDING").count()
    executed_hitl = db.query(ApprovalRequest).filter(ApprovalRequest.status == "EXECUTED").count()
    rejected = db.query(ApprovalRequest).filter(ApprovalRequest.status == "REJECTED").count()
    total_audit = db.query(AuditLogEntry).count()
    blocked = db.query(AuditLogEntry).filter(AuditLogEntry.execution_status == "BLOCKED").count()
    chain = verify_audit_chain(db)
    return {
        "pending_approvals": pending,
        "approved_executions": executed_hitl,
        "rejected_requests": rejected,
        "blocked_policy_violations": blocked,
        "total_audit_events": total_audit,
        "audit_chain_valid": chain["valid"],
    }


@app.get("/api/mcp/config")
def get_mcp_host_config():
    return {
        "server_name": mcp_server.name,
        "stdio_command": "python -m app.mcp_server",
        "tool_count": len(TOOL_REGISTRY),
    }


@app.websocket("/ws/approvals")
async def approvals_websocket(ws: WebSocket):
    await broadcaster.connect(ws)
    try:
        while True:
            await ws.receive_text()
    except WebSocketDisconnect:
        broadcaster.disconnect(ws)
    except Exception:
        broadcaster.disconnect(ws)
