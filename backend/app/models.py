from datetime import datetime, timezone
from sqlalchemy import Boolean, Column, DateTime, Integer, String, Text

from app.database import Base


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class PolicyRule(Base):
    """Declarative risk policy governing MCP tool invocation."""

    __tablename__ = "policy_rules"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String(128), nullable=False, unique=True)
    tool_pattern = Column(String(128), nullable=False)
    action = Column(String(32), nullable=False)  # ALLOW | REQUIRE_APPROVAL | DENY
    risk_level = Column(String(16), nullable=False)  # LOW | MEDIUM | HIGH | CRITICAL
    description = Column(Text, default="")
    priority = Column(Integer, default=100)
    enabled = Column(Boolean, default=True)


class ApprovalRequest(Base):
    """Pending or decided Human-in-the-Loop approval gate."""

    __tablename__ = "approval_requests"

    id = Column(String(64), primary_key=True, index=True)
    trace_id = Column(String(64), nullable=False, index=True)
    client_id = Column(String(128), nullable=False)
    tool_name = Column(String(128), nullable=False, index=True)
    category = Column(String(64), nullable=False)  # github | database | filesystem | system
    arguments_json = Column(Text, nullable=False)
    args_hash = Column(String(64), nullable=False)
    risk_level = Column(String(16), nullable=False)
    policy_reason = Column(Text, nullable=False)
    preview_summary = Column(Text, default="")
    status = Column(String(32), nullable=False, default="PENDING", index=True)
    approval_token = Column(Text, nullable=True)
    decided_by = Column(String(128), nullable=True)
    decision_note = Column(Text, default="")
    decided_at = Column(DateTime(timezone=True), nullable=True)
    expires_at = Column(DateTime(timezone=True), nullable=False)
    executed_at = Column(DateTime(timezone=True), nullable=True)
    result_json = Column(Text, nullable=True)
    created_at = Column(DateTime(timezone=True), default=utcnow, index=True)


class AuditLogEntry(Base):
    """Tamper-evident SHA-256 hash-chained audit trail."""

    __tablename__ = "audit_logs"

    id = Column(Integer, primary_key=True, autoincrement=True)
    trace_id = Column(String(64), nullable=False, index=True)
    timestamp = Column(String(64), nullable=False)
    actor = Column(String(128), nullable=False)
    client_id = Column(String(128), nullable=False)
    tool_name = Column(String(128), nullable=False)
    args_hash = Column(String(64), nullable=False)
    policy_decision = Column(String(32), nullable=False)
    approval_id = Column(String(64), nullable=True)
    approver = Column(String(128), nullable=True)
    execution_status = Column(String(32), nullable=False)
    result_summary = Column(Text, default="")
    prev_hash = Column(String(64), nullable=False)
    entry_hash = Column(String(64), nullable=False, unique=True)


class SandboxGitHubIssue(Base):
    """Local sandboxed GitHub issue store when no external GITHUB_TOKEN is provided."""

    __tablename__ = "sandbox_github_issues"

    id = Column(Integer, primary_key=True, autoincrement=True)
    repo = Column(String(128), nullable=False)
    number = Column(Integer, nullable=False)
    title = Column(String(255), nullable=False)
    body = Column(Text, default="")
    labels_json = Column(Text, default="[]")
    state = Column(String(32), default="open")
    created_at = Column(DateTime(timezone=True), default=utcnow)


class SandboxGitHubPR(Base):
    """Local sandboxed GitHub pull request store."""

    __tablename__ = "sandbox_github_prs"

    id = Column(Integer, primary_key=True, autoincrement=True)
    repo = Column(String(128), nullable=False)
    number = Column(Integer, nullable=False)
    title = Column(String(255), nullable=False)
    head_branch = Column(String(128), nullable=False)
    base_branch = Column(String(128), default="main")
    state = Column(String(32), default="open")
    merged = Column(Boolean, default=False)
    created_at = Column(DateTime(timezone=True), default=utcnow)
