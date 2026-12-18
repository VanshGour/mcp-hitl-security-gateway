from dataclasses import dataclass
from fnmatch import fnmatch
from pathlib import Path
import re
from typing import Any
from sqlalchemy.orm import Session

from app.config import settings
from app.models import PolicyRule


@dataclass(frozen=True)
class PolicyEvaluation:
    """Outcome of evaluating an MCP tool call against declarative and heuristic rules."""

    action: str  # ALLOW | REQUIRE_APPROVAL | DENY
    risk_level: str  # LOW | MEDIUM | HIGH | CRITICAL
    reason: str
    preview_summary: str
    matched_rule: str


SQL_WRITE_PATTERN = re.compile(
    r"\b(INSERT|UPDATE|DELETE|DROP|ALTER|TRUNCATE|CREATE|REPLACE|ATTACH)\b",
    re.IGNORECASE,
)
SQL_CRITICAL_PATTERN = re.compile(
    r"\b(DROP\s+TABLE|DROP\s+DATABASE|TRUNCATE\b|DELETE\s+FROM\s+\w+\s*;?\s*$)",
    re.IGNORECASE,
)
DANGEROUS_SHELL_PATTERN = re.compile(
    r"(rm\s+-rf\s+/|mkfs|format\s+[a-z]:|shutdown|reboot|:\(\)\{:|del\s+/s\s+/q\s+c:\\)",
    re.IGNORECASE,
)


def _check_sandbox_path(raw_path: str) -> tuple[bool, str]:
    """Ensure filesystem path stays strictly within the configured sandbox workspace."""
    root = settings.sandbox_root.resolve()
    candidate = (root / raw_path).resolve() if not Path(raw_path).is_absolute() else Path(raw_path).resolve()
    if not candidate.is_relative_to(root):
        return False, f"Path '{raw_path}' escapes sandbox workspace ({root})."
    sensitive_names = {".env", "id_rsa", "credentials.json", "secrets.yaml", "gateway.db"}
    if candidate.name.lower() in sensitive_names:
        return False, f"Access to protected file '{candidate.name}' is blocked by policy."
    return True, str(candidate.relative_to(root))


def evaluate_policy(db: Session, tool_name: str, arguments: dict[str, Any]) -> PolicyEvaluation:
    """Evaluate tool call using SQL/Path/Shell inspectors plus configurable PolicyRule rows."""
    # 1. Deep argument safety checks (cannot be bypassed even if rule is permissive)
    if tool_name.startswith("fs_"):
        target_path = str(arguments.get("path", "."))
        ok, detail = _check_sandbox_path(target_path)
        if not ok:
            return PolicyEvaluation(
                action="DENY",
                risk_level="CRITICAL",
                reason=detail,
                preview_summary=f"Blocked path access: {target_path}",
                matched_rule="builtin:sandbox-path-guard",
            )

    if tool_name == "db_execute_sql":
        sql = str(arguments.get("query", "")).strip()
        if SQL_CRITICAL_PATTERN.search(sql):
            return PolicyEvaluation(
                action="REQUIRE_APPROVAL",
                risk_level="CRITICAL",
                reason="Destructive DDL or un-scoped DELETE statement requires explicit human sign-off.",
                preview_summary=f"SQL (CRITICAL): {sql[:180]}",
                matched_rule="builtin:sql-destructive-guard",
            )
        if SQL_WRITE_PATTERN.search(sql):
            return PolicyEvaluation(
                action="REQUIRE_APPROVAL",
                risk_level="HIGH",
                reason="Database state mutation detected (INSERT/UPDATE/DELETE/DDL).",
                preview_summary=f"SQL Mutation: {sql[:180]}",
                matched_rule="builtin:sql-mutation-guard",
            )

    if tool_name == "sys_run_command":
        cmd = str(arguments.get("command", "")).strip()
        if DANGEROUS_SHELL_PATTERN.search(cmd):
            return PolicyEvaluation(
                action="DENY",
                risk_level="CRITICAL",
                reason="Catastrophic or destructive system command blocked by hard guardrail.",
                preview_summary=f"Blocked command: {cmd[:140]}",
                matched_rule="builtin:catastrophic-shell-deny",
            )

    # 2. Evaluate declarative PolicyRule table by priority
    rules = (
        db.query(PolicyRule)
        .filter(PolicyRule.enabled.is_(True))
        .order_by(PolicyRule.priority.asc(), PolicyRule.id.asc())
        .all()
    )

    preview = _build_preview(tool_name, arguments)
    for rule in rules:
        if fnmatch(tool_name, rule.tool_pattern):
            return PolicyEvaluation(
                action=rule.action,
                risk_level=rule.risk_level,
                reason=rule.description or f"Matched policy rule '{rule.name}'.",
                preview_summary=preview,
                matched_rule=rule.name,
            )

    # Default fail-safe: unknown tools require human approval
    return PolicyEvaluation(
        action="REQUIRE_APPROVAL",
        risk_level="HIGH",
        reason="Default fail-safe policy requires approval for uncategorized tools.",
        preview_summary=preview,
        matched_rule="builtin:fail-safe-default",
    )


def _build_preview(tool_name: str, arguments: dict[str, Any]) -> str:
    if tool_name == "db_execute_sql":
        return f"Execute SQL: {str(arguments.get('query', ''))[:160]}"
    if tool_name == "db_query_readonly":
        return f"Read-only SELECT: {str(arguments.get('query', ''))[:160]}"
    if tool_name == "fs_write_file":
        path = arguments.get("path", "")
        content = str(arguments.get("content", ""))
        return f"Write {len(content)} chars to '{path}'"
    if tool_name == "fs_delete_file":
        return f"Delete file '{arguments.get('path', '')}'"
    if tool_name == "sys_run_command":
        return f"Run sandbox command: `{arguments.get('command', '')}`"
    if tool_name == "github_create_issue":
        return f"Create GitHub issue in {arguments.get('repo', '')}: \"{arguments.get('title', '')}\""
    if tool_name == "github_merge_pull_request":
        return f"Merge PR #{arguments.get('pr_number', '')} in {arguments.get('repo', '')}"
    return f"Call {tool_name} with {len(arguments)} argument(s)"
