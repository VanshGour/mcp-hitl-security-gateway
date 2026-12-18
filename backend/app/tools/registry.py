from dataclasses import dataclass
from typing import Any, Awaitable, Callable, Type
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.tools import database_tools, github_tools, system_tools


class GitHubListIssuesArgs(BaseModel):
    repo: str = Field(..., min_length=1, description="Repository in owner/name format")
    state: str = Field(default="open", pattern="^(open|closed|all)$")


class GitHubCreateIssueArgs(BaseModel):
    repo: str = Field(..., min_length=1)
    title: str = Field(..., min_length=3, max_length=255)
    body: str = Field(default="")
    labels: list[str] = Field(default_factory=list)


class GitHubCreatePRArgs(BaseModel):
    repo: str = Field(..., min_length=1)
    title: str = Field(..., min_length=3, max_length=255)
    head_branch: str = Field(..., min_length=1)
    base_branch: str = Field(default="main")


class GitHubMergePRArgs(BaseModel):
    repo: str = Field(..., min_length=1)
    pr_number: int = Field(..., ge=1)


class EmptyArgs(BaseModel):
    pass


class SqlQueryArgs(BaseModel):
    query: str = Field(..., min_length=4, max_length=4000)


class FsPathArgs(BaseModel):
    path: str = Field(default=".")


class FsWriteArgs(BaseModel):
    path: str = Field(..., min_length=1)
    content: str = Field(...)


class SysCommandArgs(BaseModel):
    command: str = Field(..., min_length=1, max_length=500)


@dataclass(frozen=True)
class ToolSpec:
    name: str
    category: str  # github | database | filesystem | system
    description: str
    default_risk: str
    args_model: Type[BaseModel]
    needs_db: bool
    handler: Callable[..., Awaitable[dict[str, Any]]]


TOOL_REGISTRY: dict[str, ToolSpec] = {
    "github_list_issues": ToolSpec(
        name="github_list_issues",
        category="github",
        description="List open or closed GitHub issues for a repository.",
        default_risk="LOW",
        args_model=GitHubListIssuesArgs,
        needs_db=True,
        handler=github_tools.github_list_issues,
    ),
    "github_create_issue": ToolSpec(
        name="github_create_issue",
        category="github",
        description="Create a new GitHub issue in the specified repository (requires HITL approval).",
        default_risk="MEDIUM",
        args_model=GitHubCreateIssueArgs,
        needs_db=True,
        handler=github_tools.github_create_issue,
    ),
    "github_create_pull_request": ToolSpec(
        name="github_create_pull_request",
        category="github",
        description="Open a new Pull Request from head_branch to base_branch (requires HITL approval).",
        default_risk="HIGH",
        args_model=GitHubCreatePRArgs,
        needs_db=True,
        handler=github_tools.github_create_pull_request,
    ),
    "github_merge_pull_request": ToolSpec(
        name="github_merge_pull_request",
        category="github",
        description="Merge a Pull Request into base branch (critical HITL gate).",
        default_risk="CRITICAL",
        args_model=GitHubMergePRArgs,
        needs_db=True,
        handler=github_tools.github_merge_pull_request,
    ),
    "db_list_tables": ToolSpec(
        name="db_list_tables",
        category="database",
        description="List tables, columns, and row counts in the target application database.",
        default_risk="LOW",
        args_model=EmptyArgs,
        needs_db=False,
        handler=database_tools.db_list_tables,
    ),
    "db_query_readonly": ToolSpec(
        name="db_query_readonly",
        category="database",
        description="Execute a read-only SQL SELECT/PRAGMA query against the target database.",
        default_risk="LOW",
        args_model=SqlQueryArgs,
        needs_db=False,
        handler=database_tools.db_query_readonly,
    ),
    "db_execute_sql": ToolSpec(
        name="db_execute_sql",
        category="database",
        description="Execute a state-mutating SQL statement (INSERT/UPDATE/DELETE/DDL) after HITL approval.",
        default_risk="HIGH",
        args_model=SqlQueryArgs,
        needs_db=False,
        handler=database_tools.db_execute_sql,
    ),
    "fs_list_files": ToolSpec(
        name="fs_list_files",
        category="filesystem",
        description="List files and directories inside the sandboxed workspace.",
        default_risk="LOW",
        args_model=FsPathArgs,
        needs_db=False,
        handler=system_tools.fs_list_files,
    ),
    "fs_read_file": ToolSpec(
        name="fs_read_file",
        category="filesystem",
        description="Read a file inside the sandboxed workspace.",
        default_risk="LOW",
        args_model=FsPathArgs,
        needs_db=False,
        handler=system_tools.fs_read_file,
    ),
    "fs_write_file": ToolSpec(
        name="fs_write_file",
        category="filesystem",
        description="Create or overwrite a file inside the sandboxed workspace (requires HITL approval).",
        default_risk="HIGH",
        args_model=FsWriteArgs,
        needs_db=False,
        handler=system_tools.fs_write_file,
    ),
    "fs_delete_file": ToolSpec(
        name="fs_delete_file",
        category="filesystem",
        description="Delete a file inside the sandboxed workspace (critical HITL gate).",
        default_risk="CRITICAL",
        args_model=FsPathArgs,
        needs_db=False,
        handler=system_tools.fs_delete_file,
    ),
    "sys_run_command": ToolSpec(
        name="sys_run_command",
        category="system",
        description="Execute a shell command inside the sandboxed workspace (requires HITL approval).",
        default_risk="HIGH",
        args_model=SysCommandArgs,
        needs_db=False,
        handler=system_tools.sys_run_command,
    ),
}


def validate_and_normalize_args(tool_name: str, raw_args: dict[str, Any]) -> tuple[ToolSpec, dict[str, Any]]:
    """Step 2 of HITL Workflow: Validate tool existence and Pydantic argument schema."""
    spec = TOOL_REGISTRY.get(tool_name)
    if not spec:
        raise ValueError(f"Unknown MCP tool '{tool_name}'.")
    validated = spec.args_model.model_validate(raw_args or {})
    return spec, validated.model_dump()


async def execute_tool_handler(db: Session, spec: ToolSpec, normalized_args: dict[str, Any]) -> dict[str, Any]:
    """Invoke the validated tool handler safely."""
    if spec.needs_db:
        return await spec.handler(db, **normalized_args)
    return await spec.handler(**normalized_args)
