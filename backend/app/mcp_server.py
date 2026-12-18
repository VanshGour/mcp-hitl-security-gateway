import json
from typing import Any
from mcp.server.mcpserver import MCPServer

from app.database import Base, SessionLocal, engine
from app.services.gateway import submit_tool_request
from app.services.seeder import seed_gateway_and_sandbox


mcp_server = MCPServer(
    name="mcp-hitl-security-gateway",
    instructions=(
        "Policy-enforced MCP server with Human-in-the-Loop (HITL) approval gates, "
        "cryptographic argument verification, and tamper-evident audit logging."
    ),
)


async def _gated_invoke(tool_name: str, arguments: dict[str, Any]) -> str:
    """Route every MCP protocol tool call through the 6-step HITL Gateway."""
    with SessionLocal() as db:
        outcome = await submit_tool_request(
            db=db,
            client_id="mcp-protocol-host",
            tool_name=tool_name,
            arguments=arguments,
            actor="mcp-ai-agent",
            await_decision=True,
            wait_timeout_seconds=180,
        )
    return json.dumps(outcome, indent=2, default=str)


@mcp_server.tool()
async def github_list_issues(repo: str, state: str = "open") -> str:
    """List open or closed GitHub issues for a repository (LOW risk, auto-allowed)."""
    return await _gated_invoke("github_list_issues", {"repo": repo, "state": state})


@mcp_server.tool()
async def github_create_issue(repo: str, title: str, body: str = "", labels: list[str] | None = None) -> str:
    """Create a new GitHub issue in the repository (MEDIUM risk, requires HITL approval)."""
    return await _gated_invoke(
        "github_create_issue",
        {"repo": repo, "title": title, "body": body, "labels": labels or []},
    )


@mcp_server.tool()
async def github_create_pull_request(
    repo: str, title: str, head_branch: str, base_branch: str = "main"
) -> str:
    """Open a Pull Request in the repository (HIGH risk, requires HITL approval)."""
    return await _gated_invoke(
        "github_create_pull_request",
        {"repo": repo, "title": title, "head_branch": head_branch, "base_branch": base_branch},
    )


@mcp_server.tool()
async def github_merge_pull_request(repo: str, pr_number: int) -> str:
    """Merge an open Pull Request (CRITICAL risk, requires HITL approval)."""
    return await _gated_invoke("github_merge_pull_request", {"repo": repo, "pr_number": pr_number})


@mcp_server.tool()
async def db_list_tables() -> str:
    """List tables and row counts in the target application database (LOW risk)."""
    return await _gated_invoke("db_list_tables", {})


@mcp_server.tool()
async def db_query_readonly(query: str) -> str:
    """Run a read-only SQL SELECT/PRAGMA query against the target database (LOW risk)."""
    return await _gated_invoke("db_query_readonly", {"query": query})


@mcp_server.tool()
async def db_execute_sql(query: str) -> str:
    """Execute a mutating SQL statement (INSERT/UPDATE/DELETE/DDL) (HIGH/CRITICAL, requires HITL)."""
    return await _gated_invoke("db_execute_sql", {"query": query})


@mcp_server.tool()
async def fs_list_files(path: str = ".") -> str:
    """List files inside the sandboxed workspace (LOW risk)."""
    return await _gated_invoke("fs_list_files", {"path": path})


@mcp_server.tool()
async def fs_read_file(path: str) -> str:
    """Read a file inside the sandboxed workspace (LOW risk)."""
    return await _gated_invoke("fs_read_file", {"path": path})


@mcp_server.tool()
async def fs_write_file(path: str, content: str) -> str:
    """Write or overwrite a file inside the sandboxed workspace (HIGH risk, requires HITL)."""
    return await _gated_invoke("fs_write_file", {"path": path, "content": content})


@mcp_server.tool()
async def fs_delete_file(path: str) -> str:
    """Delete a file inside the sandboxed workspace (CRITICAL risk, requires HITL)."""
    return await _gated_invoke("fs_delete_file", {"path": path})


@mcp_server.tool()
async def sys_run_command(command: str) -> str:
    """Execute a shell command inside the sandboxed workspace (HIGH risk, requires HITL)."""
    return await _gated_invoke("sys_run_command", {"command": command})


def run_stdio() -> None:
    Base.metadata.create_all(bind=engine)
    with SessionLocal() as db:
        seed_gateway_and_sandbox(db)
    mcp_server.run(transport="stdio")


if __name__ == "__main__":
    run_stdio()
