import json
import sqlite3
from sqlalchemy.orm import Session

from app.config import settings
from app.models import PolicyRule, SandboxGitHubIssue, SandboxGitHubPR


DEFAULT_POLICIES = [
    ("allow-github-reads", "github_list_*", "ALLOW", "LOW", "Read-only GitHub listing requires no approval.", 10),
    ("allow-db-reads", "db_list_*", "ALLOW", "LOW", "Database schema inspection is safe.", 10),
    ("allow-db-select", "db_query_readonly", "ALLOW", "LOW", "Read-only SELECT queries are auto-approved.", 10),
    ("allow-fs-reads", "fs_list_*", "ALLOW", "LOW", "Listing sandbox files is safe.", 10),
    ("allow-fs-read-file", "fs_read_file", "ALLOW", "LOW", "Reading sandbox files is safe.", 10),
    ("hitl-github-issue", "github_create_issue", "REQUIRE_APPROVAL", "MEDIUM", "Creating external issues requires human confirmation.", 20),
    ("hitl-github-pr", "github_create_pull_request", "REQUIRE_APPROVAL", "HIGH", "Opening pull requests requires code owner approval.", 20),
    ("hitl-github-merge", "github_merge_pull_request", "REQUIRE_APPROVAL", "CRITICAL", "Merging PRs into main requires explicit sign-off.", 20),
    ("hitl-db-mutations", "db_execute_sql", "REQUIRE_APPROVAL", "HIGH", "SQL writes/mutations require DBA or engineer approval.", 25),
    ("hitl-fs-write", "fs_write_file", "REQUIRE_APPROVAL", "HIGH", "Modifying workspace files requires review.", 30),
    ("hitl-fs-delete", "fs_delete_file", "REQUIRE_APPROVAL", "CRITICAL", "Deleting files is irreversible and gated by HITL.", 30),
    ("hitl-sys-command", "sys_run_command", "REQUIRE_APPROVAL", "HIGH", "Shell command execution requires explicit human approval.", 35),
]


def seed_gateway_and_sandbox(db: Session) -> None:
    """Initialize default policies, sandbox target database, workspace files, and GitHub state."""
    if db.query(PolicyRule).count() == 0:
        for name, pattern, action, risk, desc, prio in DEFAULT_POLICIES:
            db.add(
                PolicyRule(
                    name=name,
                    tool_pattern=pattern,
                    action=action,
                    risk_level=risk,
                    description=desc,
                    priority=prio,
                    enabled=True,
                )
            )
        db.commit()

    if db.query(SandboxGitHubIssue).count() == 0:
        db.add_all(
            [
                SandboxGitHubIssue(
                    repo="acme/payments-api",
                    number=101,
                    title="Add idempotency key validation to /v1/charges",
                    body="Prevent duplicate charges on network retries.",
                    labels_json=json.dumps(["security", "backend"]),
                    state="open",
                ),
                SandboxGitHubIssue(
                    repo="acme/payments-api",
                    number=102,
                    title="Upgrade SQLAlchemy connection pool monitoring",
                    body="Emit pool exhaustion metrics to Prometheus.",
                    labels_json=json.dumps(["observability"]),
                    state="open",
                ),
            ]
        )
        db.add(
            SandboxGitHubPR(
                repo="acme/payments-api",
                number=42,
                title="fix: enforce HMAC signature verification on webhooks",
                head_branch="fix/webhook-hmac",
                base_branch="main",
                state="open",
                merged=False,
            )
        )
        db.commit()

    # Initialize sandbox workspace files
    settings.sandbox_root.mkdir(parents=True, exist_ok=True)
    readme_file = settings.sandbox_root / "deployment_config.yaml"
    if not readme_file.exists():
        readme_file.write_text(
            "service: payments-api\n"
            "replicas: 3\n"
            "rate_limit_rps: 250\n"
            "feature_flags:\n"
            "  strict_hitl_mode: true\n",
            encoding="utf-8",
        )
    notes_file = settings.sandbox_root / "incident_runbook.md"
    if not notes_file.exists():
        notes_file.write_text(
            "# Production Incident Runbook\n\n"
            "1. Inspect active DB connections before running cleanup queries.\n"
            "2. Never run un-scoped DELETE statements without human approval.\n",
            encoding="utf-8",
        )

    # Initialize sandbox target application database
    settings.target_db_path.parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(settings.target_db_path) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                email TEXT UNIQUE NOT NULL,
                role TEXT NOT NULL,
                status TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS deployments (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                service TEXT NOT NULL,
                version TEXT NOT NULL,
                environment TEXT NOT NULL,
                healthy INTEGER NOT NULL
            )
            """
        )
        count = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
        if count == 0:
            conn.executemany(
                "INSERT INTO users (email, role, status) VALUES (?, ?, ?)",
                [
                    ("alice@acme.dev", "admin", "active"),
                    ("bob@acme.dev", "engineer", "active"),
                    ("temp-test@acme.dev", "tester", "inactive"),
                ],
            )
            conn.executemany(
                "INSERT INTO deployments (service, version, environment, healthy) VALUES (?, ?, ?, ?)",
                [
                    ("payments-api", "v2.4.1", "production", 1),
                    ("auth-gateway", "v1.9.0", "production", 1),
                    ("staging-worker", "v0.8.3-rc", "staging", 0),
                ],
            )
        conn.commit()
