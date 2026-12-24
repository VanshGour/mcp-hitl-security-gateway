import fs from 'node:fs';
import path from 'node:path';
import pg from 'pg';
import { newDb } from 'pg-mem';
import { config } from './config.js';

export interface QueryResult<T = Record<string, unknown>> {
  rows: T[];
  rowCount: number | null;
}

export interface DbClient {
  backend: 'postgresql' | 'pg_mem';
  query<T = Record<string, unknown>>(sql: string, params?: unknown[]): Promise<QueryResult<T>>;
  close(): Promise<void>;
}

export async function createDbClient(databaseUrl = config.databaseUrl): Promise<DbClient> {
  if (databaseUrl) {
    const pool = new pg.Pool({ connectionString: databaseUrl });
    await pool.query('SELECT 1');
    return {
      backend: 'postgresql',
      async query<T = Record<string, unknown>>(sql: string, params?: unknown[]) {
        const res = await pool.query(sql, params);
        return { rows: res.rows as T[], rowCount: res.rowCount };
      },
      async close() {
        await pool.end();
      },
    };
  }

  // In-memory PostgreSQL dialect engine when DATABASE_URL is not configured locally
  const mem = newDb();
  const { Pool } = mem.adapters.createPg();
  const pool = new Pool();
  return {
    backend: 'pg_mem',
    async query<T = Record<string, unknown>>(sql: string, params?: unknown[]) {
      const res = await pool.query(sql, params);
      return { rows: res.rows as T[], rowCount: res.rowCount };
    },
    async close() {
      await pool.end();
    },
  };
}

export const DEFAULT_POLICIES: Array<[string, string, string, string, string, number]> = [
  ['allow-github-reads', 'github_list_*', 'ALLOW', 'LOW', 'Read-only GitHub listing requires no approval.', 10],
  ['allow-db-reads', 'db_list_*', 'ALLOW', 'LOW', 'Database schema inspection is safe.', 10],
  ['allow-db-select', 'db_query_readonly', 'ALLOW', 'LOW', 'Read-only SELECT queries are auto-approved.', 10],
  ['allow-fs-reads', 'fs_list_*', 'ALLOW', 'LOW', 'Listing sandbox files is safe.', 10],
  ['allow-fs-read-file', 'fs_read_file', 'ALLOW', 'LOW', 'Reading sandbox files is safe.', 10],
  ['hitl-github-issue', 'github_create_issue', 'REQUIRE_APPROVAL', 'MEDIUM', 'Creating external issues requires human confirmation.', 20],
  ['hitl-github-pr', 'github_create_pull_request', 'REQUIRE_APPROVAL', 'HIGH', 'Opening pull requests requires code owner approval.', 20],
  ['hitl-github-merge', 'github_merge_pull_request', 'REQUIRE_APPROVAL', 'CRITICAL', 'Merging PRs into main requires explicit sign-off.', 20],
  ['hitl-db-mutations', 'db_execute_sql', 'REQUIRE_APPROVAL', 'HIGH', 'SQL writes/mutations require DBA or engineer approval.', 25],
  ['hitl-fs-write', 'fs_write_file', 'REQUIRE_APPROVAL', 'HIGH', 'Modifying workspace files requires review.', 30],
  ['hitl-fs-delete', 'fs_delete_file', 'REQUIRE_APPROVAL', 'CRITICAL', 'Deleting files is irreversible and gated by HITL.', 30],
  ['hitl-sys-command', 'sys_run_command', 'REQUIRE_APPROVAL', 'HIGH', 'Shell command execution requires explicit human approval.', 35],
];

export async function initAndSeedDatabase(db: DbClient, sandboxRoot = config.sandboxRoot): Promise<void> {
  await db.query(`
    CREATE TABLE IF NOT EXISTS policy_rules (
      id SERIAL PRIMARY KEY,
      name VARCHAR(128) NOT NULL UNIQUE,
      tool_pattern VARCHAR(128) NOT NULL,
      action VARCHAR(32) NOT NULL,
      risk_level VARCHAR(16) NOT NULL,
      description TEXT NOT NULL DEFAULT '',
      priority INTEGER NOT NULL DEFAULT 100,
      enabled BOOLEAN NOT NULL DEFAULT TRUE
    );

    CREATE TABLE IF NOT EXISTS approval_requests (
      id VARCHAR(64) PRIMARY KEY,
      trace_id VARCHAR(64) NOT NULL,
      client_id VARCHAR(128) NOT NULL,
      tool_name VARCHAR(128) NOT NULL,
      category VARCHAR(64) NOT NULL,
      arguments_json TEXT NOT NULL,
      args_hash VARCHAR(64) NOT NULL,
      risk_level VARCHAR(16) NOT NULL,
      policy_reason TEXT NOT NULL,
      preview_summary TEXT NOT NULL DEFAULT '',
      status VARCHAR(32) NOT NULL DEFAULT 'PENDING',
      approval_token TEXT,
      decided_by VARCHAR(128),
      decision_note TEXT NOT NULL DEFAULT '',
      decided_at TIMESTAMPTZ,
      expires_at TIMESTAMPTZ NOT NULL,
      executed_at TIMESTAMPTZ,
      result_json TEXT,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS audit_logs (
      id SERIAL PRIMARY KEY,
      trace_id VARCHAR(64) NOT NULL,
      timestamp VARCHAR(64) NOT NULL,
      actor VARCHAR(128) NOT NULL,
      client_id VARCHAR(128) NOT NULL,
      tool_name VARCHAR(128) NOT NULL,
      args_hash VARCHAR(64) NOT NULL,
      policy_decision VARCHAR(32) NOT NULL,
      approval_id VARCHAR(64),
      approver VARCHAR(128),
      execution_status VARCHAR(32) NOT NULL,
      result_summary TEXT NOT NULL DEFAULT '',
      prev_hash VARCHAR(64) NOT NULL,
      entry_hash VARCHAR(64) NOT NULL UNIQUE
    );

    CREATE TABLE IF NOT EXISTS sandbox_github_issues (
      id SERIAL PRIMARY KEY,
      repo VARCHAR(128) NOT NULL,
      number INTEGER NOT NULL,
      title VARCHAR(255) NOT NULL,
      body TEXT NOT NULL DEFAULT '',
      labels_json TEXT NOT NULL DEFAULT '[]',
      state VARCHAR(32) NOT NULL DEFAULT 'open',
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS sandbox_github_prs (
      id SERIAL PRIMARY KEY,
      repo VARCHAR(128) NOT NULL,
      number INTEGER NOT NULL,
      title VARCHAR(255) NOT NULL,
      head_branch VARCHAR(128) NOT NULL,
      base_branch VARCHAR(128) NOT NULL DEFAULT 'main',
      state VARCHAR(32) NOT NULL DEFAULT 'open',
      merged BOOLEAN NOT NULL DEFAULT FALSE,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS users (
      id SERIAL PRIMARY KEY,
      email TEXT UNIQUE NOT NULL,
      role TEXT NOT NULL,
      status TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS deployments (
      id SERIAL PRIMARY KEY,
      service TEXT NOT NULL,
      version TEXT NOT NULL,
      environment TEXT NOT NULL,
      healthy INTEGER NOT NULL
    );
  `);

  const policyCount = await db.query<{ cnt: number }>('SELECT COUNT(*)::int AS cnt FROM policy_rules');
  if ((policyCount.rows[0]?.cnt ?? 0) === 0) {
    for (const [name, pattern, action, risk, desc, prio] of DEFAULT_POLICIES) {
      await db.query(
        `INSERT INTO policy_rules (name, tool_pattern, action, risk_level, description, priority, enabled)
         VALUES ($1, $2, $3, $4, $5, $6, TRUE)`,
        [name, pattern, action, risk, desc, prio],
      );
    }
  }

  const issueCount = await db.query<{ cnt: number }>('SELECT COUNT(*)::int AS cnt FROM sandbox_github_issues');
  if ((issueCount.rows[0]?.cnt ?? 0) === 0) {
    await db.query(
      `INSERT INTO sandbox_github_issues (repo, number, title, body, labels_json, state)
       VALUES ($1, $2, $3, $4, $5, 'open'), ($6, $7, $8, $9, $10, 'open')`,
      [
        'acme/payments-api', 101, 'Add idempotency key validation to /v1/charges', 'Prevent duplicate charges on network retries.', JSON.stringify(['security', 'backend']),
        'acme/payments-api', 102, 'Upgrade PostgreSQL connection pool monitoring', 'Emit pool exhaustion metrics to Prometheus.', JSON.stringify(['observability']),
      ],
    );
    await db.query(
      `INSERT INTO sandbox_github_prs (repo, number, title, head_branch, base_branch, state, merged)
       VALUES ($1, $2, $3, $4, 'main', 'open', FALSE)`,
      ['acme/payments-api', 42, 'fix: enforce HMAC signature verification on webhooks', 'fix/webhook-hmac'],
    );
  }

  const userCount = await db.query<{ cnt: number }>('SELECT COUNT(*)::int AS cnt FROM users');
  if ((userCount.rows[0]?.cnt ?? 0) === 0) {
    await db.query(
      `INSERT INTO users (email, role, status) VALUES
       ('alice@acme.dev', 'admin', 'active'),
       ('bob@acme.dev', 'engineer', 'active'),
       ('temp-test@acme.dev', 'tester', 'inactive')`,
    );
    await db.query(
      `INSERT INTO deployments (service, version, environment, healthy) VALUES
       ('payments-api', 'v2.4.1', 'production', 1),
       ('auth-gateway', 'v1.9.0', 'production', 1),
       ('staging-worker', 'v0.8.3-rc', 'staging', 0)`,
    );
  }

  fs.mkdirSync(sandboxRoot, { recursive: true });
  const cfgPath = path.join(sandboxRoot, 'deployment_config.yaml');
  if (!fs.existsSync(cfgPath)) {
    fs.writeFileSync(
      cfgPath,
      'service: payments-api\nreplicas: 3\nrate_limit_rps: 250\nfeature_flags:\n  strict_hitl_mode: true\n',
      'utf-8',
    );
  }
  const runbookPath = path.join(sandboxRoot, 'incident_runbook.md');
  if (!fs.existsSync(runbookPath)) {
    fs.writeFileSync(
      runbookPath,
      '# Production Incident Runbook\n\n1. Inspect active DB connections before running cleanup queries.\n2. Never run un-scoped DELETE statements without human approval.\n',
      'utf-8',
    );
  }
}
