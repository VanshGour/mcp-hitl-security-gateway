import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import request from 'supertest';
import { describe, expect, it } from 'vitest';
import { createApp } from '../src/app.js';
import { config } from '../src/config.js';
import { createDbClient, initAndSeedDatabase } from '../src/db.js';
import { buildMcpServer } from '../src/mcpServer.js';
import { appendAuditLog, verifyAuditChain } from '../src/services/audit.js';
import { ApprovalBroadcaster } from '../src/services/gateway.js';
import { evaluatePolicy } from '../src/services/policyEngine.js';
import { RateLimiter } from '../src/services/rateLimit.js';
import { canonicalArgsHash, signApprovalToken, verifyApprovalToken } from '../src/services/security.js';
import { TOOL_REGISTRY } from '../src/tools/registry.js';

describe('MCP HITL Security Gateway (Node.js + TypeScript + PostgreSQL)', () => {
  it('prevents TOCTOU argument tampering and rejects expired tokens', () => {
    const now = new Date('2026-12-24T12:00:00Z');
    const exp = new Date(now.getTime() + 5 * 60_000);
    const origHash = canonicalArgsHash({ query: "DELETE FROM users WHERE status = 'inactive'" });

    const token = signApprovalToken('apr-123', origHash, 'security-lead', exp);
    expect(verifyApprovalToken(token, 'apr-123', origHash, now).valid).toBe(true);

    const tamperedHash = canonicalArgsHash({ query: 'DROP TABLE users' });
    const tamperRes = verifyApprovalToken(token, 'apr-123', tamperedHash, now);
    expect(tamperRes.valid).toBe(false);
    expect(tamperRes.reason).toContain('TOCTOU');

    const expRes = verifyApprovalToken(token, 'apr-123', origHash, new Date(exp.getTime() + 1000));
    expect(expRes.valid).toBe(false);
    expect(expRes.reason.toLowerCase()).toContain('expired');
  });

  it('registers all 12 tools on official @modelcontextprotocol/sdk McpServer', async () => {
    const db = await createDbClient('');
    await initAndSeedDatabase(db, fs.mkdtempSync(path.join(os.tmpdir(), 'mcp-sdk-')));
    const mcp = buildMcpServer(db);
    expect(mcp).toBeDefined();
    expect(Object.keys(TOOL_REGISTRY)).toHaveLength(12);
    await db.close();
  });

  it('enforces RateLimiter per-client quota', async () => {
    const limiter = new RateLimiter('', 3);
    expect(await limiter.allow('agent-a')).toEqual({ allowed: true, remaining: 2 });
    expect(await limiter.allow('agent-a')).toEqual({ allowed: true, remaining: 1 });
    expect(await limiter.allow('agent-a')).toEqual({ allowed: true, remaining: 0 });
    expect(await limiter.allow('agent-a')).toEqual({ allowed: false, remaining: 0 });
    expect(await limiter.allow('agent-b')).toEqual({ allowed: true, remaining: 2 });
  });

  it('enforces policy risk tiers, hard guardrails, JWT auth, TOCTOU block, and SHA-256 audit chain', async () => {
    const sandbox = fs.mkdtempSync(path.join(os.tmpdir(), 'hitl-sandbox-'));
    const db = await createDbClient('');
    await initAndSeedDatabase(db, sandbox);
    const app = createApp(db, new ApprovalBroadcaster(), { sandboxRoot: sandbox, limiter: new RateLimiter('', 200) });

    // Policy unit assertions
    expect((await evaluatePolicy(db, 'db_query_readonly', { query: 'SELECT * FROM users' }, sandbox)).action).toBe('ALLOW');
    expect((await evaluatePolicy(db, 'fs_read_file', { path: '../../.env' }, sandbox)).action).toBe('DENY');
    expect((await evaluatePolicy(db, 'sys_run_command', { command: 'rm -rf /' }, sandbox)).action).toBe('DENY');
    const ddl = await evaluatePolicy(db, 'db_execute_sql', { query: 'DROP TABLE users' }, sandbox);
    expect(ddl.action).toBe('REQUIRE_APPROVAL');
    expect(ddl.risk_level).toBe('CRITICAL');

    // 1. Low-risk PostgreSQL read auto-executes
    const readRes = await request(app)
      .post('/api/mcp/invoke')
      .send({ tool_name: 'db_query_readonly', arguments: { query: 'SELECT email FROM users' } });
    expect(readRes.status).toBe(200);
    expect(readRes.body.status).toBe('EXECUTED');
    expect(readRes.body.result.rows).toHaveLength(3);

    // 2. Path traversal is hard-DENIED
    const denyRes = await request(app)
      .post('/api/mcp/invoke')
      .send({ tool_name: 'fs_read_file', arguments: { path: '../../.env' } });
    expect(denyRes.status).toBe(200);
    expect(denyRes.body.status).toBe('DENIED');

    // 3. Mutating SQL pauses for HITL approval
    const mutRes = await request(app)
      .post('/api/mcp/invoke')
      .send({ tool_name: 'db_execute_sql', arguments: { query: "DELETE FROM users WHERE status = 'inactive'" } });
    expect(mutRes.status).toBe(200);
    expect(mutRes.body.status).toBe('PENDING_APPROVAL');
    const approvalId = mutRes.body.approval_id as string;

    // 4. Unauthenticated approval returns 401
    const unauth = await request(app).post(`/api/approvals/${approvalId}/decide`).send({ decision: 'APPROVE' });
    expect(unauth.status).toBe(401);

    // 5. Authenticate via JWT and test TOCTOU block
    const login = await request(app)
      .post('/api/auth/login')
      .send({ username: config.demoReviewerUsername, password: config.demoReviewerPassword });
    expect(login.status).toBe(200);
    const jwtToken = login.body.access_token as string;

    const tamper = await request(app)
      .post(`/api/approvals/${approvalId}/decide`)
      .set('Authorization', `Bearer ${jwtToken}`)
      .send({ decision: 'APPROVE', tampered_arguments: { query: 'DROP TABLE users' } });
    expect(tamper.status).toBe(400);
    expect(String(tamper.body.detail)).toContain('TOCTOU');

    // 6. Re-submit and legitimately approve execution
    const mut2 = await request(app)
      .post('/api/mcp/invoke')
      .send({ tool_name: 'db_execute_sql', arguments: { query: "DELETE FROM users WHERE status = 'inactive'" } });
    const aprId2 = mut2.body.approval_id as string;

    const approved = await request(app)
      .post(`/api/approvals/${aprId2}/decide`)
      .set('Authorization', `Bearer ${jwtToken}`)
      .send({ decision: 'APPROVE', note: 'Verified inactive cleanup' });
    expect(approved.status).toBe(200);
    expect(approved.body.status).toBe('EXECUTED');
    expect(approved.body.result.affected_rows).toBe(1);

    // 7. Verify intact SHA-256 audit chain, then confirm tamper detection
    const verifyOk = await request(app).get('/api/audit/verify');
    expect(verifyOk.status).toBe(200);
    expect(verifyOk.body.valid).toBe(true);
    expect(verifyOk.body.total_entries).toBeGreaterThanOrEqual(4);

    await db.query("UPDATE audit_logs SET result_summary = 'tampered' WHERE id = 1");
    const broken = await verifyAuditChain(db);
    expect(broken.valid).toBe(false);
    expect(broken.broken_at_id).toBe(1);

    // Also test empty audit chain edge case
    const emptyDb = await createDbClient('');
    await initAndSeedDatabase(emptyDb, sandbox);
    const emptyVerify = await verifyAuditChain(emptyDb);
    expect(emptyVerify.valid).toBe(true);
    expect(emptyVerify.head_hash).toBe('GENESIS');

    await appendAuditLog(emptyDb, {
      traceId: 'tr-x',
      actor: 'agent',
      clientId: 'cli',
      toolName: 'db_list_tables',
      argsHash: 'abc',
      policyDecision: 'ALLOW',
      executionStatus: 'EXECUTED',
      resultSummary: 'ok',
    });
    expect((await verifyAuditChain(emptyDb)).total_entries).toBe(1);

    // 8. Enforce REJECT flow and single-use gate on already-decided requests
    const rejSubmit = await request(app)
      .post('/api/mcp/invoke')
      .send({ tool_name: 'fs_delete_file', arguments: { path: 'incident_runbook.md' } });
    expect(rejSubmit.status).toBe(200);
    expect(rejSubmit.body.status).toBe('PENDING_APPROVAL');
    const rejId = rejSubmit.body.approval_id as string;

    const rejected = await request(app)
      .post(`/api/approvals/${rejId}/decide`)
      .set('Authorization', `Bearer ${jwtToken}`)
      .send({ decision: 'REJECT', note: 'Keep runbook intact' });
    expect(rejected.status).toBe(200);
    expect(rejected.body.status).toBe('REJECTED');

    const replayAfterReject = await request(app)
      .post(`/api/approvals/${rejId}/decide`)
      .set('Authorization', `Bearer ${jwtToken}`)
      .send({ decision: 'APPROVE', note: 'Attempt replay' });
    expect(replayAfterReject.status).toBe(400);
    expect(String(replayAfterReject.body.detail)).toContain('single-use gate');

    await emptyDb.close();
    await db.close();
    fs.rmSync(sandbox, { recursive: true, force: true });
  });

  it('differentiates SQL mutation vs critical DDL risk tiers and defaults unknown tools safely', async () => {
    const sandbox = fs.mkdtempSync(path.join(os.tmpdir(), 'hitl-policy-'));
    const db = await createDbClient('');
    await initAndSeedDatabase(db, sandbox);

    const scopedDelete = await evaluatePolicy(
      db,
      'db_execute_sql',
      { query: 'DELETE FROM users WHERE id = 5' },
      sandbox,
    );
    expect(scopedDelete.action).toBe('REQUIRE_APPROVAL');
    expect(scopedDelete.risk_level).toBe('HIGH');
    expect(scopedDelete.matched_rule).toBe('builtin:sql-mutation-guard');

    const unscopedDelete = await evaluatePolicy(
      db,
      'db_execute_sql',
      { query: 'DELETE FROM users;' },
      sandbox,
    );
    expect(unscopedDelete.action).toBe('REQUIRE_APPROVAL');
    expect(unscopedDelete.risk_level).toBe('CRITICAL');
    expect(unscopedDelete.matched_rule).toBe('builtin:sql-destructive-guard');

    const unknownTool = await evaluatePolicy(db, 'custom_unregistered_tool', {}, sandbox);
    expect(unknownTool.action).toBe('REQUIRE_APPROVAL');
    expect(unknownTool.risk_level).toBe('HIGH');
    expect(unknownTool.matched_rule).toBe('builtin:fail-safe-default');

    await db.close();
    fs.rmSync(sandbox, { recursive: true, force: true });
  });
});
