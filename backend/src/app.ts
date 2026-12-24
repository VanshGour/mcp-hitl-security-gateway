import cors from 'cors';
import express, { type NextFunction, type Request, type Response } from 'express';
import { z } from 'zod';
import { config } from './config.js';
import type { DbClient } from './db.js';
import { verifyAuditChain, type AuditEntryRow } from './services/audit.js';
import { SCENARIOS, runAgentWorkflow } from './services/agentSimulator.js';
import {
  ApprovalBroadcaster,
  decideApproval,
  serializeApproval,
  submitToolRequest,
  type ApprovalRow,
} from './services/gateway.js';
import { rateLimiter, type RateLimiter } from './services/rateLimit.js';
import { createUserJwt, decodeUserJwt, type ReviewerClaims } from './services/security.js';
import { TOOL_REGISTRY } from './tools/registry.js';

interface AuthenticatedRequest extends Request {
  reviewer?: ReviewerClaims;
}

const LoginSchema = z.object({
  username: z.string().min(1),
  password: z.string().min(1),
});

const McpInvokeSchema = z.object({
  tool_name: z.string().min(1),
  arguments: z.record(z.unknown()).default({}),
  client_id: z.string().default('mcp-web-client'),
  actor: z.string().default('ai-assistant'),
});

const AgentRunSchema = z.object({
  scenario_id: z.string().optional(),
  custom_prompt: z.string().optional(),
});

const DecisionSchema = z.object({
  decision: z.enum(['APPROVE', 'REJECT']),
  note: z.string().default(''),
  tampered_arguments: z.record(z.unknown()).optional(),
});

const PolicyCreateSchema = z.object({
  name: z.string().min(2).max(128),
  tool_pattern: z.string().min(1).max(128),
  action: z.enum(['ALLOW', 'REQUIRE_APPROVAL', 'DENY']),
  risk_level: z.enum(['LOW', 'MEDIUM', 'HIGH', 'CRITICAL']),
  description: z.string().default(''),
  priority: z.number().int().default(50),
});

const PolicyUpdateSchema = z.object({
  action: z.enum(['ALLOW', 'REQUIRE_APPROVAL', 'DENY']).optional(),
  risk_level: z.enum(['LOW', 'MEDIUM', 'HIGH', 'CRITICAL']).optional(),
  enabled: z.boolean().optional(),
  description: z.string().optional(),
});

function requireAuthenticatedReviewer(req: AuthenticatedRequest, res: Response, next: NextFunction): void {
  const auth = req.headers.authorization;
  if (!auth || !auth.startsWith('Bearer ')) {
    res.status(401).json({ detail: 'Authentication required to approve or reject MCP tool calls.' });
    return;
  }
  const token = auth.slice(7).trim();
  try {
    const claims = decodeUserJwt(token);
    if (claims.role !== 'reviewer' && claims.role !== 'admin') {
      res.status(403).json({ detail: 'Insufficient role for HITL approval.' });
      return;
    }
    req.reviewer = claims;
    next();
  } catch (err: unknown) {
    const msg = err instanceof Error ? err.message : String(err);
    res.status(401).json({ detail: `Invalid or expired session token: ${msg}` });
  }
}

export function createApp(
  db: DbClient,
  broadcaster = new ApprovalBroadcaster(),
  opts?: { sandboxRoot?: string; limiter?: RateLimiter },
) {
  const app = express();
  const sandboxRoot = opts?.sandboxRoot ?? config.sandboxRoot;
  const limiter = opts?.limiter ?? rateLimiter;

  app.use(cors({ origin: config.corsOrigins, credentials: true }));
  app.use(express.json({ limit: '1mb' }));

  app.get('/api/health', (_req, res) => {
    res.json({
      status: 'ok',
      service: config.appName,
      runtime: 'nodejs-typescript',
      db_backend: db.backend,
      mcp_tools: Object.keys(TOOL_REGISTRY).length,
      rate_limiter: limiter.backendName,
    });
  });

  app.post('/api/auth/login', (req, res) => {
    const parsed = LoginSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ detail: 'Invalid login payload.' });
      return;
    }
    if (
      parsed.data.username !== config.demoReviewerUsername ||
      parsed.data.password !== config.demoReviewerPassword
    ) {
      res.status(401).json({ detail: 'Invalid reviewer credentials.' });
      return;
    }
    const token = createUserJwt(parsed.data.username, 'reviewer');
    res.json({
      access_token: token,
      token_type: 'bearer',
      username: parsed.data.username,
      role: 'reviewer',
    });
  });

  app.get('/api/tools', (_req, res) => {
    res.json(
      Object.values(TOOL_REGISTRY).map((spec) => ({
        name: spec.name,
        category: spec.category,
        description: spec.description,
        default_risk: spec.default_risk,
        input_schema: spec.jsonSchema,
      })),
    );
  });

  app.post('/api/mcp/invoke', async (req, res) => {
    const parsed = McpInvokeSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ detail: parsed.error.issues[0]?.message ?? 'Invalid MCP invoke request.' });
      return;
    }
    const rl = await limiter.allow(parsed.data.client_id);
    if (!rl.allowed) {
      res.status(429).json({ detail: 'Rate limit exceeded for MCP client.' });
      return;
    }
    try {
      const outcome = await submitToolRequest(db, broadcaster, {
        clientId: parsed.data.client_id,
        toolName: parsed.data.tool_name,
        arguments: parsed.data.arguments,
        actor: parsed.data.actor,
        awaitDecision: false,
        sandboxRoot,
      });
      res.json(outcome);
    } catch (err: unknown) {
      res.status(400).json({ detail: err instanceof Error ? err.message : String(err) });
    }
  });

  app.get('/api/agent/scenarios', (_req, res) => {
    res.json(
      Object.entries(SCENARIOS).map(([id, info]) => ({
        id,
        title: info.title,
        prompt: info.prompt,
        step_count: info.steps.length,
      })),
    );
  });

  app.post('/api/agent/run', async (req, res) => {
    const parsed = AgentRunSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ detail: 'Invalid agent run payload.' });
      return;
    }
    try {
      const out = await runAgentWorkflow(db, broadcaster, {
        scenarioId: parsed.data.scenario_id,
        customPrompt: parsed.data.custom_prompt,
        sandboxRoot,
      });
      res.json(out);
    } catch (err: unknown) {
      res.status(400).json({ detail: err instanceof Error ? err.message : String(err) });
    }
  });

  app.get('/api/approvals', async (req, res) => {
    const statusFilter = typeof req.query.status === 'string' ? req.query.status.toUpperCase() : null;
    const result = statusFilter
      ? await db.query<ApprovalRow>(
          'SELECT * FROM approval_requests WHERE status = $1 ORDER BY created_at DESC LIMIT 100',
          [statusFilter],
        )
      : await db.query<ApprovalRow>('SELECT * FROM approval_requests ORDER BY created_at DESC LIMIT 100');
    res.json(result.rows.map(serializeApproval));
  });

  app.post('/api/approvals/:approvalId/decide', requireAuthenticatedReviewer, async (req: AuthenticatedRequest, res) => {
    const parsed = DecisionSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ detail: parsed.error.issues[0]?.message ?? 'Invalid decision payload.' });
      return;
    }
    try {
      const updated = await decideApproval(db, broadcaster, {
        approvalId: String(req.params.approvalId),
        decision: parsed.data.decision,
        approver: req.reviewer!.sub,
        note: parsed.data.note,
        tamperedArgs: parsed.data.tampered_arguments,
        sandboxRoot,
      });
      res.json(updated);
    } catch (err: unknown) {
      res.status(400).json({ detail: err instanceof Error ? err.message : String(err) });
    }
  });

  app.get('/api/policies', async (_req, res) => {
    const result = await db.query('SELECT * FROM policy_rules ORDER BY priority ASC, id ASC');
    res.json(result.rows);
  });

  app.post('/api/policies', async (req, res) => {
    const parsed = PolicyCreateSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ detail: parsed.error.issues[0]?.message ?? 'Invalid policy payload.' });
      return;
    }
    const { name, tool_pattern, action, risk_level, description, priority } = parsed.data;
    const inserted = await db.query(
      `INSERT INTO policy_rules (name, tool_pattern, action, risk_level, description, priority, enabled)
       VALUES ($1, $2, $3, $4, $5, $6, TRUE) RETURNING *`,
      [name, tool_pattern, action, risk_level, description, priority],
    );
    res.json(inserted.rows[0]);
  });

  app.patch('/api/policies/:policyId', async (req, res) => {
    const parsed = PolicyUpdateSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ detail: 'Invalid policy update payload.' });
      return;
    }
    const policyId = Number.parseInt(String(req.params.policyId), 10);
    const existing = await db.query<{
      id: number;
      action: string;
      risk_level: string;
      enabled: boolean;
      description: string;
    }>('SELECT * FROM policy_rules WHERE id = $1', [policyId]);
    if (existing.rows.length === 0) {
      res.status(404).json({ detail: 'Policy rule not found' });
      return;
    }
    const cur = existing.rows[0];
    const updated = await db.query(
      `UPDATE policy_rules SET action = $1, risk_level = $2, enabled = $3, description = $4 WHERE id = $5 RETURNING *`,
      [
        parsed.data.action ?? cur.action,
        parsed.data.risk_level ?? cur.risk_level,
        parsed.data.enabled ?? cur.enabled,
        parsed.data.description ?? cur.description,
        policyId,
      ],
    );
    res.json(updated.rows[0]);
  });

  app.get('/api/audit', async (req, res) => {
    const limit = Math.min(200, Math.max(1, Number.parseInt(String(req.query.limit ?? '100'), 10) || 100));
    const result = await db.query<AuditEntryRow>('SELECT * FROM audit_logs ORDER BY id DESC LIMIT $1', [limit]);
    res.json(result.rows);
  });

  app.get('/api/audit/verify', async (_req, res) => {
    const result = await verifyAuditChain(db);
    res.json(result);
  });

  app.get('/api/metrics', async (_req, res) => {
    const [pending, executed, rejected, blocked, totalAudit, chain] = await Promise.all([
      db.query<{ cnt: number }>("SELECT COUNT(*)::int AS cnt FROM approval_requests WHERE status = 'PENDING'"),
      db.query<{ cnt: number }>("SELECT COUNT(*)::int AS cnt FROM approval_requests WHERE status = 'EXECUTED'"),
      db.query<{ cnt: number }>("SELECT COUNT(*)::int AS cnt FROM approval_requests WHERE status = 'REJECTED'"),
      db.query<{ cnt: number }>("SELECT COUNT(*)::int AS cnt FROM audit_logs WHERE execution_status = 'BLOCKED'"),
      db.query<{ cnt: number }>('SELECT COUNT(*)::int AS cnt FROM audit_logs'),
      verifyAuditChain(db),
    ]);

    res.json({
      pending_approvals: pending.rows[0]?.cnt ?? 0,
      approved_executions: executed.rows[0]?.cnt ?? 0,
      rejected_requests: rejected.rows[0]?.cnt ?? 0,
      blocked_policy_violations: blocked.rows[0]?.cnt ?? 0,
      total_audit_events: totalAudit.rows[0]?.cnt ?? 0,
      audit_chain_valid: chain.valid,
    });
  });

  app.get('/api/mcp/config', (_req, res) => {
    res.json({
      server_name: 'mcp-hitl-security-gateway',
      stdio_command: 'npm run mcp:stdio',
      tool_count: Object.keys(TOOL_REGISTRY).length,
    });
  });

  return app;
}
