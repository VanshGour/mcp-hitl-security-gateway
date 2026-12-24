import crypto from 'node:crypto';
import type { WebSocket } from 'ws';
import { config } from '../config.js';
import type { DbClient } from '../db.js';
import { executeToolHandler, validateAndNormalizeArgs } from '../tools/registry.js';
import { appendAuditLog } from './audit.js';
import { evaluatePolicy } from './policyEngine.js';
import { canonicalArgsHash, signApprovalToken, verifyApprovalToken } from './security.js';

export class ApprovalBroadcaster {
  private connections = new Set<WebSocket>();

  add(ws: WebSocket): void {
    this.connections.add(ws);
    ws.on('close', () => {
      this.connections.delete(ws);
    });
    ws.on('error', () => {
      this.connections.delete(ws);
    });
  }

  get clientCount(): number {
    return this.connections.size;
  }

  broadcast(eventType: string, payload: Record<string, unknown>): void {
    if (this.connections.size === 0) return;
    const message = JSON.stringify({ event: eventType, data: payload });
    for (const ws of this.connections) {
      if (ws.readyState === 1) {
        try {
          ws.send(message);
        } catch {
          this.connections.delete(ws);
        }
      } else {
        this.connections.delete(ws);
      }
    }
  }
}

export interface ApprovalRow {
  id: string;
  trace_id: string;
  client_id: string;
  tool_name: string;
  category: string;
  arguments_json: string;
  args_hash: string;
  risk_level: string;
  policy_reason: string;
  preview_summary: string;
  status: string;
  approval_token: string | null;
  decided_by: string | null;
  decision_note: string;
  decided_at: Date | string | null;
  expires_at: Date | string;
  executed_at: Date | string | null;
  result_json: string | null;
  created_at: Date | string;
}

function toIso(val: Date | string | null | undefined): string | null {
  if (!val) return null;
  return val instanceof Date ? val.toISOString() : new Date(val).toISOString();
}

export function serializeApproval(row: ApprovalRow): Record<string, unknown> {
  return {
    id: row.id,
    trace_id: row.trace_id,
    client_id: row.client_id,
    tool_name: row.tool_name,
    category: row.category,
    arguments: JSON.parse(row.arguments_json || '{}'),
    args_hash: row.args_hash,
    risk_level: row.risk_level,
    policy_reason: row.policy_reason,
    preview_summary: row.preview_summary,
    status: row.status,
    decided_by: row.decided_by,
    decision_note: row.decision_note,
    decided_at: toIso(row.decided_at),
    expires_at: toIso(row.expires_at),
    executed_at: toIso(row.executed_at),
    result: row.result_json ? JSON.parse(row.result_json) : null,
    created_at: toIso(row.created_at),
  };
}

export async function submitToolRequest(
  db: DbClient,
  broadcaster: ApprovalBroadcaster,
  input: {
    clientId: string;
    toolName: string;
    arguments: Record<string, unknown>;
    actor?: string;
    awaitDecision?: boolean;
    waitTimeoutSeconds?: number;
    sandboxRoot?: string;
  },
): Promise<Record<string, unknown>> {
  const actor = input.actor ?? 'ai-agent';
  const sandboxRoot = input.sandboxRoot ?? config.sandboxRoot;
  const traceId = `tr-${crypto.randomBytes(5).toString('hex')}`;

  // Step 2: Validate tool & Zod schema
  const { spec, normalizedArgs } = validateAndNormalizeArgs(input.toolName, input.arguments);
  const argsHash = canonicalArgsHash(normalizedArgs);

  // Step 3: Risk policy evaluation
  const policy = await evaluatePolicy(db, input.toolName, normalizedArgs, sandboxRoot);

  if (policy.action === 'DENY') {
    await appendAuditLog(db, {
      traceId,
      actor,
      clientId: input.clientId,
      toolName: input.toolName,
      argsHash,
      policyDecision: 'DENY',
      executionStatus: 'BLOCKED',
      resultSummary: policy.reason,
    });
    broadcaster.broadcast('audit_updated', { trace_id: traceId });
    return {
      trace_id: traceId,
      status: 'DENIED',
      tool_name: input.toolName,
      risk_level: policy.risk_level,
      policy_reason: policy.reason,
      matched_rule: policy.matched_rule,
      args_hash: argsHash,
    };
  }

  if (policy.action === 'ALLOW') {
    const result = await executeToolHandler(db, spec, normalizedArgs, sandboxRoot);
    await appendAuditLog(db, {
      traceId,
      actor,
      clientId: input.clientId,
      toolName: input.toolName,
      argsHash,
      policyDecision: 'ALLOW',
      executionStatus: 'EXECUTED',
      resultSummary: JSON.stringify(result).slice(0, 300),
    });
    broadcaster.broadcast('audit_updated', { trace_id: traceId });
    return {
      trace_id: traceId,
      status: 'EXECUTED',
      tool_name: input.toolName,
      risk_level: policy.risk_level,
      policy_reason: policy.reason,
      matched_rule: policy.matched_rule,
      args_hash: argsHash,
      result,
    };
  }

  // Step 4: Create HITL Approval Request
  const now = new Date();
  const expiresAt = new Date(now.getTime() + config.approvalTtlSeconds * 1000);
  const approvalId = `apr-${crypto.randomBytes(6).toString('hex')}`;

  const inserted = await db.query<ApprovalRow>(
    `INSERT INTO approval_requests
      (id, trace_id, client_id, tool_name, category, arguments_json, args_hash, risk_level, policy_reason, preview_summary, status, expires_at, created_at)
     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, 'PENDING', $11, $12)
     RETURNING *`,
    [
      approvalId,
      traceId,
      input.clientId,
      input.toolName,
      spec.category,
      JSON.stringify(normalizedArgs),
      argsHash,
      policy.risk_level,
      policy.reason,
      policy.preview_summary,
      expiresAt,
      now,
    ],
  );

  const reqRow = inserted.rows[0];
  const serialized = serializeApproval(reqRow);
  broadcaster.broadcast('approval_created', serialized);

  if (!input.awaitDecision) {
    return {
      trace_id: traceId,
      status: 'PENDING_APPROVAL',
      approval_id: approvalId,
      tool_name: input.toolName,
      risk_level: policy.risk_level,
      policy_reason: policy.reason,
      matched_rule: policy.matched_rule,
      args_hash: argsHash,
      expires_at: expiresAt.toISOString(),
    };
  }

  const waitSec = input.waitTimeoutSeconds ?? 120;
  const deadline = Date.now() + waitSec * 1000;
  while (Date.now() < deadline) {
    await new Promise((resolve) => setTimeout(resolve, 500));
    const check = await db.query<ApprovalRow>('SELECT * FROM approval_requests WHERE id = $1', [approvalId]);
    const latest = check.rows[0];
    if (!latest) break;
    if (['EXECUTED', 'REJECTED', 'FAILED', 'EXPIRED'].includes(latest.status)) {
      return {
        trace_id: latest.trace_id,
        status: latest.status,
        approval_id: latest.id,
        tool_name: latest.tool_name,
        risk_level: latest.risk_level,
        decided_by: latest.decided_by,
        decision_note: latest.decision_note,
        result: latest.result_json ? JSON.parse(latest.result_json) : null,
      };
    }
  }

  await db.query('UPDATE approval_requests SET status = $1 WHERE id = $2', ['EXPIRED', approvalId]);
  await appendAuditLog(db, {
    traceId,
    actor,
    clientId: input.clientId,
    toolName: input.toolName,
    argsHash,
    policyDecision: 'REQUIRE_APPROVAL',
    approvalId,
    executionStatus: 'EXPIRED',
    resultSummary: 'Approval request timed out waiting for human decision.',
  });
  return {
    trace_id: traceId,
    status: 'EXPIRED',
    approval_id: approvalId,
    tool_name: input.toolName,
    policy_reason: 'Timed out waiting for human decision.',
  };
}

export async function decideApproval(
  db: DbClient,
  broadcaster: ApprovalBroadcaster,
  input: {
    approvalId: string;
    decision: 'APPROVE' | 'REJECT';
    approver: string;
    note?: string;
    tamperedArgs?: Record<string, unknown>;
    sandboxRoot?: string;
  },
): Promise<Record<string, unknown>> {
  const existing = await db.query<ApprovalRow>('SELECT * FROM approval_requests WHERE id = $1', [input.approvalId]);
  const reqRow = existing.rows[0];
  if (!reqRow) {
    throw new Error('Approval request not found.');
  }
  if (reqRow.status !== 'PENDING') {
    throw new Error(`Approval request is already '${reqRow.status}' (single-use gate).`);
  }

  const now = new Date();
  const exp = new Date(reqRow.expires_at);
  if (now.getTime() > exp.getTime()) {
    const expired = await db.query<ApprovalRow>(
      'UPDATE approval_requests SET status = $1, decided_at = $2 WHERE id = $3 RETURNING *',
      ['EXPIRED', now, reqRow.id],
    );
    await appendAuditLog(db, {
      traceId: reqRow.trace_id,
      actor: 'system',
      clientId: reqRow.client_id,
      toolName: reqRow.tool_name,
      argsHash: reqRow.args_hash,
      policyDecision: 'REQUIRE_APPROVAL',
      approvalId: reqRow.id,
      executionStatus: 'EXPIRED',
      resultSummary: 'Approval window expired before decision.',
    });
    broadcaster.broadcast('approval_updated', serializeApproval(expired.rows[0]));
    throw new Error('Approval request expired.');
  }

  const note = input.note ?? '';
  if (input.decision === 'REJECT') {
    const updated = await db.query<ApprovalRow>(
      'UPDATE approval_requests SET status = $1, decided_by = $2, decision_note = $3, decided_at = $4 WHERE id = $5 RETURNING *',
      ['REJECTED', input.approver, note, now, reqRow.id],
    );
    await appendAuditLog(db, {
      traceId: reqRow.trace_id,
      actor: input.approver,
      clientId: reqRow.client_id,
      toolName: reqRow.tool_name,
      argsHash: reqRow.args_hash,
      policyDecision: 'REQUIRE_APPROVAL',
      approvalId: reqRow.id,
      approver: input.approver,
      executionStatus: 'REJECTED',
      resultSummary: note || 'Rejected by authenticated reviewer.',
    });
    const serialized = serializeApproval(updated.rows[0]);
    broadcaster.broadcast('approval_updated', serialized);
    return serialized;
  }

  // Sign single-use approval token bound to canonical reqRow.args_hash
  const signedToken = signApprovalToken(reqRow.id, reqRow.args_hash, input.approver, exp);
  const execArgs = input.tamperedArgs ?? (JSON.parse(reqRow.arguments_json) as Record<string, unknown>);
  const execArgsHash = canonicalArgsHash(execArgs);

  // Step 5: Verify signature + exact argument hash (blocks TOCTOU tampering)
  const verification = verifyApprovalToken(signedToken, reqRow.id, execArgsHash, now);
  if (!verification.valid) {
    const failed = await db.query<ApprovalRow>(
      'UPDATE approval_requests SET status = $1, decided_by = $2, decision_note = $3, decided_at = $4, approval_token = $5, result_json = $6 WHERE id = $7 RETURNING *',
      ['FAILED', input.approver, note, now, signedToken, JSON.stringify({ error: verification.reason }), reqRow.id],
    );
    await appendAuditLog(db, {
      traceId: reqRow.trace_id,
      actor: input.approver,
      clientId: reqRow.client_id,
      toolName: reqRow.tool_name,
      argsHash: execArgsHash,
      policyDecision: 'REQUIRE_APPROVAL',
      approvalId: reqRow.id,
      approver: input.approver,
      executionStatus: 'TAMPER_BLOCKED',
      resultSummary: verification.reason,
    });
    broadcaster.broadcast('approval_updated', serializeApproval(failed.rows[0]));
    throw new Error(verification.reason);
  }

  const sandboxRoot = input.sandboxRoot ?? config.sandboxRoot;
  const { spec, normalizedArgs } = validateAndNormalizeArgs(reqRow.tool_name, execArgs);

  let finalRow: ApprovalRow;
  try {
    const result = await executeToolHandler(db, spec, normalizedArgs, sandboxRoot);
    const updated = await db.query<ApprovalRow>(
      `UPDATE approval_requests
       SET status = 'EXECUTED', decided_by = $1, decision_note = $2, decided_at = $3, approval_token = $4, executed_at = $5, result_json = $6
       WHERE id = $7 RETURNING *`,
      [input.approver, note, now, signedToken, new Date(), JSON.stringify(result), reqRow.id],
    );
    finalRow = updated.rows[0];

    await appendAuditLog(db, {
      traceId: reqRow.trace_id,
      actor: input.approver,
      clientId: reqRow.client_id,
      toolName: reqRow.tool_name,
      argsHash: reqRow.args_hash,
      policyDecision: 'REQUIRE_APPROVAL',
      approvalId: reqRow.id,
      approver: input.approver,
      executionStatus: 'EXECUTED',
      resultSummary: JSON.stringify(result).slice(0, 300),
    });
  } catch (err: unknown) {
    const msg = err instanceof Error ? err.message : String(err);
    const updated = await db.query<ApprovalRow>(
      `UPDATE approval_requests
       SET status = 'FAILED', decided_by = $1, decision_note = $2, decided_at = $3, approval_token = $4, executed_at = $5, result_json = $6
       WHERE id = $7 RETURNING *`,
      [input.approver, note, now, signedToken, new Date(), JSON.stringify({ error: msg }), reqRow.id],
    );
    finalRow = updated.rows[0];

    await appendAuditLog(db, {
      traceId: reqRow.trace_id,
      actor: input.approver,
      clientId: reqRow.client_id,
      toolName: reqRow.tool_name,
      argsHash: reqRow.args_hash,
      policyDecision: 'REQUIRE_APPROVAL',
      approvalId: reqRow.id,
      approver: input.approver,
      executionStatus: 'FAILED',
      resultSummary: msg,
    });
  }

  const serialized = serializeApproval(finalRow);
  broadcaster.broadcast('approval_updated', serialized);
  return serialized;
}
