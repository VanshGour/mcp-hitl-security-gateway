import crypto from 'node:crypto';
import type { DbClient } from '../db.js';

export interface AuditEntryRow {
  id: number;
  trace_id: string;
  timestamp: string;
  actor: string;
  client_id: string;
  tool_name: string;
  args_hash: string;
  policy_decision: string;
  approval_id: string | null;
  approver: string | null;
  execution_status: string;
  result_summary: string;
  prev_hash: string;
  entry_hash: string;
}

function computeEntryHash(params: {
  prevHash: string;
  timestamp: string;
  traceId: string;
  actor: string;
  clientId: string;
  toolName: string;
  argsHash: string;
  policyDecision: string;
  approvalId: string | null;
  approver: string | null;
  executionStatus: string;
  resultSummary: string;
}): string {
  const payload = [
    params.prevHash,
    params.timestamp,
    params.traceId,
    params.actor,
    params.clientId,
    params.toolName,
    params.argsHash,
    params.policyDecision,
    params.approvalId ?? '',
    params.approver ?? '',
    params.executionStatus,
    params.resultSummary,
  ].join('|');

  return crypto.createHash('sha256').update(payload, 'utf-8').digest('hex');
}

export async function appendAuditLog(
  db: DbClient,
  input: {
    traceId: string;
    actor: string;
    clientId: string;
    toolName: string;
    argsHash: string;
    policyDecision: string;
    executionStatus: string;
    resultSummary: string;
    approvalId?: string | null;
    approver?: string | null;
  },
): Promise<AuditEntryRow> {
  const last = await db.query<{ entry_hash: string }>('SELECT entry_hash FROM audit_logs ORDER BY id DESC LIMIT 1');
  const prevHash = last.rows[0]?.entry_hash ?? 'GENESIS';
  const timestamp = new Date().toISOString();
  const cleanSummary = input.resultSummary.slice(0, 500);
  const approvalId = input.approvalId ?? null;
  const approver = input.approver ?? null;

  const entryHash = computeEntryHash({
    prevHash,
    timestamp,
    traceId: input.traceId,
    actor: input.actor,
    clientId: input.clientId,
    toolName: input.toolName,
    argsHash: input.argsHash,
    policyDecision: input.policyDecision,
    approvalId,
    approver,
    executionStatus: input.executionStatus,
    resultSummary: cleanSummary,
  });

  const inserted = await db.query<AuditEntryRow>(
    `INSERT INTO audit_logs
      (trace_id, timestamp, actor, client_id, tool_name, args_hash, policy_decision, approval_id, approver, execution_status, result_summary, prev_hash, entry_hash)
     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
     RETURNING *`,
    [
      input.traceId,
      timestamp,
      input.actor,
      input.clientId,
      input.toolName,
      input.argsHash,
      input.policyDecision,
      approvalId,
      approver,
      input.executionStatus,
      cleanSummary,
      prevHash,
      entryHash,
    ],
  );
  return inserted.rows[0];
}

export async function verifyAuditChain(db: DbClient): Promise<{
  valid: boolean;
  total_entries: number;
  broken_at_id: number | null;
  reason: string;
  head_hash: string;
}> {
  const { rows: entries } = await db.query<AuditEntryRow>('SELECT * FROM audit_logs ORDER BY id ASC');
  let expectedPrev = 'GENESIS';

  for (const entry of entries) {
    if (entry.prev_hash !== expectedPrev) {
      return {
        valid: false,
        total_entries: entries.length,
        broken_at_id: entry.id,
        reason: 'prev_hash linkage mismatch',
        head_hash: expectedPrev,
      };
    }

    const recomputed = computeEntryHash({
      prevHash: entry.prev_hash,
      timestamp: entry.timestamp,
      traceId: entry.trace_id,
      actor: entry.actor,
      clientId: entry.client_id,
      toolName: entry.tool_name,
      argsHash: entry.args_hash,
      policyDecision: entry.policy_decision,
      approvalId: entry.approval_id,
      approver: entry.approver,
      executionStatus: entry.execution_status,
      resultSummary: entry.result_summary,
    });

    if (recomputed !== entry.entry_hash) {
      return {
        valid: false,
        total_entries: entries.length,
        broken_at_id: entry.id,
        reason: 'entry_hash content digest mismatch',
        head_hash: entry.prev_hash,
      };
    }
    expectedPrev = entry.entry_hash;
  }

  return {
    valid: true,
    total_entries: entries.length,
    broken_at_id: null,
    reason: 'All audit entries cryptographically verified.',
    head_hash: expectedPrev,
  };
}
