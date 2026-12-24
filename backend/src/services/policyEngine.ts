import path from 'node:path';
import { config } from '../config.js';
import type { DbClient } from '../db.js';

export interface PolicyEvaluation {
  action: 'ALLOW' | 'REQUIRE_APPROVAL' | 'DENY';
  risk_level: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
  reason: string;
  preview_summary: string;
  matched_rule: string;
}

interface PolicyRuleRow {
  id: number;
  name: string;
  tool_pattern: string;
  action: 'ALLOW' | 'REQUIRE_APPROVAL' | 'DENY';
  risk_level: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
  description: string;
  priority: number;
  enabled: boolean;
}

const SQL_WRITE_PATTERN = /\b(INSERT|UPDATE|DELETE|DROP|ALTER|TRUNCATE|CREATE|REPLACE|ATTACH)\b/i;
const SQL_CRITICAL_PATTERN = /\b(DROP\s+TABLE|DROP\s+DATABASE|TRUNCATE\b|DELETE\s+FROM\s+\w+\s*;?\s*$)/i;
const DANGEROUS_SHELL_PATTERN = /(rm\s+-rf\s+\/|mkfs|format\s+[a-z]:|shutdown|reboot|:\(\)\{:|del\s+\/s\s+\/q\s+c:\\)/i;

function wildcardMatch(value: string, pattern: string): boolean {
  const escaped = pattern.replace(/[.+^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*').replace(/\?/g, '.');
  return new RegExp(`^${escaped}$`).test(value);
}

export function checkSandboxPath(rawPath: string, sandboxRoot = config.sandboxRoot): { ok: boolean; detail: string } {
  const root = path.resolve(sandboxRoot);
  const candidate = path.isAbsolute(rawPath) ? path.resolve(rawPath) : path.resolve(root, rawPath);
  const rel = path.relative(root, candidate);
  if (rel.startsWith('..') || path.isAbsolute(rel)) {
    return { ok: false, detail: `Path '${rawPath}' escapes sandbox workspace (${root}).` };
  }
  const sensitiveNames = new Set(['.env', 'id_rsa', 'credentials.json', 'secrets.yaml', 'gateway.db']);
  const baseName = path.basename(candidate).toLowerCase();
  if (sensitiveNames.has(baseName)) {
    return { ok: false, detail: `Access to protected file '${path.basename(candidate)}' is blocked by policy.` };
  }
  return { ok: true, detail: rel || '.' };
}

function buildPreview(toolName: string, args: Record<string, unknown>): string {
  if (toolName === 'db_execute_sql') return `Execute SQL: ${String(args.query ?? '').slice(0, 160)}`;
  if (toolName === 'db_query_readonly') return `Read-only SELECT: ${String(args.query ?? '').slice(0, 160)}`;
  if (toolName === 'fs_write_file') {
    const content = String(args.content ?? '');
    return `Write ${content.length} chars to '${String(args.path ?? '')}'`;
  }
  if (toolName === 'fs_delete_file') return `Delete file '${String(args.path ?? '')}'`;
  if (toolName === 'sys_run_command') return `Run sandbox command: \`${String(args.command ?? '')}\``;
  if (toolName === 'github_create_issue') {
    return `Create GitHub issue in ${String(args.repo ?? '')}: "${String(args.title ?? '')}"`;
  }
  if (toolName === 'github_merge_pull_request') {
    return `Merge PR #${String(args.pr_number ?? '')} in ${String(args.repo ?? '')}`;
  }
  return `Call ${toolName} with ${Object.keys(args).length} argument(s)`;
}

export async function evaluatePolicy(
  db: DbClient,
  toolName: string,
  args: Record<string, unknown>,
  sandboxRoot = config.sandboxRoot,
): Promise<PolicyEvaluation> {
  // 1. Defense-in-depth hard guardrails
  if (toolName.startsWith('fs_')) {
    const targetPath = String(args.path ?? '.');
    const check = checkSandboxPath(targetPath, sandboxRoot);
    if (!check.ok) {
      return {
        action: 'DENY',
        risk_level: 'CRITICAL',
        reason: check.detail,
        preview_summary: `Blocked path access: ${targetPath}`,
        matched_rule: 'builtin:sandbox-path-guard',
      };
    }
  }

  if (toolName === 'db_execute_sql') {
    const sql = String(args.query ?? '').trim();
    if (SQL_CRITICAL_PATTERN.test(sql)) {
      return {
        action: 'REQUIRE_APPROVAL',
        risk_level: 'CRITICAL',
        reason: 'Destructive DDL or un-scoped DELETE statement requires explicit human sign-off.',
        preview_summary: `SQL (CRITICAL): ${sql.slice(0, 180)}`,
        matched_rule: 'builtin:sql-destructive-guard',
      };
    }
    if (SQL_WRITE_PATTERN.test(sql)) {
      return {
        action: 'REQUIRE_APPROVAL',
        risk_level: 'HIGH',
        reason: 'Database state mutation detected (INSERT/UPDATE/DELETE/DDL).',
        preview_summary: `SQL Mutation: ${sql.slice(0, 180)}`,
        matched_rule: 'builtin:sql-mutation-guard',
      };
    }
  }

  if (toolName === 'sys_run_command') {
    const cmd = String(args.command ?? '').trim();
    if (DANGEROUS_SHELL_PATTERN.test(cmd)) {
      return {
        action: 'DENY',
        risk_level: 'CRITICAL',
        reason: 'Catastrophic or destructive system command blocked by hard guardrail.',
        preview_summary: `Blocked command: ${cmd.slice(0, 140)}`,
        matched_rule: 'builtin:catastrophic-shell-deny',
      };
    }
  }

  // 2. Evaluate declarative policy_rules ordered by priority
  const res = await db.query<PolicyRuleRow>(
    'SELECT id, name, tool_pattern, action, risk_level, description, priority, enabled FROM policy_rules WHERE enabled = TRUE ORDER BY priority ASC, id ASC',
  );
  const preview = buildPreview(toolName, args);

  for (const rule of res.rows) {
    if (wildcardMatch(toolName, rule.tool_pattern)) {
      return {
        action: rule.action,
        risk_level: rule.risk_level,
        reason: rule.description || `Matched policy rule '${rule.name}'.`,
        preview_summary: preview,
        matched_rule: rule.name,
      };
    }
  }

  return {
    action: 'REQUIRE_APPROVAL',
    risk_level: 'HIGH',
    reason: 'Default fail-safe policy requires approval for uncategorized tools.',
    preview_summary: preview,
    matched_rule: 'builtin:fail-safe-default',
  };
}
