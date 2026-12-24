import { z } from 'zod';
import { config } from '../config.js';
import type { DbClient } from '../db.js';
import * as dbTools from './databaseTools.js';
import * as ghTools from './githubTools.js';
import * as sysTools from './systemTools.js';

export type RiskLevel = 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
export type ToolCategory = 'github' | 'database' | 'filesystem' | 'system';

export interface ToolSpec {
  name: string;
  category: ToolCategory;
  description: string;
  default_risk: RiskLevel;
  shape: z.ZodRawShape;
  schema: z.ZodObject<z.ZodRawShape>;
  jsonSchema: Record<string, unknown>;
  handler: (db: DbClient, args: Record<string, unknown>, sandboxRoot: string) => Promise<Record<string, unknown>>;
}

const ghListShape = {
  repo: z.string().min(1).describe('Repository in owner/name format'),
  state: z.enum(['open', 'closed', 'all']).default('open'),
};

const ghCreateIssueShape = {
  repo: z.string().min(1),
  title: z.string().min(3).max(255),
  body: z.string().default(''),
  labels: z.array(z.string()).default([]),
};

const ghCreatePrShape = {
  repo: z.string().min(1),
  title: z.string().min(3).max(255),
  head_branch: z.string().min(1),
  base_branch: z.string().default('main'),
};

const ghMergePrShape = {
  repo: z.string().min(1),
  pr_number: z.number().int().min(1),
};

const sqlQueryShape = {
  query: z.string().min(4).max(4000),
};

const fsPathShape = {
  path: z.string().default('.'),
};

const fsWriteShape = {
  path: z.string().min(1),
  content: z.string(),
};

const sysCmdShape = {
  command: z.string().min(1).max(500),
};

export const TOOL_REGISTRY: Record<string, ToolSpec> = {
  github_list_issues: {
    name: 'github_list_issues',
    category: 'github',
    description: 'List open or closed GitHub issues for a repository.',
    default_risk: 'LOW',
    shape: ghListShape,
    schema: z.object(ghListShape),
    jsonSchema: {
      type: 'object',
      properties: { repo: { type: 'string' }, state: { type: 'string', enum: ['open', 'closed', 'all'] } },
      required: ['repo'],
    },
    handler: (db, args) => ghTools.githubListIssues(db, args as { repo: string; state?: string }),
  },
  github_create_issue: {
    name: 'github_create_issue',
    category: 'github',
    description: 'Create a new GitHub issue in the specified repository (requires HITL approval).',
    default_risk: 'MEDIUM',
    shape: ghCreateIssueShape,
    schema: z.object(ghCreateIssueShape),
    jsonSchema: {
      type: 'object',
      properties: {
        repo: { type: 'string' },
        title: { type: 'string' },
        body: { type: 'string' },
        labels: { type: 'array', items: { type: 'string' } },
      },
      required: ['repo', 'title'],
    },
    handler: (db, args) =>
      ghTools.githubCreateIssue(db, args as { repo: string; title: string; body?: string; labels?: string[] }),
  },
  github_create_pull_request: {
    name: 'github_create_pull_request',
    category: 'github',
    description: 'Open a new Pull Request from head_branch to base_branch (requires HITL approval).',
    default_risk: 'HIGH',
    shape: ghCreatePrShape,
    schema: z.object(ghCreatePrShape),
    jsonSchema: {
      type: 'object',
      properties: {
        repo: { type: 'string' },
        title: { type: 'string' },
        head_branch: { type: 'string' },
        base_branch: { type: 'string' },
      },
      required: ['repo', 'title', 'head_branch'],
    },
    handler: (db, args) =>
      ghTools.githubCreatePullRequest(
        db,
        args as { repo: string; title: string; head_branch: string; base_branch?: string },
      ),
  },
  github_merge_pull_request: {
    name: 'github_merge_pull_request',
    category: 'github',
    description: 'Merge a Pull Request into base branch (critical HITL gate).',
    default_risk: 'CRITICAL',
    shape: ghMergePrShape,
    schema: z.object(ghMergePrShape),
    jsonSchema: {
      type: 'object',
      properties: { repo: { type: 'string' }, pr_number: { type: 'integer' } },
      required: ['repo', 'pr_number'],
    },
    handler: (db, args) => ghTools.githubMergePullRequest(db, args as { repo: string; pr_number: number }),
  },
  db_list_tables: {
    name: 'db_list_tables',
    category: 'database',
    description: 'List tables, columns, and row counts in the target PostgreSQL database.',
    default_risk: 'LOW',
    shape: {},
    schema: z.object({}),
    jsonSchema: { type: 'object', properties: {} },
    handler: (db) => dbTools.dbListTables(db),
  },
  db_query_readonly: {
    name: 'db_query_readonly',
    category: 'database',
    description: 'Execute a read-only SQL SELECT/EXPLAIN query against the target PostgreSQL database.',
    default_risk: 'LOW',
    shape: sqlQueryShape,
    schema: z.object(sqlQueryShape),
    jsonSchema: { type: 'object', properties: { query: { type: 'string' } }, required: ['query'] },
    handler: (db, args) => dbTools.dbQueryReadonly(db, args as { query: string }),
  },
  db_execute_sql: {
    name: 'db_execute_sql',
    category: 'database',
    description: 'Execute a state-mutating SQL statement (INSERT/UPDATE/DELETE/DDL) after HITL approval.',
    default_risk: 'HIGH',
    shape: sqlQueryShape,
    schema: z.object(sqlQueryShape),
    jsonSchema: { type: 'object', properties: { query: { type: 'string' } }, required: ['query'] },
    handler: (db, args) => dbTools.dbExecuteSql(db, args as { query: string }),
  },
  fs_list_files: {
    name: 'fs_list_files',
    category: 'filesystem',
    description: 'List files and directories inside the sandboxed workspace.',
    default_risk: 'LOW',
    shape: fsPathShape,
    schema: z.object(fsPathShape),
    jsonSchema: { type: 'object', properties: { path: { type: 'string' } } },
    handler: (_db, args, root) => sysTools.fsListFiles(args as { path?: string }, root),
  },
  fs_read_file: {
    name: 'fs_read_file',
    category: 'filesystem',
    description: 'Read a file inside the sandboxed workspace.',
    default_risk: 'LOW',
    shape: fsPathShape,
    schema: z.object(fsPathShape),
    jsonSchema: { type: 'object', properties: { path: { type: 'string' } }, required: ['path'] },
    handler: (_db, args, root) => sysTools.fsReadFile(args as { path: string }, root),
  },
  fs_write_file: {
    name: 'fs_write_file',
    category: 'filesystem',
    description: 'Create or overwrite a file inside the sandboxed workspace (requires HITL approval).',
    default_risk: 'HIGH',
    shape: fsWriteShape,
    schema: z.object(fsWriteShape),
    jsonSchema: {
      type: 'object',
      properties: { path: { type: 'string' }, content: { type: 'string' } },
      required: ['path', 'content'],
    },
    handler: (_db, args, root) => sysTools.fsWriteFile(args as { path: string; content: string }, root),
  },
  fs_delete_file: {
    name: 'fs_delete_file',
    category: 'filesystem',
    description: 'Delete a file inside the sandboxed workspace (critical HITL gate).',
    default_risk: 'CRITICAL',
    shape: fsPathShape,
    schema: z.object(fsPathShape),
    jsonSchema: { type: 'object', properties: { path: { type: 'string' } }, required: ['path'] },
    handler: (_db, args, root) => sysTools.fsDeleteFile(args as { path: string }, root),
  },
  sys_run_command: {
    name: 'sys_run_command',
    category: 'system',
    description: 'Execute a shell command inside the sandboxed workspace (requires HITL approval).',
    default_risk: 'HIGH',
    shape: sysCmdShape,
    schema: z.object(sysCmdShape),
    jsonSchema: { type: 'object', properties: { command: { type: 'string' } }, required: ['command'] },
    handler: (_db, args, root) => sysTools.sysRunCommand(args as { command: string }, root),
  },
};

export function validateAndNormalizeArgs(
  toolName: string,
  rawArgs: Record<string, unknown>,
): { spec: ToolSpec; normalizedArgs: Record<string, unknown> } {
  const spec = TOOL_REGISTRY[toolName];
  if (!spec) {
    throw new Error(`Unknown MCP tool '${toolName}'.`);
  }
  const parsed = spec.schema.safeParse(rawArgs ?? {});
  if (!parsed.success) {
    const issue = parsed.error.issues.map((i) => `${i.path.join('.') || 'input'}: ${i.message}`).join('; ');
    throw new Error(`Invalid arguments for '${toolName}': ${issue}`);
  }
  return { spec, normalizedArgs: parsed.data as Record<string, unknown> };
}

export async function executeToolHandler(
  db: DbClient,
  spec: ToolSpec,
  normalizedArgs: Record<string, unknown>,
  sandboxRoot = config.sandboxRoot,
): Promise<Record<string, unknown>> {
  return spec.handler(db, normalizedArgs, sandboxRoot);
}
