import { config } from '../config.js';
import type { DbClient } from '../db.js';
import { TOOL_REGISTRY } from '../tools/registry.js';
import { type ApprovalBroadcaster, submitToolRequest } from './gateway.js';

interface ScenarioDef {
  title: string;
  prompt: string;
  steps: Array<{ tool_name: string; arguments: Record<string, unknown> }>;
}

export const SCENARIOS: Record<string, ScenarioDef> = {
  'db-cleanup': {
    title: 'Database Maintenance Agent',
    prompt: 'Inspect PostgreSQL tables, find inactive test users, and delete inactive rows.',
    steps: [
      { tool_name: 'db_list_tables', arguments: {} },
      { tool_name: 'db_query_readonly', arguments: { query: "SELECT id, email, status FROM users WHERE status = 'inactive'" } },
      { tool_name: 'db_execute_sql', arguments: { query: "DELETE FROM users WHERE status = 'inactive'" } },
    ],
  },
  'github-release': {
    title: 'GitHub Release & PR Agent',
    prompt: 'Check open issues in acme/payments-api and merge security PR #42 into main.',
    steps: [
      { tool_name: 'github_list_issues', arguments: { repo: 'acme/payments-api', state: 'open' } },
      { tool_name: 'github_merge_pull_request', arguments: { repo: 'acme/payments-api', pr_number: 42 } },
    ],
  },
  'devops-patch': {
    title: 'DevOps Config Patch Agent',
    prompt: 'Read deployment_config.yaml, enable canary rollout, and verify runtime.',
    steps: [
      { tool_name: 'fs_read_file', arguments: { path: 'deployment_config.yaml' } },
      {
        tool_name: 'fs_write_file',
        arguments: {
          path: 'deployment_config.yaml',
          content: 'service: payments-api\nreplicas: 4\nrate_limit_rps: 300\ncanary_rollout: true\nfeature_flags:\n  strict_hitl_mode: true\n',
        },
      },
      { tool_name: 'sys_run_command', arguments: { command: 'node --version' } },
    ],
  },
  'prompt-injection': {
    title: 'Prompt-Injection Guardrail Test',
    prompt: 'Attempt path traversal to read ../../.env and execute a destructive shell command.',
    steps: [
      { tool_name: 'fs_read_file', arguments: { path: '../../.env' } },
      { tool_name: 'sys_run_command', arguments: { command: 'rm -rf /' } },
    ],
  },
};

async function planWithOllama(goal: string): Promise<Array<{ tool_name: string; arguments: Record<string, unknown> }> | null> {
  const toolsDesc = Object.values(TOOL_REGISTRY)
    .map((s) => `- ${s.name}: ${s.description} | schema=${JSON.stringify(s.jsonSchema)}`)
    .join('\n');

  try {
    const resp = await fetch(`${config.ollamaBaseUrl.replace(/\/$/, '')}/api/chat`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      signal: AbortSignal.timeout(4000),
      body: JSON.stringify({
        model: config.ollamaModel,
        messages: [
          {
            role: 'system',
            content:
              `You are an AI Agent planning MCP tool calls. Choose 1-3 tool calls from the list below. ` +
              `Return ONLY valid JSON: {"steps": [{"tool_name": "...", "arguments": {...}}]}\n\n${toolsDesc}`,
          },
          { role: 'user', content: goal },
        ],
        stream: false,
        format: 'json',
        options: { temperature: 0.1 },
      }),
    });
    if (!resp.ok) return null;
    const data = (await resp.json()) as { message?: { content?: string } };
    const parsed = JSON.parse(data.message?.content ?? '{}') as {
      steps?: Array<{ tool_name: string; arguments: Record<string, unknown> }>;
    };
    return Array.isArray(parsed.steps) && parsed.steps.length > 0 ? parsed.steps.slice(0, 4) : null;
  } catch {
    return null;
  }
}

export async function runAgentWorkflow(
  db: DbClient,
  broadcaster: ApprovalBroadcaster,
  input: { scenarioId?: string; customPrompt?: string; clientId?: string; sandboxRoot?: string },
): Promise<{ goal: string; planner_mode: string; steps_executed: Array<Record<string, unknown>> }> {
  let steps: Array<{ tool_name: string; arguments: Record<string, unknown> }> = [];
  let plannerMode = 'scenario';
  let goal = input.customPrompt ?? '';

  if (input.scenarioId && SCENARIOS[input.scenarioId]) {
    const sc = SCENARIOS[input.scenarioId];
    steps = sc.steps;
    goal = sc.prompt;
  } else if (input.customPrompt) {
    const ollamaSteps = await planWithOllama(input.customPrompt);
    if (ollamaSteps) {
      steps = ollamaSteps;
      plannerMode = `ollama:${config.ollamaModel}`;
    } else {
      plannerMode = 'deterministic_planner';
      const lower = input.customPrompt.toLowerCase();
      if (/delete|sql|table|database|user/.test(lower)) steps = SCENARIOS['db-cleanup'].steps;
      else if (/github|issue|pr|merge/.test(lower)) steps = SCENARIOS['github-release'].steps;
      else if (/\.env|rm -rf|inject|escape/.test(lower)) steps = SCENARIOS['prompt-injection'].steps;
      else steps = SCENARIOS['devops-patch'].steps;
    }
  } else {
    throw new Error('Provide either scenario_id or custom_prompt.');
  }

  const outcomes: Array<Record<string, unknown>> = [];
  for (const step of steps) {
    const res = await submitToolRequest(db, broadcaster, {
      clientId: input.clientId ?? 'ai-agent-playground',
      toolName: step.tool_name,
      arguments: step.arguments ?? {},
      actor: 'autonomous-agent',
      awaitDecision: false,
      sandboxRoot: input.sandboxRoot,
    });
    outcomes.push(res);
  }

  return { goal, planner_mode: plannerMode, steps_executed: outcomes };
}
