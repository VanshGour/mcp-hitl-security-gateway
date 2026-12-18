import type {
  AgentScenario,
  ApprovalItem,
  AuditEntry,
  AuditVerifyResult,
  GatewayMetrics,
  McpToolSpec,
  PolicyRule,
  ToolCallOutcome,
} from './types';

async function apiFetch<T>(path: string, opts?: RequestInit, token?: string | null): Promise<T> {
  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
    ...(token ? { Authorization: `Bearer ${token}` } : {}),
  };

  const res = await fetch(path, {
    ...opts,
    headers: {
      ...headers,
      ...(opts?.headers as Record<string, string> | undefined),
    },
  });

  if (!res.ok) {
    let msg = `Request failed (${res.status})`;
    try {
      const err = await res.json();
      if (err?.detail) msg = String(err.detail);
    } catch {
      // ignore non-json error
    }
    throw new Error(msg);
  }
  return res.json() as Promise<T>;
}

export const api = {
  login: (username: string, password: string) =>
    apiFetch<{ access_token: string; username: string; role: string }>('/api/auth/login', {
      method: 'POST',
      body: JSON.stringify({ username, password }),
    }),

  getMetrics: () => apiFetch<GatewayMetrics>('/api/metrics'),
  listTools: () => apiFetch<McpToolSpec[]>('/api/tools'),
  listApprovals: (status?: string) =>
    apiFetch<ApprovalItem[]>(status ? `/api/approvals?status=${status}` : '/api/approvals'),

  decideApproval: (
    approvalId: string,
    decision: 'APPROVE' | 'REJECT',
    note: string,
    token: string
  ) =>
    apiFetch<ApprovalItem>(
      `/api/approvals/${approvalId}/decide`,
      {
        method: 'POST',
        body: JSON.stringify({ decision, note }),
      },
      token
    ),

  invokeTool: (tool_name: string, argumentsObj: Record<string, unknown>) =>
    apiFetch<ToolCallOutcome>('/api/mcp/invoke', {
      method: 'POST',
      body: JSON.stringify({ tool_name, arguments: argumentsObj, client_id: 'mcp-playground' }),
    }),

  listScenarios: () => apiFetch<AgentScenario[]>('/api/agent/scenarios'),

  runAgent: (payload: { scenario_id?: string; custom_prompt?: string }) =>
    apiFetch<{ goal: string; planner_mode: string; steps_executed: ToolCallOutcome[] }>(
      '/api/agent/run',
      { method: 'POST', body: JSON.stringify(payload) }
    ),

  listPolicies: () => apiFetch<PolicyRule[]>('/api/policies'),
  updatePolicy: (id: number, patch: Partial<PolicyRule>) =>
    apiFetch<PolicyRule>(`/api/policies/${id}`, {
      method: 'PATCH',
      body: JSON.stringify(patch),
    }),

  listAuditLogs: () => apiFetch<AuditEntry[]>('/api/audit'),
  verifyAuditChain: () => apiFetch<AuditVerifyResult>('/api/audit/verify'),
};
