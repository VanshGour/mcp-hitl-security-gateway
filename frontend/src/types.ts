export type TabId = 'approvals' | 'playground' | 'policies' | 'audit' | 'tools';

export interface McpToolSpec {
  name: string;
  category: 'github' | 'database' | 'filesystem' | 'system';
  description: string;
  default_risk: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
  input_schema: Record<string, unknown>;
}

export interface ApprovalItem {
  id: string;
  trace_id: string;
  client_id: string;
  tool_name: string;
  category: string;
  arguments: Record<string, unknown>;
  args_hash: string;
  risk_level: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
  policy_reason: string;
  preview_summary: string;
  status: 'PENDING' | 'APPROVED' | 'REJECTED' | 'EXPIRED' | 'EXECUTED' | 'FAILED';
  decided_by: string | null;
  decision_note: string;
  decided_at: string | null;
  expires_at: string | null;
  executed_at: string | null;
  result: Record<string, unknown> | null;
  created_at: string | null;
}

export interface PolicyRule {
  id: number;
  name: string;
  tool_pattern: string;
  action: 'ALLOW' | 'REQUIRE_APPROVAL' | 'DENY';
  risk_level: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
  description: string;
  priority: number;
  enabled: boolean;
}

export interface AuditEntry {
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

export interface AuditVerifyResult {
  valid: boolean;
  total_entries: number;
  broken_at_id: number | null;
  reason: string;
  head_hash: string;
}

export interface GatewayMetrics {
  pending_approvals: number;
  approved_executions: number;
  rejected_requests: number;
  blocked_policy_violations: number;
  total_audit_events: number;
  audit_chain_valid: boolean;
}

export interface AgentScenario {
  id: string;
  title: string;
  prompt: string;
  step_count: number;
}

export interface ToolCallOutcome {
  trace_id: string;
  status: string;
  approval_id?: string;
  tool_name: string;
  risk_level: string;
  policy_reason: string;
  matched_rule?: string;
  args_hash?: string;
  result?: Record<string, unknown>;
}
