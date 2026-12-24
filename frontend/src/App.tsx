import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Activity,
  Bot,
  Check,
  CheckCircle2,
  Code2,
  Copy,
  FileCheck2,
  KeyRound,
  Lock,
  LogOut,
  Play,
  Shield,
  ShieldAlert,
  ShieldCheck,
  SlidersHorizontal,
  Terminal,
  Unlock,
  X,
  XCircle,
} from 'lucide-react';
import { api } from './api';
import { WorkflowBanner } from './components/WorkflowBanner';
import type {
  AgentScenario,
  ApprovalItem,
  AuditEntry,
  AuditVerifyResult,
  GatewayMetrics,
  McpToolSpec,
  PolicyRule,
  TabId,
  ToolCallOutcome,
} from './types';

const RISK_STYLES: Record<string, string> = {
  LOW: 'bg-emerald-50 text-emerald-700 border-emerald-200',
  MEDIUM: 'bg-sky-50 text-sky-700 border-sky-200',
  HIGH: 'bg-amber-50 text-amber-800 border-amber-200',
  CRITICAL: 'bg-red-50 text-red-700 border-red-200',
};

const STATUS_STYLES: Record<string, string> = {
  PENDING: 'bg-amber-100 text-amber-800',
  PENDING_APPROVAL: 'bg-amber-100 text-amber-800',
  EXECUTED: 'bg-emerald-100 text-emerald-800',
  APPROVED: 'bg-emerald-100 text-emerald-800',
  REJECTED: 'bg-rose-100 text-rose-800',
  DENIED: 'bg-red-100 text-red-800',
  BLOCKED: 'bg-red-100 text-red-800',
  EXPIRED: 'bg-slate-200 text-slate-700',
  FAILED: 'bg-red-100 text-red-800',
};

export function App() {
  const [tab, setTab] = useState<TabId>('approvals');
  const [metrics, setMetrics] = useState<GatewayMetrics | null>(null);
  const [approvals, setApprovals] = useState<ApprovalItem[]>([]);
  const [policies, setPolicies] = useState<PolicyRule[]>([]);
  const [auditLogs, setAuditLogs] = useState<AuditEntry[]>([]);
  const [tools, setTools] = useState<McpToolSpec[]>([]);
  const [scenarios, setScenarios] = useState<AgentScenario[]>([]);
  const [verifyResult, setVerifyResult] = useState<AuditVerifyResult | null>(null);

  // Authenticated reviewer JWT state
  const [authToken, setAuthToken] = useState<string | null>(() => localStorage.getItem('hitl_jwt'));
  const [reviewerName, setReviewerName] = useState<string | null>(() => localStorage.getItem('hitl_user'));
  const [loginOpen, setLoginOpen] = useState(false);
  const [username, setUsername] = useState('security-lead');
  const [password, setPassword] = useState('hitl-approve-2026');

  // Playground state
  const [customPrompt, setCustomPrompt] = useState('');
  const [selectedTool, setSelectedTool] = useState('db_query_readonly');
  const [toolArgsJson, setToolArgsJson] = useState('{\n  "query": "SELECT id, email, role, status FROM users"\n}');
  const [agentResults, setAgentResults] = useState<ToolCallOutcome[]>([]);
  const [runningAgent, setRunningAgent] = useState(false);

  // Decision notes per approval card
  const [decisionNotes, setDecisionNotes] = useState<Record<string, string>>({});
  const [busyId, setBusyId] = useState<string | null>(null);
  const [activeStage, setActiveStage] = useState<number>(4);
  const [wsConnected, setWsConnected] = useState(false);
  const [toast, setToast] = useState<string | null>(null);
  const [copiedConfig, setCopiedConfig] = useState(false);

  const notify = useCallback((msg: string) => {
    setToast(msg);
    setTimeout(() => {
      setToast((curr) => (curr === msg ? null : curr));
    }, 4000);
  }, []);

  const refreshAll = useCallback(async () => {
    const [m, a, p, au, t, sc] = await Promise.all([
      api.getMetrics(),
      api.listApprovals(),
      api.listPolicies(),
      api.listAuditLogs(),
      api.listTools(),
      api.listScenarios(),
    ]);
    setMetrics(m);
    setApprovals(a);
    setPolicies(p);
    setAuditLogs(au);
    setTools(t);
    setScenarios(sc);
  }, []);

  useEffect(() => {
    void refreshAll();
  }, [refreshAll]);

  // Real-time WebSocket subscriber for live approval push updates
  useEffect(() => {
    const proto = window.location.protocol === 'https:' ? 'wss' : 'ws';
    const wsUrl = `${proto}://${window.location.host}/ws/approvals`;
    const ws = new WebSocket(wsUrl);

    ws.onopen = () => setWsConnected(true);
    ws.onclose = () => setWsConnected(false);
    ws.onmessage = (ev) => {
      try {
        const msg = JSON.parse(ev.data);
        if (msg.event === 'approval_created') {
          setActiveStage(4);
          notify(`New HITL approval required: ${msg.data.tool_name}`);
        } else if (msg.event === 'approval_updated') {
          setActiveStage(6);
        }
        void refreshAll();
      } catch {
        // ignore
      }
    };

    return () => {
      ws.close();
    };
  }, [notify, refreshAll]);

  const pendingApprovals = useMemo(
    () => approvals.filter((a) => a.status === 'PENDING'),
    [approvals]
  );
  const pastApprovals = useMemo(
    () => approvals.filter((a) => a.status !== 'PENDING'),
    [approvals]
  );

  const handleLogin = async (e?: React.FormEvent) => {
    if (e) e.preventDefault();
    try {
      const res = await api.login(username, password);
      localStorage.setItem('hitl_jwt', res.access_token);
      localStorage.setItem('hitl_user', res.username);
      setAuthToken(res.access_token);
      setReviewerName(res.username);
      setLoginOpen(false);
      notify(`Authenticated as ${res.username} (${res.role})`);
    } catch (err) {
      notify(err instanceof Error ? err.message : 'Login failed');
    }
  };

  const handleLogout = () => {
    localStorage.removeItem('hitl_jwt');
    localStorage.removeItem('hitl_user');
    setAuthToken(null);
    setReviewerName(null);
    notify('Signed out');
  };

  const handleDecision = async (approvalId: string, decision: 'APPROVE' | 'REJECT') => {
    if (!authToken) {
      setLoginOpen(true);
      notify('Authenticate as a reviewer before signing approvals.');
      return;
    }
    setBusyId(approvalId);
    setActiveStage(5);
    try {
      const updated = await api.decideApproval(
        approvalId,
        decision,
        decisionNotes[approvalId] ?? '',
        authToken
      );
      setActiveStage(6);
      await refreshAll();
      notify(`${updated.tool_name} -> ${updated.status} (hash-chained audit recorded)`);
    } catch (err) {
      notify(err instanceof Error ? err.message : 'Decision failed');
    } finally {
      setBusyId(null);
    }
  };

  const handleRunScenario = async (scenarioId: string) => {
    setRunningAgent(true);
    setActiveStage(1);
    try {
      const res = await api.runAgent({ scenario_id: scenarioId });
      setAgentResults(res.steps_executed);
      const hasPending = res.steps_executed.some((s) => s.status === 'PENDING_APPROVAL');
      setActiveStage(hasPending ? 4 : 6);
      await refreshAll();
      notify(
        hasPending
          ? 'Agent paused at Step 4 — Human approval required!'
          : 'Agent workflow completed and audited.'
      );
    } catch (err) {
      notify(err instanceof Error ? err.message : 'Agent run failed');
    } finally {
      setRunningAgent(false);
    }
  };

  const handleRunCustomPrompt = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!customPrompt.trim()) return;
    setRunningAgent(true);
    setActiveStage(1);
    try {
      const res = await api.runAgent({ custom_prompt: customPrompt.trim() });
      setAgentResults(res.steps_executed);
      const hasPending = res.steps_executed.some((s) => s.status === 'PENDING_APPROVAL');
      setActiveStage(hasPending ? 4 : 6);
      await refreshAll();
    } catch (err) {
      notify(err instanceof Error ? err.message : 'Agent run failed');
    } finally {
      setRunningAgent(false);
    }
  };

  const handleDirectInvoke = async (e: React.FormEvent) => {
    e.preventDefault();
    setRunningAgent(true);
    setActiveStage(2);
    try {
      const parsedArgs = JSON.parse(toolArgsJson || '{}');
      const res = await api.invokeTool(selectedTool, parsedArgs);
      setAgentResults([res]);
      setActiveStage(res.status === 'PENDING_APPROVAL' ? 4 : 6);
      await refreshAll();
      notify(`${res.tool_name}: ${res.status}`);
    } catch (err) {
      notify(err instanceof Error ? err.message : 'Invalid JSON or tool error');
    } finally {
      setRunningAgent(false);
    }
  };

  const handleTogglePolicy = async (rule: PolicyRule) => {
    await api.updatePolicy(rule.id, { enabled: !rule.enabled });
    await refreshAll();
    notify(`${rule.name} ${!rule.enabled ? 'enabled' : 'disabled'}`);
  };

  const handleCycleAction = async (rule: PolicyRule) => {
    const order: PolicyRule['action'][] = ['ALLOW', 'REQUIRE_APPROVAL', 'DENY'];
    const next = order[(order.indexOf(rule.action) + 1) % order.length];
    await api.updatePolicy(rule.id, { action: next });
    await refreshAll();
    notify(`${rule.name} -> ${next}`);
  };

  const handleVerifyAudit = async () => {
    const res = await api.verifyAuditChain();
    setVerifyResult(res);
    notify(res.valid ? 'Audit SHA-256 chain verified intact!' : 'Audit chain mismatch detected!');
  };

  const mcpHostSnippet = JSON.stringify(
    {
      mcpServers: {
        'hitl-security-gateway': {
          command: 'npx',
          args: ['tsx', 'src/mcpServer.ts'],
          cwd: './backend',
        },
      },
    },
    null,
    2
  );

  const navTabs: { id: TabId; label: string; icon: React.ReactNode; badge?: number }[] = [
    {
      id: 'approvals',
      label: 'Approval Queue',
      icon: <ShieldAlert className="h-4 w-4" />,
      badge: pendingApprovals.length,
    },
    { id: 'playground', label: 'MCP Client & Agent', icon: <Bot className="h-4 w-4" /> },
    { id: 'policies', label: 'Policy Engine', icon: <SlidersHorizontal className="h-4 w-4" /> },
    { id: 'audit', label: 'Audit Log (SHA-256)', icon: <FileCheck2 className="h-4 w-4" /> },
    { id: 'tools', label: 'Tool Schemas & Setup', icon: <Code2 className="h-4 w-4" /> },
  ];

  return (
    <div className="min-h-screen bg-slate-50 text-slate-900">
      {/* Top Security Control Plane Header */}
      <header className="border-b border-slate-200 bg-slate-950 text-white">
        <div className="mx-auto flex max-w-7xl flex-wrap items-center justify-between gap-4 px-5 py-3.5">
          <div className="flex items-center gap-3">
            <div className="flex h-9 w-9 items-center justify-center rounded-xl bg-indigo-500/20 text-indigo-300 ring-1 ring-indigo-400/30">
              <Shield className="h-5 w-5" />
            </div>
            <div>
              <div className="flex items-center gap-2">
                <h1 className="text-base font-bold tracking-tight">MCP HITL Security Gateway</h1>
                <span className="rounded-md bg-indigo-500/20 px-2 py-0.5 text-[10px] font-semibold uppercase tracking-wider text-indigo-200">
                  Node.js • MCP SDK
                </span>
              </div>
              <p className="text-xs text-slate-400">
                Policy Enforcement • Cryptographic Approval Gate • Hash-Chained Audit Trail
              </p>
            </div>
          </div>

          <div className="flex items-center gap-3">
            <span className="inline-flex items-center gap-1.5 rounded-full bg-slate-900 px-3 py-1 text-xs text-slate-300 ring-1 ring-slate-800">
              <span className={`h-2 w-2 rounded-full ${wsConnected ? 'bg-emerald-400' : 'bg-amber-400'}`} />
              {wsConnected ? 'Live WS Push' : 'Reconnecting'}
            </span>

            {authToken ? (
              <div className="flex items-center gap-2 rounded-xl bg-slate-900 px-3 py-1.5 ring-1 ring-emerald-500/30">
                <Unlock className="h-3.5 w-3.5 text-emerald-400" />
                <span className="text-xs font-medium text-emerald-200">{reviewerName}</span>
                <button
                  type="button"
                  onClick={handleLogout}
                  title="Sign out"
                  className="ml-1 text-slate-400 hover:text-white"
                >
                  <LogOut className="h-3.5 w-3.5" />
                </button>
              </div>
            ) : (
              <button
                type="button"
                onClick={() => setLoginOpen(true)}
                className="inline-flex items-center gap-1.5 rounded-xl bg-indigo-600 px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-indigo-500"
              >
                <Lock className="h-3.5 w-3.5" />
                Reviewer Sign-In
              </button>
            )}
          </div>
        </div>

        {/* Navigation Tabs */}
        <div className="mx-auto flex max-w-7xl gap-1 overflow-x-auto px-5">
          {navTabs.map((t) => {
            const active = tab === t.id;
            return (
              <button
                key={t.id}
                type="button"
                onClick={() => setTab(t.id)}
                className={`flex shrink-0 items-center gap-2 border-b-2 px-3.5 py-2.5 text-xs font-medium transition ${
                  active
                    ? 'border-indigo-400 text-white'
                    : 'border-transparent text-slate-400 hover:text-slate-200'
                }`}
              >
                {t.icon}
                {t.label}
                {typeof t.badge === 'number' && t.badge > 0 && (
                  <span className="rounded-full bg-amber-500 px-1.5 py-0.2 text-[10px] font-bold text-slate-950">
                    {t.badge}
                  </span>
                )}
              </button>
            );
          })}
        </div>
      </header>

      <main className="mx-auto max-w-7xl space-y-5 p-5">
        {/* Metrics Row */}
        <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-5">
          <div className="rounded-2xl border border-slate-200 bg-white p-4 shadow-xs">
            <p className="text-[11px] font-medium text-slate-500">Pending Approvals</p>
            <p className="mt-1 text-2xl font-bold text-amber-600">{metrics?.pending_approvals ?? 0}</p>
          </div>
          <div className="rounded-2xl border border-slate-200 bg-white p-4 shadow-xs">
            <p className="text-[11px] font-medium text-slate-500">Approved & Executed</p>
            <p className="mt-1 text-2xl font-bold text-emerald-600">{metrics?.approved_executions ?? 0}</p>
          </div>
          <div className="rounded-2xl border border-slate-200 bg-white p-4 shadow-xs">
            <p className="text-[11px] font-medium text-slate-500">Rejected by Human</p>
            <p className="mt-1 text-2xl font-bold text-rose-600">{metrics?.rejected_requests ?? 0}</p>
          </div>
          <div className="rounded-2xl border border-slate-200 bg-white p-4 shadow-xs">
            <p className="text-[11px] font-medium text-slate-500">Policy Hard-Blocked</p>
            <p className="mt-1 text-2xl font-bold text-red-600">{metrics?.blocked_policy_violations ?? 0}</p>
          </div>
          <div className="col-span-2 rounded-2xl border border-slate-200 bg-white p-4 shadow-xs sm:col-span-1">
            <p className="text-[11px] font-medium text-slate-500">Audit Chain Integrity</p>
            <p className="mt-1 flex items-center gap-1.5 text-sm font-bold text-slate-800">
              <ShieldCheck
                className={`h-5 w-5 ${metrics?.audit_chain_valid ? 'text-emerald-600' : 'text-red-600'}`}
              />
              {metrics?.audit_chain_valid ? 'Verified' : 'Broken'} ({metrics?.total_audit_events ?? 0})
            </p>
          </div>
        </div>

        {/* 6-Step HITL Workflow Visualizer */}
        <WorkflowBanner activeStage={activeStage} pendingCount={pendingApprovals.length} />

        {/* TAB 1: APPROVAL QUEUE */}
        {tab === 'approvals' && (
          <div className="space-y-6">
            {!authToken && (
              <div className="flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-amber-200 bg-amber-50 px-4 py-3 text-xs text-amber-900">
                <span>
                  <strong>Authenticated User Decision Gate:</strong> Sign in as a reviewer to cryptographically
                  sign and approve/reject pending MCP tool executions.
                </span>
                <button
                  type="button"
                  onClick={() => void handleLogin()}
                  className="inline-flex items-center gap-1.5 rounded-lg bg-amber-600 px-3 py-1.5 font-semibold text-white hover:bg-amber-700"
                >
                  <KeyRound className="h-3.5 w-3.5" />
                  Quick Sign-In (security-lead)
                </button>
              </div>
            )}

            <section className="space-y-3">
              <div className="flex items-center justify-between">
                <h2 className="text-sm font-semibold text-slate-800">
                  Awaiting Human Sign-Off ({pendingApprovals.length})
                </h2>
                <button
                  type="button"
                  onClick={() => setTab('playground')}
                  className="text-xs font-medium text-indigo-600 hover:text-indigo-700"
                >
                  Trigger an Agent Action →
                </button>
              </div>

              {pendingApprovals.length === 0 ? (
                <div className="rounded-2xl border border-dashed border-slate-200 bg-white p-8 text-center">
                  <ShieldCheck className="mx-auto mb-2 h-8 w-8 text-emerald-500" />
                  <p className="text-sm font-medium text-slate-700">No sensitive actions pending approval</p>
                  <p className="mt-1 text-xs text-slate-500">
                    Run a scenario in the <strong>MCP Client & Agent</strong> tab (e.g. Database Cleanup or
                    GitHub PR Merge) to test the live Human-in-the-Loop gate.
                  </p>
                </div>
              ) : (
                <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
                  {pendingApprovals.map((item) => (
                    <div
                      key={item.id}
                      className="flex flex-col justify-between rounded-2xl border border-slate-200 bg-white p-5 shadow-xs"
                    >
                      <div className="space-y-3">
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <div className="flex items-center gap-2">
                            <span className="rounded-lg bg-slate-900 px-2.5 py-1 font-mono text-xs font-semibold text-white">
                              {item.tool_name}
                            </span>
                            <span className="rounded-md bg-slate-100 px-2 py-0.5 text-[11px] font-medium uppercase text-slate-600">
                              {item.category}
                            </span>
                          </div>
                          <span
                            className={`rounded-full border px-2.5 py-0.5 text-[11px] font-bold ${
                              RISK_STYLES[item.risk_level] ?? RISK_STYLES.HIGH
                            }`}
                          >
                            {item.risk_level} RISK
                          </span>
                        </div>

                        <p className="text-xs font-medium text-slate-700">{item.policy_reason}</p>

                        <div className="rounded-xl bg-slate-950 p-3 text-xs text-slate-200">
                          <div className="mb-1 flex items-center justify-between text-[10px] text-slate-400">
                            <span>EXACT ARGUMENTS (TOCTOU-HASHED)</span>
                            <span className="font-mono">sha256:{item.args_hash.slice(0, 12)}...</span>
                          </div>
                          <pre className="overflow-x-auto font-mono text-[11px] text-emerald-300">
                            {JSON.stringify(item.arguments, null, 2)}
                          </pre>
                        </div>

                        <input
                          value={decisionNotes[item.id] ?? ''}
                          onChange={(e) =>
                            setDecisionNotes((prev) => ({ ...prev, [item.id]: e.target.value }))
                          }
                          placeholder="Optional reviewer justification (recorded in audit log)..."
                          className="w-full rounded-xl border border-slate-200 px-3 py-2 text-xs focus:border-indigo-500 focus:outline-none"
                        />
                      </div>

                      <div className="mt-4 flex items-center justify-between gap-2 border-t border-slate-100 pt-3">
                        <span className="font-mono text-[10px] text-slate-400">
                          {item.id} • {item.client_id}
                        </span>
                        <div className="flex gap-2">
                          <button
                            type="button"
                            disabled={busyId === item.id}
                            onClick={() => void handleDecision(item.id, 'REJECT')}
                            className="inline-flex items-center gap-1 rounded-xl border border-rose-200 bg-rose-50 px-3.5 py-1.5 text-xs font-semibold text-rose-700 hover:bg-rose-100 disabled:opacity-50"
                          >
                            <XCircle className="h-3.5 w-3.5" />
                            Reject
                          </button>
                          <button
                            type="button"
                            disabled={busyId === item.id}
                            onClick={() => void handleDecision(item.id, 'APPROVE')}
                            className="inline-flex items-center gap-1 rounded-xl bg-emerald-600 px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-emerald-700 disabled:opacity-50"
                          >
                            <CheckCircle2 className="h-3.5 w-3.5" />
                            Approve & Execute
                          </button>
                        </div>
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </section>

            {/* Recent Decided Approvals */}
            {pastApprovals.length > 0 && (
              <section className="rounded-2xl border border-slate-200 bg-white p-5 shadow-xs">
                <h3 className="mb-3 text-sm font-semibold text-slate-800">Recent Approval Decisions</h3>
                <div className="space-y-2">
                  {pastApprovals.slice(0, 10).map((item) => (
                    <div
                      key={item.id}
                      className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-slate-100 bg-slate-50 px-3.5 py-2.5 text-xs"
                    >
                      <div className="flex items-center gap-2.5">
                        <span
                          className={`rounded-full px-2 py-0.5 text-[10px] font-bold ${
                            STATUS_STYLES[item.status] ?? 'bg-slate-200 text-slate-700'
                          }`}
                        >
                          {item.status}
                        </span>
                        <span className="font-mono font-semibold text-slate-800">{item.tool_name}</span>
                        <span className="text-slate-500">{item.preview_summary}</span>
                      </div>
                      <div className="text-[11px] text-slate-500">
                        Decided by <strong>{item.decided_by ?? 'system'}</strong>
                      </div>
                    </div>
                  ))}
                </div>
              </section>
            )}
          </div>
        )}

        {/* TAB 2: MCP CLIENT & AGENT PLAYGROUND */}
        {tab === 'playground' && (
          <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
            <div className="space-y-5 lg:col-span-6">
              <div className="rounded-2xl border border-slate-200 bg-white p-5 shadow-xs">
                <h2 className="mb-1 flex items-center gap-2 text-sm font-semibold text-slate-900">
                  <Bot className="h-4 w-4 text-indigo-600" />
                  AI Agent Workflow Scenarios
                </h2>
                <p className="mb-4 text-xs text-slate-500">
                  Simulate an AI Agent sending sequential MCP tool calls. Read-only steps auto-execute;
                  mutations pause at the Approval Gate; unsafe paths are hard-blocked.
                </p>

                <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
                  {scenarios.map((sc) => (
                    <button
                      key={sc.id}
                      type="button"
                      disabled={runningAgent}
                      onClick={() => void handleRunScenario(sc.id)}
                      className="flex flex-col justify-between rounded-xl border border-slate-200 p-3.5 text-left transition hover:border-indigo-300 hover:bg-indigo-50/30"
                    >
                      <div>
                        <p className="text-xs font-semibold text-slate-900">{sc.title}</p>
                        <p className="mt-1 text-[11px] leading-snug text-slate-500">{sc.prompt}</p>
                      </div>
                      <span className="mt-2.5 inline-flex items-center gap-1 text-[11px] font-semibold text-indigo-600">
                        <Play className="h-3 w-3" /> Run {sc.step_count} steps
                      </span>
                    </button>
                  ))}
                </div>

                <form onSubmit={handleRunCustomPrompt} className="mt-4 flex gap-2">
                  <input
                    value={customPrompt}
                    onChange={(e) => setCustomPrompt(e.target.value)}
                    placeholder="Or enter a task (uses local Ollama planner if running)..."
                    className="flex-1 rounded-xl border border-slate-200 px-3 py-2 text-xs focus:border-indigo-500 focus:outline-none"
                  />
                  <button
                    type="submit"
                    disabled={runningAgent}
                    className="rounded-xl bg-slate-900 px-4 py-2 text-xs font-semibold text-white hover:bg-slate-800"
                  >
                    Run Agent
                  </button>
                </form>
              </div>

              {/* Direct MCP Tool Invocation */}
              <form
                onSubmit={handleDirectInvoke}
                className="rounded-2xl border border-slate-200 bg-white p-5 shadow-xs space-y-3"
              >
                <h3 className="flex items-center gap-2 text-sm font-semibold text-slate-900">
                  <Terminal className="h-4 w-4 text-indigo-600" />
                  Direct MCP Tool Call (`tools/call`)
                </h3>
                <select
                  value={selectedTool}
                  onChange={(e) => {
                    const name = e.target.value;
                    setSelectedTool(name);
                    if (name === 'db_query_readonly') {
                      setToolArgsJson('{\n  "query": "SELECT id, email, role, status FROM users"\n}');
                    } else if (name === 'db_execute_sql') {
                      setToolArgsJson('{\n  "query": "DELETE FROM users WHERE status = \'inactive\'"\n}');
                    } else if (name === 'github_create_issue') {
                      setToolArgsJson('{\n  "repo": "acme/payments-api",\n  "title": "Audit webhook retries",\n  "labels": ["security"]\n}');
                    } else if (name === 'fs_write_file') {
                      setToolArgsJson('{\n  "path": "patch_notes.md",\n  "content": "# Patched via HITL\\nVerified."\n}');
                    } else if (name === 'sys_run_command') {
                      setToolArgsJson('{\n  "command": "python --version"\n}');
                    } else {
                      setToolArgsJson('{}');
                    }
                  }}
                  className="w-full rounded-xl border border-slate-200 px-3 py-2 font-mono text-xs"
                >
                  {tools.map((t) => (
                    <option key={t.name} value={t.name}>
                      {t.name} ({t.default_risk})
                    </option>
                  ))}
                </select>
                <textarea
                  rows={4}
                  value={toolArgsJson}
                  onChange={(e) => setToolArgsJson(e.target.value)}
                  className="w-full rounded-xl border border-slate-200 bg-slate-950 p-3 font-mono text-xs text-emerald-300 focus:outline-none"
                />
                <button
                  type="submit"
                  disabled={runningAgent}
                  className="rounded-xl bg-indigo-600 px-4 py-2 text-xs font-semibold text-white hover:bg-indigo-700"
                >
                  Send MCP Tool Request
                </button>
              </form>
            </div>

            <div className="rounded-2xl border border-slate-200 bg-white p-5 shadow-xs lg:col-span-6">
              <h3 className="mb-3 flex items-center gap-2 text-sm font-semibold text-slate-900">
                <Activity className="h-4 w-4 text-indigo-600" />
                Live Gateway Response Trace
              </h3>
              {agentResults.length === 0 ? (
                <p className="text-xs text-slate-400">
                  Run a scenario or send a tool request on the left to inspect policy evaluation and responses.
                </p>
              ) : (
                <div className="space-y-3">
                  {agentResults.map((res, idx) => (
                    <div key={`${res.trace_id}-${idx}`} className="rounded-xl border border-slate-200 p-3.5">
                      <div className="mb-1.5 flex flex-wrap items-center justify-between gap-2">
                        <span className="font-mono text-xs font-semibold text-slate-900">{res.tool_name}</span>
                        <span
                          className={`rounded-full px-2.5 py-0.5 text-[10px] font-bold ${
                            STATUS_STYLES[res.status] ?? 'bg-slate-100 text-slate-700'
                          }`}
                        >
                          {res.status}
                        </span>
                      </div>
                      <p className="text-xs text-slate-600">{res.policy_reason}</p>
                      {res.status === 'PENDING_APPROVAL' && (
                        <button
                          type="button"
                          onClick={() => setTab('approvals')}
                          className="mt-2 rounded-lg bg-amber-600 px-3 py-1 text-[11px] font-semibold text-white hover:bg-amber-700"
                        >
                          Open Approval Queue ({res.approval_id}) →
                        </button>
                      )}
                      {res.result && (
                        <pre className="mt-2 max-h-40 overflow-auto rounded-lg bg-slate-950 p-2.5 font-mono text-[11px] text-slate-200">
                          {JSON.stringify(res.result, null, 2)}
                        </pre>
                      )}
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>
        )}

        {/* TAB 3: POLICY ENGINE */}
        {tab === 'policies' && (
          <div className="rounded-2xl border border-slate-200 bg-white p-5 shadow-xs">
            <div className="mb-4">
              <h2 className="text-sm font-semibold text-slate-900">Declarative Risk Policy Engine</h2>
              <p className="text-xs text-slate-500">
                Click any policy action pill to cycle between <code>ALLOW</code>, <code>REQUIRE_APPROVAL</code>, and{' '}
                <code>DENY</code> in real time. Built-in path-traversal and SQL guards always enforce defense-in-depth.
              </p>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-slate-100 text-[11px] uppercase text-slate-400">
                    <th className="py-2.5 pr-4">Rule Name</th>
                    <th className="py-2.5 px-3">Tool Pattern</th>
                    <th className="py-2.5 px-3">Action (Click to Cycle)</th>
                    <th className="py-2.5 px-3">Risk</th>
                    <th className="py-2.5 px-3">Description</th>
                    <th className="py-2.5 pl-3 text-right">Enabled</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100">
                  {policies.map((rule) => (
                    <tr key={rule.id} className="hover:bg-slate-50">
                      <td className="py-3 pr-4 font-semibold text-slate-800">{rule.name}</td>
                      <td className="py-3 px-3 font-mono text-indigo-700">{rule.tool_pattern}</td>
                      <td className="py-3 px-3">
                        <button
                          type="button"
                          onClick={() => void handleCycleAction(rule)}
                          className={`rounded-full px-2.5 py-0.5 text-[10px] font-bold ${
                            rule.action === 'ALLOW'
                              ? 'bg-emerald-100 text-emerald-800'
                              : rule.action === 'REQUIRE_APPROVAL'
                                ? 'bg-amber-100 text-amber-800'
                                : 'bg-red-100 text-red-800'
                          }`}
                        >
                          {rule.action}
                        </button>
                      </td>
                      <td className="py-3 px-3">
                        <span className={`rounded-full border px-2 py-0.5 text-[10px] font-semibold ${RISK_STYLES[rule.risk_level]}`}>
                          {rule.risk_level}
                        </span>
                      </td>
                      <td className="py-3 px-3 text-slate-600">{rule.description}</td>
                      <td className="py-3 pl-3 text-right">
                        <button
                          type="button"
                          onClick={() => void handleTogglePolicy(rule)}
                          className={`rounded-lg px-2.5 py-1 text-[11px] font-semibold ${
                            rule.enabled ? 'bg-slate-900 text-white' : 'bg-slate-200 text-slate-600'
                          }`}
                        >
                          {rule.enabled ? 'ON' : 'OFF'}
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        )}

        {/* TAB 4: AUDIT LOG */}
        {tab === 'audit' && (
          <div className="space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-slate-200 bg-white p-4 shadow-xs">
              <div>
                <h2 className="text-sm font-semibold text-slate-900">
                  Tamper-Evident SHA-256 Hash-Chained Audit Log
                </h2>
                <p className="text-xs text-slate-500">
                  Every request, human decision, and execution result is cryptographically linked to the previous record.
                </p>
              </div>
              <button
                type="button"
                onClick={() => void handleVerifyAudit()}
                className="inline-flex items-center gap-1.5 rounded-xl bg-indigo-600 px-4 py-2 text-xs font-semibold text-white hover:bg-indigo-700"
              >
                <ShieldCheck className="h-4 w-4" />
                Verify Hash Chain Integrity
              </button>
            </div>

            {verifyResult && (
              <div
                className={`rounded-2xl border px-4 py-3 text-xs ${
                  verifyResult.valid
                    ? 'border-emerald-200 bg-emerald-50 text-emerald-900'
                    : 'border-red-200 bg-red-50 text-red-900'
                }`}
              >
                <strong>{verifyResult.valid ? 'CHAIN INTACT:' : 'CHAIN COMPROMISED:'}</strong>{' '}
                {verifyResult.reason} ({verifyResult.total_entries} entries • Head Hash:{' '}
                <code className="font-mono">{verifyResult.head_hash.slice(0, 20)}...</code>)
              </div>
            )}

            <div className="overflow-x-auto rounded-2xl border border-slate-200 bg-white p-4 shadow-xs">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-slate-100 text-[11px] uppercase text-slate-400">
                    <th className="py-2 pr-3">#</th>
                    <th className="py-2 px-3">Tool</th>
                    <th className="py-2 px-3">Policy</th>
                    <th className="py-2 px-3">Status</th>
                    <th className="py-2 px-3">Approver</th>
                    <th className="py-2 px-3">Entry Hash</th>
                    <th className="py-2 pl-3">Summary</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100">
                  {auditLogs.map((log) => (
                    <tr key={log.id} className="hover:bg-slate-50">
                      <td className="py-2.5 pr-3 font-mono text-slate-400">{log.id}</td>
                      <td className="py-2.5 px-3 font-mono font-semibold text-slate-800">{log.tool_name}</td>
                      <td className="py-2.5 px-3 text-slate-600">{log.policy_decision}</td>
                      <td className="py-2.5 px-3">
                        <span
                          className={`rounded-full px-2 py-0.5 text-[10px] font-bold ${
                            STATUS_STYLES[log.execution_status] ?? 'bg-slate-100 text-slate-700'
                          }`}
                        >
                          {log.execution_status}
                        </span>
                      </td>
                      <td className="py-2.5 px-3 text-slate-600">{log.approver ?? '—'}</td>
                      <td className="py-2.5 px-3 font-mono text-[11px] text-indigo-700">
                        {log.entry_hash.slice(0, 14)}...
                      </td>
                      <td className="max-w-xs truncate py-2.5 pl-3 text-slate-500">{log.result_summary}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        )}

        {/* TAB 5: MCP TOOLS & HOST CONFIG */}
        {tab === 'tools' && (
          <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
            <div className="rounded-2xl border border-slate-200 bg-white p-5 shadow-xs lg:col-span-7">
              <h2 className="mb-4 text-sm font-semibold text-slate-900">
                Registered MCP Tools ({tools.length})
              </h2>
              <div className="space-y-3">
                {tools.map((tool) => (
                  <div key={tool.name} className="rounded-xl border border-slate-100 p-3.5">
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-mono text-xs font-bold text-slate-900">{tool.name}</span>
                      <div className="flex items-center gap-1.5">
                        <span className="rounded-md bg-slate-100 px-2 py-0.5 text-[10px] uppercase text-slate-600">
                          {tool.category}
                        </span>
                        <span
                          className={`rounded-full border px-2 py-0.5 text-[10px] font-bold ${
                            RISK_STYLES[tool.default_risk]
                          }`}
                        >
                          {tool.default_risk}
                        </span>
                      </div>
                    </div>
                    <p className="mt-1 text-xs text-slate-600">{tool.description}</p>
                  </div>
                ))}
              </div>
            </div>

            <div className="rounded-2xl border border-slate-200 bg-white p-5 shadow-xs lg:col-span-5">
              <div className="mb-2 flex items-center justify-between">
                <h3 className="text-sm font-semibold text-slate-900">Connect Any MCP Host</h3>
                <button
                  type="button"
                  onClick={() => {
                    void navigator.clipboard.writeText(mcpHostSnippet);
                    setCopiedConfig(true);
                    setTimeout(() => setCopiedConfig(false), 2000);
                  }}
                  className="inline-flex items-center gap-1 rounded-lg border border-slate-200 px-2.5 py-1 text-xs font-medium text-slate-600 hover:bg-slate-50"
                >
                  {copiedConfig ? <Check className="h-3.5 w-3.5 text-emerald-600" /> : <Copy className="h-3.5 w-3.5" />}
                  {copiedConfig ? 'Copied' : 'Copy JSON'}
                </button>
              </div>
              <p className="mb-3 text-xs text-slate-500">
                Add this server to Claude Desktop, Cursor, VS Code, or Antigravity via stdio MCP transport:
              </p>
              <pre className="overflow-x-auto rounded-xl bg-slate-950 p-4 font-mono text-xs text-emerald-300">
                {mcpHostSnippet}
              </pre>
            </div>
          </div>
        )}
      </main>

      {/* Reviewer Sign-In Modal */}
      {loginOpen && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/50 p-4 backdrop-blur-xs">
          <div className="w-full max-w-sm rounded-2xl bg-white p-6 shadow-xl">
            <div className="mb-4 flex items-center justify-between">
              <h3 className="text-sm font-semibold text-slate-900">Authenticated Reviewer Sign-In</h3>
              <button onClick={() => setLoginOpen(false)} className="text-slate-400 hover:text-slate-600">
                <X className="h-4 w-4" />
              </button>
            </div>
            <form onSubmit={handleLogin} className="space-y-3">
              <div>
                <label className="mb-1 block text-xs font-medium text-slate-600">Username</label>
                <input
                  value={username}
                  onChange={(e) => setUsername(e.target.value)}
                  className="w-full rounded-xl border border-slate-200 px-3 py-2 text-xs"
                />
              </div>
              <div>
                <label className="mb-1 block text-xs font-medium text-slate-600">Password</label>
                <input
                  type="password"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  className="w-full rounded-xl border border-slate-200 px-3 py-2 text-xs"
                />
              </div>
              <button
                type="submit"
                className="w-full rounded-xl bg-indigo-600 py-2 text-xs font-semibold text-white hover:bg-indigo-700"
              >
                Sign In & Issue JWT
              </button>
            </form>
          </div>
        </div>
      )}

      {/* Toast */}
      {toast && (
        <div className="fixed bottom-5 right-5 z-50 rounded-xl bg-slate-900 px-4 py-2.5 text-xs font-medium text-white shadow-lg">
          {toast}
        </div>
      )}
    </div>
  );
}

export default App;
