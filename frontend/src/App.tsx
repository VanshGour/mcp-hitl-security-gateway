import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Check,
  CheckCircle2,
  Copy,
  KeyRound,
  Lock,
  LogOut,
  Play,
  Shield,
  ShieldCheck,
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

const RISK_BORDER: Record<string, string> = {
  LOW: 'border-l-emerald-600',
  MEDIUM: 'border-l-sky-600',
  HIGH: 'border-l-amber-500',
  CRITICAL: 'border-l-red-600',
};

const RISK_TEXT: Record<string, string> = {
  LOW: 'text-emerald-700 bg-emerald-50 border-emerald-200',
  MEDIUM: 'text-sky-700 bg-sky-50 border-sky-200',
  HIGH: 'text-amber-800 bg-amber-50 border-amber-200',
  CRITICAL: 'text-red-700 bg-red-50 border-red-200',
};

const STATUS_BADGE: Record<string, string> = {
  PENDING: 'bg-amber-50 text-amber-800 border-amber-200',
  PENDING_APPROVAL: 'bg-amber-50 text-amber-800 border-amber-200',
  EXECUTED: 'bg-emerald-50 text-emerald-800 border-emerald-200',
  APPROVED: 'bg-emerald-50 text-emerald-800 border-emerald-200',
  REJECTED: 'bg-rose-50 text-rose-800 border-rose-200',
  DENIED: 'bg-red-50 text-red-800 border-red-200',
  BLOCKED: 'bg-red-50 text-red-800 border-red-200',
  EXPIRED: 'bg-zinc-100 text-zinc-600 border-zinc-200',
  FAILED: 'bg-red-50 text-red-800 border-red-200',
};

export function App() {
  const [tab, setTab] = useState<TabId>('approvals');
  const [refreshFailed, setRefreshFailed] = useState(false);
  const [metrics, setMetrics] = useState<GatewayMetrics | null>(null);
  const [approvals, setApprovals] = useState<ApprovalItem[]>([]);
  const [policies, setPolicies] = useState<PolicyRule[]>([]);
  const [auditLogs, setAuditLogs] = useState<AuditEntry[]>([]);
  const [tools, setTools] = useState<McpToolSpec[]>([]);
  const [scenarios, setScenarios] = useState<AgentScenario[]>([]);
  const [verifyResult, setVerifyResult] = useState<AuditVerifyResult | null>(null);

  const [authToken, setAuthToken] = useState<string | null>(() => localStorage.getItem('hitl_jwt'));
  const [reviewerName, setReviewerName] = useState<string | null>(() => localStorage.getItem('hitl_user'));
  const [loginOpen, setLoginOpen] = useState(false);
  const [username, setUsername] = useState('security-lead');
  const [password, setPassword] = useState('hitl-approve-2026');

  const [customPrompt, setCustomPrompt] = useState('');
  const [selectedTool, setSelectedTool] = useState('db_query_readonly');
  const [toolArgsJson, setToolArgsJson] = useState('{\n  "query": "SELECT id, email, role, status FROM users"\n}');
  const [agentResults, setAgentResults] = useState<ToolCallOutcome[]>([]);
  const [runningAgent, setRunningAgent] = useState(false);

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
    setRefreshFailed(false);
    setMetrics(m);
    setApprovals(a);
    setPolicies(p);
    setAuditLogs(au);
    setTools(t);
    setScenarios(sc);
  }, []);

  useEffect(() => {
    void refreshAll().catch(() => setRefreshFailed(true));
  }, [refreshAll]);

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
        void refreshAll().catch(() => setRefreshFailed(true));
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
          ? 'Agent paused at Step 4 — Human approval required'
          : 'Agent workflow completed and audited'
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

  const navTabs: { id: TabId; label: string; badge?: number }[] = [
    { id: 'approvals', label: 'Approvals', badge: pendingApprovals.length },
    { id: 'playground', label: 'Agent playground' },
    { id: 'policies', label: 'Policies' },
    { id: 'audit', label: 'Audit log' },
    { id: 'tools', label: 'Tools & setup' },
  ];

  return (
    <div className="gateway min-h-screen bg-[#F9FAFB] text-zinc-900">
      {/* Crisp Light Precision Header */}
      <header className="border-b border-zinc-200 bg-white">
        <div className="mx-auto flex max-w-7xl flex-wrap items-center justify-between gap-4 px-5 py-3.5">
          <div className="flex items-center gap-3">
            <div className="flex h-8 w-8 items-center justify-center rounded-lg bg-zinc-950 text-white">
              <Shield className="h-4 w-4" />
            </div>
            <div>
              <div className="flex items-center gap-2">
                <h1 className="text-sm font-bold tracking-tight text-zinc-950">
                  MCP Gateway
                </h1>
              </div>
              <p className="text-[11px] text-zinc-500">
                Human review console
              </p>
            </div>
          </div>

          <div className="flex items-center gap-2.5">
            <span className="inline-flex items-center gap-1.5 rounded-md border border-zinc-200 bg-zinc-50 px-2.5 py-1 text-[11px] font-medium text-zinc-700">
              <span className={`h-1.5 w-1.5 rounded-full ${wsConnected ? 'bg-emerald-600' : 'bg-amber-500'}`} />
              {wsConnected ? 'Connected' : 'Live updates offline'}
            </span>

            {authToken ? (
              <div className="flex items-center gap-2 rounded-md border border-emerald-200 bg-emerald-50/70 px-2.5 py-1">
                <Unlock className="h-3.5 w-3.5 text-emerald-700" />
                <span className="font-mono text-[11px] font-semibold text-emerald-900">{reviewerName}</span>
                <button
                  type="button"
                  onClick={handleLogout}
                  title="Sign out"
                  className="ml-0.5 text-emerald-700/70 hover:text-emerald-950"
                >
                  <LogOut className="h-3.5 w-3.5" />
                </button>
              </div>
            ) : (
              <button
                type="button"
                onClick={() => setLoginOpen(true)}
                className="inline-flex items-center gap-1.5 rounded-md bg-zinc-900 px-3 py-1.5 text-xs font-medium text-white hover:bg-zinc-800"
              >
                <Lock className="h-3.5 w-3.5" />
                Reviewer sign-in
              </button>
            )}
          </div>
        </div>

        <div className="mx-auto flex max-w-7xl gap-1 overflow-x-auto border-t border-zinc-100 px-5">
          {navTabs.map((t) => {
            const active = tab === t.id;
            return (
              <button
                key={t.id} aria-current={active ? 'page' : undefined}
                type="button"
                onClick={() => setTab(t.id)}
                className={`flex shrink-0 items-center gap-2 border-b-2 px-3 py-2.5 text-xs font-medium transition ${
                  active
                    ? 'border-zinc-900 text-zinc-950'
                    : 'border-transparent text-zinc-500 hover:text-zinc-900'
                }`}
              >
                {t.label}
                {typeof t.badge === 'number' && t.badge > 0 && (
                  <span className="font-mono rounded-full bg-amber-100 px-1.5 py-0.2 text-[10px] font-semibold text-amber-800">
                    {t.badge}
                  </span>
                )}
              </button>
            );
          })}
        </div>
      </header>

      <main className="mx-auto max-w-7xl space-y-4 p-5">
        <div className="console-title">
          <h2>{navTabs.find(item => item.id === tab)?.label}</h2>
          {tab === 'approvals' && (
            <button type="button" onClick={() => setTab('playground')}>
              <Play size={14} /> Run a scenario
            </button>
          )}
        </div>
        {refreshFailed && (
          <div role="alert" className="flex flex-wrap justify-between gap-3 rounded-md border border-amber-200 bg-amber-50 p-3 text-sm">
            {metrics ? 'Refresh failed. Showing the last available data.' : 'Gateway data unavailable. Check the server connection.'}
            <button className="font-semibold underline" onClick={() => void refreshAll().catch(() => setRefreshFailed(true))}>Retry</button>
          </div>
        )}
        <div className="metrics grid grid-cols-2 divide-y divide-zinc-200 rounded-lg border border-zinc-200 bg-white sm:grid-cols-3 lg:grid-cols-5 lg:divide-x lg:divide-y-0">
          <div className="px-4 py-3.5">
            <p className="text-[11px] font-medium text-zinc-500">Pending review</p>
            <p className="font-mono tabular-nums mt-1 text-xl font-semibold text-amber-700">
              {metrics?.pending_approvals ?? '—'}
            </p>
          </div>
          <div className="px-4 py-3.5">
            <p className="text-[11px] font-medium text-zinc-500">Executed</p>
            <p className="font-mono tabular-nums mt-1 text-xl font-semibold text-emerald-700">
              {metrics?.approved_executions ?? '—'}
            </p>
          </div>
          <div className="px-4 py-3.5">
            <p className="text-[11px] font-medium text-zinc-500">Reviewer rejections</p>
            <p className="font-mono tabular-nums mt-1 text-xl font-semibold text-rose-700">
              {metrics?.rejected_requests ?? '—'}
            </p>
          </div>
          <div className="px-4 py-3.5">
            <p className="text-[11px] font-medium text-zinc-500">Policy blocks</p>
            <p className="font-mono tabular-nums mt-1 text-xl font-semibold text-red-700">
              {metrics?.blocked_policy_violations ?? '—'}
            </p>
          </div>
          <div className="col-span-2 px-4 py-3.5 sm:col-span-1">
            <p className="text-[11px] font-medium text-zinc-500">Audit integrity</p>
            <p className="mt-1.5 flex items-center gap-1.5 text-xs font-semibold text-zinc-900">
              <ShieldCheck
                className={`h-4 w-4 ${!metrics ? 'text-zinc-400' : metrics.audit_chain_valid ? 'text-emerald-600' : 'text-red-600'}`}
              />
              <span className="font-mono tabular-nums">
                {!metrics ? 'Unknown' : metrics.audit_chain_valid ? 'Verified' : 'Broken'} ({metrics?.total_audit_events ?? '—'})
              </span>
            </p>
          </div>
        </div>

        {(tab === 'playground' || (tab === 'approvals' && pendingApprovals.length > 0)) && (
          <WorkflowBanner activeStage={activeStage} pendingCount={pendingApprovals.length} />
        )}

        {/* TAB 1: APPROVAL QUEUE */}
        {tab === 'approvals' && (
          <div className="space-y-5">
            {!authToken && (
              <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-amber-200 bg-amber-50/70 px-4 py-2.5 text-xs text-amber-950">
                <span>
                  Sign in as a reviewer to approve or reject requests.
                </span>
                <button
                  type="button"
                  onClick={() => void handleLogin()}
                  className="inline-flex items-center gap-1.5 rounded-md bg-zinc-900 px-3 py-1.5 text-[11px] font-medium text-white hover:bg-zinc-800"
                >
                  <KeyRound className="h-3.5 w-3.5" />
                  Demo sign-in
                </button>
              </div>
            )}

            <section className="space-y-3">
              <div className="flex items-center justify-between">
                <h2 className="text-xs font-semibold tracking-wider text-zinc-600 uppercase">
                  Pending requests {metrics && `(${pendingApprovals.length})`}
                </h2>
              </div>

              {pendingApprovals.length === 0 ? (
                <div className="rounded-lg border border-dashed border-zinc-300 bg-white p-8 text-center">
                  <ShieldCheck className="mx-auto mb-2 h-7 w-7 text-emerald-600" />
                  <p className="text-sm font-medium text-zinc-800">{metrics ? 'No requests awaiting review' : refreshFailed ? 'Queue unavailable' : 'Loading requests…'}</p>
                  <p className="mt-1 text-xs text-zinc-500">
                    {metrics && 'Requests that need your approval will appear here.'}
                  </p>
                </div>
              ) : (
                <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
                  {pendingApprovals.map((item) => (
                    <div
                      key={item.id}
                      className={`flex flex-col justify-between rounded-lg border border-zinc-200 border-l-[3px] bg-white p-4 ${
                        RISK_BORDER[item.risk_level] ?? 'border-l-amber-500'
                      }`}
                    >
                      <div className="space-y-3">
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <div className="flex items-center gap-2">
                            <span className="font-mono rounded bg-zinc-950 px-2 py-0.5 text-xs font-medium text-white">
                              {item.tool_name}
                            </span>
                            <span className="font-mono text-[11px] uppercase text-zinc-500">
                              {item.category}
                            </span>
                          </div>
                          <span
                            className={`font-mono rounded border px-2 py-0.5 text-[10px] font-semibold ${
                              RISK_TEXT[item.risk_level] ?? RISK_TEXT.HIGH
                            }`}
                          >
                            {item.risk_level}
                          </span>
                        </div>

                        <p className="text-xs text-zinc-700">{item.policy_reason}</p>

                        <div className="rounded-md border border-zinc-800 bg-zinc-950 p-3 text-xs text-zinc-200">
                          <div className="mb-1 flex items-center justify-between text-[10px] text-zinc-400">
                            <span>CANONICAL ARGUMENTS</span>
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
                          placeholder="Reviewer justification (recorded in SHA-256 audit log)..."
                          className="w-full rounded-md border border-zinc-200 px-3 py-1.5 text-xs focus:border-zinc-900 focus:outline-none"
                        />
                      </div>

                      <div className="mt-3.5 flex items-center justify-between gap-2 border-t border-zinc-100 pt-3">
                        <span className="font-mono text-[10px] text-zinc-400">
                          {item.id} · {item.client_id}
                        </span>
                        <div className="flex gap-2">
                          <button
                            type="button"
                            disabled={busyId === item.id}
                            onClick={() => void handleDecision(item.id, 'REJECT')}
                            className="inline-flex items-center gap-1 rounded-md border border-rose-200 bg-white px-3 py-1.5 text-xs font-medium text-rose-700 hover:bg-rose-50 disabled:opacity-50"
                          >
                            <XCircle className="h-3.5 w-3.5" />
                            Reject
                          </button>
                          <button
                            type="button"
                            disabled={busyId === item.id}
                            onClick={() => void handleDecision(item.id, 'APPROVE')}
                            className="inline-flex items-center gap-1 rounded-md bg-emerald-700 px-3 py-1.5 text-xs font-medium text-white hover:bg-emerald-800 disabled:opacity-50"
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

            {pastApprovals.length > 0 && (
              <section className="rounded-lg border border-zinc-200 bg-white p-4">
                <h3 className="mb-3 text-xs font-semibold tracking-wider text-zinc-600 uppercase">
                  Recent Decisions
                </h3>
                <div className="divide-y divide-zinc-100">
                  {pastApprovals.slice(0, 10).map((item) => (
                    <div
                      key={item.id}
                      className="flex flex-wrap items-center justify-between gap-2 py-2.5 text-xs first:pt-0 last:pb-0"
                    >
                      <div className="flex items-center gap-2.5">
                        <span
                          className={`font-mono rounded border px-1.5 py-0.5 text-[10px] font-semibold ${
                            STATUS_BADGE[item.status] ?? 'bg-zinc-100 text-zinc-700 border-zinc-200'
                          }`}
                        >
                          {item.status}
                        </span>
                        <span className="font-mono font-medium text-zinc-900">{item.tool_name}</span>
                        <span className="text-zinc-500">{item.preview_summary}</span>
                      </div>
                      <div className="text-[11px] text-zinc-500">
                        by <strong className="font-medium text-zinc-700">{item.decided_by ?? 'system'}</strong>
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
          <div className="grid grid-cols-1 gap-5 lg:grid-cols-12">
            <div className="space-y-4 lg:col-span-6">
              <div className="rounded-lg border border-zinc-200 bg-white p-5">
                <h2 className="mb-1 text-sm font-semibold text-zinc-900">Agent Workflow Scenarios</h2>
                <p className="mb-4 text-xs text-zinc-500">
                  Simulate multi-step MCP tool requests. Safe reads execute immediately; mutations pause at Step 4.
                </p>

                <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
                  {scenarios.map((sc) => (
                    <button
                      key={sc.id}
                      type="button"
                      disabled={runningAgent}
                      onClick={() => void handleRunScenario(sc.id)}
                      className="flex flex-col justify-between rounded-lg border border-zinc-200 bg-[#FAFAFA] p-3.5 text-left transition hover:border-zinc-900 hover:bg-white"
                    >
                      <div>
                        <p className="text-xs font-semibold text-zinc-900">{sc.title}</p>
                        <p className="mt-1 text-[11px] leading-snug text-zinc-500">{sc.prompt}</p>
                      </div>
                      <span className="font-mono mt-2.5 inline-flex items-center gap-1 text-[11px] font-medium text-zinc-900">
                        <Play className="h-3 w-3" /> Run {sc.step_count} steps
                      </span>
                    </button>
                  ))}
                </div>

                <form onSubmit={handleRunCustomPrompt} className="mt-4 flex gap-2">
                  <input
                    value={customPrompt}
                    onChange={(e) => setCustomPrompt(e.target.value)}
                    placeholder="Or enter a task (uses Ollama planner if local)..."
                    className="flex-1 rounded-md border border-zinc-200 px-3 py-2 text-xs focus:border-zinc-900 focus:outline-none"
                  />
                  <button
                    type="submit"
                    disabled={runningAgent}
                    className="rounded-md bg-zinc-900 px-3.5 py-2 text-xs font-medium text-white hover:bg-zinc-800"
                  >
                    Run
                  </button>
                </form>
              </div>

              <form
                onSubmit={handleDirectInvoke}
                className="space-y-3 rounded-lg border border-zinc-200 bg-white p-5"
              >
                <h3 className="text-sm font-semibold text-zinc-900">Direct MCP Tool Invocation</h3>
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
                      setToolArgsJson('{\n  "command": "node --version"\n}');
                    } else {
                      setToolArgsJson('{}');
                    }
                  }}
                  className="font-mono w-full rounded-md border border-zinc-200 px-3 py-2 text-xs"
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
                  className="w-full rounded-md border border-zinc-800 bg-zinc-950 p-3 font-mono text-xs text-emerald-300 focus:outline-none"
                />
                <button
                  type="submit"
                  disabled={runningAgent}
                  className="rounded-md bg-zinc-900 px-4 py-2 text-xs font-medium text-white hover:bg-zinc-800"
                >
                  Send Request
                </button>
              </form>
            </div>

            <div className="rounded-lg border border-zinc-200 bg-white p-5 lg:col-span-6">
              <h3 className="mb-3 text-sm font-semibold text-zinc-900">Gateway Response Trace</h3>
              {agentResults.length === 0 ? (
                <p className="text-xs text-zinc-400">
                  Run a scenario or send a tool request to inspect policy evaluation and output.
                </p>
              ) : (
                <div className="space-y-3">
                  {agentResults.map((res, idx) => (
                    <div key={`${res.trace_id}-${idx}`} className="rounded-lg border border-zinc-200 bg-[#FAFAFA] p-3.5">
                      <div className="mb-1.5 flex flex-wrap items-center justify-between gap-2">
                        <span className="font-mono text-xs font-semibold text-zinc-900">{res.tool_name}</span>
                        <span
                          className={`font-mono rounded border px-2 py-0.5 text-[10px] font-semibold ${
                            STATUS_BADGE[res.status] ?? 'bg-zinc-100 text-zinc-700 border-zinc-200'
                          }`}
                        >
                          {res.status}
                        </span>
                      </div>
                      <p className="text-xs text-zinc-600">{res.policy_reason}</p>
                      {res.status === 'PENDING_APPROVAL' && (
                        <button
                          type="button"
                          onClick={() => setTab('approvals')}
                          className="font-mono mt-2 rounded-md bg-amber-600 px-2.5 py-1 text-[11px] font-medium text-white hover:bg-amber-700"
                        >
                          Open Approval Queue ({res.approval_id}) →
                        </button>
                      )}
                      {res.result && (
                        <pre className="mt-2 max-h-40 overflow-auto rounded-md bg-zinc-950 p-2.5 font-mono text-[11px] text-zinc-200">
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
          <div className="rounded-lg border border-zinc-200 bg-white p-5">
            <div className="mb-4 border-b border-zinc-100 pb-3">
              <h2 className="text-sm font-semibold text-zinc-900">Risk Policy Rules</h2>
              <p className="text-xs text-zinc-500">
                Click any action pill to cycle between <code>ALLOW</code>, <code>REQUIRE_APPROVAL</code>, and <code>DENY</code>. Built-in path and SQL guards remain enforced.
              </p>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-zinc-200 text-[11px] uppercase text-zinc-400">
                    <th className="py-2.5 pr-4">Rule</th>
                    <th className="py-2.5 px-3">Tool Pattern</th>
                    <th className="py-2.5 px-3">Action</th>
                    <th className="py-2.5 px-3">Risk</th>
                    <th className="py-2.5 px-3">Description</th>
                    <th className="py-2.5 pl-3 text-right">State</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-zinc-100">
                  {policies.map((rule) => (
                    <tr key={rule.id} className="hover:bg-zinc-50">
                      <td className="py-3 pr-4 font-medium text-zinc-900">{rule.name}</td>
                      <td className="py-3 px-3 font-mono text-zinc-700">{rule.tool_pattern}</td>
                      <td className="py-3 px-3">
                        <button
                          type="button"
                          onClick={() => void handleCycleAction(rule)}
                          className={`font-mono rounded border px-2 py-0.5 text-[10px] font-semibold ${
                            rule.action === 'ALLOW'
                              ? 'border-emerald-200 bg-emerald-50 text-emerald-800'
                              : rule.action === 'REQUIRE_APPROVAL'
                                ? 'border-amber-200 bg-amber-50 text-amber-800'
                                : 'border-red-200 bg-red-50 text-red-800'
                          }`}
                        >
                          {rule.action}
                        </button>
                      </td>
                      <td className="py-3 px-3">
                        <span className={`font-mono rounded border px-2 py-0.5 text-[10px] font-semibold ${RISK_TEXT[rule.risk_level]}`}>
                          {rule.risk_level}
                        </span>
                      </td>
                      <td className="py-3 px-3 text-zinc-600">{rule.description}</td>
                      <td className="py-3 pl-3 text-right">
                        <button
                          type="button"
                          onClick={() => void handleTogglePolicy(rule)}
                          className={`font-mono rounded px-2 py-1 text-[10px] font-semibold ${
                            rule.enabled ? 'bg-zinc-900 text-white' : 'bg-zinc-200 text-zinc-600'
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
            <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-zinc-200 bg-white p-4">
              <div>
                <h2 className="text-sm font-semibold text-zinc-900">SHA-256 Hash-Chained Audit Log</h2>
                <p className="text-xs text-zinc-500">
                  Every tool call, human decision, and execution digest is linked sequentially from GENESIS.
                </p>
              </div>
              <button
                type="button"
                onClick={() => void handleVerifyAudit()}
                className="inline-flex items-center gap-1.5 rounded-md bg-zinc-900 px-3.5 py-2 text-xs font-medium text-white hover:bg-zinc-800"
              >
                <ShieldCheck className="h-4 w-4" />
                Verify Hash Chain Integrity
              </button>
            </div>

            {verifyResult && (
              <div
                className={`rounded-lg border px-4 py-3 text-xs ${
                  verifyResult.valid
                    ? 'border-emerald-200 bg-emerald-50 text-emerald-950'
                    : 'border-red-200 bg-red-50 text-red-950'
                }`}
              >
                <strong>{verifyResult.valid ? 'CHAIN INTACT:' : 'CHAIN COMPROMISED:'}</strong>{' '}
                {verifyResult.reason} ({verifyResult.total_entries} entries · Head:{' '}
                <code className="font-mono">{verifyResult.head_hash.slice(0, 20)}...</code>)
              </div>
            )}

            <div className="overflow-x-auto rounded-lg border border-zinc-200 bg-white p-4">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-zinc-200 text-[11px] uppercase text-zinc-400">
                    <th className="py-2 pr-3">#</th>
                    <th className="py-2 px-3">Tool</th>
                    <th className="py-2 px-3">Policy</th>
                    <th className="py-2 px-3">Status</th>
                    <th className="py-2 px-3">Approver</th>
                    <th className="py-2 px-3">Entry Hash</th>
                    <th className="py-2 pl-3">Summary</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-zinc-100">
                  {auditLogs.map((log) => (
                    <tr key={log.id} className="hover:bg-zinc-50">
                      <td className="py-2.5 pr-3 font-mono text-zinc-400">{log.id}</td>
                      <td className="py-2.5 px-3 font-mono font-medium text-zinc-900">{log.tool_name}</td>
                      <td className="py-2.5 px-3 text-zinc-600">{log.policy_decision}</td>
                      <td className="py-2.5 px-3">
                        <span
                          className={`font-mono rounded border px-1.5 py-0.5 text-[10px] font-semibold ${
                            STATUS_BADGE[log.execution_status] ?? 'bg-zinc-100 text-zinc-700 border-zinc-200'
                          }`}
                        >
                          {log.execution_status}
                        </span>
                      </td>
                      <td className="py-2.5 px-3 text-zinc-600">{log.approver ?? '—'}</td>
                      <td className="py-2.5 px-3 font-mono text-[11px] text-zinc-700">
                        {log.entry_hash.slice(0, 14)}...
                      </td>
                      <td className="max-w-xs truncate py-2.5 pl-3 text-zinc-500">{log.result_summary}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        )}

        {/* TAB 5: MCP TOOLS & HOST CONFIG */}
        {tab === 'tools' && (
          <div className="grid grid-cols-1 gap-5 lg:grid-cols-12">
            <div className="rounded-lg border border-zinc-200 bg-white p-5 lg:col-span-7">
              <h2 className="mb-4 text-sm font-semibold text-zinc-900">
                Registered MCP Tools <span className="font-mono text-xs text-zinc-400">({tools.length})</span>
              </h2>
              <div className="divide-y divide-zinc-100">
                {tools.map((tool) => (
                  <div key={tool.name} className="py-3 first:pt-0 last:pb-0">
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-mono text-xs font-semibold text-zinc-900">{tool.name}</span>
                      <div className="flex items-center gap-1.5">
                        <span className="font-mono rounded bg-zinc-100 px-1.5 py-0.5 text-[10px] uppercase text-zinc-600">
                          {tool.category}
                        </span>
                        <span className={`font-mono rounded border px-1.5 py-0.5 text-[10px] font-semibold ${RISK_TEXT[tool.default_risk]}`}>
                          {tool.default_risk}
                        </span>
                      </div>
                    </div>
                    <p className="mt-1 text-xs text-zinc-600">{tool.description}</p>
                  </div>
                ))}
              </div>
            </div>

            <div className="rounded-lg border border-zinc-200 bg-white p-5 lg:col-span-5">
              <div className="mb-2 flex items-center justify-between">
                <h3 className="text-sm font-semibold text-zinc-900">Connect Any MCP Host</h3>
                <button
                  type="button"
                  onClick={() => {
                    void navigator.clipboard.writeText(mcpHostSnippet);
                    setCopiedConfig(true);
                    setTimeout(() => setCopiedConfig(false), 2000);
                  }}
                  className="inline-flex items-center gap-1 rounded-md border border-zinc-200 px-2.5 py-1 text-xs font-medium text-zinc-700 hover:bg-zinc-50"
                >
                  {copiedConfig ? <Check className="h-3.5 w-3.5 text-emerald-600" /> : <Copy className="h-3.5 w-3.5" />}
                  {copiedConfig ? 'Copied' : 'Copy JSON'}
                </button>
              </div>
              <p className="mb-3 text-xs text-zinc-500">
                Attach this Node.js TypeScript server to Claude Desktop, Cursor, VS Code, or Antigravity via stdio MCP transport:
              </p>
              <pre className="overflow-x-auto rounded-lg bg-zinc-950 p-4 font-mono text-xs text-emerald-300">
                {mcpHostSnippet}
              </pre>
            </div>
          </div>
        )}
      </main>

      {/* Reviewer Sign-In Modal */}
      {loginOpen && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-zinc-950/40 p-4 backdrop-blur-xs">
          <div className="w-full max-w-sm rounded-xl border border-zinc-200 bg-white p-6 shadow-xl">
            <div className="mb-4 flex items-center justify-between">
              <h3 className="text-sm font-semibold text-zinc-900">Authenticated Reviewer Sign-In</h3>
              <button onClick={() => setLoginOpen(false)} className="text-zinc-400 hover:text-zinc-700">
                <X className="h-4 w-4" />
              </button>
            </div>
            <form onSubmit={handleLogin} className="space-y-3">
              <div>
                <label className="mb-1 block text-xs font-medium text-zinc-600">Username</label>
                <input
                  value={username}
                  onChange={(e) => setUsername(e.target.value)}
                  className="w-full rounded-md border border-zinc-200 px-3 py-2 text-xs"
                />
              </div>
              <div>
                <label className="mb-1 block text-xs font-medium text-zinc-600">Password</label>
                <input
                  type="password"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  className="w-full rounded-md border border-zinc-200 px-3 py-2 text-xs"
                />
              </div>
              <button
                type="submit"
                className="w-full rounded-md bg-zinc-900 py-2 text-xs font-semibold text-white hover:bg-zinc-800"
              >
                Sign In & Issue JWT
              </button>
            </form>
          </div>
        </div>
      )}

      {toast && (
        <div className="fixed right-5 bottom-5 z-50 rounded-lg border border-zinc-800 bg-zinc-950 px-4 py-2.5 text-xs font-medium text-white shadow-lg">
          {toast}
        </div>
      )}
    </div>
  );
}

export default App;

