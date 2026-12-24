import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { performance } from 'node:perf_hooks';
import WebSocket, { WebSocketServer } from 'ws';
import { createApp } from '../src/app.js';
import { createDbClient, initAndSeedDatabase } from '../src/db.js';
import { appendAuditLog, verifyAuditChain } from '../src/services/audit.js';
import { ApprovalBroadcaster } from '../src/services/gateway.js';
import { evaluatePolicy } from '../src/services/policyEngine.js';
import { RateLimiter } from '../src/services/rateLimit.js';
import { canonicalArgsHash } from '../src/services/security.js';

function percentile(sorted: number[], pct: number): number {
  if (sorted.length === 0) return 0;
  const idx = Math.min(sorted.length - 1, Math.max(0, Math.ceil((pct / 100) * sorted.length) - 1));
  return sorted[idx];
}

async function run() {
  const sandbox = fs.mkdtempSync(path.join(os.tmpdir(), 'hitl-bench-'));
  const db = await createDbClient('');
  await initAndSeedDatabase(db, sandbox);

  // 1. Policy Evaluation + Canonical SHA-256 Hashing (500 iterations)
  const samples: Array<[string, Record<string, unknown>]> = [
    ['db_query_readonly', { query: 'SELECT * FROM users' }],
    ['db_execute_sql', { query: "DELETE FROM users WHERE status = 'inactive'" }],
    ['fs_read_file', { path: 'deployment_config.yaml' }],
    ['github_merge_pull_request', { repo: 'acme/payments-api', pr_number: 42 }],
    ['sys_run_command', { command: 'node --version' }],
  ];
  const policyMs: number[] = [];
  for (let i = 0; i < 500; i++) {
    const [name, args] = samples[i % samples.length];
    const t0 = performance.now();
    canonicalArgsHash(args);
    await evaluatePolicy(db, name, args, sandbox);
    policyMs.push(performance.now() - t0);
  }

  // 2. Live WebSocket fan-out across 50 concurrent ws clients
  const broadcaster = new ApprovalBroadcaster();
  const app = createApp(db, broadcaster, { sandboxRoot: sandbox, limiter: new RateLimiter('', 5000) });
  const server = http.createServer(app);
  const wss = new WebSocketServer({ server, path: '/ws/approvals' });
  wss.on('connection', (ws) => broadcaster.add(ws));

  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const addr = server.address() as { port: number };
  const baseUrl = `http://127.0.0.1:${addr.port}`;
  const wsUrl = `ws://127.0.0.1:${addr.port}/ws/approvals`;

  const concurrentClients = 50;
  const sockets: WebSocket[] = [];
  await Promise.all(
    Array.from({ length: concurrentClients }, () =>
      new Promise<void>((resolve, reject) => {
        const ws = new WebSocket(wsUrl);
        ws.once('open', () => {
          sockets.push(ws);
          resolve();
        });
        ws.once('error', reject);
      }),
    ),
  );

  const wsFanoutMs: number[] = [];
  for (let i = 0; i < 5; i++) {
    const recvPromises = sockets.map(
      (ws) =>
        new Promise<void>((resolve) => {
          ws.once('message', () => resolve());
        }),
    );
    const t0 = performance.now();
    const res = await fetch(`${baseUrl}/api/mcp/invoke`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        tool_name: 'db_execute_sql',
        arguments: { query: `DELETE FROM users WHERE id = ${100 + i}` },
        client_id: `bench-agent-${i}`,
      }),
    });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    await Promise.all(recvPromises);
    wsFanoutMs.push(performance.now() - t0);
  }

  for (const ws of sockets) ws.close();
  await new Promise<void>((resolve) => wss.close(() => server.close(() => resolve())));

  // 3. SHA-256 Audit Chain Verification over 1,000 entries
  const h = canonicalArgsHash({ query: 'SELECT * FROM users' });
  for (let i = 0; i < 1000; i++) {
    await appendAuditLog(db, {
      traceId: `tr-scale-${i}`,
      actor: 'bench-agent',
      clientId: 'bench-client',
      toolName: 'db_query_readonly',
      argsHash: h,
      policyDecision: 'ALLOW',
      executionStatus: 'EXECUTED',
      resultSummary: `bench row ${i}`,
    });
  }

  const tVerify = performance.now();
  const chainRes = await verifyAuditChain(db);
  const verifyMs = performance.now() - tVerify;
  if (!chainRes.valid) throw new Error('Audit chain verification failed');

  const pSorted = [...policyMs].sort((a, b) => a - b);
  const avg = (arr: number[]) => arr.reduce((a, b) => a + b, 0) / arr.length;

  console.log('=== MCP HITL SECURITY GATEWAY (NODE.JS + TS) BENCHMARK RESULTS ===');
  console.log(`Policy Eval + SHA-256 Hash (n=500): mean=${avg(policyMs).toFixed(2)} ms, p95=${percentile(pSorted, 95).toFixed(2)} ms`);
  console.log(`Live WebSocket Fan-Out (${concurrentClients} concurrent ws clients, 5 broadcasts): mean=${avg(wsFanoutMs).toFixed(2)} ms`);
  console.log(`SHA-256 Audit Chain Verification (${chainRes.total_entries} entries): valid=${chainRes.valid} in ${verifyMs.toFixed(2)} ms`);

  await db.close();
  fs.rmSync(sandbox, { recursive: true, force: true });
}

run().catch((err) => {
  console.error(err);
  process.exit(1);
});
