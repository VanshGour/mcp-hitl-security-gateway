import http from 'node:http';
import { WebSocketServer } from 'ws';
import { createApp } from './app.js';
import { config } from './config.js';
import { createDbClient, initAndSeedDatabase } from './db.js';
import { ApprovalBroadcaster } from './services/gateway.js';

async function main(): Promise<void> {
  const db = await createDbClient();
  await initAndSeedDatabase(db);

  const broadcaster = new ApprovalBroadcaster();
  const app = createApp(db, broadcaster);
  const server = http.createServer(app);

  const wss = new WebSocketServer({ server, path: '/ws/approvals' });
  wss.on('connection', (ws) => {
    broadcaster.add(ws);
  });

  server.listen(config.port, () => {
    console.log(
      `[MCP HITL Gateway] Node/TypeScript API + WebSocket listening on http://localhost:${config.port} (DB: ${db.backend})`,
    );
  });
}

main().catch((err) => {
  console.error('Failed to start MCP HITL Gateway:', err);
  process.exit(1);
});
