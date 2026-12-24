import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { pathToFileURL } from 'node:url';
import { createDbClient, initAndSeedDatabase, type DbClient } from './db.js';
import { ApprovalBroadcaster, submitToolRequest } from './services/gateway.js';
import { TOOL_REGISTRY } from './tools/registry.js';

export function buildMcpServer(db: DbClient, broadcaster = new ApprovalBroadcaster()): McpServer {
  const server = new McpServer({
    name: 'mcp-hitl-security-gateway',
    version: '2.0.0',
  });

  for (const spec of Object.values(TOOL_REGISTRY)) {
    server.tool(
      spec.name,
      spec.description,
      spec.shape,
      async (args: Record<string, unknown>) => {
        const outcome = await submitToolRequest(db, broadcaster, {
          clientId: 'mcp-protocol-host',
          toolName: spec.name,
          arguments: args,
          actor: 'mcp-ai-agent',
          awaitDecision: true,
          waitTimeoutSeconds: 180,
        });
        return {
          content: [{ type: 'text' as const, text: JSON.stringify(outcome, null, 2) }],
        };
      },
    );
  }

  return server;
}

async function runStdio(): Promise<void> {
  const db = await createDbClient();
  await initAndSeedDatabase(db);
  const server = buildMcpServer(db);
  const transport = new StdioServerTransport();
  await server.connect(transport);
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  runStdio().catch((err) => {
    console.error('MCP stdio server failed:', err);
    process.exit(1);
  });
}
