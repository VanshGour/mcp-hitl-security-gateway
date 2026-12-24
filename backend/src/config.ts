import path from 'node:path';
import { fileURLToPath } from 'node:url';
import dotenv from 'dotenv';

dotenv.config();

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
export const BACKEND_ROOT = path.resolve(__dirname, '..');

export const config = {
  appName: 'MCP HITL Security Gateway',
  port: Number(process.env.PORT || 8000),
  databaseUrl: process.env.DATABASE_URL || '',
  redisUrl: process.env.REDIS_URL || '',
  secretKey: process.env.MCP_HITL_SECRET_KEY || 'mcp-hitl-dev-signing-secret-change-in-prod',
  approvalTtlSeconds: Number(process.env.MCP_HITL_APPROVAL_TTL_SECONDS || 300),
  sandboxRoot: path.resolve(process.env.MCP_HITL_SANDBOX_ROOT || path.join(BACKEND_ROOT, 'sandbox_workspace')),
  demoReviewerUsername: process.env.MCP_HITL_DEMO_REVIEWER_USERNAME || 'security-lead',
  demoReviewerPassword: process.env.MCP_HITL_DEMO_REVIEWER_PASSWORD || 'hitl-approve-2026',
  githubToken: process.env.MCP_HITL_GITHUB_TOKEN || '',
  ollamaBaseUrl: process.env.OLLAMA_BASE_URL || 'http://localhost:11434',
  ollamaModel: process.env.OLLAMA_MODEL || 'llama3.1:8b',
  corsOrigins: ['http://localhost:5173', 'http://127.0.0.1:5173', 'http://localhost:3000'],
};
