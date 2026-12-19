# MCP Server with Human-in-the-Loop (HITL) Security Gateway

[![CI](https://github.com/VanshGour/mcp-hitl-security-gateway/actions/workflows/ci.yml/badge.svg)](https://github.com/VanshGour/mcp-hitl-security-gateway/actions/workflows/ci.yml)

A production-grade **Model Context Protocol (MCP) Server & Security Control Plane** that intercepts AI agent tool calls, enforces declarative and AST/regex risk policies, gates sensitive actions behind **authenticated, cryptographically signed Human-in-the-Loop (HITL) approvals**, and records every action in a **tamper-evident SHA-256 hash-chained audit log**.

## Screenshots

### Real-Time Approval Queue & 6-Step HITL Pipeline
![MCP HITL Approval Queue](docs/screenshots/approval-queue.png)

### Tamper-Evident SHA-256 Hash-Chained Audit Log
![SHA-256 Audit Log Verification](docs/screenshots/audit-log.png)

## Architecture

```mermaid
flowchart LR
    Host["AI Host (Claude / Cursor / Antigravity / Playground)"] <-->|MCP Protocol| Server["MCPServer (mcp v2 SDK)"]
    Server --> Validate["Pydantic Schema + Canonical SHA-256 Hash"]
    Validate --> Policy["Risk Policy Engine (ALLOW / REQUIRE_APPROVAL / DENY)"]
    Policy -->|LOW Risk| Exec["Validated Tool Execution\n(GitHub / Database / Sandbox FS)"]
    Policy -->|HIGH / CRITICAL| Gate["Approval Service (TTL + Single-Use Gate)"]
    Gate <-->|WebSocket Live Push| UI["Authenticated Reviewer Console (JWT + React TS)"]
    Gate -->|HMAC-SHA256 Token + Hash Match| Exec
    Exec --> Audit["Tamper-Evident SHA-256 Audit Log"]
```

## 6-Step HITL Workflow
1. **Model requests an action** via MCP `tools/call` (`stdio` or API/Playground).
2. **Server validates arguments** with strict Pydantic schemas and computes a canonical `SHA-256` argument digest.
3. **Risk policy decides** (`ALLOW`, `REQUIRE_APPROVAL`, or `DENY`) using declarative rules plus built-in SQL mutation, path-traversal, and shell-guardrail inspectors.
4. **Authenticated user approves or rejects** in the real-time WebSocket Reviewer Console (JWT-authenticated).
5. **Server verifies approval** — checks single-use status, TTL expiration, HMAC-SHA256 signature, and exact argument hash match (blocking **TOCTOU** argument tampering) — before executing safely.
6. **Result is recorded** in an immutable **SHA-256 hash-chained Audit Log** verifiable on demand.

## Tech Stack
- **MCP & Backend**: Python 3.11, Official `mcp` SDK (`MCPServer`), FastAPI, WebSockets, Pydantic v2, SQLAlchemy 2, SQLite, PyJWT, Redis (sliding-window rate limiting)
- **Security Primitives**: Canonical JSON SHA-256 hashing, HMAC-SHA256 single-use approval tokens, JWT RBAC reviewer auth, Hash-chained Audit Log, Path-traversal & SQL mutation guards
- **Frontend**: React 18, TypeScript, Vite, Tailwind CSS, Lucide Icons
- **Testing & DevOps**: `pytest` unit + integration tests (TOCTOU defense, auth enforcement, MCP tool registration, audit-chain tamper detection), GitHub Actions CI, Docker Compose

## Quick Start

### One-Command Launch (Windows PowerShell)
```powershell
.\start.ps1
```
Open `http://localhost:5173`. Demo Reviewer Sign-In: `security-lead` / `hitl-approve-2026`.

### Attach as a Real `stdio` MCP Server (Claude Desktop / Cursor / VS Code)
Use the config in `backend/mcp_config.example.json` (`python -m app.mcp_server`).

### Run Tests
```powershell
cd backend
.\.venv\Scripts\python.exe -m pytest -v
```

## Measured Benchmarks
Reproducible via `cd backend && python -m benchmarks.run_benchmarks`:

| Benchmark | Result |
| :--- | :--- |
| Policy Evaluation + Canonical SHA-256 Hash (`n=500`) | **1.44 ms** mean / **3.88 ms** p95 |
| Live WebSocket Fan-Out (`50` concurrent reviewer clients) | **108.76 ms** mean per 50-client broadcast |
| SHA-256 Audit Chain Integrity Verification (`1,000+` entries) | **36.86 ms** (`valid=True`) |

### Docker Compose (with Redis)
```bash
docker compose up --build
```
