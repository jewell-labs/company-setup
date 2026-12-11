# Structured Logging & Request Tracing Rules

Standard structured JSON logging and `requestId` propagation rules for all Bun servers and Cloudflare Workers managed by `company-setup`.

```mermaid
flowchart TD
  Req[Incoming Request / Queue / RPC] --> Id{Has X-Request-Id header?}
  Id -->|Yes| Clean[Sanitize header <= 80 safe chars]
  Id -->|No| Gen[Generate crypto.randomUUID]
  Clean & Gen --> Prop[Attach X-Request-Id on response\n& outbound upstream fetches]
  Prop --> Log[Emit single-line JSON log\ntimestamp, level, requestId, service, message]
  Log --> Scrub[Never log secrets, tokens,\nraw payloads, or PII]
```

## 1. Mandatory `requestId` Propagation

- Extract `X-Request-Id` (falling back to `Request-Id` or `X-Correlation-Id`), sanitize to safe characters (`[A-Za-z0-9._:-]`, max 80 chars), or generate `crypto.randomUUID()`.
- Echo `X-Request-Id` on every HTTP response and forward it on every outbound upstream `fetch()` hop.
- For background/queue/startup logs without an inbound request, use a deterministic prefixed ID (`QUEUE-<uuid>`, `SYSTEM`, or `PANIC-<ts>`).

## 2. Structured JSON Log Contract (Bun & Cloudflare Workers)

- Emit single-line JSON logs (`console.log` in Workers; `process.stderr.write` in `stdio` MCP servers so stdout stays pure JSON-RPC):
  ```json
  { "timestamp": "2026-12-11T18:00:00.000Z", "level": "info", "requestId": "req-123", "service": "mcpfs", "message": "MCP request handled", "statusCode": 200, "durationMs": 14 }
  ```
- **Never log** secrets, Bearer/OAuth tokens, cookies, request/response bodies, prompts, or PII. Log allowlisted `errorClass` enums and numeric metadata (`statusCode`, `durationMs`, counts) instead.
- **Exemptions:** Minimal health-check probes (`GET /health`) do not need to emit per-probe log lines, though they must still echo `X-Request-Id`.
