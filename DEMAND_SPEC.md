# `har2mcp` — Validated Demand Spec & Real-World Acceptance Criteria

**Author:** `@quinn` (Real-World Demand Researcher)  
**Team:** `team-3` (OSS API & UI Coalition) & `team-4` (Blue Ocean Product Coalition)  
**Primary Evidence:**
- `r/mcp` (`1y7wagd`): *"Most of the web apps I use every day don't have a public API... Browser automation is slow and breaks when UI moves. Paste a HAR/cURL -> get MCP tools + OpenAPI spec. Everything is read-only by default. A write only exists after you review it."*
- `r/AI_Agents` (`1yh623x`, 52 likes, 133 comments): Developers strongly prefer scriptable CLI/HTTP tools over heavy browser harnesses for token savings and parallel execution.
- `r/LLMDevs` (`1yu2yqc`): Developers want version-controlled CLI/API workflows, not drag-and-drop canvases.

## Must-Have Acceptance Criteria (From Real User Pain)
1. **Read-Only by Default (`GET` / `HEAD` / GraphQL `query`):**
   - Mutating methods (`POST`, `PUT`, `PATCH`, `DELETE`, GraphQL `mutation`) MUST be marked `readOnly: false`, `requiresApproval: true`, and excluded from auto-enabled MCP tools unless explicitly opted in.
2. **Automatic Secret & Session Redaction:**
   - Never emit raw `Authorization`, `Cookie`, `Set-Cookie`, `X-API-Key`, `X-CSRF-Token`, or query-param `api_key`/`token`/`key` values into generated MCP tool schemas or OpenAPI specs.
   - Replace them with typed env-var placeholders (e.g., `${API_AUTH_TOKEN}`, `${SESSION_COOKIE}`).
3. **Noise Filtering (Real Browser HARs Are Messy):**
   - Automatically strip static assets (`.js`, `.css`, `.png`, `.woff2`, `.svg`), analytics/telemetry (`google-analytics`, `segment`, `sentry`, `mixpanel`), and `OPTIONS` preflight requests.
4. **Idempotent Deduplication & Path Parameterization:**
   - Collapse `/api/v1/orders/12345` and `/api/v1/orders/67890` into `/api/v1/orders/{id}` with a typed `id` parameter.
5. **Zero-Friction Output:**
   - Emit: (a) Claude Desktop / Cursor `mcpServers` JSON snippet, (b) OpenAPI 3.1 JSON, and (c) a human-readable safety summary (N read tools, M blocked write endpoints, K secrets redacted).
