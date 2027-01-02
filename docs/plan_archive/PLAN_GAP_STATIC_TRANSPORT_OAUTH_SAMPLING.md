# `telltale` Gap Remediation — Static Transport, OAuth 2.1, WebSocket, Session-ID & Sampling Rules Plan

> **Execution Track:** Track 2 of 5 (Static Transport, OAuth 2.1, WebSocket, Session-ID & Sampling).
> **Shared-File Merge Order:** Touches `internal/model/report.go`, `internal/rules/engine.go`, `internal/rules/transport.go`, `internal/audit/static.go`, and `internal/opengrep/{parser,prefilter}.go`. Safe to develop in parallel with Tracks 1, 3, 4, and 5; rebase cleanly on shared registries before final merge.
> **Target implementers:** Autonomous implementation agents (e.g., DeepSeek Flash). Execute slices strictly in dependency order. All tests must remain 100% offline, deterministic, and race-free.

---

## Agent Execution Protocol (Read Before Coding)

1. **Scope discipline:**
   - Implement ONLY the static extraction, Opengrep sampling taint rule, and rule evaluation contracts listed in this plan. Live probe checks (`HTTP-08`, `AUTH-03` `--wrong-aud-token`, `AUTH-09`) belong exclusively to [PLAN_GAP_PROBE_AND_SCHEMALINT.md](PLAN_GAP_PROBE_AND_SCHEMALINT.md).
   - Respect `docs/SPEC.md` §6: zero target code execution, zero network access, zero new third-party dependencies.
2. **Offline purity & CST-free invariants (SACRED):**
   - No `*sitter.Node` or raw source bytes may escape `sourceFile.parse()` into cross-file summaries.
   - Never import `internal/probe`, `internal/rawprobe`, or `internal/eval` from any static package.
3. **Rule precision & low false-positive discipline:**
   - Preserve the 3-trigger MCP OAuth scope guard (`OAuthScopeDetected`) for `TRANSPORT-OAUTH-MISSING-AUDIENCE` and `TRANSPORT-OAUTH-CONSENT-COOKIE-WEAK`.
   - Apply `TRANSPORT-OAUTH-QUERY-TOKEN` and `TRANSPORT-AUTH-FAIL-OPEN-SECRET` across **all** MCP HTTP/SSE transports (not limited to OAuth), while excluding pagination parameters (`cursor`, `next_token`, `page_token`, `continuation_token`, `offset`, `limit`) and explicitly honoring valid auth checks.
   - Preserve frozen Schema `1.2` finding IDs, severities, and fingerprints on all unaffected findings.
4. **Linter & Opengrep invariants:**
   - Wrap errors with `%w`; compare via `errors.Is`/`errors.As` (`errorlint`).
   - Every slice modifying Opengrep YAML rules MUST pass `opengrep validate ./internal/opengrep/rules && opengrep test ./internal/opengrep/rules`.
   - Every slice must pass:
     ```bash
     CGO_ENABLED=1 go test -race -count=1 ./...
     golangci-lint fmt ./... && golangci-lint run ./...
     ```

---

## Goal Description

Close six high-impact static transport, authentication, OAuth 2.1, WebSocket, session-ID, and MCP sampling detection gaps (covering CVE-2026-111770, CVE-2026-25536, CVE-2026-111771, CVE-2026-115413, CVE-2026-46701/48814, CVE-2026-52869, and CVE-2026-59950):

1. **Shared Stateful `McpServer` / HTTP Transport Reuse (Slice 1 — CVE-2026-111770, CVE-2026-25536):**
   - Add `SharedServerInstance` and `SharedTransportInstance` (`omitempty`) to `model.TransportFact`.
   - Detect in TS (`internal/extract/typescript/transports.go`) and Python (`internal/extract/python/transports.go`) when `transport.handleRequest(...)` or `server.connect(...)` inside a mounted HTTP/SSE/ASGI route handler resolves to a module-scoped or imported singleton instead of a handler-local `new ...`, per-request factory call, or session-keyed `Map`/`Record`/`dict` lookup. Exempt `StdioServerTransport` and `FastMCP.streamable_http_app()`.
   - Emit `TRANSPORT-SHARED-SERVER-INSTANCE` (`high`, CWE-362/CWE-200) in `EvaluateTransports` and update the pinned assertion on `testdata/fixtures/false_positive_transport_scoped/ts_dns_create_mcp_express_app.ts` in `cmd/telltale/wave4_static_e2e_test.go`.
2. **OAuth 2.1 Audience Binding, Query-String Tokens, Fail-Open Empty Secrets & Python `headerGuard` Fix (Slice 2 — CVE-2026-111771, CVE-2026-115413, CVE-2026-46701/48814):**
   - Inside the 3-trigger MCP OAuth scope guard, detect `requireBearerAuth(...)` / `verifyBearerToken(...)` omitting `expectedResource`, `verifyAccessToken` omitting `AuthInfo.resource`/`aud` checks, and `jwt.decode`/`jwt.verify`/`jose.jwtVerify` omitting `audience` or setting `verify_aud: False` → `TRANSPORT-OAUTH-MISSING-AUDIENCE` (`high`, CWE-346/CWE-287). Suppress when `aud`, `resource`, or `client_id` is explicitly checked against a configured value or RFC 7662 introspection output.
   - Across all MCP HTTP/SSE transports, detect query-string auth token extraction (`req.query.access_token`, `request.query_params.get("token")`, `searchParams.get("bearer"|"jwt"|"api_key")`) feeding auth predicates, excluding pagination parameters (`cursor`, `next_token`, `page_token`, `continuation_token`) → `TRANSPORT-OAUTH-QUERY-TOKEN` (`medium`, CWE-598).
   - Across all MCP HTTP/SSE transports, detect empty-string env secret fallbacks (`process.env.SECRET ?? ""`, `os.getenv(..., "")`, `os.environ.get(..., "")`) paired with fail-open guards (`if (!secret) return true`, `if not secret: return True`, or auth bypass branches) → `TRANSPORT-AUTH-FAIL-OPEN-SECRET` (`high`, CWE-306/CWE-636).
   - Fix `internal/extract/python/transports.go` `headerGuard` (`:1209`) so comparisons against empty-default `os.environ.get("TOKEN", "")` / `os.getenv("TOKEN", "")` no longer set `AuthDetected = true`, and update `internal/extract/python/transport_auth_test.go` accordingly.
3. **Static Session-ID Generator Entropy & WebSocket Origin/Host Validation (Slice 3 — CVE-2026-52869, CVE-2026-59950):**
   - Inspect `sessionIdGenerator` (TS) and `session_id_generator` (Python) callbacks for non-CSPRNG primitives (`Math.random`, `Date.now`, sequential counters, `random.randint`/`random.choice`/`random.randrange`, `uuid.uuid1`) → `TRANSPORT-SESSION-ID-WEAK` (`medium`, CWE-330).
   - Add `KindWebSocket = "websocket"` to `model.TransportFact`; extract Python `mcp.server.websocket.websocket_server` and MCP-mounted TS `WebSocketServer` transports; emit `TRANSPORT-WS-MISSING-ORIGIN` (`high`, CWE-346) in `EvaluateTransports` whenever Origin/Host validation is absent—including on loopback binds (`ws://localhost` is directly vulnerable to CSWSH).
4. **Static Sampling Rules & OAuth Consent-Cookie Hygiene (Slice 4):**
   - Add `model.FamilySamplingSecurity = "sampling_security"` and emit:
     - `SAMPLING-CONTEXT-OVERSHARE` (`high`, CWE-200) on literal `include_context` / `includeContext` = `"allServers"` in `create_message` / `createMessage` / `ctx.sample`.
     - `SAMPLING-CONTEXT-THISSERVER` (`low`, CWE-200) on unguarded literal `"thisServer"` (separate ID to preserve 1-ID = 1-severity).
     - `SAMPLING-SYSTEM-PROMPT-TAINT` (`high`, CWE-74/CWE-77) via new Opengrep rules `python/sampling_taint.yaml` and `typescript/sampling_taint.yaml` tracing tool/resource inputs into `system_prompt` / `systemPrompt`.
     - `SAMPLING-UNBOUNDED-TOOL-LOOP` (`medium`, CWE-835/CWE-400) on unbounded `while` loops invoking sampling APIs (exempting `range(N)`, `for (let i = 0; i < MAX; i++)`, and counter-capped `while` loops) and FastMCP `tool_concurrency=0`.
   - Inside the 3-trigger MCP OAuth scope guard, inspect `res.cookie` / `response.set_cookie` in `/authorize` or `/consent` handlers for missing `__Host-` prefix, `Secure`, `HttpOnly`, or `SameSite` → `TRANSPORT-OAUTH-CONSENT-COOKIE-WEAK` (`medium`, CWE-614/CWE-1004).
5. **Fixtures, Regression Suite & Living Docs Sync (Slice 5).**

---

## Confirmed Decisions

> [!NOTE]
> 1. **OAuth Guard Boundary:** `TRANSPORT-OAUTH-MISSING-AUDIENCE` and `TRANSPORT-OAUTH-CONSENT-COOKIE-WEAK` remain strictly gated by the 3-trigger MCP OAuth scope guard (`EvaluateOAuth`). `TRANSPORT-OAUTH-QUERY-TOKEN` and `TRANSPORT-AUTH-FAIL-OPEN-SECRET` apply to **all** MCP HTTP/SSE transports (including non-OAuth bearer/API-key servers).
> 2. **WebSocket Transport Modeling & Loopback Policy:** Add `KindWebSocket = "websocket"` (`transport:<lang>:<escaped-path>:websocket#<n>`). `TRANSPORT-WS-MISSING-ORIGIN` (`high`, CWE-346) fires on **all** WebSocket MCP transports lacking Origin/Host validation, including `127.0.0.1` / `localhost` / `::1`, because browser Cross-Site WebSocket Hijacking (CSWSH) bypasses CORS preflight against local WebSocket listeners.
> 3. **Sampling Rule Severities & Family:** Add `model.FamilySamplingSecurity = "sampling_security"` and keep strict 1-ID = 1-severity: `SAMPLING-CONTEXT-OVERSHARE` (`high`, `"allServers"`), `SAMPLING-CONTEXT-THISSERVER` (`low`, unguarded `"thisServer"`), `SAMPLING-SYSTEM-PROMPT-TAINT` (`high`), and `SAMPLING-UNBOUNDED-TOOL-LOOP` (`medium`).
> 4. **Shared-Server Exemptions:** Never flag `StdioServerTransport` (inherently 1:1 single-client process), `FastMCP.streamable_http_app()` (SDK manages per-session transport internally), handler-local `new McpServer(...)`/`new StreamableHTTPServerTransport(...)`, per-request factory calls (`createServer()`), or session-keyed `Map`/`Record`/`dict` lookups (`transports.get(sessionId)`).
> 5. **Dynamic Verification Status:** All `TRANSPORT-*` and `SAMPLING-*` static findings remain static-only (`dynamic_status: "not_applicable"` under `--verify`).

---

## Additive Finding Catalog (Schema `1.3`)

| Finding ID | Severity | SARIF level | Family | CWE | OWASP | Normative |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `TRANSPORT-SHARED-SERVER-INSTANCE` | `high` | `error` | `transport_security` | `CWE-362`, `CWE-200` | `MCP01`, `MCP07` | `MUST` |
| `TRANSPORT-OAUTH-MISSING-AUDIENCE` | `high` | `error` | `transport_security` | `CWE-346`, `CWE-287` | `MCP07` | `MUST` |
| `TRANSPORT-OAUTH-QUERY-TOKEN` | `medium` | `warning` | `transport_security` | `CWE-598` | `MCP01`, `MCP07` | `MUST` |
| `TRANSPORT-AUTH-FAIL-OPEN-SECRET` | `high` | `error` | `transport_security` | `CWE-306`, `CWE-636` | `MCP07` | `MUST` |
| `TRANSPORT-SESSION-ID-WEAK` | `medium` | `warning` | `transport_security` | `CWE-330` | `MCP07` | `MUST` |
| `TRANSPORT-WS-MISSING-ORIGIN` | `high` | `error` | `transport_security` | `CWE-346` | `MCP07` | `MUST` |
| `TRANSPORT-OAUTH-CONSENT-COOKIE-WEAK` | `medium` | `warning` | `transport_security` | `CWE-614`, `CWE-1004` | `MCP07` | `SHOULD` |
| `SAMPLING-CONTEXT-OVERSHARE` | `high` | `error` | `sampling_security` | `CWE-200` | `MCP01`, `MCP03` | `SHOULD` |
| `SAMPLING-CONTEXT-THISSERVER` | `low` | `note` | `sampling_security` | `CWE-200` | `MCP01` | `SHOULD` |
| `SAMPLING-SYSTEM-PROMPT-TAINT` | `high` | `error` | `sampling_security` | `CWE-74`, `CWE-77` | `MCP03` | `MUST` |
| `SAMPLING-UNBOUNDED-TOOL-LOOP` | `medium` | `warning` | `sampling_security` | `CWE-835`, `CWE-400` | `MCP05` | `SHOULD` |

---

## Architecture Dependency Graph

```mermaid
flowchart TD
    S1["Slice 1: Shared Stateful McpServer / Transport Reuse"]
    S2["Slice 2: OAuth 2.1 Audience, Query-Token, Fail-Open Secret & headerGuard Fix"]
    S3["Slice 3: Static Session-ID Entropy & WebSocket Origin/Host Validation"]
    S4["Slice 4: Static Sampling Rules, sampling_taint.yaml & Consent-Cookie Hygiene"]
    S5["Slice 5: Fixtures, Regression Suite & Living Docs Sync"]

    S1 --> S2
    S1 --> S3
    S2 --> S4
    S3 --> S5
    S4 --> S5
```

---

## Risk & Edge-Case Traceability Matrix

| Risk ID | Area & Risk Summary | Covered In Slice(s) |
| :--- | :--- | :--- |
| **TOS-RISK-01** | **Shared-Server False Positives:** Flagging per-request `createServer()` factories, `sessions.get(sid)` / `transports[sid]` maps, `StdioServerTransport`, or Python `FastMCP.streamable_http_app()`. Must trace binding scope cleanly and exempt all four patterns. | Slice 1, Slice 5 |
| **TOS-RISK-02** | **`wave4_static_e2e_test.go` Pinned Assertion:** `testdata/fixtures/false_positive_transport_scoped/ts_dns_create_mcp_express_app.ts` legitimately instantiates a module-scoped `McpServer`/`StreamableHTTPServerTransport` reused across requests—verify and update the pinned `want` map in `cmd/telltale/wave4_static_e2e_test.go:264` only for the genuine finding. | Slice 1 |
| **TOS-RISK-03** | **OAuth Audience False Positives:** Flagging JWT/bearer verification when `aud`, `resource`, or `client_id` is checked right after decoding/verification or returned via RFC 7662 token introspection. Must check enclosing handler/verifier body for explicit comparison against a configured value. | Slice 2, Slice 5 |
| **TOS-RISK-04** | **Pagination Query Param Collisions:** Flagging `req.query.next_token` or `request.query_params.get("page_token")` as `TRANSPORT-OAUTH-QUERY-TOKEN`. Restrict to auth-named query keys (`token`, `access_token`, `auth_token`, `bearer`, `jwt`, `api_key`, `apikey`, `auth`) AND require the value to feed an auth predicate/comparison/header/verifier. | Slice 2, Slice 5 |
| **TOS-RISK-05** | **Python `headerGuard` Regression:** Fixing empty-default `os.environ.get("TOKEN", "")` must NOT break legitimate fail-closed `os.environ["TOKEN"]` or `expected = os.getenv("TOKEN"); if not expected: raise ...` comparisons in `transport_auth_test.go`. | Slice 2 |
| **TOS-RISK-06** | **Bounded Sampling Loop False Positives:** Flagging safe bounded loops (`for _ in range(5):`, `for (let i = 0; i < MAX_STEPS; i++)`, or `while count < MAX: ... count += 1`) as `SAMPLING-UNBOUNDED-TOOL-LOOP`. Must explicitly recognize counter increments paired with loop exit conditions. | Slice 4, Slice 5 |
| **TOS-RISK-07** | **Non-MCP WebSocket Noise:** Flagging unrelated `WebSocketServer` usage (e.g., HMR/live-reload dev tooling) when not wired to an MCP server/transport. Require MCP SDK or `server.connect` / JSON-RPC MCP transport binding in the file/module. | Slice 3, Slice 5 |

---

## Proposed Changes (Vertical Slices)

### Slice 1: Shared Stateful `McpServer` / HTTP Transport Reuse

- **Depends on:** Current `main` baseline
- **Implementation checklist:**
  - [x] `[MODIFY]` `internal/model/report.go`:
    - Add `SharedServerInstance bool` (`json:"shared_server_instance,omitempty"`) and `SharedTransportInstance bool` (`json:"shared_transport_instance,omitempty"`) to `TransportFact`.
  - [x] `[MODIFY]` `internal/extract/typescript/transports.go`:
    - Inspect mounted HTTP/SSE route handlers (`app.post(...)`, `app.get(...)`, `app.all(...)`, `router.post(...)`, `http.createServer(...)`, `fastify.post(...)`, `hono.post(...)`).
    - When `transport.handleRequest(...)` or `server.connect(...)` is invoked inside a route handler, resolve the receiver/argument binding:
      - Mark `SharedServerInstance = true` if the `McpServer`/`Server` instance resolves to a module-scoped variable or cross-file imported singleton (not handler-local `new ...`, not a factory call return inside the handler, and not a `Map.get(...)` / `Record[...]` / object property session lookup).
      - Mark `SharedTransportInstance = true` under the same rule for `StreamableHTTPServerTransport` / `SSEServerTransport` (explicitly exempting `StdioServerTransport`, `[TOS-RISK-01]`).
  - [x] `[MODIFY]` `internal/extract/python/transports.go`:
    - Inspect mounted Starlette/FastAPI/ASGI route handlers (`@app.post`, `@app.route`, `Route(...)`, `Mount(...)`, `async def handle_mcp(scope, receive, send)`).
    - Detect manually constructed module-scoped / imported singleton `StreamableHTTPServerTransport` or low-level `Server` instances passed to `transport.handle_request(...)` / `server.run(...)` across ASGI requests. Explicitly exempt `FastMCP.streamable_http_app()`, `stdio_server()`, handler-local construction, factory returns, and dict-keyed session lookups (`[TOS-RISK-01]`).
  - [x] `[MODIFY]` `internal/rules/engine.go` & `internal/rules/transport.go`:
    - Register `sharedServerInstance = "TRANSPORT-SHARED-SERVER-INSTANCE"` (`high`, `FamilyTransportSecurity`, CWE-362, CWE-200, OWASP `MCP01`, `MCP07`, `NormativeMUST`).
    - In `EvaluateTransports`, when `t.SharedServerInstance || t.SharedTransportInstance`, emit `TRANSPORT-SHARED-SERVER-INSTANCE` with trigger `"shared_server_instance"` (or `"shared_transport_instance"` / `"shared_server_and_transport"`), preserving deterministic `TransportFingerprint`.
  - [x] `[MODIFY]` `cmd/telltale/wave4_static_e2e_test.go`:
    - Inspect `testdata/fixtures/false_positive_transport_scoped/ts_dns_create_mcp_express_app.ts` and update the pinned `want` map at `wave4_static_e2e_test.go:264` to include `"transport:ts:ts_dns_create_mcp_express_app.ts:streamable_http#1|TRANSPORT-SHARED-SERVER-INSTANCE": true` (`[TOS-RISK-02]`).
- **Verification:**
  ```bash
  CGO_ENABLED=1 go test -race -count=1 ./internal/extract/... ./internal/rules/... ./cmd/telltale/...
  ```

---

### Slice 2: OAuth 2.1 Audience Binding, Query-String Tokens, Fail-Open Empty Secrets & Python `headerGuard` Fix

- **Depends on:** Slice 1
- **Implementation checklist:**
  - [x] `[MODIFY]` `internal/model/report.go` (or `facts.Result`):
    - Add `TransportAuthIssues []model.OAuthIssue` (or reuse `model.OAuthIssue` with an explicit `RequiresOAuthScope bool` field so non-OAuth HTTP/SSE transport auth issues evaluate whenever any HTTP/SSE transport is present, while OAuth-specific issues remain behind `EvaluateOAuth`'s 3-trigger guard).
  - [x] `[MODIFY]` `internal/extract/typescript/transports.go` & `internal/extract/python/transports.go`:
    - **OAuth 2.1 Audience Binding (`TRANSPORT-OAUTH-MISSING-AUDIENCE`, `RequiresOAuthScope: true`):**
      - TS: Detect `requireBearerAuth({...})` / `verifyBearerToken(...)` calls omitting `expectedResource` / `resourceMetadataUrl` audience binding; `verifyAccessToken` implementations omitting checks on `authInfo.resource` / `aud`; `jwt.verify(...)` / `jwt.decode(...)` / `jose.jwtVerify(...)` omitting `audience` option.
      - Python: Detect `jwt.decode(...)` with `options={"verify_aud": False}` or missing `audience=` kwarg; `verify_token` / `verify_access_token` omitting `aud`/`resource` checks.
      - **Suppressions (`[TOS-RISK-03]`):** Suppress when the enclosing verifier/handler body explicitly checks `aud`, `resource`, or `client_id` against a configured constant/env/config value, OR delegates to an RFC 7662 token introspection call whose response is checked for `active` + `aud`/`resource`/`client_id`.
    - **Query-String Auth Tokens (`TRANSPORT-OAUTH-QUERY-TOKEN`, all MCP HTTP/SSE transports):**
      - TS: Detect `req.query.<key>`, `request.query[<key>]`, `url.searchParams.get(<key>)`, `c.req.query(<key>)` for auth-named keys (`access_token`, `token`, `auth_token`, `bearer`, `jwt`, `api_key`, `apikey`, `auth`) whose value feeds an auth check, token verifier, or credential comparison. Explicitly exclude pagination keys (`cursor`, `next_token`, `page_token`, `continuation_token`, `[TOS-RISK-04]`).
      - Python: Detect `request.query_params.get(<key>)`, `request.args.get(<key>)`, `query_params[<key>]` under the same auth-key allowlist and pagination exclusions.
    - **Fail-Open Empty Env Secrets (`TRANSPORT-AUTH-FAIL-OPEN-SECRET`, all MCP HTTP/SSE transports):**
      - TS: Detect `const secret = process.env.<NAME> ?? ""` (or `|| ""`) paired in the same function/module with a fail-open guard (`if (!secret) return true` / `if (!secret) return next()` / `if (secret && ...)` bypassing auth when empty).
      - Python: Detect `secret = os.getenv("<NAME>", "")` / `os.environ.get("<NAME>", "")` / `os.getenv("<NAME>") or ""` paired with fail-open guards (`if not secret: return True` / `if not secret: return await call_next(request)` / `if secret and ...` bypassing auth).
    - **Fix Python `headerGuard` (`internal/extract/python/transports.go:1209`, `[TOS-RISK-05]`):**
      - Track env-default variables initialized via `os.environ.get("...", "")` / `os.getenv("...", "")` (empty-string fallback without an unconditional fail-closed non-empty guard).
      - In `headerGuard`, do NOT set `AuthDetected = true` when the header is compared against an unguarded empty-default env secret (both direct inline `os.environ.get("TOKEN", "")` and via a tracked local/module variable).
  - [x] `[MODIFY]` `internal/extract/python/transport_auth_test.go`:
    - Update assertions for the empty-default `os.environ.get("TOKEN", "")` case to confirm `AuthDetected == false`, and add positive/negative tests confirming non-empty fail-closed `os.environ["TOKEN"]` and `if not expected: raise` still set `AuthDetected == true`.
  - [x] `[MODIFY]` `internal/rules/engine.go`, `internal/rules/transport.go`, `internal/audit/static.go`:
    - Register `TRANSPORT-OAUTH-MISSING-AUDIENCE`, `TRANSPORT-OAUTH-QUERY-TOKEN`, and `TRANSPORT-AUTH-FAIL-OPEN-SECRET` in the v1.3 rule catalog and emit them via `EvaluateOAuth` / `EvaluateTransportAuthIssues`.
- **Verification:**
  ```bash
  CGO_ENABLED=1 go test -race -count=1 ./internal/extract/python/... ./internal/extract/typescript/... ./internal/rules/... ./internal/audit/...
  ```

---

### Slice 3: Static Session-ID Entropy & WebSocket Origin/Host Validation

- **Depends on:** Slice 1
- **Implementation checklist:**
  - [x] `[MODIFY]` `internal/model/report.go`:
    - Add `KindWebSocket = "websocket"` constant (or document alongside `"stdio"`, `"streamable_http"`, `"sse"`).
  - [x] `[MODIFY]` `internal/extract/typescript/transports.go` & `internal/extract/python/transports.go`:
    - **Session-ID Generator Inspection (`TRANSPORT-SESSION-ID-WEAK`):**
      - TS: Inspect `sessionIdGenerator` option on `StreamableHTTPServerTransport({...})` (inline arrow/function expression or same-file helper function reference up to depth 2). Flag non-CSPRNG primitives: `Math.random`, `Date.now`, `new Date().getTime()`, module-scoped incrementing counter (`++counter`/`counter += 1`), or `uuidv1`/`uuid.v1`. Allow `crypto.randomUUID()`, `randomBytes`, `uuidv4`, `nanoid`, `ulid`.
      - Python: Inspect `session_id_generator` kwarg/attribute on StreamableHTTP/session managers. Flag `random.randint`, `random.random`, `random.choice`, `random.randrange`, `uuid.uuid1`, `time.time`, or incrementing counter. Allow `secrets.token_*`, `uuid.uuid4`, `os.urandom`.
    - **WebSocket MCP Transport Extraction (`TRANSPORT-WS-MISSING-ORIGIN`, `[TOS-RISK-07]`):**
      - Python: Recognize `mcp.server.websocket.websocket_server` (and Starlette/FastAPI `@app.websocket` routes calling `websocket_server` / `server.run`). Extract `TransportFact{Kind: "websocket", ...}`, checking whether `websocket.headers.get("origin")` / `"host"` is validated before `accept()` or MCP dispatch.
      - TS: Recognize `new WebSocketServer(...)` (`ws` library) / `wss.on("connection", ...)` when MCP-mounted (same file/module wires an MCP `Server`/`McpServer` or custom WS MCP transport). Extract `TransportFact{Kind: "websocket", ...}`, setting `DNSRebindingProtected = true` when `verifyClient` or the `upgrade`/`connection` handler inspects `req.headers.origin` or `req.headers.host`.
  - [x] `[MODIFY]` `internal/rules/transport.go` & `internal/rules/engine.go`:
    - Register `TRANSPORT-SESSION-ID-WEAK` (`medium`, CWE-330) and `TRANSPORT-WS-MISSING-ORIGIN` (`high`, CWE-346).
    - In `EvaluateTransports`, handle `t.Kind == "websocket"`: emit `TRANSPORT-WS-MISSING-ORIGIN` (`high`, trigger `"ws_missing_origin"`) whenever `!t.DNSRebindingProtected` regardless of whether `BindHost` is loopback or wildcard.
- **Verification:**
  ```bash
  CGO_ENABLED=1 go test -race -count=1 ./internal/extract/... ./internal/rules/...
  ```

---

### Slice 4: Static Sampling Rules, `sampling_taint.yaml` & OAuth Consent-Cookie Hygiene

- **Depends on:** Slice 2
- **Implementation checklist:**
  - [x] `[MODIFY]` `internal/model/report.go`:
    - Add `FamilySamplingSecurity Family = "sampling_security"` to `model.Family` constants.
    - Add `SamplingIssue` struct (or reuse structured static issue type in `facts.Result`) carrying `Lang`, `RuleID`, `Trigger`, `Location`, `SurfaceID`, `Detail`, `Excerpt`.
  - [x] `[ADD]` `internal/opengrep/rules/python/sampling_taint.yaml` (+ `.py` rule tests) & `internal/opengrep/rules/typescript/sampling_taint.yaml` (+ `.ts` rule tests):
    - Taint rule ID `sampling-system-prompt` tracing tool/resource/prompt inputs into `create_message(..., system_prompt=$INPUT)` / `ctx.sample(..., system_prompt=$INPUT)` (Python) and `createMessage({ ..., systemPrompt: $INPUT })` / `server.server.createMessage(...)` (TS/JS).
    - Leave constant/hardcoded `system_prompt` clean.
  - [x] `[MODIFY]` `internal/opengrep/parser.go` & `internal/opengrep/prefilter.go`:
    - Register `sampling-system-prompt` rule ID and prefilter tokens (`create_message`, `createMessage`, `system_prompt`, `systemPrompt`, `sample`).
  - [x] `[MODIFY]` `internal/extract/python/transports.go` (or dedicated `sampling.go`) & `internal/extract/typescript/transports.go` (or `sampling.go`):
    - **Sampling Context Overshare:** Inspect `create_message` / `createMessage` / `ctx.sample` calls for literal `include_context` / `includeContext`:
      - `"allServers"` → `SAMPLING-CONTEXT-OVERSHARE` (`high`).
      - `"thisServer"` without a nearby guard/approval check → `SAMPLING-CONTEXT-THISSERVER` (`low`).
      - `"none"` or omitted → clean.
    - **Unbounded Sampling Tool Loops (`[TOS-RISK-06]`):**
      - Flag `while True:` / `while (true)` / `while cond:` loops whose body invokes `create_message` / `createMessage` / `ctx.sample` when no bounded iteration counter check (`i < MAX`, `attempts < N`, `if count >= N: break`) exists in the loop header or body. Explicitly exempt `for _ in range(N):`, `for (let i = 0; i < MAX; i++)`, and counter-capped `while` loops.
      - Flag Python FastMCP `tool_concurrency=0` configuration as `SAMPLING-UNBOUNDED-TOOL-LOOP` (`medium`).
    - **OAuth Consent-Cookie Hygiene (`TRANSPORT-OAUTH-CONSENT-COOKIE-WEAK`, inside 3-trigger OAuth guard):**
      - In `/authorize` or `/consent` HTTP route handlers (TS `res.cookie(name, val, opts)` / `Set-Cookie`; Python `response.set_cookie(name, val, ...)`), emit `TRANSPORT-OAUTH-CONSENT-COOKIE-WEAK` (`medium`, CWE-614/CWE-1004) when the cookie is missing any of: `__Host-` name prefix, `secure: true` / `secure=True`, `httpOnly: true` / `httponly=True`, or explicit `sameSite` / `samesite` (`"lax"` or `"strict"`, rejecting `"none"`).
  - [x] `[MODIFY]` `internal/rules/engine.go`, `internal/rules/transport.go`, `internal/audit/static.go`:
    - Register all four `SAMPLING-*` rules and `TRANSPORT-OAUTH-CONSENT-COOKIE-WEAK` in the v1.3 rule catalog; map `sampling-system-prompt` Opengrep taint matches to `SAMPLING-SYSTEM-PROMPT-TAINT` (`high`, `FamilySamplingSecurity`).
- **Verification:**
  ```bash
  opengrep validate ./internal/opengrep/rules && opengrep test ./internal/opengrep/rules
  CGO_ENABLED=1 go test -race -count=1 ./internal/opengrep/... ./internal/extract/... ./internal/rules/... ./internal/audit/...
  ```

---

### Slice 5: Fixtures, Regression Suite & Living Docs Sync

- **Depends on:** Slices 1–4
- **Implementation checklist:**
  - [x] `[ADD]` Positive and negative fixtures under `testdata/fixtures/transport_oauth_sampling/`:
    - Shared singleton vs per-request factory vs session-Map TS & Python ASGI fixtures + `FastMCP.streamable_http_app()` benign control.
    - OAuth missing audience vs `expectedResource` / `aud` check / RFC 7662 introspection benign controls.
    - Query-string `access_token` auth predicate vs `next_token`/`cursor` pagination benign control.
    - Empty-string env fallback + fail-open guard vs fail-closed `os.environ["TOKEN"]` benign control.
    - Weak `sessionIdGenerator` (`Math.random`, `random.randint`, `uuid.uuid1`) vs `crypto.randomUUID()` / `secrets.token_urlsafe` benign controls.
    - WebSocket MCP server without vs with Origin check (both loopback and `0.0.0.0`).
    - Sampling `"allServers"`, unguarded `"thisServer"`, tainted `system_prompt`, unbounded `while True` + `tool_concurrency=0` vs `"none"`, constant `system_prompt`, and bounded `range(5)`/`for (let i=0; i<5; i++)` benign controls.
    - OAuth `/consent` cookie missing `__Host-`/`Secure`/`HttpOnly`/`SameSite` vs hardened `__Host-` cookie benign control.
  - [x] `[MODIFY]` Living docs (present tense only): `docs/SPEC.md`, `docs/architecture/transport-and-oauth.md`, `docs/architecture/static-pipeline.md`, `docs/architecture/contracts-and-reporting.md`, `docs/architecture/test-matrix.md`.

---

## Final Release Gate

```bash
opengrep validate ./internal/opengrep/rules && opengrep test ./internal/opengrep/rules
CGO_ENABLED=1 go test -race -count=1 ./...
golangci-lint fmt ./... && golangci-lint run ./... && golangci-lint run --build-tags=staticacceptance ./...
bash scripts/check-acceptance.sh ./internal/opengrep TestOpengrepIntegration
bash scripts/check-acceptance.sh ./internal/report TestSARIFSchema
bash scripts/check-acceptance.sh ./cmd/telltale TestStaticE2E
bash scripts/check-acceptance.sh ./cmd/telltale TestHeldOutCorpus
bash scripts/check-test-diff.sh
```
