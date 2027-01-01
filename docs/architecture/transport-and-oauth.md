# HTTP/SSE/WebSocket Transport, Auth/CORS, Static OAuth & Consent-Cookie Security — Architecture & Contracts

> **Boundary:** All checks in this document are **strictly static and offline** (`dynamic_status: not_applicable` under `--verify`). Live HTTP/MCP and OAuth probing exist exclusively behind `telltale probe` (see [live-probe.md](live-probe.md)).

---

## 1. Cross-File HTTP/SSE Transport Linking (`internal/extract/facts/transports.go`)

HTTP/SSE MCP servers frequently split transport registration, middleware setup, and listener startup across modules (e.g., `routes.ts` mounts a transport on a router, `app.ts` attaches auth/CORS middleware, and `index.ts` calls `app.listen`).

### 1.1 CST-Free Per-Module `TransportModuleSummary`

No Tree-sitter `*sitter.Node` survives `sourceFile.parse()`. During Phase 1, each Python and TS/JS file emits pure-Go transport records:

* **Local scopes & transport declarations:** `stdio`, `sse`, `streamable_http` sites with local options (`Host`, `BindHostSource`, `UnknownHost`, `Auth`, `DNS`, `CORS`, `ReflectedCORS`, `CredentialsCORS`).
* **Exported app / router / factory bindings:** Named and default exports of Express/Fastify/Hono/FastAPI/Starlette app or router instances and factory returns (`createApp()`).
* **Cross-file wiring edges:**
  * Listeners targeting an imported app: `app.listen(port, host)`, `http.createServer(app).listen(...)`, `@hono/node-server.serve({ fetch: app.fetch, hostname })`, `uvicorn.run(app, host=...)`.
  * Router/sub-app mounts: `app.use("/mcp", mcpRouter)`, `app.mount("/mcp", subApp)`, `app.include_router(mcpRouter, dependencies=[...])`, `Route`/`Mount` entries referencing imported handlers.
  * Imported middleware references: `app.use(requireAuth)` / `Depends(verify_token)` where the auth guard or CORS config lives in an imported helper module.

### 1.2 Bounded Cross-File Resolution (`facts.LinkTransports`)

```mermaid
flowchart LR
    M1["routes.ts / routes.py<br/>SSEServerTransport / StreamableHTTP"] -->|"mounted into"| M2["app.ts / app.py<br/>Auth, Host/Origin, CORS middleware"]
    M2 -->|"imported by"| M3["index.ts / main.py<br/>listen(port, host) / uvicorn.run(app, host=...)"]
    M3 -->|"LinkTransports (depth ≤ 4)"| TF["Merged TransportFact"]
```

* **Depth & budget bounds:** Cross-file app/router/middleware traversal caps at depth 4 with a visited-node cycle set and per-file expansion budget accounting.
* **Distinct-app isolation:** Each constructed app/router carries a unique `(file, localScopeID)` identity. Shared routers emit one `TransportFact` per incoming mount chain so mounting apps never share listeners or middleware; single-parent ordinals stay unchanged, and alternative chains share the expansion budget.
* **Determinism:** All graph merges iterate in sorted `(path, scopeID)` order.

### 1.3 Env-Fallback Host Resolution

Alongside string literals and omitted Node TCP hosts (`::`), extractors resolve literal fallback hosts in environment expressions:

* **Python:** `os.getenv("HOST", "0.0.0.0")`, `os.environ.get("HOST", "0.0.0.0")`, `os.getenv("HOST") or "0.0.0.0"`.
* **TypeScript / JavaScript:** `process.env.HOST || "0.0.0.0"`, `process.env.HOST ?? "0.0.0.0"`, bounded fallback chains (`process.env.A || process.env.B || "0.0.0.0"`), and same-variable ternaries (`process.env.HOST ? process.env.HOST : "0.0.0.0"`).

Resolved fallbacks set `TransportFact.BindHost` to the literal and `TransportFact.BindHostSource = "env_default"` (`omitempty`). Dynamic host expressions without a literal fallback set `BindHostUnresolved = true` (`bind_host: null`).

### 1.4 Shared Stateful Instance Reuse (`TRANSPORT-SHARED-SERVER-INSTANCE`)

Mounted HTTP/SSE route handlers are checked for module-scoped or imported stateful MCP objects reused across requests; a shared instance sets `SharedServerInstance` and/or `SharedTransportInstance` on the linked `TransportFact` and emits `TRANSPORT-SHARED-SERVER-INSTANCE` (`high`, CWE-362/CWE-200) with trigger `shared_server_instance`, `shared_transport_instance`, or `shared_server_and_transport`.

* **TypeScript / JavaScript:** mounted `app`/`router` route handlers (`post`, `get`, `all`, `use`), `http.createServer(...)` callbacks, Fastify routes/hooks, and Hono routes are inspected. `transport.handleRequest(...)` / `transport.handlePostMessage(...)` called on a module-scoped or cross-file imported transport, or `server.connect(...)` whose server or transport is module-scoped/imported, flags the transport. Exempt: handler-local `new McpServer(...)` / `new Server(...)` / `new StreamableHTTPServerTransport(...)` / `new SSEServerTransport(...)`, per-request factory calls (`createServer()`, `createTransport()`), session-keyed `Map.get(...)` / `Record[...]` lookups, and `StdioServerTransport`.
* **Python:** mounted FastAPI/Starlette/ASGI route handlers (`@app.post`, `@app.get`, `@app.route`, `Route`, `Mount`, raw ASGI `async def handle(scope, receive, send)`) using module-scoped/imported `StreamableHTTPServerTransport`, `StreamableHTTPSessionManager`, or low-level `Server` instances are inspected (`handle_request(...)`, `run(...)`). Exempt: handler-local construction, per-request factory returns, dict-keyed session lookups (`transports.get(...)`, `sessions[...]`), `stdio_server()`, and `FastMCP.streamable_http_app()` (the SDK manages per-session transports internally).

### 1.5 Session-ID Generator Entropy (`TRANSPORT-SESSION-ID-WEAK`)

* **TypeScript / JavaScript:** the `sessionIdGenerator` option on `StreamableHTTPServerTransport` (inline callback or same-file helper up to depth 2) is scanned for non-CSPRNG primitives: `Math.random`, `Date.now`, `new Date().getTime()`, `uuid.v1`/`uuidv1`, and module-scoped counter increments. `crypto.randomUUID()`, `randomBytes`, `uuidv4`, `nanoid`, and `ulid` are allowed.
* **Python:** the `session_id_generator` keyword on streamable HTTP transports/session managers/app factories and attribute assignments (`manager.session_id_generator = ...`) are scanned (same-file helper up to depth 2, lambda, or function). `random.randint`/`random.random`/`random.choice`/`random.randrange`, `uuid.uuid1`, `time.time`, and incrementing counters are weak; `secrets.token_urlsafe`, `secrets.token_hex`, `uuid.uuid4`, and `os.urandom` are allowed.
* Weak generators set the internal `WeakSessionIDGenerator` transport option and emit `TRANSPORT-SESSION-ID-WEAK` (`medium`, CWE-330, trigger `weak_session_id_generator`).

### 1.6 WebSocket MCP Transport Extraction (`TRANSPORT-WS-MISSING-ORIGIN`)

WebSocket MCP servers use `Kind = "websocket"` and transport ID `transport:<lang>:<escaped-path>:websocket#<n>`. `EvaluateTransports` emits `TRANSPORT-WS-MISSING-ORIGIN` (`high`, CWE-346, trigger `ws_missing_origin`) whenever `DNSRebindingProtected` is false, including loopback binds (`127.0.0.1`/`localhost`/`::1`)—browser Cross-Site WebSocket Hijacking bypasses CORS preflight against local listeners.

* **Python:** recognizes `mcp.server.websocket.websocket_server` and MCP-bound FastAPI/Starlette `@app.websocket` routes dispatching through `websocket_server` or low-level `server.run(...)`; listener host comes from `uvicorn.run`. Origin/Host validation is set only when `websocket.headers.get("origin"|"host")` / subscript reads are validated (comparison, membership, or check) before `accept()`; checks after `accept()` do not count.
* **TypeScript / JavaScript:** recognizes `ws` `WebSocketServer`/`Server` instances only when the module is wired to an MCP server/transport (`server.connect(...)`, MCP SDK import, or MCP connect calls), excluding unrelated HMR/live-reload WebSocket usage. `verifyClient`, `connection`, or `upgrade` handlers that inspect `req.headers.origin` or `req.headers.host` (including parsed request/header variables) set `DNSRebindingProtected`.

---

## 2. Auth, Bind-Host & CORS Evaluation Matrix (`internal/rules/transport.go`)

Every `sse` and `streamable_http` `TransportFact` is evaluated deterministically with overlap suppression so each misconfiguration emits one finding with fixed severity. WebSocket `TransportFact` entries are evaluated only for missing Origin/Host validation (§1.6).

### 2.1 Authentication & Exposure Rules

| Condition | Emitted Rule ID | Severity | CWE | Notes |
| --- | --- | --- | --- | --- |
| Wildcard bind (`""`, `"0.0.0.0"`, `"::"`, omitted Node TCP host, or env-default wildcard) and `!AuthDetected` | `TRANSPORT-UNAUTH-EXPOSED` | high | CWE-306, CWE-284 | Anchor: `bind=<host>` (or `bind=env_default:<host>`). |
| Any other resolved non-loopback host (IP or hostname, e.g. `192.0.2.1`, `localhost.example`) and `!AuthDetected` | `TRANSPORT-MISSING-AUTH` | medium | CWE-306 | Specific non-wildcard addresses do not establish wildcard exposure. |
| Loopback bind (`"localhost"`, `"127.0.0.1"`, `"::1"`) with valid Origin/Host protection (`DNSRebindingProtected`, not explicitly disabled or wildcard) and `!AuthDetected` | `TRANSPORT-MISSING-AUTH` | low | CWE-306 | Legitimate defense-in-depth: same-host local processes only and browser CSRF/DNS-rebinding is blocked. |
| Unprotected loopback bind, unresolved/router-only bind (`BindHostUnresolved == true`), and `!AuthDetected` | `TRANSPORT-MISSING-AUTH` | medium | CWE-306 | Catches unauthenticated local/reverse-proxied HTTP/SSE MCP routes (CVE-2025-49596, CVE-2026-33032). Never duplicates `TRANSPORT-UNAUTH-EXPOSED`. |
| Loopback bind (`"localhost"`, `"127.0.0.1"`, `"::1"`) and `!DNSRebindingProtected` | `TRANSPORT-DNS-REBINDING` | medium | CWE-350, CWE-346 | Independent of auth; checks SDK `enableDnsRebindingProtection` / `allowedHosts` / `allowedOrigins`, `TrustedHostMiddleware`, or explicit Host/Origin validation. |

* **Unmounted library helpers:** A `createMcpHandler` helper that is never attached to an actual listener or route mount still emits an inventory/linking `TransportFact`, but does not emit `TRANSPORT-MISSING-AUTH`. The finding is gated on reaching a concrete listener, `app.listen`/`serve`/`createServer(...).listen`, or route/middleware registration.

* **Host & loopback classification:** Loopback includes `127.0.0.0/8`, bracketed `::1`, and case-insensitive `localhost` (with optional trailing dot); evidence preserves the original host spelling. Transport objects with no listener keep an unresolved host. SDK-defaulted loopback applies only when an actual Python run, Uvicorn listener, or TS/JS listener/start call is present.
* **Authentication detection rules:**
  * **Python:** `FastMCP` constructor and HTTP app factory (`sse_app`/`streamable_http_app`) options contribute host, middleware/dependencies, and local/imported transport-security settings. Literal falsy `auth=` values (`None`, `False`, `""`, zero, empty containers), `AuthContextMiddleware` (context-only), and unknown wrappers do not establish auth.
  * **Python middleware:** Recognizes SDK `RequireAuthMiddleware`, Starlette `AuthenticationMiddleware(backend=...)` (including bounded cross-file wrappers returning the middleware around an `app` param), custom `dispatch()` classes (`BaseHTTPMiddleware`), and structurally verified raw ASGI `__call__` middleware via `.add_middleware(...)` or direct wrapping (`Middleware(app)`, including `if`/`elif`/`else` and ternary app assignments). Path-scoped auth tracks route coverage and suppresses auth outside `streamable_http_path`. Inside `dispatch()`/`__call__`, fail-closed guards recognize `secrets.compare_digest`/`hmac.compare_digest`, derived bearer extraction (`.removeprefix`, `.strip`, `.split`, `.partition`, slices), positional/keyword 401/403 responses, benign pre-guard assignments, and exact literal health-probe/OPTIONS exemptions; optional bypasses, non-401/403 returns, and post-`call_next` checks remain unprotected.
  * **TypeScript / JavaScript:** Recognizes Express/Hono auth middleware (`provenMiddlewareAuthFunction`, `hono/bearer-auth`), middleware factories (`provenAuthFactoryFunction`), path-guarded conditional middleware (including path bypass guards before the auth guard and path-scoped `app.use("/mcp", ...)`), and negated auth helpers (`provenAuthPredicate`, `provenInlineRouteAuthGuard`), including imported helpers proven via cross-file export summaries and `await`ed `async` helpers. Header verification is proven via direct comparison or `timingSafeEqual`, Fetch `req.headers.get(...)`, optional normalizations (`Buffer.from`, `.length`, `.trim*`, `.toLowerCase`/`.toUpperCase`, `.toString()`, `.split(" ")[1]`/`.at(1)`, `?.`, `as` casts), literal or truthiness-proven `process.env.*`/`process.env["KEY"]`/local secret bindings (including template literals), `&&` conjunctions, early-return rejections, ternary rejections, positive-branch continuation guards, and Fetch rejections (`new Response(..., { status: 401 })`, `Response.json(..., { status: 401 })`). Direct calls to `createMcpHandler`/`toNodeHandler`-bound variables inside Express handler wrappers are linked to the route and listener, and SDK v2 `toNodeHandler` inspects `{ fetch: ... }` object literals and 1-argument Fetch `(req) => Response` handlers. Unknown helpers and fail-open optional checks remain unprotected.
  * **Localhost origin/host helpers:** SDK v2 `localhostHostValidation`/`localhostOriginValidation`/`LocalhostOriginMiddleware`, factory-returned host/origin middleware, and locally defined or exported localhost origin/host predicate helpers (e.g. `isLocalhostOrigin(origin)` checking literal loopback hostnames) establish Origin/Host protection when used in a rejecting guard; unrelated or fail-open helpers do not.

### 2.2 CORS & Credentials Rules

Permissive CORS configurations detected:

* **Wildcard origin:** `allow_origins=["*"]` (including bounded stable local string-list variables/concatenations), `origin: "*"`, `Access-Control-Allow-Origin: *`, and bare Express `cors()`.
* **Reflected / regex-all origin:** `cors({ origin: true })`, `allow_origin_regex=".*"` (or `^.*$`), or copying `req.headers.origin` / `request.headers.get("origin")` directly into `Access-Control-Allow-Origin` without a literal allowlist check.
* **Credentials enabled:** `credentials: true` (Express/Fastify/Hono), `allow_credentials=True` (FastAPI/Starlette), `Access-Control-Allow-Credentials: true`, and literal middleware option values `1` or `"true"`.

| Condition | Emitted Rule ID | Severity | CWE | Notes |
| --- | --- | --- | --- | --- |
| Permissive CORS (wildcard or unvalidated reflected origin) and `CredentialsCORS == true` | `TRANSPORT-CORS-CREDENTIALS` | high | CWE-942 | Suppresses duplicate `TRANSPORT-WILDCARD-CORS` on the same transport. |
| Permissive CORS (wildcard, bare `cors()`, or unvalidated reflected origin), `CredentialsCORS == false`, and (`!DNSRebindingProtected` \|\| `!ExplicitHostOrigin`) | `TRANSPORT-WILDCARD-CORS` | medium | CWE-942 | Suppressed when both DNS-rebinding protection and an explicit Host/Origin check exist (without credentials). Emits `cors=*` for literal wildcard (preserving frozen Schema 1.2 fingerprints) and `cors=reflected` for reflected origins. |

### 2.3 Query-String Auth Tokens (`TRANSPORT-OAUTH-QUERY-TOKEN`)

Evaluated across **all** MCP HTTP/SSE transports (`EvaluateTransportAuthIssues`, without the OAuth scope guard) whenever any HTTP/SSE transport exists. `medium`, CWE-598, trigger `oauth_query_token`.

* **TypeScript / JavaScript:** detects auth-named query extraction (`req.query.<key>`, `request.query[<key>]`, `url.searchParams.get(<key>)`, `c.req.query(<key>)`) for keys `access_token`, `token`, `auth_token`, `bearer`, `jwt`, `api_key`, `apikey`, `api-key`, and `auth` whose value feeds an auth predicate, comparison, verifier, or authorization header.
* **Python:** detects `request.query_params.get(...)`, `request.args.get(...)`, `query_params[...]` (including aliases) under the same auth-key allowlist and consumer rule.
* Pagination parameters (`cursor`, `next_token`, `page_token`, `continuation_token`, `offset`, `limit`) and non-auth uses (logging, response echo) are excluded.

### 2.4 Fail-Open Empty Environment Secrets (`TRANSPORT-AUTH-FAIL-OPEN-SECRET`)

Evaluated across **all** MCP HTTP/SSE transports (`EvaluateTransportAuthIssues`) whenever any HTTP/SSE transport exists. `high`, CWE-306/CWE-636, trigger `auth_fail_open_secret`.

* **TypeScript / JavaScript:** an empty-string environment fallback (`process.env.NAME ?? ""`, `process.env.NAME || ""`, or bound equivalent) paired with a fail-open guard (`if (!secret) return true` / `return next()`) or an auth rejection branch bypassed when unset emits the finding. Fail-closed guards (`if (!secret) return res.status(401)...`, `if (!secret || mismatch)`) and no-fallback env reads stay clean.
* **Python:** empty/default-fallback env reads (`os.environ.get("NAME", "")`, `os.getenv("NAME", "")`, `os.getenv("NAME") or ""`, or absent default `None`) paired with fail-open guards (`if not secret: return True`, `return await call_next(request)`, or `if secret and ...` bypass) emit the finding. Fail-closed `os.environ["NAME"]` subscripts, `if not secret: raise`, and `if not secret or mismatch: reject` guards stay clean.

---

## 3. Static OAuth Security Analysis (`TRANSPORT-OAUTH-*`)

Combines Tree-sitter config/metadata extraction with Opengrep taint rules (`oauth-open-redirect`, `oauth-token-passthrough`).

### 3.1 Repository Scope Guard

To prevent noise in unrelated repositories, OAuth-scoped findings (`TRANSPORT-OAUTH-MISSING-AUDIENCE`, `TRANSPORT-OAUTH-OPEN-REDIRECT`, `TRANSPORT-OAUTH-INSECURE-CONFIG`, `TRANSPORT-OAUTH-TOKEN-PASSTHROUGH`, and `TRANSPORT-OAUTH-CONSENT-COOKIE-WEAK`) fire only when the repository contains at least one of:

* A detected HTTP/SSE MCP transport (`sse` or `streamable_http`), or
* An explicit MCP OAuth SDK import (`@modelcontextprotocol/sdk/server/auth/*`, `auth.{js,ts,mjs}`, SDK v2 server auth subpaths, `mcp.server.auth.*`), or
* A declared literal (including static TS/JS template literal) MCP OAuth discovery route (`/.well-known/oauth-protected-resource` or `/.well-known/oauth-authorization-server`).

### 3.2 Rule Contracts

* **`TRANSPORT-OAUTH-OPEN-REDIRECT` (high, CWE-601):**
  * *Opengrep taint (`oauth-open-redirect`):* Inbound authorize/callback/register parameters (`redirect_uri`, `callback`, `return_to`, `next` from query/body/form params) flowing to HTTP redirects (`res.redirect`, `reply.redirect`, `c.redirect`, `RedirectResponse`, `Response.redirect`, or `Location` header). Sanitized by explicit membership/equality checks against registered `redirect_uris`/literal allowlists, or constant-origin URL construction fixing scheme + host.
  * *Tree-sitter config:* Wildcard `"*"`, HTTP(S) subdomain wildcards (`https://*[.example.com/cb](https://.example.com/cb)`), or catch-all regex in `redirect_uris` / `allowedRedirectUris` / dynamic client registration validation.
* **`TRANSPORT-OAUTH-INSECURE-CONFIG` (medium, CWE-319, CWE-345):**
  * *Tree-sitter config/metadata extraction* across Python dicts/call kwargs and TS/JS object literals (`mcpAuthRouter`, `ProxyOAuthServerProvider`, `AuthSettings`, `ClientRegistrationOptions`, `OAuthMetadata`, `/.well-known/oauth-*` responses, gated by §3.1):
    * **Plaintext non-loopback endpoints:** Literal `http://` URLs in `issuer_url`, `authorization_endpoint`, `token_endpoint`, `registration_endpoint`, `revocation_endpoint`, `resource_server_url`, `jwks_uri`, `service_documentation_url`, `authorization_servers`, and camelCase/SDK variants. Plaintext `issuer` and `resource` keys are context-gated (flagged only alongside another recognized OAuth key or OAuth API callee). Loopback `http://` (`localhost`, `127.0.0.1`, `[::1]`) is exempt per RFC 8252.
    * **Weak or disabled PKCE:** `code_challenge_methods_supported` containing `"plain"` or `[]` (including bounded stable local Python list vars), or explicit `require_pkce=False` / `pkceRequired: false` / `requirePKCE: false` / `enforce_pkce=False` / `enforcePkce: false`.
* **`TRANSPORT-OAUTH-TOKEN-PASSTHROUGH` (medium, CWE-287):**
  * *Opengrep taint (`oauth-token-passthrough`):* Inbound MCP HTTP Authorization / Bearer header reads (`req.headers.authorization`, `req.header("authorization")`, `request.headers.get("authorization")`, FastAPI `HTTPAuthorizationCredentials.credentials`) flowing to outbound HTTP Authorization headers (`fetch`, `axios`, `got`, `undici`, `requests`, `httpx`, `aiohttp`). Sanitized when tokens are re-minted or exchanged downstream rather than forwarded verbatim.

### 3.3 OAuth 2.1 Audience Binding (`TRANSPORT-OAUTH-MISSING-AUDIENCE`)

Strictly gated by the §3.1 OAuth scope guard (`RequiresOAuthScope: true`); `high`, CWE-346/CWE-287, trigger `oauth_missing_audience`.

* **TypeScript / JavaScript:** `requireBearerAuth(...)`/`verifyBearerToken(...)` omitting `expectedResource`/`resourceMetadataUrl`, `verifyAccessToken` implementations omitting `aud`/`resource`/`client_id` validation, and `jwt.verify`/`jwt.decode`/`jose.jwtVerify` omitting a configured `audience`.
* **Python:** `jwt.decode(...)` omitting a non-empty `audience=` or disabling `verify_aud: False`, and `verify_token`/`verify_access_token` implementations omitting `aud`/`resource`/`client_id` validation.
* Suppressed when the verifier/handler explicitly checks `aud`, `resource`, or `client_id` against a configured non-empty constant/literal/environment value or an RFC 7662 token-introspection response that is checked for `active` plus `aud`/`resource`/`client_id`. Empty, boolean, numeric, and dynamic expected values do not suppress.

### 3.4 OAuth Consent-Cookie Hygiene (`TRANSPORT-OAUTH-CONSENT-COOKIE-WEAK`)

Strictly gated by the §3.1 OAuth scope guard (`RequiresOAuthScope: true`); `medium`, CWE-614/CWE-1004, trigger `oauth_consent_cookie_weak`.

* In `/authorize` or `/consent` route handlers, TypeScript `res.cookie(...)`/`res.setCookie(...)` and `Set-Cookie` assignments/headers (`setHeader`, `header`, `set`, `append`, `addHeader`, `res.headers["Set-Cookie"] = ...`) and Python `response.set_cookie(...)`, `Set-Cookie` header assignment, header append/set, and `headers={...}` dictionaries are checked.
* Any cookie missing the `__Host-` name prefix, `Secure`, `HttpOnly`, or explicit `SameSite=Lax`/`Strict` (`SameSite=None` is rejected) emits `TRANSPORT-OAUTH-CONSENT-COOKIE-WEAK`. Hardened `__Host-` cookies with all attributes are clean; unrelated routes/cookies (e.g. `/login`) are ignored.

---

## 4. Fingerprinting & Routing

* All `TRANSPORT-*` rules use deterministic path-anchored SHA-256 fingerprints (`TransportFingerprint` / `OAuthFingerprint`), independent of line/column shifts; frozen Schema 1.2 single-file triggers preserve identical fingerprints.
* OAuth and transport-auth findings synthesize `surface_id` as `transport:<lang>:<path>:oauth#<n>` with a per-path ordinal; OAuth taint findings attach `call_chain` evidence only on cross-file traces (`trace[0].Path != sink path`). WebSocket findings use their `websocket#<n>` transport ID.
* OAuth Opengrep rules (`oauth-open-redirect`, `oauth-token-passthrough`) are dropped before normal Tree-sitter attribution (`internal/extract/extract.go`), routed solely to `EvaluateOAuth`, and excluded from zero-surface `unattributed_leads`. Sampling Opengrep matches are likewise routed solely to `EvaluateSamplingIssues` (see [static-pipeline.md](static-pipeline.md#26-mcp-sampling-security-extraction)).