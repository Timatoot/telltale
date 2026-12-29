# HTTP/SSE Transport, Auth/CORS & Static OAuth Security — Architecture & Contracts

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

---

## 2. Auth, Bind-Host & CORS Evaluation Matrix (`internal/rules/transport.go`)

Every `sse` and `streamable_http` `TransportFact` is evaluated deterministically with overlap suppression so each misconfiguration emits one finding with fixed severity.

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

---

## 3. Static OAuth Security Analysis (`TRANSPORT-OAUTH-*`)

Combines Tree-sitter config/metadata extraction with Opengrep taint rules (`oauth-open-redirect`, `oauth-token-passthrough`).

### 3.1 Repository Scope Guard

To prevent noise in unrelated repositories, `TRANSPORT-OAUTH-*` findings fire only when the repository contains at least one of:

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

---

## 4. Fingerprinting & Routing

* All `TRANSPORT-*` rules use deterministic path-anchored SHA-256 fingerprints (`TransportFingerprint` / `OAuthFingerprint`), independent of line/column shifts; frozen Schema 1.2 single-file triggers preserve identical fingerprints.
* OAuth findings synthesize `surface_id` as `transport:<lang>:<path>:oauth#<n>` with a per-path ordinal and attach `call_chain` evidence only on cross-file taint traces (`trace[0].Path != sink path`).
* OAuth Opengrep rules (`oauth-open-redirect`, `oauth-token-passthrough`) are dropped before normal Tree-sitter attribution (`internal/extract/extract.go`), routed solely to `EvaluateOAuth`, and excluded from zero-surface `unattributed_leads`.