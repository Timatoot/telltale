# HTTP/SSE Transport, Auth/CORS & Static OAuth Security — Architecture & Contracts

> **Implementation status:** Stage 1 single-file HTTP/SSE extraction, the base three `TRANSPORT-*` rules (`TRANSPORT-UNAUTH-EXPOSED`, `TRANSPORT-DNS-REBINDING`, `TRANSPORT-WILDCARD-CORS`), and all **v7** extensions below—cross-file transport graph linking, env-fallback host resolution, expanded auth/CORS+credentials matrix, and static OAuth security checks—are implemented and verified ([PLAN_V7.md](../plan_archive/PLAN_V7.md#slice-5-cross-file-httpsse-transport-linking-expanded-authcors--static-oauth-security), [v7 release-gate evidence](test-matrix.md#v7-release-gate)).
>
> All checks in this document are **strictly static and offline** (`dynamic_status: not_applicable` under `--verify`). Live HTTP/SSE verification and live OAuth / Token Passthrough probing remain out of scope per [SPEC §6](../SPEC.md#6-explicit-non-goals).

---

## 1. Cross-File HTTP/SSE Transport Linking (`internal/extract/facts/transports.go`)

Real-world HTTP/SSE MCP servers frequently separate transport registration, middleware setup, and listener startup across multiple modules (e.g., `routes.ts` mounts `StreamableHTTPServerTransport` on an Express `Router`, `app.ts` attaches auth/CORS middleware, and `index.ts` calls `app.listen(port, host)`).

### 1.1 CST-Free Per-Module `TransportModuleSummary`
No Tree-sitter `*sitter.Node` survives `sourceFile.parse()`. During Phase 1, each Python and TS/JS file emits pure-Go transport records:
* **Local scopes & transport declarations:** `stdio`, `sse`, `streamable_http` sites with local options (`Host`, `BindHostSource`, `UnknownHost`, `Auth`, `DNS`, `CORS`, `ReflectedCORS`, `CredentialsCORS`).
* **Exported app / router / factory bindings:** Named and default exports of Express/Fastify/Hono/FastAPI/Starlette app or router instances and factory returns (`createApp()`).
* **Cross-file wiring edges:**
  * Listener bindings targeting an imported app: `app.listen(port, host)`, `http.createServer(app).listen(...)`, `@hono/node-server.serve({ fetch: app.fetch, hostname })`, `uvicorn.run(app, host=...)`.
  * Router/sub-app mounts: `app.use("/mcp", mcpRouter)`, `app.mount("/mcp", subApp)`, `app.include_router(mcpRouter, dependencies=[...])`, `Route`/`Mount` entries referencing imported handlers.
  * Imported middleware references: `app.use(requireAuth)` / `Depends(verify_token)` where the auth guard or CORS config lives in an imported helper module.

### 1.2 Bounded Cross-File Resolution (`facts.LinkTransports`)
```mermaid
flowchart LR
    M1["routes.ts / routes.py<br/>SSEServerTransport / StreamableHTTP"] -->|"mounted into"| M2["app.ts / app.py<br/>Auth, Host/Origin, CORS middleware"]
    M2 -->|"imported by"| M3["index.ts / main.py<br/>listen(port, host) / uvicorn.run(app, host=...)"]
    M3 -->|"LinkTransports (depth ≤ 4)"| TF["Merged TransportFact"]
```
* **Depth & budget bounds:** Cross-file app/router/middleware traversal is capped at **depth 4** with a visited-node cycle set and per-file expansion budget accounting.
* **Distinct-app isolation:** Each constructed app/router carries a unique `(file, localScopeID)` identity. Shared routers emit one transport fact per incoming mount chain, so mounting apps never share listeners or middleware. Single-parent transport ordinals remain unchanged. Alternative chains consume the same bounded expansion budget as graph traversal.
* **Determinism:** All cross-file graph merges iterate in sorted `(path, scopeID)` order.

### 1.3 Env-Fallback Host Resolution
In addition to direct string literals and omitted Node TCP hosts (`::`), extractors resolve literal fallback host values in environment expressions:
* **Python:** `os.getenv("HOST", "0.0.0.0")`, `os.environ.get("HOST", "0.0.0.0")`, `os.getenv("HOST") or "0.0.0.0"`.
* **TypeScript / JavaScript:** `process.env.HOST || "0.0.0.0"`, `process.env.HOST ?? "0.0.0.0"`, bounded chains such as `process.env.A || process.env.B || "0.0.0.0"`, and same-variable ternaries such as `process.env.HOST ? process.env.HOST : "0.0.0.0"`.

When a literal fallback resolves, `TransportFact.BindHost` records the fallback literal and `TransportFact.BindHostSource` records `"env_default"` (`omitempty` in Canonical JSON `1.2`). Dynamic host expressions with no literal fallback keep `BindHostUnresolved = true` (`bind_host: null`).

---

## 2. Auth, Bind-Host & CORS Evaluation Matrix (`internal/rules/transport.go`)

Every `sse` and `streamable_http` `TransportFact` is evaluated deterministically with strict overlap suppression so one misconfiguration produces one clear finding with 1:1 fixed severity:

### 2.1 Authentication & Exposure Rules
| Condition | Emitted Rule ID | Severity | CWE | Notes |
| :--- | :--- | :--- | :--- | :--- |
| Wildcard bind (`""`, `"0.0.0.0"`, `"::"`, omitted Node TCP host, or env-default wildcard) **and** `!AuthDetected` | `TRANSPORT-UNAUTH-EXPOSED` | `high` | CWE-306, CWE-284 | Anchor: `bind=<host>` (or `bind=env_default:<host>`). |
| Any other resolved non-loopback host (IP or hostname, e.g. `192.0.2.1`, `localhost.example`) **and** `!AuthDetected` | `TRANSPORT-MISSING-AUTH` | `medium` | CWE-306 | A specific non-wildcard address/hostname does not establish wildcard exposure. |
| Loopback bind (`"localhost"`, `"127.0.0.1"`, `"::1"`) **or** unresolved/router-only bind (`BindHostUnresolved == true`) **and** `!AuthDetected` | `TRANSPORT-MISSING-AUTH` | `medium` | CWE-306 | Catches unauthenticated local/reverse-proxied stateful HTTP/SSE MCP routes (CVE-2025-49596, CVE-2026-33032). Never duplicates `TRANSPORT-UNAUTH-EXPOSED` on the same transport. |
| Loopback bind (`"localhost"`, `"127.0.0.1"`, `"::1"`) **and** `!DNSRebindingProtected` | `TRANSPORT-DNS-REBINDING` | `medium` | CWE-350, CWE-346 | Independent of auth; checks SDK `enableDnsRebindingProtection` / `allowedHosts` / `allowedOrigins`, `TrustedHostMiddleware`, or explicit `Host`/`Origin` validation. |

Python `FastMCP` constructor and HTTP app factory (`sse_app` / `streamable_http_app`) options contribute host, middleware/dependencies, and local or imported transport-security settings. Literal falsy `auth=` values (`None`, `False`, `""`, zero, and empty containers) do not establish authentication. Loopback classification includes all of `127.0.0.0/8`, bracketed `::1`, and case-insensitive `localhost` with an optional trailing dot; evidence preserves the original host spelling.

Transport objects with no listener retain an unresolved host. SDK-defaulted loopback applies only when an actual Python `run`, Uvicorn listener, or TS/JS listener/start call is present.

Python SDK `RequireAuthMiddleware` and Starlette `AuthenticationMiddleware(backend=...)` establish authentication, including bounded cross-file helpers that directly return the middleware around their app parameter. Custom Python middleware classes with a `dispatch()` method (e.g., `BaseHTTPMiddleware` subclasses) and structurally verified raw ASGI `__call__` middleware classes propagate their guard options both through `.add_middleware(...)` and direct ASGI wrapping (`Middleware(app)`), including across conditional `if`/`elif`/`else` and ternary app assignments. Path-scoped Python auth middleware tracks route coverage and suppresses auth for app paths outside the configured MCP `streamable_http_path`. Inside `dispatch()` / `__call__`, fail-closed auth guards recognize `secrets.compare_digest` / `hmac.compare_digest`, derived bearer token extraction (`.removeprefix`, `.strip`, `.split`, `.partition`, slices), positional or keyword `401`/`403` responses on Starlette/FastAPI response types, benign pre-guard assignments, and exact literal health-probe / `OPTIONS` exemptions while keeping optional auth bypasses, non-401/403 returns, and post-`call_next` checks unprotected. `AuthContextMiddleware` only supplies context and does not establish authentication. Unknown wrappers do not establish forwarding or protection.

For TS/JS, resolved synchronous negated auth helpers (`provenAuthPredicate`, `provenInlineRouteAuthGuard`) establish a guard when rejection is unconditional and header verification is proven via direct comparison or `timingSafeEqual`, optional normalizations (`Buffer.from`, `.length`, `.trim*`, `.toLowerCase`/`.toUpperCase`, `.toString()`, `?? null|undefined|""`), literal or truthiness-proven `process.env.*`/local secret bindings (including template literals), `&&` guard conjunctions, early-return rejections, or ternary rejections; unknown helpers and fail-open optional checks remain unprotected. Separately, Express/Hono auth middleware functions (`provenMiddlewareAuthFunction`, `hono/bearer-auth`) and middleware factories (`provenAuthFactoryFunction`) also establish authentication.

### 2.2 CORS & Credentials Rules
Detected permissive CORS configurations include:
* **Wildcard origin:** `allow_origins=["*"]` (including bounded stable local string-list variables and concatenations), `origin: "*"`, `Access-Control-Allow-Origin: *`, and bare Express `cors()` (which defaults to `*`).
* **Reflected / regex-all origin:** `cors({ origin: true })`, `allow_origin_regex=".*"` (or `^.*$`), or setting `Access-Control-Allow-Origin` directly from `req.headers.origin` / `request.headers.get("origin")` without a literal allowlist check.
* **Credentials enabled:** `credentials: true` (Express/Fastify/Hono), `allow_credentials=True` (FastAPI/Starlette), or `Access-Control-Allow-Credentials: true`. The literal middleware option values `1` and `"true"` also enable credentials in both Python and TS/JS extraction.

| Condition | Emitted Rule ID | Severity | CWE | Notes |
| :--- | :--- | :--- | :--- | :--- |
| Permissive CORS (wildcard or unvalidated reflected origin) **and** `CredentialsCORS == true` | `TRANSPORT-CORS-CREDENTIALS` | `high` | CWE-942 | Suppresses duplicate `TRANSPORT-WILDCARD-CORS` on the same transport. |
| Permissive CORS (wildcard, bare `cors()`, or unvalidated reflected origin), `CredentialsCORS == false`, **and** `(!DNSRebindingProtected \|\| !ExplicitHostOrigin)` | `TRANSPORT-WILDCARD-CORS` | `medium` | CWE-942 | Suppressed when both DNS-rebinding protection and an explicit `Host`/`Origin` check are present (unless credentials are enabled). Emits `cors=*` for literal wildcard (preserving v3–v6 fingerprints) and `cors=reflected` for reflected origins. |

---

## 3. Static OAuth Security Analysis (`TRANSPORT-OAUTH-*`)

Offline static OAuth analysis combines **Tree-sitter config/metadata extraction** (for static SDK and well-known metadata declarations) with **Opengrep taint rules** (for request-to-redirect and header-forwarding dataflow).

### 3.1 Repository Scope Guard (Zero Non-MCP Noise)
To prevent false positives in unrelated scripts or utility code, `TRANSPORT-OAUTH-*` findings are emitted **only** when the scanned repository contains at least one of:
1. A detected HTTP/SSE MCP transport (`sse` or `streamable_http`), **or**
2. An explicit MCP OAuth SDK import (`@modelcontextprotocol/sdk/server/auth/*` or `auth.{js,ts,mjs}`, SDK v2 server auth subpaths, `mcp.server.auth.*`), **or**
3. A declared literal (including static TS/JS template literal) MCP OAuth discovery route (`/.well-known/oauth-protected-resource` or `/.well-known/oauth-authorization-server`).

### 3.2 Rule Contracts

#### `TRANSPORT-OAUTH-OPEN-REDIRECT` (`high`, CWE-601)
* **Opengrep taint (`oauth-open-redirect`, `taint_interfile: true`):**
  * **Sources:** Inbound OAuth authorize/callback/register request parameters (`redirect_uri`, `callback`, `return_to`, `next` from `req.query`, `req.body`, `request.query_params`, FastAPI/Starlette query/form params).
  * **Sinks:** HTTP redirect responses (`res.redirect(target)`, `reply.redirect(target)`, `c.redirect(target)`, `RedirectResponse(target)`, `Response.redirect(target)`, or setting the `Location` response header).
  * **Sanitizers:** Explicit membership/equality check against a registered client's `redirect_uris` or a literal allowlist (`if redirect_uri not in client.redirect_uris: raise` / `if (!ALLOWED_REDIRECTS.includes(redirectUri)) return ...`), or constant-origin URL construction that fixes scheme + host.
* **Tree-sitter config:** Wildcard `"*"`, HTTP(S) subdomain-wildcard hosts such as `https://*.example.com/cb`, or permissive catch-all regex in OAuth `redirect_uris` / `allowedRedirectUris` / dynamic client registration validation.

#### `TRANSPORT-OAUTH-INSECURE-CONFIG` (`medium`, CWE-319, CWE-345)
* **Tree-sitter config/metadata extraction:** Inspects Python dictionaries, Python call keyword arguments, and TS/JS object literals across scanned files (covering MCP SDK OAuth APIs such as `mcpAuthRouter`, `ProxyOAuthServerProvider`, `AuthSettings`, `ClientRegistrationOptions`, `OAuthMetadata`, and `/.well-known/oauth-*` JSON responses; emission is gated at the repository level by §3.1):
  * **Plaintext non-loopback endpoints:** Literal `http://` URLs in `issuer_url`, `authorization_endpoint`, `token_endpoint`, `registration_endpoint`, `revocation_endpoint`, `resource_server_url`, `jwks_uri`, `service_documentation_url`, `authorization_servers`, and their camelCase/SDK variants (`authorizationUrl`, `tokenUrl`, `registrationUrl`, `revocationUrl`, `serviceDocumentationUrl`, `authorizationServers`, etc.). Plaintext `issuer` and `resource` keys are **context-gated** and flagged only when another recognized OAuth key (or recognized OAuth API callee in Python call keywords) establishes OAuth context. Loopback URLs (`http://localhost`, `http://127.0.0.1`, `http://[::1]`) are **explicitly exempt** per RFC 8252.
  * **Weak or disabled PKCE:** `code_challenge_methods_supported` explicitly including `"plain"` or declared as an empty list `[]` (including bounded stable local Python string-list variables), or explicit `require_pkce=False` / `pkceRequired: false` / `requirePKCE: false` / `enforce_pkce=False` / `enforcePkce: false` options.

#### `TRANSPORT-OAUTH-TOKEN-PASSTHROUGH` (`medium`, CWE-287)
* **Opengrep taint (`oauth-token-passthrough`, `taint_interfile: true`):**
  * **Sources:** Inbound MCP HTTP request `Authorization` / `Bearer` header reads (`req.headers.authorization`, `req.headers["authorization"]`, `req.header("authorization")`, `request.headers.get("authorization")`, `request.headers["authorization"]`, FastAPI `HTTPAuthorizationCredentials.credentials`).
  * **Sinks:** Outbound HTTP client `Authorization` headers (`fetch(..., { headers: { Authorization: ... } })`, `axios`, `got`, `undici`, `requests`, `httpx`, `aiohttp`).
  * **Sanitizers:** Re-minted/exchanged downstream tokens (e.g., signing a new JWT or calling a token-exchange/client-credentials endpoint and using the exchanged token rather than forwarding the inbound bearer credential verbatim).

---

## 4. Fingerprinting & Determinism
* All `TRANSPORT-*` rules use deterministic path-anchored SHA-256 fingerprints (`TransportFingerprint` / `OAuthFingerprint`), independent of line/column shifts.
* OAuth findings synthesize `surface_id` as `transport:<lang>:<path>:oauth#<n>` with a per-path ordinal across all OAuth issues and matches, and attach `call_chain` evidence only when `trace[0].Path != sink path` (cross-file taint traces).
* Existing v3–v6 `TRANSPORT-UNAUTH-EXPOSED`, `TRANSPORT-DNS-REBINDING`, and `TRANSPORT-WILDCARD-CORS` fingerprints remain unchanged for identical single-file triggers.
* OAuth Opengrep rules (`oauth-open-redirect`, `oauth-token-passthrough`) are dropped prior to normal Tree-sitter extraction attribution (`internal/extract/extract.go`), routed solely to `EvaluateOAuth`, and excluded from zero-surface MCP tool `unattributed_leads`.
