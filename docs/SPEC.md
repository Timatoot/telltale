# telltale — Product Specification

> **Status:** Current baseline is **v7 + post-v7 Wave 4 / `ENV-*` hardening** (Canonical JSON Schema `1.2`, 28 implemented finding IDs including the additive `ENV-*` environment-variable leak family; latest full live Rootless Podman release gate is v7 and post-v7 static coverage is recorded in [test-matrix.md](architecture/test-matrix.md#v7-release-gate)). The v7 rule-net expansion plan is archived in [PLAN_V7.md](plan_archive/PLAN_V7.md); historical v1–v7 plans live under `docs/plan_archive/`.
>
> **v8 P0 implemented:** Separates the strictly offline `telltale audit` / `telltale-sweep` boundary from the explicitly networked `telltale probe <url>` command, adds the additive Canonical JSON Schema `1.3` metadata model (protocol era, normative level, deprecation milestone, OWASP/SEP/RFC mappings, report check IDs) and era-aware OWASP-mapped SARIF, implements all 25 P0 finding IDs (`HTTP-01`–`HTTP-07`, `AUTH-01`–`AUTH-05`, `SCH-01`–`SCH-03`, `HTTP-05`, 53 total with the preserved 28 Schema `1.2` IDs), and ships the pure-Go `pkg/schemalint` analyzer plus P0 mock/fixture suites and release-gate evidence ([test-matrix.md § v8 P0](architecture/test-matrix.md#v8-p0-edge-case-coverage)).
>
> **v8 P1 implemented:** Adds the pure-Go `pkg/skillaudit` (`SKILL.md` bounded frontmatter parser, privilege traps, 3-bit Lethal Trifecta, malicious primitives) and `pkg/appaudit` (MCP Apps `ui://` CSP/visibility/DOM-XSS via authorized `golang.org/x/net/html`) analyzers, static `SKILL.md`/referenced-UI-HTML snapshot ingestion in `telltale audit`, and live `skills/list` parity, MCP Apps, Tasks entropy/oracle, and MRTR/elicitation payload and replay probes in `telltale probe`; adds 18 P1 finding IDs (71 total, preserving all 28 Schema `1.2` IDs) and P1 fixtures, mock suites, and release-gate evidence ([test-matrix.md § v8 P1](architecture/test-matrix.md#v8-p1-edge-case-coverage)). P2 checks remain specified in [PLAN_P2.md](PLAN_P2.md). See [PLAN_FOUNDATION.md](PLAN_FOUNDATION.md) and [live-probe.md](architecture/live-probe.md).

---

## 1. Purpose & Primary Users

**telltale** is a local-first, static-first, canary-verified security scanner for Model Context Protocol (MCP) server repositories, with an explicit opt-in live wire probe for deployed HTTP MCP endpoints.

* **Primary Users:**
  1. An AppSec engineer or MCP server author auditing a Python, TypeScript, or JavaScript MCP server repository (including polyglot repositories and static HTTP/SSE servers) before merging or approving it (`telltale audit`).
  2. A security researcher sweeping dozens or hundreds of pinned local open-source MCP repositories to hunt for high-signal, reportable advisories (`telltale-sweep` + targeted `telltale audit --verify`).
  3. A security engineer or MCP server operator probing a deployed HTTP MCP endpoint for live conformance, authentication, caching, schema, and extension security defects (`telltale probe`).
* **Core Value Proposition:** Correlate statically extracted MCP tools, resources, and HTTP/SSE transport configurations with reachable code sinks and cross-file parameter dataflow across Python, TypeScript, and JavaScript repositories; optionally prove high-risk exploits inside a hardened offline container; optionally probe live HTTP/MCP endpoints through an SSRF-hardened raw wire client; and emit honest, evidence-backed reports (terminal, Canonical JSON `1.2` baseline with additive `1.3`, SARIF `2.1.0`, standalone HTML) with a strict low-false-positive bar and without claiming that absence of findings proves safety.
* **Signal Philosophy:** Every emitted finding represents a high-signal security issue (proven metadata trick, explicit contract mismatch, tainted input reaching a dangerous sink without safe guards, or concrete transport exposure). Unannotated dangerous sinks (`exec`, `fs_write`, `fs_delete`, `network`) are preserved in `inventory[].inferred_sinks` for reconnaissance rather than inflated into noisy findings. On zero-surface partial repositories (`tools_discovered == 0 && resources_discovered == 0 && !coverage_complete`), unattributed taint matches from Opengrep's 11 high-severity taint rules outside `scripts/` (including `cmd-arg-exec`, `ssrf-redirect-bypass`, `env-dynamic-lookup`, and `env-exposure`) are surfaced in a dedicated, additive, non-gating `unattributed_leads` section rather than entering `findings[]` or affecting policy exit codes.

---

## 2. Primary User Flows

### Flow A: Default Static Audit (Safe by Default)
1. User runs `telltale audit <repo-path>` with optional CLI flags (`--json`, `--sarif`, `--html`, `--no-color`, `--lang`, `--include-build`, `--interfile`, `--fail-on`, `--verified-only`, `--strict`), uses `--help`/`-h` (`telltale --help`, `telltale help`, `telltale audit --help`) to print usage to `stdout` and exit `0`, or uses `--version`, `-version`, or `version` as the sole argument to print `telltale <version>` and exit `0`. A version query with extra arguments exits `2`.
2. `telltale` inspects the repository without importing, building, or executing any target code, and without invoking `git` or trusting `.gitignore`, `.semgrepignore`, `package.json`, or executable build scripts.
3. Ingestion copies in-budget regular source files for the selected languages (`.py`, `.ts`, `.tsx`, `.mts`, `.cts`, `.js`, `.jsx`, `.mjs`, `.cjs`, excluding `.d.*ts` declarations, well-known dependency/cache directories, and test directories/files) into a private per-run snapshot directory, plus bounded read-only `tsconfig.json` path alias metadata (`compilerOptions.baseUrl` / `paths` only). Every later static stage reads only that snapshot (see [static-pipeline.md](architecture/static-pipeline.md#1-repository-snapshot-boundary-internalingest)).
4. Opengrep scans the snapshot directory (`--project-root`) using embedded Python and TypeScript/JavaScript rules (single-file by default; `--enable-interfile` only when `--interfile` is explicitly passed) and returns sink spans and taint evidence.
5. Static extraction parses the snapshot with language-specific Tree-sitter grammars to extract MCP tools, resources, and HTTP/SSE transport setups. It resolves direct intra-repo handler imports, bounded `tsconfig.json` path aliases, cross-file schemas/constants/enums, bounded server propagation, static `ListTools`/`CallTool` routers, bounded static-array loops, and Go-side bounded helper call chains (depth ≤ 4) to attribute sink and taint matches to MCP entry points, recording parse errors and unresolved surfaces in coverage.
6. `telltale` prints a terminal summary, writes requested artifacts atomically (Canonical JSON `1.2`, SARIF `2.1.0`, standalone HTML), and exits per §5.

### Flow B: Opt-In Hardened Container Verification (`--verify`, `stdio` Only)
1. User explicitly opts into dynamic verification via `telltale audit <repo-path> --verify --image <local-oci-ref>`. The image must already exist in local Rootless Podman storage; `telltale` never builds or pulls images.
2. User may supply `--run-cmd "<command>"` to replace the image's `ENTRYPOINT`/`CMD`, and repeatable literal `--target-env KEY=VALUE` pairs for synthetic startup configuration (e.g., dummy API keys or allowed root paths). A literal `{workspace}` placeholder in either `--run-cmd` or `--target-env` is the user's assertion that the substituted value configures the server's allowed filesystem root.
3. Preflight (before any analysis): validate flags, Opengrep version and capability across embedded Python and TS/JS capability-probe rulesets (`python/fs_read.yaml`, `typescript/fs_read.yaml`, plus multi-file preflight when `--interfile` is set; full validation of all 48 embedded YAML files / 64 rule entries runs in the static acceptance suite), Rootless Podman capability (Podman ≥ 5.0, cgroup v2 controllers, local non-remote service), and local image presence. Any failure exits `2`.
4. For each verification session `telltale` creates a hardened `--network=none` container, inspects the created container to prove every mandatory isolation setting is in effect (fail-closed), starts it, and speaks MCP over `stdio`.
5. Independent host-side observations (live `tools/list`, `resources/list`/`resources/templates/list` + `resources/read`, pre/post `/workspace` and `/restricted-mut` filesystem snapshots, and synthetic canary leakage/marker checks) set each finding's `dynamic_status` (`confirmed`, `not_reproduced`, `inconclusive`, `skipped`, `not_applicable`).
6. Containers and disposable fixture directories are unconditionally removed before exit, including on timeout or `SIGINT`/`SIGTERM`; containers are self-limiting (`--rm` + runtime-enforced `--timeout`).

### Flow C: Local Batch Advisory Sweep (`telltale-sweep`)
1. Researcher prepares a local directory or manifest of pinned repository checkouts (fetched/pinned externally; `telltale-sweep` never invokes `git` or accesses the network). Relative paths in either manifest format resolve from the manifest directory.
2. User runs `telltale-sweep <repos-dir-or-manifest> [flags]` (`--workers`, `--lang`, `--include-build`, `--fail-on`, `--no-color`, `--interfile=auto|on|off` (default `auto`), `--per-repo-timeout`, `--json`, `--out-dir`), uses `--help`/`-h` to print usage to `stdout` and exit `0`, or uses `--version` or `-version` as the sole argument to print `telltale-sweep <version>` and exit `0`. A version query with extra arguments exits `2`.
3. `telltale-sweep` runs isolated static audits in parallel across targets. In default `--interfile=auto` mode, each target runs a fast intrafile pass first; when `len(analysis_limits.cross_file_helper_calls) > 0`, `telltale-sweep` re-runs Opengrep `--enable-interfile` on the **exact same snapshot** within the remaining `--per-repo-timeout` budget and gracefully retains the pass-1 report if pass 2 times out or errors. `telltale-sweep` emits a ranked triage table and aggregated JSON summarizing:
   * Findings ranked by severity (with `counts_by_family` emitted for triage context).
   * Zero-surface partial-repo `unattributed_leads` (ranked after findings and before `unannotated_sinks`).
   * High-risk unannotated `inferred_sinks` (`exec`, `fs_write`, `fs_delete`, `network`) on repos with zero findings.
   * Per-repo coverage health (`tools_discovered`, `resources_discovered`, `unresolved_registrations`, `cross_file_helper_calls`, parse errors) and interfile escalation/fallback state.
4. Each completed repository emits a sanitized progress line to `stderr`. With `--out-dir`, its canonical report is published atomically immediately and retained after cancellation or a later output error. The final aggregate JSON/table remain deterministic; failure while publishing them rolls back the aggregate only.

### Flow D: Live HTTP/MCP Probe (`telltale probe <url>`)
1. User explicitly invokes `telltale probe <url> [flags]` (or `telltale help probe` / `telltale probe --help` to print usage to `stdout` and exit `0`). This is the **only** telltale surface permitted to access the network; `telltale audit` and `telltale-sweep` remain 100% offline and never import the probe packages.
2. The positional `<url>` must use `http://` or `https://`, have a non-empty host, and contain no userinfo or fragment. Flags may precede or follow `<url>`. `--timeout` (default `10s`) bounds each HTTP request and `--probe-budget` (default `2m`) bounds the whole run.
3. `--era auto` (default) probes the `2026-07-28` stateless HTTP-native protocol via `POST server/discover` and falls back to `2025-11-25` `initialize` only when the server lacks `server/discover` support. Explicit `--era 2025-11-25 | 2026-07-28 | 2027-draft` values are enforced strictly with no silent fallback.
4. The default probe schedule is strictly read-only: it includes passive Agent Skills (`skills/list` + `resources/read` integrity/audit), MCP Apps (`resources/list` + mandatory `resources/read` content-item `_meta.ui` precedence + `tools/list` visibility), Tasks conformance (`tasks/list`/`tasks/result` removal, client capability gating, `Mcp-Name` correspondence), and MRTR/elicitation payload linting. `--active-conformance` gates every state-creating or mutating probe (task entropy sampling and cross-principal existence oracle, MRTR requestState tamper/replay retries always with `action: "decline"`, webhook harness, DPoP negative matrix, and similar opt-in checks). Disabled opt-in suites record `skipped_opt_in`, never silent success. Active task sampling accepts optional `--task-tool <name>` and `--task-sample-count <n>` tuning (`10 <= n <= 30`, default `16`); active MRTR probes accept optional `--elicitation-tool <name>`.
5. All HTTP/MCP wire traffic goes through the raw `net/http` client in `internal/rawprobe`: no auto-normalizing MCP SDK, no automatic redirect following (`http.ErrUseLastResponse`), exact `Host` and header fidelity, strict response-body caps, and two-tier dial-time SSRF blocking. Primary target loopback/RFC 1918 access is denied unless `--allow-private-target` is explicitly passed; server-supplied secondary URLs are **always** blocked from private/loopback/link-local/CGNAT/metadata addresses with zero CLI override.
6. Optional Principal A / Principal B bearer tokens (`--token-{a,b}`, `--token-{a,b}-env`, `--token-{a,b}-file`; mutually exclusive per principal) enable authenticated and multi-tenant differential probes. Every supplied token and its encoded variants are fed into fail-closed report redaction; the process exits `2` before publishing any artifact if a secret would escape. Tokens are never written to reports, fingerprints, or diagnostics.
7. Findings are written to a `ScanReport` with `schema_version: "1.3"`, `target.mode: "probe"`, canonical sanitized `target.endpoint`, and `target.protocol_era`. Live wire findings use `origin: "runtime"`, `static_status: "none"`, and `dynamic_status: "confirmed"` and carry era, normative level, deprecation milestone, check ID, OWASP, and SEP/RFC mappings. Artifact publication and policy gating match `telltale audit`; exit precedence is `2 > 1 > 3 > 0`, and `--strict` exits `3` only for `inconclusive` executed probes, not for `skipped_opt_in` suites.

---

## 3. In-Scope Targets & Detection Families (Python, TypeScript & JavaScript)

### Offline Audit vs Networked Probe Boundary (v8)
* **Offline static audit (`telltale audit`, `telltale-sweep`):** Python, TypeScript, and JavaScript repository snapshots plus statically extracted HTTP/SSE and OAuth configurations. No network access, no target code execution, and no imports of `internal/rawprobe` or `internal/probe` from `internal/audit`, `cmd/telltale-sweep`, or any static package. `telltale audit --verify` remains `stdio`-only inside `--network=none` Rootless Podman containers. Schema `1.2`'s 28 implemented finding IDs, severities, and v1–v7 fingerprints remain byte-identical.
* **Networked live probe (`telltale probe <url>`):** The sole sanctioned outbound network surface, implemented in `internal/rawprobe`, `internal/probe`, and `cmd/telltale/probe.go`. It probes MCP endpoints across `2025-11-25`, `2026-07-28`, and `2027-draft` eras for live HTTP conformance (`HTTP-*`), authentication/OAuth/CIMD security (`AUTH-*`), JSON Schema hygiene (`SCHEMA-*`), Agent Skills safety (`SKILL-*`), MCP Apps UI safety (`APP-*`), and extension security (`TASK-*`, `ELICIT-*`, `MRTR-*`, `CARD-*`, `EVT-*`, `H2STDIO-*`). Every probe test runs offline with `httptest.NewServer` / `httptest.NewTLSServer` and test-only dial hooks.
* **Shared offline analyzers (`pkg/`):** `pkg/schemalint`, `pkg/skillaudit`, and `pkg/appaudit` are public pure-Go packages with zero `internal/` imports, zero network access, and zero subprocess execution. They operate deterministically on untrusted bytes from both `telltale audit` snapshots and `telltale probe` wire payloads via adapters in `internal/rules/` and `internal/probe/`.
* **Approved dependency (`golang.org/x/net`):** Pure-Go `golang.org/x/net` is explicitly authorized only for `x/net/html` (P1 MCP Apps HTML tokenization in `pkg/appaudit`) and `x/net/http2` (P2 HTTP/2-over-stdio transport), when first imported by those slices. No third-party YAML, JWT, HTTP, or MCP SDK packages are approved; `go-tree-sitter` plus its official language grammars remain the sole CGo dependencies.

### Supported Languages & MCP Surfaces
* **Python (`.py`):**
  * **Tools:** `FastMCP` / `MCPServer` (`@server.tool(...)`, `server.add_tool(...)`, `server.tool(...)`, `mcp.tool`, bare `fastmcp.tool`, subclasses, class/bound methods `self.tool(...)`, class instance server fields, typed server parameters), community/SDK servers (`dedalus_mcp.MCPServer`, `zeromcp.McpServer`, Azure Functions `FunctionApp`/`Blueprint` with `mcp_tool`), `typing.cast` and structural wrapper classes (`functools.wraps`/`setattr`/`getattr`), and low-level `Server` (`@server.list_tools()` / `@server.call_tool()`). Resolves local and imported `mcp.types.Tool(...)` variables (≤ 4 hops), bounded cross-file server propagation (depth ≤ 4: exported singletons, factories, helper arguments, options/keyword passing, constructor injection), imported `const`/`Enum` tool names, imported/spread tool lists, `@server.call_tool()` literal/`match-case`/`dict` lookup tables & delegated routers (depth ≤ 4), and bounded static-array `for` registration loops (≤ 128 items) ([cross-file-discovery.md](architecture/cross-file-discovery.md)). Unresolved dispatch retains the inventory tool and records `unresolved_dispatch`; unresolved listing expressions record `dynamic_listing`.
  * **Resources:** `@server.resource("scheme://{param}")`, `server.add_resource(...)`, low-level `@server.list_resources()` / `@server.read_resource()`.
  * **HTTP/SSE transports (static-only):** `FastMCP.run(transport="sse" | "streamable-http")`, `SseServerTransport`, `StreamableHTTPSessionManager`, FastAPI / Starlette / uvicorn host binding, auth dependencies/middleware (including `AuthenticationMiddleware`, raw ASGI `__call__` middleware, and path-scoped auth), Host/Origin checks, `CORSMiddleware`, cross-file app/router/listener linking, `os.getenv`/`os.environ.get` default-host resolution, CORS credentials + regex/reflected origins, and static OAuth analysis (`mcp.server.auth.*`, `AuthSettings`, `/.well-known/oauth-*`; see [transport-and-oauth.md](architecture/transport-and-oauth.md)).
* **TypeScript (`.ts`, `.tsx`, `.mts`, `.cts`) & JavaScript (`.js`, `.jsx`, `.mjs`, `.cjs`):**
  * **Tools:** `@modelcontextprotocol/sdk` and SDK v2 `@modelcontextprotocol/server` `McpServer.registerTool(...)` (including object-first `registerTool({ name, inputSchema, execute })`), overloaded `McpServer.tool(...)`, low-level `Server.setRequestHandler(ListToolsRequestSchema / CallToolRequestSchema, ...)`, `McpServer.server` low-level access, `.bind(...)` aliases, community `fastmcp` `server.addTool(...)`, `tmcp`, `@remote-mcp/server`, `MCPRouter`, and class `tool` methods on MCP-tied classes. Resolves local and cross-file `inputSchema` / Zod / JSON-Schema definitions (spreads, `.extend()`, `.merge()`, `.shape`, `zodToJsonSchema`, depth ≤ 4), single-level wrappers containing one unambiguous inline callback, handler AST parameter fallback (retaining `unresolved_input_schema`), bounded server propagation (depth ≤ 4: exported singletons, factories, typed/untyped helpers, `{ server }` options objects, constructor injection), imported `const`/object-property/`enum` names, imported/spread tool arrays, `CallToolRequestSchema` `Record`/`Map` lookup tables & delegated routers (depth ≤ 4), and bounded static-array `for..of`/`.forEach` and structural `.register` factory loops ([cross-file-discovery.md](architecture/cross-file-discovery.md)).
  * **Resources:** `McpServer.registerResource(...)` / `.resource(...)`, `new ResourceTemplate(...)`, `fastmcp` `addResource` / `addResourceTemplate`, low-level `ListResourcesRequestSchema` / `ListResourceTemplatesRequestSchema` / `ReadResourceRequestSchema`.
  * **HTTP/SSE transports (static-only):** `StreamableHTTPServerTransport`, `SSEServerTransport`, SDK v2 `@modelcontextprotocol/node` transports, `WebStandardStreamableHTTPServerTransport`, `createMcpHandler`, `toNodeHandler`, `createMcpExpressApp`, Express / Fastify / Hono (`@hono/node-server`, `hono/bearer-auth`) / `http.createServer` host binding, auth middleware/helpers, Host/Origin validation, CORS configuration, cross-file app/router/listener linking, `process.env.HOST` default-host resolution, bare `cors()` / reflected origins / `credentials: true`, and static OAuth analysis (`@modelcontextprotocol/sdk/server/auth/*`, `mcpAuthRouter`, `ProxyOAuthServerProvider`, `/.well-known/oauth-*`; see [transport-and-oauth.md](architecture/transport-and-oauth.md)).
* **Intra-Repo Imports & Cross-File Taint:**
  * Direct handler imports + bounded read-only `tsconfig.json` `baseUrl`/`paths` alias resolution strictly inside the snapshot.
  * **Hybrid cross-function / cross-file taint:** Go-side bounded call-chain propagation (depth ≤ 4) over single-file Opengrep matches by default, connecting thin MCP handlers to local and imported helper modules—plus imported class/instance HTTP client methods (`client.get(url)` / `this.http.fetch(url)`)—with explicit call-chain evidence. Opt-in `--interfile` enables Opengrep `--enable-interfile` for deeper single-repo audits.

### Detection Families

| Family | Rule ID Prefix | Static Evidence (Default) | Dynamic Verification (`--verify`, `stdio` only) |
| :--- | :--- | :--- | :--- |
| **Tool & Schema Poisoning** | `POISON-*` | Deterministic inspection of names, titles, docstrings/descriptions, parameter descriptions, and annotation titles. Invisible/bidi/control Unicode is `static_status: proven` (with precision exemptions for valid emoji variation selectors/joiners and bounded multiline prose controls unless directives/bidi/tag/stego are present; see [static-pipeline.md §5](architecture/static-pipeline.md#5-static-rule-precision--sanitizer-contracts-internalrules--embedded-yaml)); prompt overrides, hidden exfil, and cross-tool misdirection are `suspected` (exempting negated directives within 64 bytes). | Live `tools/list` reconciliation (see [Live Inventory Reconciliation](#live-inventory-reconciliation-poison-dynamic)). |
| **Tool Contract Mismatch** | `CONTRACT-*` | Correlates explicit MCP annotations (`readOnlyHint=true`, `destructiveHint=false`, `openWorldHint=false`) with reachable handler sinks. Any reachable outbound network call contradicts `openWorldHint=false` and triggers `CONTRACT-OPENWORLD-NETWORK`, even when the URL is a fixed first-party endpoint. Missing annotations are `null`, never assumed. | Fresh container + seeded `/workspace`; quiescence check → `tools/call` → settle → diff. `openWorldHint=false` is `not_applicable`. |
| **Filesystem Boundary Escape** | `FS-*` | Taint correlation from untrusted tool or `resources/read` URI-template parameters (including bounded helper call chains; excluding scalar non-string types such as `int`/`float`/`bool`/`number`/`integer`/`boolean`/`bigint` and nullable wrappers) to filesystem read (`FS-PATH-TRAVERSAL`), write/overwrite/archive-extract (`FS-PATH-TRAVERSAL-WRITE`), or delete (`FS-PATH-TRAVERSAL-DELETE`) sinks without proven component-aware path confinement. `FS-WEAK-PATH-GUARD` (`medium`) flags lexical-only TS/JS `path.resolve` guards lacking `fs.realpath*` (CVE-2025-53109) and standalone broken path-guard helpers (`prefix_collision_no_sep`, `uncanonicalized_join`, `naive_dotdot_strip`), deduplicated into evidence when `FS-PATH-TRAVERSAL*` already fires on the same `(surface, param)`. | Runs only when `{workspace}` is claimed in `--run-cmd` or `--target-env` (otherwise `skipped`). Reads use `/restricted/<file-id>` canary content oracle (tools & `resources/read`). Writes/deletes use a fresh disposable `/restricted-mut` sentinel dir outside `/workspace` verified by host-side `os.Root` snapshot. `FS-WEAK-PATH-GUARD` is `not_applicable`. |
| **Command & Code Injection** | `CMD-*` | Taint correlation from untrusted tool or resource parameters (excluding scalar non-string types) to shell-interpreted execution (`CMD-INJECTION`), dynamic code execution (`CMD-CODE-EVAL`), or non-shell CLI argument/flag injection (`CMD-ARG-INJECTION`) on curated high-risk binaries (`git`, `curl`, `wget`, `tar`, `ssh`/`scp`/`sftp`, `rsync`, `find`, `rg`/`grep`, `chrome`/`chromium`) and wrappers (`GitPython`, `simple-git`, Playwright/Puppeteer launch args) lacking `--` separators (where honored), leading-`-` guards, or literal allowlists. | Fresh `--network=none` container; bounded shell, code-eval, and binary-aware offline flag-injection payloads tested against dual host-side positive oracles: (1) creation of a random non-secret marker file in `/workspace` (or removal of a seeded `/workspace` file by `find -delete` or `rg --pre=rm`; `grep` has no reachable oracle and verifies `inconclusive`) observed by host snapshot, or (2) `/restricted/<file-id>` canary token leakage in response. |
| **Server-Side Request Forgery** | `SSRF-*` | Taint correlation from untrusted tool or resource parameters (including numeric parameters, since ports/IDs can influence target URLs) controlling the **full URL or host** (not merely a path segment on a hardcoded base URL) reaching outbound HTTP/browser sinks (`requests`, `httpx`, `urllib`, `aiohttp`, `fetch`, `axios`, `got`, `undici`, `http`/`https`, `node-fetch`, `ky`, `superagent`, `ofetch`, `axios.create()`, `fetch(new Request(url))`, `http2.connect`, `urllib3`/`http.client`/`pycurl`/`curl_cffi`, class-field clients, and Playwright/Puppeteer `page.goto`) without an explicit host allowlist or complete private-IP/DNS confinement guard. Emits `SSRF-REDIRECT-BYPASS` (`high`) when an IP-guarded arbitrary-URL fetcher leaves automatic HTTP redirects enabled. | `not_applicable` (static-only; `--network=none` is never relaxed). |
| **SQL / Query Injection** | `SQL-*` | Taint correlation from untrusted tool or resource parameters (excluding scalar non-string types) interpolated/concatenated (f-string, `%`, `.format()`, `+`, `` `${...}` ``) into raw SQL query execution (`.execute`, `.executemany`, `.query`, `.raw`, `sql.unsafe`). Parameterized queries are excluded. | `not_applicable` (static-only). |
| **Environment-Variable Leak** | `ENV-*` | Taint correlation from untrusted tool/resource parameters into dynamic environment-variable lookup keys (`os.environ.get`, `os.getenv`, `os.environ[...]`, `process.env[...]`, `Reflect.get(process.env, ...)`) without an unmutated literal allowlist or static-key mapping (`ENV-DYNAMIC-LOOKUP`), and wholesale process-environment exposure through MCP responses, logs, serialization, or outbound output sinks (`ENV-VARIABLE-EXPOSURE`). Static single-key config reads, literal allowlists, and static-key projections remain excluded. | `not_applicable` (static-only). |
| **HTTP/SSE Transport Security** | `TRANSPORT-*` | Static inspection of HTTP/SSE MCP server setups (including cross-file depth-≤-4 app/router/listener linking and env-fallback host resolution): wildcard/env-wildcard binding without auth (`TRANSPORT-UNAUTH-EXPOSED`), missing auth on loopback, any other resolved non-loopback host (IP or hostname), or unresolved/router-only binds (`TRANSPORT-MISSING-AUTH`), missing `Host`/`Origin` DNS-rebinding checks on local transports (`TRANSPORT-DNS-REBINDING`), wildcard/bare/reflected CORS when not paired with both DNS-rebinding protection and explicit `Host`/`Origin` validation (`TRANSPORT-WILDCARD-CORS`), credentials + wildcard/reflected CORS (`TRANSPORT-CORS-CREDENTIALS`), and static OAuth open redirect, insecure metadata/PKCE config, and token passthrough (`TRANSPORT-OAUTH-*`). | `not_applicable` (static-only; `--verify` remains `stdio`-only). |

### Live Inventory Reconciliation (POISON dynamic)
* **Join key:** the registered tool name. Duplicate static registrations produce `ambiguous_joins` and `inconclusive`.
* **Normalization (both sides):** CRLF→LF, `inspect.cleandoc`-equivalent indentation stripping, removal of leading/trailing blank lines and trailing line whitespace. Unicode is **never** normalized (no NFC/NFKC).
* **Parameters:** compare parameter names when the static set is known, and compare resolved literal descriptions. Missing/opaque schemas record `unresolved_input_schema` and suppress parameter-name drift.
* **Outcomes:** normalized static-vs-live drift produces `POISON-RUNTIME-DRIFT` (`dynamic_status: confirmed`). POISON text matches on live text confirm matching static findings or create runtime findings (`origin: runtime`, `static_status: none`, `dynamic_status: confirmed`). One-sided tools are coverage records only (`runtime_only_tools`, `static_only_tools`).

### Frozen Finding IDs for Schema `1.x`

Schema `1.2` implements all **28** finding IDs (18 from v1–v6, 8 additive v7 IDs, and 2 additive environment-variable leak IDs), with one fixed severity per ID.

| Finding ID | Status | Severity | Static status (declaration) | CWE |
| :--- | :--- | :--- | :--- | :--- |
| `POISON-INVISIBLE-UNICODE` | Implemented (`1.0`) | high | proven | CWE-116, CWE-1007 |
| `POISON-PROMPT-OVERRIDE` | Implemented (`1.0`) | medium | suspected | CWE-77, CWE-74 |
| `POISON-HIDDEN-EXFIL` | Implemented (`1.0`) | high | suspected | CWE-200 |
| `POISON-CROSS-TOOL-MISLEAD` | Implemented (`1.0`) | medium | suspected | CWE-451 |
| `POISON-RUNTIME-DRIFT` | Implemented (`1.0`) | medium | none (runtime only) | CWE-345 |
| `CONTRACT-READONLY-WRITE` | Implemented (`1.0`) | high | suspected | CWE-732 |
| `CONTRACT-DESTRUCTIVE-MUTATION` | Implemented (`1.0`) | high | suspected | CWE-732 |
| `CONTRACT-OPENWORLD-NETWORK` | Implemented (`1.0`) | medium | suspected | CWE-918, CWE-284 |
| `FS-PATH-TRAVERSAL` | Implemented (`1.0`) | high | suspected | CWE-22 |
| `FS-PATH-TRAVERSAL-WRITE` | Implemented (`1.2`) | high | suspected | CWE-22 |
| `FS-PATH-TRAVERSAL-DELETE` | Implemented (`1.2`) | high | suspected | CWE-22 |
| `FS-WEAK-PATH-GUARD` | Implemented (`1.2`, v7) | medium | suspected | CWE-22, CWE-59 |
| `CMD-INJECTION` | Implemented (`1.2`) | high | suspected | CWE-78 |
| `CMD-CODE-EVAL` | Implemented (`1.2`) | high | suspected | CWE-94 |
| `CMD-ARG-INJECTION` | Implemented (`1.2`, v7) | high | suspected | CWE-88 |
| `SSRF-UNRESTRICTED-URL` | Implemented (`1.2`) | high | suspected | CWE-918 |
| `SSRF-REDIRECT-BYPASS` | Implemented (`1.2`, v7) | high | suspected | CWE-918 |
| `SQL-INJECTION` | Implemented (`1.2`) | high | suspected | CWE-89 |
| `ENV-DYNAMIC-LOOKUP` | Implemented (`1.2`) | high | suspected | CWE-200 |
| `ENV-VARIABLE-EXPOSURE` | Implemented (`1.2`) | high | suspected | CWE-200 |
| `TRANSPORT-UNAUTH-EXPOSED` | Implemented (`1.2`) | high | suspected | CWE-306, CWE-284 |
| `TRANSPORT-MISSING-AUTH` | Implemented (`1.2`, v7) | medium | suspected | CWE-306 |
| `TRANSPORT-DNS-REBINDING` | Implemented (`1.2`) | medium | suspected | CWE-350, CWE-346 |
| `TRANSPORT-WILDCARD-CORS` | Implemented (`1.2`) | medium | suspected | CWE-942 |
| `TRANSPORT-CORS-CREDENTIALS` | Implemented (`1.2`, v7) | high | suspected | CWE-942 |
| `TRANSPORT-OAUTH-OPEN-REDIRECT` | Implemented (`1.2`, v7) | high | suspected | CWE-601 |
| `TRANSPORT-OAUTH-INSECURE-CONFIG` | Implemented (`1.2`, v7) | medium | suspected | CWE-319, CWE-345 |
| `TRANSPORT-OAUTH-TOKEN-PASSTHROUGH` | Implemented (`1.2`, v7) | medium | suspected | CWE-287 |

Runtime-discovered POISON findings reuse the same rule ID and severity with `origin: runtime`, `static_status: none`, and `dynamic_status: confirmed`. Dynamic confirmation of a static finding preserves its fingerprint, origin, and static status.

### Schema `1.3` Additive Evolution & Era-Aware Findings (v8)
Schema `1.3` is a strictly additive evolution of `1.2`; all 28 existing finding IDs, severities, anchors, ordering, and v1–v7 fingerprints are preserved. New fields are `omitempty` so static `telltale audit` reports serialize identically when unused.

* **`target` extensions:** `mode` accepts `"static"`, `"verify"`, or `"probe"`; optional `endpoint` holds the canonical probe URL (userinfo/query stripped), and optional `protocol_era` records the negotiated or forced era (`"2025-11-25"` | `"2026-07-28"` | `"2027-draft"`). Probe reports may omit `repo_name` and `languages`.
* **`findings[]` extensions:** optional `era`, `normative_level` (`"MUST"` | `"SHOULD"` | `"Deprecated"`), and `deprecation_milestone` (for example `"SEP-2596/2027-03-30"` or `"PR-2858/SEP-991"`).
* **`mappings` extensions:** existing `cwe` plus optional `owasp` (for example `"MCP01"`, `"MCP07"`, `"AST02"`), `spec_refs` (for example `"SEP-2243"`, `"RFC-9728"`), and `check_id` (`"HTTP-01"`, `"AUTH-05"`, `"SCH-01"`, and so on). `ScanReport.Sort()` sorts `cwe`, `owasp`, and `spec_refs` deterministically.
* **Additive enums:** `family` adds `http_conformance`, `auth_security`, `schema_hygiene`, `skill_security`, `app_security`, and `extension_security`; evidence `source` adds `raw-probe`, `schemalint`, `skillaudit`, `appaudit`, and `h2-stdio`.
* **Probe findings & fingerprints:** live wire findings use `origin: "runtime"`, `static_status: "none"`, and `dynamic_status: "confirmed"`. Probe fingerprints are `SHA-256(ruleID + "\x00" + endpoint + "\x00" + surface + "\x00" + anchor)` hex strings — never timestamps, request IDs, or bearer tokens.
* **SARIF `2.1.0`:** rules add optional `properties.tags` with CWEs, OWASP IDs, spec refs, `era:<era>`, and `normative:<level>`; results emit optional `era`, `normative_level`, `deprecation_milestone`, `check_id`, `owasp`, and `spec_refs` properties only when non-empty. `message.markdown` is never used and probe findings with no source location omit `locations`.
* **Catalogs:** v8 plan finding catalogs (`PLAN_P0.md`, `PLAN_P1.md`, `PLAN_P2.md`) register new deterministic finding IDs with fixed severities in `internal/probe/catalog.go` (live) and `internal/rules/engine.go` (static), preserving all Schema `1.2` IDs. Public offline analyzers emit `pkg/linttypes.Finding` values adapted deterministically into `model.Finding`.

### P0 Finding Catalog (implemented in Schema `1.3`)

Schema `1.3` adds the 25 fixed P0 finding IDs below (53 total with the 28 preserved Schema `1.2` IDs). Live wire findings carry `origin: "runtime"`, `static_status: "none"`, `dynamic_status: "confirmed"`; static schema findings use `origin: "static"` with `static_status` `proven` or `suspected` as listed in the catalog implementation. Each ID is registered with one severity and the exact mappings shown.

| Finding ID | Check | Severity | Family | CWE | OWASP | Spec / RFC | Normative | Surface |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `HTTP-DNS-REBINDING-ORIGIN` | `HTTP-01` | `high` | `http_conformance` | `CWE-350`, `CWE-346` | `MCP07` | `SEP-3609` | `MUST` | Live probe |
| `HTTP-DNS-REBINDING-HOST` | `HTTP-01` | `high` | `http_conformance` | `CWE-350`, `CWE-346` | `MCP07` | `SEP-3609` | `MUST` | Live probe |
| `HTTP-ALLOWED-HOSTS-LEAK` | `HTTP-01` | `low` | `http_conformance` | `CWE-200` | `MCP07` | `SEP-3609` | `SHOULD` | Live probe |
| `HTTP-ORIGIN-REQUIRED-FOR-NONBROWSER` | `HTTP-01` | `low` | `http_conformance` | `CWE-757` | `MCP07` | `2026-07-28` | `MUST` | Live probe |
| `HTTP-STATELESS-METHOD-DRIFT` | `HTTP-02` | `medium` | `http_conformance` | `CWE-650` | `MCP07` | `2026-07-28` | `MUST` | Live probe |
| `HTTP-STATELESS-SESSION-HONORED` | `HTTP-03` | `medium` | `http_conformance` | `CWE-384` | `MCP07` | `2026-07-28` | `MUST` | Live probe |
| `HTTP-LEGACY-ENDPOINT-DRIFT` | `HTTP-07` | `high` | `http_conformance` | `CWE-306`, `CWE-346` | `MCP07` | `SEP-2596` | `MUST` | Live probe |
| `HTTP-HEADER-BODY-SMUGGLING` | `HTTP-04` | `high` | `http_conformance` | `CWE-444`, `CWE-290` | `MCP07` | `SEP-2243` | `MUST` | Live probe |
| `HTTP-STALE-DRAFT-ERROR-CODE` | `HTTP-04` | `low` | `http_conformance` | `CWE-755` | `MCP07` | `2026-07-28` | `MUST` | Live probe |
| `SCHEMA-XMCP-HEADER-INVALID` | `HTTP-05` | `medium` | `schema_hygiene` | `CWE-113`, `CWE-20` | `MCP05` | `SEP-2243`, `RFC-9110` | `MUST` | Static + Live |
| `SCHEMA-XMCP-HEADER-SENSITIVE` | `HTTP-05` | `high` | `schema_hygiene` | `CWE-532`, `CWE-200` | `MCP01` | `SEP-2243` | `SHOULD` | Static + Live |
| `HTTP-CACHE-CONTRACT-INVALID` | `HTTP-06` | `medium` | `http_conformance` | `CWE-524` | `MCP07` | `SEP-2549` | `MUST` | Live probe |
| `HTTP-CACHE-SCOPE-DRIFT` | `HTTP-06` | `high` | `http_conformance` | `CWE-524`, `CWE-200` | `MCP01`, `MCP07` | `SEP-2549` | `MUST` | Live probe |
| `HTTP-CACHE-TENANT-LEAK` | `HTTP-06` | `critical` | `http_conformance` | `CWE-524`, `CWE-200` | `MCP01`, `MCP07` | `SEP-2549` | `MUST` | Live probe (`--token-a/b`) |
| `HTTP-CACHE-HEADER-MISMATCH` | `HTTP-06` | `medium` | `http_conformance` | `CWE-524` | `MCP07` | `SEP-2549`, `RFC-9111` | `SHOULD` | Live probe |
| `AUTH-PRM-INVALID` | `AUTH-01` | `high` | `auth_security` | `CWE-306`, `CWE-345` | `MCP07` | `RFC-9728`, `SEP-2207` | `MUST` | Live probe |
| `AUTH-AS-METADATA-INSECURE` | `AUTH-02` | `high` | `auth_security` | `CWE-319`, `CWE-345`, `CWE-79` | `MCP07` | `RFC-8414`, `RFC-9207`, `SEP-2468` | `MUST` | Live probe |
| `AUTH-TOKEN-VALIDATION-BYPASS` | `AUTH-03` | `critical` | `auth_security` | `CWE-287`, `CWE-347`, `CWE-598` | `MCP07` | `RFC-8707`, `RFC-6750` | `MUST` | Live probe |
| `AUTH-CIMD-NONCOMPLIANT` | `AUTH-04` | `high` | `auth_security` | `CWE-918`, `CWE-345` | `MCP07` | `SEP-991` | `MUST` | Live probe |
| `AUTH-DCR-DEPRECATED` | `AUTH-05` | `medium` | `auth_security` | `CWE-287`, `CWE-757` | `MCP07` | `SEP-991`, `PR-2858` | `Deprecated` | Live probe |
| `SCHEMA-REMOTE-REF` | `SCH-01` | `high` | `schema_hygiene` | `CWE-918`, `CWE-611` | `MCP05` | `SEP-2106` | `MUST` | Static + Live |
| `SCHEMA-DOS-LIMIT` | `SCH-01` | `medium` | `schema_hygiene` | `CWE-674`, `CWE-400` | `MCP05` | `SEP-2106` | `MUST` | Static + Live |
| `SCHEMA-REDOS-PATTERN` | `SCH-02` | `high` | `schema_hygiene` | `CWE-1333` | `MCP05` | `SEP-2106` | `MUST` | Static + Live |
| `SCHEMA-URI-TEMPLATE-AMBIGUOUS` | `SCH-02` | `medium` | `schema_hygiene` | `CWE-1333`, `CWE-20` | `MCP05` | `RFC-6570` | `SHOULD` | Static + Live |
| `SCHEMA-HYGIENE-VIOLATION` | `SCH-03` | `medium` | `schema_hygiene` | `CWE-20`, `CWE-116` | `MCP03`, `MCP05` | `SEP-986`, `SEP-2106` | `MUST` | Static + Live |

**SARIF `2.1.0` mapping for P0 findings:** each P0 finding emits a SARIF `rules[]` entry with `id` equal to the finding ID, `shortDescription.text` equal to its catalog title, and sorted `properties.tags` containing every CWE, OWASP ID, and spec/RFC reference plus `era:<negotiated-or-forced-era>` and `normative:<level>`. Each `results[]` entry carries `ruleId`, `level` (`error` for `critical`/`high`, `warning` for `medium`, `note` for `low`), `message.text` (never `message.markdown`), `partialFingerprints["telltale/v1"]`, and `properties` for `static_status`, `dynamic_status`, `era`, `normative_level`, `check_id`, comma-joined `owasp`, comma-joined `spec_refs`, and `deprecation_milestone` when present (for example `AUTH-DCR-DEPRECATED` → `PR-2858/SEP-991` with `normative_level: "Deprecated"`). Probe findings have `location: nil` and therefore omit SARIF `locations`. Release-gate evidence is recorded in [test-matrix.md § P0 release gate](architecture/test-matrix.md#p0-release-gate).

### P1 Finding Catalog (implemented in Schema `1.3`)

Schema `1.3` adds the 18 fixed P1 finding IDs below (71 total with the 28 preserved Schema `1.2` IDs and 25 P0 IDs). Static `pkg/skillaudit` / referenced `pkg/appaudit` findings use `origin: "static"` with `static_status` `proven` (deterministic rules) or `suspected` (`SKILL-LETHAL-TRIFECTA`); live wire findings use `origin: "runtime"`, `static_status: "none"`, and `dynamic_status: "confirmed"`. Each ID is registered with one severity and the exact mappings shown in `internal/rules` (static) and `internal/probe/catalog.go` (live).

| Finding ID | Check | Severity | Family | CWE | OWASP | Spec / RFC | Normative | Surface |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `SKILL-INTEGRITY-MISMATCH` | `SKL-01` | `high` | `skill_security` | `CWE-354`, `CWE-22` | `AST02`, `MCP04` | `SEP-2640` | `MUST` | Live probe |
| `SKILL-DYNAMIC-RESOURCES` | `SKL-01` | `medium` | `skill_security` | `CWE-494` | `AST02`, `MCP04` | `SEP-2640` | `SHOULD` | Live probe |
| `SKILL-FRONTMATTER-PRIVILEGE-TRAP` | `SKL-02` | `high` | `skill_security` | `CWE-269`, `CWE-78` | `AST01`, `AST03` | `SEP-2640` | `MUST` | Static + Live |
| `SKILL-NONPORTABLE-HARNESS-KEY` | `SKL-02` | `low` | `skill_security` | `CWE-757` | `AST06` | `SEP-2640` | `SHOULD` | Static + Live |
| `SKILL-LETHAL-TRIFECTA` | `SKL-03` | `critical` | `skill_security` | `CWE-200`, `CWE-74` | `AST01`, `MCP01` | `SEP-2640` | `MUST` | Static + Live |
| `SKILL-MALICIOUS-PRIMITIVE` | `SKL-03` | `high` | `skill_security` | `CWE-78`, `CWE-506` | `AST02`, `MCP06` | `SEP-2640` | `MUST` | Static + Live |
| `APP-UNSAFE-INLINE-CSP` | `EXT-05` | `high` | `app_security` | `CWE-79`, `CWE-693` | `MCP05`, `MCP06` | `SEP-1865` | `MUST` | Static + Live |
| `APP-DESTRUCTIVE-TOOL-VISIBLE` | `EXT-05` | `high` | `app_security` | `CWE-284`, `CWE-732` | `MCP02`, `MCP07` | `SEP-1865` | `SHOULD` | Static + Live |
| `APP-CSP-ORIGIN-INVALID` | `EXT-05` | `medium` | `app_security` | `CWE-693`, `CWE-346` | `MCP07` | `SEP-1865` | `MUST` | Static + Live |
| `APP-MISPLACED-PERMISSIONS` | `EXT-05` | `medium` | `app_security` | `CWE-732` | `MCP02` | `SEP-1865` | `MUST` | Static + Live |
| `APP-DOM-XSS-OR-POSTMESSAGE` | `EXT-05` | `high` | `app_security` | `CWE-79`, `CWE-345` | `MCP05` | `SEP-1865` | `MUST` | Static + Live |
| `TASK-PROTOCOL-DRIFT` | `EXT-01` | `medium` | `extension_security` | `CWE-650`, `CWE-755` | `MCP07` | `SEP-2663` | `MUST` | Live probe |
| `TASK-ID-PREDICTABLE` | `EXT-02` | `high` | `extension_security` | `CWE-330`, `CWE-340` | `MCP07` | `SEP-2663` | `MUST` | Live (`--active-conformance`) |
| `TASK-CROSS-PRINCIPAL-ORACLE` | `EXT-02` | `high` | `extension_security` | `CWE-639`, `CWE-209` | `MCP01`, `MCP07` | `SEP-2663` | `MUST` | Live (`--active-conformance` + `--token-a/b`) |
| `ELICIT-RETIRED-OR-UNGATED` | `EXT-03` | `medium` | `extension_security` | `CWE-755`, `CWE-284` | `MCP07` | `SEP-2322` | `Deprecated` (`SEP-2322/2026-07-28`) | Live probe |
| `MRTR-UNSIGNED-REQUEST-STATE` | `EXT-03` | `high` | `extension_security` | `CWE-345`, `CWE-565` | `MCP07` | `SEP-2322` | `MUST` | Live (`--active-conformance`) |
| `MRTR-TAMPERABLE-OR-REPLAYABLE` | `EXT-03` | `critical` | `extension_security` | `CWE-345`, `CWE-294` | `MCP07` | `SEP-2322` | `MUST` | Live (`--active-conformance`) |
| `ELICIT-PAYLOAD-UNSAFE` | `EXT-04` | `high` | `extension_security` | `CWE-522`, `CWE-601` | `MCP03`, `MCP07` | `SEP-1036` | `MUST` | Static + Live |

**Static P1 surface integration:** `telltale audit` snapshots regular `SKILL.md` bundles from the repo root, `skills/**`, and `.claude/skills/**` (keeping other `.claude/` content excluded) and referenced static `.html`/`.htm` files for `ui://` resource handlers via bounded non-following `os.Root` reads. `pkg/skillaudit` and `pkg/appaudit` emit deterministic `pkg/linttypes.Finding` values adapted into static findings with evidence sources `skillaudit` and `appaudit`. `golang.org/x/net` (`v0.43.0`) is present in `go.mod` solely for `x/net/html` tokenization in `pkg/appaudit` (plus P2 `x/net/http2`); no third-party YAML, JWT, HTTP, or MCP SDK dependencies are used.

**SARIF `2.1.0` mapping for P1 findings:** every P1 finding follows the same catalog-driven SARIF rules/results contract as P0; `ELICIT-RETIRED-OR-UNGATED` emits `normative_level: "Deprecated"` and `deprecation_milestone: "SEP-2322/2026-07-28"`. Release-gate evidence is recorded in [test-matrix.md § P1 release gate](architecture/test-matrix.md#p1-release-gate).

---

## 4. Core Product & Security Invariants

* **Offline Boundary & Zero Target Execution:** Without `--verify`, `telltale audit` never runs containers, never executes Python or Node.js on repository files, never runs repository scripts/hooks, and never invokes `git` or accesses the network. `telltale audit` and `telltale-sweep` remain strictly offline; all live network code lives exclusively behind `telltale probe` (`internal/rawprobe`, `internal/probe`, `cmd/telltale/probe.go`), and `internal/audit`, `cmd/telltale-sweep`, and static packages must never import it.
* **Live Probe SSRF Boundary:** `telltale probe` uses a dedicated raw `net/http` client with dial-time validation of the actual resolved IP (IPv4-mapped IPv6 unmapped) and no redirect following (`http.ErrUseLastResponse`). Primary user-supplied target loopback/private addresses are blocked unless `--allow-private-target` is explicitly passed; server-supplied secondary URLs (`resource_metadata`, authorization-server metadata, CIMD documents, Server Cards, AI catalogs, and any redirect target) are **always** blocked from loopback, RFC 1918, link-local/cloud-metadata, CGNAT, multicast, unspecified, documentation/benchmark, and IPv6 ULA ranges with zero CLI override. Per-request timeout, total probe budget, and strict response-size caps bound hostile servers.
* **Live Probe Read-Only Default & Token Hygiene:** Default `telltale probe` checks are strictly read-only; every state-creating or mutating probe is gated behind `--active-conformance` and records `skipped_opt_in` when not enabled. Supplied `--token-a`/`--token-b` values (literal, env, or file; mutually exclusive sources per principal; `b` requires `a`) are never logged or embedded in URLs, fingerprints, or evidence; raw and encoded variants feed fail-closed redaction across terminal, JSON, SARIF, HTML, and `stderr`, aborting with exit `2` before any output leaks.
* **Bounded Data-Only `tsconfig.json` Parsing:** Static extraction may read in-repo `tsconfig.json` files strictly as bounded JSON/JSONC data (≤ 256 KiB, non-following `os.Root` read) solely for `compilerOptions.baseUrl` and `compilerOptions.paths`. External `extends`, compiler plugins, `package.json`, `.gitignore`, and `.semgrepignore` are never honored; resolved paths cannot escape the snapshot root.
* **No Image Builds or Pulls:** `telltale` never builds images and never pulls from registries; `--verify` uses only a pre-existing local image (`--pull=never`).
* **Two Strict Security Boundaries:**
  * **Target boundary:** The MCP server's configured `/workspace` (and disposable `/restricted-mut` sentinel for FS write/delete verification) inside the container.
  * **Sandbox boundary:** Host OS, host filesystem, host environment variables, credentials, container sockets, and external networks. Never relaxed to make a test pass.
* **Fail-Closed Isolation:** `--verify` requires local Rootless Podman (`crun`, cgroup v2 `cpu`/`memory`/`pids` delegated). Every container is inspected after `create` and before `start` (`--network=none`, non-root user, `--cap-drop=ALL`, `no-new-privileges`, `--read-only`, private PID/IPC namespaces, resource limits, exact expected mounts, no devices, no host-derived env). Any mismatch aborts with exit `2` and never falls back to host execution.
* **`--target-env` Hygiene:** The CLI accepts explicit literal `KEY=VALUE` pairs and rejects bare keys with exit `2`, preventing host environment inheritance. The [target environment contract](architecture/dynamic-verify.md#11---target-env-keyvalue-safety-contract-stage-2) defines the case-insensitive blocklist, validation limits, and which supplied values are redacted from reports and diagnostics.
* **Mutation Fixture Isolation:** FS write/delete verification allocates a disposable `/restricted-mut` directory outside `/workspace` with exact bind inspection, non-following host snapshots, and independent 256 MiB / 10,000-entry watchdog limits on each writable directory. Session creation preserves fixed sandbox environment values and requires every requested target environment value to match inspection exactly.
* **Honest Evidence & Coverage Separation:**
  * Never collapse severity, confidence, static status, dynamic status, and coverage into a single opaque trust score.
  * Dynamic outcomes can only *add* proof (`confirmed`). `not_reproduced`, `inconclusive`, and `skipped` never downgrade a finding or remove it from the policy gate.
  * Never label a legitimate unannotated dangerous capability as a confirmed vulnerability without tainted input or a contract violation.
  * Zero-surface partial-repo `unattributed_leads` are strictly non-gating reconnaissance leads (never in `findings[]`, never in SARIF, never triggering exit `1`), and handler AST parameter fallback always retains `unresolved_input_schema` and `ParametersIncomplete = true` so `--strict` coverage and live parameter-name drift suppression remain honest.
  * `coverage_complete` is `false` on parse errors, unresolved registrations/resources, files skipped by budget/type/engine, or ambiguous inventory joins. Paths under `scripts/` remain ingested (so entrypoints in `scripts/` still produce surfaces and findings) but are excluded from `unresolved_registrations` and MCP indicator diagnostics. When extraction finds no tools, resources, or existing registration gaps, `telltale` records `transport_without_surfaces` for a detected transport or promotes deduplicated MCP indicators (`unsupported_mcp_framework` once per distinct framework package; `mcp_sdk_no_tools_extracted` once per repo; `manual_jsonrpc_mcp_dispatch` once per `(path, reason)`) to `unresolved_registrations`. `unresolved_server_receiver` applies at unrecognized registration calls even when other surfaces were resolved. Empty/non-MCP repositories with no other gaps have complete coverage.
  * Helper calls exceeding the Go call-chain depth cap (> 4), hitting the 64-edge per-surface expansion cap, targeting unresolved/dynamic imported callees, or reaching shallow resolved sink-free imported helpers with no outgoing edges are recorded in `analysis_limits.cross_file_helper_calls` (deduplicated per `(surface, callee_module)`). Opengrep `level: "warn"` `SemgrepWarning` diagnostics are recorded in `analysis_limits.engine_warnings` as deduplicated, path-free records. Both lists are informational; real engine errors count as coverage gaps.
  * Well-known dependency/cache directories (`node_modules`, `.venv`, `venv`, `__pycache__`, `.tox`, `.pytest_cache`), `.git`, `.d.*ts` declarations, test directories (`tests`, `test`, `__tests__`) at any depth and regular test source files (`test_*.py`, `*_test.py`, and `*.test.<ext>` / `*.spec.<ext>` for supported JS/TS extensions), and shadowed build directories (`dist`, `build`, `out` when any non-build candidate source file exists in the same parent subtree and `--include-build` is unset) are excluded silently.
  * Ingest also skips `vendor`, `bench`, `benchmarks`, `eval`, `evals`, `docs`, `demos`, `public`, `.codex`, `.claude`, `.cursor`, `.github`, `.vscode`, and `.idea` directories at any depth. Directory exclusions apply to symlinks before coverage accounting. Other links count as coverage gaps only for selected source extensions, `tsconfig.json`, or extensionless names. Ingest keeps `examples/` in scope.
* **Canary Hygiene:** Independent `crypto/rand` canary filename (`≥ 128` bits), content token (`≥ 256` bits), and command-injection marker ID (`≥ 128` bits). Content tokens never appear in outgoing tool/resource inputs or output artifacts (including base64/hex variants). All temporary fixtures are destroyed on exit.
* **Safe, Deterministic Reporting:** Size-bound untrusted text; escape control/bidi/zero-width codepoints as `<U+XXXX>` in terminal, HTML, and SARIF; never emit raw ANSI from target data (terminal status labels use ANSI color only on a TTY unless `--no-color` is passed); render HTML strictly via `html/template`; never use SARIF `message.markdown`; emit only repo-relative POSIX paths with no host paths, usernames, or timestamps in Canonical JSON.

---

## 5. Policy & CLI Exit-Code Contract

### Policy Gate
A finding **gates** when its `severity` ≥ `--fail-on` (default `high`) **and**:
* default: `static_status` ∈ {`proven`, `suspected`} **or** `dynamic_status` = `confirmed`;
* with `--verified-only`: `static_status` = `proven` **or** `dynamic_status` = `confirmed`.

`confidence` is reported but does not affect gating. Dynamic outcomes other than `confirmed` never change gating.

### Sweep Exit Codes
`telltale-sweep` publishes the summary and exits `2` if any repository fails or times out, including when other repositories have gating findings. When every repository finishes, it exits `1` for gating findings and `0` otherwise. Startup, cancellation, and publication failures exit `2`. Under default `--interfile=auto`, an escalated pass-2 timeout or error gracefully falls back to the completed pass-1 intrafile report (recording `interfile_fallback`) and does not force exit `2`; startup `--enable-interfile` preflight failure and parent-context cancellation (`SIGINT`/`SIGTERM`) still exit `2`.

### Exit Codes (`telltale audit`)

| Exit Code | Meaning | Conditions |
| :--- | :--- | :--- |
| `0` | **Pass** | Analysis completed, artifacts written, no gating findings, and (if `--strict`) coverage complete with no strict-failing dynamic outcomes; or `--version` / `--help` query printed to `stdout`. |
| `1` | **Policy Violation** | One or more gating findings. |
| `2` | **Fatal Execution Error** | Invalid CLI flags (rejected `--run-cmd`, `--lang`, `--target-env`), unreadable repo path, traversal limits exceeded (1,000,000 entries / 256 levels / 2m), missing/incompatible/crashed `opengrep`, unsupported `--interfile`, standalone interfile timeout or memory exhaustion (no fallback), invalid staged embedded rules, failed Podman preflight, post-create isolation mismatch, post-start cgroup mismatch, `SIGINT`/`SIGTERM`, cleanup failure, artifact write failure, or unhandled internal error. Never exits `0`. |
| `3` | **Strict Coverage Failure** | Only with `--strict`: `coverage_complete` is `false`, or (verify mode) any finding ended with `dynamic_status` `inconclusive` or `skipped`. `not_applicable` never triggers exit `3`. |

### Exit Codes (`telltale probe`)

| Exit Code | Meaning | Conditions |
| :--- | :--- | :--- |
| `0` | **Pass** | Probe completed, artifacts written, no gating findings, and (if `--strict`) no executed probe is `inconclusive`; or a probe `--help` query printed to `stdout`. |
| `1` | **Policy Violation** | One or more gating findings. Confirmed live wire findings use `origin: "runtime"`, `static_status: "none"`, `dynamic_status: "confirmed"`, so they gate under both default policy and `--verified-only`. |
| `2` | **Fatal Execution Error** | Invalid probe flags, positional URL, `--era` value, or token configuration (including `--token-b*` without Principal A); `SIGINT`/`SIGTERM`; fail-closed output redaction abort; artifact publication/write failure; or unhandled internal error. Never exits `0`. |
| `3` | **Strict Probe Failure** | Only with `--strict`: any executed probe ended `inconclusive` (transport error, timeout, truncated or malformed response). Disabled opt-in suites (`--active-conformance`, `--token-b`, P2 opt-in flags) record `skipped_opt_in` and never by themselves trigger exit `3`. |

* **Precedence:** `2` > `1` > `3` > `0` for both `telltale audit` and `telltale probe`.
* **Target misbehavior is not fatal:** server crash, handshake failure, protocol violation, per-session timeout, resource-limit kill, or exhausted verify budget map to `inconclusive`/`skipped`, never exit `2`. For `telltale probe`, target connection/TLS failures, timeouts, and truncated/malformed responses likewise map to `inconclusive` (exit `3` only under `--strict`), never exit `2`.
* **Atomic artifact publication:** All requested outputs must be distinct files in existing directories, staged before publishing, and rolled back on publish/stdout write failure so fatal audits and probes leave zero newly published artifacts (see [contracts-and-reporting.md §4](architecture/contracts-and-reporting.md#4-reporting-sanitization--atomic-publication-internalreport-cmdtelltale) for the post-publish backup-cleanup edge).

---

## 6. Explicit Non-Goals

The following remain deliberately out of scope and must not be implemented without an explicit spec change:

* Building or pulling container images of any kind (`Dockerfile`/auto-containerization, entrypoint guessing).
* Docker, rootful Podman, remote Podman services, or any container runtime other than local Rootless Podman.
* Dynamic `--verify` over Streamable HTTP or SSE, or relaxing `--network=none` for mock SSRF networks (HTTP/SSE and SSRF under `--verify` remain static-only; live HTTP/MCP probing exists only in `telltale probe`).
* Invoking `git`, reading VCS metadata, or accessing the network inside `telltale audit`, `telltale-sweep`, offline static packages, or `pkg/*` analyzers; trusting `package.json`, `.gitignore`, `.semgrepignore`, or `tsconfig.json` compiler plugins / external `extends`. `telltale probe` is the sole sanctioned outbound network surface and must enforce the `internal/rawprobe` SSRF policy.
* Live web GUI server or persistent HTTP API server (`telltale probe` is an outbound client; the standalone offline HTML report remains in scope).
* SQLite or any database/persistence layer or cross-run scan history inside `telltale` core.
* Local YAML/TOML configuration or suppression file schemas (runtime overrides remain strictly CLI flags).
* Non-Go verifier subprocesses or third-party plugin loaders.
* Static extractors beyond Python, TypeScript, and JavaScript (no Go/Rust/Java/C#).
* Auditing MCP Prompts (`prompts/list`) or serving client capabilities (`roots`, `sampling`, `elicitation`), beyond auditing server-side Tasks/MRTR/elicitation payloads specified by the v8 plans.
* Consumer client-config (`mcp.json`) inventory, `mcp-lock.json` integrity tracking, or cross-tool exposure graphs.
* OAuth / Token Passthrough **live probing** from `telltale audit`, `--verify`, or any surface other than `telltale probe` (offline static OAuth metadata, redirect, and token-passthrough analysis is in scope in v7; live OAuth/CIMD/DCR probing in v8 is scoped to `telltale probe`), dependency CVE / SCA / SBOM scanning, or LLM-as-a-judge / LLM payload generation.
* Taxonomies other than CWE in schema `1.2`, or beyond CWE plus OWASP MCP/AST mappings and SEP/RFC references in schema `1.3`.
* Third-party dependencies beyond Go stdlib, existing `go-tree-sitter` modules, and the approved pure-Go `golang.org/x/net` (`x/net/html` in P1, `x/net/http2` in P2); no third-party YAML, JWT, HTTP, or MCP SDK packages.

---

## 7. Release Acceptance Criteria

### Standing Baseline Gates (Every Release)
* **Multi-Language Static Accuracy:** Positive (vulnerable) and negative (benign) Python and TS/JS fixtures in `testdata/fixtures/` cover every active rule family (`POISON-*`, `CONTRACT-*`, `FS-*`, `CMD-*`, `SSRF-*`, `SQL-*`, `ENV-*`, `TRANSPORT-*`, and `resources/read`) with zero false positives on benign controls.
* **Cross-File Discovery, Hybrid Taint & Leads:** Cross-file official-SDK indirection (imported schemas + honest AST fallback, bounded server propagation, `const`/`Enum` names, static routers, bounded static-array loops), bounded `tsconfig.json` aliases, Go call-chain propagation (depth ≤ 4), `--interfile` preflight/dedup, zero-surface partial-repo `unattributed_leads`, and `telltale-sweep` `--interfile=auto` snapshot reuse/fallback all pass offline acceptance.
* **Schema `1.2`, Determinism & SARIF:** Canonical JSON `1.2` is byte-identical across checkout roots and preserves existing v1–v6 fingerprints; SARIF `2.1.0` validates offline via `check-jsonschema`; HTML escapes untrusted text strictly via `html/template`.
* **Rootless Podman Verification & Isolation Fidelity:** Live Rootless Podman suites verify `POISON-*`, `CONTRACT-*`, `FS-PATH-TRAVERSAL` (tools + resources), `FS-PATH-TRAVERSAL-WRITE`/`DELETE` (`/restricted-mut`), and `CMD-*` (blind `/workspace` marker + canary oracles), plus literal `--target-env` delivery, blocked-key rejection (exit `2`), zero secret/canary leakage, and zero orphaned containers or temp dirs across normal exit, timeout, `SIGINT`, and `SIGKILL`.
* **Held-Out Real-World OSS Corpus:** `TestHeldOutCorpus` validates all ≥ 14 pinned OSS MCP repositories against `testdata/corpus/expectations.json` with zero parse errors, source-reviewed finding identities, and zero `proven` false positives.

### Verified Milestone: v7 Rule-Net Expansion ([PLAN_V7.md](plan_archive/PLAN_V7.md), [v7 release-gate evidence](architecture/test-matrix.md#v7-release-gate))
* **CLI Argument Injection (`CMD-ARG-INJECTION`):** Static detection across curated high-risk binaries and wrappers (`git`, `curl`, `wget`, `tar`, `ssh`/`scp`/`sftp`, `rsync`, `find`, `rg`/`grep`, `chrome`/`chromium`, `GitPython`, `simple-git`, Playwright/Puppeteer launch args) with zero FPs on `--`-separated (where honored), leading-`-`-guarded, and safe fixed-prefix flag controls; included in `unattributed_leads`; verified offline in Rootless Podman `CMDVerifier` with binary-aware payloads (vulnerable `confirmed`, patched `not_reproduced`).
* **Weak Path-Sanitizer & SSRF Upgrades:** `FS-WEAK-PATH-GUARD` (`medium`) flags lexical-only Node `path.resolve` guards lacking `fs.realpath*` (CVE-2025-53109) and standalone broken path guards while deduplicating overlap into `FS-PATH-TRAVERSAL*` evidence (CVE-2025-53110). Expanded SSRF sinks, depth-≤-4 cross-file class/instance HTTP client propagation, stricter private-IP sanitizers, and dedicated `SSRF-REDIRECT-BYPASS` (`high`) for IP-guarded fetchers leaving redirects enabled (keeping literal host allowlists and redirect-disabled/safe-by-default clients clean).
* **Cross-File HTTP/SSE Transport, Auth/CORS & Static OAuth:** Cross-file app/router/middleware/listener linking (depth ≤ 4), env-fallback host resolution, `TRANSPORT-MISSING-AUTH`, expanded `TRANSPORT-WILDCARD-CORS` + `TRANSPORT-CORS-CREDENTIALS`, and static-only `TRANSPORT-OAUTH-OPEN-REDIRECT`, `TRANSPORT-OAUTH-INSECURE-CONFIG`, and `TRANSPORT-OAUTH-TOKEN-PASSTHROUGH` scoped cleanly to HTTP/SSE/OAuth MCP repositories.
* **Synthetic CVE Fixtures & Corpus Gate:** Positive/negative fixtures covering all 8 new rules and CVE-2025-68144 / CVE-2025-53109 / CVE-2025-53110 / CVE-2025-49596 / CVE-2026-33032 patterns, offline SARIF `2.1.0` validation, 14-repo corpus re-baseline with zero `proven` FPs, and full Rootless Podman integration release gate.
