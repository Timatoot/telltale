# telltale — Product Specification

> **Implementation status:** Both v3 stages are implemented and verified end-to-end. Stage 1 delivers schema `1.2`, expanded Python and TS/JS tool and resource extraction, static HTTP/SSE analysis, all 18 rules, bounded TypeScript alias and helper analysis, opt-in Opengrep interfile analysis, and offline `telltale-sweep`. Stage 2 adds literal `--target-env` with `{workspace}` claims, rootless Podman verification for command and code injection, filesystem mutation, and `resources/read` (read, write, delete, and command/code execution), and a 14-repository offline corpus.
>
> The full v3 release gate—including all offline static acceptance checks and live Rootless Podman integration suites across Python and Node.js—has passed. [Slice 10 verification](PLAN_V3_STAGE2.md#slice-10-expanded-held-out-real-world-oss-corpus-test-matrix-audit-docs-sync--final-v3-release-gate)
>
> **v4 stabilization** improves MCP coverage detection, static analysis precision, `--interfile` warning classification, HTML readability, and cleanup retries. It adds version queries to both binaries. [v4 release-gate evidence](architecture/test-matrix.md#v4-release-gate)
>
> **v5 stabilization** fixes `--help` usage output/exit `0`, exempts non-secret sandbox fixture paths from heuristic redaction, excludes test directories/files from ingestion and `scripts/` from registration diagnostics, deduplicates zero-surface MCP indicators, filters scalar non-string parameters from `FS-*`/`CMD-*`/`SQL-*` taint findings, and resolves local/imported `mcp.types.Tool` variables in Python `list_tools()` without `?N` placeholder inflation. [v5 plan](PLAN_V5.md)
>
> **v6 scanner upgrades** add non-gating `unattributed_leads` on zero-surface partial repositories (all 7 Opengrep taint rules outside `scripts/`), official-SDK cross-file indirection & schema fallback across TS/JS and Python (imported schemas, `zodToJsonSchema`, handler AST parameter fallback, bounded server propagation, imported `const`/`Enum` names, `ListTools`/`CallTool` static routers, and bounded static-array loop unrolling), and auto-escalating `--interfile=auto|on|off` in `telltale-sweep` with snapshot reuse and timeout fallback. [v6 release-gate evidence](architecture/test-matrix.md#v6-release-gate)
>
> **v7 rule-net expansion *(planned — [PLAN_V7.md](PLAN_V7.md))*:** Adds 8 additive finding IDs in Schema `1.2` (26 total): `CMD-ARG-INJECTION` (with offline binary-aware Podman `CMDVerifier` support), `FS-WEAK-PATH-GUARD` (CVE-2025-53109 symlink & CVE-2025-53110 prefix-collision diagnostics with overlap deduplication), expanded SSRF sinks + cross-file class/instance fetcher propagation + `SSRF-REDIRECT-BYPASS`, cross-file HTTP/SSE transport linking & env-fallback host resolution, `TRANSPORT-MISSING-AUTH`, `TRANSPORT-CORS-CREDENTIALS`, and static-only OAuth rules (`TRANSPORT-OAUTH-OPEN-REDIRECT`, `TRANSPORT-OAUTH-INSECURE-CONFIG`, `TRANSPORT-OAUTH-TOKEN-PASSTHROUGH`).

---

## 1. Purpose & Primary User

**telltale** is a local-first, static-first, canary-verified security scanner for Model Context Protocol (MCP) server repositories.

* **Primary Users (v3):**
  1. An AppSec engineer or MCP server author auditing a Python, TypeScript, or JavaScript MCP server repository (including polyglot repositories and static HTTP/SSE servers) before merging or approving it (`telltale audit`).
  2. A security researcher sweeping dozens or hundreds of pinned local open-source MCP repositories to hunt for high-signal, reportable advisories (`telltale-sweep` + targeted `telltale audit --verify`).
* **Core Value Proposition:** Correlate statically extracted MCP tools, resources, and HTTP/SSE transport configurations with reachable code sinks and cross-file parameter dataflow across Python, TypeScript, and JavaScript repositories; optionally prove high-risk exploits inside a hardened offline container; and emit honest, evidence-backed reports (terminal, Canonical JSON `1.2`, SARIF `2.1.0`, standalone HTML) with a strict low-false-positive bar and without claiming that absence of findings proves safety.
* **Signal Philosophy:** Every emitted finding represents a high-signal security issue (proven metadata trick, explicit contract mismatch, tainted input reaching a dangerous sink without safe guards, or concrete transport exposure). Unannotated dangerous sinks (`exec`, `fs_write`, `fs_delete`, `network`) are preserved in `inventory[].inferred_sinks` for reconnaissance rather than inflated into noisy findings. On zero-surface partial repositories (`tools_discovered == 0 && resources_discovered == 0 && !coverage_complete`), unattributed taint matches from Opengrep's high-severity taint rules outside `scripts/` (7 rules in v6; expanding to 9 in v7 with `cmd-arg-exec` and `ssrf-redirect-bypass`) are surfaced in a dedicated, additive, non-gating `unattributed_leads` section rather than entering `findings[]` or affecting policy exit codes.

---

## 2. Primary User Flows

### Flow A: Default Static Audit (Safe by Default)
1. User runs `telltale audit <repo-path>` with optional CLI flags (`--json`, `--sarif`, `--html`, `--no-color`, `--lang`, `--include-build`, `--interfile`, `--fail-on`, `--verified-only`, `--strict`), uses `--help`/`-h` (`telltale --help`, `telltale help`, `telltale audit --help`) to print usage to `stdout` and exit `0`, or uses `--version`, `-version`, or `version` as the sole argument to print `telltale <version>` and exit `0`. A version query with extra arguments exits `2`.
2. `telltale` inspects the repository without importing, building, or executing any target code, and without invoking `git` or trusting `.gitignore`, `.semgrepignore`, `package.json`, or executable build scripts.
3. Ingestion copies in-budget regular source files for the selected languages (`.py`, `.ts`, `.tsx`, `.mts`, `.cts`, `.js`, `.jsx`, `.mjs`, `.cjs`, excluding `.d.*ts` declarations, well-known dependency/cache directories, and test directories/files) into a private per-run snapshot directory, plus bounded read-only `tsconfig.json` path alias metadata (`compilerOptions.baseUrl` / `paths` only, Stage 1). Every later static stage reads only that snapshot (see [static-pipeline.md](architecture/static-pipeline.md#1-repository-snapshot-boundary-internalingest)).
4. Opengrep scans the snapshot directory (`--project-root`) using embedded Python and TypeScript/JavaScript rules (single-file by default; `--enable-interfile` only when `--interfile` is explicitly passed) and returns sink spans and taint evidence.
5. Static extraction parses the snapshot with language-specific Tree-sitter grammars to extract MCP tools, resources (Stage 1), and HTTP/SSE transport setups (Stage 1). It resolves direct intra-repo handler imports, bounded `tsconfig.json` path aliases (Stage 1), same-file constant listings/schemas/descriptions (Stage 1), and Go-side bounded helper call chains (depth ≤ 4, Stage 1) to attribute sink and taint matches to MCP entry points, recording parse errors and unresolved surfaces in coverage.
6. `telltale` prints a terminal summary, writes requested artifacts atomically (Canonical JSON `1.2`, SARIF `2.1.0`, standalone HTML), and exits per §5.

### Flow B: Opt-In Hardened Container Verification (`--verify`, `stdio` Only)
1. User explicitly opts into dynamic verification via `telltale audit <repo-path> --verify --image <local-oci-ref>`. The image must already exist in local Rootless Podman storage; `telltale` never builds or pulls images.
2. User may supply `--run-cmd "<command>"` to replace the image's `ENTRYPOINT`/`CMD`, and repeatable literal `--target-env KEY=VALUE` pairs (Stage 2) for synthetic startup configuration (e.g., dummy API keys or allowed root paths). A literal `{workspace}` placeholder in either `--run-cmd` or `--target-env` (Stage 2) is the user's assertion that the substituted value configures the server's allowed filesystem root.
3. Preflight (before any analysis): validate flags, Opengrep capability across all embedded rules (including multi-file preflight when `--interfile` is set), Rootless Podman capability (cgroup v2 controllers, local non-remote service), and local image presence. Any failure exits `2`.
4. For each verification session `telltale` creates a hardened `--network=none` container, inspects the created container to prove every mandatory isolation setting is in effect (fail-closed), starts it, and speaks MCP over `stdio`.
5. Independent host-side observations (live `tools/list`, `resources/list`/`resources/templates/list` + `resources/read`, pre/post `/workspace` and `/restricted-mut` filesystem snapshots, and synthetic canary leakage/marker checks) set each finding's `dynamic_status` (`confirmed`, `not_reproduced`, `inconclusive`, `skipped`, `not_applicable`).
6. Containers and disposable fixture directories are unconditionally removed before exit, including on timeout or `SIGINT`/`SIGTERM`; containers are self-limiting (`--rm` + runtime-enforced `--timeout`).

### Flow C: Local Batch Advisory Sweep (`telltale-sweep`, Stage 1 + v6 Auto-Interfile & Leads)
1. Researcher prepares a local directory or manifest of pinned repository checkouts (fetched/pinned externally; `telltale-sweep` never invokes `git` or accesses the network).
   Relative paths in either manifest format resolve from the manifest directory.
2. User runs `telltale-sweep <repos-dir-or-manifest> [flags]` (`--workers`, `--lang`, `--include-build`, `--interfile=auto|on|off` (default `auto`), `--per-repo-timeout`, `--json`, `--out-dir`), uses `--help`/`-h` to print usage to `stdout` and exit `0`, or uses `--version` or `-version` as the sole argument to print `telltale-sweep <version>` and exit `0`. A version query with extra arguments exits `2`.
3. `telltale-sweep` runs isolated static audits in parallel across targets. In default `--interfile=auto` mode, each target runs a fast intrafile pass first; when `len(analysis_limits.cross_file_helper_calls) > 0`, `telltale-sweep` re-runs Opengrep `--enable-interfile` on the **exact same snapshot** within the remaining `--per-repo-timeout` budget and gracefully retains the pass-1 report if pass 2 times out or errors. `telltale-sweep` emits a ranked triage table and aggregated JSON summarizing:
   * Findings ranked by severity and family.
   * Zero-surface partial-repo `unattributed_leads` (ranked after findings and before `unannotated_sinks`).
   * High-risk unannotated `inferred_sinks` (`exec`, `fs_write`, `fs_delete`, `network`) on repos with zero findings.
   * Per-repo coverage health (`tools_discovered`, `resources_discovered`, `unresolved_registrations`, `cross_file_helper_calls`, parse errors) and interfile escalation/fallback state.

---

## 3. In-Scope v3 Targets & Detection Families (Python, TypeScript & JavaScript)

### Supported Languages & MCP Surfaces
* **Python (`.py`):**
  * Tools: `FastMCP` / `MCPServer` (`@server.tool(...)`, `server.add_tool(...)`, `server.tool(...)`, subclasses, class/bound methods `self.tool(...)`), and low-level `Server` (`@server.list_tools()` / `@server.call_tool()`). v4 resolves class instance server fields, typed server parameters, and same-file server factory returns. v5 resolves local and same-repo imported `mcp.types.Tool(...)` variables in `@server.list_tools()` through up to four re-exports. v6 adds bounded cross-file server propagation (depth ≤ 4: exported singletons, cross-file factories, untyped helper arguments, options/keyword passing, constructor injection), imported `const`/`Enum` tool names, imported/spread tool lists, `@server.call_tool()` `match-case` / static `dict` lookup tables / delegated router functions (depth ≤ 4), and bounded static-array `for` registration loop unrolling (≤ 128 items) ([cross-file-discovery.md](architecture/cross-file-discovery.md)). Recognized direct literal dispatch branches in `@server.call_tool()` provide handler locations. Unresolved dispatch retains the inventory tool and records `unresolved_dispatch`. Unresolved listing expressions contribute only `dynamic_listing` gaps.
  * Resources *(Stage 1)*: `@server.resource("scheme://{param}")`, `server.add_resource(...)`, low-level `@server.list_resources()` / `@server.read_resource()`.
  * HTTP/SSE transports *(Stage 1 + v7 planned, static-only)*: FastMCP `run(transport="sse" | "streamable-http")`, `SseServerTransport`, `StreamableHTTPSessionManager`, FastAPI / Starlette / uvicorn host binding (plus v7 cross-file app/router/listener linking and `os.getenv`/`os.environ.get` default-host resolution), auth dependencies/middleware, Host/Origin checks, `CORSMiddleware` (including credentials + regex/reflected origins in v7), and static OAuth config/redirect/token-passthrough analysis (`mcp.server.auth.*`, `AuthSettings`, `/.well-known/oauth-*`, v7; see [transport-and-oauth.md](architecture/transport-and-oauth.md)).
* **TypeScript (`.ts`, `.tsx`, `.mts`, `.cts`) & JavaScript (`.js`, `.jsx`, `.mjs`, `.cjs`):**
  * Tools: `@modelcontextprotocol/sdk` `McpServer.registerTool(...)`, overloaded `McpServer.tool(...)`, low-level `Server.setRequestHandler(ListToolsRequestSchema / CallToolRequestSchema, ...)`, and community `fastmcp` `server.addTool(...)`.
  * Stage 1 resolves same-file constants and locals for `ListToolsRequestSchema` tool arrays, Zod schemas, and descriptions. It recognizes Zod object spreads, `.extend()`, `.merge()`, and registrations using class or bound methods. v4 resolves the `McpServer.server` low-level property, `.bind(...)` registration method aliases, and same-file server factory returns. v6 adds cross-file `inputSchema` / Zod / JSON-Schema resolution (`.shape`, `zodToJsonSchema`, depth ≤ 4), handler AST parameter fallback (`async ({ url }) => ...`, `args.url`) retaining `unresolved_input_schema`, bounded server propagation (depth ≤ 4: exported singletons, cross-file factories, typed/untyped helpers, `{ server }` options objects, constructor injection), imported `const`/object-property/`enum` names, imported/spread tool arrays, `CallToolRequestSchema` `Record`/`Map` lookup tables & delegated routers (depth ≤ 4), and bounded static-array `for..of`/`.forEach` loop unrolling (≤ 128 items) ([cross-file-discovery.md](architecture/cross-file-discovery.md)).
  * Resources *(Stage 1)*: `McpServer.registerResource(...)` / `.resource(...)`, `fastmcp` `addResource` / `addResourceTemplate`, low-level `ListResourcesRequestSchema` / `ListResourceTemplatesRequestSchema` / `ReadResourceRequestSchema`.
  * HTTP/SSE transports *(Stage 1 + v7 planned, static-only)*: `StreamableHTTPServerTransport`, `SSEServerTransport`, Express / Fastify / Hono / `http.createServer` host binding (plus v7 cross-file app/router/listener linking and `process.env.HOST` default-host resolution), auth middleware, Host/Origin validation, CORS configuration (including bare `cors()`, reflected origins, and `credentials: true` in v7), and static OAuth config/redirect/token-passthrough analysis (`@modelcontextprotocol/sdk/server/auth/*`, `mcpAuthRouter`, `ProxyOAuthServerProvider`, `/.well-known/oauth-*`, v7; see [transport-and-oauth.md](architecture/transport-and-oauth.md)).
* **Intra-Repo Imports & Cross-File Taint:**
  * Direct handler imports (v2) + safe, read-only `tsconfig.json` `baseUrl`/`paths` alias resolution strictly inside the snapshot *(Stage 1)*.
  * **Hybrid cross-function / cross-file taint *(Stage 1 + v7 planned)*:** Go-side bounded call-chain propagation (depth ≤ 4) over single-file Opengrep matches by default, connecting thin MCP handlers to local and imported helper modules—plus imported class/instance HTTP client methods (`client.get(url)` / `this.http.fetch(url)`) in v7—with explicit call-chain evidence. Opt-in `--interfile` enables Opengrep `--enable-interfile` for deeper single-repo audits.

### Detection Families

| Family | Rule ID Prefix | Stage | Static Evidence (Default) | Dynamic Verification (`--verify`, `stdio` only) |
| :--- | :--- | :--- | :--- | :--- |
| **Tool & Schema Poisoning** | `POISON-*` | v2 | Deterministic inspection of names, titles, docstrings/descriptions, parameter descriptions, and annotation titles. Invisible/bidi/control Unicode is `static_status: proven`; prompt overrides, hidden exfil, and cross-tool misdirection are `suspected`. | Live `tools/list` reconciliation (see [Live Inventory Reconciliation](#live-inventory-reconciliation-poison-dynamic)). |
| **Tool Contract Mismatch** | `CONTRACT-*` | v2 | Correlates explicit MCP annotations (`readOnlyHint=true`, `destructiveHint=false`, `openWorldHint=false`) with reachable handler sinks. Missing annotations are `null`, never assumed. | Fresh container + seeded `/workspace`; quiescence check → `tools/call` → settle → diff. `openWorldHint=false` is `not_applicable`. |
| **Filesystem Boundary Escape** | `FS-*` | v2 (read), Stage 1/2 (write, delete, resources), v7 planned (weak guards) | Taint correlation from untrusted tool or `resources/read` URI-template parameters (including bounded helper call chains; excluding scalar non-string types such as `int`/`float`/`bool`/`number`/`integer`/`boolean`/`bigint` and nullable wrappers) to filesystem read (`FS-PATH-TRAVERSAL`), write/overwrite/archive-extract (`FS-PATH-TRAVERSAL-WRITE`), or delete (`FS-PATH-TRAVERSAL-DELETE`) sinks without proven component-aware path confinement. *(v7 planned)* Adds `FS-WEAK-PATH-GUARD` (`medium`) for lexical-only TS/JS `path.resolve` guards lacking `fs.realpath*` (CVE-2025-53109) and standalone broken path-guard helpers (`prefix_collision_no_sep`, `uncanonicalized_join`, `naive_dotdot_strip`), deduplicated into evidence when `FS-PATH-TRAVERSAL*` already fires on the same `(surface, param)`. | Runs only when `{workspace}` is claimed in `--run-cmd` or `--target-env` (otherwise `skipped`). Reads use `/restricted/<file-id>` canary content oracle (tools & `resources/read`). Writes/deletes *(Stage 2)* use a fresh disposable `/restricted-mut` sentinel dir outside `/workspace` verified by host-side `os.Root` snapshot. `FS-WEAK-PATH-GUARD` is `not_applicable`. |
| **Command & Code Injection** | `CMD-*` | Stage 1 (static), Stage 2 (verify), v7 planned (arg injection) | Taint correlation from untrusted tool or resource parameters (excluding scalar non-string types) to shell-interpreted execution (`CMD-INJECTION`), dynamic code execution (`CMD-CODE-EVAL`), or *(v7 planned)* non-shell CLI argument/flag injection (`CMD-ARG-INJECTION`) on curated high-risk binaries (`git`, `curl`, `wget`, `tar`, `ssh`/`scp`/`sftp`, `rsync`, `find`, `rg`/`grep`, `chrome`/`chromium`) and wrappers (`GitPython`, `simple-git`, Playwright/Puppeteer launch args) lacking `--` separators (where honored), leading-`-` guards, or literal allowlists. | *(Stage 2 + v7 planned)* Fresh `--network=none` container; bounded shell, code-eval, and *(v7 planned)* binary-aware offline flag-injection payloads tested against dual host-side positive oracles: (1) creation of a random non-secret marker file in `/workspace` observed by host snapshot, or (2) `/restricted/<file-id>` canary token leakage in response. |
| **Server-Side Request Forgery** | `SSRF-*` | Stage 1, v7 planned (sinks, class fetchers & redirect bypass) | Taint correlation from untrusted tool or resource parameters (including numeric parameters, since ports/IDs can influence target URLs) controlling the **full URL or host** (not merely a path segment on a hardcoded base URL) reaching outbound HTTP/browser sinks (`requests`, `httpx`, `urllib`, `aiohttp`, `fetch`, `axios`, `got`, `undici`, `http`/`https`, plus v7 `node-fetch`, `ky`, `superagent`, `ofetch`, `axios.create()`, `fetch(new Request(url))`, `http2.connect`, `urllib3`/`http.client`/`pycurl`/`curl_cffi`, class-field clients, and Playwright/Puppeteer `page.goto`) without an explicit host allowlist or complete private-IP/DNS confinement guard. *(v7 planned)* Emits `SSRF-REDIRECT-BYPASS` (`high`) when an IP-guarded arbitrary-URL fetcher leaves automatic HTTP redirects enabled. | `not_applicable` (static-only; `--network=none` is never relaxed). |
| **SQL / Query Injection** | `SQL-*` | Stage 1 | Taint correlation from untrusted tool or resource parameters (excluding scalar non-string types) interpolated/concatenated (f-string, `%`, `.format()`, `+`, `` `${...}` ``) into raw SQL query execution (`.execute`, `.executemany`, `.query`, `.raw`, `sql.unsafe`). Parameterized queries are excluded. | `not_applicable` (static-only). |
| **HTTP/SSE Transport Security** | `TRANSPORT-*` | Stage 1, v7 planned (cross-file, auth, CORS+creds & static OAuth) | Static inspection of HTTP/SSE MCP server setups (single-file in Stage 1; cross-file depth ≤ 4 + env-fallback host resolution in v7): wildcard/env-wildcard binding without auth (`TRANSPORT-UNAUTH-EXPOSED`), *(v7)* missing auth on loopback or unresolved/router-only binds (`TRANSPORT-MISSING-AUTH`), missing `Host`/`Origin` DNS-rebinding checks on local transports (`TRANSPORT-DNS-REBINDING`), wildcard/bare/reflected CORS (`TRANSPORT-WILDCARD-CORS`), *(v7)* credentials + wildcard/reflected CORS (`TRANSPORT-CORS-CREDENTIALS`), and *(v7)* static OAuth open redirect, insecure metadata/PKCE config, and token passthrough (`TRANSPORT-OAUTH-*`). | `not_applicable` (static-only; `--verify` remains `stdio`-only). |

### Live Inventory Reconciliation (POISON dynamic)
* **Join key:** the registered tool name. Duplicate static registrations produce `ambiguous_joins` and `inconclusive`.
* **Normalization (both sides):** CRLF→LF, `inspect.cleandoc`-equivalent indentation stripping, removal of leading/trailing blank lines and trailing line whitespace. Unicode is **never** normalized (no NFC/NFKC).
* **Parameters:** compare parameter names when the static set is known, and compare resolved literal descriptions. Missing/opaque schemas record `unresolved_input_schema` and suppress parameter-name drift.
* **Outcomes:** normalized static-vs-live drift produces `POISON-RUNTIME-DRIFT` (`dynamic_status: confirmed`). POISON text matches on live text confirm matching static findings or create runtime findings (`origin: runtime`, `static_status: none`, `dynamic_status: confirmed`). One-sided tools are coverage records only (`runtime_only_tools`, `static_only_tools`).

### Frozen Finding IDs for Schema `1.x`

The 9 v1/v2 IDs and 9 v3 Stage 1 IDs (18 total) remain frozen and unchanged; v7 *(planned)* adds 8 additive IDs in Schema `1.2` (26 total), preserving 1:1 fixed severities:

| Finding ID | Introduced | Severity | Static status (declaration) | CWE |
| :--- | :--- | :--- | :--- | :--- |
| `POISON-INVISIBLE-UNICODE` | v1 (`1.0`) | high | proven | CWE-116, CWE-1007 |
| `POISON-PROMPT-OVERRIDE` | v1 (`1.0`) | medium | suspected | CWE-77, CWE-74 |
| `POISON-HIDDEN-EXFIL` | v1 (`1.0`) | high | suspected | CWE-200 |
| `POISON-CROSS-TOOL-MISLEAD` | v1 (`1.0`) | medium | suspected | CWE-451 |
| `POISON-RUNTIME-DRIFT` | v1 (`1.0`) | medium | none (runtime only) | CWE-345 |
| `CONTRACT-READONLY-WRITE` | v1 (`1.0`) | high | suspected | CWE-732 |
| `CONTRACT-DESTRUCTIVE-MUTATION` | v1 (`1.0`) | high | suspected | CWE-732 |
| `CONTRACT-OPENWORLD-NETWORK` | v1 (`1.0`) | medium | suspected | CWE-918, CWE-284 |
| `FS-PATH-TRAVERSAL` | v1 (`1.0`) | high | suspected | CWE-22 |
| `FS-PATH-TRAVERSAL-WRITE` | v3 Stage 1 (`1.2`) | high | suspected | CWE-22 |
| `FS-PATH-TRAVERSAL-DELETE` | v3 Stage 1 (`1.2`) | high | suspected | CWE-22 |
| `FS-WEAK-PATH-GUARD` | v7 planned (`1.2`) | medium | suspected | CWE-22, CWE-59 |
| `CMD-INJECTION` | v3 Stage 1 (`1.2`) | high | suspected | CWE-78 |
| `CMD-CODE-EVAL` | v3 Stage 1 (`1.2`) | high | suspected | CWE-94 |
| `CMD-ARG-INJECTION` | v7 planned (`1.2`) | high | suspected | CWE-88 |
| `SSRF-UNRESTRICTED-URL` | v3 Stage 1 (`1.2`) | high | suspected | CWE-918 |
| `SSRF-REDIRECT-BYPASS` | v7 planned (`1.2`) | high | suspected | CWE-918 |
| `SQL-INJECTION` | v3 Stage 1 (`1.2`) | high | suspected | CWE-89 |
| `TRANSPORT-UNAUTH-EXPOSED` | v3 Stage 1 (`1.2`) | high | suspected | CWE-306, CWE-284 |
| `TRANSPORT-MISSING-AUTH` | v7 planned (`1.2`) | medium | suspected | CWE-306 |
| `TRANSPORT-DNS-REBINDING` | v3 Stage 1 (`1.2`) | medium | suspected | CWE-350, CWE-346 |
| `TRANSPORT-WILDCARD-CORS` | v3 Stage 1 (`1.2`) | medium | suspected | CWE-942 |
| `TRANSPORT-CORS-CREDENTIALS` | v7 planned (`1.2`) | high | suspected | CWE-942 |
| `TRANSPORT-OAUTH-OPEN-REDIRECT` | v7 planned (`1.2`) | high | suspected | CWE-601 |
| `TRANSPORT-OAUTH-INSECURE-CONFIG` | v7 planned (`1.2`) | medium | suspected | CWE-319, CWE-345 |
| `TRANSPORT-OAUTH-TOKEN-PASSTHROUGH` | v7 planned (`1.2`) | medium | suspected | CWE-287 |

Runtime-discovered POISON findings reuse the same rule ID and severity with `origin: runtime`, `static_status: none`, and `dynamic_status: confirmed`. Dynamic confirmation of a static finding preserves its fingerprint, origin, and static status.

---

## 4. Core Product & Security Invariants

* **Zero Target Execution in Default Mode:** Without `--verify`, `telltale` and `telltale-sweep` never run containers, never execute Python or Node.js on repository files, never run repository scripts/hooks, and never invoke `git` or access the network.
* **Bounded Data-Only `tsconfig.json` Parsing *(Stage 1)*:** Static extraction may read in-repo `tsconfig.json` files strictly as bounded JSON/JSONC data (≤ 256 KiB, non-following `os.Root` read) solely for `compilerOptions.baseUrl` and `compilerOptions.paths`. External `extends`, compiler plugins, `package.json`, `.gitignore`, and `.semgrepignore` are never honored; resolved paths cannot escape the snapshot root.
* **No Image Builds or Pulls:** `telltale` never builds images and never pulls from registries; `--verify` uses only a pre-existing local image (`--pull=never`).
* **Two Strict Security Boundaries:**
  * **Target boundary:** The MCP server's configured `/workspace` (and disposable `/restricted-mut` sentinel for FS write/delete verification) inside the container.
  * **Sandbox boundary:** Host OS, host filesystem, host environment variables, credentials, container sockets, and external networks. Never relaxed to make a test pass.
* **Fail-Closed Isolation:** `--verify` requires local Rootless Podman (`crun`, cgroup v2 `cpu`/`memory`/`pids` delegated). Every container is inspected after `create` and before `start` (`--network=none`, non-root user, `--cap-drop=ALL`, `no-new-privileges`, `--read-only`, private PID/IPC namespaces, resource limits, exact expected mounts, no devices, no host-derived env). Any mismatch aborts with exit `2` and never falls back to host execution.
* **`--target-env` Hygiene *(Stage 2)*:** The CLI accepts explicit literal `KEY=VALUE` pairs and rejects bare keys with exit `2`, preventing host environment inheritance. The [target environment contract](architecture/dynamic-verify.md#11---target-env-keyvalue-safety-contract-stage-2) defines the case-insensitive blocklist, validation limits, and which supplied values are redacted from reports and diagnostics.
* **Mutation Fixture Isolation (Stage 2 Slice 3)** requires explicit allocation of a disposable `/restricted-mut` directory, exact bind inspection, non-following host snapshots, and independent 256 MiB / 10,000-entry watchdog limits on each writable directory. Session creation preserves fixed sandbox environment values and requires every requested target environment value to match inspection exactly.
* **Honest Evidence & Coverage Separation:**
  * Never collapse severity, confidence, static status, dynamic status, and coverage into a single opaque trust score.
  * Dynamic outcomes can only *add* proof (`confirmed`). `not_reproduced`, `inconclusive`, and `skipped` never downgrade a finding or remove it from the policy gate.
  * Never label a legitimate unannotated dangerous capability as a confirmed vulnerability without tainted input or a contract violation.
  * Zero-surface partial-repo `unattributed_leads` are strictly non-gating reconnaissance leads (never in `findings[]`, never in SARIF, never triggering exit `1`), and handler AST parameter fallback always retains `unresolved_input_schema` and `ParametersIncomplete = true` so `--strict` coverage and live parameter-name drift suppression remain honest.
  * `coverage_complete` is `false` on parse errors, unresolved registrations/resources, files skipped by budget/type/engine, or ambiguous inventory joins. Paths under `scripts/` remain ingested (so entrypoints in `scripts/` still produce surfaces and findings) but are excluded from `unresolved_registrations` and MCP indicator diagnostics. If extraction finds no tools, resources, or existing registration gaps, v4 records `transport_without_surfaces` for a detected transport or promotes MCP indicators (`mcp_sdk_no_tools_extracted`, `unsupported_mcp_framework`, `manual_jsonrpc_mcp_dispatch`) to `unresolved_registrations`. In v5, promoted `unsupported_mcp_framework` entries are deduplicated to one representative entry per distinct framework package and `mcp_sdk_no_tools_extracted` to one entry per repository. Each representative uses the earliest sorted path and line. `unresolved_server_receiver` is an extraction gap at a registration call and applies even when other surfaces were resolved. Empty/non-MCP repositories with no other gaps have complete coverage.
  * Helper calls exceeding the Go call-chain depth cap (> 4) are recorded in `analysis_limits.cross_file_helper_calls`. Opengrep `level: "warn"` `SemgrepWarning` diagnostics are recorded in the optional `analysis_limits.engine_warnings` field as deduplicated, path-free records. Both lists are informational. Real engine errors count as coverage gaps.
  * Well-known dependency/cache directories (`node_modules`, `.venv`, `venv`, `__pycache__`, `.tox`, `.pytest_cache`), `.git`, `.d.*ts` declarations, test directories (`tests`, `test`, `__tests__`) at any depth and regular test source files (`test_*.py`, `*_test.py`, and `*.test.<ext>` or `*.spec.<ext>` for supported JS/TS extensions), and shadowed build directories (`dist`, `build`, `out` when sibling source exists and `--include-build` is unset) are excluded silently.
* **Canary Hygiene:** Independent `crypto/rand` canary filename (`≥ 128` bits), content token (`≥ 256` bits), and Stage 2 command-injection marker ID (`≥ 128` bits). Content tokens never appear in outgoing tool/resource inputs or output artifacts (including base64/hex variants). All temporary fixtures are destroyed on exit.
* **Safe, Deterministic Reporting:** Size-bound untrusted text; escape control/bidi/zero-width codepoints as `<U+XXXX>` in terminal, HTML, and SARIF; never emit raw ANSI; render HTML strictly via `html/template`; never use SARIF `message.markdown`; emit only repo-relative POSIX paths with no host paths, usernames, or timestamps in Canonical JSON.

---

## 5. Policy & CLI Exit-Code Contract

### Policy Gate
A finding **gates** when its `severity` ≥ `--fail-on` (default `high`) **and**:
* default: `static_status` ∈ {`proven`, `suspected`} **or** `dynamic_status` = `confirmed`;
* with `--verified-only`: `static_status` = `proven` **or** `dynamic_status` = `confirmed`.

`confidence` is reported but does not affect gating. Dynamic outcomes other than `confirmed` never change gating.

### Sweep exit codes

`telltale-sweep` publishes the summary and exits `2` if any repository fails or times out, including when other repositories have gating findings. When every repository finishes, it exits `1` for gating findings and `0` otherwise. Startup, cancellation, and publication failures exit `2`. Under default `--interfile=auto`, an escalated pass-2 timeout or error gracefully falls back to the completed pass-1 intrafile report (recording `interfile_fallback`) and does not force exit `2`; startup `--enable-interfile` preflight failure and parent-context cancellation (`SIGINT`/`SIGTERM`) still exit `2`.

### Exit Codes (`telltale audit`)

| Exit Code | Meaning | Conditions |
| :--- | :--- | :--- |
| `0` | **Pass** | Analysis completed, artifacts written, no gating findings, and (if `--strict`) coverage complete with no strict-failing dynamic outcomes; or `--version` / `--help` query printed to `stdout`. |
| `1` | **Policy Violation** | One or more gating findings. |
| `2` | **Fatal Execution Error** | Invalid CLI flags (rejected `--run-cmd`, `--lang`, `--target-env`), unreadable repo path, traversal limits exceeded (1,000,000 entries / 256 levels / 2m), missing/incompatible/crashed `opengrep` or unsupported `--interfile`, invalid embedded rules, failed Podman preflight, post-create isolation mismatch, post-start cgroup mismatch, `SIGINT`/`SIGTERM`, cleanup failure, artifact write failure, or unhandled internal error. Never exits `0`. |
| `3` | **Strict Coverage Failure** | Only with `--strict`: `coverage_complete` is `false`, or (verify mode) any finding ended with `dynamic_status` `inconclusive` or `skipped`. `not_applicable` never triggers exit `3`. |

* **Precedence:** `2` > `1` > `3` > `0`.
* **Target misbehavior is not fatal:** server crash, handshake failure, protocol violation, per-session timeout, resource-limit kill, or exhausted verify budget map to `inconclusive`/`skipped`, never exit `2`.
* **Atomic artifact publication:** All requested outputs must be distinct files in existing directories, staged before publishing, and rolled back on publish/stdout write failure so fatal audits leave zero newly published artifacts.

---

## 6. Explicit v3 Non-Goals

The following remain deliberately out of scope for v3 and must not be implemented:

* Building or pulling container images of any kind (`Dockerfile`/auto-containerization, entrypoint guessing).
* Docker, rootful Podman, remote Podman services, or any container runtime other than local Rootless Podman.
* Dynamic `--verify` over Streamable HTTP or SSE, or relaxing `--network=none` for mock SSRF networks (HTTP/SSE and SSRF remain static-only).
* Invoking `git`, accessing the network, or reading VCS metadata inside `telltale` or `telltale-sweep`; trusting `package.json`, `.gitignore`, `.semgrepignore`, or `tsconfig.json` compiler plugins / external `extends`.
* Live web GUI server or HTTP API server (standalone offline HTML report remains in scope).
* SQLite or any database/persistence layer or cross-run scan history inside `telltale` core.
* Local YAML/TOML configuration or suppression file schemas (runtime overrides remain strictly CLI flags).
* Non-Go verifier subprocesses or third-party plugin loaders.
* Static extractors beyond Python, TypeScript, and JavaScript (no Go/Rust/Java/C#).
* Auditing MCP Prompts (`prompts/list`) or serving client capabilities (`roots`, `sampling`, `elicitation`).
* Consumer client-config (`mcp.json`) inventory, `mcp-lock.json` integrity tracking, or cross-tool exposure graphs.
* OAuth / Token Passthrough **live probing** (offline static OAuth metadata, redirect, and token-passthrough analysis is in scope in v7), dependency CVE / SCA / SBOM scanning, or LLM-as-a-judge / LLM payload generation.
* Taxonomies other than CWE in schema `1.2`.

---

## 7. v3 Acceptance Criteria

### Stage 1 — Static Hunting Checkpoint
* **Multi-Language Static Accuracy (All 18 Rules):** Bundled positive (vulnerable) and negative (benign) Python and TS/JS fixtures in `testdata/fixtures/` detect every new family (`CMD-*`, `FS-PATH-TRAVERSAL-WRITE`/`DELETE`, `SSRF-*`, `SQL-*`, `TRANSPORT-*`, and `resources/read` traversal) with zero false positives on benign controls (argv-array exec, parameterized SQL, component-aware path confinement, SSRF private-IP/allowlist guards, authenticated/Host-checked HTTP transports).
* **Corpus Coverage Uplift & Zero Regressions:** All 10 v2 pinned corpus repos pass with zero `proven` false positives and measurably improved extraction/coverage on previously opaque patterns (`const` listings in `mcp-fetch`/`mcp-osascript`, Zod spreads in `airtable-mcp-server`, `const` schemas/descriptions in `screenshotone-mcp`, bound methods in `mcp-server-qdrant`, and cross-file helper chains).
* **Hybrid Taint & Alias Proof:** Go-side call-chain propagation traces tainted params through multi-file helper chains (depth ≤ 4) with call-chain evidence while rejecting depth > 4 / cycles cleanly; `--interfile` preflights and executes cleanly with Opengrep 2.x; bounded `tsconfig.json` `@/` aliases resolve inside the snapshot and reject root escapes.
* **Schema `1.2` & Batch Sweep:** Canonical JSON `1.2` preserves byte-identical determinism and v1/v2 Python & TS/JS fingerprints; SARIF `2.1.0` validates offline; `cmd/telltale-sweep` scans multi-repo directories offline in parallel and outputs ranked findings, unannotated `inferred_sinks`, and coverage stats.

### Stage 2 — Dynamic Verification & Final v3 Release Gate
* **New Podman Verifiers (Python & Node.js, unchanged fail-closed isolation):**
  * `CMD-INJECTION` / `CMD-CODE-EVAL` confirmed via blind `/workspace` marker oracle and canary read oracle; patched argv-array fixture reports `not_reproduced`.
  * `FS-PATH-TRAVERSAL-WRITE` / `FS-PATH-TRAVERSAL-DELETE` confirmed via `/restricted-mut` sentinel oracle when `{workspace}` is claimed in `--run-cmd` or `--target-env`; patched fixture reports `not_reproduced`; missing workspace claim reports `skipped`.
  * `resources/read` traversal confirmed via MCP `resources/*` wire calls and `/restricted/<file-id>` canary oracle; patched fixture reports `not_reproduced`.
* **`--target-env` & Isolation Fidelity:** Integration tests confirm literal `--target-env` delivery, `{workspace}` env substitution, rejection of blocked loader/runtime keys and bare keys (exit `2`), zero target-env value leakage in all reports, and zero orphaned containers or temp dirs (including `/restricted-mut`) across normal exit, timeout, `SIGINT`, and `SIGKILL`.
* **Expanded Held-Out Corpus:** At least 14 pinned OSS MCP repositories cover HTTP/SSE, resources, Python and TypeScript FastMCP, and helper delegation. `TestHeldOutCorpus` checks the offline inventories against `testdata/corpus/expectations.json` and requires a source review for every reported finding with zero `proven` false positives.

### v6 Scanner Upgrades
* **Zero-Surface Partial-Repo Leads:** Dedicated additive `unattributed_leads` (`omitempty`) emitted strictly when `tools == 0 && resources == 0 && !coverage_complete` across all 7 Opengrep taint rules outside `scripts/`, capped deterministically at 256, rendered in JSON/terminal/HTML/`telltale-sweep`, excluded from `findings[]`, SARIF, and exit `1`.
* **Official-SDK Indirection & Schema Fallback (TS/JS + Python):** Cross-file schema resolution + `zodToJsonSchema` + honest handler AST parameter fallback, bounded depth-≤-4 server propagation, imported `const`/`Enum` names, static `ListTools`/`CallTool` routers (`Record`/`Map`/`dict`/delegated), and bounded static-array loop unrolling (≤ 128 items) verified by positive and negative synthetic fixtures and 14-repo corpus re-baseline.
* **Auto-Escalating `--interfile` in `telltale-sweep`:** Default `--interfile=auto` (plus `--interfile`/`--interfile=on` and `--interfile=off`), fail-closed startup preflight, snapshot reuse strictly on `HelperCalls > 0`, and graceful pass-1 fallback within `--per-repo-timeout` on pass-2 timeout/error. See [PLAN_V6.md](PLAN_V6.md) and [v6 release-gate evidence](architecture/test-matrix.md#v6-release-gate).

### v7 Rule-Net Expansion *(Planned)*
* **CLI Argument Injection (`CMD-ARG-INJECTION`):** Static detection across curated high-risk binaries and wrappers (`git`, `curl`, `wget`, `tar`, `ssh`/`scp`/`sftp`, `rsync`, `find`, `rg`/`grep`, `chrome`/`chromium`, `GitPython`, `simple-git`, Playwright/Puppeteer launch args) with zero FPs on `--`-separated (where honored), leading-`-`-guarded, and safe fixed-prefix flag controls; included in `unattributed_leads`; verified offline in Rootless Podman `CMDVerifier` with binary-aware payloads (vulnerable `confirmed`, patched `not_reproduced`).
* **Weak Path-Sanitizer & SSRF Upgrades:** `FS-WEAK-PATH-GUARD` (`medium`) flags lexical-only Node `path.resolve` guards lacking `fs.realpath*` (CVE-2025-53109) and standalone broken path guards while deduplicating overlap into `FS-PATH-TRAVERSAL*` evidence (CVE-2025-53110). Expanded SSRF sinks, depth-≤-4 cross-file class/instance HTTP client propagation, stricter private-IP sanitizers, and dedicated `SSRF-REDIRECT-BYPASS` (`high`) for IP-guarded fetchers leaving redirects enabled (keeping literal host allowlists and redirect-disabled/safe-by-default clients clean).
* **Cross-File HTTP/SSE Transport, Auth/CORS & Static OAuth:** Cross-file app/router/middleware/listener linking (depth ≤ 4), env-fallback host resolution, `TRANSPORT-MISSING-AUTH`, expanded `TRANSPORT-WILDCARD-CORS` + `TRANSPORT-CORS-CREDENTIALS`, and static-only `TRANSPORT-OAUTH-OPEN-REDIRECT`, `TRANSPORT-OAUTH-INSECURE-CONFIG`, and `TRANSPORT-OAUTH-TOKEN-PASSTHROUGH` scoped cleanly to HTTP/SSE/OAuth MCP repositories.
* **Synthetic CVE Fixtures & Corpus Gate:** Positive/negative fixtures covering all 8 new rules and CVE-2025-68144 / CVE-2025-53109 / CVE-2025-53110 / CVE-2025-49596 / CVE-2026-33032 patterns, offline SARIF `2.1.0` validation, 14-repo corpus re-baseline with zero `proven` FPs, and full Rootless Podman integration release gate. See [PLAN_V7.md](PLAN_V7.md).
