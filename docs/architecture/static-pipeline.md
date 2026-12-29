# Static Analysis Pipeline — Architecture & Contracts

This document specifies the static stages of `telltale` (Stages 1–4 of [ARCHITECTURE.md](../ARCHITECTURE.md)): repository ingestion, Tree-sitter extraction, Opengrep sink/taint analysis, Go-side bounded call-chain propagation, and deterministic static rule evaluation.

---

## 1. Repository Snapshot Boundary (`internal/ingest`)

* **Candidate source extensions (filtered by `--lang`):**
  * `python`: `.py`
  * `typescript`: `.ts`, `.tsx`, `.mts`, `.cts` (excluding `.d.ts`, `.d.mts`, `.d.cts`)
  * `javascript`: `.js`, `.jsx`, `.mjs`, `.cjs`
  * Non-candidate files (`.d.*ts`, `.json`, `.md`, binaries) are ignored without appearing in `files_skipped` unless explicitly included by the bounded asset rules below. Arbitrary JS filenames such as `*.min.js` are **not** excluded by name heuristic so targets cannot evade scanning.
* **Bounded non-code MCP assets (regular files only, non-following `os.Root` reads):**
  * `SKILL.md` bundles from the repo root, `skills/**`, and `.claude/skills/**` (all other `.claude/` content stays excluded).
  * Static `.html`/`.htm` files explicitly referenced by `ui://` MCP App resource handlers, including reachable cross-file helper modules and `importlib.resources` path forms (see [cross-file-discovery.md §7](cross-file-discovery.md#7-cross-file-ui-html-asset-discovery--resource-association)).
* **Always-excluded directories, test files & ignore files (never walked/copied, never in `files_skipped`):**
  * At any depth, ingest skips directories and symlinks named `.git`, `node_modules`, `.venv`, `venv`, `__pycache__`, `.tox`, `.pytest_cache`, `tests`, `test`, `__tests__`, `vendor`, `bench`, `benchmarks`, `eval`, `evals`, `docs`, `demos`, `public`, `.codex`, `.claude` (except regular `SKILL.md` under `.claude/skills/**`), `.cursor`, `.github`, `.vscode`, or `.idea`. Source files under `examples/` remain eligible.
  * Regular test source files: `test_*.py`, `*_test.py`, and `*.test.<ext>` / `*.spec.<ext>` for supported JS/TS extensions (exact basename patterns so production files like `latest.ts`, `contest.py`, or `attest.py` stay in scope).
  * `scripts/` stays in the snapshot so entrypoints there remain auditable (see §2.4 for coverage-diagnostic filtering).
  * `telltale` never executes `package.json` scripts or honors repository `.gitignore` or `.semgrepignore`.
* **Deferred compiled build directories (`dist`, `build`, `out`):**
  * When `--include-build` is false, a regular subdirectory named `dist`, `build`, or `out` is deferred per parent subtree: dropped silently if any non-build candidate source file exists in that parent subtree, or walked normally if the subtree is compiled-only.
  * When `--include-build` is true, `dist`, `build`, and `out` are walked eagerly.
  * Symlinks or non-regular entries named `dist`, `build`, or `out` are classified immediately into `files_skipped` (`symlink` / `non_regular`).
* **Budgets & safety:**
  * Ingest budgets: ≤ 10,000 candidate files, ≤ 1 MiB per file, ≤ 64 MiB total. Never follows symlinks. After exclusions, links count in `files_skipped` only for selected source extensions, `tsconfig.json`, and extensionless names that could represent directories. FIFOs, sockets, and devices record `non_regular` without opening them for I/O.
  * Traversal budget: ≤ 1,000,000 directory entries, ≤ 256 levels below repo root, 2-minute wall-clock deadline. Exceeding any traversal limit discards the partial snapshot and exits `2`.
  * Snapshot dir is a fresh `0700` temp dir holding copied candidate files at repo-relative paths plus one empty `.semgrepignore` at its root (neutralizing Opengrep's built-in defaults). Traversal skips any directory matching the snapshot dir's device/inode (`os.SameFile`) so a `TMPDIR` inside the target repo cannot recurse into itself.
  * Tree-sitter and Opengrep read exclusively from this snapshot, eliminating file-set divergence and TOCTOU. All output maps paths back to repo-relative POSIX paths; snapshot is removed on exit.

### Bounded `tsconfig.json` Alias Ingestion
* When TypeScript or JavaScript is selected, regular `tsconfig.json` files (never symlinks/non-regular) are read via `os.Root` strictly as data (≤ 256 KiB per file, ≤ 64 files per repo; never copied into Opengrep's scan set or counted in `files_scanned`). Within each directory, `tsconfig.json` is visited before subdirectories so nested packages cannot exhaust the 64-file cap first.
* Pure-Go JSONC preprocessor strips optional UTF-8 BOM, `//` / `/* ... */` comments, and trailing commas with max nesting depth 256 before `encoding/json` decoding.
* Retains only `compilerOptions.baseUrl` (string) and `compilerOptions.paths` (declaration-ordered map, capped at 256 patterns / 8 targets each). Ignores `extends`, `plugins`, `references`, and any target escaping the snapshot root (`..` traversal or absolute host paths). Malformed or over-cap configs are ignored cleanly without failing the scan.

---

## 2. Static Extraction Boundary (`internal/extract`)

* **Parser & safety invariants (Python, TS/TSX, JS/JSX):** Each snapshot file is parsed once via `go-tree-sitter` with UTF-8 validation (`invalid_utf8`), NUL-byte rejection (`nul_byte`), 5 s per-file timeout (`timeout`), 16 MiB read cap, per-file expansion budget (`resource_limit`), 2 m language-partition deadline, and CST depth cap of 512 (`depth_exceeded`). Any syntax error (`HasError()`, `syntax_error`) records a `parse_errors` entry and publishes no partial facts for that file. Registration/resolution gaps emit explicit reason codes (`computed_name`, `spread_arguments`, `ambiguous_overload`, `unresolved_handler`, `unresolved_input_schema`, `unresolved_resource`, `unresolved_dispatch`, `dynamic_listing`, `unresolved_server_receiver`). CST traversal never executes target code.

### 2.1 Tool Extraction
* **Python:** `FastMCP` / `MCPServer` (`@server.tool(...)`, `server.add_tool(...)`, `server.tool(...)`, `mcp.tool`, bare `fastmcp.tool`, subclasses, bound/class methods `self.tool(...)` / `server.add_tool(self.method)`, class instance server fields `self._mcp`, typed server params, same-file factories), community/SDK servers (`dedalus_mcp.MCPServer`, `zeromcp.McpServer`, Azure Functions `FunctionApp`/`Blueprint` with `mcp_tool`), `typing.cast(...)` unwrapping, structural wrapper classes forwarding via `functools.wraps`/`setattr`/`getattr` (fallback AST walk cap: 20,000 nodes), and low-level `Server` (`@server.list_tools()` / `@server.call_tool()`). Resolves local and imported `mcp.types.Tool(...)` variables (depth ≤ 4), string literals, docstrings, `typing.Annotated` / `pydantic.Field(description=...)`, and `ToolAnnotations`. Unresolved listing expressions record only `dynamic_listing`; recognized descriptors without a dispatch branch retain their inventory entry and record `unresolved_dispatch`.
* **TypeScript & JavaScript:** `@modelcontextprotocol/sdk` and SDK v2 `@modelcontextprotocol/server` `McpServer.registerTool(...)` (including object-first `{ name, inputSchema, execute }`), overloaded `McpServer.tool(...)`, low-level `Server.setRequestHandler(ListToolsRequestSchema / CallToolRequestSchema, ...)`, underlying `McpServer.server` access, `<serverExpr>.<method>.bind(...)` registration aliases, same-file server factories, factory-returned registration wrapper objects (`{ ...seed, registerTool, customTool }` property tables with spread-inherited and local bound methods), class regular and ES private (`#`) method registration wrappers (`this.registerTool(...)` / `this.#registerTool(...)`), bound/class methods (`this.server.tool`, `this.handler.bind(this)`), community `fastmcp` `server.addTool(...)`, `tmcp`, `@remote-mcp/server`, `MCPRouter`, and class `tool` methods on MCP-tied classes. Resolves immutable same-file `const` tool arrays, standalone Zod schemas, description/title constants (depth ≤ 4, cycle-checked, invalidated on writes/`Object.assign`), and Zod object spreads / `.extend()` / `.merge()`.
* **Cross-file indirection:** Imported schemas / `.shape` / `zodToJsonSchema`, handler AST parameter fallback, bounded server propagation, imported `const`/`Enum` names, static `ListTools`/`CallTool` routers, and bounded static-array registration loops (≤ 128 items) are specified in [cross-file-discovery.md](cross-file-discovery.md).

### 2.2 MCP Resource Extraction
* **Python:** `@server.resource("scheme://{param}")`, `server.add_resource(...)`, low-level `@server.list_resources()` / `@server.read_resource()` (with literal URI/prefix dispatch branches).
* **TypeScript & JavaScript:** `McpServer.registerResource(...)`, `McpServer.resource(name, uriOrTemplate, ...)`, `new ResourceTemplate("scheme://{param}", ...)`, community `fastmcp` `addResource(...)` / `addResourceTemplate(...)` (inline objects or bounded immutable same-file constants with inline load callbacks), and low-level `ListResourcesRequestSchema` / `ListResourceTemplatesRequestSchema` / `ReadResourceRequestSchema`.
* Empty URIs record `unresolved_resource` and retain a renderable resource ID.
* **Untrusted inputs:** URI-template variables (`{path}`, `{+path}`, `{id}`) and the `uri` argument to `read_resource` / `ReadResourceRequestSchema` are extracted as tainted resource parameters (low-level listed/read-handled resources synthesize `"uri"` into `resources[].parameters` alongside template vars). Known scalar types on matching Python URI-template params are tracked internally.

### 2.3 HTTP/SSE Transport Extraction (Static-Only)
* **Python:** `FastMCP.run(transport="sse" | "streamable-http", host=..., port=...)`, `FastMCP(host=..., port=...)`, `SseServerTransport`, `StreamableHTTPSessionManager`, `uvicorn.run(..., host=...)`, FastAPI/Starlette `CORSMiddleware`, auth middleware/dependencies (`Depends`, `Bearer`, `Authorization`, `APIKeyHeader`, `AuthenticationMiddleware`, custom `BaseHTTPMiddleware` / raw ASGI `__call__` middleware, path-scoped `streamable_http_path`), and `TrustedHostMiddleware` / `Origin` checks.
* **TypeScript & JavaScript:** `StreamableHTTPServerTransport`, `SSEServerTransport`, SDK v2 `@modelcontextprotocol/node` transports, `WebStandardStreamableHTTPServerTransport`, `createMcpHandler`, `toNodeHandler` (including `{ fetch: ... }` and Express wrapper delegation), `createMcpExpressApp`, Express / Fastify / Hono (`@hono/node-server`, `hono/bearer-auth`) / `http.createServer` `.listen(port, host)`, `cors(...)` / `Access-Control-Allow-Origin`, enforcing auth middleware/helpers (including imported/awaited predicates and token-splitting guards), and `Host`/`Origin` validation (`enableDnsRebindingProtection`, `allowedHosts`, `allowedOrigins`, explicit header checks, SDK localhost validators, or `isLocalhostOrigin` helpers). Unmounted `createMcpHandler` library helpers remain inventory facts without emitting `TRANSPORT-MISSING-AUTH`.
* Omitted Express/Node TCP listener hosts record wildcard `::`; explicit dynamic hosts remain unresolved; other framework defaults are preserved. Custom auth guards must reject before delegating downstream; Express middleware applies to subsequent routes at the mounted literal path and segment-boundary subpaths.
* Cross-file transport linking, env-fallback host resolution, CORS/credentials evaluation, and static OAuth analysis live in [transport-and-oauth.md](transport-and-oauth.md).

### 2.4 Zero-Surface Coverage Blind-Spot Detection
* Files importing an official MCP SDK or `fastmcp` record `unresolved_server_receiver` on `.add_tool(...)`, `.registerTool(...)`, or `.addTool(...)` calls against unrecognized receivers.
* Extractors record per-file indicators for MCP SDK imports (`mcp_sdk_no_tools_extracted`), external TS/JS MCP wrappers (`unsupported_mcp_framework`, carrying normalized package name), and files containing both `"tools/list"` and `"tools/call"` literals (`manual_jsonrpc_mcp_dispatch`).
* Before promotion, `internal/audit` filters paths containing a `scripts/` segment out of `unresolved_registrations` and `MCPIndicators` while preserving any real tools, resources, transports, and findings extracted from `scripts/`.
* When extraction yields zero tools, resources, and registration gaps, `internal/audit` emits `transport_without_surfaces` at the first detected transport, or otherwise promotes deduplicated MCP indicators to `unresolved_registrations`: one per distinct package for `unsupported_mcp_framework`, one per repo for `mcp_sdk_no_tools_extracted`, and one per `(path, reason)` for `manual_jsonrpc_mcp_dispatch` (earliest sorted `path`, `line`). Any promoted gap sets `coverage_complete = false`; empty/non-MCP repos stay complete.
* Zero-surface partial repositories (`tools == 0 && resources == 0 && !coverage_complete`) retain bounded non-gating `unattributed_leads` from high-severity Opengrep taint rules outside `scripts/` (see [cross-file-discovery.md §5](cross-file-discovery.md#5-zero-surface-partial-repo-unattributed_leads-pipeline)).

---

## 3. Handler Imports, Aliases & Bounded Call-Chain Propagation

### 3.1 Direct Handler Import Resolution
Operates strictly over `Snapshot.Files` (never opens host files outside the snapshot):
* **TS/JS:** Relative ESM imports (named, aliased, default, namespace) and CJS `require(...)` with deterministic probe order: exact match → TS ESM extension remapping (`.js`→`.ts`/`.tsx`/`.js`/`.jsx`, `.mjs`→`.mts`/`.mjs`, `.cjs`→`.cts`/`.cjs`) → extensionless → `/index.*`. Follows static barrel re-exports up to depth **4** with cycle detection.
* **TS/JS `tsconfig.json` aliases:** Non-relative specifiers matching `compilerOptions.paths` (or `baseUrl`) from the nearest enclosing `tsconfig.json` prefer exact keys, then longest-prefix wildcards, breaking ties in declaration order and trying fallback targets in order under the same probe rules. Any target escaping the snapshot root is rejected.
* **Python:** Static intra-repo imports mapped against `snapshotModules`, following bounded re-exports up to depth **4** with cycle detection.
* Unresolved bare packages, dynamic specifiers, cycles, exceeded depth, or missing targets record `unresolved_handler`.

### 3.2 Go-Side Bounded Call-Chain Propagation
Pure Go over CST-free per-file summaries, connecting thin MCP handlers to helper modules and class/instance HTTP clients:
1. Build per-module function summaries: exported/local functions and class methods (`ClassName.methodName` + immutable instance bindings like `const api = new ApiClient()`, `this.http = new HttpClient()`, `self.client = ApiClient()`), parameter names/positions (and TS/JS destructured keys), direct single-file sink/taint matches keyed by parameter, and outgoing intra-repo calls `(callee_ref, arg_bindings)` where an argument directly carries a caller parameter (member access, destructured fields, or simple local forwarding). Directly forwarded URLs preserve an immediately preceding rejecting literal hostname guard on that call edge only.
2. From each resolved MCP tool or resource handler, traverse outgoing helper calls up to **depth 4** with an active visited-function cycle set and a **64-edge per-surface** expansion cap.
3. When a chain maps MCP entry parameter `P` to helper parameter `Q` with an Opengrep taint match (or reaches a `CONTRACT-*` sink in a called helper), attribute the sink to the MCP surface with `location` at the helper sink call site and ordered `call_chain` evidence (`entry(P) -> file:helper(Q) -> sink`).
4. Calls exceeding depth 4, hitting the 64-edge cap, targeting unresolved/dynamic imported callees, or reaching shallow sink-free imported helpers with no outgoing edges record deduplicated `(surface, callee_module)` entries in `analysis_limits.cross_file_helper_calls` (informational; triggers pass-2 escalation under `telltale-sweep --interfile=auto`).

---

## 4. Opengrep Boundary (`internal/opengrep`)

* **Default invocation (intrafile):**
  `opengrep scan --config <temp-rules-dir> --json --quiet --disable-nosem --max-target-bytes <per-file cap> --timeout 15 --taint-intrafile -j <jobs> --project-root <scan-dir> <scan-dir>`
* **Prefilter, probes, sharding & preflight:** Byte-level rule/clause pruning, `paths.include` routing, coverage probes, interfile sink-existence probes, intrafile LPT rule sharding, lightweight preflight staging, and `--taint-intrafile` / `source_in_call` attribution are specified in [opengrep-prefilter.md](opengrep-prefilter.md).
* **Optional global concurrency limiter:** `SinkAnalyzer.Semaphore` reserves each Opengrep invocation's effective `-j` thread weight before spawning the subprocess and releases it on normal exit, error, or cancellation; queued acquisitions honor parent/per-repo deadlines. `telltale-sweep` injects one shared limiter sized to `runtime.NumCPU()` across all workers and both pipelines; standalone `telltale audit` and tests leave it `nil` (unconstrained).
* **Opt-in `--interfile` mode:**
  * Passes `--enable-interfile --interfile-dedup-by=source-sink -j 1 --max-memory 2048 --interfile-timeout 30` (note `--max-memory` is an engine hint and may not cover preprocessing). Go kills the process group after **2 minutes** (interfile) or **10 minutes** (intrafile), respecting earlier parent deadlines.
  * Preflight validates `--enable-interfile` on an embedded two-file micro-fixture; failure exits `2`. Standalone interfile timeouts and OOM errors exit `2` with no fallback. (`telltale-sweep --interfile=auto` reuses the immutable pass-1 `*ingest.Snapshot` via `audit.Pipeline.ScanSnapshot` and falls back to pass 1 on pass-2 timeout/error.)
  * Deduplicates identical `(surface, rule_id, sink_span, tainted_param)` hits found by both Opengrep interfile and Go call-chain propagation, keeping Go call-chain evidence on shared hits and emitting repository-relative `opengrep` `call_chain` evidence on engine-only hits.
* **Exit codes, diagnostics & bounds:**
  * Accepts Opengrep exit `0` and partial-failure exit `3`; any other exit code causes `telltale` exit `2`.
  * Real `errors[]`, nonempty `skipped_rules`, and attribution gaps (`unresolved_taint_parameter`, `unresolved_sink_span` under `engine: "opengrep"`) populate `parse_errors`; snapshot files absent from `paths.scanned` populate `files_skipped` (`engine_skipped`).
  * `level: "warn"` `SemgrepWarning` records become deduplicated, path-free informational `analysis_limits.engine_warnings` (reconstructed depth/graph details or fixed generic detail; no raw source or host/snapshot paths; never affects `coverage_complete` or `--strict`).
  * Caps: 64 MiB stdout (exceeding exits `2`), bounded stderr ring buffer, `1<<20` records per decoded JSON array, trace depth 32 / 64 nodes per match.
* **Canonical sink rule IDs:**
  * Structural/contract sinks: `fs-write`, `fs-delete`, `fs-overwrite`, `exec`, `network`, `network-mutating`, `db-mutating`.
  * Taint sinks: `fs-read`, `fs-write-taint`, `fs-delete-taint`, `fs-weak-guard` (carries closed-enum `GuardReason`), `cmd-exec`, `cmd-eval`, `cmd-arg-exec` (carries optional `BinaryHint`), `ssrf-url`, `ssrf-redirect-bypass`, `sql-query`, `env-dynamic-lookup`, `env-exposure`, `oauth-open-redirect`, `oauth-token-passthrough`.
  * Prefix normalization strips `rules.python.`, `rules.typescript.`, and `rules.`; split-file aliases (`ssrf-url-sinks-*`, `ssrf-redirect-bypass-clients`, `fs-*-sinks-extra`, `cmd-exec-sinks-extra`, `cmd-arg-sinks-extra`, `code-eval-bridge`) and weak-guard subrule IDs normalize to canonical IDs; `telltale-coverage-probe-*` matches are ignored; any other unexpected check ID fails fatally (exit `2`).

### Known Upstream Parsing Limits & Incomplete Coverage

Opengrep parser diagnostics remain coverage gaps in every report surface. An upstream `PartialParsing` diagnostic is recorded in `coverage.parse_errors` with `engine: "opengrep"`, the repo-relative file path, and `reason: "PartialParsing"`. It sets `summary.coverage_complete: false`, causes `--strict` exit `3`, and produces a `telltale-sweep` row with `coverage_complete: false`, a nonzero `parse_errors` count, and `partial` status. Documented upstream limitations are never downgraded to informational `analysis_limits.engine_warnings` and still count as incomplete coverage.

**Confirmed upstream limitations:**

* **Python 3.12 PEP 695 type parameters** (11 `PartialParsing` diagnostics observed for `digline__digline`). Minimal synthetic examples:

  ```python
  def identity[T](value: T) -> T:
      return value

  def translated[**P, R](func, /, *args, **kwargs):
      return func
  ```

  Upstream Opengrep `2.0.x`–`2.1.x` lacked full PEP 695 type-parameter support and emitted `PartialParsing` for these forms; Opengrep `2.2.0` added support. On affected engine versions the diagnostic remains incomplete coverage even though its cause is a known upstream limitation.

**Unexplained diagnostics (not a confirmed upstream limitation):**

* The 20 `PartialParsing` diagnostics observed for `10xGraph__10xGraph` (`tenxgraph/core/graph/compiled_graph.py`) have no confirmed upstream cause. They are kept separate from the confirmed PEP 695 limitation and remain incomplete coverage. **Open follow-up:** capture the pinned Opengrep version and raw diagnostic, reduce `compiled_graph.py` to a minimal synthetic reproducer, and re-run it with Opengrep `2.2.0`; explain the cause or record a tracked upstream report before classifying the diagnostics as an engine limitation.

---

## 5. Static Rule Precision & Sanitizer Contracts (`internal/rules` & embedded YAML)

* **`POISON-*` & `CONTRACT-*`:**
  * `POISON-INVISIBLE-UNICODE` exempts valid emoji variation selectors (`U+FE0F`) and joiners (`U+200D`) across all fields; in multiline descriptions, exempts 1–2 `U+200B` ZWSPs between Han characters or adjacent to punctuation/symbols, whitespace-flanked `U+000B`/`U+000C`, and visible-NUL contexts unless higher-risk signals appear in the same field (a directive match disables all three; bidi/tag chars disable ZWSP and visible-NUL; variation-selector steganography disables ZWSP). Directive rules (`POISON-PROMPT-OVERRIDE`, `POISON-HIDDEN-EXFIL`, `POISON-CROSS-TOOL-MISLEAD`) skip matches preceded within 64 bytes by `not`/`never`/`don't`/`avoid`.
  * `CONTRACT-*` fires only when explicit literal annotations (`readOnlyHint=true`, `destructiveHint=false`, `openWorldHint=false`) conflict with reachable handler/helper sinks (including `network_mutating`/`db_mutating`). Missing annotations stay `null`. Closed-proof AST provenance flags (`ContractReadOnlySafe`, `ContractNonDestructive`, `ContractIdempotentInit`, `ContractUnreachableNetwork`) suppress proven-safe operations.
* **`FS-PATH-TRAVERSAL*` & `FS-WEAK-PATH-GUARD`:**
  * **Sinks:** Python `open`, `io.open`, `os.open`, `Path.read_*`/`write_*`/`unlink`/`rmdir`, `shutil.rmtree`/`move`/`copy*`, `os.remove`/`unlink`/`rmdir`/`rename`/`replace`, `aiofiles.open`, `tarfile`/`zipfile` extract; TS/JS `fs`/`node:fs`/`fs/promises`/`fs-extra` read/write/append/copy/rename/unlink/rm/rmdir/streams.
  * **Component-aware confinement:** Python recognizes `Path.resolve()` + `is_relative_to(root)` or `os.path.commonpath` with unshadowed module/imported roots (excluding unsafe literals like `"/"`/`".."`), resolved roots, parameter-name reuse post-resolve, early-exit guards, chained `.resolve().relative_to(root)` assignments/returns, confinement propagation through `git.Repo(confined).git_dir`, and fixed literal filename joins onto confined bases (parameter/dynamic roots, post-resolve reassignments, conditional exits, rejecting `else:` branches, and attacker-controlled subpaths stay tainted). Node recognizes `path.resolve()` + non-escaping `path.relative(root, resolved)` or `resolved === root || resolved.startsWith(root + path.sep)` plus symlink-safe `fs.realpath*`.
  * **`FS-WEAK-PATH-GUARD` (`medium`, CWE-22/CWE-59):** Flags broken guards via closed-enum `GuardReason`: `lexical_only_no_realpath` (Node `path.resolve` + sep without `fs.realpath*`, CVE-2025-53109; Python `abspath`/`normpath` without `realpath`/`Path.resolve`), `prefix_collision_no_sep` (`startsWith(root)`/`startswith(root)` without trailing separator, CVE-2025-53110), `uncanonicalized_join`, and `naive_dotdot_strip`. When `FS-PATH-TRAVERSAL*` already fires on the same `(surface, param)`, attaches `weak_guard=<reason>` evidence instead of emitting a duplicate finding; symlink-safe `fs.realpath*` / `Path.resolve()` silences both rules.
  * **Filename allowlists & `file-type`:** Recognizes strict negated character classes with safe literal replacements in Python `re.sub`/compiled `.sub` and global TS/JS `.replace` (dot-allowing classes must also strip edge dots, or in TS/JS be concatenated with at least one `[A-Za-z0-9_-]` literal in the same path segment). TS/JS `FS-*` sanitizes magic-byte `.ext` reads from unshadowed `file-type` (`fileTypeFromBuffer`/`fileTypeFromFile`; `.mime` and non-`file-type` imports remain tainted). Blocklists and separator-permitting patterns stay tainted.
  * **Ephemeral temp-dir cleanup:** TS/JS `FS-*` rules sanitize `path.dirname(resolvedPath)` / `dirname(resolvedPath)` only when `resolvedPath` is tied to an optional caller path with a guarded `mkdtemp`/`mkdtempSync` fallback branch (`requestedFilePath === undefined` or equivalent branch guard); direct `fs.rm(path.dirname(userPath))`, unrelated guards, and unguarded fallbacks stay tainted.
* **Parameterized `SELECT` lookup sanitizer:** Python and TS/JS `FS-*`, `CMD-*`, and `SSRF-*` rules apply an `exact: true` sanitizer to bind-parameter args of supported DB calls with constant `SELECT` / `WITH … SELECT` queries to prevent interfile over-tainting of returned rows; direct uses of the key remain tainted and `SQL-INJECTION` evaluates independently.
* **Scalar non-string parameter filtering:** Suppresses taint findings and hypotheses for `FS-*`, `CMD-*`, `SQL-INJECTION`, and `ENV-DYNAMIC-LOOKUP` when the parameter has a strictly scalar non-string declared type (`int`, `float`, `bool`, `builtins.*`, `Annotated[...]`, TS/JS/Zod/JSON-Schema `number`, `integer`, `boolean`, `bigint`, `z.coerce.*`, or nullable/scalar-only unions up to depth 8). Type strings `> 8 KiB` (`maxScalarTypeBytes`) fail closed. Mixed unions (`int | str`), `Any`/`unknown`, missing/custom types, `TypeUncertain` schemas, `SSRF-*`, `ENV-VARIABLE-EXPOSURE`, `inferred_sinks`, and `CONTRACT-*` remain unaffected.
* **`CMD-INJECTION`, `CMD-CODE-EVAL` & `CMD-ARG-INJECTION`:**
  * `CMD-INJECTION`: Python `subprocess.*(..., shell=True)`, `os.system`, `os.popen`, `asyncio.create_subprocess_shell`, explicit `sh`/`bash` `-c`; TS/JS `child_process.exec`/`execSync`, `spawn*`/`execFile` with `{ shell: true }`, `execa` shell mode, `shelljs.exec`, explicit `sh`/`bash` `-c`. Sanitizers: properly quoted `shlex.quote`, strict literal allowlist, integer/UUID coercion.
  * `CMD-CODE-EVAL`: Python `eval`/`exec`/`compile`; TS/JS `eval`, `Function`, `vm.runIn*` / `vm.Script(...).runIn*` (compile-only `new [vm.]Script(...)` construction without a `runIn*` call stays clean).
  * `CMD-ARG-INJECTION` (`high`, CWE-88): Non-shell argv-array calls and wrappers (`GitPython`, `simple-git`, Playwright/Puppeteer `launch({ args })`) invoking curated high-risk binaries (`git`, `curl`, `wget`, `tar`, `ssh`/`scp`/`sftp`, `rsync`, `find`, `rg`/`grep`, `chrome`/`chromium*`) when taint reaches a standalone/leading-tainted arg or dangerous flag value. Safe fixed-prefix flags (`--author=${x}`) and non-curated binaries stay clean. Sanitizers: positional `--` before tainted arg (excluded for `find` and browser launch args), leading-`-` rejection, literal allowlist, or numeric/UUID coercion. Preserves `BinaryHint` for dynamic verification.
* **`SSRF-UNRESTRICTED-URL` & `SSRF-REDIRECT-BYPASS`:**
  * **Sinks:** Outbound HTTP and browser clients (`requests`, `httpx`, `urllib`, `aiohttp`, `urllib3`, `http.client`, `pycurl`, `curl_cffi`, `fetch`, `fetch(new Request(url))`, `axios`/`axios.create()`, `got`/`got.extend()`, `undici`, `http`/`https`, `http2.connect`, `node-fetch`, `ky`, `superagent`, `ofetch`, Python `self.session`/`self.client` fields, Playwright/Puppeteer `page.goto`) where taint controls the **full URL or hostname**.
  * **Benign exclusions:** Hardcoded scheme+host base URLs where taint enters only path/query (including f-strings/template literals with a constant authority ending in `/`/`?`/`#`, and single-slash non-dot relative paths on `httpx`/`aiohttp`/`axios`/`ofetch` clients configured with a proven literal/env/zero-arg-helper base URL). TypeScript/JavaScript also excludes `pathname`/`search` extracted from a fixed-base `new URL(input, fixedBase)` (destructured, property access, or reassembled with a fixed base); `href`/`host`/`hostname`/`origin`/`protocol` and attacker-controlled bases stay tainted. Shadowed/reassigned bases, spreads, per-call overrides, `//...`, and incomplete authorities stay tainted.
  * **Sanitizers & redirects:** Literal hostname allowlists stay fully clean. IP/DNS-validated arbitrary-URL fetchers require complete private/loopback/link-local/reserved/unspecified IP blocking (`ip.is_global` / full `net.BlockList`; bare `is_private`-only is insufficient) **and** redirect protection (`allow_redirects=False`, `redirect: "manual"|"error"`, `maxRedirects: 0`, `followRedirect: false`, `.redirects(0)`, or safe-by-default `httpx`/`undici`). IP-guarded fetchers leaving automatic redirects enabled emit `SSRF-REDIRECT-BYPASS` (`high`, deduplicated against `SSRF-UNRESTRICTED-URL`).
* **`SQL-INJECTION`:** `.execute`, `.executemany`, `.executescript`, `.query`, `.raw`, `sql.unsafe` receiving an interpolated/concatenated string with a recognized SQL prefix. Parameterized queries and safe tagged templates are excluded.
* **`ENV-DYNAMIC-LOOKUP` & `ENV-VARIABLE-EXPOSURE`:**
  * `ENV-DYNAMIC-LOOKUP` (`high`, CWE-200): Tainted keys in `os.environ.get`/`os.getenv`/`os.environ[...]`, `process.env[...]`, or `Reflect.get(process.env, ...)`. Unmutated literal collection allowlists and static-key dicts sanitize (`exact: true`); string-containment checks (`key in "A,B"`), mutated allowlists, and `dict.get(key, default)` defaults stay tainted; arbitrary `$OBJ.env[...]` objects do not fire.
  * `ENV-VARIABLE-EXPOSURE` (`high`, CWE-200): Wholesale `os.environ`/`process.env` copies, spreads, or serializations flowing into MCP handler returns, logs, files, or outbound requests. Single-key reads, allowlists, static-key projections, and child-process `env=` inheritance stay clean; name-based `redact`/`mask` helpers and rest-spreads stay tainted.
* **`TRANSPORT-*` & static OAuth/WIF:** Transport, CORS, and static OAuth contracts live in [transport-and-oauth.md](transport-and-oauth.md). Static WIF (`AUTH-WIF-SPIFFE-INVALID`, `TRANSPORT-WIF-STATIC-SECRET`) uses `internal/wif.ValidateSPIFFEURI` scoped to OAuth/WIF/SPIFFE/OIDC/MCP context with placeholder/env/test exclusions and literal secret redaction.
* **Shared offline analyzers (`pkg/*`):** `internal/rules/pkg_adapter.go` adapts deterministic `pkg/linttypes.Finding` output from `pkg/schemalint`, `pkg/skillaudit`, and `pkg/appaudit` (deduplicating static `SCHEMA-HYGIENE-VIOLATION` Unicode hits against `POISON-INVISIBLE-UNICODE`).