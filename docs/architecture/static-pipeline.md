# Static Analysis Pipeline — Architecture & Contracts

This document specifies the static stages of `telltale` (Stages 1–4 of [ARCHITECTURE.md](../ARCHITECTURE.md)): repository ingestion, Tree-sitter extraction, Opengrep sink/taint analysis, Go-side bounded call-chain propagation, and deterministic static rule evaluation.

> The pipeline includes the v3 Stage 1 contracts, the v4 extraction, coverage, warning classification, and sanitizer updates ([v4 release-gate evidence](test-matrix.md#v4-release-gate)), v5 test/script filtering, indicator deduplication, scalar taint filtering, and Python `list_tools()` variable resolution ([v5 release-gate evidence](test-matrix.md#v5-release-gate)), v6 cross-file official-SDK indirection, schema fallback, static routers, bounded loop unrolling, and zero-surface partial-repo `unattributed_leads` ([cross-file-discovery.md](cross-file-discovery.md), [v6 release-gate evidence](test-matrix.md#v6-release-gate)), and **v7** rule-net upgrades ([PLAN_V7.md](../PLAN_V7.md), [transport-and-oauth.md](transport-and-oauth.md), [v7 release-gate evidence](test-matrix.md#v7-release-gate)).

---

## 1. Repository Snapshot Boundary (`internal/ingest`)

* **Candidate extensions (filtered by `--lang`):**
  * `python`: `.py`
  * `typescript`: `.ts`, `.tsx`, `.mts`, `.cts` (excluding `.d.ts`, `.d.mts`, `.d.cts`)
  * `javascript`: `.js`, `.jsx`, `.mjs`, `.cjs`
  * Non-candidate files (`.d.*ts`, `.json`, `.md`, binaries) are ignored without appearing in `files_skipped`. Arbitrary JS filenames such as `*.min.js` are **not** excluded by name heuristic so targets cannot evade scanning.
* **Always-excluded directories, test files & ignore files (never walked/copied, never in `files_skipped`):**
  * Directories: `.git`, `node_modules`, `.venv`, `venv`, `__pycache__`, `.tox`, `.pytest_cache`. Test directories `tests`, `test`, `__tests__` at any depth.
  * Regular test source files: `test_*.py`, `*_test.py`, and `*.test.<ext>` / `*.spec.<ext>` for supported JS/TS extensions (exact basename patterns so production files such as `latest.ts`, `contest.py`, or `attest.py` are preserved).
  * `scripts/` stays in the snapshot so entrypoints there remain auditable (see §2.4 for coverage-diagnostic filtering).
  * Target ignore files: `.gitignore`, `.semgrepignore`.
  * `telltale` never reads or honors repository `package.json`, `.gitignore`, or `.semgrepignore`.
* **Deferred compiled build directories (`dist`, `build`, `out`):**
  * When `--include-build` is false, a regular subdirectory named `dist`, `build`, or `out` is deferred per parent subtree.
  * If at least one candidate source file was copied from that parent subtree outside `{dist, build, out}`, deferred build directories are dropped silently (without affecting `coverage_complete`).
  * If zero non-build candidate source files exist in that parent subtree (e.g., compiled-only JS repos), deferred build directories are walked under the same `os.Root`, non-following `Lstat`, and traversal budget rules.
  * When `--include-build` is true, `dist`, `build`, and `out` are walked eagerly.
  * Symlinks or non-regular entries named `dist`, `build`, or `out` are classified immediately and recorded in `files_skipped` (`symlink` / `non_regular`).
* **Budgets & safety:**
  * Ingest budgets: ≤ 10,000 candidate files, ≤ 1 MiB per file, ≤ 64 MiB total. Symlinks, FIFOs, sockets, and devices are never opened and are recorded in `files_skipped`.
  * Traversal budget: ≤ 1,000,000 directory entries, ≤ 256 levels below repository root, and 2-minute wall-clock deadline. Exceeding any traversal limit discards the partial snapshot and exits `2`.
  * Snapshot directory is a fresh `0700` temp dir containing only copied candidate source files at repo-relative paths plus one empty `.semgrepignore` at its root (neutralizing Opengrep's built-in defaults).
  * Tree-sitter and Opengrep both read exclusively from this snapshot, eliminating file-set divergence and TOCTOU. Snapshot paths are mapped back to repo-relative POSIX paths in all output; snapshot is removed on exit.

### Bounded `tsconfig.json` Alias Ingestion *(Stage 1)*
* During traversal, regular files named `tsconfig.json` (not symlinks/non-regular) within the repository may be read via `os.Root` strictly as bounded data (≤ 256 KiB per file, ≤ 64 `tsconfig.json` files per repo; `tsconfig.json` is never copied into the Opengrep scan target set and never counted in `files_scanned`).
* A pure-Go bounded JSONC preprocessor strips `//` / `/* ... */` comments and trailing commas before `encoding/json` decoding.
* Only `compilerOptions.baseUrl` (string) and `compilerOptions.paths` (a declaration-ordered mapping, capped at 256 patterns / 8 targets each) are retained.
* `extends`, `plugins`, `references`, and any path resolving outside the snapshot root (`..` traversal or absolute host paths) are ignored/rejected. Malformed or over-cap `tsconfig.json` files are ignored cleanly without failing the scan (falling back to `unresolved_handler` for unmapped aliases).

---

## 2. Static Extraction Boundary (`internal/extract`)

* **Parser & safety invariants (Python, TypeScript/TSX, JavaScript/JSX):**
  * Each snapshot file is parsed once via `go-tree-sitter` with UTF-8 validation, NUL-byte rejection, 5-second per-file parse timeout, 16 MiB read budget, per-file expansion budget, 2-minute language-partition deadline, and CST depth cap of 512 (`depth_exceeded`). Any syntax error (`HasError()`) records a `parse_errors` entry and publishes no partial facts for that file.
  * CST traversal never executes target code.

### 2.1 Tool Extraction
* **Python:** `FastMCP` / `MCPServer` (`@server.tool(...)`, `server.add_tool(...)`, `server.tool(...)`, subclasses, and *(Stage 1)* bound/class methods such as `self.tool(...)` and `server.add_tool(self.method)`) and low-level `Server` (`@server.list_tools()` / `@server.call_tool()`). v4 resolves class instance server fields such as `self._mcp`, typed server parameters, and same-file server factory returns. `@server.list_tools()` resolves local and same-repo imported `mcp.types.Tool(...)` variables (including bounded re-exports up to depth 4, respecting mutation invalidation and expansion budgets). Literal `@server.call_tool()` dispatch branches that the extractor recognizes provide handler locations. Unresolved listing expressions record only a `dynamic_listing` gap. A recognized descriptor without a matching branch retains its inventory entry and records `unresolved_dispatch`. The extractor resolves string literals, docstrings, `typing.Annotated` / `pydantic.Field(description=...)`, and `ToolAnnotations`.
* **TypeScript & JavaScript:**
  * `@modelcontextprotocol/sdk` `McpServer.registerTool(...)`, overloaded `McpServer.tool(...)`, low-level `Server.setRequestHandler(ListToolsRequestSchema / CallToolRequestSchema, ...)`, and community `fastmcp` `server.addTool(...)`.
  * *(Stage 1)* **Same-file constant & local variable resolution:** resolves immutable same-file `const` / module-level declarations (up to depth 4, cycle-checked) for:
    * Low-level `ListToolsRequestSchema` tool arrays (`const TOOLS = [...]`, `return { tools }`, exported/local array variables).
    * Standalone Zod schema variables (`const INPUT = z.object({...})`).
    * Standalone literal description/title constants (`const DESC = "..."`). Object writes, including `Object.assign`, invalidate metadata resolved through the mutated constant or its aliases.
  * *(Stage 1)* **Zod composition:** resolves object spreads (`{ ...baseFields, ...extra }`), `.extend({...})`, and `.merge(otherSchema)` referencing resolved same-file Zod objects (bounded depth 4). Unresolvable/imported spreads still record `unresolved_input_schema`.
  * *(Stage 1)* **Bound & class methods:** resolves `this.server.tool(...)`, `this.handler.bind(this)`, and class-field handler assignments.
  * *(v4)* **Underlying low-level server, bound registration aliases & factories:** resolves `McpServer.server` to a low-level server binding, `<serverExpr>.<method>.bind(...)` registration aliases (e.g., `const setHandler = server.server.setRequestHandler.bind(server.server)`), and same-file factory functions returning `McpServer`/`Server`/`FastMCP`.
  * *(v6)* **Cross-file indirection, schema fallback, static routers & bounded loops (TS/JS + Python):** resolves imported schemas / `.shape` / `zodToJsonSchema`, falls back to handler AST params while preserving `unresolved_input_schema`, propagates servers across exported singletons, factories, typed/untyped helpers, `{ server }` options objects, and constructors (depth ≤ 4), resolves imported `const`/`Enum` names, supports imported/spread tool arrays, `Record`/`Map`/`dict` handler maps, delegated `CallTool` routers (depth ≤ 4), and unrolls static-array registration loops (≤ 128 items). See [cross-file-discovery.md](cross-file-discovery.md).

### 2.2 MCP Resource Extraction *(Stage 1)*
* **Python:** `@server.resource("scheme://{param}")`, `server.add_resource(...)`, low-level `@server.list_resources()` / `@server.read_resource()` (with literal URI/prefix dispatch branches).
* **TypeScript & JavaScript:** `McpServer.registerResource(...)`, `McpServer.resource(name, uriOrTemplate, ...)`, `new ResourceTemplate("scheme://{param}", ...)`, community `fastmcp` `addResource(...)` / `addResourceTemplate(...)`, and low-level `ListResourcesRequestSchema` / `ListResourceTemplatesRequestSchema` / `ReadResourceRequestSchema`.
* FastMCP resource descriptors can be inline objects or bounded, immutable same-file constants with inline load callbacks. An empty URI records `unresolved_resource` and retains a renderable resource ID.
* **Untrusted inputs:** URI-template variables (`{path}`, `{+path}`, `{id}`) and the `uri` argument passed to `read_resource` / `ReadResourceRequestSchema` handlers are extracted as tainted resource parameters. The extractor tracks known scalar types for matching Python URI-template handler parameters internally.

### 2.3 HTTP/SSE Transport Extraction *(Stage 1 + v7, Static-Only)*
* Extracts transport declarations and server binding context as `TransportFact` entries (without running target code):
  * **Python:** `FastMCP.run(transport="sse" | "streamable-http", host=..., port=...)`, `FastMCP(host=..., port=...)`, `SseServerTransport`, `StreamableHTTPSessionManager`, `uvicorn.run(..., host=...)`, FastAPI / Starlette `CORSMiddleware(allow_origins=...)`, auth middleware/dependencies (`Depends`, `Bearer`, `Authorization`, `APIKeyHeader`, custom auth middleware), and `TrustedHostMiddleware` / `Origin` header checks.
  * **TypeScript & JavaScript:** `StreamableHTTPServerTransport`, `SSEServerTransport`, Express / Fastify / Hono / `http.createServer` `.listen(port, host)`, `cors({ origin: "*" })` or `Access-Control-Allow-Origin: *`, enforcing authentication middleware, and `Host`/`Origin` validation (`enableDnsRebindingProtection`, `allowedHosts`, `allowedOrigins`, or explicit `req.headers.origin`/`host` checks).
* Express and Node HTTP(S) TCP listeners with an omitted host use the wildcard bind, recorded as `::`. Explicit dynamic hosts remain unresolved. Framework defaults for other listeners are preserved.
* A custom authentication header guard must reject the request before it delegates downstream. Express middleware applies to subsequent routes at the mounted literal path and its subpaths on segment boundaries.
* *(v7)* Cross-file CST-free app/router/middleware/listener linking (depth ≤ 4), env-fallback literal host resolution (`process.env.HOST || "..."`, `os.getenv("HOST", "...")`), expanded CORS/credentials detection, and static OAuth metadata/redirect/token-passthrough analysis are specified in [transport-and-oauth.md](transport-and-oauth.md).

### 2.4 Zero-Surface Coverage Blind-Spot Detection *(v4 + v5)*
* Files importing an official MCP SDK or `fastmcp` record `unresolved_server_receiver` if they call `.add_tool(...)`, `.registerTool(...)`, or `.addTool(...)` on an unrecognized receiver.
* Extractors record per-file indicators for MCP SDK imports (`mcp_sdk_no_tools_extracted`), TS/JS external MCP wrapper imports such as `@cyanheads/mcp-ts-core` (`unsupported_mcp_framework`, carrying the normalized external package name internally), and files containing both `"tools/list"` and `"tools/call"` literals (`manual_jsonrpc_mcp_dispatch`).
* Before zero-surface promotion, the shared audit pipeline filters paths containing a `scripts/` directory segment out of `unresolved_registrations` and `MCPIndicators` so utility/lint scripts do not pollute coverage, while preserving any extracted tools, resources, transports, and findings from `scripts/`.
* When a repository has no tools, resources, or existing registration gaps, the shared audit pipeline emits `transport_without_surfaces` at the first detected transport. If there are no transports, it promotes MCP indicators to `unresolved_registrations`:
  * `unsupported_mcp_framework` is deduplicated to **one representative entry per distinct framework package** (earliest sorted `path`, `line`).
  * `mcp_sdk_no_tools_extracted` is deduplicated to **one representative entry per repository** (earliest sorted `path`, `line`).
  * `manual_jsonrpc_mcp_dispatch` is deduplicated by `(path, reason)` keeping the earliest line.
* Either type of gap sets `coverage_complete` to `false`. Empty or non-MCP repositories retain complete coverage when there are no coverage gaps.
* *(v6 + v7)* **Zero-surface partial-repo `unattributed_leads`:** When `tools_discovered == 0 && resources_discovered == 0 && !coverage_complete`, `internal/audit/leads.go` retains non-gating leads from Opengrep's 9 high-severity taint rules (including `cmd-arg-exec` and `ssrf-redirect-bypass`) outside `scripts/` (enriched with CST callees, deduplicated, deterministically capped at 256). See [cross-file-discovery.md §5](cross-file-discovery.md#5-zero-surface-partial-repo-unattributed_leads-pipeline).

---

## 3. Handler Imports, Aliases & Bounded Call-Chain Propagation

### 3.1 Direct Handler Import Resolution (v2 + *(Stage 1)* Aliases)
* Operates strictly over `Snapshot.Files` (never opens host files outside the snapshot).
* **TS/JS:** relative ESM imports (named, aliased, default, namespace `tools.fn`) and relative CJS `require(...)` with deterministic probe order: exact match → TS ESM extension remapping (`.js`→`.ts`/`.tsx`/`.js`/`.jsx`, `.mjs`→`.mts`/`.mjs`, `.cjs`→`.cts`/`.cjs`) → extensionless probe → `/index.*` probe. Follows static barrel re-exports up to depth **4** with cycle detection.
* *(Stage 1)* **TS/JS `tsconfig.json` alias resolution:** when an import specifier is non-relative and matches a bounded `compilerOptions.paths` pattern (or `baseUrl`) from the nearest enclosing `tsconfig.json`, selects an exact key first, then the wildcard with the longest prefix, breaking ties in declaration order. It tries targets in their declared fallback order and applies the same snapshot-relative probe order. Rejects any mapping escaping the snapshot root.
* **Python:** static intra-repo imports (`from .tools import fn`, `from pkg.tools import fn`, `import pkg.tools as t`) mapped against `snapshotModules`, following bounded re-exports up to depth **4** with cycle detection.
* Unresolved bare packages, dynamic specifiers, cycles, exceeded depth, or missing targets record `unresolved_handler`.

### 3.2 Go-Side Bounded Call-Chain Propagation *(Stage 1)*
* **Motivation:** Real MCP servers routinely keep thin handlers in `server.py`/`index.ts` that delegate to helper modules (`core.ts`, `executor.js`, `hn.py`). Because Opengrep single-file taint already marks helper function parameters as taint sources, Opengrep already identifies `helper_param -> sink` inside helper files.
* **Algorithm (pure Go over per-file CST summaries, deterministic, bounded):**
  1. For every parsed module in the snapshot, build a compact function summary: exported/local functions (and *(v7)* exported/local class methods indexed by `ClassName.methodName` with immutable instance bindings such as `const api = new ApiClient()`, `this.http = new HttpClient()`, `self.client = ApiClient()`), parameter names/positions (and destructured object keys in TS/JS), direct single-file sink/taint matches keyed by parameter name, and outgoing intra-file / intra-repo calls `(callee_ref, arg_bindings)` where an argument directly carries one of the caller's parameters (including member access `args.path`, destructured fields, or simple local variable forwarding within the function).
     A directly forwarded Python, TypeScript, or JavaScript URL retains an immediately preceding rejecting literal hostname guard on that call edge. Another call to the same helper is evaluated on its own path.
  2. Starting from each resolved MCP tool or resource handler, traverse outgoing helper calls up to **max depth 4** with an active visited-function cycle set and a bounded per-tool expansion cap (max 64 edges per tool).
  3. Whenever a call chain maps an MCP entry parameter `P` to a helper parameter `Q` that has an Opengrep taint match to a dangerous sink (or whenever a `CONTRACT-*` sink is reached in a directly called helper), attribute the sink to the MCP tool/resource, preserving:
     * Finding `location` at the actual sink call site in the helper file.
     * `tool_id` / `resource_id` of the MCP entry point.
     * Ordered `call_chain` evidence (`entry(P) -> file:helper(Q) -> sink`) so reviewers can verify the full trace immediately.
  4. Outgoing intra-repo helper calls beyond depth 4 or through dynamic/unresolvable dispatch continue to be recorded in `analysis_limits.cross_file_helper_calls` (informational; does not affect `coverage_complete`).

---

## 4. Opengrep Boundary (`internal/opengrep`)

* **Default invocation (single-file):**
  `opengrep scan --config <temp-rules-dir> --json --quiet --disable-nosem --max-target-bytes <per-file cap> --timeout 15 -j <jobs> --project-root <scan-dir> <scan-dir>`
* Intrafile scans use up to four CPUs. Sweep divides the CPU count by the configured worker count and clamps the result to 1–4 jobs per worker. Interfile scans use `-j 1 --max-memory 2048 --interfile-timeout 30`. The memory setting is an engine hint and may not cover preprocessing. Go kills the process group after two minutes for interfile scans or ten minutes for intrafile scans. Earlier parent deadlines take precedence. Standalone interfile timeout and memory errors stop publication with exit code 2.
* **Opt-in `--interfile` mode *(Stage 1)*:**
  * All 14 embedded Python and TS/JS taint rules (`fs-read`, `cmd-exec`, `cmd-eval`, `fs-write-taint`, `fs-delete-taint`, `ssrf-url`, `sql-query`) set `taint_interfile: true`. Passing `--interfile` enables these rules across files with `--enable-interfile --interfile-dedup-by=source-sink`. This preserves distinct entry-point and helper-local sources for the same sink.
  * Preflight validates `--enable-interfile` using a dedicated embedded two-file micro-fixture (`selftest_interfile_entry.*` → `selftest_interfile_helper.*`) when `--interfile` is enabled. If the installed Opengrep binary rejects the flag or fails the multi-file self-test, `telltale` exits `2` before analysis.
  * When `--interfile` is enabled, deduplication merges identical `(tool/resource, rule_id, sink_span, tainted_param)` hits produced by both Opengrep interfile and Go call-chain propagation and preserves the Go call chain for shared hits. An engine-only finding carries ordered repository-relative source, through, and sink positions as `call_chain` evidence with source `opengrep`.
  * *(v6)* In `telltale-sweep` default `--interfile=auto` mode, `audit.Pipeline.ScanSnapshot` reuses the immutable pass-1 `*ingest.Snapshot` when re-running Opengrep with `--enable-interfile` on targets where `cross_file_helper_calls > 0`, eliminating re-ingest TOCTOU and falling back to pass 1 on pass-2 timeout or error.
* **Preflight self-test (always runs):** `opengrep --version` must satisfy `>= 2.0.0, < 3.0.0`; embedded `.py`, `.ts`, and `.js` micro-fixtures must all appear in `paths.scanned` with expected matches and zero errors/skips.
* Telltale parses Opengrep's JSON for engine exit `0` and partial-failure exit `3`. Other engine exit codes cause telltale exit `2`. Real diagnostics in `errors[]` and nonempty `skipped_rules` populate `parse_errors`. Snapshot files absent from `paths.scanned` populate `files_skipped` with reason `engine_skipped`.
* v4 stores **informational engine warnings** in `analysis_limits.engine_warnings` when their level is `warn` and kind is `SemgrepWarning`. The parser reconstructs depth-limit details from a bounded depth and optional known rule ID, and graph-exclusion details from a bounded count and recognized language. Other warnings of this class use a fixed generic detail. The resulting records are deduplicated and contain no raw source, host paths, or snapshot paths. These records have no effect on `coverage_complete` or strict exit status.
* **Resource bounds:** stdout capped at 64 MiB (exceeding is exit `2`), stderr in bounded ring buffer, dataflow trace decoding capped at depth 32 and 64 nodes per match. Only source and through spans whose paths resolve to snapshot manifest entries are retained.
* **Normalized canonical sink rule IDs:**
  * **v2 (6 sinks):** `fs-write`, `fs-delete`, `fs-overwrite`, `exec`, `network`, `fs-read`
  * **v3 Stage 1 (6 new tainted sinks):** `cmd-exec`, `cmd-eval`, `fs-write-taint`, `fs-delete-taint`, `ssrf-url`, `sql-query`
  * **v7 (5 new tainted rule IDs):** `cmd-arg-exec` (CLI argument injection, carrying optional `BinaryHint`), `fs-weak-guard` (broken path sanitizers, carrying closed-enum `GuardReason`), `ssrf-redirect-bypass` (IP-guarded SSRF with redirects enabled), `oauth-open-redirect` (OAuth authorize/callback open redirect), `oauth-token-passthrough` (inbound `Authorization` forwarded upstream).
  * Directory prefixes (`rules.python.`, `rules.typescript.`) are stripped; any unexpected check ID fails fatally (exit `2`).

---

## 5. Static Rule Precision & Sanitizer Contracts (`internal/rules` & embedded YAML)

Every v3 rule enforces strict positive/negative precision to keep false positives near zero during large OSS sweeps:

* **`POISON-*` & `CONTRACT-*` (v2):** Unchanged. `CONTRACT-*` fires only when explicit literal annotations (`readOnlyHint=true`, `destructiveHint=false`, `openWorldHint=false`) conflict with reachable handler sinks (including bounded Stage 1 helper calls). Missing annotations remain `null`.
* **`FS-PATH-TRAVERSAL` (read), `FS-PATH-TRAVERSAL-WRITE`, `FS-PATH-TRAVERSAL-DELETE` & *(v7)* `FS-WEAK-PATH-GUARD`:**
  * **Sinks:** Python (`open`, `io.open`, `os.open`, `Path.read_*`/`write_*`/`unlink`/`rmdir`, `shutil.rmtree`/`move`/`copy*`, `os.remove`/`unlink`/`rmdir`/`rename`/`replace`, `aiofiles.open`, `tarfile`/`zipfile` extract); TS/JS (`fs`/`node:fs`/`fs/promises`/`fs-extra` read, write, append, copy, rename, unlink, rm, rmdir, createReadStream/createWriteStream).
  * For **component-aware confinement**, Python recognizes `Path.resolve()` plus `is_relative_to(root)` or a resolved candidate checked by `os.path.commonpath`. v4 recognizes unshadowed module-level or imported roots (excluding unsafe path literals such as `"/"` or `".."`), resolved roots, parameter-name reuse after resolution, multi-statement early-exit guards, and intervening statements or nested blocks after early-exit guards. Parameter roots, local dynamic roots, filesystem/traversal roots, unresolved or post-resolve reassigned candidates, conditional exits, and rejecting-guard `else:` branches remain outside the sanitizer. Node recognizes `path.resolve()` plus a non-escaping `path.relative(root, resolved)` check or `resolved === root || resolved.startsWith(root + path.sep)`—and *(v7)* additionally recognizes symlink-safe `fs.realpath` / `fs.realpathSync` / `fs.promises.realpath` confinement.
  * *(v7)* **`FS-WEAK-PATH-GUARD` (`medium`, CWE-22/CWE-59, static-only):** Flags explicit broken path guards via closed-enum `GuardReason`: `lexical_only_no_realpath` (Node `path.resolve` + separator check without `fs.realpath*` — CVE-2025-53109; Python `os.path.abspath`/`normpath` without `realpath`/`Path.resolve`), `prefix_collision_no_sep` (`startsWith(root)`/`startswith(root)` without trailing separator — CVE-2025-53110), `uncanonicalized_join` (`path.join`/`os.path.join` guarded without canonicalization), and `naive_dotdot_strip` (single-pass `replace("..", "")`). When high-severity `FS-PATH-TRAVERSAL*` already fires on the same `(surface, param)`, `weak_guard=<reason>` is attached as evidence on `FS-PATH-TRAVERSAL*` instead of emitting a duplicate `FS-WEAK-PATH-GUARD`; symlink-safe `fs.realpath*` / `Path.resolve()` confinement silences both rules.
  * v4 recognizes **filename allowlists** using strict negated character classes with safe literal replacements in Python `re.sub` or compiled regex `.sub`, and global TS/JS `.replace`. If the class permits dots, the recognized pattern also removes them from both edges. Blocklists and separator-permitting classes or replacements leave taint intact.
* For **parameterized `SELECT` lookups** (v4), Python and TS/JS `FS-*`, `CMD-*`, and `SSRF-*` rules focus an `exact: true` sanitizer on the bind-parameter arguments of supported DB calls with constant `SELECT` or `WITH … SELECT` queries. This limits lookup-key taint in returned rows under `--interfile`. Direct uses of the lookup key remain tainted, and `SQL-INJECTION` is evaluated independently.
* **Scalar non-string parameter filtering:** In `internal/rules`, taint findings and verification hypotheses for `FS-PATH-TRAVERSAL`, `FS-PATH-TRAVERSAL-WRITE`, `FS-PATH-TRAVERSAL-DELETE`, *(v7)* `FS-WEAK-PATH-GUARD`, `CMD-INJECTION`, `CMD-CODE-EVAL`, *(v7)* `CMD-ARG-INJECTION`, and `SQL-INJECTION` are suppressed when the tainted tool or typed Python resource parameter has a strictly scalar non-string declared type: Python `int`, `float`, `bool` (plus `builtins.*` and `Annotated[...]`), TS/JS/Zod/JSON-Schema `number`, `integer`, `boolean`, `bigint` (including `z.coerce.*`), or nullable and scalar-only unions bounded to depth 8 (`Optional[int]`, `int | None`, `Union[int, float]`, `number | undefined`). Mixed unions (`int | str`, `number | string`), `Any`/`unknown`, missing/custom types, Zod schemas with uncertain types after transforms, `SSRF-*`, `inferred_sinks`, and `CONTRACT-*` remain unaffected.
* **`CMD-INJECTION`, `CMD-CODE-EVAL` *(Stage 1)* & *(v7)* `CMD-ARG-INJECTION`:**
  * **`CMD-INJECTION` sinks:** Python `subprocess.*(..., shell=True)`, `os.system`, `os.popen`, `asyncio.create_subprocess_shell`, or explicit shell binary argv `["sh"|"bash"|"/bin/sh", "-c", tainted]`; TS/JS `child_process.exec`/`execSync`, `spawn`/`spawnSync`/`execFile` with `{ shell: true }`, `execa` shell mode (`execaCommand`, `{ shell: true }`), `shelljs.exec`, or explicit `["sh"|"bash", "-c", tainted]`.
  * **`CMD-CODE-EVAL` sinks:** Python `eval`, `exec`, `compile`; TS/JS `eval`, `new Function`, `Function`, `vm.runIn*` / `new vm.Script(...).runIn*`.
  * **`CMD-ARG-INJECTION` *(`high`, CWE-88)*:** Non-shell argv-array execution (`subprocess.*`, `asyncio.create_subprocess_exec`, `child_process.execFile`/`spawn*`, `execa`) invoking curated high-risk binaries (`git`, `curl`, `wget`, `tar`, `ssh`/`scp`/`sftp`, `rsync`, `find`, `rg`/`grep`, `chrome`/`chromium`/`google-chrome`) plus MCP wrappers (`GitPython` `repo.git.*`, `simple-git` `.raw()`, Playwright/Puppeteer `launch({ args })`) when taint reaches a standalone/leading-tainted arg or dangerous flag value (`-c`, `--config`, `--output`, `-o`, `--upload-pack`, `--exec`, `--checkpoint-action`, `-oProxyCommand`, `--rsh`, `--proxy-server`, `--load-extension`, `--user-data-dir`). Safe fixed-prefix flags (`--author=${x}`) and non-high-risk binaries do not fire. Sanitized by positional `--` before the tainted arg (excluded for `find` & browser launch args), explicit leading-`-` rejection (`startswith("-")`/`startsWith("-")`), literal allowlist membership, or scalar/numeric/UUID coercion. The taint rule focuses on individual argument operands in inline argv lists and direct wrapper or async subprocess arguments. Attribution keeps a curated executable basename or wrapper name in the internal verification hypothesis.
  * **Sanitizers (`CMD-INJECTION`):** Python `shlex.quote(arg)` (for shell string interpolation when properly quoted), strict allowlist equality/membership check (`if cmd not in ALLOWED: raise`), or integer/UUID type coercion.
* **`SSRF-UNRESTRICTED-URL` *(Stage 1)* & *(v7)* `SSRF-REDIRECT-BYPASS`:**
  * **Sinks:** Outbound HTTP and browser clients (`requests.*`, `httpx.*`, `urllib.request.urlopen`/`urlretrieve`, `aiohttp.ClientSession.*`, `fetch`, `axios`, `got`, `undici.request`/`fetch`, `http`/`https.request`/`get`, plus *(v7)* `node-fetch`, `ky`, `superagent`, `ofetch`, `axios.create()` instances, `fetch(new Request(url))`, `http2.connect`, `urllib3`, `http.client`, `pycurl`, `curl_cffi`, Python `self.session`/`self.client` class fields, and Playwright/Puppeteer `page.goto`) where the tainted parameter controls the **URL or hostname** (e.g., `fetch(url)`, `requests.get(f"https://{host}/...")`).
  * **Excluded (benign):** Hardcoded scheme+host base URLs where taint only enters a path/query parameter (`fetch("https://api.example.com/v1/items/" + encodeURIComponent(id))`) do not fire `SSRF-*`. This includes Python f-strings and TS/JS template literals beginning with a proven constant base whose authority already ends in a path/query/fragment delimiter; shadowed/reassigned bases and incomplete authorities remain tainted.
  * **Sanitizers & redirect precision:** Explicit literal hostname allowlists (`url.hostname in ALLOWED_HOSTS` / `ALLOWED.includes(parsed.hostname)`, or literal single-host equality) remain fully clean. For DNS/IP-validated arbitrary-URL fetchers, *(v7)* requires complete private/loopback/link-local/reserved/unspecified IP blocking (`ip.is_global` / full `net.BlockList` — rejecting bare `is_private`-only checks) **and** redirect protection (`allow_redirects=False`, `redirect: "manual"|"error"`, `maxRedirects: 0`, `followRedirect: false`, `.redirects(0)`, or safe-by-default `httpx` without `follow_redirects=True` / `undici` without `maxRedirections > 0`). IP-guarded fetchers leaving automatic HTTP redirects enabled emit `SSRF-REDIRECT-BYPASS` (`high`, CWE-918, deduplicated against `SSRF-UNRESTRICTED-URL`).
* **`SQL-INJECTION` *(Stage 1)*:**
  * **Sinks:** `.execute`, `.executemany`, `.executescript`, `.query`, `.raw`, `sql.unsafe` receiving a string with a recognized SQL statement prefix built via f-string, `%`, `.format()`, string `+`, or template literal `${...}` containing tainted input.
  * **Excluded (benign):** Parameterized queries (`cursor.execute("SELECT * FROM t WHERE id = ?", (id,))`, `pool.query("SELECT ... $1", [id])`, tagged template literals using safe ORM/driver builders) and hardcoded literal queries.
* **`TRANSPORT-*` *(Stage 1 + v7, Static-Only)*:**
  * Full transport, cross-file listener/middleware wiring, CORS+credentials matrix, and static OAuth contracts live in [transport-and-oauth.md](transport-and-oauth.md).
