# Telltale Open Review Issues

**1 open issue** (0 ready to work on, 1 blocked upstream). **21 completed** in the current batch (kept for reference) and **1 closed as won't-fix**. All maintainer decisions are resolved and recorded below.

> **How an agent should use this file:**
> - Work through ready items in priority order (High -> Medium -> Low). All previously gated maintainer decisions are resolved under **Locked Maintainer Decisions** below; resume `REV-4` once upstream grammar releases or the pending source examples become available.
> - After each fix, run:
>   - `go test -race -count=1 ./...`
>   - `golangci-lint fmt ./... && golangci-lint run ./... && golangci-lint run --build-tags=staticacceptance ./...`
>   - `opengrep validate ./internal/opengrep/rules && opengrep test ./internal/opengrep/rules` (for YAML rule changes)
>   - `bash scripts/check-acceptance.sh ./cmd/telltale TestStaticE2E` (and `TestHeldOutCorpus` / `TestSARIFSchema` / `TestP[012]ProbeSARIFSchema` / `-tags=integration` for final gates).
>
> **Locked Maintainer Decisions (Resolved — Do Not Re-Ask):**
> 1. **`REV-4` (`go.mod` dependency freeze override):** Upgrading `github.com/tree-sitter/tree-sitter-typescript` (and `github.com/tree-sitter/go-tree-sitter` if required) in `go.mod` is **pre-approved** for `REV-4`.
> 2. **`REV-10` — Decision #1 (`TRANSPORT-MISSING-AUTH` policy calibration):** Downgrade loopback + valid `Origin`/`Host` protection from `medium` to `low`; it is legitimate defense-in-depth, not the same risk tier as unguarded localhost (`medium`) or `0.0.0.0` (`high`). Suppress `TRANSPORT-MISSING-AUTH` on unmounted `createMcpHandler` library helpers: keep extracting the `TransportFact` for inventory/linking, but gate the finding on an actual listener or route mount.
> 3. **`REV-11` — Decision #2 (`CMD-ARG-INJECTION` deduplication granularity):** Keep per-parameter granularity keyed on `(CallSpan, TaintedParameter)` and the frozen Schema `1.2` `TaintSinkFingerprint`; ship only the sanitizer fixes.
> 4. **`REV-17` — Decision #3 (duplicate-file dedup & timeout short-circuiting):** Deduplicate at the Opengrep layer, not ingest: group candidate files by content hash when constructing the Opengrep plan, run against one deterministic canonical path (lexicographically first), and fan matches plus parse/timeout diagnostics back out to every duplicate path. Preserve `Snapshot.Files` and snapshot budget/hardlink tests. After a file reports `--timeout 15`, skip remaining rule shards for that file and record one deduplicated timeout diagnostic per path. Optional polish: schedule lighter/high-signal shards earlier in LPT order if not already.
> 5. **`REV-18` — Decision #4 (minified/vendored JS exclusion):** Closed as won't-fix; keep the anti-evasion contract and 1 MiB minified JS test intact. `REV-17` timeout short-circuiting addresses the practical pain; any future optimization should tighten the byte-level Opengrep prefilter rather than skip minified files at ingest.
> 6. **`REV-21` — Decision #5 (`APP-DOM-XSS-OR-POSTMESSAGE` policy):** DOM XSS sinks (`innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`, `eval`, `new Function`, unsafe `srcdoc`/`javascript:` URLs) set `result.sink = true`. Unvalidated inbound `message` handlers (`addEventListener("message", ...)` / `onmessage` without `event.origin` or `event.source` validation) emit a finding and set `result.sink = true` only when paired with a DOM sink or when `event.data` isn't purely JSON-RPC response dispatch. Exempt `window.parent.postMessage`/`parent.postMessage` outbound wildcard sends (or require non-parent targets such as child iframes/popups); outbound-only `postMessage` must not set `result.sink = true` (avoiding cascades into `APP-UNSAFE-INLINE-CSP`).
> 7. **`REV-23` — Decision #6 (`analysis_limits.cross_file_helper_calls` self-calls):** Keep same-file self-calls; `cross_file_helper_calls` includes same-file interprocedural helper calls that trigger `--interfile=auto` Pass-2 escalation. Ship only path normalization + duplicate compaction (already completed) and the docs note.

---

## Summary

| Priority / Status | Open | IDs |
| :--- | --- | :--- |
| **Ready — High-Priority Gaps & False Positives** | 0 | — |
| **Ready — Medium-Priority Gaps, Precision & Perf** | 0 | — |
| **Ready — Low-Priority Gaps** | 0 | — |
| **Blocked — Upstream Grammar & Source Access** | 1 | `REV-4` |
| **Completed (current batch; kept for reference)** | 21 | `REV-1`, `REV-2`, `REV-3`, `REV-5`, `REV-6`, `REV-7`, `REV-8`, `REV-9`, `REV-10`, `REV-11`, `REV-12`, `REV-13`, `REV-14`, `REV-15`, `REV-16`, `REV-17`, `REV-19`, `REV-20`, `REV-21`, `REV-22`, `REV-23` |
| **Closed — Won't Fix (kept for reference)** | 1 | `REV-18` |

### Quick Index by Subsystem

| Subsystem / Package | Related Items |
| :--- | :--- |
| **TS/JS Extractor** (`internal/extract/typescript/`) | `REV-1`, `REV-4`, `REV-6`, `REV-7`, `REV-8`, `REV-10` |
| **Python Extractor & Cross-File Facts** (`internal/extract/python/`, `internal/extract/facts/`) | `REV-1` |
| **Opengrep Rules** (`internal/opengrep/rules/`) | `REV-14`, `REV-22` |
| **Opengrep Runner & Parser** (`internal/opengrep/`) | `REV-2`, `REV-3`, `REV-14`, `REV-17`, `REV-19`, `REV-22` |
| **Rules Engine & Model** (`internal/rules/`, `internal/model/`) | `REV-10`, `REV-14`, `REV-22` |
| **Ingestion & Snapshot** (`internal/ingest/`) | `REV-17` |
| **Public Analyzers & Live Probe** (`pkg/appaudit/`, `internal/probe/`) | `REV-21` |
| **Sweep runner and reports** (`cmd/telltale-sweep/`, `internal/report/`) | `REV-1`, `REV-2`, `REV-3`, `REV-19` |

---

## Ready

### REV-1 — Low — Clarify where diagnostics originate

> **Status: Completed** — merged on `main` (2026-12-29).

- The sweep recorded one `opengrep:unresolved_taint_parameter` in `loglux__whatsapp-mcp-stream/src/tools/media.ts`. Telltale creates this diagnostic in `internal/extract/typescript/extractor.go` (and symmetrically in `internal/extract/python/extractor.go`) while processing engine results.
- Trace the diagnostic through the repository report and sweep summary. Document the distinction between the component generating the diagnostic and the engine named in the report. Preserve existing engine and reason values for consumers.
- **Close when** a synthetic regression case verifies the reported reason, incomplete coverage and summary count, and the reporting documentation explains the attribution.

### REV-2 — Low — Distinguish structured errors from process failures

> **Status: Completed** — merged on `main` (2026-12-29).

- The sweep recorded one `opengrep:Stack overflow` in `digline__digline/src/digline/wire/run.py`. The label alone does not establish that the process crashed. Check the recorded exit status and output shape if available. Leave the cause unknown if that evidence is missing.
- Review existing cases in `internal/opengrep/runner_test.go` and `cmd/telltale-sweep/sweep_test.go`. Use synthetic subprocess output to cover gaps in `internal/opengrep/runner.go` and `parser.go`.

| Case | Expected result |
|---|---|
| Exit 0 or accepted partial exit 3 with valid JSON and a structured stack overflow error | Keep the diagnostic in `coverage.parse_errors` and report incomplete coverage. |
| Malformed JSON or missing required arrays | Reject the report even on exit 0 or 3. |
| Deadline, killed process or other fatal exit | Report a timeout or failure and never publish a successful report for that failed pass. |

- **Close when** tests distinguish these outcomes through the sweep summary, preserve warning handling and confirm that one failed repository does not prevent independent repositories from completing.

### REV-3 — Low — Document confirmed upstream parsing limits

> **Status: Completed** — merged on `main` (2026-12-29).

- The field notes attribute 11 `PartialParsing` diagnostics in `digline__digline` to Python 3.12 PEP 695 syntax such as `def translated[**P, R](...)` (upstream Opengrep `2.0.x`–`2.1.x` lacked full PEP 695 type-parameter support; Opengrep `2.2.0` added it). The 20 diagnostics in `10xGraph__10xGraph` (`tenxgraph/core/graph/compiled_graph.py`) remain unexplained.
- Record minimal synthetic syntax examples and the engine version for each confirmed limitation. Check the repository report and sweep summary for incomplete coverage. Keep unexplained cases separate from confirmed upstream limitations.
- **Close when** confirmed limitations are documented and covered by reporting tests, and the remaining cases have an explanation or a tracked follow-up. A documented upstream limitation still counts as incomplete coverage.

### REV-5 — High — Complete MCP TypeScript SDK v2 (`@modelcontextprotocol/server|node|express`) and Zod v4 support

> **Status: Completed** — merged on `main` (2026-12-29).

- `@modelcontextprotocol/server` classification, core exports (`McpServer`, `ResourceTemplate`, `Server`, request schemas), alias binding, `createMcpHandler`/`toNodeHandler`, and `zod`/`zod/v4` `z.object({...})` are already implemented (`internal/extract/typescript/extractor.go:1147-1189, 1919-1966`, `transports.go:433-456`, `schema.go:29-189`, `sdk_v2_test.go`).
- **Confirmed remaining gaps:**
  - `serveStdio` has no transport recognition in `internal/extract/typescript/transports.go:433-456`, so no `stdio` transport fact is emitted.
  - `@modelcontextprotocol/express` is absent from `internal/extract/typescript/imports.go:253-279` and `extractor.go:1147-1177`. `createMcpExpressApp` only matches incidentally by suffix (`transports.go:514-519`, breaking on aliased imports) and fails to set `f.expressApps[id] = true` and `f.transports.MarkExpressOrNode(id)` (unlike `case "express":` at `457-462`), breaking default `::` bind-host inference and Express mount-prefix matching (`transports.go:732`). `requireBearerAuth` is unrecognized (only `hono/bearer-auth.bearerAuth` is handled at `511`).
  - `localhostHostValidation` and `localhostOriginValidation` from `@modelcontextprotocol/node` are unrecognized (`transports.go:433-525, 706-838`). `internal/extract/facts/transports.go:64-73, 623-707` already propagates `Options.DNS` and `Options.ExplicitHostOrigin` from middleware scopes; recognition and helper/factory-scope propagation are needed.
  - `fromJsonSchema(...)` schemas are not resolved (`internal/extract/typescript/schema_export.go:267-291`, `schema_capture.go:23-62`).
  - Zod v4 `z.iso.datetime()` fails because `extractor.go:1233-1237` only assigns `role: zod`/`zodCoerce` (not `"iso"`), so `schema.go:29-76` peels `.datetime()` and returns empty `zodCall{}` (`ParametersIncomplete = true` + `unresolved_input_schema`). Additionally, top-level `z.email()`/`z.url()` resolve on `z` but emit `DeclaredType: "email"`/`"url"` instead of normalizing to `"string"`, and Zod v4 tree-shakable named imports (`import { email, url } from "zod/v4"`) fail completely.
- **Close when** `serveStdio`, qualified `@modelcontextprotocol/express` (`createMcpExpressApp` with Express-app flags + `requireBearerAuth`), `localhostHostValidation`/`localhostOriginValidation` propagation, `fromJsonSchema(...)`, `z.iso.datetime()`, and Zod v4 `email`/`url` (both `z.*` normalized type and named imports) are covered by positive and negative unit tests in `internal/extract/typescript/`.

### REV-6 — High — Extract tools from returned registration wrapper objects

> **Status: Completed** — merged on `main` (2026-12-29).

- Factory helpers that return an object of bound registration methods (e.g., `createRegistrationContext(server)` returning `{ ...seed, registerTool, accountTool }`) fail extraction:
  - `analyzeRegWrappers` (`internal/extract/typescript/reg_wrapper.go:433-479`) and `observeWrapperCall` (`349-431`) only handle functions directly containing `server.registerTool`/`server.tool`, and returning wrapper functions inside a non-`module.exports` object literal marks them as escaped (`195-248, 304-347`).
  - `factoryReturnValue` (`internal/extract/typescript/patterns.go:88-167`) tracks only a server origin or single returned closure (`fnReturnedClosures`), not object properties holding bound functions/methods.
  - `valueDepth` (`internal/extract/typescript/extractor.go:2049-2063`) only preserves `serverOrigin` properties in `objOriginProps`, and `f.object(n)` (`annotations.go:18-65`) marks spread objects (`...seed`) incomplete without expanding `seed`.
  - `member()` (`extractor.go:1241-1250`) has no property-method lookup for `originFactoryCall`, so `context.registerTool(...)` falls through `propagateServers` (`server_prop.go:793-832, 1080-1208`) to `unresolved_server_receiver`, and custom wrapper methods like `context.accountTool(...)` produce zero facts.
- Add a bounded factory-returned object-property binding table (preserving spread-inherited and local bound registration methods), propagate it cross-file, and map property calls onto the concrete server argument at the factory call site.
- **Close when** synthetic same-file and cross-file fixtures covering `{ ...seed, registerTool, customTool }` factories extract all tools with accurate schemas, handlers, and zero `unresolved_server_receiver` gaps.

### REV-7 — Medium — Support class and ES private methods as registration wrappers

> **Status: Completed** — merged on `main` (2026-12-29).

- Aliased SDK imports, `this.server = new SdkMcpServer(...)` field/constructor resolution (`internal/extract/typescript/extractor.go:1615-1848, 2029-2088`), private field/method indexing (`1489-1509, 1639-1655`), and direct `this.server.registerTool(...)` inside `#method` already work.
- **Confirmed gap:** `observeWrapperCall` (`internal/extract/typescript/reg_wrapper.go:349-431`) resolves `this.#registerTool(...)` to the private `method_definition` target, but `analyzeRegWrappers` (`reg_wrapper.go:461-464`) only accepts `function_declaration`, `function_expression`, and `arrow_function` owners—skipping `method_definition`. `expandLocalWrapperCalls` (`1619-1630`) therefore never expands `this.#registerTool(...)` calls and leaves the inner registration unexpanded (e.g., emitting `computed_name`).
- **Close when** `method_definition` (including `#private` methods) participates in bounded registration-wrapper analysis and synthetic fixtures verify `this.#registerTool(tool)` and regular `this.registerTool(tool)` expansion without false `computed_name` gaps.

### REV-8 — High — Support higher-order `CallTool` wrappers, conditional spreads, and template literal descriptions

> **Status: Completed** — merged on `main` (2026-12-29).

- Three confirmed `internal/extract/typescript` discovery/resolution gaps:
  1. **Higher-order `CallTool` middleware/thunk wrappers:** `resolveDispatch` (`internal/extract/typescript/routers.go:1588-1591`) only follows delegates with `del.hasReqFwd && del.toReqPos == 1`, and `observeRouterCall` (`1394-1479`) does not descend into thunk arrow arguments such as `runWithCallAttribution(..., () => dispatchToolRequest(req))` (where the thunk arrow has its own owner while `req` belongs to the outer handler, `sinks.go:848-851`, `routers.go:1224-1239`), causing `unresolved_dispatch` (`imports.go:800-821`).
  2. **Conditional spreads in tool lists:** `buildToolListExprInClass` (`routers.go:317-382`) has no `ternary_expression` case (and `ftResolveStaticArray` at `factory_loop.go:265` rejects spreads), so `...(cond ? [...] : [])` yields an opaque element (`routers.go:356, 462-491`). In `resolvePendingListingsAndLoops` (`714-769`), loops fail completely with `loop_registration` and listings emit `unresolved_listing` while dropping the ternary elements.
  3. **Constant-folded template literal descriptions:** `literal` (`internal/extract/typescript/literals.go:14-24`) returns `nil` for any `template_string` with substitutions, and `constStringDepth`/`buildConstExpr` (`server_prop.go:33-40, 229-379`) lack template interpolation, so `` `${CMD_PREFIX_DESCRIPTION} ...` `` fails to resolve.
- **Close when** synthetic tests verify higher-order `CallTool` wrappers/thunks (arbitrary arg positions), conditional ternary spreads (unioning static branches cleanly for both listings and loops), and bounded constant folding of template literal substitutions.

### REV-9 — High — Extract declarative object-map tool builders (`tools: { name: tool({...}) }`)

> **Status: Completed** — merged on `main` (2026-12-29).

- Existing discovery covers registration calls, `for..of`/`.forEach` loops, listings, `Object.entries/values/keys(...).map(...)`, and `ftProcessRegistrarCall` (`internal/extract/typescript/factory_loop.go:574-641`), which requires a local registrar function call with a static array `tools` and `server: new McpServer(...)`.
- Constructor config arguments (`new Server({ tools: ... })`) and raw object-map literals (`tools: { postgrestRequest: tool({...}) }`) are not scanned, `extractLoopPattern` (`routers.go:1674-1713`) lacks `array_pattern` for `for (const [k, v] of Object.entries(...))`, and `tool({...})` identity helpers are not unwrapped (`server_prop.go:180-191`, `factory_loop.go:5-22, 155-198, 349-398`, `ts_gaps.go:276-295, 626-677`).
- `buildToolDesc` (`internal/extract/typescript/routers.go:210-311`) already recognizes `description`, `inputSchema`/`schema`/`parameters`, and `handler`/`execute`/`callback`/`fn` with `requireName == false` and can be reused by a declarative object-map collector.
- **Close when** synthetic fixtures covering `tools: { postgrestRequest: tool({ description, parameters, execute }) }` (both local and imported identity helpers) extract tools, schemas, and handlers cleanly without false negatives on non-MCP plain objects.

### REV-10 — High — Fix `TRANSPORT-MISSING-AUTH` false positives (SDK v2 Fetch, Express wrappers, conditional middleware)

> **Status: Completed** — merged on `main` (2026-12-29).

- **Ready mechanical fixes (confirmed at HEAD):**
  1. **SDK v2 Fetch auth:** `transportNode` (`internal/extract/typescript/transports.go:26-39, 450-457`) does not inspect `{ fetch: ... }` object literals passed to `toNodeHandler`; `tsRequestHeaderRead` (`auth_middleware.go:107-173`) rejects `req.headers.get('authorization')`; `provenMiddlewareAuthFunction` (`713-765`) and `provenInlineRouteAuthGuard` (`1222-1296`) require `>= 3` / `>= 2` params (rejecting 1-arg Fetch `(req) => Response` handlers); and `rejectsAuthentication` (`transports.go:978-1030`) misses `new Response(..., { status: 401 })` (`new_expression`) and `Response.json(..., { status: 401 })` (options object as 2nd arg).
  2. **Express wrapper / imported or async auth helpers:** Direct calls to a `createMcpHandler`/`toNodeHandler`-bound variable inside a wrapper like `handleMcpRequest` are not linked (`transports.go:612-624` only links `.connect`/`.handleRequest`/`.handlePostMessage`), and `provenInlineRouteAuthGuard` / `provenRequestAuthPredicate` (`auth_middleware.go:97-105, 1133-1134, 1209-1296`, `auth_predicate.go:12`, `sinks.go:24-39`) reject imported helpers (`b.ref` without `b.handler`) and `async`/`await` helpers.
  3. **Conditional path-scoped middleware:** While `classifyAuthValue`/`tsRequestHeaderRead` already unwrap `.trim()`, `as` casts, and direct `?.` optional chaining, auth proofs still miss `&&` expressions (`auth_middleware.go:321-349`, `transports.go:407-411, 888-928`), `.split(' ')` + indexing (`auth_middleware.go:255-286`, `transports.go:831-876`), `.trim()`/`as` casts in `headerName`/`headerGuard`/`isOriginHeaderExpr` (`transports.go:397-414, 831-976`), `subscript_expression` (`!process.env["TOKEN"]`) in `authRejectConditionProof` (`auth_middleware.go:632-649`), and order-sensitive `app.use(...)` linking (`transports.go:715-807`).
  4. **Localhost origin/host helper recognition:** `LocalhostOriginMiddleware` / `localhostOriginValidation()` and factory-returned host/origin middleware (`app.use(localhostOriginValidation())`) or helper calls (`isLocalhostOrigin(origin)`) are not recognized/propagated (`transports.go:92, 514, 940-953`).
- **Approved policy (Locked Maintainer Decision — REV-10):**
  - Downgrade loopback + valid `Origin`/`Host` protection from `medium` to `low` (`internal/rules/transport.go:47-89`, `internal/rules/engine.go:54`, `internal/rules/transport_test.go:26-30, 62-64`). Default `--fail-on` is `high` and `--fail-on medium` is the documented CI gate; loopback with Origin/Host validation blocks browser CSRF/DNS-rebinding and only accepts same-host local processes, so keeping it `medium` falsely fails official `modelcontextprotocol/servers` reference servers.
  - Suppress `TRANSPORT-MISSING-AUTH` on unmounted `createMcpHandler` library helpers (`transports.go:445-449, 701-707`, `extract/facts/transports.go:568-781`, `rules/transport.go:47-51`): keep extracting the `TransportFact` for inventory/linking, but gate the finding on an actual listener or route mount.
- **Close when** positive (unauthenticated) and negative (authenticated) fixtures cover SDK v2 Fetch, Express wrapper + imported/async auth helper, conditional token-splitting middleware, and `localhostOriginValidation`; loopback + valid Origin/Host reports `low`, unmounted `createMcpHandler` helpers emit no `TRANSPORT-MISSING-AUTH` finding, and `docs/architecture/transport-and-oauth.md` + `internal/rules/transport_test.go` are synced to the approved policy.

### REV-11 — High — Add GitPython / `simple-git` argument-injection sanitizers (`CMD-ARG-INJECTION`)

> **Status: Completed** — merged on `main` (2026-12-29); Maintainer Decision #2 resolved: keep per-parameter granularity `(CallSpan, TaintedParameter)` and the frozen Schema `1.2` `TaintSinkFingerprint` unchanged.

- **Confirmed sanitizer gaps (ready):**
  - `internal/opengrep/rules/python/cmd_arg_taint.yaml:41-54, 247-352` and `python/cmd_sinks_extra.yaml:584-689` omit all GitPython sinks (`$REPO.git.execute`, `git.Git(...).execute`, `$REPO.git.$METHOD`) from `.startswith("-")` and `re.fullmatch(...)` sanitizer branches, only match bare `if $CHECKED.startswith("-")` (not compound `if x and x.startswith("-")`), and do not model list-mutation filters (`+= [...]`, `.append(...)`).
  - Sanitizers couple the `if` guard to a direct sink in the same matched block (`python/cmd_arg_taint.yaml:247-352`, `python/cmd_sinks_extra.yaml:584-689`, `typescript/cmd_arg_taint.yaml:613-809`), dropping guards when a helper call sits between the check and sink (e.g., `git_show` -> `_resolve_show_revision` -> `repo.git.rev_parse`).
  - `-m`/`--message` safe-value sanitizers target only `subprocess`/`asyncio` (`python/cmd_arg_taint.yaml:101-119`, `cmd_sinks_extra.yaml:498-516`) and `child_process`/`execa` (`typescript/cmd_arg_taint.yaml:376-390`), omitting GitPython and TS `simple-git`; the generic f-string sanitizer (`python/cmd_arg_taint.yaml:232-246`) rejects multiline/quote-containing f-strings and bare variables.
  - Neither Python rule sanitizes non-option `.hexsha` commit-SHA properties (`python/cmd_arg_taint.yaml:71-352`, `cmd_sinks_extra.yaml:472-689`).
- **Resolved policy (Decision #2):** Keep `internal/rules/engine.go:295-306` per-parameter dedup and `internal/model/identity.go:140-142` `param` in frozen Schema `1.2` `TaintSinkFingerprint`; collapsing to one finding per call would break Schema `1.2` stability and lose precision when one of multiple unguarded parameters is fixed. No code change was needed beyond the completed sanitizer fixes.
- **Close when** `opengrep validate` and `opengrep test` pass with positive (unguarded) and negative (guarded GitPython/`simple-git` `.startswith("-")`, compound guards, `-m`, `.hexsha`, and cross-function guard) fixtures, plus `TestOpengrepIntegration`.

### REV-12 — High — Propagate Python FS path confinement across chained `.resolve().relative_to(...)`, `git.Repo(...).git_dir`, and literal joins

> **Status: Completed** — merged on `main` (2026-12-29).

- Confinement sanitizers live in all six Python FS YAMLs (`internal/opengrep/rules/python/fs_read.yaml:135-633`, `fs_read_sinks_extra.yaml:273-771`, `fs_write_taint.yaml:227-725`, `fs_write_sinks_extra.yaml:173-671`, `fs_delete_taint.yaml:131-629`, `fs_delete_sinks_extra.yaml:161-659`; `internal/rules/fs.go:1-21` is catalog metadata only).
- Current sanitizers require a local `$PATH = $RESOLVED` ending in `.resolve()`/`realpath()`, a standalone same-function guard against a non-parameter `$ROOT`, and direct `$USE` of `$PATH`. They fail on chained assignments/returns (`resolved_repo = ...resolve().relative_to(...)`), do not propagate confinement through `git.Repo(confined).git_dir`, and do not treat fixed literal filename joins (e.g., `"MERGE_HEAD"`) onto a confined base as safe.
- **Close when** all six Python FS YAML rules handle chained confinement, `git.Repo(confined).git_dir`, and fixed literal joins onto confined bases without weakening traversal detection for attacker-controlled subpaths, verified by `opengrep test` positive/negative fixtures and `TestOpengrepIntegration`.

### REV-13 — Medium — Tighten `SKILL-MALICIOUS-PRIMITIVE` against prose and cautionary/inline-backtick contexts

> **Status: Completed** — merged on `main` (2026-12-28).

- `sudoPattern` (`pkg/skillaudit/trifecta.go:109`) is `(?i)\bsudo\s+\S` applied unconditionally to every line containing `"sudo"` (`302-307`), firing on prose such as `"never needs sudo and..."`.
- `pipedRemotePatterns` (`pkg/skillaudit/trifecta.go:102-108, 289-320`) run on any line containing `"|"` or `"$("` with no Markdown code-context check, negation/cautionary exclusion, or inline-backtick exclusion (e.g., warning text referencing `` `curl ... | sh` ``).
- **Close when** `pkg/skillaudit/trifecta.go` enforces command-token boundaries and cautionary/negation/context handling while preserving detection of real malicious primitives in fenced code blocks and imperative instructions, with positive and negative tests in `pkg/skillaudit/`.

### REV-14 — Medium — Require `.runIn*` execution for `vm.Script` `CMD-CODE-EVAL` findings

> **Status: Completed** — merged on `main` (2026-12-29).

- Both `internal/opengrep/rules/typescript/code_eval_bridge.yaml:350-351` (mapped via `internal/opengrep/parser.go:283` and `internal/rules/engine.go:478`) and `internal/opengrep/rules/typescript/cmd_taint.yaml:384-445` treat bare `new Script(input)` / `new vm.Script(input)` as a `CMD-CODE-EVAL` sink, causing false positives on compile-only validation. Only `contract_exec_net.yaml:93-170` currently requires `.runInThisContext` / `.runInNewContext` / `.runInContext`.
- Replace bare constructor sinks with taint propagation from `new [vm.]Script(input)` to `.runIn(?:ThisContext|NewContext|Context)(...)` sinks; update existing positive fixtures (`internal/opengrep/rules/typescript/cmd_taint.ts:49-50`, `v3_taint.js:17-18`) to execute the script and add a compile-only negative fixture.
- **Close when** `opengrep validate`, `opengrep test`, and `TestOpengrepIntegration` confirm `new Script(input).runIn*()` still fires and compile-only `new Script(input)` is clean.

### REV-15 — Medium — Sanitize ephemeral temp-dir `fs.rm(path.dirname(resolvedPath))` false positives

> **Status: Completed** — merged on `main` (2026-12-29).

- `internal/opengrep/rules/typescript/fs_delete_taint.yaml:213-5974` and `fs_delete_sinks_extra.yaml:152-648` (and parallel TS FS rules) have no sanitizer for `path.dirname(...)` / `dirname(...)` on server-generated ephemeral `mkdtemp` fallback paths guarded by `requestedFilePath === undefined` (or equivalent branch guard).
- Add a tightly scoped path-sensitive sanitizer (or extractor-level branch guard) for server-created temporary directories without weakening `fs.rm(path.dirname(userPath))` when `userPath` is attacker-controlled.
- **Close when** `opengrep test` and `TestOpengrepIntegration` cover both the safe server-fallback temp-dir cleanup negative case and an attacker-controlled `fs.rm(path.dirname(userPath))` positive case.

### REV-16 — Medium — Sanitize destructured `new URL(path, fixedBase)` `pathname`/`search` in TypeScript SSRF rules

> **Status: Completed** — merged on `main` (2026-12-29).

- Neither `internal/opengrep/rules/typescript/ssrf_taint.yaml:642-675, 2772-2790` nor `ssrf_sinks_extra.yaml:338-368` recognizes `const { pathname, search } = new URL(path, 'http://mock/')` (or `.pathname`/`.search` on a fixed-base `new URL(...)`), and `internal/extract/typescript/url_guards.go:244-537` only models host/IP/DNS guards.
- Note: while `ssrf_taint.yaml`'s `re.match(..., str($BASE))` already propagates simple intrafile `const BASE = "..."` bindings (`ssrf_sanitizers_test.go:404-419`), concatenating a fixed `BASE` (without trailing `/`) with destructured `pathname`/`search` (`${BASE}${pathname}${search}` or `BASE + pathname + search`) fails both `658-675` and `2772-2790` because neither matches a non-literal `pathname` after `$BASE`.
- Add sanitizers strictly for `pathname` and `search` derived from a fixed-base `new URL(input, fixedBase)` (never `href`, `host`, `hostname`, `origin`, or `protocol`), including fixed-base concatenation/template forms, and ensure constant propagation works in both rules.
- **Close when** `opengrep test` and `TestSSRFSanitizersTypeScript` verify safe fixed-base + `pathname`/`search` negatives and unsafe `href`/`origin`/attacker-base positives.

### REV-17 — Medium — Deduplicate identical files in Opengrep sharding and short-circuit timed-out files

> **Status: Completed** — merged on `main` (2026-12-29).

- `copyFile` (`internal/ingest/snapshot.go:670-701`) writes every path independently without content hashing, so duplicate large files (`>= 64 KiB`) each enter `partitionPlanFiles` (`internal/opengrep/runner.go:287-323`) and spawn one `scanTask` per rule shard (`467-480`).
- When Opengrep hits `--timeout 15` (`runner.go:639`), `scanOutput.result` (`parser.go:500-509`) records a `ParseError` without returning a Go error, so `analyzeShardedPlan` (`runner.go:492-552`) keeps running all remaining shards for that file (and all duplicate copies) instead of skipping them, only deduplicating same-path diagnostics afterwards in `mergeResults` (`parser.go:627-661`).
- **Approved implementation (Locked Maintainer Decision — REV-17):**
  - Deduplicate at the Opengrep layer, not ingest: group candidate files by content hash when constructing the Opengrep plan, run against one deterministic canonical path (lexicographically first), and fan matches plus parse/timeout diagnostics back out to every duplicate path. Preserve `Snapshot.Files` and the hardlink assertions in `internal/ingest/snapshot_test.go:455-547` (`TestCandidateCount`, `TestSourceByteBudgets`, plus `205-217`); ingest-layer dedup would break relative import resolution (e.g., `addon.py` vs `src/blender_mcp/bundled/addon.py` resolve siblings differently) and churn snapshot contracts for no gain.
  - After a file hits an engine-reported `--timeout 15`, short-circuit remaining rule shards for that file and record one deduplicated timeout diagnostic per path. Once timed out, coverage is already incomplete; continuing turns a 15s cap into a 120s+ sweep kill. Optional polish: schedule lighter/high-signal shards earlier in LPT order if not already.
- **Close when** duplicate files execute Opengrep once per unique content hash with deterministic per-path match/diagnostic fan-out, timed-out files skip remaining shard invocations with one deduplicated timeout diagnostic per path, and existing snapshot budget/hardlink tests remain green.

### REV-19 — Medium — Cap global Opengrep subprocess concurrency in `telltale-sweep`

> **Status: Completed** — merged on `main` (2026-12-29).

- `scanAll` (`cmd/telltale-sweep/runner.go:21-94`) runs up to `--workers` (`1..32`, `cmd/telltale-sweep/config.go:67, 84-86`) concurrent repo audits, and `workerJobs` (`cmd/telltale-sweep/main.go:64-66, 77`) sets per-audit `Jobs = max(1, min(4, cpus/workers))`.
- Note on current `-j` behavior (verified): sharded intrafile runs (`internal/opengrep/runner.go:424-553`) already invoke each shard subprocess with `-j 1` (`runner.go:497`, tested at `runner_test.go:676-677`), and interfile/probe-only/`<=4`-file runs also use `-j 1` (`152-169, 207-210`). `-j > 1` is passed only in non-sharded intrafile mode with `> 4` targeted files and `Jobs >= 2`.
- Oversubscription still occurs whenever `--workers > cpus` (`workerJobs` floors at `1`, allowing up to `32` concurrent Opengrep subprocesses + `32` Go audit workers) and from uncoordinated overlap across repo workers, Go/Tree-sitter CGo threads, and Opengrep processes; there is no shared semaphore around `SinkAnalyzer.command` (`internal/opengrep/runner.go:653-682`).
- Inject an optional shared weighted semaphore into `SinkAnalyzer` from `cmd/telltale-sweep/main.go` (accounting for `-j` thread weight, respecting parent/per-repo `ctx` deadlines while queued, releasing reliably on error/cancellation, and keeping tests isolated).
- **Close when** unit tests prove the semaphore caps total concurrent Opengrep thread weight across concurrent workers, honors cancellation while queued, and preserves deterministic sweep output.

### REV-20 — Medium — Support cross-file `ui://` HTML asset discovery and resource association

> **Status: Completed** — merged on `main` (2026-12-29).

- Both ingestion and extraction currently require same-file `ui://` + HTML literal pairing:
  - `collectUIHTMLRefs` (`internal/ingest/uihtml.go:33-86`) returns immediately at `:34-36` when a file lacks `"ui://"` and only retains HTML literals near a same-file `ui://` region (`:60-78`), so helper modules referencing `"viewport.html"` never populate `Snapshot.HTMLFiles` (even though `findUniqueRepoHTMLByBasename` at `:487-499, 556-598` would resolve them if queued).
  - `annotateUIAssets` (`internal/extract/ui.go:125-217`) associates HTML literals only with same-file `ui://` literals (`:192-205`) or resources whose `SourceLocation.Path` matches the literal's file (`:206-216`), missing helper modules called by the resource handler.
  - `internal/audit/appaudit.go:18-160` only audits HTML paths present in `snap.HTMLFiles` and attached to `resource.HTMLPaths`.
- Add bounded cross-file HTML discovery in `internal/ingest/uihtml.go` (including `importlib.resources` path forms) and cross-file resource-to-helper association via the import/helper graph in `internal/extract/ui.go`.
- **Close when** cross-file Python and TypeScript `ui://` helper fixtures (including `importlib.resources`) discover, snapshot, associate, and audit referenced HTML assets via `pkg/appaudit`, with docs updated in `docs/architecture/cross-file-discovery.md`.

### REV-21 — Medium — Refine `APP-DOM-XSS-OR-POSTMESSAGE` precision for `postMessage`

> **Status: Completed** — merged on `main` (2026-12-29).

- `findWildcardPostMessages` (`pkg/appaudit/html.go:36, 198-219`) flags every `.postMessage(x, '*')` / `.postMessage(x, "*")` call regardless of receiver, causing false positives on legitimate MCP App host messaging such as `window.parent.postMessage({jsonrpc:"2.0",...}, "*")` (under SEP-1865 sandboxed MCP App iframes have opaque origins and cannot know the host origin at build time). There is currently no detection of unvalidated inbound `message` event handlers (`addEventListener("message", ...)` / `onmessage` without `event.origin` or `event.source` validation).
- **Approved target contract (Locked Maintainer Decision — REV-21):**
  - DOM XSS sinks (`innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`, `eval`, `new Function`, unsafe `srcdoc`/`javascript:` URLs) set `result.sink = true`.
  - Unvalidated inbound `message` handlers (`addEventListener("message", ...)` / `onmessage` without `event.origin` or `event.source` validation) emit a finding; set `result.sink = true` only when paired with a DOM sink or when `event.data` isn't purely JSON-RPC response dispatch.
  - Outbound `postMessage(..., "*")`: exempt `window.parent.postMessage`/`parent.postMessage` (or require non-parent targets such as child iframes/popups); outbound-only `postMessage` must not set `result.sink = true`, preventing cascades into `APP-UNSAFE-INLINE-CSP`.
- **Blast radius:** `pkg/appaudit/html.go:79` currently sets `result.sink = true` for every `APP-DOM-XSS-OR-POSTMESSAGE` match, which also triggers `APP-UNSAFE-INLINE-CSP` when `hasUnsafeInline(effectiveMeta)` is true (`pkg/appaudit/audit.go:51-55`, `csp.go:162-183`). Existing tests (`pkg/appaudit/appaudit_test.go:176-177, 391-402`), `testdata/fixtures/p1_apps/vuln/ui/main.html`, and live `telltale probe` (`internal/probe/apps.go:262, 278`, `p1_e2e_test.go:63`) currently assert and share this behavior.
- **Close when** `pkg/appaudit` implements the approved target contract with positive/negative fixtures (safe `window.parent.postMessage(..., "*")` negative, unvalidated inbound `message` handler with/without DOM sink, outbound-only no `result.sink`, DOM XSS sink positive), and `internal/probe`, `p1_apps` fixtures, tests, and docs are synced.

### REV-22 — Medium — Add PowerShell / `pwsh` Unicode single-quote escaping command-injection rule

> **Status: Completed** — merged on `main` (2026-12-29).

- No PowerShell, `pwsh`, `-EncodedCommand`, or Unicode single-quote (`U+2018`–`U+201B`) command-injection rule or sanitizer exists anywhere in `internal/opengrep/` or `internal/rules/` (only `internal/extract/facts/contract.go:14` and `pkg/skillaudit/traps.go:25-26` list `powershell`/`pwsh` for contract/skill deny-sets).
- Add TypeScript/JS command-injection coverage in `internal/opengrep/rules/typescript/` for argv `powershell`/`pwsh` (and `-EncodedCommand` / `-Command`) sinks, ensuring weak ASCII-only escaping such as `.replace(/'/g, "''")` is not treated as a safe sanitizer (or explicitly flagged when Unicode single quotes `U+2018`–`U+201B` are unescaped, since PowerShell parses smart quotes as string delimiters). Wire prefilter tokens (`internal/opengrep/prefilter.go`), parser rule IDs/aliases (`internal/opengrep/parser.go`), rules catalog (`internal/rules/`), and docs.
- **Close when** `opengrep validate`, `opengrep test`, `TestOpengrepIntegration`, `TestSARIFSchema`, and `TestStaticE2E` pass with positive (weak `.replace(/'/g, "''")` / unescaped PowerShell argv) and negative (safe parameterization / full Unicode quote handling) fixtures.

### REV-23 — Low — Normalize and deduplicate `analysis_limits.cross_file_helper_calls`

> **Status: Completed** — merged on `main` (2026-12-29); Maintainer Decision #6 resolved: same-file self-calls remain and `cross_file_helper_calls` includes same-file interprocedural helper calls that trigger `--interfile=auto` Pass-2 escalation.

- Python emits two identifier formats for the same target module: qualified calls set dotted `LimitModule` (`internal/extract/python/helpers.go:427-438`, e.g., `src.pkg.helper`), while imported class instances set repo-relative paths (`:357-364, 405-410`, e.g., `src/pkg/helper.py`). `internal/extract/facts/callchain.go:181` prefers `LimitModule` over `File` (`cmp.Or(e.LimitModule, e.File, fn.Path)`), so per-traversal `t.limits[module]` (`152-159`) does not collide and both entries are emitted. TypeScript always emits repo-relative paths.
- `internal/model/report.go:442-444` sorts `CrossFileHelperCalls` without `slices.Compact` (and `internal/model/report_test.go:49-53, 135-137` currently asserts duplicates are preserved). Terminal/JSON/HTML reporters and `cmd/telltale-sweep/report.go:29, 71, 113, 149` consume the raw slice length, inflating sweep `Helper calls` counts.
- **Ready part:** Prefer canonical repo-relative `e.File` over dotted `LimitModule` when both are available, and compact duplicates globally after sorting before sweep summarization and rendering (updating `report_test.go` and affected Python expected-string tests).
- **Resolved policy (Decision #6):** Keep same-file self-calls (`python/helpers.go:388, 444-445`, `facts/callchain.go:181`); single-file Python FastMCP servers rely on them to trigger `--interfile=auto` Pass-2 escalation (`cmd/telltale-sweep/runner.go:205`, asserted in `python/callchain_test.go:70-87`, `facts/callchain_test.go:12-38`, `typescript/callchain_test.go:167-185, 251-265`, and `cmd/telltale-sweep/sweep_test.go:689-760`). Path normalization to repo-relative `e.File` and duplicate compaction shipped in the completed ready part; the docs note is recorded in `docs/architecture/contracts-and-reporting.md`.
- **Close when** duplicate and dual-format entries are normalized and compacted deterministically across audit reports and `telltale-sweep` summaries, with same-file self-calls retained.

---

## Closed — Won't Fix

### REV-18 — Medium (closed — won't fix) — Minified/vendored JS inside source trees (`src/.../jquery.min.js`)

> **Status: Closed (won't fix)** — Maintainer Decision #4 resolved: keep the anti-evasion contract and 1 MiB minified JS test intact.

- `LanguageForPath` (`internal/ingest/snapshot.go:47-63`) ingests all `.js`/`.jsx`/`.mjs`/`.cjs` files without `.min.` or bytes-per-line filtering. `walk` (`345-371`) unconditionally skips `node_modules`/`vendor`/`public`/`docs` and conditionally defers `dist`/`build`/`out` per parent subtree (dropping them only when non-build source files exist in that subtree), so vendored minified assets like `src/.../jquery.min.js` (up to `1 MiB`) survive into ingestion and Opengrep scanning.
- **Resolution:** No exclusion heuristic. A content-only minification heuristic is trivial to evade with `esbuild --minify`, and legitimate compiled MCP servers (single-file bundles from `tsup`/`esbuild`/`webpack`) are frequently minified. `REV-17` timeout short-circuiting caps the practical timeout pain; if minified files still regularly consume 15s, tighten the byte-level Opengrep prefilter rather than skip them at ingest.
- **Contract preserved:** `docs/architecture/static-pipeline.md:13` (anti-evasion), `docs/architecture/test-matrix.md:30` (`1 MiB` minified JS test), `internal/ingest/snapshot_test.go:70-110`, `internal/extract/typescript/hostile_test.go:38-46`, and `cmd/telltale/main_test.go:403-459` remain unchanged and require `.min.js` inclusion.

---

## Blocked

### REV-4 — Medium (blocked) — Generic import types and other TypeScript syntax errors

- [ ] **Blocked upstream (pinned `v0.23.2` retained; characterization & control tests in `internal/extract/typescript/extractor_test.go:TestREV53GrammarCharacterization`):**
  - Upstream `github.com/tree-sitter/tree-sitter-typescript` has **no release after `v0.23.2`** and **zero grammar commits on `master`** (`75b3874edb2d`, 2025-01-30 — metadata/docs/LICENSE only).
  - **Root-caused & reduced field errors (verified against pinned `v0.23.2`):**
    1. `shinpr__mcp-local-rag` -> `src/utils/scan.ts` (lines 262 & 290):
       - `Promise<{ entries: import('node:fs').Dirent<string>[] } | { code: string }>`
       - `entries: readonly import('node:fs').Dirent<string>[]`
       - **Two separate open/unmerged upstream PRs are required together** because both lines combine type arguments on an `import()` member **and** an array suffix (`[]`):
         - [issue #322](https://github.com/tree-sitter/tree-sitter-typescript/issues/322) / [PR #365](https://github.com/tree-sitter/tree-sitter-typescript/pull/365) (`elecnix/tree-sitter-typescript@92634edfbf75`, open/unmerged) adds `optional($.type_arguments)` to `_type_query_member_expression_in_type_annotation`, but explicitly excludes `import('foo').Foo[]` because the rule remains in `type` rather than `primary_type`.
         - [issue #352](https://github.com/tree-sitter/tree-sitter-typescript/issues/352) / [PR #384](https://github.com/tree-sitter/tree-sitter-typescript/pull/384) (`pradipk1978/tree-sitter-typescript@e5700383ea59`, open/unmerged) moves `_type_query_member_expression_in_type_annotation` into `primary_type` (fixing `import('m').T[]` / `keyof import('m').T`), but does not add `optional($.type_arguments)`.
       - Control confirmed: non-generic, non-array `type DirEntry = import('node:fs').Dirent;` parses cleanly on `v0.23.2`.
    2. `leandro-jm__mcp-gateway` -> `packages/db/src/repositories/auth.ts` (line 70, col 34):
       - Reduced construct: `` sql<unknown>`${col} -> 'oauth'` `` (type arguments on a tagged template literal; non-generic `` sql`${col} -> 'oauth'` `` parses cleanly).
       - **Separate upstream bug**, tracked by open/unmerged [PR #350](https://github.com/tree-sitter/tree-sitter-typescript/pull/350) (`sjbarag/tree-sitter-typescript@6dcaf1439523`) and [PR #382](https://github.com/tree-sitter/tree-sitter-typescript/pull/382) (`3517fdf4b0de`).
    3. Pending source access (`packages/aws-rds/src/tools/tl_db_cost_optimizer/snapshot.ts`, `packages/shared/src/index.ts`, `packages/shared/src/protocol/index.ts`, plus `chrome-devtools-mcp`: `browser.ts`, `devtools.ts`, `zod.ts`):
       - Not present in this workspace and not found via public GitHub code search; inspect and reduce once repo names or local file snippets are provided. Note: fail-closed whole-file skip on `root.HasError()` (`internal/extract/typescript/extractor.go:407-410, 136-140, 180-185, 241-259`, mirrored in `internal/extract/python/extractor.go:328-331`, tested in `internal/extract/typescript/hostile_test.go:10-28`) is intentional and must be preserved.
- Telltale keeps `tree-sitter-typescript v0.23.2` in `go.mod`, preserves fail-closed `root.HasError()` -> `syntax_error` in `internal/extract/typescript/extractor.go`, and does not rewrite target bytes. `TestREV53GrammarCharacterization` covers valid TS/TSX/non-generic controls with exact source spans, malformed `.ts`/`.tsx` fail-closed controls, and all 5 reduced upstream failure shapes above (failing loudly when a future grammar upgrade fixes any of them).

**Next steps (when upstream releases or pending source files are provided)**

1. Upgrade `github.com/tree-sitter/tree-sitter-typescript` once an official release merges **both** PR #365 and PR #384 (and PR #350/#382 for tagged template generics), then promote the fixed subtests in `TestREV53GrammarCharacterization` to `controls_valid_with_exact_spans` and verify exact source spans against original bytes.
2. Reduce the pending files once available and add their reduced cases to `TestREV53GrammarCharacterization`.

**Close when** an adopted upstream grammar parses both generic `import()` array examples with correct source locations, the TS/TSX/malformed controls retain their expected behavior, and each additional error has a recorded outcome or follow-up.
