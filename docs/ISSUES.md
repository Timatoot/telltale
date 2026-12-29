# Telltale Open Review Issues

**14 open issues** (11 ready to work on — 2 with scoped policy sub-decisions noted, 2 needing maintainer decision before implementation, 1 blocked upstream). **9 completed in the current batch** (see per-issue status lines; `REV-11` and `REV-23` completed their ready parts, with gated policy decisions still open).

> **How an agent should use this file:**
> - Work through ready items in priority order (High -> Medium -> Low). Do not implement items or sub-parts gated on an **Open Maintainer Decision** below without explicit maintainer sign-off. Resume `REV-4` once upstream grammar releases or the pending source examples become available.
> - After each fix, run:
>   - `go test -race -count=1 ./...`
>   - `golangci-lint fmt ./... && golangci-lint run ./... && golangci-lint run --build-tags=staticacceptance ./...`
>   - `opengrep validate ./internal/opengrep/rules && opengrep test ./internal/opengrep/rules` (for YAML rule changes)
>   - `bash scripts/check-acceptance.sh ./cmd/telltale TestStaticE2E` (and `TestHeldOutCorpus` / `TestSARIFSchema` / `TestP[012]ProbeSARIFSchema` / `-tags=integration` for final gates).
>
> **Locked Maintainer Decisions (Pre-Approved — Do Not Re-Ask):**
> 1. **`REV-4` (`go.mod` dependency freeze override):** Upgrading `github.com/tree-sitter/tree-sitter-typescript` (and `github.com/tree-sitter/go-tree-sitter` if required) in `go.mod` is **pre-approved** for `REV-4`.
>
> **Open Maintainer Decisions (Confirm Before Implementing Affected Parts):**
> 1. **`REV-10` (`TRANSPORT-MISSING-AUTH` policy calibration):** Decide whether loopback + Origin/Host validation should be downgraded below `medium` (currently fixed `Medium` and asserted in `internal/rules/transport_test.go:26-30, 62-64`) and whether unmounted `createMcpHandler` library helpers should be suppressed or downgraded. Mechanical auth-proof/wrapper/Fetch fixes in `REV-10` are ready independently.
> 2. **`REV-11` (`CMD-ARG-INJECTION` deduplication granularity):** Current dedup (`internal/rules/engine.go:295-306`) and frozen Schema `1.2` `TaintSinkFingerprint` (`internal/model/identity.go:140-142`) intentionally key on `(CallSpan, TaintedParameter)`. Decide whether to keep per-parameter findings or collapse to one per call. GitPython/`simple-git` sanitizer fixes in `REV-11` are ready independently.
> 3. **`REV-17` (Duplicate-file dedup layer & timeout short-circuiting):** Confirm Opengrep-layer content grouping with deterministic fan-out (preserves `Snapshot.Files` and hardlink tests in `internal/ingest/snapshot_test.go:455-547`) vs. ingest-layer deduplication (new `SkipReason`, changes snapshot contracts), and confirm whether to skip remaining rule shards for a file after an engine-reported `--timeout 15`.
> 4. **`REV-18` (Minified/vendored JS exclusion):** Excluding `src/.../*.min.js` contradicts `docs/architecture/static-pipeline.md:13` (anti-evasion contract), `docs/architecture/test-matrix.md:30`, and existing tests. Decide on a deterministic content-only heuristic and explicit skip/coverage semantics before changing ingestion.
> 5. **`REV-21` (`APP-DOM-XSS-OR-POSTMESSAGE` precision):** Narrowing wildcard `postMessage` (`window.parent.postMessage(..., "*")`) affects paired `APP-UNSAFE-INLINE-CSP` (`pkg/appaudit/audit.go:51-55`), `pkg/appaudit` unit tests, `testdata/fixtures/p1_apps/vuln/ui/main.html`, and live `telltale probe` (`internal/probe/apps.go:262, 278`). Confirm target detection scope (e.g., unvalidated inbound `message` handlers + DOM sinks vs. receiver-filtered outbound `postMessage`).
> 6. **`REV-23` (`analysis_limits.cross_file_helper_calls` self-calls):** Canonicalizing dotted Python modules to repo paths and compacting duplicates is ready, but suppressing same-file self-calls alters intentional diagnostics tested in `python/callchain_test.go`, `facts/callchain_test.go`, `typescript/callchain_test.go`, and breaks `cmd/telltale-sweep/sweep_test.go:689-760` (`--interfile=auto` Pass-2 escalation trigger). Confirm whether self-calls should stay.

---

## Summary

| Priority / Status | Open | IDs |
| :--- | --- | :--- |
| **Ready — High-Priority Gaps & False Positives** | 3 | `REV-6`, `REV-8`, `REV-10` |
| **Ready — Medium-Priority Gaps, Precision & Perf** | 5 | `REV-7`, `REV-14`, `REV-17`, `REV-19`, `REV-22` |
| **Ready — Low-Priority Gaps** | 3 | `REV-1`, `REV-2`, `REV-3` |
| **Needs Maintainer Decision** | 2 | `REV-18`, `REV-21` |
| **Blocked — Upstream Grammar & Source Access** | 1 | `REV-4` |
| **Completed (current batch; kept for reference)** | 9 | `REV-5`, `REV-9`, `REV-11`, `REV-12`, `REV-13`, `REV-15`, `REV-16`, `REV-20`, `REV-23` |

### Quick Index by Subsystem

| Subsystem / Package | Related Items |
| :--- | :--- |
| **TS/JS Extractor** (`internal/extract/typescript/`) | `REV-1`, `REV-4`, `REV-5`, `REV-6`, `REV-7`, `REV-8`, `REV-9`, `REV-10`, `REV-16` |
| **Python Extractor & Cross-File Facts** (`internal/extract/python/`, `internal/extract/facts/`, `internal/extract/ui.go`) | `REV-1`, `REV-5`, `REV-10`, `REV-20`, `REV-23` |
| **Opengrep Rules** (`internal/opengrep/rules/`) | `REV-11`, `REV-12`, `REV-14`, `REV-15`, `REV-16`, `REV-22` |
| **Opengrep Runner & Parser** (`internal/opengrep/`) | `REV-2`, `REV-3`, `REV-14`, `REV-17`, `REV-19`, `REV-22` |
| **Rules Engine & Model** (`internal/rules/`, `internal/model/`) | `REV-10`, `REV-11`, `REV-22`, `REV-23` |
| **Ingestion & Snapshot** (`internal/ingest/`) | `REV-17`, `REV-18`, `REV-20` |
| **Public Analyzers & Live Probe** (`pkg/skillaudit/`, `pkg/appaudit/`, `internal/audit/`, `internal/probe/`) | `REV-13`, `REV-20`, `REV-21` |
| **Sweep runner and reports** (`cmd/telltale-sweep/`, `internal/report/`) | `REV-1`, `REV-2`, `REV-3`, `REV-19`, `REV-23` |

---

## Ready

### REV-1 — Low — Clarify where diagnostics originate

- The sweep recorded one `opengrep:unresolved_taint_parameter` in `loglux__whatsapp-mcp-stream/src/tools/media.ts`. Telltale creates this diagnostic in `internal/extract/typescript/extractor.go` (and symmetrically in `internal/extract/python/extractor.go`) while processing engine results.
- Trace the diagnostic through the repository report and sweep summary. Document the distinction between the component generating the diagnostic and the engine named in the report. Preserve existing engine and reason values for consumers.
- **Close when** a synthetic regression case verifies the reported reason, incomplete coverage and summary count, and the reporting documentation explains the attribution.

### REV-2 — Low — Distinguish structured errors from process failures

- The sweep recorded one `opengrep:Stack overflow` in `digline__digline/src/digline/wire/run.py`. The label alone does not establish that the process crashed. Check the recorded exit status and output shape if available. Leave the cause unknown if that evidence is missing.
- Review existing cases in `internal/opengrep/runner_test.go` and `cmd/telltale-sweep/sweep_test.go`. Use synthetic subprocess output to cover gaps in `internal/opengrep/runner.go` and `parser.go`.

| Case | Expected result |
|---|---|
| Exit 0 or accepted partial exit 3 with valid JSON and a structured stack overflow error | Keep the diagnostic in `coverage.parse_errors` and report incomplete coverage. |
| Malformed JSON or missing required arrays | Reject the report even on exit 0 or 3. |
| Deadline, killed process or other fatal exit | Report a timeout or failure and never publish a successful report for that failed pass. |

- **Close when** tests distinguish these outcomes through the sweep summary, preserve warning handling and confirm that one failed repository does not prevent independent repositories from completing.

### REV-3 — Low — Document confirmed upstream parsing limits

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

- Factory helpers that return an object of bound registration methods (e.g., `createRegistrationContext(server)` returning `{ ...seed, registerTool, accountTool }`) fail extraction:
  - `analyzeRegWrappers` (`internal/extract/typescript/reg_wrapper.go:433-479`) and `observeWrapperCall` (`349-431`) only handle functions directly containing `server.registerTool`/`server.tool`, and returning wrapper functions inside a non-`module.exports` object literal marks them as escaped (`195-248, 304-347`).
  - `factoryReturnValue` (`internal/extract/typescript/patterns.go:88-167`) tracks only a server origin or single returned closure (`fnReturnedClosures`), not object properties holding bound functions/methods.
  - `valueDepth` (`internal/extract/typescript/extractor.go:2049-2063`) only preserves `serverOrigin` properties in `objOriginProps`, and `f.object(n)` (`annotations.go:18-65`) marks spread objects (`...seed`) incomplete without expanding `seed`.
  - `member()` (`extractor.go:1241-1250`) has no property-method lookup for `originFactoryCall`, so `context.registerTool(...)` falls through `propagateServers` (`server_prop.go:793-832, 1080-1208`) to `unresolved_server_receiver`, and custom wrapper methods like `context.accountTool(...)` produce zero facts.
- Add a bounded factory-returned object-property binding table (preserving spread-inherited and local bound registration methods), propagate it cross-file, and map property calls onto the concrete server argument at the factory call site.
- **Close when** synthetic same-file and cross-file fixtures covering `{ ...seed, registerTool, customTool }` factories extract all tools with accurate schemas, handlers, and zero `unresolved_server_receiver` gaps.

### REV-7 — Medium — Support class and ES private methods as registration wrappers

- Aliased SDK imports, `this.server = new SdkMcpServer(...)` field/constructor resolution (`internal/extract/typescript/extractor.go:1615-1848, 2029-2088`), private field/method indexing (`1489-1509, 1639-1655`), and direct `this.server.registerTool(...)` inside `#method` already work.
- **Confirmed gap:** `observeWrapperCall` (`internal/extract/typescript/reg_wrapper.go:349-431`) resolves `this.#registerTool(...)` to the private `method_definition` target, but `analyzeRegWrappers` (`reg_wrapper.go:461-464`) only accepts `function_declaration`, `function_expression`, and `arrow_function` owners—skipping `method_definition`. `expandLocalWrapperCalls` (`1619-1630`) therefore never expands `this.#registerTool(...)` calls and leaves the inner registration unexpanded (e.g., emitting `computed_name`).
- **Close when** `method_definition` (including `#private` methods) participates in bounded registration-wrapper analysis and synthetic fixtures verify `this.#registerTool(tool)` and regular `this.registerTool(tool)` expansion without false `computed_name` gaps.

### REV-8 — High — Support higher-order `CallTool` wrappers, conditional spreads, and template literal descriptions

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

- **Ready mechanical fixes (confirmed at HEAD):**
  1. **SDK v2 Fetch auth:** `transportNode` (`internal/extract/typescript/transports.go:26-39, 450-457`) does not inspect `{ fetch: ... }` object literals passed to `toNodeHandler`; `tsRequestHeaderRead` (`auth_middleware.go:107-173`) rejects `req.headers.get('authorization')`; `provenMiddlewareAuthFunction` (`713-765`) and `provenInlineRouteAuthGuard` (`1222-1296`) require `>= 3` / `>= 2` params (rejecting 1-arg Fetch `(req) => Response` handlers); and `rejectsAuthentication` (`transports.go:978-1030`) misses `new Response(..., { status: 401 })` (`new_expression`) and `Response.json(..., { status: 401 })` (options object as 2nd arg).
  2. **Express wrapper / imported or async auth helpers:** Direct calls to a `createMcpHandler`/`toNodeHandler`-bound variable inside a wrapper like `handleMcpRequest` are not linked (`transports.go:612-624` only links `.connect`/`.handleRequest`/`.handlePostMessage`), and `provenInlineRouteAuthGuard` / `provenRequestAuthPredicate` (`auth_middleware.go:97-105, 1133-1134, 1209-1296`, `auth_predicate.go:12`, `sinks.go:24-39`) reject imported helpers (`b.ref` without `b.handler`) and `async`/`await` helpers.
  3. **Conditional path-scoped middleware:** While `classifyAuthValue`/`tsRequestHeaderRead` already unwrap `.trim()`, `as` casts, and direct `?.` optional chaining, auth proofs still miss `&&` expressions (`auth_middleware.go:321-349`, `transports.go:407-411, 888-928`), `.split(' ')` + indexing (`auth_middleware.go:255-286`, `transports.go:831-876`), `.trim()`/`as` casts in `headerName`/`headerGuard`/`isOriginHeaderExpr` (`transports.go:397-414, 831-976`), `subscript_expression` (`!process.env["TOKEN"]`) in `authRejectConditionProof` (`auth_middleware.go:632-649`), and order-sensitive `app.use(...)` linking (`transports.go:715-807`).
  4. **Localhost origin/host helper recognition:** `LocalhostOriginMiddleware` / `localhostOriginValidation()` and factory-returned host/origin middleware (`app.use(localhostOriginValidation())`) or helper calls (`isLocalhostOrigin(origin)`) are not recognized/propagated (`transports.go:92, 514, 940-953`).
- **Gated on Open Maintainer Decision #1 (do not change without sign-off):**
  - Unmounted `createMcpHandler` library helpers unconditionally declare `streamable_http` sites (`transports.go:445-449, 701-707`, `extract/facts/transports.go:568-781`, `rules/transport.go:47-51`).
  - Loopback + Origin/Host severity calibration (`rules/transport.go:47-89`, `rules/engine.go:54`, `rules/transport_test.go:26-30, 62-64`).
- **Close when** positive (unauthenticated) and negative (authenticated) fixtures cover SDK v2 Fetch, Express wrapper + imported/async auth helper, conditional token-splitting middleware, and `localhostOriginValidation`, and any Decision #1 policy changes are synced to `docs/architecture/transport-and-oauth.md` and `internal/rules/transport_test.go`.

### REV-11 — High — Add GitPython / `simple-git` argument-injection sanitizers (`CMD-ARG-INJECTION`)

> **Status: Completed (ready part)** — merged on `main` (2026-12-29); dedup granularity left unchanged pending Open Maintainer Decision #2.

- **Confirmed sanitizer gaps (ready):**
  - `internal/opengrep/rules/python/cmd_arg_taint.yaml:41-54, 247-352` and `python/cmd_sinks_extra.yaml:584-689` omit all GitPython sinks (`$REPO.git.execute`, `git.Git(...).execute`, `$REPO.git.$METHOD`) from `.startswith("-")` and `re.fullmatch(...)` sanitizer branches, only match bare `if $CHECKED.startswith("-")` (not compound `if x and x.startswith("-")`), and do not model list-mutation filters (`+= [...]`, `.append(...)`).
  - Sanitizers couple the `if` guard to a direct sink in the same matched block (`python/cmd_arg_taint.yaml:247-352`, `python/cmd_sinks_extra.yaml:584-689`, `typescript/cmd_arg_taint.yaml:613-809`), dropping guards when a helper call sits between the check and sink (e.g., `git_show` -> `_resolve_show_revision` -> `repo.git.rev_parse`).
  - `-m`/`--message` safe-value sanitizers target only `subprocess`/`asyncio` (`python/cmd_arg_taint.yaml:101-119`, `cmd_sinks_extra.yaml:498-516`) and `child_process`/`execa` (`typescript/cmd_arg_taint.yaml:376-390`), omitting GitPython and TS `simple-git`; the generic f-string sanitizer (`python/cmd_arg_taint.yaml:232-246`) rejects multiline/quote-containing f-strings and bare variables.
  - Neither Python rule sanitizes non-option `.hexsha` commit-SHA properties (`python/cmd_arg_taint.yaml:71-352`, `cmd_sinks_extra.yaml:472-689`).
- **Gated on Open Maintainer Decision #2 (do not change without sign-off):**
  - `internal/rules/engine.go:295-306` deduplicates on `(CallSpan, TaintedParameter)` and `internal/model/identity.go:140-142` includes `param` in frozen Schema `1.2` `TaintSinkFingerprint`, so two tainted params on one call intentionally emit two findings.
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

- `copyFile` (`internal/ingest/snapshot.go:670-701`) writes every path independently without content hashing, so duplicate large files (`>= 64 KiB`) each enter `partitionPlanFiles` (`internal/opengrep/runner.go:287-323`) and spawn one `scanTask` per rule shard (`467-480`).
- When Opengrep hits `--timeout 15` (`runner.go:639`), `scanOutput.result` (`parser.go:500-509`) records a `ParseError` without returning a Go error, so `analyzeShardedPlan` (`runner.go:492-552`) keeps running all remaining shards for that file (and all duplicate copies) instead of skipping them, only deduplicating same-path diagnostics afterwards in `mergeResults` (`parser.go:627-661`).
- Note: `internal/ingest/snapshot_test.go:455-547` (`TestCandidateCount`, `TestSourceByteBudgets`, plus `205-217`) explicitly assert that hardlinked duplicates are copied independently into `Snapshot.Files`. Confirm **Open Maintainer Decision #3** (Opengrep-layer content grouping with deterministic match/diagnostic fan-out vs. ingest-layer dedup, plus post-timeout shard short-circuiting) before altering snapshot contracts.
- **Close when** duplicate files execute Opengrep once per unique content hash with deterministic per-path result/diagnostic fan-out, timed-out files avoid redundant remaining shard invocations (per Decision #3), and existing snapshot budget tests remain green.

### REV-19 — Medium — Cap global Opengrep subprocess concurrency in `telltale-sweep`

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

### REV-22 — Medium — Add PowerShell / `pwsh` Unicode single-quote escaping command-injection rule

- No PowerShell, `pwsh`, `-EncodedCommand`, or Unicode single-quote (`U+2018`–`U+201B`) command-injection rule or sanitizer exists anywhere in `internal/opengrep/` or `internal/rules/` (only `internal/extract/facts/contract.go:14` and `pkg/skillaudit/traps.go:25-26` list `powershell`/`pwsh` for contract/skill deny-sets).
- Add TypeScript/JS command-injection coverage in `internal/opengrep/rules/typescript/` for argv `powershell`/`pwsh` (and `-EncodedCommand` / `-Command`) sinks, ensuring weak ASCII-only escaping such as `.replace(/'/g, "''")` is not treated as a safe sanitizer (or explicitly flagged when Unicode single quotes `U+2018`–`U+201B` are unescaped, since PowerShell parses smart quotes as string delimiters). Wire prefilter tokens (`internal/opengrep/prefilter.go`), parser rule IDs/aliases (`internal/opengrep/parser.go`), rules catalog (`internal/rules/`), and docs.
- **Close when** `opengrep validate`, `opengrep test`, `TestOpengrepIntegration`, `TestSARIFSchema`, and `TestStaticE2E` pass with positive (weak `.replace(/'/g, "''")` / unescaped PowerShell argv) and negative (safe parameterization / full Unicode quote handling) fixtures.

### REV-23 — Low — Normalize and deduplicate `analysis_limits.cross_file_helper_calls`

> **Status: Completed (ready part)** — merged on `main` (2026-12-29); same-file self-calls remain unchanged pending Open Maintainer Decision #6.

- Python emits two identifier formats for the same target module: qualified calls set dotted `LimitModule` (`internal/extract/python/helpers.go:427-438`, e.g., `src.pkg.helper`), while imported class instances set repo-relative paths (`:357-364, 405-410`, e.g., `src/pkg/helper.py`). `internal/extract/facts/callchain.go:181` prefers `LimitModule` over `File` (`cmp.Or(e.LimitModule, e.File, fn.Path)`), so per-traversal `t.limits[module]` (`152-159`) does not collide and both entries are emitted. TypeScript always emits repo-relative paths.
- `internal/model/report.go:442-444` sorts `CrossFileHelperCalls` without `slices.Compact` (and `internal/model/report_test.go:49-53, 135-137` currently asserts duplicates are preserved). Terminal/JSON/HTML reporters and `cmd/telltale-sweep/report.go:29, 71, 113, 149` consume the raw slice length, inflating sweep `Helper calls` counts.
- **Ready part:** Prefer canonical repo-relative `e.File` over dotted `LimitModule` when both are available, and compact duplicates globally after sorting before sweep summarization and rendering (updating `report_test.go` and affected Python expected-string tests).
- **Gated on Open Maintainer Decision #6:** Same-file self-calls (`python/helpers.go:388, 444-445`, `facts/callchain.go:181`) are explicitly asserted in `python/callchain_test.go:70-87`, `facts/callchain_test.go:12-38`, `typescript/callchain_test.go:167-185, 251-265`, and actively trigger `--interfile=auto` Pass-2 escalation in `cmd/telltale-sweep/runner.go:205` (`sweep_test.go:689-760`). Do not suppress self-calls without Decision #6 approval.
- **Close when** duplicate and dual-format entries are normalized and compacted deterministically across audit reports and `telltale-sweep` summaries, with self-call behavior matching Decision #6.

---

## Needs Maintainer Decision

### REV-18 — Medium (needs decision) — Minified/vendored JS inside source trees (`src/.../jquery.min.js`)

- `LanguageForPath` (`internal/ingest/snapshot.go:47-63`) ingests all `.js`/`.jsx`/`.mjs`/`.cjs` files without `.min.` or bytes-per-line filtering. `walk` (`345-371`) unconditionally skips `node_modules`/`vendor`/`public`/`docs` and conditionally defers `dist`/`build`/`out` per parent subtree (dropping them only when non-build source files exist in that subtree), so vendored minified assets like `src/.../jquery.min.js` (up to `1 MiB`) survive into ingestion and Opengrep scanning.
- **Explicit contract conflict (Open Maintainer Decision #4):** `docs/architecture/static-pipeline.md:13` intentionally forbids filename-based `*.min.js` exclusion for anti-evasion, `docs/architecture/test-matrix.md:30` requires a `1 MiB` minified JS test, and `internal/ingest/snapshot_test.go:70-110`, `internal/extract/typescript/hostile_test.go:38-46`, and `cmd/telltale/main_test.go:403-459` explicitly assert `.min.js` inclusion.
- **Close when** a maintainer approves a deterministic content-based heuristic and explicit skip/coverage semantics (or closes as won't-fix), and `docs/architecture/static-pipeline.md`, `test-matrix.md`, ingestion code, and tests are updated consistently.

### REV-21 — Medium (needs decision) — Refine `APP-DOM-XSS-OR-POSTMESSAGE` precision for `postMessage`

- `findWildcardPostMessages` (`pkg/appaudit/html.go:36, 198-219`) flags every `.postMessage(x, '*')` / `.postMessage(x, "*")` call regardless of receiver, causing false positives on legitimate MCP App host messaging like `window.parent.postMessage({jsonrpc:"2.0",...}, "*")`. There is currently no detection of unvalidated inbound `message` event handlers (`addEventListener("message", ...)` / `onmessage` without `event.origin` validation).
- **Blast radius (Open Maintainer Decision #5):** Every `APP-DOM-XSS-OR-POSTMESSAGE` match sets `result.sink = true` (`pkg/appaudit/html.go:79`), which also triggers `APP-UNSAFE-INLINE-CSP` whenever `hasUnsafeInline(effectiveMeta)` is true (`pkg/appaudit/audit.go:51-55`, `csp.go:162-183`). Existing tests (`pkg/appaudit/appaudit_test.go:176-177, 391-402`), `testdata/fixtures/p1_apps/vuln/ui/main.html`, and live `telltale probe` (`internal/probe/apps.go:262, 278`, `p1_e2e_test.go:63`) explicitly assert and share this behavior.
- **Close when** Decision #5 confirms the desired `postMessage` / inbound-handler policy, `pkg/appaudit` is updated with positive/negative fixtures (including safe `window.parent.postMessage` vs. unvalidated inbound `message` handlers and DOM sinks), and `internal/probe`, `p1_apps` fixtures, and docs are synced.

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
