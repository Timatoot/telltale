# `telltale` Extractor Upgrade — TypeScript/JS One-Hop Routers, Loop Unrolling & Return-Object Handlers Plan

> **Execution Track:** Tier 1 — TypeScript/JS Track B (**prerequisite:** [PLAN_EXTRACT_TS_SDK_WRAPPERS.md](PLAN_EXTRACT_TS_SDK_WRAPPERS.md) Slice 1 & Slice 3; **parallelizable with** [PLAN_EXTRACT_PYTHON_DISCOVERY.md](PLAN_EXTRACT_PYTHON_DISCOVERY.md)).
> **Target implementers:** Autonomous implementation agents (e.g., DeepSeek Flash). Execute slices strictly in dependency order. All tests must remain 100% offline, deterministic, and race-free.

---

## Agent Execution Protocol (Read Before Coding)

1. **Scope discipline & explicit Tier 3 exclusions:**
   - Implement ONLY the files and contracts listed in the active slice.
   - **Never chase Tier 3 patterns:** Do NOT attempt to resolve side-effect plugin registries (`registerAdapter()` × `OP_SPECS` in `affiliatemcp`), CLI-metadata runtime tool synthesis (`fontego-app`), or JS `Proxy` variadic `...args` interception (`bootpay-mcp`). Genuine dynamic listings and loops MUST continue emitting `unresolved_listing` / `loop_registration`.
   - Respect `docs/SPEC.md` §6 (Explicit Non-Goals): zero target code execution, zero network calls, zero new dependencies.
2. **CST-free cross-file invariant (SACRED):**
   - No `*sitter.Node`, cursor, or source byte slice may survive `sourceFile.parse()` into `moduleSummary` or Phase 3 linking.
   - All cross-file resolution (array factories, category objects, handler tables, handler return objects, delegated routers) MUST cap depth at **4**, enforce an active visited-symbol cycle set, cap unrolled collections at **128** items, respect `f.mutated` / `f.mutatedImports` mutation invalidation, charge `moduleSummary.remaining`, and iterate maps in sorted key order (`slices.Sorted`).
3. **Honest evidence & fingerprint stability:**
   - Partial static + dynamic spreads (`[...tools, ...dynamicFn()]`) MUST retain every static tool AND still emit `unresolved_listing` for the dynamic spread (keeping `--strict` honest).
   - Never drop Opengrep sinks inside handler wrappers (`wrap(t.run)` or `async (args) => ... return await handler(args)`).
   - Preserve existing Schema `1.2` / `1.3` fingerprints on all unaffected findings.
4. **Linter & Go invariants (`.golangci.yml` v2):**
   - Wrap errors with `%w`; compare via `errors.Is`/`errors.As` (`errorlint`).
   - Every slice must pass:
     ```bash
     CGO_ENABLED=1 go test -race -count=1 ./internal/extract/typescript/... ./internal/audit/... ./internal/rules/...
     golangci-lint fmt ./... && golangci-lint run ./...
     ```

---

## Goal Description

Extend `telltale`'s existing v6 TypeScript/JavaScript static router, lookup-table, and loop-unrolling engine by exactly one bounded hop across the four real-world patterns that caused the largest misses in corpus sweeps:

1. **Low-Level `setRequestHandler` String Methods, `.map(...)` Projections, Guarded `switch`/Delegation & Multi-Entrypoint Dedup (Slice 1):**
   - Recognize raw string method names `'tools/list'` and `'tools/call'` (plus `'resources/list'`, `'resources/read'`, `'resources/templates/list'`) in `Server.setRequestHandler(...)` (`apify/apify-mcp-server` stateless 2026-07-28 server).
   - Support `.map(...)` projections on static/imported/spread tool arrays (`allTools.map(tool => ({ name: tool.name, description: tool.description, inputSchema: ... }))` in `kawacode-ai/kawa.mcp`, and `[...tools, ...dynamic()].map(...)` in `flowdot-llc/mcp-server`).
   - Relax `dispatch` and `observeRouterCallAt` to handle `switch (name)` / `switch (request.params.name)` inside simple guard blocks, `if`-guarded delegated router calls (`if (cond) return dispatchToolCall(api, request, extra)`), `request.params` forwarding, and 2-level destructured params `({ params: { name, arguments: args } })`.
   - Deduplicate identical tools materialized from the same `DeclarationLocation` + `Name` across multiple entrypoints (`keenableai/keenable-mcp` emitting 6 tools instead of 3).
2. **Factory-Returned Literal Arrays, `Object.freeze`, Category Objects & Computed-Key Tables (Slice 2):**
   - Recognize `"run"` (`amado2k5/cookwala`) and `"call"` (`apify/apify-mcp-server`) as descriptor handler field names alongside `{"handler", "execute", "callback", "fn"}`.
   - Fix `isSimpleInlineListingArray` and `ftResolveStaticArrayDepth` to unwrap `Object.freeze(...)` and resolve local/imported array-returning factory functions (`buildTools(cat)` in `cookwala`) returning literal/ternary/concat arrays (depth ≤ 4, cap ≤ 128).
   - Support static category-array objects (`export const toolCategories = { actors: [...], docs: [...] } satisfies Record<string, ToolEntry[]>`) via member access (`toolCategories.actors`), `Object.values(toolCategories).flat()`, and `.flatMap(...)` (`apify`).
   - Support computed constant keys (`[BUILTIN_TOOL_EXECUTE_SQL]`) in object-map tool/metadata tables (`declarative.go`, `ts_gaps.go`) and 1-hop `createHandler` factory fields (`bytebase/dbhub`).
3. **Loop Handler-Wrapping Pass-Throughs & Indexed Lookup Tables Inside Loops (Slice 3):**
   - Allow static `for..of` / `.forEach` registration loops to track simple straight-line local `const` aliases inside loop bodies (`const handler = HANDLERS[tool.name]; const shapes = MCP_TOOL_SHAPES[tool.name]`), index same-file/imported immutable lookup tables keyed by `tool.name` (`HANDLERS[tool.name]`, `MCP_TOOL_SHAPES[tool.name].inputShape`, `OUTPUT[t.name]` in `cuehuman/mcp-server`), and unwrap 1-hop handler-wrapping pass-throughs (`wrap(t.run)` in `cookwala`, `withErrorHandling(handler)`, and `async (args, extra) => { ... return await handler(args, extra, ctx); }` in `cuehuman`).
4. **Cross-File Return-Object Member Resolution for Tool Handlers (Slice 4):**
   - Resolve `const reads = makeReadHandlers(...); server.registerTool("list_escrows", ..., reads.list_escrows)` (`escro-ai/escro.ai`, 14 `unresolved_handler` hits) and `import { handlers } from "./tools"; server.registerTool("x", ..., handlers.foo)` via CST-free `handlerObjectExports` / `handlerFactoryExports` (depth ≤ 4, cap ≤ 128 properties per object, cycle-checked, mutation-invalidated), restoring full Opengrep taint & call-chain attribution!
5. **Synthetic Fixtures, Regression Gate & Living Docs Sync (Slice 5).**

---

## Confirmed Decisions

> [!NOTE]
> 1. **Raw String `setRequestHandler` Methods (Slice 1):** On a proven `lowServer` (or `McpServer.server`) receiver, treat string literals `"tools/list"`, `"tools/call"`, `"resources/list"`, `"resources/read"`, and `"resources/templates/list"` (and `z.object({ method: z.literal("tools/list") })` equivalents) identically to `ListToolsRequestSchema`, `CallToolRequestSchema`, etc. Do NOT match arbitrary non-MCP event emitters (`emitter.setRequestHandler(...)`).
> 2. **`.map(...)` Projection Semantics (Slice 1):** When a `ListTools` handler returns `expr.map(t => ({ name: t.name, ... }))` (or `expr.map((tool) => helper(tool))` where the projection preserves `t.name`), resolve `expr` via `buildToolListExpr` and project the underlying static descriptors (retaining each descriptor's `name`, `description`, `inputSchema`, `annotations`, and `DeclarationLocation`, and preserving any `unresolved_listing` gap from opaque spreads inside `expr`). If `.map(...)` transforms `t.name` dynamically (e.g., `` `${prefix}_${t.name}` `` with non-constant `prefix`), fail closed with `unresolved_listing`.
> 3. **Multi-Entrypoint Deduplication Rule (Slice 1):** Deduplicate materialized tools across entrypoints ONLY when two `ToolFact`s share the exact same `(Name, DeclarationLocation)` AND both have identical handler identity (both unresolved, or identical handler `SourceLocation`). When two entrypoints register the same descriptor name with *different* handlers, keep both distinct entries so neither handler's taint is lost!
> 4. **Loop Handler Wrapper Safety (Slice 3):** Inside a static-array loop, unwrapping `wrap(t.run)` or `async (args, extra) => { ... return await handler(args, extra, ctx); }` MUST reuse the exact `matchHandlerWrapperCall` / `matchForwardingCallback` safety rules from `reg_wrapper.go`:
>    - If the outer arrow wrapper performs a benign guard (e.g., `if (!deps.apiKeyPresent) return { isError: true, ... }; return await handler(args, extra, ctx);`) and contains zero Opengrep sinks, attribute the inner `handler` body directly with `args` mapped to slot 1!
>    - If the outer arrow wrapper itself contains an Opengrep sink, attribute BOTH the wrapper body and (via call edge) the inner handler—never discard sinks!
> 5. **Return-Object Handler Summary Bounds (Slice 4):** `handlerFactoryExports` summarizes an exported (or local) function returning an object literal `{ propA: async (args) => ..., propB: localFn }` ONLY when all return statements return object literals (single return or consistent key set) and property count ≤ 128. Mutated returned objects (`reads.list_escrows = other`) invalidate that binding via `f.mutated` and fail closed to `unresolved_handler`.

---

## Architecture Dependency Graph

```mermaid
flowchart TD
    P1["PLAN_EXTRACT_TS_SDK_WRAPPERS (Slices 1 & 3)"]
    S1["Slice 1: Raw setRequestHandler Strings, .map() Projections, Guarded switch & Dedup"]
    S2["Slice 2: Factory Arrays, Object.freeze, Category Objects & Computed-Key Tables"]
    S3["Slice 3: Loop Handler-Wrapping & Indexed Lookup Tables in Loops"]
    S4["Slice 4: Cross-File Return-Object Member Resolution for Tool Handlers"]
    S5["Slice 5: Fixtures, Regression Gate & Docs Sync"]

    P1 --> S1
    P1 --> S2
    S2 --> S3
    S1 --> S5
    S3 --> S5
    S4 --> S5
```

*Parallelization notes:* Slice **4** (`escro-ai` return-object handlers) is largely independent of Slices **1–3** and can be implemented in parallel with them (coordinating cleanly on `imports.go`).

---

## Risk & Edge-Case Traceability Matrix

| Risk ID | Area & Risk Summary | Covered In Slice(s) |
| :--- | :--- | :--- |
| **TSR-RISK-01** | **Projection / Spread Dishonesty:** `.map(...)` on `[...staticTools, ...dynamicTools()]` silently dropping the `unresolved_listing` gap for `dynamicTools()`, or projecting a `.map(...)` callback that rewrites `tool.name` dynamically into stale names. | Slice 1, Slice 5 |
| **TSR-RISK-02** | **Over-Aggressive Multi-Entrypoint Deduplication:** Dropping a real vulnerable handler when two entrypoints reuse the same `TOOLS` descriptor array but bind *different* `CallTool` handlers (must check handler identity before deduplicating!). | Slice 1, Slice 5 |
| **TSR-RISK-03** | **Category-Object / Factory-Array Infinite Recursion or Over-Cap Explosion:** Cyclic `toolCategories` references or `buildTools()` calling itself; arrays > 128 items silently truncating instead of emitting `unresolved_listing` / `loop_registration`. | Slice 2, Slice 5 |
| **TSR-RISK-04** | **Loop Wrapper Sink Loss or Mis-Indexed Tables:** Dropping sinks in an inline `async (args) => { exec(args.x); return handler(args); }` loop wrapper; unrolling a mutated `HANDLERS` map (`HANDLERS[k] = ...`) or `MCP_TOOL_SHAPES` with duplicate/ambiguous keys. | Slice 3, Slice 5 |
| **TSR-RISK-05** | **Return-Object Handler Stale/Mutated Bindings or CST Leaks:** Retaining `*sitter.Node` in `handlerFactoryExports`; resolving a mutated returned handler map (`reads.foo = evil`); confusing `reads.foo` with a registration wrapper table (`wrapperTable`). | Slice 4, Slice 5 |
| **TSR-RISK-06** | **Determinism & Existing Fingerprint Regressions:** Non-deterministic map iteration in category-object flattening, computed-key tables, or handler-factory export linking; altering existing v1–v7 `ToolID`s or fingerprints. | Slice 1–5 |

---

## Proposed Changes (Vertical Slices)

### Slice 1: Raw `setRequestHandler` Strings, `.map(...)` Projections, Guarded `switch` & Entrypoint Dedup

- **Depends on:** `PLAN_EXTRACT_TS_SDK_WRAPPERS` Slice 1
- **Implementation checklist:**
  - [x] `[MODIFY]` `internal/extract/typescript/patterns.go`:
    - In `registrationCall` (`:223-260`): for `method == "setRequestHandler"` on a `lowServer`/`server` receiver, if `f.value(first(args), env).role == unknown`, check `f.constString(first(args), env)`: map `"tools/list"` -> `listSchema`, `"tools/call"` -> `callSchema`, `"resources/list"` -> `listResourcesSchema`, `"resources/read"` -> `readResourceSchema`, `"resources/templates/list"` -> `listResourceTemplatesSchema` (`apify` stateless server).
    - In `dispatch` (`:637-656`): allow `switch_statement` and `if_statement` dispatch blocks inside top-level `if` guards (e.g., `if (!initialized) throw ...; switch (name) { ... }` or `if (cond) { switch (name) { ... } }`, bounded statement walk depth ≤ 2 inside `fnBody`) as well as `try { ... }`.
    - In `dispatch` (`:730-755`): support `if (name == "...")` alongside `===` when LHS is the proven request name variable.
  - [x] `[MODIFY]` `internal/extract/typescript/ts_gaps.go`:
    - In `buildCallToolListExpr` (`:414-433`, `case "map":`): extend beyond `f.objectCollectionCalls` to ANY receiver expression that resolves via `buildToolListExpr` (`allTools.map(tool => ({ name: tool.name, description: tool.description, inputSchema: ... }))`, `[...tools, ...dynamic()].map(...)`).
    - Validate that the `.map(...)` callback either passes through `tool.name` (literal identity projection of the parameter's `.name` field) OR delegates to a benign projection helper (`getToolPublicFieldOnly(tool, ...)` whose single return projects `tool.name` unchanged); otherwise return `nil` (fail closed to `unresolved_listing`, `[TSR-RISK-01]`).
  - [x] `[MODIFY]` `internal/extract/typescript/routers.go` & `internal/extract/typescript/sinks.go`:
    - In `observeRouterCallAt` (`routers.go:1380-1522`):
      - Allow `routerDelegate` inside simple `if` guard branches (`allowIfGuard = true`, matching `tableDispatch`).
      - Recognize `request.params` (`reqParamsOwner != 0`) forwarded as an argument to a delegated router (e.g., `dispatchToolCall(api, request.params)`), matching the callee's destructured `{ name, arguments: args }` parameter.
      - Support 2-level nested destructuring in `bindInputs` (`sinks.go:859-893`): `async ({ params: { name, arguments: args } }) => ...`.
  - [x] `[MODIFY]` `internal/extract/typescript/extractor.go` (post-merge deduplication before returning `facts.Result`):
    - Deduplicate identical `ToolFact`s across entrypoints when `(t.Name, t.DeclarationLocation)` match AND handler identity matches (both have `SourceLocation == nil` and identical `unresolved_dispatch`, OR both point to the exact same `SourceLocation` and `Parameters`), preserving the earliest sorted `ToolID` (`[TSR-RISK-02]`).
    - Deduplicate duplicate `UnresolvedRegistration{Reason: "unresolved_dispatch"}` entries pointing to the exact same `(Path, Line)` when the duplicate tool was collapsed (`keenableai`).
  - [x] `[MODIFY]` `internal/extract/typescript/patterns_test.go`, `internal/extract/typescript/listing_regression_test.go`:
    - Positive & negative tests for:
      - `server.setRequestHandler("tools/list", ...)` + `server.setRequestHandler("tools/call", ...)` (`apify` stateless pattern) with sink attribution.
      - `allTools.map(tool => ({ name: tool.name, description: tool.description, inputSchema: ... }))` + `switch (name)` inside `CallToolRequestSchema` (`kawacode-ai` pattern).
      - `[...tools, ...dynamicFn()]` + delegated `dispatchToolCall(api, request, extra)` with `request` in 2nd param + `switch (name)` (`flowdot-llc` pattern), verifying all static tools extract AND `unresolved_listing` is retained for `dynamicFn()` (`[TSR-RISK-01]`).
      - Two entrypoints returning `{ tools: TOOLS }` with identical unresolved/same handler dedup to 3 tools, while two entrypoints with *different* handlers keep both (`[TSR-RISK-02]`).

#### Verification
```bash
CGO_ENABLED=1 go test -race -count=1 ./internal/extract/typescript/...
golangci-lint run ./internal/extract/typescript/...
```

---

### Slice 2: Factory-Returned Literal Arrays, `Object.freeze`, Category Objects & Computed-Key Tables

- **Depends on:** `PLAN_EXTRACT_TS_SDK_WRAPPERS` Slice 3 (for `+` / constant folding in keys)
- **Implementation checklist:**
  - [x] `[MODIFY]` `internal/extract/typescript/routers.go`, `declarative.go`, `factory_loop.go`, `ts_gaps.go`:
    - Add `"run"` and `"call"` to recognized descriptor handler field names everywhere `{"handler", "execute", "callback", "fn"}` is matched (`routers.go:303, :1032, :1073, :2030`, `declarative.go:246`, `factory_loop.go:436`).
    - Fix `isSimpleInlineListingArray` (`routers.go:661-681`): return `false` when any element is a `call_expression` (such as `Object.freeze({...})`) so `listing()` routes through `buildToolListExpr` which already unwraps `Object.freeze(...)`.
    - In `ftResolveStaticArrayDepth` (`factory_loop.go:237-301`): unwrap `Object.freeze([...])` and resolve local/imported `call_expression` array factories (`buildTools(cat)`) via `buildFunctionToolResultExpr` / `fnToolExports` (depth ≤ 4, cap ≤ 128).
    - In `ts_gaps.go:313-331` (`looksLikeStaticToolReturn`): extend exported array-factory recognition beyond bare `"array"` / `"object"` to also accept `Object.freeze([...])`, `[...a, ...b]`, `a.concat(b)`, and ternary array expressions (rejecting mutated push-built arrays cleanly).
  - [x] `[MODIFY]` `internal/extract/typescript/routers.go` & `internal/extract/typescript/ts_gaps.go`:
    - **Category-array objects (`apify` `toolCategories`):**
      - Define CST-free `toolCategoryMapExport` (`map[string]*toolListExpr`, capped at 64 categories, 128 total descriptors) on `moduleSummary` for immutable objects whose property values resolve via `buildToolListExpr` (`export const toolCategories = { actors: [...], docs: [...] } satisfies Record<string, ToolEntry[]>`).
      - Support `toolCategories.actors` in `buildToolListExprInClass` `case "member_expression":` (`routers.go:340-348`, same-file and imported, depth ≤ 4).
      - Support `Object.values(toolCategories).flat()` and `Object.values(toolCategories).flatMap(...)` (plus `.flat()` on static array-of-arrays) in `buildCallToolListExpr` (`ts_gaps.go:402-482`), flattening deterministically in sorted category/declaration order under the shared 128-descriptor cap (`[TSR-RISK-03]`).
  - [x] `[MODIFY]` `internal/extract/typescript/annotations.go`, `declarative.go`, `ts_gaps.go`, `routers.go`:
    - **Computed constant keys in tool/handler/metadata tables (`bytebase/dbhub`):**
      - Add a bounded helper `objectWithComputedKeys` (used by `declarative.go:buildToolObjectMapExpr`, `ts_gaps.go:buildRecordCollectionToolList`, and `routers.go:buildHandlerMapProperty`) that resolves `computed_property_name` keys via `constString` / `buildConstExpr` (same-file or imported string constant, depth ≤ 4), marking incomplete ONLY if a computed key fails to resolve or duplicates an existing key.
      - Support `"createHandler"` as a 1-hop handler factory property in `buildHandlerMapProperty` / `buildToolDesc`: when `createHandler` points to a local or imported function (depth ≤ 4) whose body returns a single inner async/sync handler function (`return async (args, extra) => ...`), summarize that inner returned handler's `bodySummary` cleanly!
  - [x] `[MODIFY]` `internal/extract/typescript/declarative_tools_test.go`, `internal/extract/typescript/patterns_test.go`:
    - Positive & negative tests for:
      - `buildTools(cat)` returning literal array of `{ name, description, shape, run }` (`cookwala`).
      - `Object.freeze({ name: HELPER_TOOLS.DOCS_SEARCH, inputSchema, call: async ... })` inside `export const toolCategories = { docs: [searchApifyDocs] } satisfies Record<string, ToolEntry[]>` consumed via `toolCategories.docs` and `Object.values(toolCategories).flat()` (`apify`).
      - `{ [BUILTIN_TOOL_EXECUTE_SQL]: { inputSchema, createHandler: createExecuteSqlToolHandler } }` (`dbhub`) resolving computed key + 1-hop returned handler + taint attribution.
      - Negative controls: cyclic factory / >128 flattened category tools / mutated `toolCategories` / non-constant computed key fail closed cleanly (`[TSR-RISK-03]`).

#### Verification
```bash
CGO_ENABLED=1 go test -race -count=1 ./internal/extract/typescript/...
golangci-lint run ./internal/extract/typescript/...
```

---

### Slice 3: Loop Handler-Wrapping Pass-Throughs & Indexed Lookup Tables in Loops

- **Depends on:** Slice 2
- **Implementation checklist:**
  - [x] `[MODIFY]` `internal/extract/typescript/routers.go` (`matchStaticLoopReg` `:2108-2244` & `resolvePendingListingsAndLoops` `:847-863`):
    - **Straight-line loop-body `const` bindings (cap ≤ 16 bindings per loop body):**
      - Before classifying the `registerTool`/`tool` arguments inside a `for (const tool of TOOLS)` or `TOOLS.forEach(...)` body, scan direct `lexical_declaration` (`const`) statements in the loop body preceding the registration call:
        - `const handler = HANDLERS[tool.name]` -> `loopBindingIndexedHandler{tableExpr, keyField: "name"}`
        - `const shapes = MCP_TOOL_SHAPES[tool.name]` -> `loopBindingIndexedSchemaTable{tableExpr, keyField: "name"}`
        - `const out = OUTPUT[t.name]` -> tracked as optional metadata without rejecting the loop.
      - Ignore benign guard statements (`if (!handler) throw new Error(...)`, `if (!shapes) throw ...`).
    - **Indexed static lookup tables inside loops (`cuehuman/mcp-server`):**
      - Resolve `HANDLERS[tool.name]` (via same-file or imported immutable `handlerMapExpr`) and `MCP_TOOL_SHAPES[tool.name].inputShape` / `MCP_TOOL_SHAPES[tool.name]` (via a new CST-free `schemaTableExport` mapping literal/const tool names -> `*schemaExpr`, capped at 128 entries, depth ≤ 4, mutation-invalidated).
      - Also allow extra benign config keys in `arg1` (such as `outputSchema`, `_meta`, `title`, `description`, `inputSchema`, `annotations`, including `z.object(t.shape).strict()` and `{ title: t.title, ...t.annotations }`) without rejecting the loop when `name`, `inputSchema`, and `handler` resolve cleanly.
    - **1-hop handler-wrapping pass-throughs in loops (`cookwala`, `cuehuman`):**
      - Extend `classifyLoopExpr` (`routers.go:2049-2070`) for the handler argument (`arg2`) to accept:
        1. Direct 1-level wrapper call `wrap(t.run)` / `withErrorHandling(handler)` where the wrapped arg resolves to `loopFieldHandler` or `loopBindingIndexedHandler` and `wrap` is a clean pass-through wrapper (reusing `matchHandlerWrapperCall` safety rules; if `wrap` is imported/unknown, still bind the inner `t.run` / `handler` if `wrap` is a single-arg call passing only `t.run` / `handler`, OR attach `wrap`'s sinks if local!).
        2. Inline forwarding arrow/function callback `async (args, extra) => { if (!deps.apiKeyPresent) return { isError: true, ... }; return await handler(args, extra, ctx); }` where `handler` is `loopFieldHandler` or `loopBindingIndexedHandler` and `args` (slot 1) is forwarded to `handler`'s first argument (reusing `matchForwardingCallback` safety rules so any sink inside the outer arrow is NEVER dropped, `[TSR-RISK-04]`).
  - [x] `[MODIFY]` `internal/extract/typescript/rev8_test.go` & `internal/extract/typescript/patterns_test.go`:
    - Positive & negative tests for:
      - Full `cookwala` loop: `const tools = buildTools(cat); for (const t of tools) server.registerTool(t.name, { title: t.title, description: t.description, inputSchema: z.object(t.shape).strict(), annotations: { title: t.title, ...t.annotations } }, wrap(t.run));` -> all tools extracted with schemas, descriptions, annotations, and Opengrep taint on `t.run`!
      - Full `cuehuman` loop: `for (const tool of MCP_TOOLS) { const handler = HANDLERS[tool.name]; const shapes = MCP_TOOL_SHAPES[tool.name]; server.registerTool(tool.name, { ..., inputSchema: shapes.inputShape }, async (args, extra) => { if (!deps.apiKeyPresent) return ...; return await handler(args, extra, ctx); }); }` -> all tools extracted with schemas and taint attribution!
      - Negative controls: mutated `HANDLERS` map, outer arrow containing its own sink (`execSync(args.cmd)`), dynamic `getTools()` iterable, and >128-item loop fail closed honestly (`[TSR-RISK-04]`).

#### Verification
```bash
CGO_ENABLED=1 go test -race -count=1 ./internal/extract/typescript/... ./internal/rules/...
golangci-lint run ./internal/extract/typescript/...
```

---

### Slice 4: Cross-File Return-Object Member Resolution for Tool Handlers (`escro-ai/escro.ai`)

- **Depends on:** `PLAN_EXTRACT_TS_SDK_WRAPPERS` Slice 1
- **Parallelizable with:** Slices 1, 2, 3 (coordinate on `imports.go` struct fields)
- **Implementation checklist:**
  - [x] `[CREATE]` `internal/extract/typescript/handler_object.go`:
    - Define CST-free summary types on `moduleSummary`:
      - `handlerObjectExports map[string]map[string]*bodySummary` (for `export const handlers = { list_escrows: async (...) => ... }`, cap ≤ 128 props per object).
      - `handlerFactoryExports map[string]map[string]*bodySummary` (for `export function makeReadHandlers(...) { return { list_escrows: async (...) => ... }; }`, cap ≤ 128 props per factory, supporting arrow/function expressions, object shorthand `{ list_escrows }`, and `method_definition`s inside the returned object literal).
      - Respect `f.mutated` / `f.mutatedImports`: mutated objects or factory return vars are never published.
      - Support barrel re-exports (`export { makeReadHandlers } from "./tools"`, `export * from "./tools"`) up to `maxReExports = 4` with cycle detection and `m.remaining` budget charging.
    - Helper `resolveHandlerObjectProp(index, ref, prop, depth, seen) (*bodySummary, string)` resolving both direct exported objects (`handlers.list_escrows`) and factory-call return objects (`const reads = makeReadHandlers(...); reads.list_escrows`).
  - [x] `[MODIFY]` `internal/extract/typescript/extractor.go`, `patterns.go`, `imports.go`:
    - In `extractor.go:1320-1323` (`member`): when accessing `obj.prop` where `obj` has `originFactoryCall` (e.g., `const reads = makeReadHandlers(...)`) OR `obj` is an imported named object (`import { handlers } from "./tools"`), preserve a pure-Go `handlerObjRef{kind: handlerObjFactory | handlerObjConst, ref: importRef, prop: prop}` on the `binding` (distinct from `wrapperTable` so they never collide, `[TSR-RISK-05]`).
    - Check `f.mutated[obj.initNodeID]` so `reads.list_escrows = other` invalidates `reads` cleanly (`[TSR-RISK-05]`).
    - In `imports.go:406-411` (`handlerReference`) & `:829-838` (`link`): store `handlerObjRef` on `handlerRef`; during `link()`, when `ref.objProp != ""`, resolve via `resolveHandlerObjectProp(...)` BEFORE `joinBodyPos` and `propagate`, populating `tool.SourceLocation`, merging `handlerASTParams` if needed, attributing Opengrep sinks & call chains, and eliminating `unresolved_handler`!
  - [x] `[CREATE]` `internal/extract/typescript/handler_object_test.go`:
    - Positive & negative tests covering:
      - Cross-file `const reads = makeReadHandlers(api); server.registerTool("list_escrows", { inputSchema }, reads.list_escrows)` (and `makeWriteHandlers` with a vulnerable `SSRF-UNRESTRICTED-URL` / `CMD-INJECTION` handler inside `./tools.ts`) -> zero `unresolved_handler`, exact `SourceLocation` in `tools.ts`, and full taint attribution!
      - Barrel re-export chain (`index.ts` -> `tools/index.ts` -> `tools/read.ts`, depth 3).
      - Plain exported handler object (`export const handlers = { run: async ({ cmd }) => execSync(cmd) }`).
      - Same-file factory returning handler object (`const h = makeHandlers(); server.registerTool("x", ..., h.run)`).
      - Negative controls: missing property (`reads.nonexistent`), mutated object (`reads.list_escrows = x`), factory returning conditional non-object, depth > 4, and >128 properties all emit `unresolved_handler` cleanly (`[TSR-RISK-05]`).

#### Verification
```bash
CGO_ENABLED=1 go test -race -count=1 ./internal/extract/typescript/... ./internal/audit/...
golangci-lint run ./internal/extract/typescript/...
```

---

### Slice 5: Synthetic Fixtures, Regression Tests & Living Docs Sync

- **Depends on:** Slices 1, 2, 3, 4
- **Implementation checklist:**
  - [x] `[CREATE]` Positive and negative synthetic fixtures under `testdata/fixtures/ts_routers_handlers/` (covering `allTools.map(...)` + `switch (name)` + delegated `dispatchToolCall(api, request)`, `buildTools(cat)` + `wrap(t.run)`, `Object.freeze` + `toolCategories` + `'tools/list'`/`'tools/call'`, `HANDLERS[tool.name]` loop, and `makeReadHandlers().foo` cross-file handler resolution, with vulnerable and benign tools).
  - [x] `[MODIFY]` Living docs (in-place present-tense edits ONLY — no milestone/slice tags or `PLAN_*` links):
    - `docs/architecture/cross-file-discovery.md` §4.1, §4.2, §4.3 (document raw `'tools/list'`/`'tools/call'`, array `.map(...)` projections, `Object.freeze` & category-object flattening, computed-key tables & `createHandler`, loop-body `HANDLERS[tool.name]`/`wrap(t.run)`/forwarding arrow unrolling, and cross-file return-object handler resolution).
    - `docs/architecture/static-pipeline.md` §3.1 (mention return-object factory handler resolution).

---

## Plan Release Gate

Every command below must pass with zero warnings/errors before closing this plan:
- [ ] `CGO_ENABLED=1 go build -o bin/telltale ./cmd/telltale && CGO_ENABLED=1 go build -o bin/telltale-sweep ./cmd/telltale-sweep`
- [ ] `CGO_ENABLED=1 go test -race -count=1 ./...`
- [ ] `golangci-lint fmt ./... && golangci-lint run ./... && golangci-lint run --build-tags=staticacceptance ./...`
- [ ] `bash scripts/check-acceptance.sh ./cmd/telltale TestStaticE2E`
- [ ] `bash scripts/check-acceptance.sh ./cmd/telltale TestHeldOutCorpus`
- [ ] `bash scripts/check-test-diff.sh`
