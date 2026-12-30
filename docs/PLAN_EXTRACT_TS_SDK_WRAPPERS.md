# `telltale` Extractor Upgrade — TypeScript/JS SDK v2, Registration Wrappers, Constant Folding & Schema Unwrapping Plan

> **Execution Track:** Tier 1 — TypeScript/JS Track A (run **first** on TS/JS, **parallelizable with** [PLAN_EXTRACT_PYTHON_DISCOVERY.md](PLAN_EXTRACT_PYTHON_DISCOVERY.md); prerequisite for [PLAN_EXTRACT_TS_ROUTERS_HANDLERS.md](PLAN_EXTRACT_TS_ROUTERS_HANDLERS.md)).
> **Target implementers:** Autonomous implementation agents (e.g., DeepSeek Flash). Execute slices strictly in dependency order. All tests must remain 100% offline, deterministic, and race-free.

---

## Agent Execution Protocol (Read Before Coding)

1. **Scope discipline & explicit Tier 3 exclusions:**
   - Implement ONLY the files and contracts listed in the active slice.
   - **Never chase Tier 3 patterns:** Do NOT build dynamic JS `Proxy` variadic `...args` interception (`spread_arguments` must remain an honest gap), side-effect runtime plugin registries, or arbitrary symbolic/partial interpretation of TS/JS expressions.
   - Respect `docs/SPEC.md` §6 (Explicit Non-Goals): zero target code execution, zero network calls, zero `git`, zero new third-party dependencies in `go.mod`, zero host file reads outside `Snapshot.Files`.
2. **CST-free cross-file invariant (SACRED):**
   - No Tree-sitter `*sitter.Node`, `*sitter.Tree`, cursor, or raw file byte slice may EVER survive `sourceFile.parse()` into `moduleSummary` or cross-file linking.
   - Every cross-file lookup, type alias expansion, wrapper-table propagation, constant fold, and schema expansion MUST be bounded (depth ≤ 4, explicit visited-symbol cycle set, explicit item caps) and charged to `moduleSummary.remaining`.
   - All map iterations during propagation, materialization, deduplication, and linking MUST sort keys deterministically (`slices.Sorted`).
3. **Honest coverage & zero false-attribution invariants:**
   - Never fabricate tools on unrelated Express/HTTP servers, uncalled helpers, or arbitrary non-MCP objects.
   - Preserve existing Schema `1.2` / `1.3` fingerprints on all unaffected v1–v7 findings and keep `ParametersIncomplete = true` + `unresolved_input_schema` whenever schema extraction remains partial (e.g., handler AST fallback).
   - Never suppress real sinks inside wrapper callbacks (`bodyHasRiskyBehavior` stays enforced for sink-bearing wrappers; only pure forwarding / observability wrappers pass through cleanly).
4. **Linter & Go invariants (`.golangci.yml` v2):**
   - Wrap errors with `%w`; compare via `errors.Is`/`errors.As` (`errorlint`).
   - Every slice must pass:
     ```bash
     CGO_ENABLED=1 go test -race -count=1 ./internal/extract/typescript/... ./internal/audit/... ./internal/rules/...
     golangci-lint fmt ./... && golangci-lint run ./...
     ```

---

## Goal Description

Close the highest-leverage TypeScript/JavaScript SDK v2, wrapper-context, constant-folding, and schema-unwrapping gaps observed across real-world MCP repositories while preserving all CST-free, bounded, fail-closed invariants:

1. **SDK v2 Packages, `createMcpHandler` Callbacks, Vendored `McpServer`, Overload Precision & Monkey-Patch Hygiene (Slice 1):**
   - Add `@modelcontextprotocol/core(/*)`, `@modelcontextprotocol/node` (in `moduleRole`), `agents/mcp` & `agents/mcp/server` (`createMcpHandler`, `McpAgent`), bare `@modelcontextprotocol/sdk/server`, and `.mjs`/`.cjs`/`.ts` SDK subpath extensions; add `tmcp` and `@remote-mcp/server` to `recordMCPImport`.
   - Propagate `McpServer` role into callback-injected `createMcpHandler((server) => ...)` closures and add explicit tool-extraction test coverage for closure-local `createMcpHandler(() => { const server = new McpServer(...); server.registerTool(...); return server; })`.
   - Structurally recognize locally vendored `McpServer` / `Server` classes inside the snapshot (e.g., `@/libs/mcp-server/mcp` in `u14app/deep-research`) without misclassifying unrelated classes, and suppress false `manual_jsonrpc_mcp_dispatch` indicators on files identified as vendored SDK implementations.
   - Fix 4/5-arg `server.tool(...)` overload & annotation precision: resolve local/cross-file constant objects in `annotations()` (`READ_ONLY`, `WRITE_FUNDS`), extract `idempotentHint`, and stop 4-arg `server.tool(name, desc, inlineShapeWithCustomHelpers, cb)` from falsely emitting `ambiguous_overload`.
   - Stop `server.registerTool = wrapped` monkey-patchers (like `claudeReadyTools(server)` in `fouradata/mcp`) from emitting a bogus `?1` + `computed_name` tool inside the patcher body while keeping downstream `server.registerTool("real_tool", ...)` extraction intact.
2. **Cross-File `wrapperTable` Propagation, Typed Context Interfaces, Local Wrapper Delegation & Wrapper Loops (Slice 2):**
   - Unlock the `McpRegistrationContext` pattern (`cloudflare/mcp-server-cloudflare`, ~172 tools / 80 `unresolved_server_receiver` hits):
     - Associate exported factory return types/interfaces (`createRegistrationContext(...): McpRegistrationContext<Env>`) with their CST-free `wrapperTable` so parameters typed as `McpRegistrationContext` (stripping generics `<Env>`, following cross-file type imports/barrels ≤ 4 hops) automatically carry that `wrapperTable`.
     - Add bounded BFS `wrapperTable` propagation (depth ≤ 4, cycle-checked, deterministic) across helper calls (`registerBlogTools(context)`) and options-object callbacks (`createAuthenticatedMcpApp({ register(context) { ... } })` when the callee invokes `options.register(context)`).
     - Handle real-world observability/account wrapper bodies (`trackTool` telemetry wrapper & `{ ...config, inputSchema }` forwarding in `accountTool`) without relaxing sink safety.
     - Support 1-hop local helpers delegating to a `wrapperTable` method (`const registerTool = ({ name, description, context, callback, schema }) => context.accountTool(name, ...)`) and static-array `.forEach` / `for..of` loops invoking `wrapperTable` methods (`toolDefinitions.forEach(({ name, ... }) => context.accountTool(name, ...))`).
3. **Constant Folding (`+`, `||`/`??`, Spreads) & 1-Hop Schema Helper Unwrapping (Slice 3):**
   - Eliminate `computed_name` and `unresolved_resource` noise across `foreverlearning`, `exa-labs`, and `cloudflare` by adding bounded constant folding for binary `+` string concatenation (`PREFIX + "_suffix"`, `const P = PRODUCT.id; export const TOOLS = { guide: P + '_guide' } as const`, `P + '://guide'`), logical fallback `toolName || "default"` / `toolName ?? "default"` (plus caller-supplied literal override propagation on 1-hop helper calls), and immutable object spreads in `const` name maps (`{ ...BASE, B: "b" }`).
   - Eliminate `unresolved_input_schema` noise across `fouradata` and `exa-labs` by unwrapping `z.preprocess(_, innerSchema)`, indexing local/exported field-schema helpers (`lenientString()`, `lenientOptionalNumber()`, `agentRunIdSchema()`) in `moduleSummary.fieldSchemaExports`, unwrapping 1-hop schema-preserving wrapper calls (`dialectNeutral(z.object(shape))`), and fixing `materializeSchemaExports` so helper-only exported raw shapes (`agentRunInputShape`) export cleanly.
4. **Synthetic Fixtures, Regression Verification & Living Docs Sync (Slice 4).**

---

## Confirmed Decisions

> [!NOTE]
> 1. **SDK v2 & Cloudflare `agents/mcp` Recognition (Slice 1):** Treat `@modelcontextprotocol/core(/*)`, `@modelcontextprotocol/node(/*)`, and `agents/mcp(/*)` as recognized MCP modules (`sdkV2Module` / `createMcpHandler` transport + `McpAgent` subclass). Keep `utility/mcp` and other non-allowlisted lookalikes negative (preserving `extractor_test.go:476`).
> 2. **Vendored SDK Structural Recognition (Slice 1):** Recognize a snapshot-internal class `McpServer` (or `Server`) as a vendored official SDK class ONLY when the class declaration itself defines at least two official SDK surface methods (for `McpServer`: `tool` or `registerTool` plus `_createRegisteredTool`/`setRequestHandler`/`connect`; for `Server`: `setRequestHandler` plus `connect`) AND the file contains MCP protocol method literals (`"tools/list"` and `"tools/call"`). Never match generic classes merely named `Server`. Suppress `manual_jsonrpc_mcp_dispatch` on files recognized as vendored SDK implementations so `u14app/deep-research` produces clean tools with zero spurious dispatch gaps.
> 3. **Monkey-Patch Recognition Contract (Slice 1):** When a function binds `const orig = server.registerTool.bind(server)`, defines a local wrapper calling `orig(name, ...)` with a forwarded parameter `name`, and assigns `server.registerTool = wrapped` in the same function body, treat that function as a pass-through registration decorator patcher: suppress the synthetic `?1`/`computed_name` registration on `orig(name, ...)`, keep downstream `server.registerTool("real", ...)` extraction intact, and if `wrapped` contains any Opengrep sink, keep the file's sinks visible to analysis.
> 4. **Typed Wrapper-Table Interface Association (Slice 2):** When an exported (or local) factory function has an explicit TS return type annotation referencing an `interface` or `type` (e.g., `createRegistrationContext(...): McpRegistrationContext<Env>`) and summarizes into a valid CST-free `wrapperTable`, associate `(typeFile, typeName) -> wrapperTable` (uniquely; if two conflicting factories claim the same interface, fail closed and drop the type association). Any function parameter annotated with that type (stripping generic arguments, following cross-file type imports/re-exports ≤ 4 hops) inherits that `wrapperTable` provenance.
> 5. **`||`/`??` Tool-Name Fallback Contract (Slice 3):** For `param || "default_name"` or `param ?? "default_name"` in a tool-name position: if the enclosing helper is called with explicit literal arguments at call sites (e.g., `registerWebFetchTool(server, cfg)` and `registerWebFetchTool(server, cfg, "crawling_exa")`), resolve each call site to its effective literal (`"web_fetch_exa"` and `"crawling_exa"` respectively); if the helper has no tracked call-site override or is uncalled with a concrete receiver, fold to the static RHS default `"web_fetch_exa"` cleanly rather than emitting `computed_name`. Never fold `unknownCall() || "fallback"` (dynamic call LHS stays `computed_name`).
> 6. **1-Hop Schema Wrapper Unwrapping Contract (Slice 3):** Unwrap a single-argument call `fn(arg)` in schema position ONLY when `arg` itself resolves to a valid `schemaSummary` (`z.object(...)`, `ZodRawShape`, or imported schema) AND `fn` resolves (same-file or cross-file ≤ 4 hops) to a 1-parameter function that either: (a) returns its parameter directly (`return schema`), (b) has an identity generic return signature `<S ...>(schema: S): S` (such as `dialectNeutral<S extends StandardSchemaWithJSON>(schema: S): S`), or (c) returns an object literal spreading/wrapping `param["~standard"]`. Arbitrary calls like `mergeExtraFields(z.object(...))` that do not match (a)–(c) remain un-unwrapped and fail closed (`unresolved_input_schema`).

---

## Architecture Dependency Graph

```mermaid
flowchart TD
    S1["Slice 1: SDK v2 Packages, createMcpHandler, Vendored McpServer, Overloads & Patch Hygiene"]
    S2["Slice 2: Cross-File wrapperTable & Typed Context Propagation, Local Helpers & Loops"]
    S3["Slice 3: Constant Folding (+, ||/??, Spreads) & Schema Helper Unwrapping"]
    S4["Slice 4: Fixtures, Regression Gate & Docs Sync"]

    S1 --> S2
    S1 --> S3
    S2 --> S4
    S3 --> S4
```

*Parallelization notes:* After Slice **1** lands, Slices **2** (`wrapper_table.go` / `reg_wrapper.go` / `server_prop.go`) and **3** (`literals.go` / `schema.go` / `schema_export.go`) touch mostly disjoint files and can be executed sequentially or carefully in parallel (coordinating on `server_prop.go`).

---

## Risk & Edge-Case Traceability Matrix

| Risk ID | Area & Risk Summary | Covered In Slice(s) |
| :--- | :--- | :--- |
| **TSW-RISK-01** | **Vendored SDK & Package Lookalike False Positives:** Misclassifying an unrelated class named `Server` or an external lookalike package like `utility/mcp` as an MCP SDK; suppressing legitimate `manual_jsonrpc_mcp_dispatch` on hand-rolled JSON-RPC servers that are NOT vendored SDKs. | Slice 1, Slice 4 |
| **TSW-RISK-02** | **Monkey-Patch Over-Suppression:** Accidentally suppressing a real `computed_name` dynamic registration (`register(dynamicName, ...)`) when the enclosing function does NOT reassign `server.registerTool = wrapped`, or breaking downstream `server.registerTool("real", ...)` extraction. | Slice 1, Slice 4 |
| **TSW-RISK-03** | **Wrapper-Table Cycles, Ambiguity & Sink Masking:** Retaining `*sitter.Node` in typed interface `wrapperTable` associations; unbounded recursion in options-callback or `wrapperTable` BFS propagation (must cap depth ≤ 4 and visited set); blindly trusting a wrapper interface claimed by two conflicting factories; hiding an actual Opengrep sink inside a wrapper callback. | Slice 2, Slice 4 |
| **TSW-RISK-04** | **Constant-Folding Explosion or Over-Folding:** Exponential string concatenation growth (must enforce `maxConstStringBytes` cap e.g. 4 KiB and `maxConstDepth = 4`); folding `dynamicFn() || "default"` when LHS is an arbitrary call rather than a parameter; breaking existing `extractor_test.go` cases intentionally asserting non-constant expressions remain unresolved. | Slice 3, Slice 4 |
| **TSW-RISK-05** | **Schema Wrapper Over-Unwrapping & Scalar Type Drift:** Unwrapping a schema mutator that adds/removes fields (`withAuthField(z.object(...))`) and losing parameters; mis-typing `z.preprocess` or helper functions as scalar non-strings and suppressing real string taint (must keep `TypeUncertain: true` whenever coercion/preprocess widens type or helper return is ambiguous). | Slice 3, Slice 4 |
| **TSW-RISK-06** | **Determinism & Fingerprint Stability:** Non-deterministic map iteration in `wrapperTable` BFS, typed interface registry, or field-schema export resolution; changing existing v1–v7 tool IDs or fingerprints. | Slice 1–4 |

---

## Proposed Changes (Vertical Slices)

### Slice 1: SDK v2 Packages, `createMcpHandler` Callbacks, Vendored `McpServer`, Overloads & Monkey-Patch Hygiene

- **Depends on:** Current `main` baseline
- **Parallelizable with:** `PLAN_EXTRACT_PYTHON_DISCOVERY` (all slices)
- **Implementation checklist:**
  - [x] `[MODIFY]` `internal/extract/typescript/extractor.go`:
    - Extend `moduleRole` (`:1201-1231`) to recognize:
      - `@modelcontextprotocol/core` and `@modelcontextprotocol/core/*` -> `sdkV2Module`
      - `@modelcontextprotocol/node` and `@modelcontextprotocol/node/*` -> `sdkV2Module`
      - `agents/mcp` and `agents/mcp/*` (e.g., `agents/mcp/server`) -> `sdkV2Module` (handling `createMcpHandler` and `McpAgent` class inheritance -> `sdkModule` role)
      - Bare `@modelcontextprotocol/sdk/server` and `.mjs`/`.cjs`/`.ts` extensions on `@modelcontextprotocol/sdk/server/{mcp,index}` and `@modelcontextprotocol/sdk/types`
    - Add structural vendored-SDK class detection in `sourceFile.parse()` / `moduleSummary`:
      - Export `vendoredSDKClasses map[string]role` on `moduleSummary` (pure Go, CST-free).
      - A local/exported `class_declaration` named `McpServer` or `Server` qualifies ONLY when it defines official SDK surface methods (`McpServer`: `tool` or `registerTool` + at least one of `_createRegisteredTool`/`setRequestHandler`/`connect`; `Server`: `setRequestHandler` + `connect`) AND the same file has both `"tools/list"` and `"tools/call"` literals (`f.listLine != 0 && f.callLine != 0`).
      - When `len(m.vendoredSDKClasses) > 0`, mark `m.isVendoredSDKFile = true` so `finishMCPIndicators` omits `manual_jsonrpc_mcp_dispatch` for that vendored SDK implementation file.
      - In `server_prop.go` / `imports.go` pre-link resolution: when another file imports a class from a snapshot file whose `vendoredSDKClasses[name]` is set (`sdkModule` / `lowModule`), propagate that role to `new McpServer(...)` instantiations and typed parameters (`server: McpServer`) and materialize deferred registrations (setting `hasSDK = true` for that repo).
  - [x] `[MODIFY]` `internal/extract/typescript/imports.go`:
    - Add `@modelcontextprotocol/core(/*)` and `agents/mcp(/*)` to `moduleBindingWithIndicator` (`:250-286`).
    - Add `tmcp` and `@remote-mcp/server` to `recordMCPImport` (`:289-290`) so `f.sdkLine` / `hasSDK` is set consistently (and `@remote-mcp/server` stops emitting spurious `unsupported_mcp_framework`).
    - Keep negative lookalike `'utility/mcp'` untouched (must NOT match `agents/mcp`).
  - [x] `[MODIFY]` `internal/extract/typescript/transports.go`:
    - Recognize `agents/mcp.createMcpHandler` and `agents/mcp/server.createMcpHandler` alongside `@modelcontextprotocol/server.createMcpHandler` (`:563-568`) as `streamable_http` (`HelperOnly = true`).
  - [x] `[MODIFY]` `internal/extract/typescript/server_prop.go`:
    - For `createMcpHandler(cb)` where `cb` is an inline `arrow_function` / `function_expression` with a parameter (`createMcpHandler((server) => { server.registerTool(...); })`), bind/propagate `role: server` (`originConcrete`) to `cb`'s first parameter when it is not already typed as a request/env object (or when the param is used as a `registerTool`/`tool` receiver).
  - [x] `[MODIFY]` `internal/extract/typescript/annotations.go` & `internal/extract/typescript/schema.go`:
    - In `annotations()` (`annotations.go:79-103`): unwrap `f.constantValue(n)` before `f.object(...)`, extract `idempotentHint` alongside `readOnlyHint`/`destructiveHint`/`openWorldHint`/`title`, and record a pending cross-file annotation ref when `n` is an imported constant (resolved in `server_prop.go` via CST-free `annotationExports` map on `moduleSummary`, depth ≤ 4, cycle-checked, mutation-invalidated).
    - In `overload()` (`schema.go:308-367`, `case 1:`): when `hasDescription == true` (4-arg `server.tool(name, desc, objLiteral, cb)`) and `n` is an object literal (even if all field values are unrecognized custom helpers), treat it as a `ZodRawShape` (`ParametersIncomplete = true`, `unresolved_input_schema`) rather than falling through to `f.ambiguous` (`ambiguous_overload`).
  - [x] `[MODIFY]` `internal/extract/typescript/patterns.go` & `internal/extract/typescript/reg_wrapper.go`:
    - Detect the in-place monkey-patch pattern inside a function body: `const orig = server.registerTool.bind(server); ... orig(paramName, ...); ... server.registerTool = wrapped;` (where `wrapped` is the enclosing function of `orig(...)` and `server` is the same receiver variable reassigned on `.registerTool`). Suppress registering `orig(paramName, ...)` as a bogus `?1`/`computed_name` tool while leaving downstream `server.registerTool("real_tool", ...)` calls unaffected.
  - [x] `[MODIFY]` `internal/extract/typescript/sdk_v2_test.go`, `internal/extract/typescript/extractor_test.go`:
    - Positive & negative tests for:
      - `@modelcontextprotocol/core`, `@modelcontextprotocol/node`, `agents/mcp`, `agents/mcp/server` imports + `createMcpHandler(() => { const s = new McpServer(...); s.registerTool(...); return s; })` + callback-injected `createMcpHandler((server) => ...)`.
      - Vendored `McpServer` imported via `@/libs/mcp-server/mcp` (`tsconfig.json` alias) + 5-arg `server.tool(name, desc, zodShape, annotations, cb)` -> 5 tools extracted, zero `manual_jsonrpc_mcp_dispatch` (`[TSW-RISK-01]`).
      - Negative control: non-MCP local `class Server { connect() {} }` NOT recognized; real hand-rolled JSON-RPC file with `"tools/list"`/`"tools/call"` still emits `manual_jsonrpc_mcp_dispatch` (`[TSW-RISK-01]`).
      - Local & imported `const READ_ONLY = { readOnlyHint: true, idempotentHint: true }` passed as 4th arg to 5-arg `server.tool(...)` and in `registerTool` config.
      - `claudeReadyTools(server)` monkey-patcher (`fouradata/mcp` pattern) emits zero `?1`/`computed_name` and extracts all downstream `server.registerTool("foura_*", ...)` calls; negative control where `orig(dynamicName, ...)` is NOT reassigned to `server.registerTool` still emits `computed_name` (`[TSW-RISK-02]`).

#### Verification
```bash
CGO_ENABLED=1 go test -race -count=1 ./internal/extract/typescript/... ./internal/audit/...
golangci-lint run ./internal/extract/typescript/...
```

---

### Slice 2: Cross-File `wrapperTable` Propagation, Typed Context Interfaces, Local Helpers & Loops

- **Depends on:** Slice 1
- **Parallelizable with:** Slice 3 (coordinate on `server_prop.go` imports/types)
- **Implementation checklist:**
  - [ ] `[MODIFY]` `internal/extract/typescript/wrapper_table.go`:
    - **Typed interface/type-alias association (`moduleSummary.typedWrapperTables`):**
      - When a factory function (`createRegistrationContext`) produces a valid CST-free `wrapperTable` AND has an explicit TypeScript return type annotation referencing a named `interface` or `type` (stripping generic type arguments like `<Env>`), resolve that type name to its canonical `(declFile, typeName)` (same-file or imported, depth ≤ 4).
      - Record `(declFile, typeName) -> wrapperTableSummary` in an index built before `propagateServers`. If two distinct factories produce conflicting `wrapperTable`s for the same `(declFile, typeName)`, mark that key ambiguous (`nil`) and fail closed (`[TSW-RISK-03]`).
    - **Relax pure-forwarding / observability wrapper bodies safely (`reg_wrapper.go` + `wrapper_table.go`):**
      - In `buildRegWrapper` (`reg_wrapper.go:752-767`) & `synthesizeTableWrapper` (`wrapper_table.go:142-812`):
        - Allow `{ ...config, inputSchema }` / `{ ...config, _meta: ... }` spread-updated config objects when `config` is a wrapper parameter (preserving the caller's `description`/`title`/`annotations`/`inputSchema` and resolving overridden `inputSchema` if statically derived from `config.inputSchema`, e.g., `buildAccountTool(..., config.inputSchema, handler)`).
        - Allow a 1-level local helper call wrapping `callback` (`trackTool(name, callback, ...)`) or `const { inputSchema, callback } = buildAccountTool(..., config.inputSchema, handler)` when `callback`/`handler` is forwarded to the inner registration and the wrapper helper itself contains zero Opengrep taint/contract sinks (preserving `bodyHasRiskyBehavior` for any sink-bearing wrapper!).
    - **Bounded BFS `wrapperTable` propagation (`propagateWrapperTables`):**
      - Extend `classifyPropertyReceiver` (`wrapper_table.go:1257-1290`) and add a deterministic BFS pass (depth ≤ 4, cap 32 bindings per parameter slot, visited set, sorted map keys) propagating `wrapperTable` provenance across:
        1. Parameters whose TypeScript type resolves (stripping generics, following cross-file `export type` / `export interface` / barrels ≤ 4 hops) to a uniquely associated `typedWrapperTables[(declFile, typeName)]`.
        2. Direct helper call arguments (`registerBlogTools(context)`).
        3. Options-object callback methods: when `createAuthenticatedMcpApp({ ..., register(context) { ... } })` passes an inline object literal with a method/arrow property `register`, and the callee (up to depth 4, including forwarding `{ ...serverOptions }` via `createMcpAppFoundation` -> `createCloudflareMcpHandler`) calls `options.register(context)` where `context` has a proven `wrapperTable`, propagate that `wrapperTable` into the inline `register(context)` parameter!
      - Clear `unresolved_server_receiver` gaps for every `context.registerTool(...)` / `context.accountTool(...)` call materialized via propagated `wrapperTable`.
  - [ ] `[MODIFY]` `internal/extract/typescript/reg_wrapper.go`:
    - **1-hop local helpers delegating to a `wrapperTable` method (`cloudflare` `dex-analysis.tools.ts`):**
      - Allow a file-local helper (`const registerTool = ({ name, description, context, callback, schema }) => context.accountTool(name, { description, inputSchema: z.object(schema) }, async (params, accountId) => callback(...))`) to compose 1 hop over a `wrapperPropertyCall` (`context.accountTool` or `context.registerTool`) when `context` is passed in the helper's parameter/destructured options and resolves to a propagated `wrapperTable` (`maxWrapperCompositionDepth = 2`: local helper -> table method `accountTool` -> `server.registerTool`).
      - Preserve `handlerPos` mapping through the forwarding arrow callback (`async (params, accountId) => callback({ ...params, accountId })`) so Opengrep taint on `params` still attributes cleanly!
  - [ ] `[MODIFY]` `internal/extract/typescript/routers.go` & `internal/extract/typescript/wrapper_table.go`:
    - **Static-array loops calling `wrapperTable` methods (`cloudflare` `integrations.tools.ts`):**
      - Allow `toolDefinitions.forEach(({ name, description, params, handler }) => context.accountTool(name, { description, inputSchema: z.object(params) }, ...))` and `for (const t of toolDefinitions) { context.accountTool(...); }` to unroll when `toolDefinitions` is an immutable static array ≤ 128 descriptors and `context.accountTool` resolves to a propagated `wrapperTable` entry (replacing the unconditional `loop_registration` reject at `wrapper_table.go:1375-1384, :1681` when the static loop descriptor match succeeds; dynamic/over-cap loops still emit `loop_registration`).
  - [ ] `[MODIFY]` `internal/extract/typescript/wrapper_table_test.go`, `internal/extract/typescript/reg_wrapper_class_test.go`:
    - Positive & negative tests covering:
      - Full `McpRegistrationContext` reproduction: `createRegistrationContext(seed, server, deps): McpRegistrationContext<Env>` with `registerTool` (`trackTool`) + `accountTool` (`buildAccountTool` -> `registerTool`), called across files via typed `registerBlogTools(context: McpRegistrationContext<Env>)`, `registerBrowserTools(context: McpRegistrationContext<Env>)`, and untyped `createAuthenticatedMcpApp({ register(context) { ... } })`.
      - Local object-helper wrapper `registerTool({ name, description, schema, context, callback })` delegating to `context.accountTool(...)` with taint attribution on handler `params`.
      - `toolDefinitions.forEach(({ name, description, params, handler }) => context.accountTool(...))` unrolling 3 tools + >128-item / dynamic-array fallback to `loop_registration`.
      - Negative controls: conflicting interface factories fail closed; unrelated `ctx.registerTool(...)` with no MCP `wrapperTable` retains `unresolved_server_receiver` (when `hasSDK`) or emits 0 tools; wrapper callback containing a real sink fails closed (`[TSW-RISK-03]`).

#### Verification
```bash
CGO_ENABLED=1 go test -race -count=1 ./internal/extract/typescript/... ./internal/audit/...
golangci-lint run ./internal/extract/typescript/...
```

---

### Slice 3: Constant Folding (`+`, `||`/`??`, Spreads) & 1-Hop Schema Helper Unwrapping

- **Depends on:** Slice 1
- **Parallelizable with:** Slice 2 (coordinate cleanly on `server_prop.go`)
- **Implementation checklist:**
  - [ ] `[MODIFY]` `internal/extract/typescript/literals.go` & `internal/extract/typescript/server_prop.go`:
    - **Binary `+` string concatenation:**
      - Add `constExprConcat` (`parts []*constExpr`) to `constExpr` in `server_prop.go` and handle `binary_expression` with operator `"+"` in `constStringDepth` (`:240-295`), `buildConstExpr` (`:393-507`), and `evalConstExpr` (`:531-606`), capped at `maxConstDepth = 4` and `maxConstStringBytes = 4096` (`[TSW-RISK-04]`).
      - Ensure `const P = PRODUCT.id; export const TOOLS = { guide: P + '_guide' } as const;` resolves both `TOOLS.guide` and `P + '-guide'` / `P + '://guide'` across same-file and cross-file tool & resource registrations (`foreverlearning`).
      - Update `extractor_test.go:283` ONLY if it specifically asserts `'a'+'b'` was unsupported — check first and preserve all genuinely dynamic non-constant tests (e.g., `fn() + '_x'`, `varName + '_x'` where `varName` is non-const/mutated MUST remain unresolved!).
    - **Logical fallback `param || "default"` / `param ?? "default"`:**
      - Add `constExprFallback` (recording `paramSlot` + `defaultExpr *constExpr`) for `binary_expression` with operator `"||"` or `"??"` ONLY when the LHS is a formal parameter identifier (or local `const` alias of a formal parameter, NOT an arbitrary call expression!) and the RHS resolves to a static string (`constExpr`).
      - In `server_prop.go` (`observeServerCall` / `propagateServers`): record literal string arguments passed at helper call sites (e.g., `registerWebFetchTool(server, cfg)` -> default `"web_fetch_exa"`; `registerWebFetchTool(server, cfg, "crawling_exa")` -> override `"crawling_exa"`), materializing distinct tools per distinct literal call-site argument (capped at 32 per helper), and falling back to the RHS default literal when called without that argument (`exa-labs`).
    - **Immutable object spreads in `const` name maps:**
      - In `constStringDepth` (`server_prop.go:283`) and `buildConstExpr` (`:455`): support `{ ...BASE_NAMES, B: "b" }` using `objectWithSpreads` when `BASE_NAMES` resolves to an immutable `constExprObject` (depth ≤ 4, cycle-checked, later keys override earlier keys).
  - [ ] `[MODIFY]` `internal/extract/typescript/schema.go` & `internal/extract/typescript/schema_export.go`:
    - **`z.preprocess(fn, innerSchema)` unwrapping:**
      - In `zodCall` (`schema.go:75-130`) and `buildZodCallExpr` (`schema_export.go:335-419`): recognize `z.preprocess(fn, inner)` (2-arg call) and unwrap to `inner` (setting `TypeUncertain: true` if `fn` could widen scalar coercion, or preserving inner `DeclaredType` when `inner` is `z.string()` / `z.coerce.number()` / `z.boolean()` — check `[TSW-RISK-05]`: for scalar filtering safety, mark `z.preprocess(..., z.coerce.number())` with `DeclaredType: "number"` and `TypeUncertain: false` ONLY when `inner` is a direct `z.coerce.*` / scalar Zod type, or `TypeUncertain: true` when uncertain so string taint never gets falsely suppressed!).
    - **Local & exported field-schema helper functions (`moduleSummary.fieldSchemaExports`):**
      - Summarize immutable 0-arg (and optional-param) local/exported functions whose single return expression parses as a single-field Zod `parameterCall` (e.g., `export function lenientString() { return z.preprocess(..., z.string()...); }`, `lenientOptionalNumber()`, `agentRunIdSchema()`) into a CST-free `fieldSchemaSummary` (`DeclaredType`, `TypeUncertain`, `Description`, `MetadataBytes`), capped at depth 4 with cycle detection.
      - In `zodCall` (`schema.go:75-130`) & `schema_export.go`: when peeling `.optional().describe("...")` reaches a call `helper()` matching a local or imported `fieldSchemaSummary`, merge the helper's `DeclaredType`/`TypeUncertain` with any outer `.describe("...")` description!
      - Fix `schema_export.go:536` (`if forExport && len(summary.params) == 0 && !summary.complete`) so exported raw shapes containing cross-file helper fields defer to Phase 3 (`schemaExprObject` with pending field refs) instead of being dropped at Phase 1 (`exa-labs` `agentRunInputShape`).
    - **1-hop schema-preserving wrapper unwrapping (`dialectNeutral(z.object(shape))`):**
      - Summarize 1-parameter local/exported functions in `moduleSummary.schemaWrapperExports` (`bool`) when the function either: (a) returns its parameter directly, (b) declares an identity generic return signature `<S ...>(schema: S): S`, or (c) returns an object literal wrapping `param["~standard"]` without adding/removing schema properties.
      - In `buildSchemaExpr` (`schema_export.go:240-322`) & `schema.go`: when a 1-arg `call_expression` `fn(arg)` is in schema position and `arg` parses as a valid `schemaExpr`, defer/resolve `fn` against `schemaWrapperExports` (same-file or imported ≤ 4 hops, cycle-checked) and unwrap to `arg` (`fouradata`).
  - [ ] `[MODIFY]` `internal/extract/typescript/const_resolution_test.go`, `internal/extract/typescript/schema_combinators_test.go`, `internal/extract/typescript/extractor_test.go`:
    - Positive & negative tests for:
      - `const P = PRODUCT.id; export const TOOLS = { guide: P + '_guide' } as const` (tools + `P + '://guide'` resources).
      - `toolName || "web_fetch_exa"` with default call + aliased call `"crawling_exa"`; negative control `getToolName() || "fallback"` stays `computed_name` (`[TSW-RISK-04]`).
      - Object spread `{ ...BASE_TOOLS, extra: "extra_tool" }` + cycle/mutated negative control.
      - `dialectNeutral(z.object(shape))` (same-file & cross-file) unwrapping; negative control `addHiddenField(z.object(shape))` stays `unresolved_input_schema` (`[TSW-RISK-05]`).
      - `lenientString()` / `lenientOptionalNumber().describe("...")` inside 5-arg `server.tool(...)`, 4-arg `server.tool(...)`, and cross-file exported `agentRunInputShape`, verifying descriptions, `DeclaredType`, and taint attribution.

#### Verification
```bash
CGO_ENABLED=1 go test -race -count=1 ./internal/extract/typescript/... ./internal/rules/... ./internal/audit/...
golangci-lint run ./internal/extract/typescript/...
```

---

### Slice 4: Synthetic Fixtures, Regression Tests & Living Docs Sync

- **Depends on:** Slices 1, 2, 3
- **Implementation checklist:**
  - [ ] `[CREATE]` Positive and negative synthetic fixtures under `testdata/fixtures/ts_sdk_v2_wrappers/` (covering `agents/mcp` + `McpRegistrationContext` `registerTool`/`accountTool` + `forEach` loop + `dialectNeutral` + `lenientString` + `P + '_guide'` + `toolName || "default"` + vendored `McpServer`, with a vulnerable `CMD-INJECTION` or `SSRF-UNRESTRICTED-URL` tool and a clean benign control).
  - [ ] `[MODIFY]` `internal/extract/typescript/extractor_test.go` or dedicated `sdk_v2_wrappers_fixture_test.go` asserting end-to-end static audit findings and zero `unresolved_server_receiver` / `computed_name` / `unresolved_input_schema` on the synthetic fixture.
  - [ ] `[MODIFY]` Living docs (in-place present-tense updates ONLY — no milestone/slice tags or `PLAN_*` links):
    - `docs/architecture/static-pipeline.md` §2.1 (add `@modelcontextprotocol/core`, `agents/mcp`, vendored `McpServer` structural recognition, monkey-patch hygiene).
    - `docs/architecture/cross-file-discovery.md` §2.1 & §3.1 & §3.3 (document typed wrapper-table interface association, options-callback & BFS wrapper-table propagation, `+` concat, `||`/`??` param fallback, `z.preprocess`, field-schema helpers, and 1-hop schema-preserving wrapper unwrapping).

---

## Plan Release Gate

Every command below must pass with zero warnings/errors before closing this plan:
- [ ] `CGO_ENABLED=1 go build -o bin/telltale ./cmd/telltale && CGO_ENABLED=1 go build -o bin/telltale-sweep ./cmd/telltale-sweep`
- [ ] `CGO_ENABLED=1 go test -race -count=1 ./...`
- [ ] `golangci-lint fmt ./... && golangci-lint run ./... && golangci-lint run --build-tags=staticacceptance ./...`
- [ ] `bash scripts/check-acceptance.sh ./cmd/telltale TestStaticE2E`
- [ ] `bash scripts/check-acceptance.sh ./cmd/telltale TestHeldOutCorpus`
- [ ] `bash scripts/check-test-diff.sh`
