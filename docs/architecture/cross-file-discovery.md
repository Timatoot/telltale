# Cross-File Discovery, Indirection & Partial-Repo Leads — Architecture & Contracts

> **Implementation status:** v6 discovery/leads ([PLAN_V6.md](../plan_archive/PLAN_V6.md), [v6 release-gate evidence](test-matrix.md#v6-release-gate)) and **v7 cross-file extensions** ([PLAN_V7.md](../plan_archive/PLAN_V7.md), [v7 release-gate evidence](test-matrix.md#v7-release-gate)) are implemented and verified, adding CST-free cross-file class/instance HTTP client propagation, cross-file HTTP/SSE transport linking ([transport-and-oauth.md](transport-and-oauth.md)), and `unattributed_leads` expansion to 9 high-severity taint rules in v7 (expanded to 11 with the post-v7 `ENV-*` family). All contracts below preserve Schema `1.2` additive compatibility, zero target code execution, strict CST-free cross-module summaries, and deterministic output.

This document specifies the v6 static discovery upgrades across `internal/extract/typescript`, `internal/extract/python`, `internal/extract/facts`, and `internal/audit`:

1. Multi-phase CST-free cross-module linking (server propagation, constants/enums, schemas, routers, and static-array loops).
2. Handler AST parameter fallback under unresolved schemas.
3. Zero-surface partial-repo `unattributed_leads` collection.

---

## 1. Multi-Phase CST-Free Linking Pipeline

Both language extractors (`python` and `typescript`) retain the core memory and safety boundary: **no Tree-sitter `*sitter.Node`, cursor, or source byte slice ever survives `sourceFile.parse()`**. All cross-file resolution operates over bounded pure-Go module summaries (`moduleSummary`) charging every lookup/expansion to the registering module's `remaining` budget.

```mermaid
flowchart TD
    P1["Phase 1: Per-File CST Parse (parse())<br/>Extract direct registrations, deferred candidate registrations,<br/>exported singletons/factories/consts/enums/schemas/tool lists/routers,<br/>server-call edges, handler AST params & CST callee enrichments"]
    P2["Phase 2: Bounded Server Propagation (depth ≤ 4)<br/>Propagate (role, instanceID) across singletons, cross-file factories,<br/>typed/untyped helpers, options objects & constructors;<br/>materialize deferred registrations"]
    P3["Phase 3: Cross-File Metadata & Router Linking (depth ≤ 4)<br/>Resolve imported const/enum/object-prop names & descriptions,<br/>imported Zod/JSON schemas, zodToJsonSchema, imported/spread tool arrays,<br/>delegated CallTool routers, lookup maps & static-array loops (≤ 128)"]
    P4["Phase 4: AST Fallback, Sink Join & Call-Chain Propagation<br/>Merge handler AST params when ParametersIncomplete;<br/>run joinBody, Go call-chain propagation (depth ≤ 4) & interfile join"]
    P5["Phase 5: Zero-Surface Partial-Repo Leads (internal/audit)<br/>If tools == 0 && resources == 0 && !coverage_complete,<br/>collect bounded Opengrep taint leads outside scripts/"]

    P1 --> P2 --> P3 --> P4 --> P5
```

### Shared Bounds & Safety Invariants
* **Depth cap:** All cross-file symbol resolution, barrel re-export traversal, server propagation, and delegated router traversal are capped at **depth 4** with an active visited-symbol cycle set.
* **Mutation invalidation:** Any variable, object, map, or array targeted by reassignment, property write, `Object.assign`, or mutating array/dict/map methods (`push`, `splice`, `set`, `update`, etc.) is marked mutated/unstable and never exported or resolved as a static constant, schema, tool list, or handler lookup table.
* **Determinism:** All map iterations during propagation, materialization, deduplication, and linking use sorted keys (`slices.Sorted`) so report output is byte-identical across runs.
* **Budget accounting:** Every cross-file resolution edge, expanded schema parameter, materialized tool, and unrolled loop element charges `moduleSummary.remaining`; exceeding the budget aborts linking cleanly with a `resource_limit` parse error.

---

## 2. TypeScript/JS Cross-File Schema Resolution & Handler AST Fallback

### 2.1 Cross-File `inputSchema` & `zodToJsonSchema` Resolution
* **Pure-Go `schemaSummary`:** During `parse()`, immutable module-level Zod object schemas (`z.object({...})`, `.extend()`, `.merge()`, spreads), raw Zod field maps, and JSON-Schema objects (`{ type: "object", properties: {...} }`) are summarized into CST-free `schemaSummary` records storing `Parameters`, `Complete`, `UnresolvedDescriptions`, `ZodObject`, and `MetadataBytes`.
* **Object combinators & modifiers:** Literal boolean masks for `.pick()` and `.omit()` project parameter names and descriptions. `.partial()`, `.required()`, `.deepPartial()`, `.catchall()`, and `.meta()` preserve the declared field set; optionality is not represented in `model.Parameter`. `.pipe()` and `.transform()` retain input fields with `TypeUncertain: true`. No-op peeling modifiers (`.optional()`, `.nullable()`, `.nullish()`, `.default()`, `.catch()`, `.readonly()`, `.brand()`, `.refine()`, `.superRefine()`, `.strict()`, `.passthrough()`, `.strip()`, and string/number validation modifiers such as `min`, `max`, `length`, `regex`, `trim`, `email`, `url`, `uuid`, `int`, `positive`, `gt`, `lt`, etc.) are unwrapped cleanly without altering field types. Coerced string/date fields (`z.coerce.*`) and raw shapes wrapped in `as const` / `satisfies` resolve through the same bounded import summaries. Dynamic projection masks remain unresolved.
* **Transparent wrappers & projections:**
  * `zodToJsonSchema(arg, ...)` and `z.toJSONSchema(arg)` unwrap directly to `arg`.
  * `<schema>.shape` projects a Zod object schema to its raw field map for spread/overload use.
* **Cross-file linking:** Imported schemas (direct or via barrel re-exports ≤ 4 hops) resolve in Phase 3 before `joinBody`/`propagate`. Fully resolved imported schemas populate `tool.Parameters` (including `DeclaredType` for v5 scalar filtering and parameter descriptions for `POISON-*`) and do **not** emit `unresolved_input_schema`.
* **Overload disambiguation:** When `McpServer.tool(name, [desc], importedSchema, handler)` passes an imported identifier in the schema position, overload resolution defers to Phase 3 rather than eagerly emitting `ambiguous_overload`.

### 2.2 Handler AST Parameter Fallback
When a tool's `inputSchema` remains unresolved or incomplete after Phase 3 (e.g., external schema package, dynamic schema builder, or cycle/depth cap):
* **Extraction sources (pure-Go `handlerASTParams` recorded in Phase 1):**
  1. **Destructured first parameter:** `async ({ url, port = 80 }: { url: string; port?: number }) => ...` extracts each literal destructured key. Inline TypeScript primitive annotations (`string`, `number`, `boolean`, `bigint`, nullable scalar unions) populate `DeclaredType`; missing, aliased, or complex types set `TypeUncertain: true` so v5 scalar taint filtering fails open safely.
  2. **Plain-identifier or low-level request parameter:** `async (args) => ...` or `async (req) => ...` collects directly accessed literal property keys (`args.url`, `args["url"]`, `req.params.arguments.url`, `const { url } = req.params.arguments`) with empty `DeclaredType` and `TypeUncertain: true`.
* **Merge & Honesty Contract:**
  * Missing parameter names from `handlerASTParams` are merged into `tool.Parameters` (preserving any parameters already extracted from a partial schema) before `joinBody` and `propagate`, unlocking taint attribution, call-chain propagation, and dynamic `argsynth`.
  * `tool.ParametersIncomplete` **remains `true`** and `unresolved_input_schema` **remains recorded** in `coverage.unresolved_registrations`. This preserves `--strict` honesty (uninspected schema descriptions cannot be proven free of `POISON-*`) and ensures live `--verify` reconciliation continues suppressing parameter-name `POISON-RUNTIME-DRIFT` when a handler destructures only a subset of declared parameters.

---

## 3. Bounded Server Propagation & Cross-File `const` / `Enum` Resolution

Applies symmetrically to **both TypeScript/JavaScript and Python**.

### 3.1 Supported Server Indirection Patterns (Depth ≤ 4)
1. **Exported server singletons:** Module-level `export const server = new McpServer(...)` / `new Server(...)` / `new FastMCP(...)` (TS/JS) and `mcp = FastMCP(...)` / `server = Server(...)` (Python) export `(serverRole, instanceKey)` so importing tool modules resolve registrations on the imported receiver.
2. **Cross-file factory returns:** Exported factory functions (`createServer()`) propagate their annotated or single-kind inferred return role across module boundaries.
3. **Typed & untyped helper functions:** Direct calls `registerTools(server)` / `register_tools(mcp)` propagate `(serverRole, instanceKey)` into the callee's matching parameter across same-file and imported helpers (chained up to depth 4, e.g., `registerAllTools(server)` → `registerAuthTools(server)`).
4. **Options-object passing:** Calls such as `registerTools({ server, db })` / `register_tools(server=mcp)` propagate `(serverRole, instanceKey)` into destructured object parameters (`{ server }`), keyword arguments, or property reads (`opts.server`).
5. **Constructor injection:** `new ToolRegistrar(server)` / `ToolRegistrar(mcp)` propagates `(serverRole, instanceKey)` into constructor-assigned instance fields (`this.server` / `self.server`) so class methods registering tools/resources resolve cleanly.
6. **TS/JS 1-hop registration wrapper helpers:** Local and module-exported helper functions whose body directly forwards parameters (positional, destructured object fields, or whole config objects, including inline forwarding callbacks capped at 64 args; wrapper bodies capped at 64 statements and 6 call args) into `server.registerTool(...)` / `server.tool(...)` extract each direct call site as a concrete tool registration (same-file on the live CST and cross-file via CST-free module summaries up to depth 4). Dynamic/non-trivial forwarding, 2-hop chains, uncalled wrappers, and escaped wrapper references fail closed with `unresolved_registrations`.
7. **TS typed server & registrar aliases:** Same-file and cross-file exported `type` aliases (including `export type`, `export { type ... }`, and wildcard barrels up to depth 4) whose RHS resolves to an official server type (`McpServer`, `Server`, `FastMCP`) directly or through unshadowed `Pick<T, ...>`, `Omit<T, ...>`, or `Readonly<T>` wrappers resolve typed parameters, class fields, and factory return types without triggering runtime MCP import indicators.
8. **Per-slot propagation & construction bounds:** Both extractors cap server-propagation parameter/field binding lists at 32 entries per slot; TS/JS additionally caps tracked `new` calls at 64 per class.

### 3.2 Instance Isolation & False-Attribution Guards
* Low-level `Server` instances preserve a distinct `instanceKey` across propagation so `ListTools` and `CallTool` registered in different helper modules for the **same** `Server` instance link cleanly, while two distinct `new Server()` instances passed to separate helpers never cross-wire.
* Deferred candidate registrations inside helper functions materialize **only** when a proven official-SDK (`McpServer`, `Server`, `FastMCP`, `MCPServer`) receiver reaches that parameter; unrelated Express/HTTP objects named `server` or uncalled helpers never emit tools or false `unresolved_server_receiver` gaps.

### 3.3 Cross-File `const`, Object-Property, and `enum` / `Enum` Resolution
* **TS/JS:** Immutable exported string constants, `as const` / unmutated object literal string fields (`TOOL_NAMES.AUDIT`, `AUDIT_TOOL.name`), and TypeScript string `enum` members (`ToolName.Audit`) resolve up to depth 4 for tool names, resource names/URIs, descriptions, titles, and dispatch case labels.
* **Python:** Immutable module-level string constants, `Enum`/`StrEnum` class string members (`ToolName.AUDIT`), and unmutated dict/namespace string fields resolve up to depth 4 for `@mcp.tool(name=...)`, `add_tool`, `types.Tool(name=...)`, `@server.call_tool()` branches, and resources.

---

## 4. `ListTools` / `CallTool` Static Routers & Static-Array Loop Unrolling

Applies symmetrically to **both TypeScript/JavaScript and Python**.

### 4.1 Tool Listings (`ListToolsRequestSchema` / `@server.list_tools()`)
* Supports same-file and imported tool descriptor arrays (`TOOLS`), spread/concatenated arrays (`[...gitTools, ...fsTools]`, `a.concat(b)`, Python `[*a, *b]`, `a + b`), imported individual descriptor variables (`[auditTool, searchTool]`), and TS/JS function-returned listings, class-field tool arrays, `.filter(...)`, and `Object.{entries,values,keys}(...).map(...)` projections (bounded to depth ≤ 4 for cross-file resolution, `maxToolListDepth = 12` for nested TS list expressions, and **≤ 128** descriptors per listing).
* Unresolvable or over-cap listings continue to emit only `unresolved_listing` (TS/JS) or `dynamic_listing` (Python) with zero `?N` placeholder tools.

### 4.2 Dispatch Routers (`CallToolRequestSchema` / `@server.call_tool()`)
* **Const/Enum/Property labels:** `switch`/`if` (TS/JS) and `if`/`elif`/`match-case` (Python) resolve same-file and imported string constants, object-property constants, and `enum`/`Enum` members as tool-name dispatch keys.
* **Static handler lookup tables:** Immutable local or imported handler maps:
  * TS/JS: `const handlers = { audit: handleAudit, [TOOL_NAMES.RUN]: handleRun }` indexed via `handlers[name](args)` and `new Map([["audit", handleAudit]])` via `.get(name)`.
  * Python: `HANDLERS = {"audit": handle_audit}` via `HANDLERS[name](arguments)` or `HANDLERS.get(name)`.
  * Each static entry links directly to the target `handlerBody` with the tool arguments mapped to input slot 1. Mutated or duplicate-key tables fall back to `unresolved_dispatch`.
* **Delegated router functions (depth ≤ 4):** When a low-level call handler delegates (`return handleToolCall(request)` / `return await dispatch_tool(name, arguments)`), extraction follows the local or imported router callee up to depth 4 (cycle-checked) to extract its `switch`/`if`/`match`/table dispatch entries.

### 4.3 Bounded Static-Array Registration Loop Unrolling (Cap ≤ 128)
* **TS/JS:** `for (const tool of TOOLS) { server.registerTool(tool.name, ..., tool.handler); }` and `TOOLS.forEach(tool => server.tool(...))` unroll when `TOOLS` resolves to an immutable static array of ≤ 128 `toolDescriptor` objects and the body accesses descriptor properties (`name`, `description`, `inputSchema`/`schema`, `annotations`, `handler`/`execute`). Object-first `registerTool({ name, inputSchema, execute })` calls and structural `.register` factory loops (capped at 8 elements per factory loop) are also extracted.
* **Python:** `for tool in TOOLS: mcp.add_tool(tool.fn, name=tool.name, ...)` and `for name, fn in TOOL_MAP.items(): mcp.add_tool(fn, name=name)` unroll over immutable static lists/tuples/dicts ≤ 128 items.
* Dynamic iterables, mutated arrays, bodies with non-descriptor calls, or collections exceeding the cap continue to emit `loop_registration`.

---

## 5. Zero-Surface Partial-Repo `unattributed_leads` Pipeline

Located in `internal/audit/leads.go` and invoked at the end of `Pipeline.ScanSnapshot`:

* **Trigger:** Fires **strictly** when `len(Tools) == 0 && len(Resources) == 0 && !coverage_complete` (after `scripts/` diagnostic filtering and `promoteZeroSurfaceCoverage`). Complete non-MCP repositories (`coverage_complete: true`) and repositories with ≥ 1 extracted tool or resource always emit zero `unattributed_leads`.
* **Qualifying sinks:** All 11 high-severity Opengrep taint rules outside `scripts/`: `cmd-exec`, `cmd-arg-exec` *(v7)*, `cmd-eval`, `sql-query`, `fs-write-taint`, `fs-delete-taint`, `fs-read`, `ssrf-redirect-bypass` *(v7)*, `ssrf-url`, `env-dynamic-lookup`, `env-exposure`. Structural non-taint rules (`exec`, `fs-write`, `fs-delete`, `fs-overwrite`, `network`, `network-mutating`, `db-mutating`), medium-severity `fs-weak-guard`, and transport-scoped OAuth rules (`oauth-open-redirect`, `oauth-token-passthrough`) are excluded from MCP-tool `unattributed_leads`.
* **Enrichment & display normalization:** `NormalizedCallee` is populated from the language extractors' already-computed `EnrichedCallees` map (`{RuleID, Span}` → callee), falling back to `RuleID` whenever no entry exists in `EnrichedCallees` (for example, if the file failed Tree-sitter parsing or the call site was not enriched). For `env-exposure` matches without a metavariable source, `TaintedParameter` uses the synthetic `"environment"` label. After capping, TS/JS destructured shorthand parameters of the form `{url url}` are normalized to `{url}` for display.
* **Deduplication & Deterministic Cap:** Leads are deduplicated by `(RuleID, Span, TaintedParameter)`. When `ssrf-redirect-bypass` and `ssrf-url` share the same span and non-empty tainted parameter, only `ssrf-redirect-bypass` is retained. Leads are ranked by strict rule priority (`cmd-exec` > `cmd-arg-exec` *(v7)* > `cmd-eval` > `sql-query` > `fs-write-taint` > `fs-delete-taint` > `fs-read` > `ssrf-redirect-bypass` *(v7)* > `ssrf-url` > `env-dynamic-lookup` > `env-exposure`, then `Span.Path`, `StartLine`, `StartColumn`, `EndLine`, `EndColumn`, `NormalizedCallee`, `TaintedParameter`, `RuleID`), capped at **256** leads per repository, and sorted deterministically by `ScanReport.Sort()`.
* **Non-gating boundary:** `unattributed_leads` never enters `findings[]`, never affects `summary.gating_count` or exit code `1`, and is excluded from SARIF `2.1.0` results. See [contracts-and-reporting.md](contracts-and-reporting.md) for JSON, terminal, HTML, and `telltale-sweep` presentation.

---

## 6. v7 Cross-File Extensions

* **Cross-File Class/Instance HTTP Fetcher Propagation (Depth ≤ 4):** Both extractors extend CST-free `moduleSummary` records to index exported/local class methods (`ClassName.methodName` → `FunctionSummary`, tracking instance methods separately from TS `static` methods / Python `@staticmethod` & `@classmethod`) and track immutable local, module-level, and instance-field client bindings (`const api = new ApiClient()`, `this.http = new HttpClient()`, `self.client = ApiClient()`, as well as direct class calls `ApiClient.fetch(url)`). Calls such as `api.get(url)`, `this.http.fetch(url)`, or `ApiClient.fetch(url)` emit bounded `CallEdge` entries under the existing depth-≤-4 and 64-edges-per-surface caps, linking MCP handlers to cross-file HTTP client wrapper classes.
* **Cross-File HTTP/SSE Transport Linking (Depth ≤ 4):** CST-free per-module `TransportModuleSummary` records connect exported web apps, mounted sub-routers, imported middleware, and cross-file `.listen()` / `uvicorn.run()` calls. See [transport-and-oauth.md §1](transport-and-oauth.md#1-cross-file-httpsse-transport-linking-internalextractfactstransportsgo).
