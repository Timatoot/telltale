# Cross-File Discovery, Indirection & Partial-Repo Leads — Architecture & Contracts

This document specifies cross-file static discovery across `internal/extract/typescript`, `internal/extract/python`, `internal/extract/facts`, and `internal/audit`:

1. Multi-phase CST-free cross-module linking (server propagation, constants/enums, schemas, routers, and static-array loops).
2. Handler AST parameter fallback under unresolved schemas.
3. Zero-surface partial-repo `unattributed_leads` collection.
4. Cross-file class/instance HTTP client propagation and transport linking.

---

## 1. Multi-Phase CST-Free Linking Pipeline

Both language extractors (`python` and `typescript`) enforce one core memory and safety invariant: **no Tree-sitter `*sitter.Node`, cursor, or source byte slice ever survives `sourceFile.parse()`**. All cross-file resolution operates over bounded pure-Go module summaries (`moduleSummary`), charging every lookup and expansion to the registering module's `remaining` budget.

```mermaid
flowchart TD
    P1["Phase 1: Per-File CST Parse (parse())<br/>Extract direct & deferred registrations, exported singletons/factories/<br/>consts/enums/schemas/tool lists/routers, server-call edges,<br/>handler AST params & CST callee enrichments"]
    P2["Phase 2: Bounded Server Propagation (depth ≤ 4)<br/>Propagate (role, instanceID) across singletons, cross-file factories,<br/>typed/untyped helpers, options objects & constructors;<br/>materialize deferred registrations"]
    P3["Phase 3: Cross-File Metadata & Router Linking (depth ≤ 4)<br/>Resolve imported const/enum/object-prop names, descriptions & template literals,<br/>imported Zod/JSON schemas, zodToJsonSchema, imported/spread/conditional tool arrays,<br/>delegated CallTool routers/thunks, lookup maps & static-array loops (≤ 128)"]
    P4["Phase 4: AST Fallback, Sink Join & Call-Chain Propagation<br/>Merge handler AST params when ParametersIncomplete;<br/>run joinBody, Go call-chain propagation (depth ≤ 4) & interfile join"]
    P5["Phase 5: Zero-Surface Partial-Repo Leads (internal/audit)<br/>If tools == 0 && resources == 0 && !coverage_complete,<br/>collect bounded Opengrep taint leads outside scripts/"]

    P1 --> P2 --> P3 --> P4 --> P5
```

### Shared Bounds & Safety Invariants

* **Depth cap:** All cross-file symbol resolution, barrel re-export traversal, server propagation, and delegated router traversal cap at depth 4 with an active visited-symbol cycle set.
* **Mutation invalidation:** Any variable, object, map, or array targeted by reassignment, property write, `Object.assign`, or mutating methods (`push`, `splice`, `set`, `update`, etc.) is marked unstable and never exported or resolved as a static constant, schema, tool list, or handler lookup table.
* **Determinism:** All map iterations during propagation, materialization, deduplication, and linking use sorted keys (`slices.Sorted`).
* **Budget accounting:** Every cross-file edge, expanded schema parameter, materialized tool, and unrolled loop element charges `moduleSummary.remaining`; exceeding the budget aborts linking cleanly with a `resource_limit` parse error.

---

## 2. TypeScript/JS Cross-File Schema Resolution & Handler AST Fallback

### 2.1 Cross-File `inputSchema` & `zodToJsonSchema` Resolution

* **Pure-Go `schemaSummary`:** Immutable module-level Zod object schemas (`z.object({...})`, `.extend()`, `.merge()`, spreads), raw Zod field maps, and JSON-Schema objects (`{ type: "object", properties: {...} }`) summarize into CST-free `schemaSummary` records (`Parameters`, `Complete`, `UnresolvedDescriptions`, `ZodObject`, `MetadataBytes`).
* **Combinators & modifiers:** Literal boolean masks for `.pick()` and `.omit()` project parameter names and descriptions; dynamic masks stay unresolved. `.partial()`, `.required()`, `.deepPartial()`, `.catchall()`, and `.meta()` preserve the field set (optionality is not represented in `model.Parameter`). `.pipe()` and `.transform()` retain input fields with `TypeUncertain: true`. `z.preprocess(fn, inner)` unwraps to its second argument: direct scalar inner schemas (`z.string()`, `z.coerce.number()`, `z.boolean()`) keep their declared type (composite or ambiguous inner schemas stay `TypeUncertain: true` so string taint is never suppressed). No-op peeling modifiers (`.optional()`, `.nullable()`, `.nullish()`, `.default()`, `.catch()`, `.readonly()`, `.brand()`, `.refine()`, `.superRefine()`, `.strict()`, `.passthrough()`, `.strip()`, and string/number validators like `min`, `max`, `length`, `regex`, `trim`, `email`, `url`, `uuid`, `int`, `positive`, `gt`, `lt`) unwrap without altering field types. `z.coerce.*` and raw shapes wrapped in `as const` / `satisfies` resolve through the same bounded summaries.
* **Field-schema helpers & exported raw shapes:** Immutable local or exported helper functions returning a single Zod field schema (`lenientString()`, `lenientOptionalNumber()`, `agentRunIdSchema()`) summarize into CST-free field schemas carrying declared type, uncertainty, and description metadata (depth ≤ 4, cycle-checked); callers merge any outer `.describe(...)` description. Exported raw shape objects whose fields reference imported field helpers (`agentRunInputShape`) resolve through Phase 3 field references rather than being dropped during Phase 1.
* **Transparent wrappers & projections:** `zodToJsonSchema(arg, ...)` and `z.toJSONSchema(arg)` unwrap directly to `arg`; `<schema>.shape` projects a Zod object schema to its raw field map. A 1-argument schema-position call `fn(arg)` unwraps when `arg` resolves to a valid schema and `fn` resolves same-file or via cross-file imports (≤ 4 hops, cycle-checked) to an identity wrapper: returns its parameter directly, declares an identity generic return signature (`dialectNeutral<S extends StandardSchemaWithJSON>(schema: S): S`), or returns an object literal spreading/wrapping `param["~standard"]` without adding or removing schema properties. Field-mutating wrappers (`addHiddenField(z.object(shape))`, `mergeExtraFields(...)`) do not unwrap and retain `unresolved_input_schema`.
* **Cross-file linking & overload disambiguation:** Imported schemas (direct or via barrel re-exports ≤ 4 hops) resolve in Phase 3 before `joinBody`/`propagate`, populating `tool.Parameters` (`DeclaredType` and descriptions) without emitting `unresolved_input_schema`. `McpServer.tool(name, [desc], importedSchema, handler)` defers overload resolution to Phase 3 rather than eagerly emitting `ambiguous_overload`.

### 2.2 Handler AST Parameter Fallback

When `inputSchema` remains unresolved or incomplete after Phase 3 (external schema library, dynamic builder, or cycle/depth cap):

Extraction sources (`handlerASTParams`, Phase 1):

* **Destructured first parameter:** `async ({ url, port = 80 }: { url: string; port?: number }) => ...` extracts literal keys; inline primitive TS annotations (`string`, `number`, `boolean`, `bigint`, nullable scalar unions) populate `DeclaredType`; missing, aliased, or complex types set `TypeUncertain: true` so scalar taint filtering fails open safely.
* **Plain-identifier or low-level request parameter:** `async (args) => ...` or `async (req) => ...` collects directly accessed literal keys (`args.url`, `args["url"]`, `req.params.arguments.url`, `const { url } = req.params.arguments`) with empty `DeclaredType` and `TypeUncertain: true`.

**Honesty contract:** Missing parameter names merge into `tool.Parameters` before `joinBody`/`propagate` (unlocking taint, call-chains, and `argsynth`), while `tool.ParametersIncomplete` stays `true` and `unresolved_input_schema` stays recorded—preserving `--strict` honesty and suppressing live parameter-name `POISON-RUNTIME-DRIFT` when a handler destructures a subset of declared parameters.

---

## 3. Bounded Server Propagation & Cross-File `const` / `Enum` Resolution

Applies symmetrically to both TypeScript/JavaScript and Python.

### 3.1 Supported Server Indirection Patterns (Depth ≤ 4)

* **Exported server singletons:** Module-level `export const server = new McpServer(...)` / `new Server(...)` / `new FastMCP(...)` (TS/JS) and `mcp = FastMCP(...)` / `server = Server(...)` (Python) export (`serverRole`, `instanceKey`).
* **Cross-file factory returns:** Exported factory functions (`createServer()`) propagate annotated or single-kind inferred return roles across modules.
* **Cross-file subclasses & conditional server classes:** Generic-subscripted bases (`FastMCP[T]`) and multi-level cross-file subclass chains (`A -> B -> MCPServer`) resolve through exported base-class references up to depth 4 with cycle detection. Conditional server-class variables (`type[MCPServer]` annotations or branches whose assignments all resolve to one server kind) instantiate concrete servers; mixed or unknown kinds fail closed.
* **FastMCP `mount()` / `import_server()` composition:** Cross-file subserver instances mounted onto a root server (depth ≤ 4, cycle-checked) keep their original `DeclarationLocation`/`SourceLocation` and taint attribution. Literal namespaces prefix mounted tool names as `<namespace>_<tool>`, single-root mounts avoid duplicate unprefixed tools, non-literal namespaces keep base names and record `computed_name`, and composed root files skip `mcp_sdk_no_tools_extracted`.
* **Imported-module registration lists:** Immutable lists/tuples of imported intra-repo modules (`_MODULES = [app, shell]`, ≤ 128 entries, invalidated on mutation) propagate `mcp` through `for mod in _MODULES: mod.register(mcp, ...)` by emitting a bounded `serverCallEdge` per module to that module's `register` function. Positional or keyword server arguments propagate when passed directly; preceding `*args` or a `**kwargs` splat that could collide with a keyword server argument aborts propagation.
* **Cross-file decorator factories & kwargs helpers:** One-hop imported or re-exported decorator factories (`_tool`, `_read_only`) and dict-literal `**kwargs` helpers (`_spec_kwargs`) resolve up to depth 4 with cycle detection and mutation invalidation; their server receiver and static metadata apply at the call site, while uncalled nested factories remain inert.
* **Typed & untyped helper functions:** Direct calls `registerTools(server)` / `register_tools(mcp)` propagate (`serverRole`, `instanceKey`) into matching callee parameters (chained up to depth 4).
* **Options-object passing:** `registerTools({ server, db })` / `register_tools(server=mcp)` propagate into destructured object params, keyword args, or property reads (`opts.server`).
* **Constructor injection:** `new ToolRegistrar(server)` / `ToolRegistrar(mcp)` propagate into constructor-assigned instance fields (`this.server` / `self.server`).
* **TS/JS 1-hop registration wrapper helpers & factory tables:** Local and exported helpers, plus class regular and ES private `#` method wrappers invoked via `this.<method>(...)`, whose body directly forwards parameters (positional, destructured fields, or whole config objects; inline forwarding callbacks capped at 64 args; wrapper bodies capped at 64 statements and 6 call args) into `server.registerTool(...)` / `server.tool(...)` extract each direct call site (up to depth 4). Factories returning object-property binding tables (`{ ...seed, registerTool, customTool }`, including spread-inherited and local bound methods, bounded delegation to a sibling local wrapper, and destructured method bindings) propagate their CST-free property tables cross-file with barrel re-export resolution, and property calls are mapped onto the concrete server argument at the factory call site (deferred through bounded server propagation when needed). Pure forwarding/observability wrapper bodies remain eligible when they pass the caller callback through a local helper (`trackTool(name, callback, ...)`) or forward `{ ...config, inputSchema }` preserving caller metadata, while any wrapper body containing an Opengrep sink fails closed. Dynamic forwarding, multi-hop chains, uncalled wrappers, and escaped wrapper references fail closed with `unresolved_registrations`.
* **Typed wrapper-table interfaces & propagation:** An exported or local factory with an explicit named return type (`createRegistrationContext(...): McpRegistrationContext<Env>`) associates that `(declFile, typeName)` with its CST-free `wrapperTable` (stripping generic arguments and following cross-file type imports/barrels ≤ 4 hops); conflicting factories for the same type drop the association fail-closed. Parameters annotated with that type inherit the `wrapperTable`, and a bounded deterministic BFS (depth ≤ 4, visited-symbol cycle set, cap 32 bindings per parameter slot, sorted keys) propagates the table through typed parameters, direct helper calls (`registerBlogTools(context)`), and options-object callbacks (`createAuthenticatedMcpApp({ register(context) { ... } })` when the callee forwards `options.register(context)` through object-spread forwarding). A 1-hop local helper delegating to a `wrapperTable` method (`({ name, context, callback, schema }) => context.accountTool(...)`) composes at depth ≤ 2 while preserving the handler position for sink taint attribution. Static array `.forEach` / `for..of` loops over immutable descriptors (≤ 128) calling a propagated `wrapperTable` method unroll each element; dynamic or over-cap loops emit `loop_registration`.
* **TS typed server & registrar aliases:** Same-file and cross-file exported type aliases (`export type`, `export { type ... }`, wildcard barrels ≤ 4 hops) resolving to `McpServer`, `Server`, or `FastMCP` directly or via unshadowed `Pick`/`Omit`/`Readonly` resolve typed params, class fields, and factory return types without triggering runtime MCP import indicators.
* **Slot & constructor caps:** Parameter/field propagation binding lists cap at 32 entries per slot in both extractors; TS/JS caps tracked `new` calls at 64 per class.

### 3.2 Instance Isolation & False-Attribution Guards

* Low-level `Server` instances retain distinct `instanceKey` values across propagation so `ListTools` and `CallTool` in different helpers for the same `Server` link cleanly while distinct `new Server()` instances never cross-wire.
* Deferred helper registrations materialize only when a proven official-SDK (`McpServer`, `Server`, `FastMCP`, `MCPServer`) receiver reaches the parameter; unrelated Express/HTTP server objects or uncalled helpers never emit tools or false `unresolved_server_receiver` gaps.

### 3.3 Cross-File `const`, Object-Property, and `enum` / `Enum` Resolution

* **TS/JS:** Immutable exported string constants, `as const` / unmutated object literal string fields (`TOOL_NAMES.AUDIT`, `AUDIT_TOOL.name`), TS string enum members, immutable object spreads in `const` name maps (`{ ...BASE_TOOLS, extra: "extra_tool" }`, later keys override earlier, depth ≤ 4, cycle-checked and mutation-invalidated), binary `+` string concatenation (`const P = PRODUCT.id` folded into `P + '_guide'` and `P + '://guide'`, depth ≤ 4 with a 4 KiB string cap), and template literals whose substitutions all fold to immutable string constants (nested up to depth 4, including cross-file imports and member chains) resolve up to depth 4 for tool/resource names, URIs, descriptions, titles, and dispatch labels. Parameter logical fallbacks `toolName || "default"` and `toolName ?? "default"` (formal parameter or local `const` alias LHS with a static RHS) fold to the RHS default when uncalled or called without the slot, and materialize distinct tools for literal call-site argument overrides (capped at 32 overrides per helper). Templates or fallbacks with unknown, mutable, arbitrary-call, or depth-bounded LHS/substitutions remain unresolved (for example `dynamicFn() || "default"` stays `computed_name`).
* **Python:** Immutable module-level string constants, `Enum`/`StrEnum` string members, and unmutated dict/namespace string fields resolve up to depth 4 for `@mcp.tool(name=...)`, `add_tool`, `types.Tool(name=...)`, `@server.call_tool()` branches, and resources.

---

## 4. ListTools / CallTool Static Routers & Static-Array Loop Unrolling

Applies symmetrically to both TypeScript/JavaScript and Python.

### 4.1 Tool Listings (`ListToolsRequestSchema` / `@server.list_tools()`)

Resolves same-file and imported tool arrays (`TOOLS`), spread/concatenated arrays (`[...a, ...b]`, `a.concat(b)`, Python `[*a, *b]`, `a + b`), conditional ternary spreads (`...(cond ? [...] : [...])`) that union both static branches and deduplicate matching descriptors within the ternary, imported individual descriptor variables, and TS/JS function-returned listings, class-field arrays, `.filter(...)`, and `Object.{entries,values,keys}(...).map(...)` projections (depth ≤ 4 cross-file, `maxToolListDepth` = 12 nested TS list expressions, ≤ 128 descriptors per listing). Ternary branches with a dynamic side retain known descriptors and emit `unresolved_listing` for the unresolved side.

Unresolvable or over-cap listings emit only `unresolved_listing` (TS/JS) or `dynamic_listing` (Python) with zero `?N` placeholder tools.

### 4.2 Dispatch Routers (`CallToolRequestSchema` / `@server.call_tool()`)

* **Const/Enum/Property labels:** `switch`/`if` (TS/JS) and `if`/`elif`/`match-case` (Python) resolve same-file and imported constants, object properties, and enum/Enum members as dispatch keys.
* **Static handler lookup tables:** Immutable local or imported TS/JS object maps (`handlers[name](args)`), Maps (`.get(name)`), and Python dicts (`HANDLERS[name]` / `.get(name)`) link directly to `handlerBody` with tool arguments in slot 1. Mutated or duplicate-key tables fall back to `unresolved_dispatch`.
* **Delegated routers (depth ≤ 4):** Follows local or imported router callees (`handleToolCall(request)` / `dispatch_tool(name, arguments)`) up to depth 4 (cycle-checked) to extract dispatch entries. Request and argument forwarding match formal parameter positions, supporting routers that receive the request or forwarded argument at any position; mismatched positions fail closed.
* **Higher-order wrappers & thunks:** Inline `arrow_function`/`function_expression` thunk arguments of top-level (and nested wrapper) calls, such as `runWithCallAttribution(..., () => dispatchToolRequest(req))`, are traversed with the outer handler's request bindings even when the wrapper itself is opaque/imported. A single-parameter inline thunk is aliased to forwarded owner-parameter bindings (bounded to 8 candidates) and resolved by matching the caller's request position; unrelated or unmatched thunks remain unresolved.

### 4.3 Bounded Static-Array Registration Loop Unrolling (Cap ≤ 128)

* **TS/JS:** `for (const tool of TOOLS)` and `TOOLS.forEach(...)` unroll over immutable static arrays (≤ 128 descriptors) whose body accesses descriptor properties (`name`, `description`, `inputSchema`/`schema`, `annotations`, `handler`/`execute`), including static `...(cond ? [...] : [...])` spreads (and spreads of immutable array constants) that union both ternary branches; plus object-first `registerTool({ ... })` and structural `.register` factory loops (capped at 8 elements per factory loop).
* **Python:** `for tool in TOOLS: mcp.add_tool(...)` and `for name, fn in TOOL_MAP.items(): mcp.add_tool(...)` unroll over immutable static lists/tuples/dicts (≤ 128 items). Static dict-key helper loops (`for name in READ_SPECS: _register(server, transport, name)`) unroll each immutable key (same-file or imported, ≤ 128) through a 1-hop helper calling `server.add_tool(handlerExpr, name=name, ...)`, resolving direct or literal-comparison conditional handler expressions (`fn_a if name == "a" else fn_b`) per key.

Dynamic iterables, mutated collections, dynamic ternary branches, non-descriptor bodies, or over-cap loops emit `loop_registration`.

---

## 5. Zero-Surface Partial-Repo `unattributed_leads` Pipeline

Implemented in `internal/audit/leads.go` at the end of `Pipeline.ScanSnapshot`:

* **Trigger:** Fires strictly when `len(Tools) == 0 && len(Resources) == 0 && !coverage_complete` (after `scripts/` diagnostic filtering and `promoteZeroSurfaceCoverage`). Complete non-MCP repos and repos with ≥ 1 extracted tool or resource always emit zero leads.
* **Qualifying sinks:** High-severity Opengrep taint rules outside `scripts/`: `cmd-exec`, `cmd-powershell-exec`, `cmd-arg-exec`, `cmd-eval`, `sql-query`, `fs-write-taint`, `fs-delete-taint`, `fs-read`, `ssrf-redirect-bypass`, `ssrf-url`, `env-dynamic-lookup`, `env-exposure`. Structural non-taint rules, medium-severity `fs-weak-guard`, and transport-scoped OAuth rules (`oauth-open-redirect`, `oauth-token-passthrough`) are excluded.
* **Enrichment & display normalization:** Populates `NormalizedCallee` from `EnrichedCallees` (`{RuleID, Span}` → callee), falling back to `RuleID` when unenriched. `env-exposure` without a metavariable source uses `"environment"`. After capping, TS/JS destructured shorthand `{url url}` normalizes to `{url}`.
* **Deduplication, priority & cap:** Deduplicates by `(RuleID, Span, TaintedParameter)`; when `ssrf-redirect-bypass` and `ssrf-url` share the same span and non-empty tainted param, retains only `ssrf-redirect-bypass`. Ranks by strict rule priority (`cmd-exec` > `cmd-powershell-exec` > `cmd-arg-exec` > `cmd-eval` > `sql-query` > `fs-write-taint` > `fs-delete-taint` > `fs-read` > `ssrf-redirect-bypass` > `ssrf-url` > `env-dynamic-lookup` > `env-exposure`, then span/callee/param/rule), caps deterministically at 256 leads per repo, and sorts via `ScanReport.Sort()`.
* **Non-gating boundary:** Never enters `findings[]`, never affects `summary.gating_count` or exit 1, and is excluded from SARIF 2.1.0. See `contracts-and-reporting.md` for presentation details.

---

## 6. Cross-File Class/Instance HTTP Fetchers & Transport Linking

* **Class/instance HTTP client propagation (depth ≤ 4):** Both extractors index exported/local class methods (`ClassName.methodName` → `FunctionSummary`, separating instance methods from TS `static` / Python `@staticmethod` & `@classmethod`) in CST-free `moduleSummary` records and track immutable local, module-level, and instance-field bindings (`const api = new ApiClient()`, `this.http = new HttpClient()`, `self.client = ApiClient()`, and direct `ApiClient.fetch(url)`). Outgoing calls emit bounded `CallEdge` entries under the depth-≤ 4 and 64-edge-per-surface caps.
* **Cross-file HTTP/SSE transport linking (depth ≤ 4):** CST-free `TransportModuleSummary` records connect exported web apps, mounted sub-routers, imported middleware, and cross-file listeners (see `transport-and-oauth.md` §1).

---

## 7. Cross-File `ui://` HTML Asset Discovery & Resource Association

* **Bounded helper discovery (`internal/ingest`):** Starting from source files containing `ui://` resource literals, the snapshot walker follows static Python (`import` / `from ... import`, relative packages, `import_module`) and TS/JS (`import` / `export from`, `require(...)`, dynamic `import(...)`, relative extension probing, and `tsconfig.json` path aliases) imports down to depth **4** and at most **256** visited files. HTML candidates from reachable helper modules are collected only when the repository declares a `ui://` resource; unreferenced HTML literals and unimported modules are not snapshotted. Candidate extraction is bounded (token/string/path-ref caps) and recognizes literal paths plus `Path(...) / ...`, `path.join`/`resolve`, `importlib.resources.files(...).joinpath(...)`/`/`, `read_text`-style, and `pkgutil.get_data` path forms. All copied HTML assets remain subject to the existing 512 KiB per-file, 128-file, non-symlink `os.Root` snapshot budget and are stored only in `Snapshot.HTMLFiles`.
* **Resource-to-helper association (`internal/extract/ui.go`):** `annotateUIAssets` resolves the same bounded static import graph (depth **4**, ≤ 128 source files per resource) from each resource's handler location. Same-file `ui://` literals retain nearest-literal association; helper modules without `ui://` literals attach their HTML path candidates to every resource whose handler reaches them through the import graph. Extracted paths are normalized against `Snapshot.HTMLFiles` by exact path first, then unique repo path suffix, then unique basename, and sorted deterministically.
* **Static audit boundary (`internal/audit/appaudit.go`):** `evaluateAppUI` audits only `resource.HTMLPaths` resolved into `Snapshot.HTMLFiles`, reading snapshot bytes through `os.Root` and passing them to `pkg/appaudit` with the resource URI and `_meta.ui` metadata. Cross-file assets are attributed back to the declaring `ui://` resource exactly like same-file assets.
