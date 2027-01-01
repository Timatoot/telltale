# Cross-File Discovery, Indirection & Partial-Repo Leads — Architecture & Contracts

This document specifies cross-file static discovery across `internal/extract/typescript`, `internal/extract/python`, `internal/extract/facts`, and `internal/audit`:

1. Multi-phase CST-free cross-module linking (server propagation, constants/enums, schemas, routers, and static-array loops).
2. Handler AST parameter fallback under unresolved schemas.
3. Zero-surface partial-repo `unattributed_leads` collection.
4. Cross-file class/instance HTTP client propagation and transport linking.
5. Cross-file `ui://` HTML asset discovery and resource association.
6. Intra-server cross-tool shared-state and write-to-execution chains (`CHAIN-*` findings and non-gating `chain_candidates[]`).

---

## 1. Multi-Phase CST-Free Linking Pipeline

Both language extractors (`python` and `typescript`) enforce one core memory and safety invariant: **no Tree-sitter `*sitter.Node`, cursor, or source byte slice ever survives `sourceFile.parse()`**. All cross-file resolution operates over bounded pure-Go module summaries (`moduleSummary`), charging every lookup and expansion to the registering module's `remaining` budget.

1. **Phase 1 — Per-File CST Parse (`parse()`):** Extract direct and deferred registrations, exported singletons/factories/consts/enums/schemas/tool lists/routers, server-call edges, handler AST params, state/capability summaries, and CST callee enrichments.
2. **Phase 2 — Bounded Server Propagation (depth `≤ 4`):** Propagate `(role, instanceID)` across singletons, cross-file factories, subclasses, `mount()`/`import_server()`, helper functions, options objects, constructors, and wrapper tables; materialize deferred registrations.
3. **Phase 3 — Cross-File Metadata & Router Linking (depth `≤ 4`):** Resolve imported `const`/enum/object-prop names, descriptions, and template literals; imported Zod/JSON schemas and `zodToJsonSchema`; imported/spread/conditional/manifest tool arrays; delegated `CallTool` routers/thunks, lookup maps, return-object handlers, and static-array loops (`≤ 128`).
4. **Phase 4 — AST Fallback, Sink Join & Call-Chain Propagation:** Merge handler AST params when `ParametersIncomplete`; run `joinBody`, Go call-chain propagation (depth `≤ 4`), and interfile join for tools, resources, and prompts.
5. **Phase 5 — Zero-Surface Partial-Repo Leads (`internal/audit`):** If `tools == 0 && resources == 0 && prompts == 0 && !coverage_complete`, collect bounded Opengrep taint leads outside `scripts/`.

### Shared Bounds & Safety Invariants

* **Depth cap:** All cross-file symbol resolution, barrel re-export traversal, server propagation, and delegated router traversal cap at depth `4` with an active visited-symbol cycle set.
* **Mutation invalidation:** Any variable, object, map, or array targeted by reassignment, property write, `Object.assign`, or mutating methods (`push`, `splice`, `set`, `update`, etc.) is marked unstable and never resolved as a static constant, schema, tool list, or handler lookup table (except the bounded Python `filteredStatic` single-filter rule in §4.1).
* **Determinism:** All map iterations during propagation, materialization, deduplication, and linking use sorted keys (`slices.Sorted`).
* **Budget accounting:** Every cross-file edge, expanded schema parameter, materialized tool, and unrolled loop element charges `moduleSummary.remaining`; exceeding the budget aborts linking cleanly with a `resource_limit` parse error.

---

## 2. TypeScript/JS Cross-File Schema Resolution & Handler AST Fallback

### 2.1 Cross-File `inputSchema` & `zodToJsonSchema` Resolution

* **Pure-Go `schemaSummary`:** Immutable module-level Zod object schemas (`z.object({...})`, `.extend()`, `.merge()`, spreads), raw Zod field maps, and JSON-Schema objects (`{ type: "object", properties: {...} }`) summarize into CST-free `schemaSummary` records (`Parameters`, `Complete`, `UnresolvedDescriptions`, `ZodObject`, `MetadataBytes`).
* **Combinators & modifiers:** Literal boolean masks for `.pick()`/`.omit()` project fields; dynamic masks stay unresolved. `.partial()`, `.required()`, `.deepPartial()`, `.catchall()`, and `.meta()` preserve the field set. `.pipe()` and `.transform()` retain input fields with `TypeUncertain: true`. `z.preprocess(fn, inner)` unwraps to its second argument (direct scalar inner schemas keep declared types; composite/ambiguous stay `TypeUncertain: true`). No-op peeling modifiers (`.optional()`, `.nullable()`, `.nullish()`, `.default()`, `.catch()`, `.readonly()`, `.brand()`, `.refine()`, `.superRefine()`, `.strict()`, `.passthrough()`, `.strip()`, and string/number validators) unwrap without altering field types. `z.coerce.*` and raw shapes wrapped in `as const` / `satisfies` resolve through the same bounded summaries.
* **Field-schema helpers & exported raw shapes:** Immutable local or exported helpers returning a single Zod field schema summarize into CST-free field schemas carrying declared type, uncertainty, and description (depth `≤ 4`, cycle-checked), merging outer `.describe(...)`. Exported raw shape objects referencing imported field helpers resolve in Phase 3.
* **Transparent wrappers & projections:** `zodToJsonSchema(arg, ...)` and `z.toJSONSchema(arg)` unwrap directly to `arg`; `<schema>.shape` projects a Zod object schema to its raw field map. A 1-argument schema-position call `fn(arg)` unwraps when `fn` resolves (same-file or cross-file `≤ 4` hops, cycle-checked) to an identity wrapper (returns param directly, declares an identity generic signature `<S>(schema: S): S`, or wraps `param["~standard"]` without adding/removing properties). Field-mutating wrappers do not unwrap and retain `unresolved_input_schema`.
* **Cross-file linking & overload disambiguation:** Imported schemas (direct or via barrels `≤ 4` hops) resolve in Phase 3 before `joinBody`/`propagate` without emitting `unresolved_input_schema`; `McpServer.tool(name, [desc], importedSchema, handler)` defers overload resolution to Phase 3 instead of eagerly emitting `ambiguous_overload`.

### 2.2 Handler AST Parameter Fallback

When `inputSchema` remains unresolved or incomplete after Phase 3 (external schema library, dynamic builder, or cycle/depth cap), Phase 1 `handlerASTParams` extracts keys from:

* **Destructured first parameter:** `async ({ url, port = 80 }: { url: string; port?: number }) => ...` extracts literal keys with inline primitive TS annotations (`string`, `number`, `boolean`, `bigint`, nullable scalar unions); missing, aliased, or complex types set `TypeUncertain: true` so scalar taint filtering fails open.
* **Plain-identifier or low-level request parameter:** `async (args) => ...` or `async (req) => ...` collects directly accessed literal keys (`args.url`, `args["url"]`, `req.params.arguments.url`, `const { url } = req.params.arguments`) with empty `DeclaredType` and `TypeUncertain: true`.

**Honesty contract:** Missing parameter names merge into `tool.Parameters` before `joinBody`/`propagate` (unlocking taint, call-chains, and `argsynth`), while `tool.ParametersIncomplete` stays `true` and `unresolved_input_schema` stays recorded—preserving `--strict` honesty and suppressing live parameter-name `POISON-RUNTIME-DRIFT` on partial destructuring.

---

## 3. Bounded Server Propagation & Cross-File `const` / `Enum` Resolution

Applies symmetrically to both TypeScript/JavaScript and Python.

### 3.1 Supported Server Indirection Patterns (Depth `≤ 4`)

* **Exported server singletons & cross-file factories:** Module-level `McpServer`/`Server`/`FastMCP` singletons and exported factory functions (`createServer()`) propagate `(serverRole, instanceKey)` across modules.
* **Cross-file subclasses & conditional server classes (Python):** Generic-subscripted bases (`FastMCP[T]`) and multi-level cross-file subclass chains resolve up to depth `4` (cycle-checked). Conditional server-class variables (`type[MCPServer]` or branches resolving to one server kind) instantiate concrete servers; mixed/unknown kinds fail closed.
* **FastMCP `mount()` / `import_server()` composition (Python):** Mounted subserver tools keep their original `DeclarationLocation`/`SourceLocation` and taint attribution (depth `≤ 4`, cycle-checked). Literal `namespace=`/`prefix=` values prefix names as `<namespace>_<tool>` (single-root mounts avoid duplicate unprefixed tools); non-literal namespaces keep base names and record `computed_name`; composed root files skip `mcp_sdk_no_tools_extracted`.
* **Imported-module registration lists (Python):** Immutable lists/tuples of imported intra-repo modules (`_MODULES = [app, shell]`, `≤ 128` entries) propagate `mcp` through `for mod in _MODULES: mod.register(mcp, ...)` when passed as direct positional/keyword args (colliding `*args`/`**kwargs` splats abort propagation).
* **Decorator factories & `**kwargs` helpers (Python):** One-hop local or cross-file decorator factories (`@_tool(_read_only(...))`) merge factory-body and call-site args, resolve 1-hop `ToolAnnotations` helpers, infer the decorated `def` name when `name=` is omitted, and support nested `register(mcp)` factories (uncalled nested factories stay inert). `**kwargs` splats resolving to local/imported dict-literal helpers (depth `≤ 4`, cycle-checked) apply static metadata, infer `def` name when `"name"` cannot be overridden, and keep dynamic metadata in `unresolved_descriptions`; non-dict returns, inner splats, or dynamic names record `computed_name`.
* **Helpers, options objects & constructor injection:** Direct calls (`registerTools(server)` / `register_tools(mcp)`), options-object/keyword passing (`registerTools({ server })` / `register_tools(server=mcp)`), and constructor injection (`new ToolRegistrar(server)` → `this.server` / `self.server`) propagate up to depth `4`.
* **TS/JS 1-hop registration wrappers & factory tables:** Local/exported helpers and class regular/ES-private (`#`) method wrappers forwarding directly into `server.registerTool(...)`/`server.tool(...)` (inline callbacks `≤ 64` args, wrapper bodies `≤ 64` statements and `≤ 6` call args) extract each direct call site (depth `≤ 4`). Factories returning object-property binding tables (`{ ...seed, registerTool, customTool }`) propagate cross-file via barrels and map property calls onto the concrete server argument. Pure forwarding/observability wrappers remain eligible; any wrapper body containing an Opengrep sink, dynamic forwarding, multi-hop chain, or escaped wrapper fails closed with `unresolved_registrations`.
* **Typed wrapper-table interfaces & server type aliases (TS):** Factories with an explicit named return type associate `(declFile, typeName)` with their CST-free `wrapperTable` (conflicting factories for the same type fail closed) and propagate via deterministic BFS (depth `≤ 4`, `≤ 32` bindings/slot) through typed params, helper calls, options callbacks, 1-hop delegating helpers (depth `≤ 2`), and static loops (`≤ 128`). Exported type aliases (`McpServer`, `Server`, `FastMCP`, `Pick`/`Omit`/`Readonly`, barrels `≤ 4` hops) resolve typed params/fields/returns without triggering runtime MCP import indicators.
* **Prompt & instruction cross-file linking:** `instructions`, prompt metadata, and argument descriptions resolve through bounded cross-file constants (depth `≤ 4`); low-level `list_prompts`/`get_prompt` join across propagated server instances by literal prompt name, and prompt handlers participate in Go depth-4 call-chain propagation with `SurfaceID: prompt.PromptID` and empty `ToolID`.
* **Slot & constructor caps:** Parameter/field propagation binding lists cap at `32` entries per slot in both extractors; TS/JS caps tracked `new` calls at `64` per class.

### 3.2 Instance Isolation & False-Attribution Guards

* Low-level `Server` instances keep distinct `instanceKey` values across propagation so `ListTools` and `CallTool` in separate helpers link cleanly without cross-wiring distinct `new Server()` instances.
* Deferred helper registrations materialize only when a proven official-SDK (`McpServer`, `Server`, `FastMCP`, `MCPServer`) receiver reaches the parameter; unrelated Express/HTTP apps or uncalled helpers never emit tools or false `unresolved_server_receiver` gaps.

### 3.3 Cross-File `const`, Object-Property, and `enum` / `Enum` Resolution

* **TS/JS:** Immutable exported string constants, `as const` / unmutated object fields, string enum members, immutable object spreads (`{ ...BASE, extra: "x" }`), binary `+` string concatenation (depth `≤ 4`, `4 KiB` cap), and fully static template literals (nested depth `≤ 4`) resolve for tool/resource/prompt names, URIs, descriptions, titles, and dispatch labels. Parameter logical fallbacks (`toolName || "default"`, `toolName ?? "default"`) fold to the static RHS when omitted and materialize distinct tools for literal call-site overrides (capped at `32`/helper); dynamic/mutable LHS stays `computed_name`.
* **Python:** Immutable module-level string constants, `Enum`/`StrEnum` members, and unmutated dict/namespace string fields resolve up to depth `4` for `@mcp.tool(name=...)`, `add_tool`, `types.Tool(name=...)`, `@server.call_tool()` branches, and resources.

---

## 4. ListTools / CallTool Static Routers & Static-Array Loop Unrolling

Applies symmetrically to both TypeScript/JavaScript and Python.

### 4.1 Tool Listings (`ListToolsRequestSchema` / `@server.list_tools()`)

Resolves same-file and imported tool arrays, spread/concatenated arrays, conditional ternary spreads (unioning static branches and deduplicating matching descriptors; dynamic sides keep known descriptors and emit `unresolved_listing`), imported descriptor variables, TS/JS factory-returned arrays (depth `≤ 4`), `Object.freeze(...)` arrays/descriptors, class-field arrays, `.filter(...)`, and `Object.{entries,values,keys}(...).map(...)` projections (cross-file depth `≤ 4`, `maxToolListDepth = 12`, `≤ 128` descriptors/listing).

* **Raw `setRequestHandler` strings (TS/JS):** On a proven low-level `Server`, raw method strings (`'tools/list'`, `'tools/call'`, `'resources/list'`, `'resources/read'`, `'resources/templates/list'`) and `z.literal(...)` equivalents map to the standard request schema roles.
* **`.map(...)` projections (TS/JS):** Projections over resolvable tool lists (including identity projection helpers) retain underlying descriptor metadata and `DeclarationLocation`, preserving any dynamic-spread `unresolved_listing` gap; dynamic name rewrites fail closed.
* **Category-array objects (TS/JS):** Immutable maps of category names to static tool arrays (`≤ 64` categories, `128` total descriptors) resolve via member access, `Object.values(...).flat()`, `flatMap(...)`, and `.flat()` in sorted category order; mutated/cyclic maps fail closed.
* **Multi-entrypoint deduplication:** Deduplicates identical tools only when `(Name, DeclarationLocation)` and handler identity both match (keeping distinct handlers separate so no taint is lost).
* **Manifest-backed listings:** Static `tools.json` manifests (TS/JS `JSON.parse(readFileSync(...))`, `path.join`/`resolve`, static `import`/`require`, manual `tools/list` arrays; Python `json.loads(...)` literals or helper chains up to depth `4`) materialize `ToolFact`s with `DeclarationLocation` at the manifest (`POISON-*` and `SCHEMA-*` evaluated). Generic proxy listings leave `SourceLocation` unset and emit one deduplicated `unresolved_dispatch` gap; malformed/rejected manifests fail closed without placeholder tools.
* **Filter-reassigned static dicts & class-instance listings (Python):** A static dict reassigned at most once by a read-only filter call `TOOLS = <fn>(TOOLS, ...)` with zero mutations retains its initial dict as a known superset (`filteredStatic`). `@server.list_tools()` iteration over `TOOLS.values()` resolves each instance's tool name (dict key, `get_name()`, `@property`/`@override`, class attributes), description, and schema (bounded inheritance depth `≤ 4`, cycle-checked; dynamic `get_input_schema()` sets `ParametersIncomplete` + `unresolved_input_schema`).

Unresolvable or over-cap listings emit only `unresolved_listing` (TS/JS) or `dynamic_listing` (Python) with zero `?N` placeholder tools.

### 4.2 Dispatch Routers (`CallToolRequestSchema` / `@server.call_tool()`)

* **Const/Enum/Property labels:** `switch`/`if` (TS/JS, inside guard blocks up to depth `2`, `===`/`==`) and `if`/`elif`/`match-case` (Python) resolve same-file and imported constants, object properties, and enum/Enum members. Raw `'tools/call'` strings and `request.params` forwarding match schema-based handlers.
* **Static handler lookup tables:** Immutable TS/JS object maps/Maps (including computed constant keys and 1-hop `createHandler` factories) and Python dicts (`HANDLERS[name]` / `.get(name)`) link directly to `handlerBody` with tool arguments in slot 1. Mutated, non-constant, or duplicate-key tables fall back to `unresolved_dispatch`.
* **Delegated routers (depth `≤ 4`):** Follows local/imported router callees (including inside `if` guard branches) matching request/params/args positions and nested destructuring; mismatched positions fail closed.
* **Cross-file return-object handlers (TS/JS):** Exported handler objects (`handlers.list_escrows`) and local/imported factory calls returning object literals (`makeReadHandlers(...).list_escrows`) resolve through CST-free summaries (`≤ 128` properties, barrels `≤ 4` hops, mutation-invalidated) to inner handler bodies with full `SourceLocation`, parameters, taint, and call-chain attribution. Missing properties, mutated bindings, conditional non-object returns, or cap excess record `unresolved_handler`.
* **Higher-order wrappers & thunks (TS/JS):** Inline thunk arguments inside opaque/imported wrappers (`runWithCallAttribution(..., () => dispatchToolRequest(req))`) traverse with outer request bindings; single-parameter thunks alias forwarded owner bindings (`≤ 8` candidates).
* **Manifest callback & polymorphic class-instance dispatch (Python):** `Server(on_call_tool=...)` shares `@server.call_tool()` dispatch (binding static `ROUTES[name](arguments)` to manifest tools; unmatched proxy tools emit one deduplicated `unresolved_dispatch`). `TOOLS[name].execute(arguments)` (and `.run`/`.call`) resolves per dict key through bounded class inheritance (depth `≤ 4`, cycle-checked) with `self` stripped.

### 4.3 Bounded Static-Array Registration Loop Unrolling (Cap `≤ 128`)

* **TS/JS:** `for (const tool of TOOLS)` and `TOOLS.forEach(...)` unroll over immutable static arrays (`≤ 128` descriptors, factory-returned arrays, `Object.freeze(...)`, flattened category arrays, static ternary spreads) plus object-first `registerTool({ ... })` and structural `.register` factory loops (`≤ 8` elements/factory loop). Straight-line loop-body `const` bindings (`≤ 16`/loop) alias immutable lookup tables (`≤ 128` entries, depth `≤ 4`), including schema member access, 1-hop pass-through handler wrappers, and inline forwarding arrows with benign guards (retaining sinks in both outer wrapper and inner handler).
* **Python:** Unrolls `for tool in TOOLS`, `for name, fn in TOOL_MAP.items()`, static dict-key 1-hop helper loops (`≤ 128`, including literal-comparison conditional handler expressions), bound-method references on class instances (`mod.analyze_dns_packets`, stripping `self` and inferring name), and immutable constructor-assigned `self.modules = {...}` `.items()` loops narrowed by `if module_name == "..."` / `elif` branches.
* Dynamic iterables, mutated collections, dynamic ternary branches, non-descriptor bodies, unmatched branch keys, cyclic inheritance, or over-cap loops emit `loop_registration`.

---

## 5. Zero-Surface Partial-Repo `unattributed_leads` Pipeline

Implemented in `internal/audit/leads.go` at the end of `Pipeline.ScanSnapshot`:

* **Trigger:** Fires strictly when `len(Tools) == 0 && len(Resources) == 0 && len(Prompts) == 0 && !coverage_complete` (after `scripts/` filtering and `promoteZeroSurfaceCoverage`). Complete non-MCP repos and repos with `≥ 1` extracted tool, resource, or prompt emit zero leads.
* **Qualifying sinks:** High-severity Opengrep taint rules outside `scripts/`: `cmd-exec`, `cmd-powershell-exec`, `cmd-arg-exec`, `cmd-eval`, `sql-query`, `fs-write-taint`, `fs-delete-taint`, `fs-read`, `ssrf-redirect-bypass`, `ssrf-url`, `env-dynamic-lookup`, `env-exposure`, `secret-return-leak`. Structural non-taint rules, medium-severity `fs-weak-guard`, transport-scoped OAuth rules (`oauth-open-redirect`, `oauth-token-passthrough`), and `sampling-system-prompt` are excluded.
* **Enrichment & display normalization:** Populates `NormalizedCallee` from `EnrichedCallees` (falling back to `RuleID`). Parameterless `env-exposure` uses `"environment"`; TS/JS destructured shorthand `{url url}` normalizes to `{url}`.
* **Deduplication, priority & cap:** Deduplicates by `(RuleID, Span, TaintedParameter)`; when `ssrf-redirect-bypass` and `ssrf-url` share a span and non-empty param, keeps only `ssrf-redirect-bypass`. Ranks by strict rule priority (matching the qualifying list order above, then span/callee/param/rule), caps deterministically at `256` leads per repo, and sorts via `ScanReport.Sort()`.
* **Non-gating boundary:** Never enters `findings[]`, never affects `summary.gating_count` or exit `1`, and is excluded from SARIF `2.1.0`.

---

## 6. Cross-File Class/Instance HTTP Fetchers & Transport Linking

* **Class/instance HTTP client propagation (depth `≤ 4`):** Both extractors index exported/local class methods (`ClassName.methodName`, separating instance from `static`/`@staticmethod`/`@classmethod`) in CST-free `moduleSummary` records and track immutable local, module-level, and instance-field bindings (`new ApiClient()`, `this.http`, `self.client`, direct `ApiClient.fetch(url)`). Outgoing calls emit bounded `CallEdge` entries under the depth-4 and 64-edge-per-surface caps.
* **Cross-file HTTP/SSE/WebSocket transport linking (depth `≤ 4`):** CST-free `TransportModuleSummary` records connect exported apps, mounted routers, imported middleware, and cross-file listeners (see [transport-and-oauth.md §1](transport-and-oauth.md#1-cross-file-httpssewebsocket-transport-linking-internalextractfactstransportsgo)).

---

## 7. Cross-File `ui://` HTML Asset Discovery & Resource Association

* **Bounded helper discovery (`internal/ingest`):** Starting from source files containing `ui://` resource literals, follows static Python (`import`/`from ... import`/relative/`import_module`) and TS/JS (`import`/`export from`/`require`/dynamic `import`/extension probing/`tsconfig.json` aliases) imports down to depth **4** and `≤ 256` visited files. Recognizes literal paths, `Path(...) / ...`, `path.join`/`resolve`, `importlib.resources.files(...)`, `read_text`, and `pkgutil.get_data`. Copies only referenced HTML assets under the `512 KiB`/file, `128`-file, non-symlink `os.Root` budget into `Snapshot.HTMLFiles`.
* **Resource-to-helper association (`internal/extract/ui.go`):** `annotateUIAssets` resolves the same bounded static import graph (depth **4**, `≤ 128` source files/resource) from each resource's handler location. Same-file `ui://` literals keep nearest-literal association; reachable helper modules attach their HTML path candidates to the declaring resource. Paths normalize against `Snapshot.HTMLFiles` (exact path → unique suffix → unique basename) and sort deterministically.
* **Static audit boundary (`internal/audit/appaudit.go`):** `evaluateAppUI` audits only `resource.HTMLPaths` resolved in `Snapshot.HTMLFiles` via `os.Root` + `pkg/appaudit`, attributing cross-file assets back to the declaring `ui://` resource.

---

## 8. Intra-Server Cross-Tool Tool Chains (`CHAIN-*` & `chain_candidates[]`)

`internal/extract/{python,typescript}` summarize each tool into bounded CST-free `internal/extract/facts` records (`StateWrite`, `StateReadToSink`, `ToolCapabilitySummary`) merged across languages by `internal/extract`, assign each tool a `ServerID` (falling back to source path when unresolved), and `internal/rules.EvaluateToolChains` joins records only across distinct tools within the same server instance.

* **CST-free per-tool summaries (capped at `64` write/read entries and `64` capability events per tool):**
  * `StateWrites`: tool-parameter writes into module-level dict/list/global state or class/`this` attributes (`Map.set`, `obj["key"] = v`, `self.attr = v`). `IsScalar` marks boolean/number/literal-only writes and scalar-typed params; writes without a `SourceParam` never seed joins.
  * `StateReadsToSink`: reads of matching module state, literal keys, or `self.<attr>` / `this.<prop>` flowing into an attributed `FS-*`, `CMD-*`, `SSRF-*`, or `SQL-*` sink. `SymbolID` is `<module>:<var>` or `class:<module>:<class>.<attr>` with optional `LiteralKey`. Raw Opengrep taint rule IDs normalize to canonical Schema `1.3` finding IDs before emitting evidence, fingerprints, or candidates.
  * `ToolCapabilitySummary`: workspace file writes require a parameter-derived non-temp write path (ignoring fixed `/tmp` and `tempfile`/`mkdtemp`); workspace execution inspects only the executable/first arg for `python`/`node`/shell scripts or `git` plus dynamic/relative workspace imports (`importlib.import_module`, `runpy`, `exec(open(...))`, dynamic `import()`/`require()`; literal import paths must start with `.`, `/`, or `\`, or contain `/`), tagging `WorkspaceExecKind` (`script`, `git`, `dynamic_import`); plus 3-bit Lethal Trifecta flags (`ReadsPrivateData`, `IngestsUntrustedInput`, `ExternalEgress`).
* **Deterministic joins (`internal/rules/chains.go`):** Sorts tools by `ToolID`, caps analyzed tools at `256` and emitted edges at `512`, indexes non-scalar writes by `(SymbolID, LiteralKey)`, and requires identical `ServerID` across every join and Lethal Trifecta aggregation:
  * `CHAIN-SHARED-STATE-SINK` (`high`, `suspected`, `tool_chain`, CWE-20/CWE-284, OWASP MCP02/MCP06, `SHOULD`): non-scalar, parameter-sourced write in one tool joining a read-to-sink in a distinct same-server tool on exact `(SymbolID, LiteralKey)` (class-receiver identity is encoded in the `class:<module>:<class>.<attr>` `SymbolID`). Scalar/constant/unparameterized writes, cross-server joins, and same-tool joins are suppressed.
  * `CHAIN-WRITE-EXEC` (`high`, `suspected`, `tool_chain`, CWE-94/CWE-434, OWASP MCP02/MCP05, `MUST`): distinct same-server writer × executor pair; maps `script`/`git` → `CMD-INJECTION` and `dynamic_import` → `CMD-CODE-EVAL` in `sink_rule_id`.
  * `CHAIN-*` findings use `model.ChainFingerprint` (independent of spans), stay static-only (`dynamic_status: not_applicable`) under `--verify`, and are escalatable via `telltale eval escalate` through deterministic Stage 1 oracles.
* **Non-gating `chain_candidates[]`:** Emits deterministic `shared_state_sink` and `write_exec` candidates per static edge plus one `lethal_trifecta` candidate per server instance (sorted `producer_tools` and `trifecta_bits`) when its tools collectively cover `private_data`, `untrusted_input`, and `external_egress`. Strictly non-gating (excluded from `findings[]`, SARIF, and exit `1`; `lethal_trifecta` never emits a finding).