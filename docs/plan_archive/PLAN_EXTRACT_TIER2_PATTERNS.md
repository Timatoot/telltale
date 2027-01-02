# `telltale` Extractor Upgrade — Tier 2 Discovery (Static `tools.json` Manifests, `@rekog/mcp-nest` & Python Class/Bound-Method Registries) Plan

> **Execution Track:** Tier 2 — Selective Expansion (execute **after** Tier 1 plans [PLAN_EXTRACT_TS_SDK_WRAPPERS.md](PLAN_EXTRACT_TS_SDK_WRAPPERS.md), [PLAN_EXTRACT_TS_ROUTERS_HANDLERS.md](PLAN_EXTRACT_TS_ROUTERS_HANDLERS.md), and [PLAN_EXTRACT_PYTHON_DISCOVERY.md](PLAN_EXTRACT_PYTHON_DISCOVERY.md)).
> **Target implementers:** Autonomous implementation agents (e.g., DeepSeek Flash). Slices 1, 2, and 3 are largely independent and can be executed in order or in parallel across separate subsystems.

---

## Agent Execution Protocol (Read Before Coding)

1. **Scope discipline & explicit Tier 3 exclusions (HARD STOP):**
   - Implement ONLY the three Tier 2 capabilities defined in Slices 1–3.
   - **Explicitly OUT OF SCOPE (Tier 3 — DO NOT implement):**
     - Runtime-synthesized side-effect plugin registries (`registerAdapter()` × `OP_SPECS` in `bobberrisford/affiliatemcp`) or CLI-metadata tool synthesis (`fontego-ai/fontego-app`).
     - JS `Proxy` variadic `...args` monkey-patching (`bootpay/bootpay-mcp` — `spread_arguments` is the right answer).
     - Bespoke zero-SDK stdlib JSON-RPC reflection (`getattr(self, 't_' + name)` in `magnemo-ai/magnemo`).
     - Pure stdio-to-HTTP forwarding proxies with zero local tool catalog (`eonik-ai/eonik-mcp` — 0 tools is correct) or non-Python/TS/JS servers (`dinglebear-ai/yarr` Rust `rmcp`).
   - Respect `docs/SPEC.md` §6: zero target code execution, zero network calls, zero `git`, zero new third-party dependencies in `go.mod`.
2. **Ingest & sandbox security invariants (Slice 1 — CRITICAL):**
   - Mirror `internal/ingest/uihtml.go` and `snapshot.go` fail-closed `os.Root` + `O_NOFOLLOW` + per-segment `Lstat` rules for `tools.json` manifests!
   - NEVER bulk-copy all `.json` files in a repo! Snapshot ONLY `.json` manifest files explicitly referenced by a static path literal inside a snapshot source file (e.g., `tools.json`, `contract/tools.json`), enforcing strict caps (`≤ 512 KiB` per file, `≤ 32` manifest files per repo, `≤ 256` tools per manifest), rejecting symlinks/non-regular files/`..` escapes, and storing them strictly in `Snapshot.ManifestFiles` (NEVER `Snapshot.Files`, NEVER fed to Opengrep!).
3. **CST-free cross-file invariant (SACRED):**
   - No `*sitter.Node`, cursor, or source byte slice may survive `sourceFile.parse()` into `moduleSummary`.
   - All class-inheritance walks, manifest loads, NestJS decorator extractions, and bound-method lookups MUST be bounded (depth ≤ 4, cycle-checked, sorted map keys, charged to `moduleSummary.remaining`).
4. **Honest coverage & provenance invariants:**
   - Tools parsed from `tools.json` / inline `json.loads(r"""[...]""")` behind a generic HTTP/MCP proxy forwarder (`buzzsearch`, `boxfor`) run full `POISON-*` and `SCHEMA-*` lint on descriptions/schemas while keeping `handler == nil` (no fabricated per-tool local taint; honest proxy/unresolved dispatch note where appropriate).
   - Tools parsed from `JaxonAI/dsail` (`tools.json` + `Server(on_list_tools=..., on_call_tool=...)` + `ROUTES` dict) link to their `ROUTES` handlers cleanly!
   - Preserve existing Schema `1.2` / `1.3` fingerprints on all unaffected findings.
5. **Linter & Go invariants (`.golangci.yml` v2):**
   - Wrap errors with `%w`; compare via `errors.Is`/`errors.As` (`errorlint`).
   - Every slice must pass:
     ```bash
     CGO_ENABLED=1 go test -race -count=1 ./...
     golangci-lint fmt ./... && golangci-lint run ./...
     ```

---

## Goal Description

Add three clean, isolated Tier 2 static discovery capabilities that unlock tool-poisoning (`POISON-*`), schema hygiene (`SCHEMA-*`), contract (`CONTRACT-*`), and taint attribution across manifest-driven proxies, NestJS MCP servers, and Python class-based tool registries:

1. **Bounded Static `tools.json` Manifest Ingestion, Inline `json.loads(...)`, Python `Server(on_list_tools=..., on_call_tool=...)` & Proxy Dispatch (Slice 1):**
   - Add bounded, `os.Root`-confined `tools.json` manifest discovery in `internal/ingest/tooljson.go` (`Snapshot.ManifestFiles`, never fed to Opengrep) triggered only by explicit static file-read path references in snapshot source files (`new URL("../tools.json", import.meta.url)`, `path.join(__dirname, "tools.json")`, `open(".../tools.json")`, `Path(__file__).parent / "tools.json"`, `importlib.resources.files(...) / "tools.json"`).
   - Parse referenced manifests (and Python inline `json.loads(r"""[...]""")` literals as in `boxforai/boxfor`, plus exported `MCP_TOOLS` arrays used in manual JSON-RPC switches) strictly via `encoding/json` into `ToolFact`s (`name`, `description`, `inputSchema`, `annotations`) so `POISON-*` and `SCHEMA-*` lint run deterministically (`buzzsearch/buzzsearch-mcp-server`, `boxforai/boxfor`, `JaxonAI/dsail`).
   - Support Python low-level `mcp.server.lowlevel.Server(name, on_list_tools=..., on_call_tool=...)` constructor callback kwargs (`JaxonAI/dsail`) so `ROUTES` dict dispatch binds directly to manifest tools!
2. **Isolated `@rekog/mcp-nest` NestJS Decorator Matcher (Slice 2):**
   - Add a self-contained matcher in `internal/extract/typescript/nestjs.go` recognizing `@rekog/mcp-nest` (`@McpController()`, `@Tool({ name, description, parameters, outputSchema, annotations })`, `@Resource(...)`, `@Payload()`) (`ankimcp/anki-mcp-server`, 53 tools).
   - Correctly navigate `tree-sitter-typescript@v0.23.2`'s exact CST layout for decorators (class decorators on BOTH `class_declaration` AND `export_statement`; method decorators as preceding sibling `"decorator"` children of `class_body` immediately before `method_definition`), extracting Zod schemas, annotations, and handler bodies (mapping `@Payload()` parameter to tool input slot 1) for full `POISON-*`, `SCHEMA-*`, `CONTRACT-*`, and taint attribution.
3. **Python Class-Instance Tool Registries & Bound-Method Registration Loops (Slice 3):**
   - **Class-instance tool registries (`BeehiveInnovations/pal-mcp-server`, 18 tools):** Add bounded cross-file class inheritance chains (depth ≤ 4), class-attribute & constant-return `get_name()` / `@property def name()` / `@override` method indexing, safe handling of filter-reassigned static tool dicts (`TOOLS = { "chat": ChatTool(), ... }; TOOLS = filter_disabled_tools(TOOLS)`), `@server.list_tools()` iteration over `TOOLS.values()`, and `@server.call_tool()` polymorphic `tool.execute(arguments)` dispatch resolved through base classes (`SimpleTool` / `WorkflowTool` / `BaseTool`).
   - **Bound-method resolution & `self.modules` loops (`mcpcap`, 9 tools):** Resolve bound method references on class instances (`mod = DNSModule(); mcp.tool(mod.analyze_dns_packets)`) via `b.instanceClass` (stripping `self`, same-file and cross-file), track `self.modules = { "dns": DNSModule(), ... }` in `indexServerFields`, and unroll `for module_name, module in self.modules.items(): if module_name == "dns": self.mcp.tool(module.analyze_dns_packets)` (handling tuple-unpack `pattern_list` loop targets and `if module_name == "<key>"` branch narrowing).
4. **Tier 2 Fixtures, Tier 3 Negative Controls, Regression Gate & Living Docs Sync (Slice 4).**

---

## Confirmed Decisions

> [!NOTE]
> 1. **`tools.json` Ingest Security Contract (Slice 1):**
>    - Never snapshot arbitrary `.json` files (like `package.json`, `tsconfig.json`, `package-lock.json`, or large data fixtures).
>    - Candidate manifest references must be `.json` paths resolved relative to the referencing source file (or repo root for `importlib.resources.files("pkg") / "tools.json"`), validated via `validManifestRel` (no NUL, `\`, leading `/`, `..` escape, or excluded dir traversal), checked with per-segment `Lstat` (rejecting symlinks/non-regular files), opened via `O_RDONLY|O_NOFOLLOW|O_NONBLOCK`, bounded at `maxManifestFileBytes = 512 KiB` and `maxManifestFiles = 32` per repo, and copied to `Snapshot.ManifestFiles` (`0o600`, excluded from `Snapshot.Files` and Opengrep).
>    - Decode strictly as data via `encoding/json` accepting either a top-level array `[{ "name": ..., "inputSchema": ... }]` or an object `{ "tools": [...], "resources": [...] }` (capped at `256` tools and `256` resources per manifest). Malformed JSON or non-tool JSON files (e.g., missing valid string `"name"` on entries) are silently ignored without failing the scan!
> 2. **Generic Proxy Dispatch Honesty (Slice 1):** When a server lists tools from a static `tools.json` (or `MCP_TOOLS` array / `json.loads(r"""[...]""")`) and forwards `tools/call` generically to an upstream MCP/HTTP client (e.g., `client.callTool(req.params)` in `buzzsearch`, `client.callComputeTool(toolName, toolArgs)` in `boxfor`), materialize the manifest tools so `POISON-*` and `SCHEMA-*` lint execute on every tool, leave `SourceLocation` unset (`nil`), and retain a single repo-level / handler-level `unresolved_dispatch` gap (not N redundant gaps if generic proxy) or per-tool `unresolved_dispatch` matching existing `ListTools`-without-per-tool-dispatch semantics. Never fabricate local taint for tools whose handlers live on a remote server.
> 3. **Python `Server(on_list_tools=..., on_call_tool=...)` Parity (Slice 1):** Wire constructor callback kwargs `on_list_tools=...` and `on_call_tool=...` (plus `on_list_resources=...`, `on_read_resource=...`) on `mcp.server.lowlevel.Server(...)` into the exact same `listReturn` / `call_tool` router machinery used by `@server.list_tools()` / `@server.call_tool()`!
> 4. **`@rekog/mcp-nest` Isolation Contract (Slice 2):** Gate NestJS decorator extraction strictly on importing `@rekog/mcp-nest` in the file (or importing a decorator symbol from `@rekog/mcp-nest`). Never trigger on generic NestJS `@Controller()` / `@Get()` HTTP classes without `@rekog/mcp-nest` imports! Remove `@rekog/mcp-nest` from `MCPUnsupportedFramework` once supported (and set `f.sdkLine` so zero-tool `@rekog/mcp-nest` files still report `mcp_sdk_no_tools_extracted` honestly).
> 5. **Filter-Reassigned Static Dict Superset Rule (Slice 3):** In Python `indexWrites`, keep mutation invalidation (`f.unstable`) strict for all arbitrary writes (`TOOLS[k] = ...`, `TOOLS.update(...)`, `TOOLS = other_dict`). Make ONE narrow, explicit exception for a read-only filter reassignment of the exact form `TOOLS = <fn>(TOOLS, ...)` (where `TOOLS` was initialized from a static dict literal of class instances or handlers, is reassigned at most once via a single function call passing `TOOLS` as an argument, and has zero subscript/method mutations): retain the static initial dict as a known superset (`filteredStaticDict`) so `@server.list_tools()` and `@server.call_tool()` recover all 18 static tools cleanly!
> 6. **Tree-sitter TypeScript Decorator AST Anchor (Slice 2):** Implementing agents MUST follow `tree-sitter-typescript@v0.23.2`'s verified grammar:
>    - `export class Foo {}` with `@McpController()` places `decorator` nodes as children of `export_statement` (field `"decorator"`), NOT inside `class_declaration`!
>    - Non-exported `@McpController() class Foo {}` places `decorator` nodes as children of `class_declaration`.
>    - `@Tool(...) async sync(...)` places `decorator` nodes as **preceding sibling children of `class_body`** immediately before `method_definition` (NOT inside `method_definition`!).

---

## Architecture Dependency Graph

```mermaid
flowchart TD
    T1["Tier 1 Plans Complete (TS SDK/Wrappers, TS Routers, Python Discovery)"]
    S1["Slice 1: Bounded tools.json Ingest, json.loads & Python Server(...) Callback Kwargs"]
    S2["Slice 2: Isolated @rekog/mcp-nest NestJS Decorator Matcher"]
    S3["Slice 3: Python Class-Instance Registries (pal-mcp) & self.modules Bound-Method Loops (mcpcap)"]
    S4["Slice 4: Tier 2 Fixtures, Tier 3 Negative Controls, Gate & Docs Sync"]

    T1 --> S1
    T1 --> S2
    T1 --> S3
    S1 --> S4
    S2 --> S4
    S3 --> S4
```

*Parallelization notes:* Slices **1**, **2**, and **3** operate on mostly disjoint files (`internal/ingest/tooljson.go`, `internal/extract/typescript/nestjs.go`, and `internal/extract/python/routers.go` + `patterns.go`) and can run independently after Tier 1 lands.

---

## Risk & Edge-Case Traceability Matrix

| Risk ID | Area & Risk Summary | Covered In Slice(s) |
| :--- | :--- | :--- |
| **T2-RISK-01** | **Manifest Ingest Security (Symlink, Traversal, Bloat, Opengrep Leakage):** Following a symlinked `tools.json` outside the repo root; copying non-tool `.json` files (`package-lock.json`) into `Snapshot.Files` or Opengrep; exceeding 512 KiB / 32 file / 256 tool caps; crashing on malformed JSON or hostile deep nesting. | Slice 1, Slice 4 |
| **T2-RISK-02** | **Generic Proxy False Taint or Over-Extraction:** Parsing an unrelated `data.json` as an MCP tool manifest; attributing local taint to remote-proxied tools; breaking `manual_jsonrpc_mcp_dispatch` on zero-manifest hand-rolled servers (like `magnemo`). | Slice 1, Slice 4 |
| **T2-RISK-03** | **NestJS Decorator CST Mis-Traversal or HTTP Controller Noise:** Missing `@McpController() export class` because decorators sit on `export_statement`; mis-associating `@Tool()` with the wrong `method_definition` across multiple methods in `class_body`; firing on plain NestJS REST `@Controller()` without `@rekog/mcp-nest`; missing `@Payload()` parameter position mapping for Opengrep taint. | Slice 2, Slice 4 |
| **T2-RISK-04** | **Python Class-Registry Cycles, Mutation Bypass & Wrong Method Dispatch:** Infinite loop on cyclic class inheritance; accidentally weakening `f.unstable` for real mutations (`TOOLS["x"] = evil`); resolving `tool.execute(arguments)` to a wrong class or losing `self` parameter stripping so taint maps to `self` instead of `arguments`. | Slice 3, Slice 4 |
| **T2-RISK-05** | **Bound-Method Loop Mis-Attribution:** Unrolling `self.modules.items()` when `self.modules` is populated dynamically from config/plugins; applying `if module_name == "dns":` registrations to all modules instead of narrowing to `"dns"`; failing to strip `self` from bound method parameters. | Slice 3, Slice 4 |
| **T2-RISK-06** | **Tier 3 Scope Creep & Determinism:** Accidentally implementing brittle heuristics for `Proxy ...args`, `getattr`, or side-effect registries; non-deterministic map iteration; regressing `TestHeldOutCorpus`. | Slice 1–4 |

---

## Proposed Changes (Vertical Slices)

### Slice 1: Bounded Static `tools.json` Manifest Ingestion, Inline `json.loads(...)` & Python `Server(...)` Callback Kwargs

- **Depends on:** Tier 1 plans complete
- **Parallelizable with:** Slice 2, Slice 3
- **Implementation checklist:**
  - [x] `[CREATE]` `internal/ingest/tooljson.go` & `internal/ingest/tooljson_test.go`:
    - Add `ManifestFiles []SnapshotFile` to `ingest.Snapshot` (`snapshot.go`, mirroring `HTMLFiles` / `SkillFiles`, never placed in `Snapshot.Files`).
    - Implement bounded static `.json` manifest candidate discovery from already-copied source files (reusing `uihtml.go`'s safe tokenization/path-ref pattern, max 512 KiB/file, max 32 manifest files per repo):
      - Recognize JS/TS: `readFileSync(new URL(".../*.json", import.meta.url))`, `readFileSync(path.join(__dirname, ".../*.json"))`, `readFileSync(path.resolve(__dirname, ".../*.json"))`, `fs.promises.readFile(...)`, and static `import manifest from ".../*.json"` / `require(".../*.json")` when the file contains MCP server/tool-listing indicators (`ListToolsRequestSchema`, `"tools/list"`, `McpServer`, `Server`, `FastMCP`).
      - Recognize Python: `open(".../*.json")`, `Path(__file__).parent / ".../*.json"`, `importlib.resources.files(...) / ".../*.json"` (and `.joinpath(...)`) when the file (or an importing module up to depth 2) contains MCP indicators (`Server`, `FastMCP`, `MCPServer`, `on_list_tools`, `"tools/list"`).
    - Enforce `validManifestRel` (`.json` suffix, no `\`, NUL, leading `/`, `..` escape), per-segment `Lstat` rejecting symlinks/non-regular files, `O_RDONLY|O_NOFOLLOW|O_NONBLOCK`, `io.LimitReader(f, maxManifestFileBytes+1)` (`[T2-RISK-01]`).
  - [x] `[CREATE]` `internal/extract/facts/manifest.go` & `internal/extract/facts/manifest_test.go`:
    - Pure-Go `ParseToolManifestJSON(raw []byte, relPath string) ([]model.ToolFact, []model.ResourceFact, bool)`:
      - Decode via `encoding/json` with strict bounds (≤ 512 KiB, ≤ 256 tools, ≤ 256 resources).
      - Accept top-level `[{ "name": "...", "description": "...", "inputSchema": {...}, "annotations": {...} }]` OR `{ "tools": [...], "resources": [...] }`.
      - Require every tool entry to have a non-empty string `"name"` and either `"inputSchema"` or `"description"` so arbitrary non-tool JSON arrays are rejected (`[T2-RISK-02]`).
      - Populate `ToolFact` (`Name`, `DeclaredDescription`, `Parameters` from `inputSchema.properties`, `RawInputSchema` for `pkg/schemalint`, `Annotations`, `DeclarationLocation: {Path: relPath, StartLine: 1}`).
  - [x] `[MODIFY]` `internal/extract/extract.go` (pass `snap.ManifestFiles` read via `os.Root` to TS and Python extractors without changing existing offline boundaries).
  - [x] `[MODIFY]` `internal/extract/typescript/patterns.go`, `routers.go`, `extractor.go`:
    - Track static manifest variable bindings (`const manifest = JSON.parse(readFileSync(new URL("../tools.json", import.meta.url), "utf8"))`) -> `toolListExport` loaded from `ManifestFiles` (resolved relative to the current file's directory!).
    - Support `manifest.tools` inside `ListToolsRequestSchema` (`buzzsearch`) and exported `MCP_TOOLS` arrays returned from `"tools/list"` branches in manual JSON-RPC handlers (`boxfor` `src/mcp-server.mjs`: `if (method === "tools/list") return { ..., result: { tools: MCP_TOOLS } }`).
  - [x] `[MODIFY]` `internal/extract/python/extractor.go`, `patterns.go`, `routers.go`:
    - **Constructor callback kwargs (`JaxonAI/dsail`):** In `serverBinding` (`extractor.go:1196-1213`), inspect `Server(..., on_list_tools=fn1, on_call_tool=fn2, on_list_resources=fn3, on_read_resource=fn4)` kwargs and register `fn1`/`fn2`/`fn3`/`fn4` identically to `@server.list_tools()` / `@server.call_tool()` / `@server.list_resources()` / `@server.read_resource()`!
    - **Manifest & inline `json.loads(...)` (`dsail`, `boxfor`):**
      - Resolve `json.loads(r"""[...]""")` (static raw/triple-quoted string literal) via `facts.ParseToolManifestJSON` into a `toolListExpr` (`boxfor` `mcp_server.py`).
      - Resolve helper functions loading a static referenced `tools.json` (`contract.tools()["tools"]` -> `definitions()` -> `proxy_definitions() = definitions() + [OPEN_REVIEW_DEFINITION]`, depth ≤ 4) into `toolListExpr` (`dsail`), linking each tool to `ROUTES` dict dispatch via `on_call_tool`!
      - Recognize manual Python JSON-RPC `if method == "tools/list": return {"result": {"tools": MCP_TOOLS}}` when `MCP_TOOLS` resolves to a static manifest/list.
  - [x] `[MODIFY]` `internal/extract/typescript/patterns_test.go`, `internal/extract/python/patterns_test.go`:
    - Positive & negative tests for `buzzsearch` (`tools.json` + generic proxy), `boxfor` (JS `MCP_TOOLS` + Python `json.loads(r"""[...]""")`), `dsail` (`Server(on_list_tools=..., on_call_tool=...)` + `tools.json` + `ROUTES` dict with taint attribution), symlink/traversal/oversized `tools.json` rejection, and `POISON-*` + `SCHEMA-*` findings triggered on poisoned manifest descriptions/schemas (`[T2-RISK-01]`, `[T2-RISK-02]`).

#### Verification
```bash
CGO_ENABLED=1 go test -race -count=1 ./internal/ingest/... ./internal/extract/... ./internal/audit/...
golangci-lint run ./internal/ingest/... ./internal/extract/...
```

---

### Slice 2: Isolated `@rekog/mcp-nest` NestJS Decorator Matcher (`ankimcp/anki-mcp-server`)

- **Depends on:** Tier 1 plans complete
- **Parallelizable with:** Slice 1, Slice 3
- **Implementation checklist:**
  - [x] `[CREATE]` `internal/extract/typescript/nestjs.go` & `internal/extract/typescript/nestjs_test.go`:
    - Recognize `@rekog/mcp-nest` imports (`McpController`, `Tool`, `Resource`, `Prompt`, `Payload`, including aliased imports `import { Tool as McpTool } from "@rekog/mcp-nest"`).
    - Implement exact `tree-sitter-typescript@v0.23.2` decorator traversal (`[T2-RISK-03]`):
      - **Class decorator check:** Check BOTH `class_declaration` child `"decorator"` nodes AND enclosing `export_statement` child `"decorator"` nodes for `@McpController(...)` (also accept any class in a file importing `@rekog/mcp-nest` whose methods carry `@Tool(...)` / `@Resource(...)`).
      - **Method decorator pairing inside `class_body`:** Iterate named children of `class_body` in source order, accumulating consecutive `"decorator"` siblings into a pending slice; when the next child is a `method_definition`, pair those pending decorators with that `method_definition` and reset the slice (resetting on any non-decorator child such as `public_field_definition` or `comment`? Note: skip `comment` nodes between decorator and method so JSDoc comments don't break pairing!).
    - **Tool extraction (`@Tool({ name, description, parameters, outputSchema, annotations })`):**
      - Extract `name` (literal or `constExpr`; fallback to method name if omitted), `description` (literal or `constExpr`), `parameters` (via existing `buildSchemaExpr` -> supports inline `z.object(...)`, raw shapes, imported schemas, `dialectNeutral`), and `annotations` (via existing `annotations()`).
      - Bind `method_definition` as the tool's `bodySummary` with tool input slot mapped to the `@Payload()`-decorated parameter position (defaulting to parameter 1 when `@Payload()` is absent on a 1-arg method), enabling full Opengrep taint, call-chain propagation (including constructor-injected `this.ankiClient.invoke(...)`!), `CONTRACT-*`, `POISON-*`, and `SCHEMA-*` rules!
    - **Resource extraction (`@Resource({ uri, name, description, mimeType })`):**
      - Extract `ResourceFact` with URI template parameters and handler `bodySummary`.
  - [x] `[MODIFY]` `internal/extract/typescript/extractor.go` & `internal/extract/typescript/imports.go`:
    - In `recordMCPImport` (`imports.go:288-339`): recognize `@rekog/mcp-nest` (and `@rekog/mcp-nest/*`) as a supported SDK framework (`f.sdkLine` set, NOT `MCPUnsupportedFramework`).
    - Invoke `f.extractNestJSMCPClass(clsNode, exportDecorators, env)` from `walk` (`extractor.go`) only when the file imports `@rekog/mcp-nest` (`[T2-RISK-03]`).
  - [x] Unit tests in `nestjs_test.go`:
    - Positive tests: `@McpController() export class SyncTool` (decorators on `export_statement`), `@McpController() class InternalTool` (decorators on `class_declaration`), multiple `@Tool` methods in one class, JSDoc comment between `@Tool(...)` and `async sync(...)`, `@Payload()` on 1st and 2nd param, aliased `import { Tool as McpTool }`, cross-file Zod `parameters`, `@Resource(...)`, and vulnerable `CMD-INJECTION`/`SSRF-UNRESTRICTED-URL` taint through `this.client.invoke(args.cmd)`.
    - Negative controls: plain NestJS `@Controller() export class HttpCtrl { @Get() list() {} }` without `@rekog/mcp-nest` emits 0 tools; non-`@rekog/mcp-nest` `@Tool()` decorator emits 0 tools (`[T2-RISK-03]`).

#### Verification
```bash
CGO_ENABLED=1 go test -race -count=1 ./internal/extract/typescript/... ./internal/audit/...
golangci-lint run ./internal/extract/typescript/...
```

---

### Slice 3: Python Class-Instance Tool Registries & Bound-Method Registration Loops (`pal-mcp-server`, `mcpcap`)

- **Depends on:** Tier 1 (`PLAN_EXTRACT_PYTHON_DISCOVERY`) complete
- **Parallelizable with:** Slice 1, Slice 2
- **Implementation checklist:**
  - [x] `[MODIFY]` `internal/extract/python/imports.go`, `patterns.go`, `helpers.go`, `routers.go`, `extractor.go`:
    - **Class summaries with inheritance, constant attributes/methods & `@property`/`@override` (`pal-mcp-server`):**
      - Extend `classSummary` (`imports.go:140-145`) with CST-free:
        - `bases []symbolRef` (base class refs, resolved same-file and cross-file up to depth 4, cycle-checked, `[T2-RISK-04]`).
        - `constAttrs map[string]string` (immutable class-level string attributes like `name = "thinkdeep"`, `description = "..."`).
        - `constMethods map[string]string` (zero-arg / `self`-only methods or `@property` methods returning a literal string, like `def get_name(self) -> str: return "chat"`).
      - Update `methodDecoratorKind` (`patterns.go:1637-1672`) so `@property` and `@override` / `@typing.override` methods are indexed in `classSummary` instead of dropped as opaque.
      - Add bounded `resolveClassMethod(index, classRef, methodName, depth, seen)` walking a class and its base classes (depth ≤ 4, cycle-checked) to find inherited methods such as `ChatTool -> SimpleTool.execute` / `BaseTool.execute` (`self` stripped so `arguments` maps to slot 1!).
    - **Filter-reassigned static dict superset (`TOOLS = { "chat": ChatTool(), ... }; TOOLS = filter_disabled_tools(TOOLS)`):**
      - In `indexWrites` (`patterns.go:1420-1467`): detect when a module-level variable initialized to a static dict literal is reassigned at most once via a pure filter-call pattern `VAR = <callee>(VAR, ...)` with zero subscript/method writes; record `f.filteredStatic[name] = true` instead of setting `f.unstable[name] = true` (`[T2-RISK-04]`). Keep `f.unstable` strict for all other reassignments/mutations!
    - **Dict of class instances + `TOOLS.values()` listing + `tool.execute(arguments)` dispatch (`pal-mcp-server`):**
      - Extend `buildHandlerMapExpr` (`routers.go:522-606`) to accept class-instantiation values (`"chat": ChatTool()`) as `handlerMapEntry{classRef: ...}` (resolving `ChatTool` same-file or imported, depth ≤ 4).
      - In `listReturn` / `buildToolListExpr` (`routers.go:294-384`): recognize `for tool in TOOLS.values(): tools.append(Tool(name=tool.name, ...))` and `[Tool(name=t.name, ...) for t in TOOLS.values()]` when `TOOLS` is a static (or `filteredStatic`) dict of tool-class instances: resolve each instance's tool name from dict key / `get_name()` / `constAttrs["name"]` (preferring dict key when it matches or `get_name()`/`name` when present) and mark `ParametersIncomplete = true` if `get_input_schema()` is dynamic (honest `--strict` reporting!).
      - In `matchPyTableLookup` / `observePyRouterCall` (`routers.go:712-759`, `:952-996`): recognize `tool = TOOLS[name]; await tool.execute(arguments)` and `await TOOLS[name].execute(arguments)` (and `.run(arguments)` / `.call(arguments)`), binding each key's tool to `resolveClassMethod(classRef, "execute")` (`[T2-RISK-04]`).
    - **Bound-method resolution on class instances & `self.modules` loops (`mcpcap`):**
      - In `f.handler` (`patterns.go:1871-1902`) and `resolveHandler` (`imports.go:312-314`): when resolving `obj.method` where `obj` has `b.instanceClass` (e.g., `mod = DNSModule(); mcp.tool(mod.analyze_dns_packets)`), resolve `(instanceClass, "analyze_dns_packets")` via `resolveClassMethod` (with `self` stripped and tool name inferred from method name `analyze_dns_packets` when `name=` is omitted)!
      - In `indexServerFields` (`patterns.go:1737-1869`): index immutable `self.<field> = { "dns": DNSModule(), ... }` dict-of-instances into `classInstanceDictFields` on the enclosing class.
      - In `extractor.go:635-637` (`for_statement`): handle tuple-unpack `pattern_list` (`for module_name, module in self.modules.items():`) so `module_name` and `module` bind to the static `self.modules` dict entry!
      - In `walkIfStatement` (`extractor.go:931-1080`) + `matchStaticLoopAddTool` (`routers.go:1702-1750`): when inside a static `.items()` dict loop `(keyVar, valVar)` and an `if keyVar == "dns":` / `elif keyVar == "tcp":` branch narrows `keyVar` to a literal key present in the static dict, narrow `valVar` to that specific entry's `classRef` (`DNSModule` / `TCPModule`) inside that branch so `self.mcp.tool(module.analyze_dns_packets)` resolves directly to `DNSModule.analyze_dns_packets` (`mcpcap`, `[T2-RISK-05]`).
  - [x] `[MODIFY]` `internal/extract/python/patterns_test.go`, `internal/extract/python/extractor_test.go`:
    - Positive & negative tests covering:
      - Full `pal-mcp-server` pattern: `TOOLS = {"chat": ChatTool(), "secaudit": SecauditTool()}; TOOLS = filter_disabled_tools(TOOLS)` + `@server.list_tools()` iterating `TOOLS.values()` + `@server.call_tool()` calling `await tool.execute(arguments)` with inherited `SimpleTool.execute` containing a sink -> both tools extracted with taint attributed through `SimpleTool.execute`!
      - Standalone `mod = DNSModule(); mcp.tool(mod.analyze_dns_packets)` AND full `mcpcap` loop `self.modules = {"dns": DNSModule(), "tcp": TCPModule()}; for module_name, module in self.modules.items(): if module_name == "dns": self.mcp.tool(module.analyze_dns_packets)` -> all tools extracted with exact method names, zero `loop_registration`, and `self`-stripped parameter taint!
      - Negative controls: cyclic class inheritance, mutated `TOOLS["x"] = Evil()`, dynamic `self.modules` dict, and unmatched `if module_name == "unknown":` branch fail closed cleanly (`[T2-RISK-04]`, `[T2-RISK-05]`).

#### Verification
```bash
CGO_ENABLED=1 go test -race -count=1 ./internal/extract/python/... ./internal/audit/...
golangci-lint run ./internal/extract/python/...
```

---

### Slice 4: Tier 2 Fixtures, Tier 3 Negative Controls, Regression Gate & Living Docs Sync

- **Depends on:** Slices 1, 2, 3
- **Implementation checklist:**
  - [x] `[CREATE]` Positive & negative synthetic fixtures under `testdata/fixtures/discovery_fixtures/`:
    - `tools_json_proxy/` (TS `tools.json` proxy with poisoned tool description -> `POISON-PROMPT-OVERRIDE` + benign control; Python `Server(on_list_tools=..., on_call_tool=...)` + `tools.json` + `ROUTES` with vulnerable tool).
    - `nestjs_mcp/` (`@rekog/mcp-nest` `@McpController` + `@Tool` with vulnerable tool and benign control).
    - `py_class_registry/` (`pal-mcp` class-instance dict + `mcpcap` `self.modules` loop with vulnerable and benign tools).
  - [x] `[CREATE]` Explicit Tier 3 negative-control unit tests verifying that:
    - JS `Proxy` variadic `...args` wrapping `server.tool` still emits `spread_arguments` cleanly.
    - Python zero-SDK `getattr(self, 't_' + name)` still emits `manual_jsonrpc_mcp_dispatch` cleanly.
    - Pure stdio-to-HTTP proxy with zero `tools.json` emits 0 tools and `unresolved_listing` (`[T2-RISK-06]`).
  - [x] `[MODIFY]` Living docs (in-place present-tense updates ONLY — no milestone/slice tags or `PLAN_*` links):
    - `docs/architecture/static-pipeline.md` §1 & §2.1 (add bounded `tools.json` manifest snapshot contract, `@rekog/mcp-nest` decorator extraction, Python `Server(on_list_tools=..., on_call_tool=...)`, class-instance registries, and bound-method resolution).
    - `docs/architecture/cross-file-discovery.md` §4.1–§4.3 (document manifest-backed listings, filter-reassigned static dicts, polymorphic `.execute()` dispatch, and narrowed `.items()` dict loops).

---

## Plan Release Gate

Every command below must pass with zero warnings/errors before closing this plan:
- [ ] `CGO_ENABLED=1 go build -o bin/telltale ./cmd/telltale && CGO_ENABLED=1 go build -o bin/telltale-sweep ./cmd/telltale-sweep`
- [ ] `CGO_ENABLED=1 go test -race -count=1 ./...`
- [ ] `golangci-lint fmt ./... && golangci-lint run ./... && golangci-lint run --build-tags=staticacceptance ./...`
- [ ] `bash scripts/check-acceptance.sh ./internal/report TestSARIFSchema`
- [ ] `bash scripts/check-acceptance.sh ./cmd/telltale TestStaticE2E`
- [ ] `bash scripts/check-acceptance.sh ./cmd/telltale TestHeldOutCorpus`
- [ ] `bash scripts/check-test-diff.sh`
