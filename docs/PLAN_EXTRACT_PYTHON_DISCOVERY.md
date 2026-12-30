# `telltale` Extractor Upgrade — Python SDK v2, Subclasses, `mount()`, Nested Scopes, Decorator Factories & Kwargs Unpacking Plan

> **Execution Track:** Tier 1 — Python Track (**100% parallelizable with** [PLAN_EXTRACT_TS_SDK_WRAPPERS.md](PLAN_EXTRACT_TS_SDK_WRAPPERS.md) and [PLAN_EXTRACT_TS_ROUTERS_HANDLERS.md](PLAN_EXTRACT_TS_ROUTERS_HANDLERS.md) — touches `internal/extract/python/` exclusively!).
> **Target implementers:** Autonomous implementation agents (e.g., DeepSeek Flash). Execute slices strictly in dependency order. All tests must remain 100% offline, deterministic, and race-free.

---

## Agent Execution Protocol (Read Before Coding)

1. **Scope discipline & explicit Tier 3 exclusions:**
   - Implement ONLY the files and contracts listed in the active slice (strictly inside `internal/extract/python/`, `testdata/fixtures/`, and living docs in Slice 4).
   - **Never chase Tier 3 patterns:** Do NOT attempt to interpret bespoke zero-SDK stdlib JSON-RPC reflection (`getattr(self, 't_' + name)` in `magnemo-ai/magnemo`) or arbitrary runtime tool mutation (`_apply_tool_filter` mutating `mcp._tool_manager._tools`).
   - Respect `docs/SPEC.md` §6 (Explicit Non-Goals): zero target code execution, zero network calls, zero new third-party dependencies.
2. **CST-free cross-file invariant (SACRED):**
   - No Tree-sitter `*sitter.Node`, cursor, or source byte slice may survive `sourceFile.parse()` into `moduleSummary` or `propagateServers`.
   - All cross-file subclass resolution, `mount()` composition, module-list propagation, decorator-factory resolution, and `**kwargs` dict-helper evaluation MUST cap depth at **4**, enforce visited-symbol cycle detection, cap unrolled lists/dicts at **128**, respect `f.unstable` mutation invalidation, charge `moduleSummary.remaining`, and iterate maps in sorted key order (`slices.Sorted`).
3. **Honest coverage & zero false-attribution invariants:**
   - Never classify unrelated classes or uncalled helpers as MCP servers.
   - When `**_spec_kwargs("literal")` resolves the tool name cleanly (or confirms `"name"` is omitted so FastMCP uses the `def` name) while `"description"` or `"annotations"` remain dynamic, resolve the tool name (eliminating false `computed_name`) while honestly keeping `"description"` / `"annotation:*"` in `UnresolvedDescriptions` so `--strict` stays honest!
   - Preserve existing Schema `1.2` / `1.3` fingerprints on all unaffected findings.
4. **Linter & Go invariants (`.golangci.yml` v2):**
   - Wrap errors with `%w`; compare via `errors.Is`/`errors.As` (`errorlint`).
   - Every slice must pass:
     ```bash
     CGO_ENABLED=1 go test -race -count=1 ./internal/extract/python/... ./internal/audit/... ./internal/rules/...
     golangci-lint fmt ./... && golangci-lint run ./...
     ```

---

## Goal Description

Close the highest-leverage Python MCP SDK v2, subclassing, subserver composition, nested registration, decorator-factory, and kwargs-unpacking gaps observed across real-world Python MCP servers:

1. **Python SDK v2 (`MCPServer`), Cross-File & Generic Subclasses, Conditional Class Selection, `mount()` Composition & Callable Parity (Slice 1):**
   - Support generic-subscripted server base classes (`class ErrorPreservingFastMCP(FastMCP[LifespanResultT], Generic[LifespanResultT]):` in `sooperset/mcp-atlassian`) and **cross-file multi-level subclass inheritance** (`export.subclass` propagated via `moduleSummary` up to depth 4, resolving `ErrorPreservingFastMCP`, `AtlassianMCP`, `OAuthAwareMCPServer(StatelessHTTPMCPServer(MCPServer))`, and typed params `def reg(s: CustomFastMCP)`).
   - Support conditional server class variables (`server_type: type[MCPServer]; if ...: server_type = OAuthAwareMCPServer else: server_type = MCPServer; server = server_type(...)` in `human-beyond/mainbook-mcp`) when all assigned class candidates resolve to the same `serverKind`.
   - Support Python SDK v2 `mcp_types.ToolAnnotations` and snake_case annotation kwargs (`read_only_hint`, `destructive_hint`, `idempotent_hint`, `open_world_hint`) alongside camelCase, `FastMCP.http_app()` transport recognition, and `dedalus_mcp`/`zeromcp` in `sdkModuleName`.
   - Support FastMCP subserver composition `main_mcp.mount(jira_mcp, namespace="jira")` (and `prefix="jira"` / `import_server(...)`, same-file and cross-file up to depth 4, cycle-checked): attribute mounted subserver tools onto the root server with deterministic namespace prefixing (`<namespace>_<tool>`) and eliminate false `mcp_sdk_no_tools_extracted` on root composition files (`servers/main.py`).
   - Fix low-level `Server` subclass `self` identity across methods (key on class ID instead of per-method `self` node ID) and forward-referenced handler resolution for bare callable `server.tool(...)(output_folder)`.
2. **Nested `register(mcp)` Module Loops, Stacked Decorators & 1-Hop Decorator Factories (Slice 2):**
   - Support static imported-module lists & registration loops (`_MODULES = [app, clipboard, ...]; for mod in _MODULES: mod.register(mcp, ...)` in `CursorTouch/Windows-MCP`) by tracking intra-repo module references in static lists/tuples (cap ≤ 128) and emitting bounded `serverCallEdge`s for `mod.register(mcp, ...)` into each module's `register(mcp)` function (fixing `observeServerCall` when extra keyword args or non-server splats appear alongside a concrete positional/keyword server arg).
   - Verify and harden stacked/intervening decorators (`@mcp.tool(...)` + `@with_analytics(...)` + `def app_tool`, `@confluence_mcp.tool(...)` + `@check_write_access` + `async def search`) inside nested `register(mcp)` functions, plus `@staticmethod`/`@classmethod` stacked with another decorator.
   - Upgrade 1-hop decorator factory resolution (`aliases.go` + `patterns.go`, `EasyDeploy-AI`, ~30 tools):
     - Support `@_tool(_read_only("List projects"))` where `def _tool(annotations, **kwargs): return mcp.tool(title=annotations.title, annotations=annotations, **kwargs)` and `_read_only(...)`/`_write(...)` return `ToolAnnotations(...)`.
     - Merge factory-body literal/helper arguments & defaults with call-site `@_tool(...)` arguments; infer the tool name from the decorated `def list_projects` when `name=` is omitted (eliminating all 31 `computed_name` gaps on `EasyDeploy-AI`!).
     - Support decorator factories inside `def register(mcp):` (with `originParam`/`originFactoryCall` deferred via `deferFastTool`), multi-statement `d = mcp.tool(...); return d` / `def dec(fn): return mcp.tool(...)(fn); return dec`, and cross-file imported decorator factories (depth ≤ 4).
3. **Kwargs-Unpacking Spec Helpers (`**_spec_kwargs("literal")`) & Static Spec-Key Loops (Slice 3):**
   - Resolve `@mcp.tool(**_spec_kwargs("get_context"))` (`Nauro-AI/nauro`, 13 `computed_name` gaps) when `_spec_kwargs` is a same-file or imported function (depth ≤ 4) returning a dict literal:
     - If the dict literal has a static `"name"` value, use it; if the dict literal has NO `"name"` key (and no inner `**` splat that could inject `"name"`), infer the tool name cleanly from the decorated `def` name (`get_context`) instead of emitting `computed_name`!
     - Extract any statically resolvable `"title"`, `"description"`, and `"annotations"` keys while honestly retaining `UnresolvedDescriptions` for dynamic fields.
   - Support 1-hop static dict-key registration loops (`for name in READ_SPECS: _register(server, transport, name)` calling `server.add_tool(fn_a if name == "a" else fn_b, name=name, ...)`, cap ≤ 128).
4. **Synthetic Fixtures, Regression Tests & Living Docs Sync (Slice 4).**

---

## Confirmed Decisions

> [!NOTE]
> 1. **Generic Subscript & Cross-File Subclass Propagation (Slice 1):** In `serverTypeDepth`, unwrap `subscript` nodes (`FastMCP[LifespanResultT]` -> base `FastMCP`) before resolving the base class name. Add `subclass serverKind` to `export` in `imports.go` and resolve cross-file subclasses up to depth 4 (cycle-checked) so `class ErrorPreservingFastMCP(FastMCP[T]):` in `error_handling.py` propagates cleanly into `jira.py`, `confluence.py`, and `main.py`.
> 2. **Conditional Server-Class Variable Binding (Slice 1):** In `extractor.go`, when a local variable (such as `server_type`) is annotated `type[MCPServer]` / `type[FastMCP]` / `type[Server]` OR assigned exclusively to known server classes across `if`/`elif`/`else` branches (all resolving to the same `serverKind`), bind `server_type` as a server-class variable so `server = server_type(...)` creates a concrete `serverInstance` binding (`mainbook-mcp`). If branches mix incompatible kinds or include an unknown class, fail closed (do not guess).
> 3. **FastMCP `mount()` Composition & Namespace Semantics (Slice 1):** Recognize `root.mount(sub, namespace="jira")` / `root.mount(sub, prefix="jira")` / `root.mount("jira", sub)` (FastMCP v2/v3 positional and keyword forms) and `root.import_server(sub, prefix="jira")` across files (depth ≤ 4, cycle-checked). When a subserver `sub` is mounted onto a root server `root` with a static literal namespace/prefix `ns`:
>    - Keep `sub`'s extracted tools/resources attributed to their original `DeclarationLocation` and `SourceLocation` (so taint and call chains stay pinned to `jira.py`), and apply the mounted name prefix `<ns>_<toolName>` (deduplicated if mounted once; if a subserver is mounted without a namespace, preserve `<toolName>`).
>    - Record that `root`'s file composed mounted surfaces so `root`'s entrypoint file does not trigger `mcp_sdk_no_tools_extracted`.
>    - If `namespace`/`prefix` is non-literal (computed), still link the subserver's tools under their base names AND record a single `computed_name` gap on the `mount()` call site for `--strict` honesty.
> 4. **Module-List `mod.register(mcp, ...)` Propagation (Slice 2):** Recognize static lists/tuples of imported intra-repo modules (`_MODULES = [app, clipboard, ...]`, cap ≤ 128, respecting `f.unstable`). When a `for mod in _MODULES:` loop body calls `mod.register(mcp, ...)`, emit one `serverCallEdge` per static module element into that module's `register` function (matching positional or keyword `mcp` argument). Do NOT unroll dynamic module discovery (`pkgutil.iter_modules`, `importlib.import_module(var)`).
> 5. **Decorator Factory Name & Annotation Resolution (Slice 2):** When `@_tool(...)` resolves to a 1-hop decorator factory returning `mcp.tool(..., **kwargs)`:
>    - Resolve `name=` from call-site args or factory-body `mcp.tool(name=...)`; if neither specifies `name=` (and no opaque `**kwargs` splat exists at the call site), infer the tool name from the decorated function's `def` name (`list_projects`).
>    - Resolve 1-hop annotation helper functions (`def _read_only(title): return ToolAnnotations(title=title, readOnlyHint=True, destructiveHint=False, ...)`) so `CONTRACT-*` rules evaluate accurately on tools decorated via `@_tool(_read_only("..."))`!
> 6. **`**_spec_kwargs("literal")` Dict-Literal Name Honesty (Slice 3):** In `@mcp.tool(**helper(...))`, inspect `helper`'s return statement(s) (depth ≤ 4, cycle-checked). If every return statement returns a dict literal (`{...}`) containing **no** `"name"` key and **no** inner `**` dict splat, FastMCP is guaranteed to use the decorated `def` name — emit the tool with that `def` name and **zero** `computed_name` gap! If the dict literal has a static `"name": "..."` key, use that literal. If any return is non-dict, has an inner `**splat`, or has a dynamic `"name"` expression, retain `computed_name` fail-closed.

---

## Architecture Dependency Graph

```mermaid
flowchart TD
    S1["Slice 1: SDK v2 MCPServer, Cross-File/Generic Subclasses, Conditional Class Vars & mount()"]
    S2["Slice 2: Module-List Register Loops, Stacked Decorators & 1-Hop Decorator Factories"]
    S3["Slice 3: Kwargs-Unpacking Spec Helpers (**_spec_kwargs) & Static Spec Loops"]
    S4["Slice 4: Fixtures, Regression Gate & Docs Sync"]

    S1 --> S2
    S1 --> S3
    S2 --> S4
    S3 --> S4
```

*Parallelization notes:* Slices **2** and **3** both build on Slice **1**'s cross-file subclass & `server_prop.go` improvements and can run sequentially (recommended for clean merges on `patterns.go` and `aliases.go`).

---

## Risk & Edge-Case Traceability Matrix

| Risk ID | Area & Risk Summary | Covered In Slice(s) |
| :--- | :--- | :--- |
| **PYD-RISK-01** | **Subclass Cycles & False Class Matches:** Infinite loop on cyclic cross-file inheritance (`A(B)` / `B(A)`); matching unrelated generic classes like `class Foo(Generic[T]):` as `FastMCP` subclasses; conditional `server_type` variable matching when one branch is a non-MCP class. | Slice 1, Slice 4 |
| **PYD-RISK-02** | **FastMCP `mount()` Cycles, Duplicate Tools & Starlette Collision:** Confusing Starlette/FastAPI ASGI `app.mount("/mcp", sub_app)` (`transports.go:567`) with FastMCP `main_mcp.mount(jira_mcp, namespace="jira")`; cyclic `a.mount(b); b.mount(a)`; double-emitting tools (once unprefixed in `jira.py` and again prefixed via `main.py` instead of cleanly prefixing/attributing). | Slice 1, Slice 4 |
| **PYD-RISK-03** | **Module-Loop False Propagation or Splat Over-Trust:** Propagating `mcp` into `mod.register(mcp, **unknown_kwargs)` when `**unknown_kwargs` might override `mcp` as a keyword arg; mutating `_MODULES.append(x)` still unrolling stale modules; unrolling >128 modules. | Slice 2, Slice 4 |
| **PYD-RISK-04** | **Decorator Factory False Annotations or Missed Deferral:** Eagerly registering `@_tool(...)` inside an uncalled `def register(mcp):` helper (where `mcp` is an unpropagated `originParam`) instead of staging via `deferFastTool`; mis-evaluating `_write(...)` / `_read_only(...)` annotation helper defaults and firing false `CONTRACT-*` violations. | Slice 2, Slice 4 |
| **PYD-RISK-05** | **`**_spec_kwargs` Soundness:** Dropping `computed_name` when `_spec_kwargs` actually returns a dict containing `"name": dynamic_var` or `{**other_dict}` (which COULD override `"name"` at runtime!); silently hiding dynamic `"description"` / `"annotations"` from `UnresolvedDescriptions`. | Slice 3, Slice 4 |
| **PYD-RISK-06** | **Determinism & Fingerprint Regressions:** Non-deterministic map iteration in subclass/mount/module-loop/factory resolution; breaking existing Python fixtures or `TestHeldOutCorpus`. | Slice 1–4 |

---

## Proposed Changes (Vertical Slices)

### Slice 1: Python SDK v2 (`MCPServer`), Cross-File & Generic Subclasses, Conditional Class Vars & `mount()` Composition

- **Depends on:** Current `main` baseline
- **Parallelizable with:** `PLAN_EXTRACT_TS_SDK_WRAPPERS`, `PLAN_EXTRACT_TS_ROUTERS_HANDLERS`
- **Implementation checklist:**
  - [x] `[MODIFY]` `internal/extract/python/extractor.go`:
    - In `serverTypeDepth` (`:1215-1290`): unwrap `subscript` nodes (e.g., `FastMCP[LifespanResultT]` -> `n.ChildByFieldName("value")` = `FastMCP`) and `type[MCPServer]` annotations (`subscript` where base is `type` / `typing.Type` -> sets a `classRefKind` flag on the binding so instantiating `server = server_type(...)` yields a `serverInstance`!).
    - Track conditional server-class variable assignments across `if`/`elif`/`else` (`server_type = OAuthAwareMCPServer ... elif ...: server_type = StatelessHTTPMCPServer ... else: server_type = MCPServer`): when all assigned candidates have the same non-`unknownServer` `subclass` / constructor kind (and no unknown branch), bind `server_type` to that `serverClassKind` so `server = server_type(...)` binds `serverInstance` (`human-beyond/mainbook-mcp`, `[PYD-RISK-01]`).
    - Fix low-level `Server` subclass `self` identity (`extractor.go:866`, `:1196-1213`): key `self` on `receiverClass.Id()` (the enclosing class node ID) rather than `first.Id()` (the per-method `self` parameter node ID), so separate `list_tools` and `call_tool` methods on a `Server` subclass share the same `serverInstanceKey` and join dispatch cleanly.
  - [x] `[MODIFY]` `internal/extract/python/imports.go` & `internal/extract/python/server_prop.go`:
    - Add `dedalus_mcp` and `zeromcp` to `sdkModuleName` (`imports.go:114-117`).
    - Add `subclass serverKind` to `export` (`imports.go:152-166`) and populate it in `summarizeExports` (`:275-310`), plus `baseClasses []symbolRef` so multi-level cross-file subclass chains (`OAuthAwareMCPServer -> StatelessHTTPMCPServer -> MCPServer`, `ErrorPreservingFastMCP -> FastMCP[T]`, `AtlassianMCP -> FastMCP`) resolve in a bounded pre-propagation pass (depth ≤ 4, cycle-checked, sorted keys, `[PYD-RISK-01]`).
    - Resolve cross-file subclass instantiations (`jira_mcp = ErrorPreservingFastMCP(...)`), cross-file typed params (`def reg(s: ErrorPreservingFastMCP)`), and cross-file `class Sub(ImportedBase):` in `server_prop.go` (`resolveStaticOrigin` / `propagateServers`).
  - [x] `[MODIFY]` `internal/extract/python/annotations.go`, `routers.go`, `transports.go`:
    - In `readHints` (`annotations.go:20`) and `readAnnotationNode` (`routers.go:1354`): recognize `mcp_types.ToolAnnotations` and `fastmcp.*.ToolAnnotations` alongside `mcp.*.ToolAnnotations`, and accept snake_case kwargs (`read_only_hint`, `destructive_hint`, `idempotent_hint`, `open_world_hint`) alongside camelCase (`readOnlyHint`, etc.) (`mainbook-mcp`).
    - In `transports.go:286`: recognize FastMCP v2 `.http_app()` alongside `.run`, `.sse_app`, `.streamable_http_app`.
  - [x] `[MODIFY]` `internal/extract/python/patterns.go` & `internal/extract/python/server_prop.go`:
    - **Forward-referenced callable handlers:** In `addTool` (`patterns.go:372-454`) / `f.handler` (`:1871-1902`), fall back to module-level hoisted function lookup (matching `resolveHandlerRef` in `routers.go:501-518`) so `server.tool(...)(output_folder)` works even if `output_folder` is defined later or inside a conditional branch; also unwrap parenthesized outer arg and `fn=` kwarg.
    - **FastMCP `mount()` / `import_server()` composition (`sooperset/mcp-atlassian`):**
      - Record CST-free `serverMountEdge{parentOrigin, childOrigin, namespaceExpr, location}` on `moduleSummary` ONLY when the receiver is a FastMCP/MCPServer (NOT a Starlette/FastAPI ASGI `app`, keeping `transports.go:567` untouched, `[PYD-RISK-02]`).
      - Support `main_mcp.mount(jira_mcp, namespace="jira")`, `main_mcp.mount(jira_mcp, prefix="jira")`, `main_mcp.mount("jira", jira_mcp)`, and `main_mcp.import_server(jira_mcp, prefix="jira")`.
      - During `propagateServers` (depth ≤ 4, cycle-checked, sorted keys): resolve mounted child server instances across files, apply literal namespace prefix `<ns>_<toolName>` in-place to the child server's tools (avoiding duplicate unprefixed + prefixed copies when a subserver is mounted onto a single root, `[PYD-RISK-02]`; if mounted under multiple distinct namespaces, emit one copy per distinct namespace cleanly), and mark the root file as having composed surfaces so it does not emit `mcp_sdk_no_tools_extracted`.
  - [x] `[MODIFY]` `internal/extract/python/extractor_test.go`, `internal/extract/python/patterns_test.go`:
    - Positive & negative tests covering:
      - Full `mainbook-mcp` reproduction: `from mcp.server import MCPServer`, `from mcp_types import ToolAnnotations`, 2-level subclass `OAuthAwareMCPServer(StatelessHTTPMCPServer(MCPServer))`, conditional `server_type` inside `create_server()`, nested `@server.tool(...)` with snake_case `ToolAnnotations`, and conditional `server.tool(...)(output_folder)` -> all 5 tools extracted with annotations and parameters!
      - Full `mcp-atlassian` reproduction: cross-file `class ErrorPreservingFastMCP(FastMCP[LifespanResultT], Generic[LifespanResultT]):`, `jira_mcp = ErrorPreservingFastMCP(...)`, `@jira_mcp.tool(...)`, `@confluence_mcp.tool(...)` + `@check_write_access`, and `main_mcp.mount(jira_mcp, namespace="jira")` -> tools prefixed `jira_*` / `confluence_*` with zero `mcp_sdk_no_tools_extracted` and original `jira.py` taint attribution preserved!
      - Negative controls: cyclic subclass `A(B)`/`B(A)`, cyclic `a.mount(b); b.mount(a)`, Starlette `app.mount("/mcp", sub_app)` staying ASGI-only, mixed-kind conditional `server_type` failing closed (`[PYD-RISK-01]`, `[PYD-RISK-02]`).

#### Verification
```bash
CGO_ENABLED=1 go test -race -count=1 ./internal/extract/python/... ./internal/audit/...
golangci-lint run ./internal/extract/python/...
```

---

### Slice 2: Nested `register(mcp)` Module Loops, Stacked Decorators & 1-Hop Decorator Factories

- **Depends on:** Slice 1
- **Implementation checklist:**
  - [x] `[MODIFY]` `internal/extract/python/extractor.go`, `routers.go`, `server_prop.go`:
    - **Static imported-module lists (`_MODULES = [app, clipboard, ...]`):**
      - In `extractor.go` / `imports.go`: when `from pkg.tools import app` resolves `app` to an intra-repo snapshot module file (`pkg/tools/app.py` or `pkg/tools/app/__init__.py`), record `moduleRef: resolvedFile` on the binding even when `app` is a module rather than a single symbol export!
      - In `routers.go` / `server_prop.go`: summarize immutable lists/tuples of intra-repo module refs (`moduleListExport`, cap ≤ 128, invalidated by `f.unstable`) on `moduleSummary` (same-file and cross-file up to depth 4).
      - When `walk` enters `for mod in _MODULES:` where `_MODULES` resolves to a static `moduleListExport`, record `state.moduleLoop = {varName: "mod", modules: [...]}`.
      - In `observeServerCall` (`server_prop.go:752-824`):
        - When `callee` is `mod.register(...)` and `mod` matches `state.moduleLoop.varName`, emit one `serverCallEdge` per static module in `state.moduleLoop.modules` targeting `(modFile, "register")`!
        - Relax the `*args`/`**kwargs` early-abort in `observeServerCall` (`:793-824`): allow propagating concrete positional/keyword server arguments (e.g., `mod.register(mcp, get_desktop=..., get_analytics=...)`) when the server arg itself is passed directly as a positional or explicit keyword arg (still abort only if a `*args` precedes the positional server arg or `**kwargs` could collide with a keyword server arg, `[PYD-RISK-03]`).
  - [x] `[MODIFY]` `internal/extract/python/patterns.go`:
    - Allow `@staticmethod` / `@classmethod` stacked with another decorator in `methodDecoratorKind` (`:1637-1672`) when the non-method decorator is a recognized tool decorator (or skip non-conflict decorators safely).
    - Verify stacked intervening decorators (`@mcp.tool(...)` + `@with_analytics(...)` + `def app_tool`) inside nested `def register(mcp, *, get_desktop, get_analytics):` work seamlessly with both concrete and `originParam`-propagated `mcp` (`CursorTouch/Windows-MCP`).
  - [x] `[MODIFY]` `internal/extract/python/aliases.go`, `patterns.go`, `server_prop.go`:
    - **1-hop local & cross-file decorator factories (`EasyDeploy-AI`):**
      - Summarize 1-hop decorator factory functions (`def _tool(annotations, **kwargs): return mcp.tool(title=annotations.title, annotations=annotations, **kwargs)`, plus multi-statement `d = mcp.tool(...); return d` and `def dec(fn): return mcp.tool(...)(fn); return dec`) as CST-free `decoratorFactorySummary` on `moduleSummary` (depth ≤ 4, cycle-checked, supporting both module-level and nested-in-`register(mcp)` factories!).
      - Record the factory's server receiver (`concrete` or `originParam`/`originImport` — when `originParam`, stage `@_tool(...)` calls via `deferFastTool` instead of registering eagerly! `[PYD-RISK-04]`).
      - Record forwarded kwargs/defaults from `mcp.tool(...)` inside the factory body (merging call-site `@_tool(...)` arguments with factory-body arguments; when `name=` is omitted in both, infer the tool name from the decorated `def` name instead of emitting `computed_name`!).
      - Summarize 1-hop annotation helper functions (`def _read_only(title): return ToolAnnotations(title=title, readOnlyHint=True, destructiveHint=False, ...)`, `def _write(title, destructive=True, idempotent=False): return ToolAnnotations(...)`) into CST-free `annotationHelperSummary` so `@_tool(_read_only("List projects"))` populates `title`, `readOnlyHint`, `destructiveHint`, `idempotentHint`, and `openWorldHint` accurately!
  - [x] `[MODIFY]` `internal/extract/python/extractor_gaps_test.go`, `internal/extract/python/extractor_test.go`:
    - Positive & negative tests covering:
      - Full `Windows-MCP` pattern: `tools/__init__.py` `_MODULES = [app, shell]` + `for mod in _MODULES: mod.register(mcp, get_desktop=..., get_analytics=...)` -> `tools/app.py` `def register(mcp, ...): @mcp.tool(name="App", ...) @with_analytics(...) def app_tool(...)` -> all tools extracted with taint attribution and zero `transport_without_surfaces`!
      - Full `EasyDeploy-AI` pattern: `def _tool(annotations, **kwargs): return mcp.tool(title=annotations.title, annotations=annotations, **kwargs)` + `@_tool(_read_only("List projects")) async def list_projects()` + `@_tool(_write("Create", destructive=True)) async def create_project()` -> zero `computed_name`, exact names (`list_projects`, `create_project`), exact `ToolAnnotations`, and `CONTRACT-*` precision (`[PYD-RISK-04]`).
      - Nested decorator factory inside `def register(mcp):` (uncalled -> 0 tools; called with `FastMCP` -> tools extracted).
      - Cross-file imported decorator factory (depth 2).
      - Negative controls: mutated `_MODULES.append(...)`, >128 modules, factory passing dynamic `name=compute()` still emits `computed_name` (`[PYD-RISK-03]`, `[PYD-RISK-04]`).

#### Verification
```bash
CGO_ENABLED=1 go test -race -count=1 ./internal/extract/python/... ./internal/rules/... ./internal/audit/...
golangci-lint run ./internal/extract/python/...
```

---

### Slice 3: Kwargs-Unpacking Spec Helpers (`**_spec_kwargs("literal")`) & Static Spec-Key Loops (`Nauro-AI/nauro`)

- **Depends on:** Slice 1
- **Implementation checklist:**
  - [ ] `[MODIFY]` `internal/extract/python/aliases.go` (or `[CREATE]` `internal/extract/python/kwargs_helper.go`), `patterns.go`, `annotations.go`, `server_prop.go`:
    - **Dict-literal returning `**kwargs` helper summary (`kwargsHelperSummary`, CST-free):**
      - Summarize local and exported functions whose body has ≤ 64 statements and every `return_statement` returns a `dictionary` literal `{ ... }` (no inner `dictionary_splat` `**...`):
        - Record `hasNameKey bool`, optional static `nameExpr *constExpr` (if `"name"` key is present and statically foldable), optional static `titleExpr`, `descExpr`, `annotations` (if statically foldable), and `hasDynamicDesc bool` / `hasDynamicAnnotations bool`.
      - In `registrationName` (`patterns.go:650-657`) & `registerFunction` (`:725-734`):
        - When `@mcp.tool(**helper(...))` has a `dictionary_splat` argument whose callee resolves (same-file or imported ≤ 4 hops, cycle-checked) to a `kwargsHelperSummary`:
          - If `!summary.hasNameKey`: treat explicit name as absent -> infer tool name cleanly from the decorated `def` name (`get_context`, `get_raw_file`, ...) with **zero** `computed_name`! (`[PYD-RISK-05]`)
          - If `summary.hasNameKey && summary.nameExpr != nil`: resolve the tool name via `summary.nameExpr`.
          - If `summary.hasNameKey && summary.nameExpr == nil`: fail closed and emit `computed_name`.
        - Populate any statically resolvable `title`/`description`/`annotations` from `summary`; for dynamic `description`/`annotations`, retain `"description"` / `"annotation:*"` in `UnresolvedDescriptions` so `--strict` stays honest (`[PYD-RISK-05]`).
  - [ ] `[MODIFY]` `internal/extract/python/routers.go` & `internal/extract/python/patterns.go`:
    - **1-hop static dict-key helper loop (`Nauro-AI/nauro` `reference_reads.py`):**
      - Support `for name in READ_SPECS: _register(server, transport, name)` where `READ_SPECS` is an immutable static dict (≤ 128 literal string keys, same-file or imported) and `_register` is a 1-hop helper calling `server.add_tool(handlerExpr, name=name, ...)` where `handlerExpr` is either a direct function or a conditional expression `fn_a if name == "a" else fn_b` (recursively chained `if/else` over literal comparisons with `name`).
      - Unroll each static key `k` in `READ_SPECS` to its matching branch handler (`fn_a` when `k == "a"`, `fn_b` otherwise) and name `k`, attributing sinks cleanly; dynamic/mutated dicts or >128 keys still emit `loop_registration`.
  - [ ] `[MODIFY]` `internal/extract/python/patterns_test.go`, `internal/extract/python/extractor_gaps_test.go`:
    - Positive & negative tests covering:
      - `@mcp.tool(**_spec_kwargs("get_context")) def get_context(...):` where `_spec_kwargs` returns `{"title": ..., "description": ..., "annotations": ...}` (no `"name"` key) -> tool named `"get_context"`, zero `computed_name`, `UnresolvedDescriptions` honestly tracks dynamic description/annotations (`[PYD-RISK-05]`).
      - `@mcp.tool(**_named_kwargs()) def f():` where `_named_kwargs` returns `{"name": "explicit_name", "description": "Static desc"}` -> tool named `"explicit_name"`, description `"Static desc"`.
      - Negative controls: helper returning `{**other}` (inner splat) or `{"name": dynamic_name}` or non-dict return MUST still emit `computed_name` (`[PYD-RISK-05]`).
      - `for name in READ_SPECS: _register(server, transport, name)` with conditional `get_context if name == "get_context" else get_decision` -> both tools extracted with their respective handlers; mutated `READ_SPECS` fails closed.

#### Verification
```bash
CGO_ENABLED=1 go test -race -count=1 ./internal/extract/python/... ./internal/audit/...
golangci-lint run ./internal/extract/python/...
```

---

### Slice 4: Synthetic Fixtures, Regression Tests & Living Docs Sync

- **Depends on:** Slices 1, 2, 3
- **Implementation checklist:**
  - [ ] `[CREATE]` Positive and negative synthetic fixtures under `testdata/fixtures/py_sdk_v2_discovery/` (covering `MCPServer` + conditional `server_type` + snake_case `ToolAnnotations` + `server.tool(...)(handler)`, cross-file `ErrorPreservingFastMCP(FastMCP[T])` + `mount(jira_mcp, namespace="jira")`, `_MODULES` loop + nested `register(mcp)` + `@with_analytics` stacked decorator, `@_tool(_read_only(...))` decorator factory, and `@mcp.tool(**_spec_kwargs("..."))`, with vulnerable and benign tools).
  - [ ] `[MODIFY]` Living docs (in-place present-tense updates ONLY — no milestone/slice tags or `PLAN_*` links):
    - `docs/architecture/static-pipeline.md` §2.1 (add generic/cross-file subclasses, conditional server-class vars, `FastMCP.mount()` composition, snake_case `ToolAnnotations`, `FastMCP.http_app()`, 1-hop decorator factories, and `**kwargs` dict-helper resolution).
    - `docs/architecture/cross-file-discovery.md` §3.1 & §4.3 (document module-list `mod.register(mcp)` propagation and static dict-key helper loop unrolling).

---

## Plan Release Gate

Every command below must pass with zero warnings/errors before closing this plan:
- [ ] `CGO_ENABLED=1 go build -o bin/telltale ./cmd/telltale && CGO_ENABLED=1 go build -o bin/telltale-sweep ./cmd/telltale-sweep`
- [ ] `CGO_ENABLED=1 go test -race -count=1 ./...`
- [ ] `golangci-lint fmt ./... && golangci-lint run ./... && golangci-lint run --build-tags=staticacceptance ./...`
- [ ] `bash scripts/check-acceptance.sh ./cmd/telltale TestStaticE2E`
- [ ] `bash scripts/check-acceptance.sh ./cmd/telltale TestHeldOutCorpus`
- [ ] `bash scripts/check-test-diff.sh`
