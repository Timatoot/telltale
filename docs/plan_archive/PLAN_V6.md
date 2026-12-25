# `telltale` v6 — Scanner Discovery, Partial-Repo Leads & Auto-Interfile Sweep Plan

## Goal Description

Follow up on the v5 stabilization release ([docs/PLAN_V5.md](PLAN_V5.md)) with a targeted **v6** scanner-capability upgrade focused on three high-leverage static analysis and triage improvements discovered during large-scale OSS MCP sweeps:

1. **Unattributed high-confidence sinks on zero-surface partial repos (Discovery / Reporting):** Stop silently discarding Opengrep taint hits when `tools_discovered == 0 && resources_discovered == 0 && !coverage_complete`. Any unguarded taint match from Opengrep's 7 taint rules (`cmd-exec`, `cmd-eval`, `sql-query`, `fs-write-taint`, `fs-delete-taint`, `fs-read`, `ssrf-url`) outside `scripts/` surfaces in a dedicated, additive, non-gating `unattributed_leads` section across Canonical JSON `1.2`, terminal, HTML, and `telltale-sweep` triage output—immediately surfacing bugs in custom-wrapper or hand-rolled JSON-RPC servers (`git-mcp-server`, `sqlite-graph-memory`) without writing framework-specific extractors.
2. **Official-SDK indirection & schema fallback across TS/JS and Python (Discovery):** Dramatically lift static tool extraction and taint attribution across real-world official-SDK servers (`lighthouse-mcp-server`, `simplelogin-mcp`, `mcp-workspace`, `mcp-local-rag`, and Python equivalents) by adding:
   - Cross-file `inputSchema` / Zod / JSON-Schema resolution + `zodToJsonSchema(...)` unwrapping, with handler AST parameter fallback (`async ({ url }) => ...`, `args.url`) when schemas remain opaque.
   - Bounded server propagation (depth ≤ 4) across exported server singletons, cross-file factory returns, typed/untyped helper functions (`registerTools(server)` / `register_tools(mcp)`), options-object passing (`registerTools({ server })`), and constructor injection (`new Tools(server)` → `this.server` / `self.server`).
   - Cross-file `const`, object-property, and `enum` / `Enum` tool names and descriptions; imported/spread tool arrays; `switch`/`if`/`match` const labels; static handler lookup tables (`Record`/`Map`/`dict`); delegated router functions (depth ≤ 4); and bounded static-array registration loop unrolling (`for..of` / `.forEach` / `for t in TOOLS:`, ≤ 128 items).
3. **Auto-escalating `--interfile` in `telltale-sweep` (Dataflow):** Make `--interfile=auto` the default in `telltale-sweep` (keeping single-repo `telltale audit` explicit `--interfile` unchanged). Each target runs a fast intrafile pass first; when `HelperCalls > 0` (`len(analysis_limits.cross_file_helper_calls) > 0`), `telltale-sweep` re-runs Opengrep `--enable-interfile` on the **exact same snapshot** within the remaining `--per-repo-timeout` budget, gracefully falling back to the completed pass-1 intrafile report if pass 2 times out or errors.

The plan is organized into **5 vertical implementation slices + Slice 6 fixtures/corpus/docs/release gate**, backed by the subsystem architecture specification in [docs/architecture/cross-file-discovery.md](../architecture/cross-file-discovery.md). All changes preserve Schema `1.2` additive compatibility, existing v1–v5 fingerprints on unaffected findings, zero new third-party dependencies, zero target code execution in static mode, and all fail-closed Rootless Podman invariants.

---

## Confirmed Decisions

> [!NOTE]
> 1. **Unattributed Leads Representation & Policy Contract (Slice 1):** Represent unattributed leads in a dedicated additive, non-gating top-level `unattributed_leads` array in Canonical JSON `1.2` (`omitempty`, so empty reports remain byte-identical). Render `unattributed_leads` in terminal output, standalone HTML reports, and `telltale-sweep` (JSON + table). Never emit them into `findings[]`, never include them in SARIF policy results, and never let them trigger exit code `1`.
> 2. **Unattributed Leads Trigger Scope (Slice 1):** Populate `unattributed_leads` **only** on zero-surface partial repositories (`tools_discovered == 0 && resources_discovered == 0 && !coverage_complete`). Repositories with at least one extracted tool or resource, or complete-coverage non-MCP repositories, emit zero `unattributed_leads`.
> 3. **Qualifying Rules, `scripts/` Exclusion & Sweep Ranking (Slice 1):** Include all **7** Opengrep taint rules (`cmd-exec`, `cmd-eval`, `sql-query`, `fs-write-taint`, `fs-delete-taint`, `fs-read`, `ssrf-url`), excluding `scripts/` paths via existing `isScriptsPath`. Exclude structural non-taint rules (`exec`, `fs-write`, `fs-delete`, `fs-overwrite`, `network`). Rank repositories in `telltale-sweep` by `Findings (Critical → Info)` > `UnattributedLeads` > `UnannotatedSinks` > `Error` > `Coverage`.
> 4. **Language Parity for Official-SDK Indirection (Slices 2–4):** Implement Feature 2 across **both TypeScript/JavaScript and Python** (imported server singletons, cross-file factories, typed/untyped helper passing, options-object & constructor injection, imported `const`/`Enum` names, static handler maps, delegated routers, and static-array loop unrolling; plus TS/JS imported schemas, `zodToJsonSchema`, and handler AST parameter fallback).
> 5. **Handler AST Parameter Fallback Honesty (Slice 2):** When `inputSchema` cannot be statically resolved (even after cross-file schema resolution) and TS/JS falls back to handler AST parameters (`async ({ url }) => ...` or `args.url`), populate `inventory[].parameters` (enabling taint attribution, call-chain propagation, and `argsynth`) while **retaining** `ParametersIncomplete = true` and recording `unresolved_input_schema` (keeping `--strict` honest about uninspected schema descriptions and preventing false `POISON-RUNTIME-DRIFT` when a handler destructures only a subset of schema parameters).
> 6. **Server Propagation Scope (Slice 3):** Bound all server propagation to depth ≤ 4 with cycle detection and per-file expansion budgets across: exported server singletons (`export const server = ...` / `mcp = FastMCP(...)`), cross-file factory returns (`createServer()`), typed & untyped helper arguments (`registerTools(server)` / `register_tools(mcp)`), options-object passing (`registerTools({ server })`), and constructor injection (`new Tools(server)` → `this.server` / `self.server`).
> 7. **Static Router & Loop Unrolling Scope (Slice 4):** Include imported `const`/object-property/`enum` names, imported & spread tool arrays + `zodToJsonSchema(...)` unwrapping, `switch`/`if`/`match` with const/enum/property case labels, static handler lookup tables (`Record`/object map/`Map`/`dict`), delegated router functions (depth ≤ 4), and bounded static-array `for..of`/`.forEach`/`for t in TOOLS:` registration unrolling (cap ≤ 128 elements; dynamic/unresolvable loops continue to emit `loop_registration`).
> 8. **`telltale-sweep` Auto-Interfile CLI, Trigger & Fallback (Slice 5):** Scope auto-escalation to `telltale-sweep` only (leaving `telltale audit` unchanged). Replace `--interfile` in `telltale-sweep` with a backward-compatible tri-state flag: `--interfile=auto` (new default), `--interfile` / `--interfile=on` / `--interfile=true` (always on), and `--interfile=off` / `--interfile=false` (always intrafile). Preflight `--enable-interfile` fail-closed at startup in `auto` and `on` modes. Escalate strictly when `HelperCalls > 0` (`len(analysis_limits.cross_file_helper_calls) > 0`), reusing the pass-1 snapshot within the remaining `--per-repo-timeout` budget. If pass 2 times out or errors, gracefully retain the valid pass-1 intrafile report and record `interfile_fallback` (`"timeout"` or `"error"`) in sweep JSON without failing the repo or forcing exit `2`.
> 9. **Fixtures & Corpus Strategy (Slice 6):** Ship dedicated synthetic positive and negative fixtures in `testdata/fixtures/` covering every v6 capability, re-baseline the existing 14 vendored repositories in `testdata/corpus/expectations.json`, and track the non-vendored external OSS sweep repos (`git-mcp-server`, `sqlite-graph-memory`, `lighthouse-mcp-server`, `simplelogin-mcp`, `mcp-workspace`, `mcp-local-rag`, `sitewalk`) in the Post-Gate manual verification checklist.

---

## Architecture Dependency Graph

```mermaid
flowchart TD
    S1["Slice 1: Unattributed High-Confidence Sinks (Partial Repos)"]
    S2["Slice 2: TS/JS Imported Schemas & Handler AST Fallback"]
    S3["Slice 3: Bounded Server Propagation & Const/Enum Names (TS/JS + Python)"]
    S4["Slice 4: ListTools/CallTool Routers & Static-Array Loops (TS/JS + Python)"]
    S5["Slice 5: Auto-Escalating --interfile in telltale-sweep"]
    S6["Slice 6: Synthetic Fixtures, Corpus Re-Baseline, Docs & Release Gate"]

    S3 --> S4
    S2 --> S4
    S1 --> S5
    S1 --> S6
    S2 --> S6
    S3 --> S6
    S4 --> S6
    S5 --> S6
```

*Parallelization notes:* Slices **1**, **2**, and **3** are independent on top of the v5 baseline and can be developed in parallel. Slice **4** builds on Slice 2's cross-file schema/descriptor plumbing and Slice 3's cross-file `const`/server resolution. Slice **5** shares `cmd/telltale-sweep/report.go` with Slice 1 (can coordinate on `repoSummary` fields cleanly). Slice **6** integrates all slices through the full release gate.

---

## v6 Risk & Edge-Case Traceability Matrix

| Risk ID | Area & Risk Summary | Covered In Slice(s) |
| :--- | :--- | :--- |
| **V6-RISK-01** | **Unattributed Lead Noise, Leakage, or Policy Regression:** Emitting leads on complete non-MCP repos or repos with extracted tools; leaking leads into `findings[]`, SARIF, or exit code `1`; exceeding report size bounds on giant partial repos; failing to sanitize/escape untrusted callee/parameter text in terminal/HTML/JSON; surfacing `scripts/` helper noise. | Slice 1, Slice 6 |
| **V6-RISK-02** | **Cross-File Schema Cycles, Memory Fan-Out, or False Drift:** Infinite re-export cycles or exponential spread expansion across imported Zod/JSON schemas; retaining Tree-sitter `*sitter.Node` pointers past `parse()`; AST fallback clearing `ParametersIncomplete` and causing false `POISON-RUNTIME-DRIFT` during `--verify`; AST fallback inferring wrong types and bypassing scalar filtering or suppressing real string taint. | Slice 2, Slice 6 |
| **V6-RISK-03** | **Server Propagation False Attribution or Over-Fan-Out:** Attributing methods on non-MCP objects named `server` (e.g., Express `app`/`http.Server`) as MCP servers; unbounded recursive helper traversal; confusing two distinct low-level `Server` instances passed to the same helper; mutating/reassigned `const` or `Enum` tool names still resolving stale literals. | Slice 3, Slice 6 |
| **V6-RISK-04** | **Router Mis-Attribution, Loop Explosion, or Duplicate Tool IDs:** Unrolling unbounded/dynamic loops (must cap at ≤ 128 static elements and reject dynamic expressions to `loop_registration`); matching wrong handler in ambiguous/mutated lookup maps; retaining CST nodes in cross-file router summaries; breaking existing v1–v5 tool IDs or fingerprints on inline/local registrations. | Slice 4, Slice 6 |
| **V6-RISK-05** | **Auto-Interfile TOCTOU, Timeout Cascade, or CLI Breakage:** Re-ingesting the live repo between pass 1 and pass 2 instead of reusing the snapshot; breaking existing `--interfile` boolean CLI syntax (`telltale-sweep dir --interfile`); turning a valid pass-1 repo into fatal exit `2` when escalated pass 2 times out; leaving temp snapshots or Opengrep child processes leaked on cancel/timeout. | Slice 5, Slice 6 |
| **V6-RISK-06** | **Determinism & Corpus Regressions:** Non-deterministic map iteration in cross-file server/schema/router/lead linking; regressing any of the 14 vendored corpus repos, SARIF schema validation, or Rootless Podman verification suites. | Slice 1–6 |

---

## Proposed Changes (Vertical Slices)

### Slice 1: Unattributed High-Confidence Sinks on Zero-Surface Partial Repos

- **Depends on:** v5 committed baseline
- **Parallelizable with:** Slice 2, Slice 3
- **Target files (12 Modify, 1 Create):**
  - `[MODIFY]` `internal/model/report.go`
  - `[MODIFY]` `internal/extract/facts/result.go`
  - `[MODIFY]` `internal/extract/typescript/imports.go`
  - `[MODIFY]` `internal/extract/typescript/extractor.go`
  - `[MODIFY]` `internal/extract/python/imports.go`
  - `[MODIFY]` `internal/extract/python/extractor.go`
  - `[MODIFY]` `internal/audit/static.go`
  - `[MODIFY]` `internal/audit/static_test.go`
  - `[CREATE]` `internal/audit/leads.go`
  - `[MODIFY]` `internal/report/json.go`
  - `[MODIFY]` `internal/report/terminal.go`
  - `[MODIFY]` `internal/report/templates/report.html.tmpl`
  - `[MODIFY]` `internal/report/reporters_test.go`
  - `[MODIFY]` `cmd/telltale-sweep/report.go`
  - `[MODIFY]` `cmd/telltale-sweep/sweep_test.go`
- **Tasks:**
  1. [x] **Define additive `UnattributedLead` contract in `internal/model/report.go`:**
     - Add `UnattributedLeads []UnattributedLead` with tag `` `json:"unattributed_leads,omitempty"` `` to `ScanReport` (preserving Schema `1.2` and byte-identical JSON when empty).
     - Define `UnattributedLead`:
       - `RuleID string` (`json:"rule_id"` — canonical Opengrep taint rule ID: `cmd-exec`, `cmd-eval`, `sql-query`, `fs-write-taint`, `fs-delete-taint`, `fs-read`, `ssrf-url`)
       - `Category string` (`json:"category"`)
       - `Span Location` (`json:"span"`)
       - `NormalizedCallee string` (`json:"normalized_callee"`)
       - `TaintedParameter string` (`json:"tainted_parameter,omitempty"`)
     - Update `ScanReport.Sort()` to sort `UnattributedLeads` deterministically by `(RuleID, Span.Path, Span.StartLine, Span.StartColumn, NormalizedCallee, TaintedParameter)`.
     - Confirm `ApplyPolicy` / `Summary` / `SARIF` remain completely untouched by `UnattributedLeads`.
  2. [x] **Export per-file CST callee enrichment from language extractors (`facts`, `typescript`, `python`):**
     - Add `EnrichedCallees map[facts.SinkKey]string` (keyed by `{RuleID, Span}`) to `facts.Result` and merge it in `Result.Merge`.
     - Populate `EnrichedCallees` from the already-computed `enrichedSinks` maps in `typescript` and `python` extractors (zero extra CST parse pass).
  3. [x] **Collect bounded unattributed leads on zero-surface partial repos (`internal/audit/leads.go`, `static.go`):**
     - After `promoteZeroSurfaceCoverage(&result)` and coverage calculation (`!coverageComplete`), check trigger condition: `len(result.Tools) == 0 && len(result.Resources) == 0 && !coverageComplete`.
     - Iterate `sinks.Matches` keeping only the 7 taint rules (`m.IsTaintRule()`), skipping `isScriptsPath(m.Span.Path)`.
     - Enrich `NormalizedCallee` from `result.EnrichedCallees[SinkKey{m.RuleID, m.Span}]` (falling back to `m.RuleID` if the file had a Tree-sitter parse error).
     - Deduplicate by `(RuleID, Span, TaintedParameter)` and cap deterministically at **256** leads (sorted first by rule priority `cmd-exec` > `cmd-eval` > `sql-query` > `fs-write-taint` > `fs-delete-taint` > `fs-read` > `ssrf-url`, then path/line/col, before truncating so capping is order-independent).
  4. [x] **Sanitize and render `unattributed_leads` in JSON, Terminal, HTML, and `telltale-sweep`:**
     - `internal/report/json.go`: sanitize `RuleID`, `Category`, `Span`, `NormalizedCallee`, `TaintedParameter` in `presentation.report` (preserving `nil` when empty so `omitempty` stays clean).
     - `internal/report/terminal.go`: when `len(r.UnattributedLeads) > 0`, print an `Unattributed leads (partial coverage, non-gating):` section listing `[rule_id] path:line:col callee (param=...)` and include `Leads: N` in the summary line when non-zero.
     - `internal/report/templates/report.html.tmpl`: add a clearly labeled non-gating `Unattributed Leads` section rendered strictly via `html/template` auto-escaping (no `template.HTML`).
     - `cmd/telltale-sweep/report.go`: add `UnattributedLeads int` (`json:"unattributed_leads"`) to `repoSummary`, add a `Leads` column to the terminal table, and rank `compareRepos` by: `BySeverity` (Critical → Info) > `UnattributedLeads` (desc) > `UnannotatedSinks` (desc) > `Error` > coverage tie-breakers.
  5. [x] **[V6-RISK-01 Test]** Add unit tests covering:
     - Zero-surface partial repo (`unsupported_mcp_framework` / `manual_jsonrpc_mcp_dispatch` / `mcp_sdk_no_tools_extracted` / `parse_errors`) with each of the 7 taint rules emits sorted, deduplicated `unattributed_leads`, leaves `findings == []`, `gating_count == 0`, exit code `0` (or `3` under `--strict`), and SARIF `results == []`.
     - Structural non-taint matches (`exec`, `fs-write`, `fs-delete`, `network`) and `scripts/` paths are excluded from `unattributed_leads`.
     - Complete non-MCP repo (`coverage_complete: true`, `tools: 0`) emits zero `unattributed_leads` and omits the field from JSON.
     - Repo with `tools >= 1` and `!coverage_complete` emits zero `unattributed_leads`.
     - Cap at 256 leads is deterministic; XSS/bidi/secret strings in `tainted_parameter`/`normalized_callee` are escaped/redacted in JSON, terminal, and HTML.
     - `telltale-sweep` ranks a partial repo with `Leads > 0` ahead of a zero-finding repo with `UnannotatedSinks > 0`, and behind any repo with `Findings > 0`.
- **CLI Verification:**
  ```bash
  CGO_ENABLED=1 go test -race -count=1 ./internal/model/... ./internal/extract/... ./internal/audit/... ./internal/report/... ./cmd/telltale-sweep/... && golangci-lint run ./...
  ```

---

### Slice 2: TypeScript/JS Imported Schemas, `zodToJsonSchema`, & Handler AST Parameter Fallback

- **Depends on:** v5 committed baseline
- **Parallelizable with:** Slice 1, Slice 3
- **Target files (7 Modify, 1 Create):**
  - `[MODIFY]` `internal/extract/typescript/schema.go`
  - `[MODIFY]` `internal/extract/typescript/imports.go`
  - `[MODIFY]` `internal/extract/typescript/extractor.go`
  - `[MODIFY]` `internal/extract/typescript/patterns.go`
  - `[MODIFY]` `internal/extract/typescript/sinks.go`
  - `[CREATE]` `internal/extract/typescript/schema_export.go`
  - `[MODIFY]` `internal/extract/typescript/extractor_test.go`
  - `[MODIFY]` `internal/extract/typescript/const_resolution_test.go`
- **Tasks:**
  1. [x] **Export pure-Go `schemaSummary` values for module-level Zod & JSON-Schema constants (`schema_export.go`, `imports.go`):**
     - Define CST-free `schemaSummary`: `params []model.Parameter`, `complete bool`, `unresolvedDescriptions []string`, `metadataBytes int`, `zodObject bool` (plus raw field map vs. Zod object distinction so `.extend()` / `.merge()` / `{ ...spread }` stay sound).
     - Recognize `zodToJsonSchema(arg, ...)` (and `z.toJSONSchema(arg)`) as transparent schema wrappers delegating to `arg`, plus `<schema>.shape` property access (extracting the field map of a Zod object schema).
     - Record module-level immutable `const` schemas (including `export const FooSchema = z.object({...})` and `export const fooInputSchema = { type: "object", properties: {...} }`) in `moduleSummary.schemaExports` (and re-export chains up to `maxReExports = 4` with cycle detection and `m.remaining` budget charging).
     - Respect mutation invalidation (`f.mutated`): mutated exported schemas are never published.
     - Defer imported schema references (including `zodToJsonSchema(ImportedSchema)` and `ImportedSchema.shape` and `{ ...importedFields }`) to `moduleSummary.link(...)`, resolving them before `joinBody`/`propagate` so resolved imported schemas populate `tool.Parameters`, clear `unresolved_input_schema`, and participate in `POISON-*` parameter-description checks!
  2. [x] **Support `McpServer.tool(...)` overload disambiguation with imported schemas (`schema.go`, `imports.go`):**
     - When `server.tool(name, desc, importedSchema, handler)` or `server.tool(name, importedSchema, handler)` passes an imported identifier in the schema position, defer overload resolution to `link(...)` rather than immediately emitting `ambiguous_overload` + `unresolved_input_schema`.
  3. [x] **Implement Handler AST parameter fallback when schema remains unresolved (`sinks.go`, `imports.go`):**
     - During `parse()`, summarize each candidate handler function's pure-Go AST input parameters (`handlerASTParams []model.Parameter`):
       - From first formal parameter destructuring (`async ({ url, port = 80, ...rest }: { url: string; port?: number }) => ...`): collect destructured property keys and any inline TypeScript primitive type annotation (`string`, `number`, `boolean`, `bigint`, nullable unions) — setting `TypeUncertain: true` whenever the type is missing/complex/alias so v5 scalar filtering fails open safely.
       - When the first formal parameter is a plain identifier (`async (args) => ...`) or low-level request (`async (req) => ...` reading `req.params.arguments.url` / `const { url } = req.params.arguments`): collect directly accessed literal member/destructured keys inside the handler (or dispatch branch) as fallback parameter names with empty `DeclaredType` (`TypeUncertain: true`).
     - In `moduleSummary.link(...)`: if a tool has `t.ParametersIncomplete` (i.e., `unresolved_input_schema` was recorded after same-file and cross-file schema resolution) and `body != nil`, merge missing parameters from `handlerASTParams` into `t.Parameters` (deduplicated by name, preserving any already-extracted schema params).
     - **Honesty invariant:** Keep `t.ParametersIncomplete = true` and retain `unresolved_input_schema` in `UnresolvedRegistrations` so `--strict` stays honest and `--verify` live reconciliation continues suppressing parameter-name drift.
     - Recompute `params` map from the merged `t.Parameters` before `joinBody` and `propagate` so taint matches and helper chains now attribute cleanly!
  4. [x] **[V6-RISK-02 Test]** Add unit tests covering:
     - Imported Zod schema (`import { auditSchema } from './schemas'`), barrel re-exported schema (depth 3), `auditSchema.shape`, `zodToJsonSchema(auditSchema)`, and imported JSON Schema (`properties`) — all resolve cleanly with zero `unresolved_input_schema`, full `DeclaredType` (preserving v5 scalar filtering), and `POISON-*` parameter descriptions.
     - Re-export cycle / depth > 4 / mutated exported schema falls back cleanly without hanging or leaking AST nodes.
     - Opaque schema (`dynamicSchema()`) with `async ({ url, count }: { url: string; count: number }) => execSync(url)` recovers `url` + `count` via handler AST fallback, attributes `CMD-INJECTION` on `url`, suppresses scalar `count: number`, AND retains `unresolved_input_schema` + `ParametersIncomplete = true`.
     - Plain-identifier handler `async (args) => fs.writeFileSync(args.path, ...)` with opaque schema recovers `path` via AST fallback and attributes `FS-PATH-TRAVERSAL-WRITE`.
- **CLI Verification:**
  ```bash
  CGO_ENABLED=1 go test -race -count=1 ./internal/extract/typescript/... ./internal/rules/... && golangci-lint run ./...
  ```

---

### Slice 3: Bounded Server Propagation & Cross-File Const/Enum Resolution (TS/JS & Python)

- **Depends on:** v5 committed baseline
- **Parallelizable with:** Slice 1, Slice 2
- **Target files (12 Modify, 2 Create):**
  - `[CREATE]` `internal/extract/typescript/server_prop.go`
  - `[MODIFY]` `internal/extract/typescript/extractor.go`
  - `[MODIFY]` `internal/extract/typescript/imports.go`
  - `[MODIFY]` `internal/extract/typescript/patterns.go`
  - `[MODIFY]` `internal/extract/typescript/literals.go`
  - `[MODIFY]` `internal/extract/typescript/resources.go`
  - `[MODIFY]` `internal/extract/typescript/extractor_test.go`
  - `[CREATE]` `internal/extract/python/server_prop.go`
  - `[MODIFY]` `internal/extract/python/extractor.go`
  - `[MODIFY]` `internal/extract/python/imports.go`
  - `[MODIFY]` `internal/extract/python/patterns.go`
  - `[MODIFY]` `internal/extract/python/resources.go`
  - `[MODIFY]` `internal/extract/python/extractor_test.go`
  - `[MODIFY]` `internal/extract/python/patterns_test.go`
- **Tasks:**
  1. [x] **Cross-file immutable string constants, object-property constants, and `enum` / `Enum` resolution (TS/JS & Python):**
     - **TS/JS:** Record pure-Go exported literal constants (`string`), frozen/unmutated object-literal property maps (`const TOOL_NAMES = { AUDIT: "audit" } as const`, `export const AUDIT_TOOL = { name: "audit", ... }`), and TypeScript string `enum` declarations (`enum ToolName { Audit = "audit" }`) in `moduleSummary.constExports` (following re-exports up to depth 4, cycle-checked, mutation-invalidated).
     - Resolve same-file and imported `TOOL_NAMES.AUDIT`, `ToolName.Audit`, `AUDIT_TOOL.name`, and `TOOL_NAME` for tool names, resource URIs/names, descriptions, titles, and dispatch case labels.
     - **Python:** Extend `moduleSummary.exports` with pure-Go immutable string constants, `Enum`/`StrEnum` class string attributes (`class ToolName(str, Enum): AUDIT = "audit"`), and dict/dataclass/SimpleNamespace string fields (respecting `f.unstable` invalidation, depth ≤ 4). Resolve them in `@mcp.tool(name=...)`, `add_tool`, `types.Tool(name=...)`, `@server.call_tool()` branches, and resources.
  2. [x] **Exported server singletons & cross-file server factory returns (TS/JS & Python):**
     - **TS/JS:** Export `serverRole` (`server` / `lowServer` / `fastServer` + `instanceKey`) for module-level server singletons (`export const server = new McpServer(...)`) and exported factory functions (`export function createServer() { return new McpServer(...); }`). Resolve imported singletons (`import { server } from './server'`) and imported factory calls (`const srv = createServer()`) during a pre-link propagation pass over pure-Go module summaries (depth ≤ 4, cycle-checked).
     - **Python:** Export `serverKind` (`fastmcp` / `lowServer`) for module-level server singletons (`mcp = FastMCP(...)`, `server = Server(...)`) and cross-file factory functions (`def create_server(): return FastMCP(...)`), resolving `from .server import mcp` and `mcp = create_server()`.
  3. [x] **Bounded helper server-passing, options-object passing & constructor injection (TS/JS & Python):**
     - During `parse()`, capture **deferred candidate registrations** inside functions/methods whose receiver is a parameter (`server.tool(...)`, `opts.server.registerTool(...)`, `this.server.tool(...)`, `@mcp.tool()`, `self.server.add_tool(...)`) even when the parameter lacks a type annotation — without emitting false `unresolved_server_receiver` on unrelated helpers.
     - Also capture pure-Go **server-call edges**: calls `registerTools(server)`, `registerTools({ server })`, `new ToolRegistrar(server)`, and forwarding calls inside helper functions (`registerSubTools(server)`).
     - Before `link()`, run a deterministic bounded fixed-point / BFS server-role propagation pass (max depth **4**, cycle-safe, bounded by `m.remaining`) from known server instances/singletons/factories across local and imported helper calls and class constructors:
       - Propagate `(role, instanceID)` into positional params, destructured object-property params (`{ server }`), options-object field reads (`ctx.server`), and constructor-assigned class fields (`this.server` / `self.server`).
       - Materialize deferred tool/resource/request-handler registrations on propagated receivers (preserving distinct `instanceID` per low-level `Server` so `ListTools` and `CallTool` registered in different helper modules for the same `server` still link!).
       - Suppress false `unresolved_server_receiver` gaps once a receiver is resolved via propagation.
  4. [x] **[V6-RISK-03 Test]** Add unit tests (TS/JS + Python) covering:
     - Exported server singleton imported across 2 files (`server.ts` → `tools/a.ts`; `server.py` → `tools/a.py`) registering tools with sink attribution.
     - Cross-file `createServer()` factory return feeding `registerAllTools(server)` → `registerAuthTools(server)` (depth 3) with untyped JS/Python params.
     - Options-object passing `registerTools({ server, db })` and constructor injection `new GitTools(server)` → `this.server.registerTool(...)` / `self.server.add_tool(...)`.
     - Cross-file `const`, `as const` object properties, TS `enum`, and Python `StrEnum` tool names.
     - Negative controls: Express `app.get(...)` / `http.Server` / unrelated `foo.tool(...)` never misclassified; helper chain depth > 4 stops cleanly; mutated constant/enum does not resolve stale name; two distinct `new Server()` instances passed to separate helpers do not cross-wire `ListTools`/`CallTool`.
- **CLI Verification:**
  ```bash
  CGO_ENABLED=1 go test -race -count=1 ./internal/extract/... ./internal/audit/... && golangci-lint run ./...
  ```

---

### Slice 4: `ListTools`/`CallTool` Static Routers, Lookup Tables & Bounded Static-Array Loops (TS/JS & Python)

- **Depends on:** Slice 2, Slice 3
- **Parallelizable with:** Slice 5 (partially; independent packages)
- **Target files (10 Modify, 2 Create):**
  - `[CREATE]` `internal/extract/typescript/routers.go`
  - `[MODIFY]` `internal/extract/typescript/patterns.go`
  - `[MODIFY]` `internal/extract/typescript/imports.go`
  - `[MODIFY]` `internal/extract/typescript/extractor.go`
  - `[MODIFY]` `internal/extract/typescript/patterns_test.go`
  - `[MODIFY]` `internal/extract/typescript/listing_regression_test.go`
  - `[CREATE]` `internal/extract/python/routers.go`
  - `[MODIFY]` `internal/extract/python/patterns.go`
  - `[MODIFY]` `internal/extract/python/imports.go`
  - `[MODIFY]` `internal/extract/python/extractor.go`
  - `[MODIFY]` `internal/extract/python/patterns_test.go`
  - `[MODIFY]` `internal/extract/python/extractor_test.go`
- **Tasks:**
  1. [x] **Cross-file tool descriptors, imported tool arrays & array spreads/concat (`routers.go` in TS/JS & Python):**
     - **TS/JS:** Export pure-Go `toolDescriptor` objects (`name`, `description`, `title`, `annotations`, `schema`/`schemaRef`, `handlerRef`, `location`, `metadataBytes`) and `toolListExport` arrays (supporting `[toolA, toolB]`, `[...groupA, ...groupB]`, `groupA.concat(groupB)` up to depth 4 and cap **128** items, cycle-checked, mutation-invalidated).
     - Upgrade `ListToolsRequestSchema` (`listing`) to resolve imported tool arrays, spread arrays, and imported individual tool descriptor objects — linking each resolved descriptor cleanly to its low-level `Server` instance (including cross-file `ListTools`/`CallTool` split across helper modules via Slice 3!).
     - **Python:** Extend v5's `toolDescriptor` exports to support imported tool lists (`TOOLS = [tool_a, tool_b]`), list unpacking/concatenation (`[*group_a, *group_b]`, `group_a + group_b`, cap ≤ 128), and `return TOOLS` inside `@server.list_tools()` without emitting `?N` placeholders.
  2. [x] **Upgraded `CallToolRequestSchema` / `@server.call_tool()` dispatch routers (`routers.go`, `patterns.go`, `imports.go`):**
     - **Const/Enum/Property labels:** Upgrade `switch`/`if` (TS/JS) and `if`/`elif`/`match-case` (Python 3.10+ `match_statement` / `case_clause`) to resolve same-file and imported string constants, object-property constants (`TOOL_NAMES.AUDIT`, `auditTool.name`), and `enum`/`Enum` members as dispatch keys.
     - **Static handler lookup tables:** Recognize immutable local/imported handler dispatch tables (TS/JS object literal `const handlers = { audit: handleAudit, [TOOL_NAMES.RUN]: handleRun }` indexed via `handlers[name](args)`, `new Map([["audit", handleAudit]])` via `.get(name)`, and Python `HANDLERS = {"audit": handle_audit}` via `HANDLERS[name](arguments)` / `HANDLERS.get(name)`). Bind each static entry directly to its resolved `handlerBody` (same-file or imported) with proper parameter slot mapping (`args` / `arguments` as arg 1)!
     - **Delegated router functions (depth ≤ 4):** When a `CallToolRequestSchema` or `@server.call_tool()` handler delegates `return handleToolCall(request)` or `return dispatchTool(name, args)` (passing request/name/arguments into a local or imported router function), follow up to depth 4 (cycle-checked) to extract `switch`/`if`/`match`/lookup-table dispatch branches from the callee router.
     - Preserve exact existing behavior (`unresolved_dispatch` gap, retaining the listed tool in inventory) when dispatch is genuinely dynamic, ambiguous, or exceeds depth 4.
  3. [x] **Bounded static-array registration loop unrolling (TS/JS & Python, cap ≤ 128):**
     - **TS/JS:** Recognize `for (const tool of TOOLS) { server.registerTool(tool.name, ..., tool.handler); }` and `TOOLS.forEach((tool) => server.tool(tool.name, ...))` (and `.registerTool` / `.addTool`) when `TOOLS` resolves to a static, immutable array of ≤ 128 `toolDescriptor` objects (same-file or imported, including spreads) and the loop body passes descriptor fields (`tool.name`, `tool.description`, `tool.inputSchema`/`tool.schema`, `tool.annotations`, `tool.handler`/`tool.execute`).
     - **Python:** Recognize `for tool in TOOLS: mcp.add_tool(tool.fn, name=tool.name, ...)` or `for name, fn in TOOL_MAP.items(): mcp.add_tool(fn, name=name)` over static immutable lists/tuples/dicts ≤ 128 items.
     - Any loop over a dynamic/unresolvable iterable, or an array exceeding 128 items, or a non-descriptor call body continues to emit `loop_registration` (never silently dropping coverage gaps).
  4. [x] **[V6-RISK-04 Test]** Add unit tests (TS/JS + Python) covering:
     - `ListToolsRequestSchema` returning `{ tools: [...gitTools, ...fsTools] }` imported across files + `CallToolRequestSchema` dispatching via `Record` lookup table, `new Map(...)`, `switch` with `enum`/const labels, and delegated `handleCallTool(req)` router (depth 3) — verifying full taint attribution (`CMD-INJECTION`, `FS-PATH-TRAVERSAL`) through every router style!
     - Python `match name: case ToolName.RUN:`, `HANDLERS[name](arguments)`, `HANDLERS.get(name)`, and delegated `dispatch_tool(name, arguments)` (including the `arxiv-mcp-server` pattern!).
     - Static-array `for (const t of TOOLS)` / `TOOLS.forEach(...)` and Python `for t in TOOLS:` unrolling for 3 tools vs. >128-element array and dynamic `getTools()` loop both falling back cleanly to `loop_registration`.
     - Negative controls: mutated handler map, ambiguous duplicate keys in map, cyclic delegated router, and preserved fingerprints on all existing inline registrations.
- **CLI Verification:**
  ```bash
  CGO_ENABLED=1 go test -race -count=1 ./internal/extract/... ./internal/rules/... ./internal/audit/... && golangci-lint run ./...
  ```

---

### Slice 5: Auto-Escalating `--interfile` in `telltale-sweep` with Snapshot Reuse & Timeout Fallback

- **Depends on:** Slice 1 (shares `cmd/telltale-sweep/report.go`)
- **Parallelizable with:** Slice 2, Slice 3, Slice 4
- **Target files (7 Modify):**
  - `[MODIFY]` `internal/audit/static.go`
  - `[MODIFY]` `internal/audit/static_test.go`
  - `[MODIFY]` `cmd/telltale-sweep/config.go`
  - `[MODIFY]` `cmd/telltale-sweep/main.go`
  - `[MODIFY]` `cmd/telltale-sweep/runner.go`
  - `[MODIFY]` `cmd/telltale-sweep/report.go`
  - `[MODIFY]` `cmd/telltale-sweep/sweep_test.go`
- **Tasks:**
  1. [x] **Split snapshot creation from snapshot analysis in `internal/audit/static.go`:**
     - Add `(p Pipeline) ScanSnapshot(ctx context.Context, snap *ingest.Snapshot, repoName string, cfg config.Config) (Result, error)` so `Scan(...)` calls `CreateSnapshotWithOptions` → `ScanSnapshot(...)` and callers with an already-created `*ingest.Snapshot` can run a second analyzer pass on the **exact same immutable snapshot** with zero re-ingest and zero TOCTOU.
  2. [x] **Implement backward-compatible tri-state `--interfile` flag in `cmd/telltale-sweep/config.go`:**
     - Define `interfileMode` enum: `interfileAuto` (`"auto"`, default), `interfileOn` (`"on"`), `interfileOff` (`"off"`).
     - Implement `flag.Value` + `IsBoolFlag() bool { return true }` so:
       - Omitted → `auto`
       - `--interfile` or `--interfile=true` or `--interfile=on` → `on`
       - `--interfile=false` or `--interfile=off` → `off`
       - `--interfile=auto` → `auto`
       - Any other value → clean CLI flag error (exit `2`).
     - Update `--help` usage text for `telltale-sweep` to document `--interfile=auto|on|off` (default `auto`).
     - Confirm `cmd/telltale` (`internal/config/config.go`) stays completely unchanged.
  3. [x] **Preflight & two-pass auto-escalation in `cmd/telltale-sweep/main.go` and `runner.go`:**
     - Construct pipelines at startup:
       - `interfileOff`: single intrafile pipeline (`Interfile: false`).
       - `interfileOn`: single interfile pipeline (`Interfile: true`, preflight fail-closed exit `2`).
       - `interfileAuto`: preflight **both** intrafile (`Interfile: false`) and interfile (`Interfile: true`, fail-closed exit `2` if Opengrep rejects `--enable-interfile`) once at sweep startup (reusing a single Opengrep version check cleanly or invoking both preflights; preserve test injection hook for custom `audit.Analyzer` in `sweep_test.go`).
     - In `scanRepo` under `interfileAuto`:
       1. Ingest snapshot once under `repoCtx` (`--per-repo-timeout`). Always close snapshot via `defer`.
       2. Run Pass 1 via `intraPipeline.ScanSnapshot(repoCtx, snap, name, cfg1)`. If Pass 1 fails/times out, record normal `row.Error` (same as today).
       3. Check escalation trigger: `len(pass1.Report.Coverage.AnalysisLimits.CrossFileHelperCalls) > 0`.
       4. If triggered and `repoCtx.Err() == nil`: run Pass 2 via `interPipeline.ScanSnapshot(repoCtx, snap, name, cfg2)` using the **same snapshot** and remaining `repoCtx` budget (recovering panics locally inside Pass 2 too).
          - If Pass 2 succeeds and `repoCtx.Err() == nil`: use `pass2.Report` (`InterfileEnabled = true`).
          - If Pass 2 times out (`errors.Is(repoCtx.Err(), context.DeadlineExceeded)` or `errors.Is(err, context.DeadlineExceeded)`): retain `pass1.Report` cleanly and set `row.InterfileFallback = "timeout"` (never overwriting `row.Error`, never forcing sweep exit `2`!). Note: distinguish parent-context cancellation (`SIGINT`/`SIGTERM` on `ctx`) from per-repo timeout (`repoCtx`) so `SIGINT` still cancels cleanly with exit `2`!
          - If Pass 2 returns any other non-cancellation error: retain `pass1.Report` cleanly and set `row.InterfileFallback = "error"`.
  4. [x] **Expose escalation telemetry in `cmd/telltale-sweep/report.go`:**
     - Add `InterfileEnabled bool` (`json:"interfile_enabled"`) and `InterfileFallback string` (`json:"interfile_fallback,omitempty"`) to `repoSummary`.
     - Add an `Interfile` column (`yes` / `no` / `fallback:timeout` / `fallback:error`) in the terminal triage table so researchers immediately see which repos escalated and whether any fell back.
     - Ensure per-repo `--out-dir` JSON report writes whichever report won (Pass 2 on successful escalation, Pass 1 otherwise) with matching `tool.interfile_enabled`.
  5. [x] **[V6-RISK-05 Test]** Add unit tests covering:
     - Flag parsing: omitted → `auto`, `--interfile` → `on`, `--interfile=true`/`on` → `on`, `--interfile=false`/`off` → `off`, `--interfile=auto` → `auto`, `--interfile=bogus` → exit `2`.
     - Repo with `HelperCalls == 0` runs intrafile only (Pass 2 analyzer never invoked, `interfile_enabled: false`).
     - Repo with `HelperCalls > 0` escalates to Pass 2 on the **same snapshot path/inode** (verified by mock analyzer inspecting `snap.Dir()`), replacing Pass-1 findings with Pass-2 results (`interfile_enabled: true`, `--out-dir` report has `tool.interfile_enabled: true`).
     - Pass-2 per-repo timeout falls back cleanly to Pass-1 report (`interfile_enabled: false`, `interfile_fallback: "timeout"`, `error: ""`, sweep exit `0`/`1`, NOT `2`), while parent `ctx` cancellation (`SIGINT`) still aborts with exit `2`.
     - Pass-2 error falls back cleanly to Pass-1 report (`interfile_fallback: "error"`).
     - Startup interfile preflight failure exits `2` in `auto` and `on` modes, while `off` mode succeeds without interfile preflight.
- **CLI Verification:**
  ```bash
  CGO_ENABLED=1 go test -race -count=1 ./internal/audit/... ./cmd/telltale-sweep/... && golangci-lint run ./...
  ```

---

### Slice 6: Synthetic Fixtures, Vendored Corpus Re-Baseline, Docs Sync & Final v6 Release Gate

- **Depends on:** Slices 1, 2, 3, 4, 5
- **Parallelizable with:** None
- **Target files (Modify / Create):**
  - `[CREATE]` Synthetic positive & negative fixtures under `testdata/fixtures/` for:
    - Partial zero-surface repo with custom wrapper + high-confidence taint sinks (`unattributed_leads`) vs. complete non-MCP repo control
    - TS/JS imported Zod schema + `zodToJsonSchema` + opaque-schema handler AST fallback
    - TS/JS & Python server-passing indirection (exported singleton, cross-file factory, untyped helper, options object, constructor injection)
    - TS/JS & Python `ListTools`/`CallTool` static routers (`Record`/`Map`/`dict`, `enum`/const labels, delegated router, static-array `for..of`/`.forEach`/`for t in TOOLS:` unrolling) + dynamic-loop negative control
  - `[MODIFY]` `testdata/fixtures/README.md`
  - `[MODIFY]` `cmd/telltale/v3_static_e2e_test.go` (or dedicated `cmd/telltale/v6_static_e2e_test.go`)
  - `[MODIFY]` `testdata/corpus/expectations.json`
  - `[MODIFY]` `testdata/corpus/MANIFEST.md`
  - `[MODIFY]` `AGENTS.md`
  - `[MODIFY]` `docs/SPEC.md`
  - `[MODIFY]` `docs/ARCHITECTURE.md`
  - `[MODIFY]` `docs/architecture/static-pipeline.md`
  - `[MODIFY]` `docs/architecture/cross-file-discovery.md`
  - `[MODIFY]` `docs/architecture/contracts-and-reporting.md`
  - `[MODIFY]` `docs/architecture/dynamic-verify.md`
  - `[MODIFY]` `docs/architecture/test-matrix.md`
- **Tasks:**
  1. [x] **Add positive & negative synthetic fixtures and end-to-end static tests:**
     - Exercise every new v6 feature through the real Opengrep + Tree-sitter + rules + reporters pipeline (`TestStaticE2E` / `v6_static_e2e_test.go`), confirming deterministic JSON, SARIF schema compliance, HTML XSS neutralization, and zero false positives on benign controls.
  2. [x] **Re-baseline the 14 vendored OSS corpus repositories (`TestHeldOutCorpus`):**
     - Run `bash scripts/check-acceptance.sh ./cmd/telltale TestHeldOutCorpus` and inspect every diff across all 14 pinned repos (notably checking whether `arxiv-mcp-server`'s 19 `unresolved_dispatch` links resolve via Slice 4's Python router support, and whether any new findings surface — source-reviewing every finding to confirm zero `proven` false positives).
     - Update `testdata/corpus/expectations.json` and document the v6 re-baseline in `testdata/corpus/MANIFEST.md`.
  3. [x] **Sync authoritative documentation:**
     - Promote *(v6 planned)* tags across `AGENTS.md`, `docs/SPEC.md`, `docs/ARCHITECTURE.md`, `docs/architecture/static-pipeline.md`, `docs/architecture/cross-file-discovery.md`, `docs/architecture/contracts-and-reporting.md`, `docs/architecture/dynamic-verify.md`, and `docs/architecture/test-matrix.md` to implemented status, reconcile any contract details adjusted during Slices 1–5, and record exact v6 release-gate evidence in `docs/architecture/test-matrix.md`.
  4. [x] **Build both binaries and run the complete v6 release gate:**
     - [x] `CGO_ENABLED=1 go build -o bin/telltale ./cmd/telltale && CGO_ENABLED=1 go build -o bin/telltale-sweep ./cmd/telltale-sweep`
     - [x] `go test -race -count=1 ./...`
     - [x] `golangci-lint fmt ./... && golangci-lint run ./...`
     - [x] `opengrep validate ./internal/opengrep/rules && opengrep test ./internal/opengrep/rules`
     - [x] `bash scripts/check-acceptance.sh ./internal/opengrep TestOpengrepIntegration`
     - [x] `bash scripts/check-acceptance.sh ./internal/report TestSARIFSchema`
     - [x] `bash scripts/check-acceptance.sh ./cmd/telltale TestStaticE2E`
     - [x] `bash scripts/check-acceptance.sh ./cmd/telltale TestHeldOutCorpus`
     - [x] `go test -tags=integration -race -count=1 ./internal/sandbox/... ./internal/verify/... ./cmd/telltale/...`

---

## Manual Verification (Post-Gate)

Once Slice 6 passes the automated release gate, run manual verification against the external real-world OSS sweep repositories:

- [ ] **Partial-repo `unattributed_leads`:** Run `telltale-sweep` on `git-mcp-server` and `sqlite-graph-memory`: confirm `Tools=0` partial repos surface unattributed high-confidence taint leads (excluding `scripts/`) in JSON, terminal, HTML, and the sweep `Leads` column without triggering policy exit `1`.
- [ ] **Official-SDK indirection & schema fallback:** Run `telltale audit` on `lighthouse-mcp-server`, `simplelogin-mcp`, `mcp-workspace`, and `mcp-local-rag`: confirm tools, imported schemas / AST fallback parameters, server-passed helper registrations, `const` tool names, and `ListTools`/`CallTool` routers are extracted with dramatic coverage uplift and accurate taint attribution.
- [ ] **Auto-escalating `--interfile`:** Run `telltale-sweep` (default `--interfile=auto`) on a mixed directory including `adityaarsharma/sitewalk` and simple single-file repos: confirm repos with `HelperCalls == 0` stay fast intrafile, repos with `HelperCalls > 0` automatically escalate (`interfile_enabled: true`) reusing their snapshot, and `sitewalk` benefits from interfile precision without spurious failures.
