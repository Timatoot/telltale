# `telltale` v5 — CLI Polish, Coverage Hygiene, Redaction & Precision Plan

## Goal Description

Follow up on the completed v4 release ([docs/PLAN_V4.md](PLAN_V4.md)) with a short, focused **v5** stabilization release addressing six concrete bugs and noise issues uncovered during real-world repository and dynamic-verification testing:

1. **CLI `--help` exits with an error:** `telltale audit --help` (`internal/config/config.go:119`) wraps `flag.ErrHelp` as `parse audit flags: flag: help requested` (exit `2`) instead of printing usage and exiting `0`. Top-level `telltale --help` and `telltale-sweep --help` exhibit the same defect.
2. **Redactor over-matching on sandbox fixture mutation paths:** In `internal/report/sanitize.go`, the heuristic `token` regex (`[A-Za-z0-9_+/=-]{24,}`) matches `/restricted-mut/<32-hex>` (and `/restricted/<32-hex>`) as a single 48-char token whose Shannon entropy hovers around `4.25`. Depending on the random hex draw, observed oracle evidence intermittently renders `payload=..[REDACTED]` instead of `payload=../restricted-mut/<hex>`.
3. **Non-production files pollute coverage and produce test-only parse errors:** `tests/`, `test/`, `__tests__/`, test files (`*.test.*`, `*.spec.*`, `test_*.py`, `*_test.py`), and `scripts/` are currently scanned on equal footing with production code—causing false `coverage_complete: false` flags (`git-mcp-server`, `sqlite-graph-memory`) and Vitest syntax parse errors (`google-calendar-mcp` `src/tests/unit/**/*.test.ts` failing `tree-sitter-typescript` on `await importOriginal<typeof import(...)>()`).
4. **Unbounded duplicate zero-surface indicators:** `cyanheads__git-mcp-server` emitted 114 separate `unsupported_mcp_framework` diagnostics (one per file importing `@cyanheads/mcp-ts-core`) because `promoteZeroSurfaceCoverage` only deduplicates by `(Path, Reason)`. The same fan-out occurs for `mcp_sdk_no_tools_extracted`.
5. **Scalar non-string parameters seeding taint false positives:** In `adityaarsharma__sitewalk`, `crawl_id: int` generated 6 High `FS-PATH-TRAVERSAL-WRITE` findings even though FastMCP/Pydantic rejects path strings before handler execution. Filtering scalar non-string parameter types (`int`/`float`/`bool`, `number`/`integer`/`boolean`, including `Optional`/nullable wrappers) from `FS-*`, `CMD-*`, and `SQL-*` taint findings removes this noise class.
6. **Python `list_tools()` imported `types.Tool` variables & `dynamic_listing` placeholder inflation:** Verified in `testdata/corpus/arxiv-mcp-server/src/arxiv_mcp_server/server.py:85-108` and `internal/extract/python/patterns.go:380-387`—`list_tools()` returns 19 imported `types.Tool` variables (`search_tool`, `download_tool`, ... re-exported via `tools/__init__.py`). `listReturn` does not resolve variable/imported `types.Tool(...)` descriptors and emits **both** an anonymous `?1..19` placeholder tool (`Tools=19`) and a `dynamic_listing` gap (`Unresolved=19`).

The plan is organized into **4 independent vertical slices + final corpus/docs/release gate**. All changes preserve Schema `1.2` compatibility, existing v1–v4 fingerprints on unaffected findings, zero new third-party dependencies, and all fail-closed sandbox invariants.

---

## Confirmed Decisions

> [!NOTE]
> 1. **Non-Production File Filtering (Slice 2):** Exclude test directories (`tests`, `test`, `__tests__` at any depth) and test files (`*.test.*`, `*.spec.*`, `test_*.py`, `*_test.py`) at snapshot ingest time by default with no new CLI flag. Keep ingesting `scripts/` (so repositories whose MCP server entrypoint lives under `scripts/` still scan), and exclude `scripts/` paths only from registration/coverage diagnostics (`UnresolvedRegistrations` and `MCPIndicators`).
> 2. **Zero-Surface Indicator Deduplication (Slice 2):** Deduplicate `unsupported_mcp_framework` to **1 representative entry per distinct framework package** (earliest sorted `(Path, Line)`), and deduplicate `mcp_sdk_no_tools_extracted` to **1 representative entry per repository** (earliest sorted `(Path, Line)`). Keep Canonical JSON `1.2` `UnresolvedRegistration` (`{path, line, reason}`) unchanged.
> 3. **Scalar Non-String Taint Filtering (Slice 3):** Filter scalar non-string types (`int`, `float`, `bool`, `number`, `integer`, `boolean`, `bigint`, plus `Optional`/nullable/scalar-only unions) from `FS-*` (`FS-PATH-TRAVERSAL`, `FS-PATH-TRAVERSAL-WRITE`, `FS-PATH-TRAVERSAL-DELETE`), `CMD-*` (`CMD-INJECTION`, `CMD-CODE-EVAL`), and `SQL-*` (`SQL-INJECTION`) taint findings and verification hypotheses. Keep `SSRF-UNRESTRICTED-URL` untouched (numeric ports/IDs can still influence target URLs), and fail open to taint on mixed unions (`int | str`), unknown/custom types, or missing types.
> 4. **Python `list_tools()` Variable Resolution & `dynamic_listing` (Slice 4):** Resolve local and same-repo imported `mcp.types.Tool(...)` variables (including bounded barrel re-exports up to `maxReExports = 4`) in `@server.list_tools()` and bind them to `@server.call_tool()` dispatch branches. For genuinely unresolved/dynamic listings, emit **only** the `dynamic_listing` `UnresolvedRegistration` gap—never emit `?N` placeholder tools into `Inventory`.
> 5. **Note on `shinpr__mcp-local-rag` Parse Errors:** Not vendored in `testdata/corpus/`; if its 2 parse errors are in test files (`*.test.ts` / `tests/`), Slice 2 eliminates them automatically. Re-check on `shinpr__mcp-local-rag` during post-gate manual verification.

---

## Architecture Dependency Graph

```mermaid
flowchart TD
    S1["Slice 1: CLI --help & Fixture Path Redaction"]
    S2["Slice 2: Test/Script Filtering & Indicator Dedup"]
    S3["Slice 3: Scalar Non-String Taint Filtering"]
    S4["Slice 4: Python list_tools() Tool Resolution & dynamic_listing"]
    G["Slice 5: Corpus Sync, Docs Sync & Final v5 Release Gate"]

    S1 --> G
    S2 --> G
    S3 --> G
    S4 --> G
```

---

## v5 Risk & Edge-Case Traceability Matrix

| Risk ID | Area & Risk Summary | Covered In Slice(s) |
| :--- | :--- | :--- |
| **V5-RISK-01** | **Help Exit Codes & Redactor Regression:** Accidentally returning exit `0` on invalid flags/missing subcommand; weakening heuristic base64/hex secret redaction or canary content-token scrubbing while exempting `/restricted-mut/<32-hex>` and `/restricted/<32-hex>` fixture paths. | Slice 1, Slice 5 |
| **V5-RISK-02** | **Over-Broad Non-Production Filtering or Indicator Masking:** Skipping production files named `latest.ts` / `contest.py` / `attest.py` (must match exact test naming conventions); breaking repos whose entrypoint is in `scripts/`; collapsing two distinct unsupported frameworks into one entry. | Slice 2, Slice 5 |
| **V5-RISK-03** | **Over-Broad Scalar Type Suppression:** Suppressing mixed unions (`int \| str`, `Union[int, str]`, `number \| string`), `Any`/`unknown`, or `SSRF-UNRESTRICTED-URL` findings; missing `Optional[int]`/`int \| None`/`Annotated[int, ...]`/`z.coerce.number()`/`z.number().optional()` or typed Python resource parameters. | Slice 3, Slice 5 |
| **V5-RISK-04** | **Cross-File `types.Tool` Cycles, Memory Fan-Out, or Dispatch Loss:** Unbounded re-export cycles or memory expansion when resolving imported `types.Tool(...)` descriptors; losing `@server.call_tool()` dispatch-branch binding or sink propagation for resolved imported tools; retaining Tree-sitter AST nodes past `parse()`. | Slice 4, Slice 5 |

---

## Proposed Changes (Vertical Slices)

### Slice 1: CLI `--help` Usage & Sandbox Fixture Path Redaction Fix

- **Depends on:** v4 committed baseline
- **Parallelizable with:** Slice 2, Slice 3, Slice 4
- **Target files (10 Modify):**
  - `[MODIFY]` `internal/config/config.go`
  - `[MODIFY]` `internal/config/config_test.go`
  - `[MODIFY]` `cmd/telltale/main.go`
  - `[MODIFY]` `cmd/telltale/main_test.go`
  - `[MODIFY]` `cmd/telltale-sweep/config.go`
  - `[MODIFY]` `cmd/telltale-sweep/main.go`
  - `[MODIFY]` `cmd/telltale-sweep/sweep_test.go`
  - `[MODIFY]` `internal/report/sanitize.go`
  - `[MODIFY]` `internal/report/sanitize_test.go`
  - `[MODIFY]` `internal/report/json_test.go`
- **Tasks:**
  1. [x] **Fix `--help` / `-h` handling across `telltale` and `telltale-sweep`:**
     - Add `HelpText string` (or `HelpOnly bool` + `HelpText string`) to `config.Config` and `sweepConfig`.
     - Recognize top-level `telltale --help`, `telltale -h`, `telltale -help`, and `telltale help` (`help audit` optional or top-level usage) returning clean usage text and exiting `0` to `stdout`.
     - In `config.Parse` (`audit` subcommand) and `cmd/telltale-sweep/config.go`: capture `fs.PrintDefaults()` into a `strings.Builder` with a usage header when `errors.Is(err, flag.ErrHelp)` and return it cleanly so `cmd/telltale/main.go` and `cmd/telltale-sweep/main.go` write usage to `stdout` and exit `0`.
     - Preserve exit `2` (error written to `stderr`) for missing subcommand (`telltale` with no args), unknown subcommands, unknown flags, and invalid flag combinations.
  2. [x] **Fix heuristic redactor over-matching on sandbox fixture paths (`internal/report/sanitize.go`):**
     - In `redactToken` (or `token.ReplaceAllStringFunc`), exempt exact telltale non-secret fixture path tokens matching `^/(?:workspace/\.\./)?restricted(?:-mut)?/[0-9a-f]{32}$` (and bare `restricted(?:-mut)?/[0-9a-f]{32}$` after `../` prefixes, noting `token` matches starting at `/` or `r` because `.` is excluded from `token`).
     - Keep `scrub.Replace(text)` (exact canary 64-hex content token, variants, base64 encodings, and `--target-env` secrets) running **before** heuristic redaction, and keep `guardedOutput` unchanged so zero secrets or canary content tokens can ever leak.
     - Keep general high-entropy token, base64 (including `/`), and 32+-char hex secret redaction untouched for all non-fixture strings.
  3. [x] **[V5-RISK-01 Test]** Add unit tests covering:
     - `telltale --help`, `telltale -h`, `telltale audit --help`, `telltale audit -h`, `telltale-sweep --help`, `telltale-sweep -h` -> usage on `stdout`, empty `stderr`, exit `0`.
     - Invalid flags (`telltale audit --bogus`, `telltale-sweep --bogus`) and bare `telltale` -> exit `2` on `stderr`.
     - Sanitizer tests across high-entropy 32-hex fixture IDs (`../restricted-mut/<hex>`, `/restricted-mut/<hex>`, `/workspace/../restricted-mut/<hex>`, `../restricted/<hex>`, `../../../../restricted-mut/<hex>`) confirming zero false `[REDACTED]`, alongside negative controls proving a 64-hex canary content token, arbitrary 32-hex secret, and base64 token with `/` are still redacted to `[REDACTED]`.
- **CLI Verification:**
  ```bash
  CGO_ENABLED=1 go test -race -count=1 ./internal/config/... ./internal/report/... ./cmd/telltale/... ./cmd/telltale-sweep/... && golangci-lint run ./...
  ```

---

### Slice 2: Non-Production File Filtering & Zero-Surface Indicator Deduplication

- **Depends on:** v4 committed baseline
- **Parallelizable with:** Slice 1, Slice 3, Slice 4
- **Target files (11 Modify):**
  - `[MODIFY]` `internal/ingest/snapshot.go`
  - `[MODIFY]` `internal/ingest/snapshot_test.go`
  - `[MODIFY]` `internal/extract/facts/result.go`
  - `[MODIFY]` `internal/extract/typescript/extractor.go`
  - `[MODIFY]` `internal/extract/typescript/imports.go`
  - `[MODIFY]` `internal/extract/typescript/extractor_test.go`
  - `[MODIFY]` `internal/extract/python/extractor.go`
  - `[MODIFY]` `internal/extract/python/extractor_test.go`
  - `[MODIFY]` `internal/extract/python/imports.go`
  - `[MODIFY]` `internal/audit/static.go`
  - `[MODIFY]` `internal/audit/static_test.go`
- **Tasks:**
  1. [x] **Exclude test directories and test source files at snapshot ingest (`internal/ingest/snapshot.go`):**
     - In `walker.walk`, skip directories named `tests`, `test`, or `__tests__` at any depth (alongside `node_modules`, `.venv`, `venv`, `__pycache__`, `.tox`, `.pytest_cache`).
     - In `walker.openOrCopy` (for regular source files matching `LanguageForPath`), skip test files matching exact conventions:
       - Python: `test_*.py` or `*_test.py` (basename only, case-sensitive).
       - TypeScript/JavaScript: `*.test.<ext>` or `*.spec.<ext>` where `<ext>` is a supported JS/TS source extension (`.ts`, `.tsx`, `.mts`, `.cts`, `.js`, `.jsx`, `.mjs`, `.cjs`).
     - Do **not** emit `FilesSkipped` entries for excluded test dirs/files (matching `node_modules`/`.venv` exclusion behavior, so `coverage_complete` stays `true`).
     - Do **not** skip `scripts/` during ingest.
  2. [x] **Exclude `scripts/` paths from registration/coverage diagnostics only (`internal/audit/static.go`):**
     - Add helper `isScriptsPath(p string) bool` matching repo-relative POSIX paths where any directory segment equals `"scripts"` (e.g., `scripts/lint-mcp.ts`, `packages/foo/scripts/check.py`).
     - Before `promoteZeroSurfaceCoverage`, filter `isScriptsPath` entries out of `result.UnresolvedRegistrations` and `result.MCPIndicators`. Extracted `Tools`, `Resources`, `Transports`, and `Findings` from `scripts/` remain intact so repositories whose server entrypoint lives under `scripts/` still audit normally.
  3. [x] **Deduplicate zero-surface `MCPIndicators` (`internal/extract/facts/result.go`, `typescript/imports.go`, `python/imports.go`, `audit/static.go`):**
     - Represent `facts.Result.MCPIndicators` using an internal struct `facts.MCPIndicator{Registration model.UnresolvedRegistration, Key string}` (zero Canonical JSON `1.2` schema change).
     - In `internal/extract/typescript/imports.go`: record the normalized external package name (e.g. `@cyanheads/mcp-ts-core`, `mcp-framework`) as `Key` for `unsupported_mcp_framework` (tracking earliest line per distinct wrapper package per file).
     - In `internal/audit/static.go` (`promoteZeroSurfaceCoverage`):
       - Deterministically sort indicators by `(Reason, Key, Path, Line)`.
       - Deduplicate `unsupported_mcp_framework` by `Key` (1 entry per distinct framework package, earliest sorted `Path`, `Line`).
       - Deduplicate `mcp_sdk_no_tools_extracted` to 1 representative entry per repository (earliest sorted `Path`, `Line`).
       - Keep `manual_jsonrpc_mcp_dispatch` deduplicated by `(Path, Reason)`.
       - Re-sort final `result.UnresolvedRegistrations` deterministically by `(Path, Line, Reason)`.
  4. [x] **[V5-RISK-02 Test]** Add unit tests covering:
     - `snapshot_test.go`: excludes `tests/`, `test/`, `__tests__/`, `src/tests/`, `src/__tests__/`, `foo.test.ts`, `bar.spec.js`, `test_server.py`, `server_test.py`; preserves `latest.ts`, `contest.py`, `attest.py`, `scripts/server.py`, and `scripts/lint-mcp.ts`.
     - `audit/static_test.go`: `scripts/lint-mcp.ts` unresolved registrations and indicators are filtered out while real tools in `scripts/mcp_server.py` still produce inventory and findings; 50 files importing `@cyanheads/mcp-ts-core` collapse to 1 `unsupported_mcp_framework` entry; importing both `@cyanheads/mcp-ts-core` and `mcp-framework` produces 2 entries (1 each); 10 files importing `mcp.types` with 0 tools collapse to 1 `mcp_sdk_no_tools_extracted` entry.
- **CLI Verification:**
  ```bash
  CGO_ENABLED=1 go test -race -count=1 ./internal/ingest/... ./internal/extract/... ./internal/audit/... && golangci-lint run ./...
  ```

---

### Slice 3: Scalar Non-String Parameter Taint Filtering (`FS-*`, `CMD-*`, `SQL-*`)

- **Depends on:** v4 committed baseline
- **Parallelizable with:** Slice 1, Slice 2, Slice 4
- **Target files (9 Modify, 1 Create):**
  - `[CREATE]` `internal/rules/scalar.go`
  - `[MODIFY]` `internal/rules/engine.go`
  - `[MODIFY]` `internal/rules/v3_rules_test.go`
  - `[MODIFY]` `internal/model/report.go`
  - `[MODIFY]` `internal/extract/python/patterns.go`
  - `[MODIFY]` `internal/extract/python/resources.go`
  - `[MODIFY]` `internal/extract/python/resources_test.go`
  - `[MODIFY]` `internal/extract/typescript/extractor.go`
  - `[MODIFY]` `internal/extract/typescript/schema.go`
  - `[MODIFY]` `internal/extract/typescript/extractor_test.go`
- **Tasks:**
  1. [x] **Implement strict fail-safe scalar type classifier (`internal/rules/scalar.go`):**
     - Implement `isScalarNonStringType(declaredType string) bool` with bounded recursion depth (≤ 8):
       - Base scalar types: Python `int`, `float`, `bool` (plus `builtins.`-prefixed forms); TS/JS/Zod/JSON-Schema `number`, `integer`, `boolean`, `bigint`.
       - Bounded nullable/wrapper forms: `Optional[T]`, `typing.Optional[T]`, `typing_extensions.Optional[T]`, `Union[T1, T2, ...]`, `typing.Union[...]`, `typing_extensions.Union[...]`, and `|`-separated unions (`int | None`, `number | undefined`, `int | float | None`) return `true` **only** if at least one member is a base scalar type and **every** member is either a base scalar type or a null/none marker (`None`, `NoneType`, `null`, `undefined`).
       - Return `false` on empty string, `str`, `string`, `Any`, `unknown`, `object`, mixed unions (`int | str`, `Union[int, str]`, `number | string`), `Literal[...]`, container types (`list[int]`, `dict[str, int]`), or any unrecognized/custom type.
  2. [x] **Ensure complete parameter type metadata for tools and resources:**
     - In `internal/extract/typescript/schema.go`: recognize `z.coerce.number()`, `z.coerce.boolean()`, `z.coerce.bigint()` (in addition to `z.number()`, `z.boolean()`, `z.bigint()`, and their `.optional()`/`.nullable()`/`.int()`/`.default()` chains) so `DeclaredType` is populated as `"number"` / `"boolean"` / `"bigint"`.
     - In `internal/model/report.go`: add non-serialized `ParameterTypes map[string]string` (`json:"-"`) to `ResourceFact` (preserving Schema `1.2` JSON byte-for-byte).
     - In `internal/extract/python/resources.go`: populate `ResourceFact.ParameterTypes` from typed resource handler parameters (e.g., `@mcp.resource("crawl://{crawl_id}") def read_crawl(crawl_id: int)`).
  3. [x] **Filter scalar non-string parameters in `internal/rules/engine.go` (`evalTaint`):**
     - Pass the surface's parameter type lookup into `evalSinks` / `evalTaint` (from `tool.Parameters` for tools and `res.ParameterTypes` for resources).
     - When `ruleID` is one of `FS-PATH-TRAVERSAL`, `FS-PATH-TRAVERSAL-WRITE`, `FS-PATH-TRAVERSAL-DELETE`, `CMD-INJECTION`, `CMD-CODE-EVAL`, or `SQL-INJECTION`, and `isScalarNonStringType(paramType(m.TaintedParameter))` is `true`: skip emitting the finding and verification hypothesis (keep `inferred_sinks` and `CONTRACT-*` evaluation unchanged).
     - Do **not** suppress `SSRF-UNRESTRICTED-URL` on scalar parameters.
  4. [x] **[V5-RISK-03 Test]** Add unit tests covering:
     - Python `int`, `float`, `bool`, `Optional[int]`, `int | None`, `Annotated[int, Field(...)]`, and JSON-Schema `"integer"`/`"number"`/`"boolean"` suppressing `FS-*`, `CMD-*`, `SQL-*` findings while still emitting `SSRF-UNRESTRICTED-URL`.
     - TypeScript Zod `z.number()`, `z.number().int().optional()`, `z.boolean()`, `z.coerce.number()`, `z.bigint()`, and JSON Schema `"integer"` suppressing `FS-*`, `CMD-*`, `SQL-*`.
     - Python typed resource parameter `crawl_id: int` suppressing `FS-PATH-TRAVERSAL` while `path: str` or untyped `path` still fires.
     - Negative controls: `str`, untyped, `Any`, `int | str`, `Union[int, str]`, `number | string`, and custom type alias `CrawlID` all continue to emit findings.
- **CLI Verification:**
  ```bash
  CGO_ENABLED=1 go test -race -count=1 ./internal/extract/... ./internal/rules/... && golangci-lint run ./...
  ```

---

### Slice 4: Python `list_tools()` Imported `types.Tool` Resolution & No `?N` Placeholders for `dynamic_listing`

- **Depends on:** v4 committed baseline
- **Parallelizable with:** Slice 1, Slice 2, Slice 3
- **Target files (5 Modify):**
  - `[MODIFY]` `internal/extract/python/extractor.go`
  - `[MODIFY]` `internal/extract/python/imports.go`
  - `[MODIFY]` `internal/extract/python/patterns.go`
  - `[MODIFY]` `internal/extract/python/patterns_test.go`
  - `[MODIFY]` `internal/extract/python/extractor_test.go`
- **Tasks:**
  1. [x] **Extract and export pure-Go `toolDescriptor` summaries for `mcp.types.Tool(...)` assignments (`extractor.go`, `imports.go`, `patterns.go`):**
     - Define a pure-Go `toolDescriptor` struct (no Tree-sitter nodes) capturing: `name *string`, `declaredDescription *string`, `descriptionResolved bool`, `annotations model.ToolAnnotations`, `declaredTitle *string`, `titleOpaque bool`, `annotationTitleOpaque bool`, `parameters []model.Parameter`, `parametersIncomplete bool`, `gaps []string`, `nameReason string`, `schemaGap bool`, `location *model.Location`, and `metadataBytes int`.
     - Factor `parseToolCall(entry, env)` out of `listReturn` so inline `types.Tool(...)` calls and variable assignments `search_tool = types.Tool(...)` share identical metadata, annotation, and `inputSchema` extraction logic.
     - Track `binding.tool *toolDescriptor` on single-assignment local and module-level bindings (respecting `f.unstable` invalidation and `f.allowExpansion` memory budgets).
     - Add `tool *toolDescriptor` to `export` in `imports.go`, populate it in `summarizeExports`, and add `resolveToolDescriptor(modules, ref)` following `maxReExports = 4` barrel re-exports (e.g., `server.py` → `tools/__init__.py` → `tools/search.py`) with cycle detection.
  2. [x] **Resolve local & imported `types.Tool` variables in `listReturn` and link dispatch branches (`patterns.go`, `imports.go`):**
     - In `listReturn`, when a list/tuple element is an identifier (or simple imported module attribute):
       - Local `toolDescriptor`: materialize the named `registration` immediately and register it in `f.listings` for `@server.call_tool()` dispatch binding.
       - Imported `symbol`: record a deferred `listedImport{ref, location, serverIndex, loop}` on `moduleSummary` to resolve in `moduleSummary.link(...)`.
     - In `finishHandlers`, persist each `lowServer`'s dispatch table into a pure-Go `dispatchSummary` (`dispatchers int`, `branches map[string]dispatchBranch` holding `location *model.Location` and `body bodySummary`) on `moduleSummary`.
     - In `moduleSummary.link(...)`, resolve each `listedImport` via `resolveToolDescriptor(modules, ref)`:
       - On resolution: charge `allowExpansion(desc.metadataBytes)`, materialize the named `registration` (handling `loop_registration` / `computed_name` / `unresolved_input_schema` gaps identically to inline `types.Tool(...)`), bind to the matching `dispatchSummary` branch (or record `unresolved_dispatch`), and run normal call-chain propagation and sink joining.
       - On failure (unresolved symbol, cycle, depth > 4, non-Tool binding): emit **only** `UnresolvedRegistration{Path: f.path, Line: item.line, Reason: "dynamic_listing"}`—do **not** append a `?N` placeholder tool.
  3. [x] **Stop emitting `?N` placeholder tools for remaining `dynamic_listing` gaps (`patterns.go`):**
     - When `listReturn` encounters a non-list/non-tuple return expression (`return build_listing()`) or an unresolvable list element, call `f.registrationGap(site, "dynamic_listing")` only—do **not** append an anonymous `f.newTool(nil, ..., "dynamic_listing")` entry to `f.tools`.
  4. [x] **[V5-RISK-04 Test]** Update and expand unit tests in `patterns_test.go` and `extractor_test.go`:
     - Update `TestOpaqueListingsAndIndependentServers` (and any other `dynamic_listing` assertion) to expect `dynamic_listing` in `UnresolvedRegistrations` with zero `?N` placeholder tools.
     - Add tests for: same-file `tool_var = T(name="foo", ...)` returned in `@srv.list_tools()`; cross-file + `__init__.py` barrel re-exported `T(...)` bound to `@srv.call_tool()` dispatch with cross-file sink propagation; reassigned variable invalidated to `dynamic_listing` (0 placeholders); re-export cycle / depth > 4 bounded to `dynamic_listing` (0 placeholders); truly dynamic `return build_listing()` (0 placeholders, 1 `dynamic_listing`).
- **CLI Verification:**
  ```bash
  CGO_ENABLED=1 go test -race -count=1 ./internal/extract/python/... ./internal/audit/... && golangci-lint run ./...
  ```

---

### Slice 5: Corpus Sync, Docs Sync & Final v5 Release Gate

- **Depends on:** Slices 1, 2, 3, 4
- **Parallelizable with:** None
- **Target files (8 Modify):**
  - `[MODIFY]` `AGENTS.md`
  - `[MODIFY]` `testdata/corpus/expectations.json`
  - `[MODIFY]` `testdata/corpus/MANIFEST.md`
  - `[MODIFY]` `docs/SPEC.md`
  - `[MODIFY]` `docs/ARCHITECTURE.md`
  - `[MODIFY]` `docs/architecture/static-pipeline.md`
  - `[MODIFY]` `docs/architecture/contracts-and-reporting.md`
  - `[MODIFY]` `docs/architecture/test-matrix.md`
- **Tasks:**
  1. [x] **Update vendored corpus expectations (`testdata/corpus/expectations.json`, `testdata/corpus/MANIFEST.md`):**
     - Run `bash scripts/check-acceptance.sh ./cmd/telltale TestHeldOutCorpus` and update expectations for the intentional v5 improvements:
       - Reduced `files_scanned` on repos containing `tests/`/`test/`/`__tests__/` directories.
       - `google-calendar-mcp`: `parse_errors` drops from 3 (`src/tests/unit/**/*.test.ts`) to `0`.
       - `arxiv-mcp-server`: extracts named tools from `tools/*.py` re-exported via `tools/__init__.py` instead of 19 `?1..19` placeholders + 19 `dynamic_listing` gaps; review and record any newly discovered findings or dispatch links in `expectations.json`.
     - All 14 pins pass. arXiv retains 19 unresolved dispatch links and three schema gaps, with zero new findings. [Corpus re-baseline](../testdata/corpus/MANIFEST.md#v5--slice-5-re-baseline)
  2. [x] **Finalize documentation (`AGENTS.md`, `docs/SPEC.md`, `docs/ARCHITECTURE.md`, `docs/architecture/*.md`):**
     - Promote *(v5 planned)* tags across `AGENTS.md`, `docs/SPEC.md`, `docs/ARCHITECTURE.md`, `docs/architecture/static-pipeline.md`, and `docs/architecture/contracts-and-reporting.md` to implemented status and reconcile any contract details adjusted during Slices 1–4.
     - Fill in exact implemented test names and v5 release-gate evidence in `docs/architecture/test-matrix.md`.
  3. [x] **Build both binaries and verify `--help` & `--version`:**
     - `CGO_ENABLED=1 go build -o bin/telltale ./cmd/telltale && CGO_ENABLED=1 go build -o bin/telltale-sweep ./cmd/telltale-sweep`
     - `./bin/telltale --help && ./bin/telltale audit --help && ./bin/telltale-sweep --help` (all exit `0` with usage on `stdout`).
     - `./bin/telltale --version && ./bin/telltale-sweep --version` (both exit `0` with version on `stdout`).
  4. [ ] **Run full unit, lint, Opengrep rule, offline static acceptance, and Rootless Podman integration gates:**
     - [x] `go test -race -count=1 ./...`
     - [x] `golangci-lint fmt ./... && golangci-lint run ./...`
     - [x] `opengrep validate ./internal/opengrep/rules && opengrep test ./internal/opengrep/rules`
     - [x] `bash scripts/check-acceptance.sh ./internal/opengrep TestOpengrepIntegration`
     - [x] `bash scripts/check-acceptance.sh ./internal/report TestSARIFSchema`
     - [x] `bash scripts/check-acceptance.sh ./cmd/telltale TestStaticE2E`
     - [x] `bash scripts/check-acceptance.sh ./cmd/telltale TestHeldOutCorpus`
     - [ ] `go test -tags=integration -race -count=1 ./internal/sandbox/... ./internal/verify/... ./cmd/telltale/...`
       - Pending. The integration-tagged packages compile. Live isolation preflight requires a writable Rootless Podman runtime directory. [Release-gate evidence](architecture/test-matrix.md#v5-release-gate)

---

## Manual Verification (Post-Gate)

- [ ] Re-run `telltale-sweep` on `git-mcp-server` and `sqlite-graph-memory`: confirm `tests/` and `scripts/lint-mcp.ts` no longer pollute coverage, and `git-mcp-server` emits **1** `unsupported_mcp_framework` entry instead of 114.
- [ ] Re-run `telltale audit` (default + `--interfile`) on `adityaarsharma/sitewalk`: confirm `crawl_id: int` no longer produces the 6 High `FS-PATH-TRAVERSAL-WRITE` false positives.
- [ ] Re-run `telltale audit` on `shinpr__mcp-local-rag`: confirm whether its 2 parse errors were in test files (now excluded) or remain in production files.
- [ ] Re-run dynamic verification on `fs_mut_suite` and `resource_exec_mut_suite`: confirm oracle evidence consistently renders `payload=../restricted-mut/<hex>` without intermittent `payload=..[REDACTED]`.
