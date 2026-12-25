# `telltale` v4 — Real-World Testing Fixes & Precision Plan

## Goal Description

Follow up on the completed v3 release ([docs/PLAN_V3_STAGE2.md](PLAN_V3_STAGE2.md)) with a focused **v4** stabilization release addressing four groups of defects and UX issues discovered during real-world MCP repository testing (Batch 1 sweep across 8 OSS MCP repos + `--interfile` audit of `adityaarsharma/sitewalk`):

1. **Silent `Tools=0, Status=complete` coverage blind spots:** Five of eight real-world MCP repositories returned `tools=0, unresolved=0, coverage_complete=true`, hiding missed standard SDK patterns (`self._mcp.add_tool(...)`, `server.server.setRequestHandler.bind(...)`), transport-only detections (`jzr-tools`), hand-rolled JSON-RPC dispatch (`"tools/list"`/`"tools/call"`), and third-party wrapper frameworks (`@cyanheads/mcp-ts-core`).
2. **`--interfile` Opengrep warnings recorded as `parse_errors`:** Opengrep 2.x `--enable-interfile` emits `"level": "warn", "type": "SemgrepWarning"` entries for per-rule call-depth caps (`stopped at depth 3`) and unindexed TypeScript files (`absent from the interfile graph`). `internal/opengrep/parser.go` dropped `level` and `message`, duplicating opaque `{"path": "", "engine": "opengrep", "reason": "SemgrepWarning"}` rows in `coverage.parse_errors` and forcing `coverage_complete: false` (exit `3` under `--strict`).
3. **Static analysis false positives (21 highs on `adityaarsharma/sitewalk`):**
   - `Path.is_relative_to(REPORTS_DIR.resolve())` containment guards with non-literal/imported roots, intervening statements, or `try:`/`with` blocks.
   - Parameterized `SELECT ... WHERE id = ?` DB lookups propagating taint from lookup keys onto returned DB rows under `--interfile`.
   - Strict filename-allowlist sanitization (`re.sub(r"[^A-Za-z0-9.-]+", "-", host).strip("-.")`), mirrored in TS/JS `.replace(...)`.
4. **CLI, HTML report, and Podman cleanup polish:** Missing `--version` flag on `telltale` and `telltale-sweep`, dense inline HTML formatting for observed verification telemetry and status indicators, and defensive hardening for container cleanup races on pre-start cancellation.

The plan is organized into **4 vertical slices + final release gate**. Each slice declares explicit **Depends on**, **Parallelizable with**, **Target files**, numbered checkbox **Tasks**, and an exact **CLI Verification** command while preserving Schema `1.2` compatibility, v1/v2/v3 fingerprints, zero new third-party dependencies, and all fail-closed sandbox invariants.

---

## Confirmed Decisions

> [!NOTE]
> 1. **Extraction vs. Honest Incomplete Coverage (Slice 1):** Extract standard SDK patterns (Python `self.<attr>` server fields, typed `FastMCP`/`Server` parameters, same-file factory returns; TypeScript `McpServer.server`, `.bind(...)` method aliases, same-file factory returns) and flag hand-rolled JSON-RPC (`"tools/list"` + `"tools/call"`), third-party MCP wrapper frameworks (`@cyanheads/mcp-ts-core`, etc.), SDK-imported 0-tool repos, and `transports > 0` with 0 tools/resources as `unresolved_registrations` (`coverage_complete: false`). Empty/non-MCP repos remain `coverage_complete: true`.
> 2. **Informational `--interfile` Engine Warnings (Slice 2):** Move both Opengrep `SemgrepWarning` classes (interfile call-depth limits and targets absent from the interfile graph) out of `coverage.parse_errors` into a new optional additive field `coverage.analysis_limits.engine_warnings` (`omitempty`), strictly sanitized with zero host/snapshot paths, deduplicated, and **not** flipping `coverage_complete: false` or `--strict` exit `3`. Default non-interfile Schema `1.2` JSON stays byte-identical.
> 3. **Python + TS/JS Sanitizer Parity (Slice 3):** Fix `Path.is_relative_to(...)`, parameterized `SELECT` DB-lookup over-tainting, and strict filename allowlists in Python rules, and mirror parameterized `SELECT` lookup and filename-allowlist `.replace(...)` sanitizers in TS/JS rules. Never add the `SELECT` lookup sanitizer to `sql_taint.yaml`.
> 4. **Orphaned Container Audit Finding (Slice 4):** `localhost/telltale-hazards-*` images are built exclusively by `internal/sandbox/integration_test.go` (e.g., an interrupted `go test -tags=integration` run), not by production `telltale audit`. Auditing `runtime.go` and `cleanup_guard.go` still surfaced two defensive races (`removeSession` racing `podman start` lock release on cancellation; zero-backoff retries in `cleanup_guard`), both hardened in Slice 4.

---

## Architecture Dependency Graph

```mermaid
flowchart TD
    S1["Slice 1: Coverage Blind Spots & SDK Extraction"]
    S2["Slice 2: Opengrep --interfile Engine Warnings"]
    S3["Slice 3: Static Precision & Sanitizers (Py + TS/JS)"]
    S4["Slice 4: --version, HTML Readability & Cleanup Hardening"]
    G["Slice 5: Docs Sync & Final v4 Release Gate"]

    S1 --> G
    S2 --> S4
    S2 --> G
    S3 --> G
    S4 --> G
```

---

## v4 Risk & Edge-Case Traceability Matrix

| Risk ID | Area & Risk Summary | Covered In Slice(s) |
| :--- | :--- | :--- |
| **V4-RISK-01** | **Silent 0-Tool Blind Spots vs. False Incomplete Coverage:** Failing to flag MCP repos with `tools=0, resources=0` (`mcp-workspace`, `simplelogin-mcp`, `jzr-tools`, `sqlite-graph-memory`, `git-mcp-server`); conversely breaking empty/non-MCP repos or multi-file repos where helper modules import `mcp.types` without registering tools. | Slice 1, Slice 5 |
| **V4-RISK-02** | **Opengrep Warning Host-Path Leakage & Error Masking:** Leaking absolute snapshot/host paths from Opengrep `absent from the interfile graph` messages into Canonical JSON/HTML/SARIF; accidentally suppressing real parse errors (`SyntaxError`, `PartialParsing`, `Timeout`, `skipped_rules`) alongside `SemgrepWarning`. | Slice 2, Slice 5 |
| **V4-RISK-03** | **Path Containment & Allowlist Over-Sanitization:** Over-broadening `is_relative_to` so tainted `$ROOT` parameters, literal `"/"`, un-resolved paths, reassigned paths, or `else:` branches are falsely sanitized; over-broadening `re.sub`/`.replace` so blocklists (`r"\.\."`), dot-allowing classes without `.strip(".")`, non-global JS `.replace(...)`, or `/`-allowing classes/replacements bypass detection. | Slice 3, Slice 5 |
| **V4-RISK-04** | **DB Lookup Sanitizer Scope Leak:** Sanitizing `session_id` outside the `SELECT` call (hiding direct `open(session_id)` sinks) or sanitizing dynamic/interpolated SQL (hiding `SQL-INJECTION`). | Slice 3, Slice 5 |
| **V4-RISK-05** | **HTML XSS / Canary Leakage & Container Cleanup Race:** Introducing unescaped markup or `template.HTML` when formatting observed payload telemetry; breaking canary/target-env redaction; leaving `Created` containers behind when `ctx` cancels while `podman start` holds the container lock. | Slice 4, Slice 5 |

---

## Proposed Changes (Vertical Slices)

### Slice 1: Coverage Blind-Spot Detection & SDK Extraction Upgrades

- **Depends on:** v3 committed baseline
- **Parallelizable with:** Slice 2, Slice 3
- **Target files (12 Modify):**
  - `[MODIFY]` `internal/extract/facts/result.go`
  - `[MODIFY]` `internal/extract/python/extractor.go`
  - `[MODIFY]` `internal/extract/python/patterns.go`
  - `[MODIFY]` `internal/extract/python/transports.go`
  - `[MODIFY]` `internal/extract/python/imports.go`
  - `[MODIFY]` `internal/extract/python/extractor_test.go`
  - `[MODIFY]` `internal/extract/typescript/extractor.go`
  - `[MODIFY]` `internal/extract/typescript/patterns.go`
  - `[MODIFY]` `internal/extract/typescript/imports.go`
  - `[MODIFY]` `internal/extract/typescript/extractor_test.go`
  - `[MODIFY]` `internal/audit/static.go`
  - `[MODIFY]` `internal/audit/static_test.go`
- **Tasks:**
  1. [x] Add `MCPIndicators []model.UnresolvedRegistration` to `facts.Result` in `internal/extract/facts/result.go` and merge it in `Result.Merge`.
  2. [x] Extend Python extraction (`internal/extract/python/`):
     - Track `self.<attr> = FastMCP(...)` / `Server(...)` / server-subclass assignments (including typed annotations `self._mcp: FastMCP = ...` and class-body annotated attributes) in class scopes, invalidating on non-server reassignment.
     - Resolve `self.<attr>` receivers in `decorator()`, `addTool()`, `addResource()`, and `transportCall()` (`self._mcp.add_tool(...)`, `@self._mcp.tool()`, `self._mcp.run(...)`).
     - Inspect Python function/method parameter type annotations for `FastMCP`, `MCPServer`, server subclasses, and `mcp.server.Server` / `lowlevel.Server`.
     - Track same-file factory functions returning `FastMCP(...)` / `Server(...)` (or annotated `-> FastMCP` / `-> Server`).
     - Emit `UnresolvedRegistration{Reason: "unresolved_server_receiver"}` when a file importing an MCP SDK calls `.add_tool(...)` on an unrecognized receiver.
     - Record per-file `MCPIndicators`: `mcp_sdk_no_tools_extracted` on `mcp.*`/`fastmcp.*` imports; `manual_jsonrpc_mcp_dispatch` when a file contains both `"tools/list"` and `"tools/call"` string literals.
  3. [x] Extend TypeScript/JavaScript extraction (`internal/extract/typescript/`):
     - Assign stable `instance` IDs to `McpServer` bindings (`role == server`) and map `member(server, "server")` → `binding{role: lowServer, instance: module.instance}`.
     - Add `boundMethod string` to `binding`, recognize `<serverExpr>.<method>.bind(...)` in `base()` / `valueDepth()`, and allow direct identifier calls in `registrationCall()` when bound to a registration method (`setHandler(ListToolsRequestSchema, ...)`).
     - Track same-file factory functions returning `McpServer` / `Server` / `FastMCP` (via return type annotation or returned `new ...` expression).
     - Emit `UnresolvedRegistration{Reason: "unresolved_server_receiver"}` when a file importing `@modelcontextprotocol/sdk*` or `fastmcp` calls `.registerTool(...)` / `.addTool(...)` on an unrecognized receiver.
     - Record per-file `MCPIndicators`: `mcp_sdk_no_tools_extracted` on official/fastmcp imports; `unsupported_mcp_framework` on external MCP wrapper packages (e.g., `@cyanheads/mcp-ts-core`, `mcp-framework`, external packages with an `mcp` package-name segment); `manual_jsonrpc_mcp_dispatch` when both `"tools/list"` and `"tools/call"` string literals appear in the same file.
  4. [x] Add repo-level zero-surface blind-spot promotion in `internal/audit/static.go`:
     - When `len(result.Tools) == 0 && len(result.Resources) == 0 && len(result.UnresolvedRegistrations) == 0`:
       - If `len(result.Transports) > 0`, append `UnresolvedRegistration{Path: result.Transports[0].Location.Path, Line: result.Transports[0].Location.StartLine, Reason: "transport_without_surfaces"}`.
       - Else if `len(result.MCPIndicators) > 0`, deterministically sort, deduplicate by `(Path, Reason)`, and promote into `UnresolvedRegistrations`.
  5. [x] **[V4-RISK-01 Test]** Add unit tests in `python/extractor_test.go`, `typescript/extractor_test.go`, and `audit/static_test.go` covering:
     - Python `FastMCPSink` (`self._mcp = FastMCP(...)` + `self._mcp.add_tool(...)`, static and dynamic args), typed `mcp: FastMCP` helper param, same-file factory, and hand-rolled JSON-RPC `"tools/list"`/`"tools/call"`.
     - TS `server.server.setRequestHandler.bind(server.server)`, `server.registerTool(...)` via factory/unrecognized receiver, `@cyanheads/mcp-ts-core` wrapper import, and hand-rolled JSON-RPC.
     - Transport-only repo (`transport_without_surfaces`) flipping `coverage_complete: false`.
     - Negative controls: empty/non-MCP repo stays `coverage_complete: true`; multi-file repo with extracted tools + helper file importing `mcp.types` stays `coverage_complete: true`.
- **CLI Verification:**
  ```bash
  CGO_ENABLED=1 go test -race -count=1 ./internal/extract/... ./internal/audit/... ./cmd/telltale/... && golangci-lint run ./...
  ```

---

### Slice 2: Opengrep `--interfile` Warning Classification & Deduplication

- **Depends on:** v3 committed baseline
- **Parallelizable with:** Slice 1, Slice 3
- **Target files (9 Modify):**
  - `[MODIFY]` `internal/model/report.go`
  - `[MODIFY]` `internal/model/policy_test.go`
  - `[MODIFY]` `internal/opengrep/parser.go`
  - `[MODIFY]` `internal/opengrep/runner_test.go`
  - `[MODIFY]` `internal/audit/static.go`
  - `[MODIFY]` `internal/report/json.go`
  - `[MODIFY]` `internal/report/json_test.go`
  - `[MODIFY]` `internal/report/terminal.go`
  - `[MODIFY]` `internal/report/reporters_test.go`
- **Tasks:**
  1. [x] Add `EngineWarning{Engine, Kind, RuleID, Detail}` and `EngineWarnings []EngineWarning` (`json:"engine_warnings,omitempty"`) to `model.AnalysisLimits` in `internal/model/report.go`.
  2. [x] Update `ScanReport.Sort()` in `internal/model/report.go` to sort and compact `c.AnalysisLimits.EngineWarnings` and compact duplicate `c.ParseErrors`.
  3. [x] Update `internal/opengrep/parser.go`:
     - Decode `Level string` and `Message string` on `scanOutput.Errors`, and add `EngineWarnings []model.EngineWarning` to `opengrep.Result`.
     - Route `diag.Level == "warn" && errorKind(diag.Type) == "SemgrepWarning"` into `result.EngineWarnings` without ever echoing host/snapshot paths or raw source text:
       - `interfile_depth_limit`: parse rule ID (normalized against `knownRuleIDs`) and depth `N` → `Detail: "interfile search stopped at depth " + N`.
       - `interfile_graph_excluded`: parse `<N> <Lang> target(s)` → `Detail: "<N> <Lang> target(s) absent from interfile graph"` (zero paths).
       - Fallback for other `level == "warn"` `SemgrepWarning`: `{Engine: "opengrep", Kind: "semgrep_warning", Detail: "engine warning"}`.
     - Sort and deduplicate `result.EngineWarnings` and `result.ParseErrors`. Keep real errors (`SyntaxError`, `PartialParsing`, `Timeout`, `OutOfMemory`, `skipped_rules`, etc.) in `result.ParseErrors`.
  4. [x] Wire `sinks.EngineWarnings` into `scan.Coverage.AnalysisLimits.EngineWarnings` in `internal/audit/static.go`.
  5. [x] Sanitize `EngineWarnings` in `internal/report/json.go` (`presentation.coverage`) and print them under `analysis_limits:` in `internal/report/terminal.go`.
  6. [x] **[V4-RISK-02 Test]** Add unit tests in `opengrep/runner_test.go`, `model/policy_test.go`, `report/json_test.go`, and `report/reporters_test.go` verifying:
     - Depth-limit and absent-from-graph `SemgrepWarning` entries route to `analysis_limits.engine_warnings`, are deduplicated, contain zero host/snapshot paths, and do **not** flip `coverage_complete` or trigger `--strict` exit `3`.
     - Non-interfile empty reports remain byte-identical (`engine_warnings` omitted via `omitempty`).
     - Real errors (`Timeout`, `PartialParsing`, `level: "error"`) remain in `parse_errors` and still fail `--strict`.
- **CLI Verification:**
  ```bash
  CGO_ENABLED=1 go test -race -count=1 ./internal/model/... ./internal/opengrep/... ./internal/audit/... ./internal/report/... ./cmd/telltale/... && golangci-lint run ./...
  ```

---

### Slice 3: Static Analysis Precision & Sanitizer Improvements (Python + TS/JS Parity)

- **Depends on:** v3 committed baseline
- **Parallelizable with:** Slice 1, Slice 2
- **Target files (10 YAML rules + companion rule test files + 1 Go integration test):**
  - `[MODIFY]` `internal/opengrep/rules/python/fs_read.yaml` (+ rule test `.py`)
  - `[MODIFY]` `internal/opengrep/rules/python/fs_write_taint.yaml` (+ rule test `.py`)
  - `[MODIFY]` `internal/opengrep/rules/python/fs_delete_taint.yaml` (+ rule test `.py`)
  - `[MODIFY]` `internal/opengrep/rules/python/cmd_taint.yaml` (+ rule test `.py`)
  - `[MODIFY]` `internal/opengrep/rules/python/ssrf_taint.yaml` (+ rule test `.py`)
  - `[MODIFY]` `internal/opengrep/rules/typescript/fs_read.yaml` (+ rule test `.ts`)
  - `[MODIFY]` `internal/opengrep/rules/typescript/fs_write_taint.yaml` (+ rule test `.ts`)
  - `[MODIFY]` `internal/opengrep/rules/typescript/fs_delete_taint.yaml` (+ rule test `.ts`)
  - `[MODIFY]` `internal/opengrep/rules/typescript/cmd_taint.yaml` (+ rule test `.ts`)
  - `[MODIFY]` `internal/opengrep/rules/typescript/ssrf_taint.yaml` (+ rule test `.ts`)
  - `[MODIFY]` `internal/opengrep/rules_integration_test.go`
- **Tasks:**
  1. [x] **Python `Path.is_relative_to(...)` & `os.path.commonpath(...)` confinement** (`fs_read.yaml`, `fs_write_taint.yaml`, `fs_delete_taint.yaml`):
     - Support `$PATH = $CANDIDATE.resolve()` and `os.path.realpath($CANDIDATE)` checked against `$ROOT` or `$ROOT.resolve()` (including non-literal / imported constants like `REPORTS_DIR.resolve()`).
     - Support intervening statements (`...`) and nested `try:` / `with` / `if` blocks after early-exit guards (`if not $PATH.is_relative_to(...): return/raise`) via `pattern-inside`.
     - Preserve security exclusions: reject when `$ROOT` is a function parameter, literal `"/"` / `Path("/")`, `$PATH` is not `.resolve()`d before the check, `$PATH` is reassigned after the check, or sink is in an `else:` branch.
  2. [x] **Python parameterized `SELECT` DB-lookup sanitizer** (`fs_read.yaml`, `fs_write_taint.yaml`, `fs_delete_taint.yaml`, `cmd_taint.yaml`, `ssrf_taint.yaml` — explicitly **not** `sql_taint.yaml`):
     - Add `exact: true` sanitizer focusing only `$PARAMS` in `$DB.execute($SQL, $PARAMS, ...)` (plus `.fetch`/`.fetchone`/`.fetchall`/`.fetchrow`) when `$SQL` matches `(?i)^\s*(?:SELECT|WITH\b[\s\S]*\bSELECT)\b` with `constant-propagation: true`.
  3. [x] **Python strict filename-allowlist sanitizer** (`fs_read.yaml`, `fs_write_taint.yaml`, `fs_delete_taint.yaml`):
     - Recognize `re.sub($PAT, $REPL, $VAL, ...)` (and `re.compile($PAT).sub(...)`) for dot-free negated char classes permitting only `[A-Za-z0-9_\w-]` with safe literal `$REPL` (no `/`, `\`, `.`).
     - Recognize `re.sub($PAT, $REPL, $VAL, ...).strip($STRIP)` (and `.lstrip(...).rstrip(...)`) for dot-allowing negated char classes permitting only `[A-Za-z0-9._\w-]` with safe `$REPL` and literal `$STRIP` containing `.` (matches `re.sub(r"[^A-Za-z0-9.-]+", "-", host).strip("-.")`).
  4. [x] **TypeScript/JS parity sanitizers**:
     - Parameterized `SELECT` lookup sanitizer (all 5 non-SQL TS/JS taint rules) focusing `$PARAMS` in `$DB.prepare($SQL).get($PARAMS, ...)` / `.all(...)` and `$DB.get`/`all`/`query`/`execute` when `$SQL` is a constant `SELECT` literal.
     - Filename-allowlist `.replace(...)` sanitizer (`fs_read.yaml`, `fs_write_taint.yaml`, `fs_delete_taint.yaml`): global `/g` dot-free allowlist and dot-allowing allowlist chained with edge dot strip (`/^[.-]+|[.-]+$/g`).
  5. [x] **[V4-RISK-03 & V4-RISK-04 Test]** Add positive (must still fire) and negative (must be sanitized) test cases to embedded Opengrep rule test files and `rules_integration_test.go`, including:
     - Two-file `--enable-interfile` regression test mirroring `sitewalk`'s `state.py` (`get_session` parameterized `SELECT`) → `server.py` (`Path(row["path"]).unlink()`), verifying `session_id` DB lookup does not fire while direct `Path(session_id).unlink()` still fires.
     - `is_relative_to(REPORTS_DIR.resolve())` with intervening statements and `try:`/`with` blocks (safe) vs. tainted `$ROOT` param, `"/"`, missing `.resolve()`, reassigned path, and `else:` branch (vulnerable).
     - `re.sub(r"[^A-Za-z0-9.-]+", "-", host).strip("-.")` and JS `.replace(...)` allowlists (safe) vs. missing `.strip(".")`, blocklist `r"\.\."`, missing `/g`, and `/`-allowing char class/replacement (vulnerable).
- **CLI Verification:**
  ```bash
  opengrep validate ./internal/opengrep/rules && opengrep test ./internal/opengrep/rules && bash scripts/check-acceptance.sh ./internal/opengrep TestOpengrepIntegration
  ```

---

### Slice 4: CLI `--version`, HTML Report Readability & Container Cleanup Hardening

- **Depends on:** Slice 2 (for rendering `analysis_limits.engine_warnings` in HTML)
- **Parallelizable with:** Slice 1, Slice 3
- **Target files (14 Modify):**
  - `[MODIFY]` `internal/config/config.go`
  - `[MODIFY]` `internal/config/config_test.go`
  - `[MODIFY]` `cmd/telltale/main.go`
  - `[MODIFY]` `cmd/telltale/main_test.go`
  - `[MODIFY]` `cmd/telltale-sweep/config.go`
  - `[MODIFY]` `cmd/telltale-sweep/main.go`
  - `[MODIFY]` `cmd/telltale-sweep/sweep_test.go`
  - `[MODIFY]` `internal/report/html.go`
  - `[MODIFY]` `internal/report/templates/report.html.tmpl`
  - `[MODIFY]` `internal/report/reporters_test.go`
  - `[MODIFY]` `internal/sandbox/runtime.go`
  - `[MODIFY]` `internal/sandbox/runtime_test.go`
  - `[MODIFY]` `cmd/telltale/cleanup_guard.go`
  - `[MODIFY]` `cmd/telltale/cleanup_guard_test.go`
- **Tasks:**
  1. [x] **Add `--version` to `telltale` and `telltale-sweep`:**
     - Accept `--version`, `-version`, and `version` as sole arg on `telltale` (`telltale <version.Version>\n`, exit `0`).
     - Accept `--version` and `-version` as sole arg on `telltale-sweep` (`telltale-sweep <version.Version>\n`, exit `0`).
     - Reject unexpected extra arguments alongside `--version` with exit `2`.
  2. [x] **Improve HTML report readability (`internal/report/html.go` + `templates/report.html.tmpl`):**
     - Keep zero external assets, zero JavaScript, strict `html/template` auto-escaping (never cast untrusted strings to `template.HTML`), and zero Canonical JSON `1.2` schema changes.
     - Add distinct, accessible CSS pills/badges for severity (`critical`/`high`/`medium`/`low`/`info`), `gates policy`, and `Static:` / `Dynamic:` statuses (`confirmed`/`proven`, `suspected`, `not_reproduced`, `inconclusive`/`skipped`, `not_run`/`not_applicable`) while preserving readable plain-text labels (`Static: ...`, `Dynamic: ...`).
     - Add a pure-Go `formatEvidence(model.EvidenceItem)` template helper that parses verifier key/value telemetry (`boundary_claim=`, `payload=`, `variant=`, `content_path=`, `marker=`, `workspace_diff=`, `mut_diff=`) — handling payloads with spaces, quotes, semicolons, and `=` — and renders `payload` in a dedicated `<pre><code>` block with oracle metadata in a clean `<dl>` key/value list.
     - Render `coverage.analysis_limits.engine_warnings` cleanly under `Analysis limits`.
  3. [x] **Harden Podman cleanup against pre-start cancellation races:**
     - In `internal/sandbox/runtime.go` (`Session.start` cleanup goroutine): if `removeSession(ctx, s.id)` returns an error after `<-ctx.Done()` (e.g., transient Podman container lock contention while `podman start` is exiting), retry `removeSession(ctx, s.id)` once after `<-stream.exited`.
     - In `internal/sandbox/runtime.go` (`CreateSession` failure path): retry `ForceCleanup` once after a `250ms` pause if the initial attempt fails.
     - In `cmd/telltale/cleanup_guard.go` (`serveGuard`): add bounded backoff (`250ms`, `500ms`, skipped/scaled when `settle < 100ms` so unit tests stay fast) between failed `cleanup` retries.
  4. [x] **[V4-RISK-05 Test]** Add unit tests covering:
     - `telltale --version`, `telltale -version`, `telltale version`, `telltale-sweep --version`, and extra-arg rejection (exit `2`).
     - HTML structured telemetry parsing (FS read, FS write/delete, CMD canary, CMD marker), XSS escaping on hostile payloads, canary/`--target-env` redaction guard, status badges, and `engine_warnings` rendering.
     - `Session.start` post-`exited` `removeSession` retry when initial removal fails during cancellation, plus `serveGuard` retry backoff.
- **CLI Verification:**
  ```bash
  CGO_ENABLED=1 go test -race -count=1 ./internal/config/... ./internal/report/... ./internal/sandbox/... ./cmd/telltale/... ./cmd/telltale-sweep/... && golangci-lint run ./...
  ```

---

### Slice 5: Docs Sync & Final v4 Release Gate

- **Depends on:** Slices 1, 2, 3, 4
- **Parallelizable with:** None
- **Target files (6 Modify):**
  - `[MODIFY]` `docs/SPEC.md`
  - `[MODIFY]` `docs/ARCHITECTURE.md`
  - `[MODIFY]` `docs/architecture/static-pipeline.md`
  - `[MODIFY]` `docs/architecture/contracts-and-reporting.md`
  - `[MODIFY]` `docs/architecture/dynamic-verify.md`
  - `[MODIFY]` `docs/architecture/test-matrix.md`
- **Tasks:**
  1. [x] Finalize documentation status (`docs/SPEC.md`, `docs/ARCHITECTURE.md`, `docs/architecture/static-pipeline.md`, `docs/architecture/contracts-and-reporting.md`, `docs/architecture/dynamic-verify.md`, `docs/architecture/test-matrix.md`):
     - Promote *(v4 planned)* tags to implemented status and reconcile any contract details adjusted during Slices 1–4.
     - Fill in exact implemented test names and v4 gate evidence in `docs/architecture/test-matrix.md`.
  2. [x] Build both binaries and verify `--version`:
     - `CGO_ENABLED=1 go build -o bin/telltale ./cmd/telltale && CGO_ENABLED=1 go build -o bin/telltale-sweep ./cmd/telltale-sweep`
     - `./bin/telltale --version && ./bin/telltale-sweep --version`
  3. [x] Run full unit, lint, Opengrep rule, and offline static acceptance gates. [Gate results](../architecture/test-matrix.md#v4-release-gate)
     - `go test -race -count=1 ./...`
     - `golangci-lint fmt ./... && golangci-lint run ./...`
     - `opengrep validate ./internal/opengrep/rules && opengrep test ./internal/opengrep/rules`
     - `bash scripts/check-acceptance.sh ./internal/opengrep TestOpengrepIntegration`
     - `bash scripts/check-acceptance.sh ./internal/report TestSARIFSchema`
     - `bash scripts/check-acceptance.sh ./cmd/telltale TestStaticE2E`
     - `bash scripts/check-acceptance.sh ./cmd/telltale TestHeldOutCorpus`
  4. [x] Spot-check `--interfile` on `testdata/corpus/arxiv-mcp-server` and `testdata/corpus/airtable-mcp-server` confirming zero `SemgrepWarning` entries in `coverage.parse_errors`, clean path-free entries in `coverage.analysis_limits.engine_warnings`, and exit `0` under `--strict` where no real coverage gaps exist. [Spot-check results](../architecture/test-matrix.md#v4-interfile-spot-checks)
  5. [x] Run local Rootless Podman integration suite (if preloaded base images are available):
     - `go test -tags=integration -race -count=1 ./internal/sandbox/... ./internal/verify/... ./cmd/telltale/...`
     - Passed across `internal/sandbox`, `internal/verify`, and `cmd/telltale` on Rootless Podman 5.8.9 after updating `checkDynamicOutputs` in `cmd/telltale/verify_integration_test.go` for the v4 HTML status badge markup. [Gate results](../architecture/test-matrix.md#v4-release-gate)

---

## Manual Verification (Post-Gate)

- [ ] Re-run `telltale-sweep` on Batch 1 repos (`mcp-workspace`, `simplelogin-mcp`, `jzr-tools`, `sqlite-graph-memory`, `git-mcp-server`) and confirm none silently report `Tools=0, Unresolved=0, Status=complete`.
- [ ] Re-run `telltale audit --interfile` on `adityaarsharma/sitewalk` and confirm the 21 false positives and `SemgrepWarning` `parse_errors` are eliminated.
- [ ] Open a generated `--html` report from a `--verify` run in a browser to inspect the status pills and structured observed-evidence layout.
