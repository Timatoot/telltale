# `telltale` Gap Remediation — Intra-Server Tool Chains (`CHAIN-*`) & Graph-Seeded `telltale eval escalate` Plan

> **Execution Track:** Track 5 of 5 (Intra-Server Cross-Tool Dataflow Graph & Graph-Seeded Stage 2 Escalation).
> **Shared-File Merge Order:** Touches `internal/model/report.go`, `internal/rules/engine.go`, `internal/audit/static.go`, `internal/report/json.go`, `internal/eval/escalate/{dep_map,escalate}.go`, and `internal/eval/runner.go`. Safe to develop in parallel with Tracks 1–4; rebase cleanly on `internal/model/report.go`, `internal/rules/engine.go`, and `internal/audit/static.go` before final merge.
> **Target implementers:** Autonomous implementation agents (e.g., DeepSeek Flash). Execute slices strictly in dependency order. Every unit test and mock-LLM test MUST remain 100% offline, deterministic, and race-free.

---

## Agent Execution Protocol (Read Before Coding)

1. **Scope discipline:**
   - Implement ONLY intra-server cross-tool dataflow analysis (`CHAIN-*` findings + non-gating `chain_candidates[]`), graph-seeded Stage 2 escalation (`BuildDependencyMap` / `SelectCandidates`), and `EvalSummary` persistence in `internal/eval/runner.go`.
   - Respect `docs/SPEC.md` §6: zero consumer `mcp.json` / `mcp-lock.json` scanning, zero cross-run databases, zero LLM calls in offline `telltale audit` / `telltale-sweep`, zero new third-party dependencies.
2. **Offline vs. networked isolation (SACRED):**
   - `internal/extract/*`, `internal/model`, `internal/rules`, `internal/audit`, and `internal/report` MUST NEVER import `internal/eval` or `internal/probe`.
   - `telltale audit` produces `chain_candidates[]` purely via deterministic offline static analysis; `telltale eval` consumes `chain_candidates[]` from the loaded JSON `ScanReport` across the JSON contract boundary.
3. **CST-free cross-file invariant & strict bounds (SACRED):**
   - No Tree-sitter `*sitter.Node`, cursor, or source byte slice may survive `sourceFile.parse()` into `moduleSummary`.
   - `EvaluateToolChains` MUST enforce hard caps: `<= 256` tools analyzed, `<= 512` edges emitted, deterministic sorted ordering on every slice/map iteration (`slices.Sorted` / `slices.SortFunc`), and zero quadratic blowup on large repos.
4. **Deterministic Verdict Authority (Zero LLM-as-a-Judge):**
   - Static `chain_candidates[]` (including intra-server 3-bit Lethal Trifecta combos) are **strictly non-gating** reconnaissance/escalation seeds.
   - `telltale eval escalate` may use `chain_candidates[]` to seed `DependencyMap` and prioritize escalation candidates, but confirmation STILL requires a deterministic Stage 1 kernel/filesystem/canary oracle hit.
   - Persisting `EvalSummary` / `DependencyMap` MUST pass through fail-closed redaction (`report.RenderJSONWithSecrets`) so no LLM keys, canaries, `--target-env` values, or honeytokens can leak.
5. **Linter & Go invariants (`.golangci.yml` v2):**
   - Wrap errors with `%w`; compare via `errors.Is`/`errors.As` (`errorlint`).
   - Every slice must pass:
     ```bash
     CGO_ENABLED=1 go test -race -count=1 ./...
     CGO_ENABLED=1 go test -race -count=1 ./internal/eval/... ./internal/config/... ./cmd/telltale/...
     golangci-lint fmt ./... && golangci-lint run ./...
     ```

---

## Goal Description

Build deterministic offline intra-server cross-tool dataflow analysis (`CHAIN-*`) and wire its output directly into Stage 2 `telltale eval escalate`, while fixing `internal/eval/runner.go` so escalation outcomes and dependency maps are persisted in Canonical JSON `1.3`:

1. **Additive Model & Report Contracts (`chain_candidates[]`, `eval_summary`, `FamilyToolChain`) (Slice 1):**
   - Add `FamilyToolChain Family = "tool_chain"` to `internal/model/report.go`.
   - Add additive `omitempty` `ChainCandidates []ChainCandidate` (`json:"chain_candidates,omitempty"`) and `EvalSummary *EvalSummary` (`json:"eval_summary,omitempty"`) to `model.ScanReport`, with deterministic sorting in `ScanReport.Sort()` and full sanitization/redaction projection in `internal/report/json.go`.
   - Add deterministic `ChainFingerprint(ruleID, path, producerID, consumerID, anchor string) string` to `internal/model/identity.go`.
2. **CST-Free Per-Tool State & Capability Summaries in Python & TypeScript Extractors (Slice 2):**
   - Extend CST-free module summaries (`internal/extract/python/`, `internal/extract/typescript/`, `internal/extract/facts/`) with bounded per-tool metadata:
     - `StateWrites` (`SymbolID`, `LiteralKey`, `SourceParam`, `Location`, `IsScalar`) — writes from a tool parameter into module-level dict/Map/object/global state or class instance attributes (`self.<attr>` / `this.<prop>`), capped per tool.
     - `StateReadsToSink` (`SymbolID`, `LiteralKey`, `SinkID`, `SinkCallee`, `Location`) — reads of matching module-level state or `self.<attr>` / `this.<prop>` flowing into a high-risk sink (`FS-*`, `CMD-*`, `SSRF-*`, `SQL-*`).
     - Workspace capability flags (`WritesWorkspaceFile`, `ExecutesWorkspaceArtifact` — e.g., script execution, `git` in workspace, dynamic `import`/`importlib`/`require` of workspace files, `ReadsPrivateData`, `IngestsUntrustedInput`, `ExternalEgress` for intra-server 3-bit Lethal Trifecta candidate tagging).
3. **Pure-Go `EvaluateToolChains` (`CHAIN-SHARED-STATE-SINK`, `CHAIN-WRITE-EXEC` & `chain_candidates[]`) (Slice 3):**
   - Implement `rules.EvaluateToolChains` (`internal/rules/chains.go`, capped at `<= 256` tools and `<= 512` edges, deterministic ordering):
     - Emit `CHAIN-SHARED-STATE-SINK` (`high`, `suspected`, `FamilyToolChain`, CWE-20/CWE-284) on exact `(SymbolID, LiteralKey)` or `self.<attr>` / `this.<prop>` **non-scalar** producer→consumer joins (suppressing pure scalar counters/booleans/flags to prevent false positives!).
     - Emit `CHAIN-WRITE-EXEC` (`high`, `suspected`, `FamilyToolChain`, CWE-94/CWE-434) when one tool performs an arbitrary workspace file write (`FS-PATH-TRAVERSAL-WRITE` or unrestricted workspace write) and another tool executes workspace scripts, runs `git` over the workspace, or performs dynamic `import`/`require` of workspace paths.
     - Emit non-gating `chain_candidates[]` entries capturing both static chain edges (with taint/parameter context) and intra-server 3-bit Lethal Trifecta combinations (`private_data` + `untrusted_input` + `external_egress`) across tools in the same server.
   - Wire into `internal/audit/static.go`.
4. **Graph-Seeded `internal/eval/escalate` & Persisting `EvalSummary` in `internal/eval/runner.go` (Slice 4):**
   - Update `internal/eval/escalate/dep_map.go` (`BuildDependencyMap`) to seed its `DependencyMap` deterministically from `scan.ChainCandidates` before (or alongside, deduplicating cleanly against) the bounded LLM dependency pass—reducing LLM token spend and giving escalation concrete producer→consumer edges immediately!
   - Update `internal/eval/escalate/escalate.go` (`SelectCandidates`) to prioritize findings participating in `scan.ChainCandidates` (and include `CHAIN-SHARED-STATE-SINK` / `CHAIN-WRITE-EXEC` consumer targets when eligible) within `--max-candidates`.
   - Fix `internal/eval/runner.go` (`:220`, where `_, escalationErr := escalate.RunEscalation(...)` currently discards the returned `EscalationSummary`!) to persist `EscalationSummary` metrics and capped `DependencyMap` edges into `scan.EvalSummary`, ensuring full redaction and deterministic sorting in `report.Publish`.
5. **Fixtures, Mock-LLM E2E Tests & Living Docs Sync (Slice 5).**

---

## Confirmed Decisions

> [!NOTE]
> 1. **Finding Family & Gating Split:**
>    - New `model.FamilyToolChain = "tool_chain"`.
>    - `CHAIN-SHARED-STATE-SINK` (`high`, `suspected`, CWE-20/CWE-284, OWASP `MCP02`/`MCP06`) and `CHAIN-WRITE-EXEC` (`high`, `suspected`, CWE-94/CWE-434, OWASP `MCP02`/`MCP05`) emit in `findings[]` and gate by default at `--fail-on high`.
>    - `chain_candidates[]` (including intra-server 3-bit Lethal Trifecta combos and candidate edges with taint context) is **strictly non-gating** (`omitempty` top-level array on `ScanReport`, excluded from `findings[]`, SARIF, and exit `1`).
> 2. **Non-Scalar Shared-State Precision:** Only emit `CHAIN-SHARED-STATE-SINK` when the written state value is **non-scalar** (string/object/array/dict/list/unknown tool parameter, NOT boolean flags, integer counters, or enum-restricted literals) AND joins on an exact `(SymbolID, LiteralKey)` or identical class-receiver `(ClassID, AttributeName)` (`self.<attr>` / `this.<prop>`) between distinct tools (producer `!=` consumer).
> 3. **Bounded `EvalSummary` Persistence:** Persist `ScanReport.EvalSummary` (`json:"eval_summary,omitempty"`) only in `target.mode == "eval"` runs (omitted in static/verify/probe reports so Schema `1.2`/static reports stay byte-identical). Cap serialized `DependencyMap` edges at 64 and scrub all strings through `presentation.text()`.
> 4. **Zero-Regression on Existing `eval escalate` Tests:** When `scan.ChainCandidates` is empty, `BuildDependencyMap` and `SelectCandidates` preserve existing behavior verbatim; when populated, static edges seed the map first and boost candidate priority deterministically.

---

## Additive Finding Catalog (Schema `1.3`)

| Finding ID | Severity | SARIF level | Family | CWE | OWASP | Normative | Dynamic `--verify` |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `CHAIN-SHARED-STATE-SINK` | `high` | `error` | `tool_chain` | `CWE-20`, `CWE-284` | `MCP02`, `MCP06` | `SHOULD` | `not_applicable` *(escalatable via `telltale eval`)* |
| `CHAIN-WRITE-EXEC` | `high` | `error` | `tool_chain` | `CWE-94`, `CWE-434` | `MCP02`, `MCP05` | `MUST` | `not_applicable` *(escalatable via `telltale eval`)* |

---

## Architecture Dependency Graph

```mermaid
flowchart TD
    S1["Slice 1: Model ChainCandidate, EvalSummary, FamilyToolChain & Report Projection"]
    S2["Slice 2: CST-Free Python & TS StateWrites / StateReadsToSink / Capability Summaries"]
    S3["Slice 3: Pure-Go EvaluateToolChains (CHAIN-* + chain_candidates[])"]
    S4["Slice 4: Graph-Seeded eval escalate & Persist EvalSummary in eval/runner.go"]
    S5["Slice 5: Fixtures, Mock-LLM E2E Tests & Living Docs Sync"]

    S1 --> S2
    S1 --> S4
    S2 --> S3
    S3 --> S5
    S4 --> S5
```

*Parallelization notes:* Once Slice 1 lands, Slices 2→3 (offline static graph) and Slice 4 (Stage 2 `eval` consumer + `runner.go` fix) can be developed in parallel and converge in Slice 5.

---

## Risk & Edge-Case Traceability Matrix

| Risk ID | Area & Risk Summary | Covered In Slice(s) |
| :--- | :--- | :--- |
| **CHN-RISK-01** | **Quadratic Explosion on Large MCP Servers:** A repo with 300+ tools could generate O(N²) candidate pairs. Enforce hard caps (`<= 256` tools sorted deterministically by `ToolID`, `<= 512` emitted edges, `<= 64` per-tool state entries) and index by `(SymbolID, LiteralKey)` hash map so join complexity is O(N + E). | Slice 2, Slice 3 |
| **CHN-RISK-02** | **Scalar Config Flag False Positives:** Tool A setting `self.debug = enabled` (bool) or `STATE["retries"] = count` (int) and Tool B reading `self.debug` near a subprocess/FS call is NOT a shared-state injection chain. Exclude scalar/boolean/integer/constant writes and require the read value to reach a sink argument. | Slice 2, Slice 3, Slice 5 |
| **CHN-RISK-03** | **CST Leak into `moduleSummary`:** Storing `*sitter.Node` references in `StateWrites`/`StateReadsToSink` would violate the sacred CST-free invariant and leak memory. Store ONLY plain Go strings, booleans, and `model.Location` values. | Slice 2 |
| **CHN-RISK-04** | **Lethal Trifecta False Gating:** Intra-server 3-bit Lethal Trifecta combos (`private_data` + `untrusted_input` + `external_egress`) are reconnaissance heuristics and MUST stay strictly in non-gating `chain_candidates[]`, NEVER promoted into `findings[]` or SARIF. | Slice 3, Slice 5 |
| **CHN-RISK-05** | **Offline Import Boundary Violation:** `internal/rules` or `internal/audit` importing `internal/eval` would break the compile-time isolation test (`internal/eval/isolation_test.go`). Keep all shared JSON types solely in `internal/model/report.go`. | Slice 1, Slice 4 |
| **CHN-RISK-06** | **Redaction Bypass in `EvalSummary`:** Persisting raw tool arguments, error text, or dependency descriptions into `ScanReport.EvalSummary` without routing every string through `presentation.text()` in `internal/report/json.go` could leak secrets. Project every field and test fail-closed redaction! | Slice 1, Slice 4, Slice 5 |

---

## Proposed Changes (Vertical Slices)

### Slice 1: Additive Model Types (`ChainCandidate`, `EvalSummary`, `FamilyToolChain`) & Report Projection

- **Depends on:** Current `main` baseline
- **Implementation checklist:**
  - [x] `[MODIFY]` `internal/model/report.go`:
    - Add `FamilyToolChain Family = "tool_chain"`.
    - Add additive Schema `1.3` types:
      ```go
      type ChainCandidate struct {
          Kind          string   `json:"kind"` // "shared_state_sink" | "write_exec" | "lethal_trifecta"
          ProducerTools []string `json:"producer_tools"`
          ConsumerTool  string   `json:"consumer_tool,omitempty"`
          SharedSymbol  string   `json:"shared_symbol,omitempty"`
          LiteralKey    string   `json:"literal_key,omitempty"`
          SourceParam   string   `json:"source_param,omitempty"`
          SinkRuleID    string   `json:"sink_rule_id,omitempty"`
          SinkCallee    string   `json:"sink_callee,omitempty"`
          TrifectaBits  []string `json:"trifecta_bits,omitempty"` // sorted subset of "private_data", "untrusted_input", "external_egress"
          TaintContext  string   `json:"taint_context,omitempty"`
      }

      type EvalDependencyEdge struct {
          ProducerTool string `json:"producer_tool"`
          ConsumerTool string `json:"consumer_tool"`
          Reason       string `json:"reason"`
          Source       string `json:"source"` // "static_chain" | "llm"
      }

      type EvalSummary struct {
          CandidatesSelected  int                  `json:"candidates_selected"`
          CandidatesAttempted int                  `json:"candidates_attempted"`
          ConfirmedCount      int                  `json:"confirmed_count"`
          ExhaustedCount      int                  `json:"exhausted_count"`
          SkippedCount        int                  `json:"skipped_count"`
          TokensUsed          int                  `json:"tokens_used,omitempty"`
          DependencyEdges     []EvalDependencyEdge `json:"dependency_edges,omitempty"`
      }
      ```
    - Add `ChainCandidates []ChainCandidate` (`json:"chain_candidates,omitempty"`) and `EvalSummary *EvalSummary` (`json:"eval_summary,omitempty"`) to `ScanReport`.
    - Update `ScanReport.Sort()` to sort `ChainCandidates` deterministically (and inner `ProducerTools`, `TrifectaBits`) and `EvalSummary.DependencyEdges` by `(ProducerTool, ConsumerTool, Source, Reason)`.
  - [x] `[MODIFY]` `internal/model/identity.go`:
    - Add `ChainFingerprint(ruleID, path, producerID, consumerID, anchor string) string`.
  - [x] `[MODIFY]` `internal/report/json.go`, `internal/report/html.go`, `internal/report/terminal.go`:
    - Project and sanitize `r.ChainCandidates` and `r.EvalSummary` through `presentation.text()` / `presentation.ident()` (leaving both `nil` when empty so existing reports stay byte-identical, `[CHN-RISK-06]`).
    - Render optional concise EvalSummary metrics in Terminal/HTML when non-nil.
- **Verification:**
  ```bash
  CGO_ENABLED=1 go test -race -count=1 ./internal/model/... ./internal/report/...
  ```

---

### Slice 2: CST-Free Per-Tool State & Capability Summaries (Python & TypeScript)

- **Depends on:** Slice 1
- **Implementation checklist:**
  - [x] `[MODIFY]` `internal/extract/facts/facts.go`:
    - Define CST-free structs (`[CHN-RISK-03]`):
      ```go
      type StateWrite struct {
          ToolID      string
          SymbolID    string // "<module>:<var>" or "class:<module>:<class>.<attr>"
          LiteralKey  string // optional dict/map literal key
          SourceParam string // tool parameter name feeding the write
          IsScalar    bool   // true for bool/int/float/literal-only writes
          Location    model.Location
      }

      type StateReadToSink struct {
          ToolID     string
          SymbolID   string
          LiteralKey string
          SinkRuleID string
          SinkCallee string
          Location   model.Location
      }

      type ToolCapabilitySummary struct {
          ToolID                    string
          WritesWorkspaceFile       bool
          ExecutesWorkspaceArtifact bool
          WorkspaceExecKind         string // "script" | "git" | "dynamic_import"
          ReadsPrivateData          bool
          IngestsUntrustedInput     bool
          ExternalEgress            bool
      }
      ```
    - Add `StateWrites []StateWrite`, `StateReadsToSink []StateReadToSink`, and `ToolCapabilities []ToolCapabilitySummary` to `facts.Result` (merged cleanly across languages in `internal/extract/extract.go`).
  - [x] `[MODIFY]` `internal/extract/python/extractor.go` (or dedicated `internal/extract/python/chains.go`):
    - During `sourceFile.parse()`, record bounded (cap 64 per tool) plain-data `StateWrite`s for tool-parameter writes into module-level dicts/lists/globals (`STATE["key"] = param`, `global_cfg = param`) or class attributes (`self.attr = param`, `self.cache["key"] = param`), tagging `IsScalar = true` when the parameter has declared type `bool`/`integer`/`number` or the assigned expression is a literal/boolean (`[CHN-RISK-02]`).
    - Record bounded `StateReadToSink`s when a tool reads a matching module-level variable/dict key or `self.<attr>` and passes it into an attributed FS/CMD/SSRF/SQL sink call (or local variable propagated to that sink).
    - Populate `ToolCapabilitySummary`:
      - `WritesWorkspaceFile`: tool has an attributed `fs-write-taint` or unconstrained `open(..., "w")` / `Path.write_text` / `write_bytes` sink.
      - `ExecutesWorkspaceArtifact`: tool invokes `subprocess`/`os.system` running python/sh/node scripts or `git` in workspace, OR `importlib.import_module` / `runpy` / `exec(open(...).read())` on workspace paths.
      - 3-bit Lethal Trifecta flags: `ReadsPrivateData` (FS read / DB query / env read / resource read), `IngestsUntrustedInput` (network fetch / external API / user-supplied URL/content), `ExternalEgress` (outbound HTTP POST/PUT/GET or email/webhook/network sink).
  - [x] `[MODIFY]` `internal/extract/typescript/extractor.go` (or dedicated `internal/extract/typescript/chains.go`):
    - Mirror the exact same CST-free `StateWrite` (`Map.set("key", param)`, `obj["key"] = param`, `this.prop = param`), `StateReadToSink` (`Map.get("key")`, `obj["key"]`, `this.prop` flowing to FS/CMD/SSRF/SQL sink), and `ToolCapabilitySummary` (`fs.writeFile*`, `child_process` script/`git`, dynamic `import(...)`/`require(...)`, and 3-bit Trifecta flags) extraction, capped at 64 entries per tool.
- **Verification:**
  ```bash
  CGO_ENABLED=1 go test -race -count=1 ./internal/extract/...
  ```

---

### Slice 3: Pure-Go `EvaluateToolChains` (`CHAIN-*` & `chain_candidates[]`)

- **Depends on:** Slice 2
- **Implementation checklist:**
  - [x] `[ADD]` `internal/rules/chains.go` & `internal/rules/chains_test.go`:
    - Register `chainSharedStateSink = "CHAIN-SHARED-STATE-SINK"` (`high`, `FamilyToolChain`, CWE-20/CWE-284, OWASP `MCP02`/`MCP06`, `NormativeSHOULD`) and `chainWriteExec = "CHAIN-WRITE-EXEC"` (`high`, `FamilyToolChain`, CWE-94/CWE-434, OWASP `MCP02`/`MCP05`, `NormativeMUST`) in the v1.3 catalog.
    - Implement `EvaluateToolChains(tools []model.ToolFact, writes []facts.StateWrite, reads []facts.StateReadToSink, caps []facts.ToolCapabilitySummary, verify bool) ([]model.Finding, []model.ChainCandidate)`:
      - Deterministically sort tools by `ToolID` and cap analyzed tools at **256** (`[CHN-RISK-01]`).
      - **Join 1 (`CHAIN-SHARED-STATE-SINK`):** Index non-scalar `StateWrite`s by `(SymbolID, LiteralKey)`. For each `StateReadToSink` with a matching `(SymbolID, LiteralKey)` on a **different** tool (`write.ToolID != read.ToolID`), emit a `CHAIN-SHARED-STATE-SINK` finding (fingerprinted via `model.ChainFingerprint`, `Location: &read.Location`, `ToolID: read.ToolID`, `SurfaceID: read.ToolID`, evidence naming producer tool, `SourceParam`, `SymbolID`/`LiteralKey`, and `SinkCallee`; `DynamicStatus: NotApplicable` when `verify == true`) AND append a `"shared_state_sink"` `ChainCandidate`.
      - **Join 2 (`CHAIN-WRITE-EXEC`):** Pair tools with `WritesWorkspaceFile == true` against distinct tools with `ExecutesWorkspaceArtifact == true`. Emit `CHAIN-WRITE-EXEC` (`high`, `suspected`, evidence naming writer tool and executor tool + `WorkspaceExecKind`) AND append a `"write_exec"` `ChainCandidate`.
      - **Join 3 (Intra-Server 3-Bit Lethal Trifecta — strictly non-gating, `[CHN-RISK-04]`):** If the server contains tools covering all three bits (`ReadsPrivateData`, `IngestsUntrustedInput`, `ExternalEgress`), emit bounded `"lethal_trifecta"` `ChainCandidate` entries listing the participating `ProducerTools` and `TrifectaBits` (ZERO `findings[]` emitted for Trifecta!).
      - Enforce the hard **512-edge** global cap with deterministic sorting prior to truncation.
  - [x] `[MODIFY]` `internal/audit/static.go`:
    - Call `rules.EvaluateToolChains(...)`, append returned `CHAIN-*` findings to `findings`, and assign `scan.ChainCandidates` (leaving `nil` when empty).
- **Verification:**
  ```bash
  CGO_ENABLED=1 go test -race -count=1 ./internal/rules/... ./internal/audit/...
  ```

---

### Slice 4: Graph-Seeded `internal/eval/escalate` & Persist `EvalSummary` in `internal/eval/runner.go`

- **Depends on:** Slice 1
- **Implementation checklist:**
  - [x] `[MODIFY]` `internal/eval/escalate/dep_map.go` & `internal/eval/escalate/dep_map_test.go`:
    - Add deterministic `SeedDependencyMapFromChains(scan *model.ScanReport) DependencyMap` converting `scan.ChainCandidates` (`shared_state_sink` and `write_exec` edges) into `DependencyEdge`s tagged `Source: "static_chain"` (carrying `ProducerTool`, `ConsumerTool`, and concise `Reason` including `SharedSymbol`/`LiteralKey`/`SourceParam`/`TaintContext`).
    - Update `BuildDependencyMap` to initialize from `SeedDependencyMapFromChains(scan)` first, include static chain summary context in the LLM prompt (bounded), merge LLM-proposed edges without duplicating static edges, and enforce the existing edge cap (preserving static edges over LLM guesses).
    - When `scan.ChainCandidates` already provides edges for all selected candidates (or if the LLM returns invalid JSON), static edges survive cleanly instead of degrading to empty!
  - [x] `[MODIFY]` `internal/eval/escalate/escalate.go` & `internal/eval/escalate/escalate_test.go`:
    - Update `SelectCandidates(scan *model.ScanReport, maxCandidates int)` so findings whose `ToolID`/`SurfaceID` participate as consumers in `scan.ChainCandidates` (including `CHAIN-SHARED-STATE-SINK` / `CHAIN-WRITE-EXEC` consumer findings when mapped to an escalatable sink) are prioritized deterministically ahead of unchained findings of equal severity, while respecting `--max-candidates`.
    - Return the resolved `DependencyMap` alongside `EscalationSummary` (or include `DependencyEdges []model.EvalDependencyEdge` directly on `EscalationSummary`) so `internal/eval/runner.go` receives both.
  - [x] `[MODIFY]` `internal/eval/runner.go` & `internal/eval/runner_test.go`:
    - Fix line 220 (`_, escalationErr := escalate.RunEscalation(...)`) to capture `summary, escalationErr := escalate.RunEscalation(...)` and persist it onto `scan.EvalSummary` (`CandidatesSelected`, `CandidatesAttempted`, `ConfirmedCount`, `ExhaustedCount`, `SkippedCount`, `TokensUsed`, and capped `DependencyEdges`, max 64).
    - Verify `internal/eval/isolation_test.go` still passes (`[CHN-RISK-05]`) and add unit tests in `internal/eval/runner_test.go` asserting `result.Report.EvalSummary != nil` with populated counts + edges and fail-closed redaction (`[CHN-RISK-06]`).
- **Verification:**
  ```bash
  CGO_ENABLED=1 go test -race -count=1 ./internal/eval/... ./internal/config/... ./cmd/telltale/...
  ```

---

### Slice 5: Fixtures, Mock-LLM E2E Tests & Living Docs Sync

- **Depends on:** Slices 3 & 4
- **Implementation checklist:**
  - [x] `[ADD]` Positive & negative static fixtures under `testdata/fixtures/tool_chains/`:
    - Python & TS positive `CHAIN-SHARED-STATE-SINK` (Tool A writes `STATE["target"] = param` or `self.cmd = param`; Tool B reads it into `subprocess.run` / `fs.readFileSync`).
    - Python & TS negative scalar control (Tool A writes boolean `self.verbose = flag`; Tool B reads `self.verbose` — zero findings).
    - Python & TS positive `CHAIN-WRITE-EXEC` (Tool A writes arbitrary file in workspace; Tool B runs `python`/`node` script or `git` or dynamic `import()`).
    - Positive non-gating 3-bit Lethal Trifecta fixture asserting `len(report.ChainCandidates) > 0` and `len(report.Findings) == 0` (non-gating).
  - [x] `[ADD]` End-to-end offline test (`internal/eval/runner_test.go`) loading a static `ScanReport` with `chain_candidates[]` into `telltale eval --eval-mode escalate` against a mock `httptest` LLM, proving:
    - `BuildDependencyMap` seeds edges from `chain_candidates[]`,
    - `SelectCandidates` prioritizes chained targets, and
    - the published Canonical JSON `1.3` report contains `eval_summary` with both counts and `dependency_edges[]`.
  - [x] `[MODIFY]` Living docs (present tense only): `docs/SPEC.md`, `docs/architecture/cross-file-discovery.md`, `docs/architecture/dynamic-verify.md`, `docs/architecture/contracts-and-reporting.md`, `docs/architecture/test-matrix.md`.

---

## Final Release Gate

```bash
CGO_ENABLED=1 go test -race -count=1 ./...
CGO_ENABLED=1 go test -race -count=1 ./internal/eval/... ./internal/config/... ./cmd/telltale/...
golangci-lint fmt ./... && golangci-lint run ./... && golangci-lint run --build-tags=staticacceptance ./...
bash scripts/check-acceptance.sh ./internal/report TestSARIFSchema
bash scripts/check-acceptance.sh ./cmd/telltale TestStaticE2E
bash scripts/check-acceptance.sh ./cmd/telltale TestHeldOutCorpus
bash scripts/check-test-diff.sh
```
