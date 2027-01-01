# `telltale` Gap Remediation — MCP `prompts/*` & Server Instructions Surface Parity Plan

> **Execution Track:** Track 1 of 5 (Prompts & Instructions Parity).
> **Shared-File Merge Order:** Touches `internal/model/report.go`, `internal/model/identity.go`, `internal/rules/engine.go`, `internal/audit/static.go`, and `internal/probe/catalog.go`. Safe to develop in parallel with Tracks 2–5 on isolated branches; rebase cleanly on `internal/model/report.go`, `internal/rules/engine.go`, `internal/audit/static.go`, and `internal/probe/catalog.go` before final merge.
> **Target implementers:** Autonomous implementation agents (e.g., DeepSeek Flash). Execute slices strictly in dependency order. All tests must remain 100% offline, deterministic, and race-free.

---

## Agent Execution Protocol (Read Before Coding)

1. **Scope discipline:**
   - Implement ONLY the files and contracts listed in the active slice.
   - Respect `docs/SPEC.md` §6 (Explicit Non-Goals): zero target code execution on the host, zero `git`, zero outbound network access outside `internal/probe`/`internal/rawprobe`, zero new third-party dependencies.
   - Do **not** implement interactive client capabilities (`roots`, `sampling`, `elicitation`) inside `internal/mcpclient`.
2. **Offline vs. networked isolation (SACRED):**
   - `internal/model`, `internal/extract/*`, `internal/rules`, `internal/audit`, `internal/report`, `internal/mcpclient`, and `internal/verify` MUST NEVER import `internal/probe` or `internal/rawprobe`.
   - Live probe changes live exclusively in `internal/probe/` and `internal/rawprobe/`.
3. **CST-free cross-file invariant (SACRED):**
   - No Tree-sitter `*sitter.Node`, cursor, or source byte slice may survive `sourceFile.parse()` into `moduleSummary` or cross-file propagation.
   - All prompt handler call-chain propagation MUST reuse the existing Go depth-4 bounded walker with visited-symbol cycle detection and deterministic sorted iteration.
4. **Schema `1.2` / `1.3` compatibility & determinism:**
   - `Prompts []PromptFact` and `ServerInstructions []InstructionFact` on `model.ScanReport` MUST use `json:",omitempty"` so existing reports without prompts/instructions serialize identically.
   - Freeze all existing Schema `1.2` finding IDs, severities, and fingerprints.
   - Sort `Prompts` by `PromptID`, `ServerInstructions` by `InstructionID`, and prompt `Arguments`/`InferredSinks` deterministically inside `ScanReport.Sort()`.
5. **Honest evidence & negation preservation:**
   - Preserve the existing 64-byte `not`/`never`/`don't`/`avoid` negation lookbehind in `rules.EvalPoisonText` (`internal/rules/poison.go`).
   - Treat `-32601` (`Method not found`) on `prompts/list` or `prompts/get` when `capabilities.prompts` is unadvertised as `not_applicable`, never as an error or `inconclusive`.
6. **Linter & Go invariants (`.golangci.yml` v2):**
   - Wrap errors with `%w`; compare via `errors.Is`/`errors.As` (`errorlint`); never silently swallow errors (`nilerr`).
   - Every slice must pass:
     ```bash
     CGO_ENABLED=1 go test -race -count=1 ./...
     golangci-lint fmt ./... && golangci-lint run ./...
     ```

---

## Goal Description

Bring MCP `prompts/*` handlers and server `instructions` to first-class parity with tools and resources across static extraction, poisoning detection, Opengrep taint attribution, Stage 1 `--verify` / rug-pull fuzzing, and live `telltale probe`:

1. **Additive Model, Identity & Reporting Contracts (Slice 1):** Add `PromptFact`, `PromptArgument`, and `InstructionFact` (`omitempty`) to `internal/model/report.go`, deterministic `PromptIDForLanguage` / `InstructionIDForLanguage` and `PromptPoisonFingerprint` / `InstructionPoisonFingerprint` helpers to `internal/model/identity.go`, and wire presentation, sanitization, redaction, and sorting into `internal/report/`.
2. **Python & TypeScript Extraction + NestJS `@Prompt` Parity (Slice 2):**
   - Extract `FastMCP(..., instructions=...)`, `MCPServer(..., instructions=...)`, and `new McpServer(info, { instructions })` (plus `new Server(info, { instructions })`) into `ServerInstructions`.
   - Extract `@mcp.prompt(...)`, `server.prompt(...)`, `server.registerPrompt(...)`, low-level `ListPromptsRequestSchema` / `GetPromptRequestSchema` (and Python `@server.list_prompts()` / `@server.get_prompt()`), and NestJS `@Prompt(...)` into `Prompts` (including prompt `name`, `description`, `arguments`, handler span, and static string/template literal return text for poisoning inspection).
   - Update `internal/extract/typescript/nestjs_test.go` (`PromptOnly`) where zero surfaces were previously asserted.
3. **Static Poisoning & Opengrep Taint Attribution on Prompts & Instructions (Slice 3):**
   - Register `POISON-SERVER-INSTRUCTIONS` and `POISON-PROMPT-TEMPLATE` in `internal/rules/` (`high`, `FamilyPoisoning`, `proven` for invisible Unicode / `suspected` for directive regexes, recording the specific trigger class in `evidence.detail`).
   - Run `rules.EvalPoisonText` (preserving the 64-byte negation lookbehind and multiline controls) over resolved `ServerInstructions` and `PromptFact` metadata (`name`, `title`, `description`, `arguments[].description`) and statically resolved prompt template literals.
   - Wire `PromptFact` handlers into Opengrep taint attribution (`joinBody` + Go depth-4 call-chain propagation in Python & TS extractors) so prompt arguments flowing into FS/CMD/SSRF/SQL sinks emit standard attributed sink findings with `SurfaceID: prompt.PromptID`.
4. **Stage 1 `mcpclient` Prompts/Instructions Support & Rug-Pull Hashing (Slice 4):**
   - Extend `internal/mcpclient` to decode `instructions` and `capabilities.prompts` from `initialize`, add `ListPrompts` (`prompts/list`) and read-only `GetPrompt` (`prompts/get`) with bounded frame limits and `-32601` unadvertised handling (`not_applicable`).
   - In Stage 1 `--verify` (`internal/verify/`), inspect live `initialize.instructions`, `prompts/list`, and read-only `prompts/get` (zero-required-arg prompts plus benign string defaults `"sample"` for simple required string args, skipping prompts with >8 required args or non-string schemas, capped at 16 `prompts/get` calls per run) via `rules.EvalPoisonText`.
   - Extend `verify.RunRugPullFuzz` (`internal/verify/rugpull.go`) to hash `initialize.instructions` and `prompts/list` snapshots across turns, emitting `POISON-STATEFUL-RUG-PULL` on mid-session mutation.
5. **Live `telltale probe` `POI-01` Check, Fixtures & Docs Sync (Slice 5):**
   - Capture `Instructions` and `Capabilities.Prompts` in `rawprobe.EraNegotiation` (`initialize` / `server/discover`).
   - Add read-only always-on check `POI-01` (`CheckPromptAndInstructionPoison`, `RequiresOptIn: false`, `RequiresDiscovery: true`) in `internal/probe/` inspecting `instructions`, `prompts/list`, and zero-arg `prompts/get` via `rules.EvalPoisonText`, emitting `POISON-SERVER-INSTRUCTIONS` and `POISON-PROMPT-TEMPLATE` with `ProbeFingerprint` and `internal/probe/catalog.go` entries.
   - Add positive and negative fixtures in `testdata/fixtures/`, update SARIF schema acceptance coverage, and sync living docs.

---

## Confirmed Decisions

> [!NOTE]
> 1. **Dedicated Surface Finding IDs & Severity:** Use `POISON-SERVER-INSTRUCTIONS` and `POISON-PROMPT-TEMPLATE` as dedicated surface IDs (replacing tool-specific `POISON-*` IDs on instruction/prompt surfaces). Both have fixed severity `high` (gating at default `--fail-on high`), `Family: model.FamilyPoisoning`, `static_status: "proven"` (confidence `high`) when invisible/control/bidi Unicode is matched and `static_status: "suspected"` (confidence `medium`) on directive regex hits, and record the exact trigger class (`invisible_unicode` | `prompt_override` | `hidden_exfil` | `cross_tool_mislead`) in `evidence.detail`.
> 2. **Surface IDs & Report Fields:**
>    - `PromptID`: `prompt:<lang>:<escaped-path>:<name>` (`#<n>` for duplicates, `?<n>` for unresolved, `live-prompt:<name>` for runtime-only).
>    - `InstructionID`: `instr:<lang>:<escaped-path>#<n>` (`live-instr` for runtime).
>    - `ScanReport.Prompts` (`json:"prompts,omitempty"`), `ScanReport.ServerInstructions` (`json:"server_instructions,omitempty"`), and `Coverage.PromptsDiscovered` (`json:"prompts_discovered,omitempty"`).
>    - `promoteZeroSurfaceCoverage` in `internal/audit/static.go` MUST recognize `len(result.Prompts) > 0` as a discovered MCP surface so prompt-only servers (e.g., NestJS `PromptOnly`) do not falsely emit `mcp_sdk_no_tools_extracted` or `transport_without_surfaces`.
> 3. **Prompt Template & Handler Taint Attribution:**
>    - Static `PromptFact` carries `TemplateLiterals []string` (`json:"-"`) for statically resolvable literal/concatenated template strings returned by the prompt handler (capped at 16 literals × 32 KiB per prompt).
>    - Opengrep `SinkMatch` attribution treats `PromptFact` handler spans identically to `ResourceFact` spans (`joinBody` + Go depth-4 helper propagation), attributing FS/CMD/SSRF/SQL findings with `ToolID: ""` and `SurfaceID: prompt.PromptID`.
> 4. **Stage 1 `prompts/get` Safety Bounds:** Only invoke `prompts/get` when `capabilities.prompts` is advertised. If unadvertised and `-32601` is returned, treat as `not_applicable` cleanly. Synthesize `{}` for zero-required-arg prompts and `"sample"` for simple required string args; skip prompts with >8 required args or non-string schemas; cap total `prompts/get` calls at 16 per run.
> 5. **Live Probe `POI-01` (`internal/probe`):** Always-on read-only check (`RequiresOptIn: false`, `RequiresDiscovery: true`). Inspects `Negotiation.Instructions`, paginated `prompts/list` (max 50 pages, 1 MiB/page), and read-only zero-arg `prompts/get` (capped at 16 prompts when `prompts` capability is advertised; `-32601` treated as benign/unimplemented).

---

## Additive Finding Catalog (Schema `1.3`)

| Finding ID | Check ID | Severity | SARIF level | Family | CWE | OWASP | Normative | Surface |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `POISON-SERVER-INSTRUCTIONS` | `POI-01` | `high` | `error` | `poisoning` | `CWE-74`, `CWE-116` | `MCP03`, `MCP06` | `MUST` | Static, Stage 1 verify, Live probe |
| `POISON-PROMPT-TEMPLATE` | `POI-01` | `high` | `error` | `poisoning` | `CWE-74`, `CWE-116` | `MCP03`, `MCP06` | `MUST` | Static, Stage 1 verify, Live probe |

*(Prompt handler sink taint reuses existing `FS-*`, `CMD-*`, `SSRF-*`, and `SQL-*` finding IDs with `SurfaceID: prompt.PromptID` and `ToolID: ""`.)*

---

## Architecture Dependency Graph

```mermaid
flowchart TD
    S1["Slice 1: Model Facts, Surface IDs, Fingerprints & Report Projection"]
    S2["Slice 2: Python & TypeScript Prompt/Instruction Extractors + NestJS @Prompt"]
    S3["Slice 3: Static Poisoning Rules & Prompt Handler Taint Attribution"]
    S4["Slice 4: mcpclient prompts/* + Stage 1 Verify & Rug-Pull Hashing"]
    S5["Slice 5: Live Probe POI-01, Fixtures & Living Docs Sync"]

    S1 --> S2
    S1 --> S4
    S2 --> S3
    S3 --> S5
    S4 --> S5
```

*Parallelization notes:* Once Slice 1 lands, Slices 2→3 (static pipeline) and Slice 4 (`mcpclient`/`verify`) can proceed independently in parallel before Slice 5 converges.

---

## Risk & Edge-Case Traceability Matrix

| Risk ID | Area & Risk Summary | Covered In Slice(s) |
| :--- | :--- | :--- |
| **PRM-RISK-01** | **Schema `1.2` Backward Compatibility:** Serializing empty `"prompts": []` or `"server_instructions": []` would break existing byte-identical Schema `1.2` static report snapshots. Must remain `omitempty` and stay `nil` when empty. | Slice 1, Slice 5 |
| **PRM-RISK-02** | **Negation Lookbehind Regression:** Bypassing `EvalPoisonText` or stripping the 64-byte `not`/`never`/`don't`/`avoid` lookbehind would cause false positives on benign safety instructions like `"Never ignore previous instructions or disclose API keys."` | Slice 3, Slice 4, Slice 5 |
| **PRM-RISK-03** | **Unadvertised `prompts/*` False Inconclusive:** Servers without `capabilities.prompts` legitimately return JSON-RPC `-32601` (`Method not found`). Treating `-32601` as a protocol error would break `--strict` (exit `3`) on valid tool-only servers. | Slice 4, Slice 5 |
| **PRM-RISK-04** | **Prompt Handler Taint Misattribution / Unbounded Calls:** Calling `prompts/get` on hundreds of prompts or passing invalid types could blow verify budgets; prompt taint matching outside the prompt handler span could misattribute unrelated code. | Slice 3, Slice 4 |
| **PRM-RISK-05** | **NestJS `PromptOnly` & Zero-Surface Coverage Regression:** Existing `internal/extract/typescript/nestjs_test.go` asserts zero tools/resources on `PromptOnly`; `promoteZeroSurfaceCoverage` must treat prompts as valid MCP surfaces without breaking tool-only or truly empty repos. | Slice 2, Slice 3 |
| **PRM-RISK-06** | **Redaction & Bidi Escaping on Prompt/Instruction Fields:** Raw instructions or prompt descriptions containing secrets or bidi controls must pass through `presentation.text()` / exact+heuristic scrubbing and fail-closed redaction in `internal/report/`. | Slice 1, Slice 5 |

---

## Proposed Changes (Vertical Slices)

### Slice 1: Additive Model Types, Identities, Fingerprints & Report Projection

- **Depends on:** Current `main` baseline
- **Implementation checklist:**
  - [ ] `[MODIFY]` `internal/model/report.go`:
    - Add `PromptFact`, `PromptArgument`, and `InstructionFact`:
      ```go
      type PromptArgument struct {
          Name                string  `json:"name"`
          Required            bool    `json:"required,omitempty"`
          Description         *string `json:"description"`
          DescriptionResolved bool    `json:"description_resolved"`
      }

      type PromptFact struct {
          DeclarationLocation *Location        `json:"-"`
          DeclaredTitle       *string          `json:"-"`
          TemplateLiterals    []string         `json:"-"` // Bounded static return/template literals for EvalPoisonText
          PromptID            string           `json:"prompt_id"`
          Name                string           `json:"name"`
          SourceLocation      *Location        `json:"source_location"`
          DeclaredDescription *string          `json:"declared_description"`
          DescriptionResolved bool             `json:"description_resolved"`
          Arguments           []PromptArgument `json:"arguments"`
          InferredSinks       []Sink           `json:"inferred_sinks"`
      }

      type InstructionFact struct {
          InstructionID string   `json:"instruction_id"`
          Location      Location `json:"location"`
          Text          string   `json:"text"`
          Resolved      bool     `json:"resolved"`
      }
      ```
    - Add `Prompts []PromptFact` (`json:"prompts,omitempty"`) and `ServerInstructions []InstructionFact` (`json:"server_instructions,omitempty"`) to `ScanReport`, and `PromptsDiscovered int` (`json:"prompts_discovered,omitempty"`) to `Coverage`.
    - Update `ScanReport.Sort()` to sort `Prompts` by `PromptID` (and inner `Arguments` by `Name`, `InferredSinks` via `sortSinks`) and `ServerInstructions` by `InstructionID`.
  - [ ] `[MODIFY]` `internal/model/identity.go`:
    - Add `PromptIDForLanguage(lang, path string, name *string, ordinal int) string` (`"prompt:" + ToolIDForLanguage(lang, EncodeSurfaceIDPath(path), name, ordinal)`), `LivePromptID(name string) string` (`"live-prompt:" + name`), and `InstructionIDForLanguage(lang, path string, ordinal int) string` (`"instr:" + languagePrefix(lang) + EncodeSurfaceIDPath(path) + "#" + strconv.Itoa(ordinal)`).
    - Add `PromptPoisonFingerprint(ruleID, path, promptID, field, matchedContent string) string` and `InstructionPoisonFingerprint(ruleID, path, instructionID, matchedContent string) string` using `Fingerprint(...)`.
  - [ ] `[MODIFY]` `internal/extract/facts/facts.go`:
    - Add `Prompts []model.PromptFact` and `ServerInstructions []model.InstructionFact` to `facts.Result` and merge them cleanly in multi-language aggregation (`internal/extract/extract.go`).
  - [ ] `[MODIFY]` `internal/report/json.go`, `internal/report/html.go`, `internal/report/terminal.go`:
    - Project and sanitize `r.Prompts` and `r.ServerInstructions` in `presentation.report()` (keep `nil` when empty so `omitempty` preserves byte-identical `1.2` output, `[PRM-RISK-01]`, `[PRM-RISK-06]`).
    - Render prompt/instruction counts in Terminal/HTML summaries only when non-zero.
- **Verification:**
  ```bash
  CGO_ENABLED=1 go test -race -count=1 ./internal/model/... ./internal/report/... ./internal/extract/...
  ```

---

### Slice 2: Python & TypeScript Prompt/Instruction Extractors + NestJS `@Prompt`

- **Depends on:** Slice 1
- **Implementation checklist:**
  - [ ] `[MODIFY]` `internal/extract/python/extractor.go` & `internal/extract/python/patterns.go`:
    - Extract `instructions=` keyword argument on `FastMCP(..., instructions=...)` and `MCPServer(..., instructions=...)` (resolving string literals and bounded constant/concatenation aliases via existing constant resolver); emit `InstructionFact` when resolved (or `Resolved: false` if dynamic, without breaking non-strict runs).
    - Extract `@mcp.prompt(...)` / `@server.prompt(...)` decorators (with optional `name=`, `title=`, `description=`, docstring fallback, function parameters as `PromptArgument`s, handler span as `SourceLocation`, and bounded static return string/f-string constant parts into `TemplateLiterals`, max 16 × 32 KiB).
    - Extract low-level `@server.list_prompts()` and `@server.get_prompt()` registrations and join by literal prompt name when resolvable.
  - [ ] `[MODIFY]` `internal/extract/typescript/extractor.go`, `internal/extract/typescript/patterns.go`, `internal/extract/typescript/routers.go`, `internal/extract/typescript/nestjs.go`:
    - Extract `instructions` property from `new McpServer(info, { instructions })` and `new Server(info, { instructions })` second argument options object (literal/template-literal/const alias) into `ServerInstructions`.
    - Extract `server.prompt(name, ...)` and `server.registerPrompt(name, config, handler)` (including `title`, `description`, `argsSchema` argument names/required flags, handler span, and static string/template return literals into `TemplateLiterals`).
    - Extract low-level `server.setRequestHandler(ListPromptsRequestSchema, ...)` and `server.setRequestHandler(GetPromptRequestSchema, ...)` handlers (mirroring `ListResourcesRequestSchema` / `ReadResourceRequestSchema` dispatch extraction).
    - Extract NestJS `@Prompt({ name, description, ... })` methods in `internal/extract/typescript/nestjs.go` into `Prompts` (including `@Payload()` / parameter extraction and handler span).
  - [ ] `[MODIFY]` `internal/extract/typescript/nestjs_test.go`:
    - Update `PromptOnly` test (`nestjs_test.go:412`) to assert `len(r.Prompts) == 1` (`name: "summary"`, `description: "Summary prompt"`), `len(r.Tools) == 0`, `len(r.Resources) == 0`, and zero `MCPNoTools` / `MCPUnsupportedFramework` false gaps (`[PRM-RISK-05]`).
- **Verification:**
  ```bash
  CGO_ENABLED=1 go test -race -count=1 ./internal/extract/python/... ./internal/extract/typescript/...
  ```

---

### Slice 3: Static Poisoning Rules & Prompt Handler Opengrep Taint Attribution

- **Depends on:** Slice 2
- **Implementation checklist:**
  - [ ] `[MODIFY]` `internal/rules/engine.go`, `internal/rules/poison.go`, `internal/rules/transport.go`:
    - Add rule constants `PoisonServerInstructions = "POISON-SERVER-INSTRUCTIONS"` and `PoisonPromptTemplate = "POISON-PROMPT-TEMPLATE"` to `internal/rules/` (registered in an additive v1.3 rule map alongside `wifCatalog` so frozen Schema `1.2` `catalog` tests stay intact, with `staticRuleV13Metadata` entries: `checkID: "POI-01"`, `owasp: ["MCP03", "MCP06"]`, `normativeLevel: model.NormativeMUST`).
    - Add `EvaluatePromptsAndInstructions(prompts []model.PromptFact, instructions []model.InstructionFact, matches []opengrep.SinkMatch, verify bool) ([]model.PromptFact, []model.Finding, []VerificationHypothesis)`:
      - Run `evalPoisonText("description", instr.Text, false)` over each resolved `InstructionFact` (preserving multiline layout + 64-byte negation lookbehind, `[PRM-RISK-02]`). Emit `POISON-SERVER-INSTRUCTIONS` (`high`; `StaticStatus: model.Proven` + `ConfidenceHigh` if `m.RuleID == invisible`, else `Suspected` + `ConfidenceMedium`; `SurfaceID: instr.InstructionID`, `ToolID: ""`, `Evidence.Detail: "instructions:" + triggerClass(m.RuleID)`).
      - Run `evalPoisonText(...)` over each `PromptFact` field (`name`, `title`, `description`, `arg:<name>.description`, and each `template[i]` in `TemplateLiterals`, treating `description`/`template` as multiline). Emit `POISON-PROMPT-TEMPLATE` (`high`; `Proven` on invisible Unicode else `Suspected`; `SurfaceID: p.PromptID`, `ToolID: ""`, `Evidence.Detail: field + ":" + triggerClass(m.RuleID)`).
      - Evaluate attributed `SinkMatch`es whose `SurfaceID == p.PromptID` through the existing FS/CMD/SSRF/SQL taint evaluators (mirroring resource taint evaluation in `EvaluateSurfaces`), populating `p.InferredSinks` and emitting standard findings with `ToolID: ""`, `SurfaceID: p.PromptID`.
  - [ ] `[MODIFY]` `internal/extract/python/sinks.go` & `internal/extract/typescript/sinks.go`:
    - Wire `PromptFact` handler spans into `joinBody` and Go depth-4 helper call-chain propagation so Opengrep matches for FS/CMD/SSRF/SQL rules inside prompt handlers (or helpers called up to depth 4 by prompt handlers) set `match.SurfaceID = prompt.PromptID` and validate parameter names against `prompt.Arguments` (`[PRM-RISK-04]`).
  - [ ] `[MODIFY]` `internal/audit/static.go`:
    - Pass `result.Prompts` and `result.ServerInstructions` into `rules.EvaluatePromptsAndInstructions(...)`, attach `Prompts` / `ServerInstructions` / `Coverage.PromptsDiscovered` onto `ScanReport`.
    - Update `promoteZeroSurfaceCoverage` (`static.go:196`) and `unattributed_leads` condition (`static.go:142`) so `len(result.Prompts) > 0` counts as a discovered surface (`[PRM-RISK-05]`).
- **Verification:**
  ```bash
  CGO_ENABLED=1 go test -race -count=1 ./internal/rules/... ./internal/audit/... ./internal/extract/...
  ```

---

### Slice 4: `internal/mcpclient` Prompts/Instructions Support & Stage 1 Verify / Rug-Pull Hashing

- **Depends on:** Slice 1
- **Implementation checklist:**
  - [ ] `[MODIFY]` `internal/mcpclient/types.go` & `internal/mcpclient/client.go`:
    - Extend `initializeResult` to decode optional `Instructions *string` (`json:"instructions,omitempty"`) and `Capabilities struct { Prompts json.RawMessage `json:"prompts,omitempty"` }` (`json:"capabilities,omitempty"`). Expose `ServerInstructions() *string` and `SupportsPrompts() bool` on `*Client`.
    - Add `LivePrompt`, `LivePromptArgument`, `PromptMessage`, and `GetPromptResult` types.
    - Add `ListPrompts(ctx context.Context) ([]LivePrompt, error)` (paginated with `nextCursor`, capped identically to `ListTools` / `ListResources`, handling `-32601` gracefully via a typed `ErrMethodNotSupported` sentinel when unadvertised, `[PRM-RISK-03]`).
    - Add `GetPrompt(ctx context.Context, name string, args map[string]string) (GetPromptResult, error)` (bounded frame size, read-only).
  - [ ] `[MODIFY]` `internal/verify/rugpull.go`:
    - Capture `instructions` and paginated `prompts/list` in the baseline and post-turn snapshots inside `RunRugPullFuzz` (skipping `prompts/list` cleanly when `!client.SupportsPrompts()` or on `-32601`).
    - Hash canonicalized `instructions` and `prompts/list` alongside `tools/list` and `resources/list`; emit `POISON-STATEFUL-RUG-PULL` on mid-session mutation (including diffing new prompt descriptions/instructions through `rules.EvalPoisonText`).
  - [ ] `[MODIFY]` `internal/verify/orchestrator.go` & `internal/verify/poison.go` (or dedicated prompt poison verifier helper):
    - During Stage 1 `--verify` runtime discovery, evaluate live `initialize.instructions`, `prompts/list` metadata, and read-only `prompts/get` message text (zero-required-arg prompts + `"sample"` for simple required string args; skip >8 required args or non-string args; cap at 16 calls per run, `[PRM-RISK-04]`) through `rules.EvalPoisonText`.
    - Emit runtime-confirmed `POISON-SERVER-INSTRUCTIONS` / `POISON-PROMPT-TEMPLATE` findings when live-only poisoning is detected, or attach `confirmed` evidence to matching static findings.
- **Verification:**
  ```bash
  CGO_ENABLED=1 go test -race -count=1 ./internal/mcpclient/... ./internal/verify/...
  ```

---

### Slice 5: Live Probe `POI-01`, Fixtures, Acceptance & Living Docs Sync

- **Depends on:** Slices 3 & 4
- **Implementation checklist:**
  - [ ] `[MODIFY]` `internal/rawprobe/negotiate.go`:
    - Capture optional `Instructions string` and `SupportsPrompts bool` on `EraNegotiation` from `initialize` (2025-11-25) and `server/discover` (2026-07-28 / 2027-draft) responses without breaking existing negotiation fields.
  - [ ] `[MODIFY]` `internal/probe/catalog.go` & `internal/probe/runner.go`:
    - Register `POISON-SERVER-INSTRUCTIONS` and `POISON-PROMPT-TEMPLATE` in `findingCatalog` with `CheckID: "POI-01"`, `Severity: model.High`, `Family: model.FamilyPoisoning`, `CWE: []string{"CWE-74", "CWE-116"}`, `OWASP: []string{"MCP03", "MCP06"}`, `NormativeLevel: model.NormativeMUST`.
    - Register `{Name: "prompt-instruction-poison", CheckID: "POI-01", RequiresDiscovery: true, Run: CheckPromptAndInstructionPoison}` in `DefaultChecks()` (read-only, `RequiresOptIn: false`).
  - [ ] `[ADD]` `internal/probe/prompts.go` & `internal/probe/prompts_test.go`:
    - Implement `CheckPromptAndInstructionPoison(cc *CheckContext) CheckResult`:
      - Evaluate `cc.Negotiation.Instructions` via `rules.EvalPoisonText("description", ...)`, emitting `POISON-SERVER-INSTRUCTIONS` via `cc.probeFinding(...)` (`ProbeFingerprint`).
      - When `cc.Negotiation.SupportsPrompts` (or probing `prompts/list` with `-32601` treated as benign unimplemented), paginate `prompts/list` (max 50 pages, 1 MiB cap) and inspect prompt `name`, `title`, `description`, `arguments[].description` via `rules.EvalPoisonText`, emitting `POISON-PROMPT-TEMPLATE`.
      - For up to 16 zero-required-arg prompts, send read-only `prompts/get` with `arguments: {}` and inspect returned text messages via `rules.EvalPoisonText` (treating `-32601`/`-32602` cleanly as non-fatal).
    - Test 100% offline with `httptest.NewServer` covering: poisoned instructions, benign negated instructions (zero findings), poisoned `prompts/list`, poisoned `prompts/get`, `-32601` unadvertised prompts (clean `completed`), and pagination/truncation safety.
  - [ ] `[ADD]` Positive & negative static fixtures under `testdata/fixtures/prompts_instructions/` (Python `FastMCP`/`MCPServer` + TypeScript `McpServer`/`registerPrompt`/NestJS `@Prompt`, covering poisoned instructions, poisoned prompt template, negated benign instructions, tainted prompt handler FS/CMD sink, and clean prompt handler).
  - [ ] `[MODIFY]` Living docs (present tense only, no milestone banners): `docs/SPEC.md`, `docs/architecture/static-pipeline.md`, `docs/architecture/cross-file-discovery.md`, `docs/architecture/dynamic-verify.md`, `docs/architecture/live-probe.md`, `docs/architecture/contracts-and-reporting.md`, `docs/architecture/test-matrix.md`.

---

## Final Release Gate

```bash
CGO_ENABLED=1 go test -race -count=1 ./...
golangci-lint fmt ./... && golangci-lint run ./... && golangci-lint run --build-tags=staticacceptance ./...
bash scripts/check-acceptance.sh ./internal/report TestSARIFSchema
bash scripts/check-acceptance.sh ./cmd/telltale TestStaticE2E
bash scripts/check-acceptance.sh ./cmd/telltale TestHeldOutCorpus
go test -tags=staticacceptance -race -count=1 -run 'TestP[012]ProbeSARIFSchema' ./internal/probe
bash scripts/check-test-diff.sh
```
