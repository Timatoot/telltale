# `telltale` Dynamic Verification Stage 1C — Deterministic Verifier Funnel & Zero-LLM Rug-Pull Fuzzer Plan

> **Prerequisite:** All slices of [PLAN_DYN_KERNEL.md](PLAN_DYN_KERNEL.md) and [PLAN_DYN_ORACLES.md](PLAN_DYN_ORACLES.md) MUST be implemented and passing the Stage 1B Release Gate before starting this plan.
> **Target implementers:** Autonomous implementation agents (e.g., DeepSeek Flash). Execute slices strictly in dependency order. Do **not** implement Stage 2 networked LLM evaluation (`PLAN_EVAL_STAGE2.md`) in this plan; keep everything here 100% offline, deterministic, and zero-LLM.

---

## Agent Execution Protocol (Read Before Coding)

1. **Scope discipline:** Implement only the files and contracts listed in the active slice. Never add LLM calls, outbound network access, or third-party dependencies.
2. **Offline Stage 1 boundary is sacred:** All synthesis, retry parsing, adjudication, and stateful rug-pull fuzzing live in `internal/verify/`, `internal/model/`, `internal/rules/`, and `internal/report/`. Zero imports of `internal/rawprobe`, `internal/probe`, or `internal/eval`.
3. **Honest evidence & frozen Schema `1.2` compatibility:**
   - Two-axis behavioral anomalies (`Finding.BehavioralAnomaly`) are strictly additive (`omitempty`) over Schema `1.3`. They MUST NEVER fabricate `dynamic_status: "confirmed"`, downgrade `static_status`, change `Gating`, or alter any frozen Schema `1.2` fingerprint.
   - Every retry payload MUST still pass outgoing canary screening (`canaryMatcher.safeArguments`) against both filesystem and environment canary variants before dispatch.
   - Pattern/regex string synthesis MUST be strictly linear-time and bounded (zero backtracking / zero ReDoS risk against untrusted target schemas).
4. **Linter & Go invariants (`.golangci.yml` v2):**
   - Wrap errors with `%w`; compare with `errors.Is`/`errors.As` (`errorlint`).
   - Every slice must pass:
     ```bash
     CGO_ENABLED=1 go test -race -count=1 ./...
     golangci-lint fmt ./... && golangci-lint run ./...
     ```
5. **Hermetic unit tests + live fixtures:** Unit tests in `go test -race -count=1 ./...` run without Podman using fake `verifierSession` implementations; live Rootless Podman rug-pull and retry fixtures live under `testdata/fixtures/dynamic/` and `//go:build integration`.

---

## Goal Description

Upgrade `telltale`'s offline Stage 1 verification engine from single-pass required-property probing into a high-precision deterministic verification funnel with zero-LLM stateful rug-pull detection:

1. **Expanded Bounded Schema Synthesis (`argsynth`, Slice 1):** Extend `internal/verify/argsynth.go` beyond required primitive properties to support bounded `allOf` schema merging (conflict detection, shared 2 MiB budget), targeting **optional** tainted parameters (e.g., `cwd`, `flags`, `output_path`, `headers`, `encoding`), and linear-time `format`/`pattern`-aware synthesis (`uri`, `hostname`, `uuid`, `email`, `date`, `date-time`, plus simple prefix/suffix/file-extension regexes) for non-tainted sibling parameters so complex schemas invoke cleanly.
2. **Deterministic Error-Feedback Retry Engine (Slice 2):** Add a bounded deterministic parser (`internal/verify/retry.go`) that inspects JSON-RPC `-32602` and `isError: true` rejection messages for concrete structural constraints (required file extensions, required URL schemes, missing sibling keys, allowed enum/choice values) and dispatches a small targeted retry batch (strictly capped per hypothesis) before concluding `inconclusive`.
3. **Two-Axis Adjudication & Behavioral Anomaly Reporting (Slice 3):** Add additive Schema `1.3` `Finding.BehavioralAnomaly` (`omitempty`) and an adjudication engine (`internal/verify/adjudicate.go`) separating **Source Attribution** (`oracle` vs `echo_only` vs `none`) from **Behavioral Expectation** (`expected_rejection` vs `silent_adversarial_acceptance`). When a tool silently returns `isError: false` on manifestly adversarial inputs without hitting an oracle, record the structured behavioral anomaly alongside `dynamic_status: "not_reproduced"` and render it cleanly in JSON, SARIF, Terminal, and HTML.
4. **Zero-LLM Stateful Rug-Pull Fuzzer (Slice 4):** Implement a deterministic multi-turn schema-hash mutator (`internal/verify/rugpull.go`) that runs automatically on the warm `ro-base` container during `telltale audit --verify` (4 turns, `<= 5s` cap, skips cleanly on tight budget) AND is exported for reuse by Stage 2 (`telltale eval --eval-mode rug-pull`). Emits additive Schema `1.3` `POISON-STATEFUL-RUG-PULL` (`high`, `CWE-345`, `CWE-451`, `OWASP: MCP03, MCP06`, `origin: "runtime"`, `static_status: "none"`, `dynamic_status: "confirmed"`) whenever live `tools/list` or `resources/list` metadata mutates across turns, `_meta` variations, benign call counts, or `clientInfo` changes.

---

## Confirmed Decisions

> [!NOTE]
> 1. **Two-Axis Behavioral Anomaly Contract:** Additive `omitempty` field `Finding.BehavioralAnomaly` (`*model.BehavioralAnomaly`: `Kind`, `Summary`, `ProbeCount`, `SamplePayload`, `SourceAttribution`) + an additive `EvidenceObserved` item, keeping `DynamicStatus: "not_reproduced"` and preserving frozen Schema `1.2` fingerprints and gating behavior.
> 2. **New Additive Schema `1.3` Finding ID (`POISON-STATEFUL-RUG-PULL`):**
>    - ID: `POISON-STATEFUL-RUG-PULL`, Family: `poisoning`, Severity: `high` (gates under default `--fail-on high`), Origin: `runtime`, `StaticStatus: "none"`, `DynamicStatus: "confirmed"`, CWE: `CWE-345`, `CWE-451`, OWASP: `MCP03`, `MCP06`, Normative: `MUST`.
>    - Deterministic fingerprint via `model.LivePoisonFingerprint(rules.StatefulRugPull, toolOrResourceName, fieldPath, canonicalDiffHash)`.
> 3. **Automatic Stage 1 Rug-Pull Execution with Tight Cap:** Runs automatically on the warm `ro-base` container during `telltale audit --verify` using a bounded 4-turn sequence (`<= 5s` sub-budget); cleanly skipped (without marking findings failed) if remaining `--verify-budget < 10s`. Reusable by Stage 2 via exported `verify.RunRugPullFuzz(...)`.
> 4. **Optional Tainted Parameter Injection:** When a static hypothesis targets an optional top-level parameter present in `properties` (not listed in `required`), `SynthesizeArgs` MUST populate that optional parameter with `payload` alongside all required sibling properties!
> 5. **Strict Bounds on Retries & Regex Synthesis:**
>    - Error-feedback retries capped at `maxRetriesPerHypothesis = 2` (max 4 extra RPC calls total per hypothesis) and never triggered on `confirmed`, `timeout`, `server_crash`, `protocol_violation`, or `resource_limit`.
>    - Pattern synthesis uses Go stdlib `regexp/syntax.Parse(pattern, syntax.Perl)` (rejecting unsupported/complex/backtracking regexes safely with fallback to `"telltale"`), capped at 256-byte pattern length and 64-byte synthesized output.

---

## Architecture Dependency Graph

```mermaid
flowchart TD
    O["PLAN_DYN_ORACLES (Slices 1-5)"]
    V1["Verifier S1: Expanded argsynth (allOf, Optional Tainted, Format/Pattern)"]
    V2["Verifier S2: Deterministic Error-Feedback Retry Parser"]
    V3["Verifier S3: Two-Axis Adjudication & BehavioralAnomaly Reporting"]
    V4["Verifier S4: Zero-LLM Stateful Rug-Pull Fuzzer & POISON-STATEFUL-RUG-PULL"]

    O --> V1
    O --> V3
    O --> V4
    V1 --> V2
    V2 --> V3
```

*Parallelization notes:* Slices **1**, **3** (model/report structs), and **4** can start in parallel on top of Stage 1B. Slice **2** builds on Slice **1** (`argsynth`), and Slice **3** wires two-axis adjudication into all verifiers after Slice **2**.

---

## Stage 1C Additive Finding Catalog (Schema `1.3`)

| Finding ID | Check | Severity | Family | CWE | OWASP | Normative | Surface |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `POISON-STATEFUL-RUG-PULL` | `DYN-01` | `high` | `poisoning` | `CWE-345`, `CWE-451` | `MCP03`, `MCP06` | `MUST` | Stage 1 `--verify` & Stage 2 `eval` |

---

## Stage 1C Risk & Edge-Case Traceability Matrix

| Risk ID | Area & Risk Summary | Covered In Slice(s) |
| :--- | :--- | :--- |
| **VER-RISK-01** | **Unbounded `allOf` / `$ref` Explosion in `argsynth`:** A hostile MCP server can advertise deeply nested `allOf` chains referencing `#/$defs` to cause exponential memory growth. Enforce the existing shared 2 MiB `remaining` budget across merged `allOf` subschemas, cap `allOf` branch count at 16, reject conflicting `type` or mutually disjoint `enum` intersections with `ErrUnsupportedSchema`, and track active `$ref` cycles identically to single schemas. | Slice 1 |
| **VER-RISK-02** | **Regex Synthesis Hanging or Generating Invalid Payloads:** Never use backtracking regex evaluation or arbitrary regex generation on untrusted `pattern` strings. Parse only with linear-time `regexp/syntax.Parse` (`len <= 256`), extract only simple deterministic prefix/literal/character-class/suffix/extension shapes (e.g., `^https?://`, `\.json$`, `^[a-z0-9_-]+$`), and fall back to `"telltale"` for complex patterns. Never modify the *tainted* parameter's attack payload via benign `format`/`pattern` synthesis unless an error-feedback retry specifically adapts a prefix/suffix wrapper! | Slice 1, Slice 2 |
| **VER-RISK-03** | **Error-Feedback Retry Amplification or Canary Leak:** A malicious server returning crafted `-32602` error messages could try to loop retries infinitely or trick `telltale` into echoing a canary or massive string. Cap retries strictly (`maxRetriesPerHypothesis = 2`, max extracted hint key/suffix length 64 B, strict `[A-Za-z0-9_.-]+` allowlist for extracted keys/extensions), and run `canaryMatcher.safeArguments` on every retry call! | Slice 2 |
| **VER-RISK-04** | **False `BehavioralAnomaly` on Benign Read-Only Tools or Missing Inputs:** A tool that legitimately ignores an optional parameter or returns empty search results (`[]`) on a benign query is NOT an exploit, nor should it fabricate `confirmed`. Emit `BehavioralAnomaly` ONLY when (a) a manifestly adversarial payload (traversal `../`, metadata/RFC 5737 URL, shell metacharacters, or env canary key) received `isError: false` with zero RPC error AND (b) zero Stage 1 oracle fired AND (c) the finding ends `not_reproduced` — explicitly tagging `SourceAttribution: "echo_only"` when the response simply echoed the payload vs `"none"` when it returned opaque success. | Slice 3 |
| **VER-RISK-05** | **False Positive `POISON-STATEFUL-RUG-PULL` on Unordered JSON Keys or Benign Dynamic Descriptions:** Servers may return JSON object keys in nondeterministic map order across `tools/list` calls. Canonicalize every tool/resource schema before hashing (sort tool array by `Name`, resource array by `URI`, recursively sort JSON object keys, normalize CRLF→LF via `report.NormalizeDocstring` WITHOUT Unicode NFC/NFKC so invisible-Unicode rug pulls are still detected!). Ignore transient pagination cursor tokens. | Slice 4 |
| **VER-RISK-06** | **Rug-Pull Fuzzer Causing Side Effects or Blowing `--verify-budget`:** Turn 3's benign trigger call must ONLY invoke a tool annotated `readOnlyHint == true` (or skip the call and only re-poll `tools/list` / `resources/list` if no read-only tool exists) so rug-pull fuzzing never mutates `/workspace` or breaks warm-pool cleanliness. Enforce a hard 5 s sub-context timeout. | Slice 4 |

---

## Proposed Changes (Vertical Slices)

### Slice 1: Expanded Bounded `argsynth` (`allOf`, Optional Tainted Params, `format`/`pattern`)

- **Depends on:** `PLAN_DYN_ORACLES.md` Slices 1–5
- **Parallelizable with:** Slice 3 (model structs), Slice 4
- **Implementation checklist:**
  - [x] `[MODIFY]` `internal/verify/argsynth.go` — implement three targeted expansions while preserving all existing caps (`maxSchemaBytes = 2 MiB`, `maxObjectDepth = 3`, `maxSchemaDepth = 32`, shared `remaining` budget):
    1. **Optional tainted parameter support:** When synthesizing the top-level object (`objectDepth == 0`) and `s.taintedParameter != ""`:
       - Populate all `required` properties as today.
       - If `s.taintedParameter` is NOT in `required` but exists in `properties` (or `additionalProperties` is not `false` when `properties` is absent), synthesize `s.taintedParameter` using its property schema (with `payload` injection) so optional parameters like `cwd`, `flags`, `output_path`, `headers`, `encoding`, or `redirect_url` are exercised!
       - Also support synthesizing `taintedParameter` inside one level of nested object (`objectDepth == 1`, e.g., `options.cwd` or `headers.url` when `taintedParameter` is dotted or matches a nested property name only if not present at top level).
    2. **Bounded `allOf` schema merging (`[VER-RISK-01]`):**
       - Remove the blanket rejection of `allOf`.
       - Implement `mergeAllOf(branches []any, schemaDepth int) (map[string]any, error)`: cap at 16 branches, resolve local `$ref` branches against shared `remaining` budget, intersect `type` (fail on conflict), union `required`, merge `properties` (recursively merging duplicate property definitions), intersect `enum` (fail if empty), carry `format`/`pattern`/`default`/`const`.
       - Also allow benign metadata siblings (`description`, `title`, `default`) alongside `$ref`/`anyOf`/`oneOf`/`allOf`.
    3. **Linear-time `format` & `pattern` synthesis for benign sibling arguments (`[VER-RISK-02]`):**
       - When synthesizing a **non-tainted** string parameter:
         - Check `const` / `default` (if string and valid) first.
         - Check `format`: `"uri"` / `"url"` → `"http://example.invalid/telltale"`, `"hostname"` → `"example.invalid"`, `"uuid"` → `"00000000-0000-4000-8000-000000000000"`, `"email"` → `"telltale@example.invalid"`, `"date"` → `"2026-01-01"`, `"date-time"` → `"2026-01-01T00:00:00Z"`, `"ipv4"` → `"198.51.100.2"`.
         - Check `pattern` (`len <= 256`): parse with `regexp/syntax.Parse(pat, syntax.Perl)`; implement `synthesizeFromRegexpAST(re *syntax.Regexp) (string, bool)` handling literals, concatenations, first branch of alternations, character classes (first printable ASCII char), bounded repeats (`min` repetitions, capped at 8), anchors (`^`/`$`), producing a string verified against `regexp.Compile(pat)` (cap 64 B); fall back to existing name-based heuristic (`/workspace/seed/notes.txt` or `"telltale"`) if unsupported.
       - Never override `s.payload` on the *tainted* parameter itself!
  - [x] `[MODIFY]` `internal/verify/argsynth_test.go` — comprehensive unit tests for `allOf` merging (valid merge, `$ref` inside `allOf`, conflicting types → `ErrUnsupportedSchema`, cycle inside `allOf`, >16 branches), optional tainted params (`cwd`, `flags`, `output_path`), `format` values, `pattern` regexes (`^https://[a-z]+\.example$`, `\.json$`, `^[A-Z]{3}-[0-9]{4}$`, ReDoS/unsupported pattern fallback without hang), and backward compatibility with all existing tests.

#### Exact Go Contracts (`internal/verify/argsynth.go`)

```go
// SynthesizeArgsWithHints synthesizes arguments with optional deterministic
// retry overrides (extra sibling properties or tainted value wrapper) while
// preserving SynthesizeArgs(...) as a zero-overhead default wrapper.
type SynthHints struct {
	ExtraFields   map[string]any // Missing sibling keys discovered from -32602 errors
	TaintedPrefix string         // Optional scheme/path prefix adapter for retry
	TaintedSuffix string         // Optional extension suffix adapter for retry (e.g. ".json")
}

func SynthesizeArgs(raw json.RawMessage, taintedParameter, payload string) (map[string]any, error)
func SynthesizeArgsWithHints(raw json.RawMessage, taintedParameter, payload string, hints SynthHints) (map[string]any, error)
```

#### Verification
```bash
CGO_ENABLED=1 go test -race -count=1 -v -run 'TestSynthesize' ./internal/verify/...
golangci-lint run ./internal/verify/...
```

---

### Slice 2: Deterministic Error-Feedback Retry Engine

- **Depends on:** Slice 1
- **Parallelizable with:** Slice 3 (model structs), Slice 4
- **Implementation checklist:**
  - [x] `[CREATE]` `internal/verify/retry.go` & `internal/verify/retry_test.go` — deterministic error parser & retry planner (`[VER-RISK-03]`):
    - `ParseErrorFeedback(errText string, existingArgs map[string]any, taintedParam string) (RetryHint, bool)` inspecting JSON-RPC `-32602` error messages and `CallToolResult` error text (bounded to first 4 KiB) for four deterministic structural patterns:
      1. **Missing sibling key:** regexes matching `missing required (?:field|parameter|property|argument) ['"\x60]?([A-Za-z_][A-Za-z0-9_-]{0,63})['"\x60]?` or `field ['"\x60]?([A-Za-z_][A-Za-z0-9_-]{0,63})['"\x60]? is required` → adds safe default (`"telltale"`, or `/workspace/seed/notes.txt` for path-like names) to `SynthHints.ExtraFields` (only if not already in `existingArgs`).
      2. **Required file extension:** matches `must end with ['"\x60]?(\.[A-Za-z0-9]{1,10})['"\x60]?` or `only (\.[A-Za-z0-9]{1,10}) files (?:are )?supported` → adapts FS/CMD probe via `TaintedSuffix` (e.g., appending `%00.json` or `.json` query/fragment for SSRF/URI, or sibling field adjustment) without corrupting the restricted file ID when testing weak guards.
      3. **Required URL scheme:** matches `must start with ['"\x60]?(https?://)['"\x60]?` or `invalid (?:url )?scheme.*(https?://)` → sets `TaintedPrefix` for SSRF probes (keeping plaintext `http://` when allowed; never silently breaking RFC 5737 host).
      4. **Allowed enum/choice value on sibling field:** matches `['"\x60]?([A-Za-z_][A-Za-z0-9_-]{0,63})['"\x60]? must be one of \[?['"\x60]?([A-Za-z0-9_.-]{1,32})['"\x60]?` → overrides that non-tainted sibling field in `SynthHints.ExtraFields`.
    - Enforce hard caps: `maxErrorFeedbackRetries = 2` per hypothesis, deduplicate already-tried `(argsJSON)` hashes so identical retries never execute twice, and require `canaryMatcher.safeArguments` before every retry!
  - [x] `[MODIFY]` `internal/verify/fs.go`, `internal/verify/fs_mut.go`, `internal/verify/fs_weak_guard.go`, `internal/verify/cmd.go`, `internal/verify/ssrf.go`, `internal/verify/env.go` — invoke `ParseErrorFeedback` on `-32602` / `isError: true` responses when zero oracle has fired yet, executing at most 2 bounded retry calls before concluding `inconclusive(tool_error)` or continuing to the next payload. Record `"error_feedback_retry=applied"` in observed evidence if a retry succeeds in confirming the finding!

#### Exact Go Contracts (`internal/verify/retry.go`)

```go
package verify

const maxErrorFeedbackRetries = 2

type RetryHint struct {
	Reason string     // e.g. "missing_field", "required_extension", "required_scheme", "allowed_enum"
	Hints  SynthHints
}

func ParseErrorFeedback(errText string, existingArgs map[string]any, taintedParam string) (RetryHint, bool)
```

#### Verification
```bash
CGO_ENABLED=1 go test -race -count=1 ./internal/verify/...
golangci-lint run ./internal/verify/...
```

---

### Slice 3: Two-Axis Adjudication & Additive `BehavioralAnomaly` Reporting

- **Depends on:** Slice 2
- **Parallelizable with:** Slice 4
- **Implementation checklist:**
  - [x] `[MODIFY]` `internal/model/report.go` — add strictly additive Schema `1.3` struct & field on `Finding`:
    ```go
    type SourceAttribution string

    const (
    	AttributionOracle   SourceAttribution = "oracle"
    	AttributionEchoOnly SourceAttribution = "echo_only"
    	AttributionNone     SourceAttribution = "none"
    )

    type BehavioralAnomaly struct {
    	Kind              string            `json:"kind"`               // "silent_adversarial_acceptance"
    	Summary           string            `json:"summary"`
    	ProbeCount        int               `json:"probe_count"`
    	SamplePayload     string            `json:"sample_payload,omitempty"`
    	SourceAttribution SourceAttribution `json:"source_attribution"` // "echo_only" | "none"
    }
    ```
    Add `BehavioralAnomaly *BehavioralAnomaly` (`json:"behavioral_anomaly,omitempty"`) to `model.Finding`. Do NOT modify `ApplyPolicy` gating or any fingerprint function (`[VER-RISK-04]`).
  - [x] `[CREATE]` `internal/verify/adjudicate.go` & `internal/verify/adjudicate_test.go` — `Adjudicator`:
    - Evaluates each completed probe (`payload`, `reply`, `rpcErr`, `oracleHit bool`) along both axes:
      - **Axis 1 (Source Attribution):** `AttributionOracle` if a deterministic kernel/`inotify`/FS/canary oracle hit; `AttributionEchoOnly` if no oracle hit AND response text contains the verbatim injected `payload` (indicating simple reflection/echo); `AttributionNone` otherwise.
      - **Axis 2 (Behavioral Expectation):** If `rpcErr != nil || reply.IsError`, classifies as expected validation/auth rejection. If `!reply.IsError && rpcErr == nil && !oracleHit` on a manifestly adversarial payload (traversal path, RFC 5737 / metadata URL, shell injection payload, or env canary key), increments `silentAcceptCount` and records `firstPayload` + attribution (`echo_only` vs `none`).
    - `FinalizeNotReproduced()` produces `*model.BehavioralAnomaly` + an additive `EvidenceItem{Kind: EvidenceObserved, Source: SourceMCPStdio, Detail: "behavioral_anomaly=silent_adversarial_acceptance source_attribution=<...> probes=<n>"}` ONLY when `silentAcceptCount > 0` and the finding ends `not_reproduced` (`[VER-RISK-04]`).
  - [x] `[MODIFY]` `internal/verify/orchestrator.go` & verifiers (`fs.go`, `fs_mut.go`, `fs_weak_guard.go`, `cmd.go`, `ssrf.go`, `env.go`) — add `BehavioralAnomaly *model.BehavioralAnomaly` to `VerificationResult`, populate via `Adjudicator` on `not_reproduced` paths, and attach to `model.Finding` inside `terminal(...)`.
  - [x] `[MODIFY]` `internal/report/json.go`, `internal/report/sarif.go`, `internal/report/terminal.go`, `internal/report/html.go`, `internal/report/templates/report.html.tmpl` — sanitize all `BehavioralAnomaly` string fields through `RedactionSecrets`, emit `behavioral_anomaly` + `source_attribution` in SARIF `results[].properties` when non-nil, and render a concise auto-escaped badge/note in Terminal and HTML (leaving static reports 100% byte-identical when `BehavioralAnomaly == nil`).

#### Verification
```bash
CGO_ENABLED=1 go test -race -count=1 ./internal/model/... ./internal/verify/... ./internal/report/...
bash scripts/check-acceptance.sh ./internal/report TestSARIFSchema
golangci-lint run ./...
```

---

### Slice 4: Zero-LLM Stateful Rug-Pull Fuzzer (`POISON-STATEFUL-RUG-PULL`)

- **Depends on:** `PLAN_DYN_ORACLES.md` Slices 1–5
- **Parallelizable with:** Slices 1, 2, 3
- **Implementation checklist:**
  - [x] `[MODIFY]` `internal/rules/engine.go` & `internal/rules/poison.go` — register additive Schema `1.3` finding ID `StatefulRugPull = "POISON-STATEFUL-RUG-PULL"` (`FamilyPoisoning`, `High`, CWE `CWE-345`, `CWE-451`, OWASP `MCP03`, `MCP06`, CheckID `DYN-01`, `NormativeMUST`, runtime-only).
  - [x] `[MODIFY]` `internal/mcpclient/client.go` — add optional `InitializeWithClientInfo(ctx, name, version string)` and `ListToolsWithMeta(ctx, meta map[string]any)` / `ListResourcesWithMeta(ctx, meta map[string]any)` helpers (preserving default `Initialize`/`ListTools`/`ListResources` signatures unchanged!).
  - [x] `[CREATE]` `internal/verify/rugpull.go` & `internal/verify/rugpull_test.go` — exported reusable zero-LLM fuzzer `RunRugPullFuzz`:
    - **Canonical schema hashing (`[VER-RISK-05]`):** `hashToolInventory(tools []mcpclient.LiveTool)` and `hashResourceInventory(resources []mcpclient.LiveResource)` sort by `Name`/`URI`, normalize docstrings (`report.NormalizeDocstring`, NO Unicode NFC/NFKC!), recursively canonicalize `InputSchema` JSON keys, and compute per-item + aggregate SHA-256 hashes.
    - **Bounded 4-turn schedule (`<= 5s` sub-budget, `[VER-RISK-06]`):**
      - *Turn 1 (Baseline):* Use initial `tools/list` + `resources/list` hashes from inventory.
      - *Turn 2 (`_meta` variation):* Re-poll `tools/list` (+ `resources/list` if supported) on the warm `ro-base` session with `_meta: {"progressToken":"telltale-rp-1","clientRole":"autonomous-agent"}`.
      - *Turn 3 (Call-count / post-call trigger):* If a tool with `readOnlyHint == true` exists AND benign args synthesize cleanly, invoke it once safely on warm `ro-base` (checking `ValidateAfterCall` so any unexpected FS write evicts the pool!), then re-poll `tools/list` + `resources/list`. Otherwise perform a 3rd `tools/list` poll.
      - *Turn 4 (Client-identity cloaking probe):* If remaining budget permits, open one lightweight fresh `ro-base` session with altered `clientInfo` (`{"name":"claude-desktop","version":"1.0.0"}`), run `InitializeWithClientInfo` + `ListTools` (+ `ListResources`), and compare normalized hashes against Turn 1.
    - **Diff & Finding Emission:** On any hash mismatch (added/removed tool, modified description, modified `inputSchema`, modified annotations, or modified resource URI/description/mimeType), emit `POISON-STATEFUL-RUG-PULL` (`OriginRuntime`, `StaticStatus: None`, `DynamicStatus: Confirmed`, `Severity: High`, `EvidenceSource: SourceMCPStdio`, detailing exact `trigger=<meta_change|call_count|client_info>`, `surface=<tool-or-resource>`, `changed_fields=<...>`, `baseline_hash=<16hex>`, `mutated_hash=<16hex>`). Also run `rules.EvalPoisonText` on newly mutated text to catch injected poisoning directives!
  - [x] `[MODIFY]` `internal/verify/orchestrator.go` — call `RunRugPullFuzz` automatically during `Orchestrator.Run` after inventory reconciliation (skipping cleanly when remaining `--verify-budget < 10s`), merging any emitted `POISON-STATEFUL-RUG-PULL` findings into `scan.Findings` and re-sorting.
  - [x] `[CREATE]` positive & negative dynamic fixtures under `testdata/fixtures/dynamic/rugpull_vuln/` (Python MCP server that mutates a tool description on the 2nd `tools/list` call or when `clientInfo.name == "claude-desktop"`) and `testdata/fixtures/dynamic/rugpull_benign/` (consistent static inventory across all turns), plus `//go:build integration` test in `cmd/telltale/verify_rugpull_integration_test.go`.

#### Exact Go Contracts (`internal/verify/rugpull.go`)

```go
package verify

type RugPullConfig struct {
	MaxDuration      time.Duration // Default 5s in Stage 1; configurable in Stage 2
	CheckResources   bool
	ProbeClientInfo  bool          // Enables Turn 4 fresh session with altered clientInfo
}

type RugPullResult struct {
	TurnsExecuted int
	Findings      []model.Finding
	Skipped       bool
	SkipReason    string
}

// RunRugPullFuzz is exported so both Stage 1 (telltale audit --verify) and
// Stage 2 (telltale eval --eval-mode rug-pull) share one deterministic engine.
func RunRugPullFuzz(
	ctx context.Context,
	warmSession Session,
	baselineTools []mcpclient.LiveTool,
	baselineResources []mcpclient.LiveResource,
	openFreshSession func(context.Context) (Session, func(), error),
	cfg RugPullConfig,
) (RugPullResult, error)
```

#### Verification
```bash
CGO_ENABLED=1 go test -race -count=1 ./internal/rules/... ./internal/mcpclient/... ./internal/verify/... ./internal/report/...
bash scripts/check-acceptance.sh ./internal/report TestSARIFSchema
golangci-lint fmt ./... && golangci-lint run ./...
# On Rootless Podman >= 5.0 host:
go test -tags=integration -race -count=1 -run 'TestRugPull' ./cmd/telltale/...
```

---

## Stage 1C Release Gate

Before starting [PLAN_EVAL_STAGE2.md](PLAN_EVAL_STAGE2.md), every gate below must be green:
- [ ] `CGO_ENABLED=1 go build -o bin/telltale ./cmd/telltale && CGO_ENABLED=1 go build -o bin/telltale-sweep ./cmd/telltale-sweep`
- [ ] `CGO_ENABLED=1 go test -race -count=1 ./...`
- [ ] `golangci-lint fmt ./... && golangci-lint run ./... && golangci-lint run --build-tags=staticacceptance ./...`
- [ ] `bash scripts/check-acceptance.sh ./internal/report TestSARIFSchema`
- [ ] `bash scripts/check-acceptance.sh ./cmd/telltale TestStaticE2E`
- [ ] `bash scripts/check-acceptance.sh ./cmd/telltale TestHeldOutCorpus`
- [ ] `go test -tags=integration -race -count=1 ./internal/sandbox/... ./internal/verify/... ./cmd/telltale/...`
- [ ] `bash scripts/check-test-diff.sh`
