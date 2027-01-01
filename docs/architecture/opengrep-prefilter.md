# Opengrep Prefilter, Sharding & Intrafile-Scope Attribution

This document specifies the soundness-critical Opengrep staging, pruning, sharding, and intrafile-scope attribution contracts implemented in `internal/opengrep/prefilter.go`, `internal/opengrep/runner.go`, `internal/opengrep/parser.go`, and `internal/extract/{python,typescript}/source_in_call.go`.

---

## 1. Sound Byte-Level Rule & Sanitizer Pruning (`internal/opengrep/prefilter.go`)

Before invoking Opengrep, `SinkAnalyzer.Analyze` runs `buildSnapshotPlan(snapshot, interfile)` purely in Go over the immutable snapshot bytes:

* **Rule-level keyword screening (`ruleMatchesBytes`, `ruleMatchesInterfileFile`):**
  * Each embedded YAML rule file declares a conservative set of syntactic sink tokens in `internal/opengrep/prefilter.go` covering every sink construct recognized by that rule. A file is a candidate only when its raw bytes contain at least one required token; rules with zero matching files are omitted from the staged rules directory.
  * **Interfile screening exceptions:**
    * SQL rules widen via language-wide `containsAnySQLKeyword` in `--interfile` mode.
    * `cmd_powershell_taint.yaml` retains TS/JS files with a spawn/exec sink plus a PowerShell command/encoded flag whenever another TS/JS file in the snapshot references `powershell`/`pwsh`.
    * `return_secret_taint.yaml` matches when **either** a credential-source token or a return-side sink token is present, retaining cross-file source-only and sink-only files for interfile taint analysis.
* **Per-scope clause pruning (`scopeFlags`, `scanScopeFlags`, `pruneRuleYAML`):**
  * `scanScopeFlags` scans the union of candidate file bytes for literal token indicators representing optional sanitizer, exemption, or sink clauses.
  * `pruneRuleYAML` removes only clauses whose required literal tokens are provably absent across all targeted files for that rule, keeping YAML structure valid and preserving full recall.
* **Content-hash plan deduplication (`buildSnapshotPlan`, `pathDedup`):**
  * In intrafile mode (`interfile == false`), candidate source files are grouped by `(parser dialect, SHA-256 content hash)` where `.tsx`/`.jsx` stay distinct from `.ts`/`.js`. Each group runs Opengrep once against the lexicographically first canonical path, which is the only path entering `langFiles`, `fileData`, staged rule `paths.include` lists (compared against pre-dedup language file counts so duplicate-only repos still narrow via `paths.include`), and shard targets.
  * Disabled in `--interfile` mode so identical files in different directories preserve independent directory-relative import graphs and traces.
  * Result parsing maps per-file paths back to the canonical path, then deterministically fans matches (including same-file spans/traces), parse/timeout diagnostics, and `FilesSkipped` entries out to every duplicate path with deduplication. `Snapshot.Files` and ingest budgets remain unchanged.
* **`paths.include` routing & fail-open safety (`injectPathsInclude`, `safeForPathsInclude`):**
  * Intrafile mode restricts each staged rule's `paths.include` to its candidate files.
  * `--interfile` mode expands `paths.include` to the directed intra-repo import-graph closure around candidate sink files. If a sink file is isolated (zero import-graph neighbors), `stripInterfileOption` rewrites `taint_interfile: true` to `false` for that rule so Opengrep skips interfile graph construction.
  * `safeForPathsInclude` rejects any candidate path that is empty or contains glob metacharacters, quotes, backslashes, or newlines (`*?[]{}"'\\\n\r`). When any path is unsafe, `injectPathsInclude` fails open by returning the unmodified YAML so the rule scans all files of its language.

---

## 2. Coverage Probe Rules & Shared Thread Limiter

Because prefiltering can omit all sink rules for a language (or leave untargeted files outside every rule's `paths.include`), `appendCoverageProbeRules` emits lightweight synthetic probe rules (`python/_coverage_probe.yaml` / `telltale-coverage-probe-py`; `typescript/_coverage_probe.yaml` / `telltale-coverage-probe-ts`) targeting every snapshot file of that language not already covered by a real staged rule:

* **Invariant:** Every non-empty snapshot stages at least one rule (real or coverage probe), so `Analyze` always invokes Opengrep and receives complete `paths.scanned` and per-file parse-error diagnostics.
* **Parser handling:** `parser.go` silently drops `telltale-coverage-probe-*` matches while still verifying every snapshot file appears in `paths.scanned` (recording missing files as `engine_skipped`).
* **Jobs calculation & shared thread limiter:** When only coverage probes are staged (`realRules == 0`) or `<= 4` files are targeted, intrafile scans cap at `-j 1`; `telltale-sweep` divides CPUs by worker count (clamped to `1–4`). Optional `SinkAnalyzer.Semaphore` (`*WeightedSemaphore`) bounds aggregate Opengrep thread weight across sharing analyzers: `command` acquires the effective `-j` weight (at least 1, clamped to capacity) before spawning Opengrep and releases on normal exit, error, or cancellation. Waiters queue FIFO, honor context deadlines while queued, and derived shard/probe/preflight analyzers inherit the same limiter.

---

## 3. Interfile Sink-Existence Probe (`refineInterfilePlan`)

When `--interfile` is enabled and the snapshot contains `>= 6` files, `SinkAnalyzer.Analyze` calls `refineInterfilePlan` before the full interfile scan:

* **Rule selection & exclusions (`buildSinkProbeYAML`):** Converts candidate `taint_interfile: true` rules into fast search-mode rules checking only whether a real AST sink exists. `env_leak.yaml`, `return_secret_taint.yaml`, and `cmd_powershell_taint.yaml` are excluded so parameterless env/secret-return sources and cross-file binary/flag constants are not prematurely pruned.
* **Threshold & execution:** Skips probing if `< 4` probeable rules exist. Otherwise runs Opengrep in non-interfile mode with `-j 1` and timeout `min(30s, commandTimeout)`.
* **Fail-open guarantee:** Any process error, non-empty `errors[]`, `skipped_rules`, or `paths.skipped` aborts pruning and retains the full candidate interfile plan untouched. Otherwise, rules with zero AST sink hits are dropped, surviving rules narrow to import-graph closures of hit files, and `appendCoverageProbeRules` re-covers newly untargeted files.

---

## 4. Intrafile LPT Rule Sharding (`analyzeShardedPlan`, `shardStagedRules`)

Because Opengrep parallelizes `-j` across files rather than rules, large files otherwise serialize all rules onto one core. `SinkAnalyzer.Analyze` switches to sharded intrafile execution when all of the following hold:

* `!Interfile` and `effectiveJobs() > 1` (capped at `min(4, runtime.NumCPU())` and configured `Jobs`),
* `realRules >= 4` (excluding coverage probes),
* `plan.totalYAML >= 128 KiB`, and
* `partitionPlanFiles(snapshot, plan.scanFiles)` finds at least one canonical deduplicated snapshot source file `>= 64 KiB` (`largeFileShardBytes`).

When triggered:

* **Per-language LPT partitioning:** Rules partition per language (`python`, `typescript`) into up to `min(jobs, 4)` deterministic shards via longest-processing-time (LPT) greedy assignment by YAML byte size (descending size, ascending path tie-break; each shard sorted by path with lighter shards ordered first), yielding up to `2 * min(jobs, 4)` shards on mixed repos.
* **Work scheduling & timeout short-circuit:** `(largeFile, ruleShard)` pairs schedule largest files first, interleaving lighter shard ordinals across files so every file's lowest-cost shard runs before heavier shards, alongside batched small files (`smallFileBatchSize = 256`) across `jobs` `-j 1` workers inheriting the parent `Semaphore`. Once a file reports an engine `Timeout` diagnostic, its remaining queued shards are skipped; concurrent shard timeouts deduplicate to one `ParseError` per path (fanned out to duplicates).
* **Deterministic merge:** `mergeResults` merges and deduplicates matches, `FilesSkipped`, `ParseErrors`, and `EngineWarnings` deterministically. Structured diagnostics on accepted exit `0`/`3` valid JSON and per-shard skips feed coverage diagnostics (`coverage_complete: false`) without aborting sibling shards; fatal exits, malformed/shape-incomplete JSON, deadlines, and killed processes abort the pass with exit `2`.

---

## 5. Preflight Staging Policy

`SinkAnalyzer.Preflight` validates Opengrep version (`>= 2.0.0, < 3.0.0`) and runs embedded `.py`, `.ts`, and `.js` micro-fixtures (plus a four-file interfile micro-fixture covering Python and TypeScript entry/helper pairs when `--interfile` is enabled):

* `stagePreflight` stages **only** `python/fs_read.yaml` and `typescript/fs_read.yaml` (pruned with empty `scopeFlags{}`), avoiding full YAML parsing on every CLI invocation while verifying both language taint engines end-to-end.
* Full validation of every embedded YAML rule runs in the static acceptance suite (`internal/opengrep/rules_validation_test.go`) and via `opengrep validate ./internal/opengrep/rules && opengrep test ./internal/opengrep/rules`.

---

## 6. Default `--taint-intrafile` & Intrafile-Scope Attribution

Every Opengrep invocation (`runner.go`) passes `--taint-intrafile` by default so Opengrep tracks taint across helper calls within the same file:

* **Trace & metadata extraction (`parser.go`):**
  * `TaintTrace` retains repo-relative `source`, `through`, and `sink_in_call` spans (capped at depth 32 and 64 nodes per match; filtered to snapshot manifest paths).
  * `SourceCalls` retains repo-relative `source_in_call` spans where a caller passed a tainted argument into an intra-file helper; `SinkParams` retains `parameter` spans inside `sink_in_call` frames.
  * Decoded JSON arrays cap at `1<<20` records; parameterless `env-exposure` matches substitute `EnvSourceLabel = "environment"` as `TaintedParameter`, while parameterless `secret-return-leak` matches keep an empty tainted parameter and stay separate from `ENV-VARIABLE-EXPOSURE`.
* **Handler-scope attribution (`internal/extract/{python,typescript}/source_in_call.go`, `internal/extract/extract.go`):**
  * Extractors use `SourceCalls`, `SinkParams`, and `HandlerSpan` to map intra-file helper sinks back to the enclosing MCP surface and exact parameter name, suppressing false attribution to sibling handlers/parameters.
  * Unresolvable taint parameters or spans emit extractor-generated `unresolved_taint_parameter` / `unresolved_sink_span` `ParseError` entries under `engine: "opengrep"`, setting `coverage_complete: false` (see [contracts-and-reporting.md](contracts-and-reporting.md)).

---

## 7. Verification

Unit and acceptance tests for prefilter recall, YAML pruning, import-graph closures, sharding determinism, and full embedded rule validation live in `internal/opengrep/{prefilter,runner,rules_validation}*_test.go` (summarized in [test-matrix.md](test-matrix.md)).