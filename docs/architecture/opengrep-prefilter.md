# Opengrep Prefilter, Sharding & Intrafile-Scope Attribution

This document specifies the soundness-critical Opengrep staging, pruning, sharding, and intrafile-scope attribution contracts implemented in `internal/opengrep/prefilter.go`, `internal/opengrep/runner.go`, `internal/opengrep/parser.go`, and `internal/extract/{python,typescript}/source_in_call.go`.

---

## 1. Sound Byte-Level Rule & Sanitizer Pruning (`internal/opengrep/prefilter.go`)

Before invoking Opengrep, `SinkAnalyzer.Analyze` runs `buildSnapshotPlan(snapshot, interfile)` purely in Go over the immutable snapshot bytes:

* **Rule-level keyword screening (`ruleMatchesBytes`, `ruleMatchesInterfileFile`):**
  * Each embedded YAML rule file declares a conservative set of syntactic sink tokens covering every sink construct recognized by that rule. A file is a candidate only when its raw bytes contain at least one required token (or, in `--interfile` mode, when language-wide SQL keyword detection matches via `containsAnySQLKeyword`, or when `cmd_powershell_taint.yaml` sees a TS/JS spawn/exec sink plus a PowerShell command/encoded flag alongside another TS/JS file referencing `powershell`/`pwsh`). The TypeScript/JavaScript PowerShell rule matches case-insensitive `powershell`/`pwsh` tokens and `-Command`/`-EncodedCommand` spellings. STDIO launcher rules add `StdioClientTransport` (TS/JS) and `StdioServerParameters` (Python) tokens; container-CLI argument rules add `docker`, `podman`, and `kubectl`; deserialization/SSTI/VM rules add `cloudpickle`, `joblib`, `mako`, `unsafe_load_all`, `full_load`, `read_pickle`, `node-serialize`, `unserialize`, `ejs`, `pug`, `nunjucks`, `renderString`, `pyodide`, `runPythonAsync`, `vm2`, `NodeVM`, and `isolated-vm`; and `return_secret_taint.yaml` matches when either a credential source token (`os.getenv`, `os.environ`, `process.env`, `.aws/credentials`, `serviceaccount/token`, `.env`, `id_rsa`, `credentials.json`, or `headers` + `authorization`) or a return-side sink token (`return`, `TextContent`, `CallToolResult`, or `content:`) is present, so cross-file source-only and sink-only files are both retained for interfile taint analysis.
  * Rules with zero matching files in the snapshot are omitted from the staged rules directory.
* **Per-scope clause pruning (`scopeFlags`, `scanScopeFlags`, `pruneRuleYAML`):**
  * `scanScopeFlags` scans the union of candidate file bytes for literal token indicators representing optional sanitizer, exemption, or sink clauses (TS/JS `.replace(` and `.replaceAll(` indicators retain quote-escaping sanitizer clauses).
  * `pruneRuleYAML` removes only clauses whose required literal tokens are provably absent across all targeted files for that rule, keeping YAML structure valid and preserving full recall.
* **Content-hash plan deduplication (`buildSnapshotPlan`, `pathDedup`):**
  * In intrafile mode (`interfile == false`), candidate source files are grouped by `(parser dialect, SHA-256 content hash)` where `.tsx` and `.jsx` stay distinct from `.ts` and `.js`. Each group runs Opengrep once against the lexicographically first canonical path, which is the only path entering `langFiles`, `fileData`, staged rule `paths.include` lists (compared against total pre-dedup language file counts so duplicate-only repos still narrow via `paths.include`), and shard targets.
  * In `--interfile` mode, content-hash deduplication is disabled so identical files in different directories preserve independent directory-relative import graphs and traces.
  * Result parsing maps any per-file paths back to the canonical path, then fans matches (including span/trace locations inside the same file), parse/timeout diagnostics, and `FilesSkipped` entries out to every duplicate path deterministically and deduplicated. `Snapshot.Files` and ingest budgets remain unchanged.
* **`paths.include` routing & fail-open safety (`injectPathsInclude`, `safeForPathsInclude`):**
  * In intrafile mode, each staged rule receives a `paths.include` list restricted to its candidate files.
  * In `--interfile` mode, `paths.include` expands to the directed intra-repo import-graph closure around candidate sink files. If a sink file is isolated (zero import-graph neighbors), `stripInterfileOption` rewrites `taint_interfile: true` to `taint_interfile: false` for that rule so Opengrep skips unnecessary interfile graph construction.
  * `safeForPathsInclude` rejects any candidate path that is empty or contains glob metacharacters, quotes, backslashes, or newlines (`*?[]{}"'\\\n\r`). When any path is unsafe, `injectPathsInclude` fails open by returning the unmodified YAML so the rule scans all files of its language rather than risking mis-routed globs.

---

## 2. Coverage Probe Rules

Because prefiltering can omit all sink rules for a language (or leave untargeted files outside every rule's `paths.include`), `appendCoverageProbeRules` emits lightweight synthetic probe rules (`python/_coverage_probe.yaml` with ID `telltale-coverage-probe-py`; `typescript/_coverage_probe.yaml` with ID `telltale-coverage-probe-ts`) targeting every snapshot file of that language not already covered by a real staged rule:

* **Invariant:** Every non-empty snapshot stages at least one rule (real or coverage probe), so `Analyze` always invokes Opengrep and receives complete `paths.scanned` and per-file parse-error diagnostics for every source file.
* **Parser handling:** `parser.go` silently drops matches whose normalized ID matches `telltale-coverage-probe-*` so probes never emit findings, sinks, or `unattributed_leads`, while still validating that every snapshot file appeared in `paths.scanned` (recording missing files as `engine_skipped`).
* **Jobs calculation & shared thread limiter:** When only coverage probes are staged (`realRules == 0`), intrafile scans force `-j 1` (and for `<= 4` targeted files, intrafile scans likewise cap at `-j 1`; sweep divides CPUs by worker count, clamped to `1–4`). Optional `SinkAnalyzer.Semaphore` (`*WeightedSemaphore`) bounds aggregate Opengrep thread weight across analyzers sharing it: `command` acquires the invocation's effective `-j` weight (at least 1, clamped to capacity) before spawning Opengrep and releases it on normal exit, error, or cancellation. Waiters queue FIFO, honor context deadlines while queued, and derived shard/probe/preflight analyzers inherit the same limiter.

---

## 3. Interfile Sink-Existence Probe (`refineInterfilePlan`)

When `--interfile` is enabled and the snapshot contains `>= 6` files, `SinkAnalyzer.Analyze` calls `refineInterfilePlan` before the full interfile scan:

* **Rule selection & exclusions (`buildSinkProbeYAML`):** Converts candidate rules with `taint_interfile: true` into fast search-mode rules checking only whether a real AST sink exists. `env_leak.yaml`, `return_secret_taint.yaml`, and `cmd_powershell_taint.yaml` are explicitly skipped from sink probing so parameterless env/secret-return sources and cross-file binary/flag constants are not prematurely pruned.
* **Threshold & execution:** Returns immediately without spawning a subprocess if fewer than **4** probeable rules exist (`len(probeRules) < 4`). Otherwise runs Opengrep in non-interfile mode with `-j 1` and timeout `min(30s, commandTimeout)`.
* **Fail-open guarantee:** Any process error, non-empty `errors[]`, `skipped_rules`, or `paths.skipped` aborts pruning and retains the full candidate interfile plan untouched. Otherwise, rules with zero AST sink hits are dropped, surviving rules narrow to the import-graph closures of files with hits, and `appendCoverageProbeRules` re-covers newly untargeted files.

---

## 4. Intrafile LPT Rule Sharding (`analyzeShardedPlan`, `shardStagedRules`)

Because Opengrep parallelizes `-j` across files rather than rules, large files otherwise serialize all rules onto one core. `SinkAnalyzer.Analyze` switches to sharded intrafile execution when all of the following hold:

* `!Interfile` and `effectiveJobs() > 1` (capped at `min(4, runtime.NumCPU())` and configured `Jobs`),
* `realRules >= 4` (excluding coverage probes),
* `plan.totalYAML >= 128 KiB`, and
* `partitionPlanFiles(snapshot, plan.scanFiles)` finds at least one canonical deduplicated snapshot source file `>= 64 KiB` (`largeFileShardBytes`).

When triggered:

* **Per-language LPT partitioning:** Rules partition **per language** (`python`, `typescript`) into up to `min(jobs, 4)` deterministic shards using longest-processing-time (LPT) greedy assignment by YAML byte size (descending size, ascending path tie-break; each shard sorted by path and lighter shards ordered first), yielding up to `2 * min(jobs, 4)` shards on mixed repos.
* **Work scheduling & timeout short-circuit:** `(largeFile, ruleShard)` pairs schedule largest files first, interleaving lighter shard ordinals across files so every file's lowest-cost shard runs before its heavier shards, alongside batched small files (`smallFileBatchSize = 256`) across a bounded worker pool of `jobs` `-j 1` Opengrep invocations that inherit the parent analyzer's `Semaphore`. Once a file reports an engine `Timeout` diagnostic, its remaining queued shards are skipped; concurrent shard results deduplicate to one timeout `ParseError` per path (fanned out to duplicate paths).
* **Deterministic merge:** `mergeResults` merges and deduplicates matches, `FilesSkipped` (`engine_skipped`), `ParseErrors`, and `EngineWarnings` deterministically. Structured diagnostics from accepted exit `0`/`3` valid JSON (including `Stack overflow`) and per-shard skips feed coverage diagnostics (`coverage_complete: false`) without aborting sibling shards. Fatal subprocess errors, malformed or shape-incomplete JSON, deadlines, and killed processes abort the pass with exit `2`.

---

## 5. Preflight Staging Policy

`SinkAnalyzer.Preflight` validates Opengrep version (`>= 2.0.0, < 3.0.0`) and runs embedded `.py`, `.ts`, and `.js` micro-fixtures (plus a two-file interfile micro-fixture when `--interfile` is enabled):

* To avoid parsing all embedded YAML on every CLI invocation, `stagePreflight` stages **only** `python/fs_read.yaml` and `typescript/fs_read.yaml` (pruned with empty `scopeFlags{}`), verifying both language taint engines end-to-end.
* Full validation of every embedded YAML rule file runs in the static acceptance suite (`internal/opengrep/rules_validation_test.go`) and via `opengrep validate ./internal/opengrep/rules && opengrep test ./internal/opengrep/rules`.

---

## 6. Default `--taint-intrafile` & Intrafile-Scope Attribution

Every Opengrep invocation (`runner.go`) passes `--taint-intrafile` by default so Opengrep tracks taint across helper calls within the same file:

* **Trace & metadata extraction (`parser.go`):**
  * `TaintTrace` retains repo-relative `source`, `through`, and `sink_in_call` spans (capped at depth 32 and 64 nodes per match; filtered to snapshot manifest paths).
  * `SourceCalls` retains repo-relative `source_in_call` spans where a caller passed a tainted argument into an intra-file helper; `SinkParams` retains `parameter` spans observed inside `sink_in_call` frames.
  * Decoded JSON arrays cap at `1<<20` records; `env-exposure` matches without a metavariable source substitute `EnvSourceLabel = "environment"` as `TaintedParameter`, while parameterless `secret-return-leak` matches keep an empty tainted parameter and are handled by the extractors and rule engine alongside the env-exposure family without conflating the two finding IDs.
* **Handler-scope attribution (`internal/extract/{python,typescript}/source_in_call.go`, `internal/extract/extract.go`):**
  * Extractors use `SourceCalls`, `SinkParams`, and `HandlerSpan` to map intra-file helper sinks back to the enclosing MCP tool/resource handler and exact parameter name, suppressing false attribution to sibling handlers/parameters.
  * Unresolvable taint parameters or spans cause telltale's Python/TypeScript extractors to emit synthetic `unresolved_taint_parameter` / `unresolved_sink_span` `ParseError` entries. They keep `engine: "opengrep"` for consumer compatibility even though telltale generated them, and set `coverage_complete: false` like engine-originated `PartialParsing`/`errors[]` diagnostics (see [contracts-and-reporting.md](contracts-and-reporting.md)).

---

## 7. Verification

Unit and acceptance tests for prefilter recall, YAML pruning, import-graph closures, sharding determinism, and full embedded rule validation live in `internal/opengrep/{prefilter,runner,rules_validation}*_test.go` (summarized in [test-matrix.md](test-matrix.md)).