# Opengrep Prefilter, Sharding & Intrafile-Scope Attribution

This document specifies the soundness-critical Opengrep staging, pruning, sharding, and intrafile-scope attribution contracts implemented in `internal/opengrep/prefilter.go`, `internal/opengrep/runner.go`, `internal/opengrep/parser.go`, and `internal/extract/{python,typescript}/source_in_call.go`.

---

## 1. Sound Byte-Level Rule & Sanitizer Pruning (`internal/opengrep/prefilter.go`)

Before invoking Opengrep, `SinkAnalyzer.Analyze` runs `buildSnapshotPlan(snapshot, interfile)` purely in Go over the immutable snapshot bytes:

* **Rule-level keyword screening (`ruleMatchesBytes`, `ruleMatchesInterfileFile`):**
  * Each embedded YAML rule file declares a conservative set of syntactic sink tokens (covering every sink construct recognized by that rule). A file is a candidate for a rule only when its raw bytes contain at least one required token (or, for SQL rules in `--interfile` mode, when language-wide SQL keyword detection matches via `containsAnySQLKeyword`).
  * Rules with zero matching files in the snapshot are omitted from the staged rules directory.
* **Per-scope clause pruning (`scopeFlags`, `scanScopeFlags`, `pruneRuleYAML`):**
  * `scanScopeFlags` scans the union of candidate file bytes for literal token indicators representing optional sanitizer, exemption, or sink clauses.
  * `pruneRuleYAML` removes only clauses whose required literal tokens are provably absent across all targeted files for that rule, keeping YAML structure valid and preserving recall (verified across all embedded rule fixtures by `TestPrefilterRecallOnAllRuleFixtures`, `TestPruneRuleYAMLPreservesStructure`, and `TestPruneAndProbeYAMLValidatesWithOpengrep`).
* **`paths.include` routing & fail-open safety (`injectPathsInclude`, `safeForPathsInclude`):**
  * In intrafile mode, each staged rule receives a `paths.include` list restricted to its candidate files.
  * In `--interfile` mode, `paths.include` expands to the directed intra-repo import-graph closure (`TestDirectedImportGraphAndClosure`) around candidate sink files. If a sink file is isolated (zero import-graph neighbors), `stripInterfileOption` rewrites `taint_interfile: true` to `taint_interfile: false` for that rule so Opengrep avoids unnecessary interfile graph construction.
  * `safeForPathsInclude` rejects any candidate path that is empty or contains glob metacharacters, quotes, backslashes, or `\n`/`\r` (`*?[]{}"'\\\n\r`). When any path is unsafe, `injectPathsInclude` fails open by returning the unmodified YAML so the rule scans all files of its language rather than risking mis-routed globs.

---

## 2. Coverage Probe Rules

Because prefiltering can omit all sink rules for a language (or leave untargeted files outside every rule's `paths.include`), `appendCoverageProbeRules` emits lightweight synthetic probe rules (`python/_coverage_probe.yaml` with ID `telltale-coverage-probe-py`, and `typescript/_coverage_probe.yaml` with ID `telltale-coverage-probe-ts`) targeting every snapshot file of that language not already covered by a real staged rule:

* **Why they exist:** Every non-empty snapshot stages at least one rule (real or coverage probe), so `Analyze` always invokes Opengrep and receives complete `paths.scanned` and per-file parse-error diagnostics for every source file in the snapshot.
* **Parser handling:** `parser.go` silently drops any match whose normalized ID matches `telltale-coverage-probe-*` so probes never emit findings, sinks, or `unattributed_leads`, while still validating that every snapshot file appeared in `paths.scanned` (recording missing files as `engine_skipped`).
* **Jobs calculation:** When only coverage probes are staged (`realRules == 0`), intrafile scans force `-j 1`.

---

## 3. Interfile Sink-Existence Probe (`refineInterfilePlan`)

When `--interfile` is enabled and the snapshot contains `>= 6` files, `SinkAnalyzer.Analyze` calls `refineInterfilePlan` before the full interfile scan:

* **Rule selection & exclusions (`buildSinkProbeYAML`):** Converts candidate rules with `taint_interfile: true` into fast search-mode rules checking only whether a real AST sink exists. `env_leak.yaml` and `env-exposure` rule IDs are explicitly skipped from sink probing.
* **Minimum rule threshold:** If fewer than **4** probeable rules exist (`len(probeRules) < 4`), `refineInterfilePlan` returns immediately without spawning a probe subprocess.
* **Execution & timeout:** Runs Opengrep in non-interfile mode with `-j 1` and timeout `min(30s, commandTimeout)`.
* **Fail-open guarantee:** Any process error, non-empty `errors[]`, `skipped_rules`, or `paths.skipped` aborts pruning and retains the full candidate interfile plan untouched. Otherwise, rules with zero AST sink hits are dropped, surviving rules are narrowed to the import-graph closures of files with real hits, and `appendCoverageProbeRules` re-covers any newly untargeted files.

---

## 4. Intrafile LPT Rule Sharding (`analyzeShardedPlan`, `shardStagedRules`)

Because Opengrep parallelizes `-j` across files rather than rules, large files otherwise serialize all rules onto one CPU core. `SinkAnalyzer.Analyze` switches to sharded intrafile execution when all of the following hold:

* `!Interfile` and `effectiveJobs() > 1` (capped at `min(4, runtime.NumCPU())` and configured `Jobs`),
* `realRules >= 4` (excluding coverage probe rules),
* `plan.totalYAML >= 128 KiB`, and
* `partitionPlanFiles(snapshot, snapshot.Files)` finds at least one snapshot source file `>= 64 KiB` (`largeFileShardBytes`, inspected across all `snapshot.Files`, not only targeted files).

When triggered:

* **Per-language LPT partitioning:** Rules are partitioned **per language** (`python`, `typescript`) into up to `min(jobs, 4)` deterministic shards using longest-processing-time (LPT) greedy assignment by YAML byte size (descending size, ascending path tie-break; each shard sorted by path). Mixed Python + TypeScript/JavaScript repositories can therefore produce up to `2 * min(jobs, 4)` shard groups.
* **Work scheduling:** `(largeFile, ruleShard)` pairs are scheduled largest-first alongside batched small files (`smallFileBatchSize = 256`) across a bounded worker pool of `jobs` `-j 1` Opengrep invocations.
* **Deterministic merge & partial diagnostics:** `mergeResults` merges and deduplicates matches, `FilesSkipped` (`engine_skipped`), `ParseErrors`, and `EngineWarnings` deterministically. Fatal subprocess errors abort the scan (exit `2`), while per-shard file skips and parse errors are collected into coverage diagnostics (`coverage_complete: false`) rather than aborting other shards.

---

## 5. Preflight Staging Policy

`SinkAnalyzer.Preflight` validates the Opengrep binary version (`>= 2.0.0, < 3.0.0`) and runs embedded `.py`, `.ts`, and `.js` micro-fixtures (plus a two-file interfile micro-fixture when `--interfile` is enabled).

* To avoid parsing and compiling ~2 MiB of YAML on every CLI invocation, `stagePreflight` stages **only** `python/fs_read.yaml` and `typescript/fs_read.yaml` (pruned with empty `scopeFlags{}`), exercising the Python and TS/JS taint engines end-to-end.
* Full validation of all **48 embedded YAML files / 64 rule entries** runs in the static acceptance suite (`TestEmbeddedRulesValidAndSmokeScan` in `internal/opengrep/rules_validation_test.go`) and via `opengrep validate ./internal/opengrep/rules && opengrep test ./internal/opengrep/rules`.

---

## 6. Default `--taint-intrafile` & Intrafile-Scope Attribution

Every Opengrep invocation (`runner.go`) passes `--taint-intrafile` by default so Opengrep tracks taint across helper calls within the same file:

* **Trace & metadata extraction (`parser.go`):**
  * `TaintTrace` retains repository-relative `source`, `through`, and `sink_in_call` spans (capped at trace depth 32 and 64 nodes per match; filtered to snapshot manifest paths).
  * `SourceCalls` retains repository-relative `source_in_call` spans identifying where a caller passed a tainted argument into an intra-file helper.
  * `SinkParams` retains `parameter` spans observed inside `sink_in_call` frames.
  * Decoded JSON arrays are capped at `1<<20` records per array, and `env-exposure` matches without a metavariable source substitute `EnvSourceLabel = "environment"` as `TaintedParameter`.
* **Handler-scope attribution (`internal/extract/{python,typescript}/source_in_call.go`, `internal/extract/extract.go`):**
  * Extractors use `SourceCalls`, `SinkParams`, and `HandlerSpan` to map intra-file helper sinks back to the enclosing MCP tool or resource handler and its exact parameter name (suppressing false attribution to unrelated handlers or sibling parameters in the same file).
  * When a tainted sink cannot be resolved to a valid parameter or span during attribution, the extractor records a synthetic `unresolved_taint_parameter` or `unresolved_sink_span` `ParseError` under `engine: "opengrep"` so `coverage_complete` reflects the gap.

---

## 7. Test Coverage

* **Prefilter & pruning:** `TestPrefilterRecallOnAllRuleFixtures`, `TestPruneRuleYAMLPreservesStructure`, `TestSinkProbeYAMLBuildsAllTaintRules`, `TestHasPyLiteralCollectionReassign`, `TestPrunePreservesWeakGuardJoinResolveExemption`, `TestDirectedImportGraphAndClosure`, `TestEffectiveJobsForSmallSnapshots` (`internal/opengrep/prefilter_test.go`), and `TestPruneAndProbeYAMLValidatesWithOpengrep` (`internal/opengrep/prefilter_acceptance_test.go`).
* **Sharding, flags & rules:** `TestRuleShardGroupsPartition`, `TestMergeResultsDeterministic`, `TestAnalyzeShardedLargeFile`, `TestMergeResultsDeduplicatesMatches`, `TestAnalyzeShardedOverallTimeout`, `TestOpengrepArgsIncludeTaintIntrafile`, `TestEmbeddedRulesMetadata`, `TestShardingHelpersAndBounds` (`internal/opengrep/runner_test.go`), and `TestEmbeddedRulesValidAndSmokeScan` (`internal/opengrep/rules_validation_test.go`).
