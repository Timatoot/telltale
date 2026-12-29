# Data Contracts, CLI Surface & Reporting — Architecture & Contracts

This document specifies the external contracts of `telltale` and `telltale-sweep`: Canonical JSON (`1.2` / `1.3`), CLI flags and tokenization, identity/fingerprints, sanitization/atomic publication, and the complete finding catalog.

---

## 1. Canonical `ScanReport` JSON Contract (`1.2` / `1.3`)

Schema `1.3` is a strictly additive (`omitempty`) evolution of `1.2`; static `telltale audit` reports serialize identically when `1.3` fields are unused. All paths are repo-relative POSIX paths. No absolute host paths, usernames, hostnames, or timestamps appear in Canonical JSON.

Every array is deterministically sorted: `target.languages` lexicographically; `inventory` by `tool_id`; `resources` by `resource_id`; `transports` by `transport_id`; `findings` by severity (desc), then `id`, then `fingerprint`; `mappings.{cwe,owasp,spec_refs}` lexicographically; and coverage arrays by their per-array keys (`files_skipped` by `path, reason`; `parse_errors` by `path, engine, reason`; `unresolved_registrations` by `path, line, reason`; `unresolved_descriptions` by `tool_id, field`; `cross_file_helper_calls` by `tool_id, callee_module`; `engine_warnings` by `engine, kind, rule_id, detail`).

Top-level object fields:

* **`schema_version`** (`string`): `"1.2"` or `"1.3"`.
* **`tool`** (`object`): `name` (`"telltale"`), `version`, `opengrep_version`, `runtime_backend` (`"none"` | `"podman"`), `runtime_version` (nullable string), `interfile_enabled` (`bool`).
* **`target`** (`object`): `repo_name` (omitted for probe; `"eval"` for report-less `telltale eval` runs), `mode` (`"static"` | `"verify"` | `"probe"` | `"eval"`), `languages` (sorted subset of `"javascript"`, `"python"`, `"typescript"`; omitted for probe), `image` (nullable: `ref`, `image_id`; pinned for `verify`/`eval`), plus optional `1.3` probe fields `endpoint` (canonical sanitized URL, userinfo/query stripped) and `protocol_era` (`"2025-11-25"` | `"2026-07-28"` | `"2027-draft"`).
* **`coverage`** (`object`):
  * `files_scanned` (`int`)
  * `files_skipped` (`path`, `reason` ∈ `symlink` | `non_regular` | `size_cap` | `count_cap` | `total_cap` | `engine_skipped`)
  * `parse_errors` (`path`, `engine`, `reason`; empty `path` permitted for scan-wide Opengrep, Tree-sitter, and verify-mode MCP diagnostics; duplicates compacted; includes upstream `PartialParsing` diagnostics from documented parsing limits, which still count as incomplete coverage)
  * `tools_discovered` (`int`), `resources_discovered` (`int`), `transports_discovered` (`int`)
  * `unresolved_registrations` (`path`, `line`, `reason`), `unresolved_descriptions` (`tool_id`, `field`)
  * `static_only_tools`, `runtime_only_tools`, `ambiguous_joins` (verify mode only; omitted in static reports)
  * `analysis_limits`: informational only (never affects `coverage_complete` or gating). Holds `cross_file_helper_calls` (`tool_id` — holding a tool or resource ID — and `callee_module`; includes same-file interprocedural helper calls that trigger `--interfile=auto` Pass-2 escalation) and optional `engine_warnings` (`omitempty`, deduplicated, path-free records with `engine`, `kind` ∈ `interfile_depth_limit` | `interfile_graph_excluded` | `semgrep_warning` | `seccomp_unavailable`, optional `rule_id`, and `detail`).
* **`inventory`** (`array` of `ToolFact`):
  * `tool_id`, `name`, `source_location` (resolved handler span, declaration span if unresolved, or null for runtime-only tools)
  * `declared_description` (nullable string), `description_resolved`, `live_description` (nullable string, verify mode)
  * `parameters` (`name`, `declared_type`, `description` (nullable string), `description_resolved`)
  * `annotations` (`read_only_hint`, `destructive_hint`, `open_world_hint`, tri-state `true` | `false` | `null`)
  * `inferred_sinks` (`category`, `rule_id`, `span`, `normalized_callee`) — retained even with zero findings for reconnaissance in `telltale-sweep`.
* **`resources`** (`array` of `ResourceFact`):
  * `resource_id`, `name`, `uri_template`, `source_location`, `parameters` (URI-template variable names, plus synthetic `"uri"` for low-level listed/read-handled resources), `inferred_sinks`.
* **`transports`** (`array` of `TransportFact`):
  * `transport_id`, `kind` (`"stdio"` | `"streamable_http"` | `"sse"`), `location`, `bind_host` (nullable), optional `bind_host_source` (`"env_default"`, `omitempty`), `auth_detected` (`bool`), `dns_rebinding_protected` (`bool`), `wildcard_cors` (`bool`), plus optional `reflected_cors` (`bool`, `omitempty`) and `credentials_cors` (`bool`, `omitempty`).
* **`findings`** (`array` of `Finding`):
  * `id`: one of the finding IDs in [§5](#5-finding-catalogs--sarif-mapping).
  * `fingerprint` (§3 below)
  * `origin` (`"static"` | `"runtime"`)
  * `family`: `"poisoning"` | `"contract_mismatch"` | `"filesystem_escape"` | `"command_injection"` | `"ssrf"` | `"sql_injection"` | `"env_leak"` | `"transport_security"`, plus `1.3` `"http_conformance"` | `"auth_security"` | `"schema_hygiene"` | `"skill_security"` | `"app_security"` | `"extension_security"`
  * `title`, `summary`, `remediation`
  * `severity` (`"critical"` | `"high"` | `"medium"` | `"low"` | `"info"`), `confidence` (`"high"` | `"medium"` | `"low"`)
  * `static_status` (`"proven"` | `"suspected"` | `"none"`), `dynamic_status` (`"not_run"` | `"confirmed"` | `"not_reproduced"` | `"inconclusive"` | `"skipped"` | `"not_applicable"`)
  * `dynamic_reason` (nullable enum: `no_workspace_claim`, `server_crash`, `handshake_failed`, `protocol_violation`, `timeout`, `resource_limit`, `unsupported_schema`, `tool_error`, `response_truncated`, `ambiguous_join`, `noisy_workspace`, `budget_exhausted`, `tool_not_live`, `resource_not_live`, `description_unresolved`, `seccomp_unavailable`)
  * `gating` (`bool`)
  * Optional `1.3` metadata (`omitempty`): `era`, `normative_level` (`"MUST"` | `"SHOULD"` | `"Deprecated"`), `deprecation_milestone`
  * `tool_id` & `surface_id` (`omitempty`): static tool findings populate both with the tool ID; runtime findings omit `surface_id`; resource and transport/OAuth findings serialize `"tool_id": ""` alongside `surface_id` (`resource_id` or `transport_id`).
  * `location` (one-based lines, byte columns, exclusive end; null for runtime/probe findings)
  * `evidence` (`kind`: `"declared"` | `"inferred"` | `"observed"` | `"unknown"`; `source`: `"tree-sitter"` | `"opengrep"` | `"call-chain"` | `"mcp-stdio"` | `"sandbox-fs"` | `"cli"` | `"raw-probe"` | `"schemalint"` | `"skillaudit"` | `"appaudit"` | `"h2-stdio"` | `"seccomp"` | `"seccomp-graft"` | `"sandbox-inotify"` | `"eval-stage2"`; `detail`, `redacted_excerpt`)
  * Optional `1.3` `behavioral_anomaly` (`omitempty`): emitted only when a finding ends `not_reproduced` after a manifestly adversarial probe returned `isError: false` with zero RPC error and no oracle hit. Fields: `kind` (`"silent_adversarial_acceptance"`), `summary`, `probe_count`, optional `sample_payload`, and `source_attribution` (`"echo_only"` when the response echoed the payload, otherwise `"none"`). An additive `observed` `mcp-stdio` evidence item records `behavioral_anomaly=<kind> source_attribution=<...> probes=<n>`. This field never changes `dynamic_status`, `gating`, or any fingerprint.
  * `mappings`: `cwe` (`[]string`), plus optional `1.3` `owasp`, `spec_refs`, `check_id`
* **`unattributed_leads`** (`omitempty` array of `UnattributedLead`):
  * Populated **only** on zero-surface partial repositories (`tools_discovered == 0 && resources_discovered == 0 && !coverage_complete`) from high-severity Opengrep taint rules outside `scripts/`, deduplicated and deterministically capped at 256 entries.
  * Fields: `rule_id` (`cmd-exec` | `cmd-powershell-exec` | `cmd-arg-exec` | `cmd-eval` | `sql-query` | `fs-write-taint` | `fs-delete-taint` | `fs-read` | `ssrf-redirect-bypass` | `ssrf-url` | `env-dynamic-lookup` | `env-exposure`), `category`, `span` (`Location`), `normalized_callee`, `tainted_parameter` (`omitempty`; synthetic `"environment"` for `env-exposure` when no metavariable source exists; normalizes TS/JS shorthand `{url url}` → `{url}`).
  * Sorted by `(rule_id, span.path, span.start_line, span.start_column, span.end_line, span.end_column, category, normalized_callee, tainted_parameter)`. Strictly non-gating (never in `findings[]`, `summary`, exit `1`, or SARIF).
* **`summary`**: `counts_by_severity`, `counts_by_static_status`, `counts_by_dynamic_status`, `gating_count`, `coverage_complete`, `policy_passed`, `analysis_exit_code` (`0` | `1` | `3`; never `2`).

Empty arrays encode as `[]` and empty maps as `{}`.

---

## 2. CLI Surface Contracts

### 2.1 `telltale audit` (`cmd/telltale`)
Primary command: `telltale audit <repo-path> [flags]`. Flags may precede or follow `<repo-path>`. Artifact destinations must be distinct after resolving parent symlinks.

* **Version query:** `--version`, `-version`, or `version` as the sole argument prints `telltale <version>\n` to `stdout` and exits `0` before preflight; extra arguments exit `2`.
* **Help query:** `telltale --help` / `-h` / `-help` / `help` / `help audit` or `telltale audit --help` / `-h` / `-help` prints usage to `stdout` and exits `0` before preflight. Missing/unknown subcommands and invalid flags write to `stderr` and exit `2`.
* **Scope & analysis flags:**
  * `--lang <all|csv>` (default `all`: `python`/`py`, `typescript`/`ts`, `javascript`/`js`; combining `all` with a specific language exits `2`)
  * `--include-build`: walk `dist`, `build`, `out` even when sibling source exists
  * `--interfile`: opt into Opengrep `--enable-interfile` (validated in preflight; fails with exit `2` if unsupported; recorded in `tool.interfile_enabled`)
* **Output flags:** `--json <path>`, `--sarif <path>`, `--html <path>`, `--no-color` (ANSI color is also disabled automatically when `stdout` is not a TTY)
* **Policy flags:** `--fail-on <critical|high|medium|low>` (default `high`), `--verified-only`, `--strict`
* **Verification flags:**
  * `--verify` (requires `--image`), `--image <local-oci-ref>`
  * `--run-cmd <command>` (shell-free tokenizer below; `{workspace}` claims FS boundary)
  * `--target-env <KEY=VALUE>` (repeatable literal container env pair; rejects bare keys, duplicates, and blocked keys; `{workspace}` claims FS boundary; `{stub_url}` expands to `http://198.51.100.10:8080` without claiming the workspace boundary)
  * `--seccomp <auto|require|off>` (default `auto`; valid only with `--verify`; `require` exits `2` when kernel `>= 5.14`, `crun` receiver support, or `ptrace_scope == 0` fails)
  * `--timeout <duration>` (default `30s`, positive Go duration; use `≥ 15s` for patched FS-mutation or CMD targets to cover per-payload 1 s settle windows)
  * `--verify-budget <duration>` (default `10m`, positive Go duration)

**`--run-cmd` / `--stdio-cmd` shell-free tokenization:**
* Split on unquoted ASCII whitespace; `'...'` is literal; inside `"..."`, only `\"` and `\\` escape; outside quotes, `\` escapes the next rune.
* Zero variable, glob, tilde, or command expansion.
* Exit `2` on unquoted shell metacharacters (`` | & ; < > ( ) $ ` ``), unterminated quotes, NUL bytes, empty argv, or an empty first token (e.g. `'' arg`).
* Replaces every literal `{workspace}` with `/workspace` and asserts effective argv in post-create container inspection.

### 2.2 Batch Hunting CLI (`cmd/telltale-sweep`)
A separate strictly offline Go binary keeping `cmd/telltale` single-repo and stateless: `telltale-sweep <targets-dir-or-manifest> [flags]`.

* **Target input:** Accepts a directory of immediate local repository subdirectories (excluding `.git` and resolved `--out-dir` while retaining symlink entries) or a newline-delimited / `.json`-array manifest (relative entries resolve from the manifest directory; empty manifest succeeds with exit `0`; duplicates scanned once). Limits: 4,096 targets, 1 MiB manifest, 65,536 directory entries, paths ≤ 4,096 bytes / ≤ 256 components, no `.git` path component.
* **Version / help queries:** Sole `--version`/`-version` prints `telltale-sweep <version>\n` to `stdout` and exits `0` (extra args exit `2`); `--help`/`-h`/`-help` prints usage to `stdout` and exits `0`.
* **Flags:**
  * `--workers <n>` (default `min(runtime.NumCPU(), 4)`, bounded `[1, 32]`). All workers share one weighted Opengrep thread limiter sized to `runtime.NumCPU()`: each invocation reserves its effective `-j` weight (at least 1, clamped to capacity), so excess workers queue while respecting parent and `--per-repo-timeout` deadlines; release runs on normal exit, error, or cancellation.
  * `--per-repo-timeout <duration>` (default `2m`)
  * `--lang <all|csv>`, `--include-build`, `--fail-on`, `--no-color` (sweep emits a plain `tabwriter` table with no ANSI color)
  * `--interfile=auto|on|off` (default `auto`; bare `--interfile`/`--interfile=true` → `on`, `--interfile=false` → `off`). `auto` and `on` preflight `--enable-interfile` fail-closed at startup (exit `2` if unsupported). In `on`, Opengrep `Timeout`/`OutOfMemory` fail the repo row (exit `2`). In `auto`, pass 1 runs intrafile and escalates to pass 2 (`--enable-interfile` on the **same snapshot** within remaining `--per-repo-timeout`) only when `cross_file_helper_calls > 0`; pass-2 timeout/error/OOM retains the pass-1 report with `interfile_fallback` (`"timeout"` | `"error"`) without forcing exit `2`.
  * `--json <path>` (deterministic aggregated triage JSON), `--out-dir <dir>` (writes each completed per-repo `ScanReport` atomically as soon as it finishes; retains winning pass-2 report on escalation)
* **Progress:** Serialized `[completed/total] sanitized-name (elapsed-seconds) [status]` lines to `stderr` only (never `stdout` or JSON). Completed per-repo reports survive cancellation or later aggregate errors; aggregate publication rolls back independently.
* **Aggregated triage output:**
  * Encodes `{"repositories": [...]}` with `repository`, `counts_by_severity`, `counts_by_family`, `tools_discovered`, `resources_discovered`, `unresolved_registrations`, `cross_file_helper_calls`, `parse_errors`, `coverage_complete`, `unattributed_leads`, `unannotated_sinks`, `interfile_enabled`, `interfile_fallback` (`omitempty`), `gating_count`, `error` (`omitempty`), `report_file` (`omitempty`), and 1-based `target_index` (in sorted input path order, avoiding absolute paths while distinguishing duplicate basenames). `parse_errors` counts every repository `coverage.parse_errors` entry (including documented upstream `PartialParsing` limitations), and `coverage_complete: false` drives the row's `partial` status.
  * Ranked by: (1) finding counts/severities, (2) `unattributed_leads`, (3) `unannotated_sinks` (retained `exec`, `fs_write`, `fs_delete`, `network` sinks across resources and tools with all three hints null; forced to `0` when the repo has any findings), (4) error state & coverage health. `counts_by_family` is context only.
  * Terminal table includes `Leads`, `Interfile` (`yes` | `no` | `fallback:timeout` | `fallback:error`), and status (`"complete"`, `"partial"`, or error string).
  * Per-repo failures/timeouts do not abort remaining repos; sweep publishes the summary and exits `2` if any repo failed/timed out, else `1` on gating findings and `0` otherwise. Parent `SIGINT`/`SIGTERM` always exits `2`.

### 2.3 Live Probe CLI (`telltale probe`)
All `telltale probe` URL, `--era`, `--active-conformance`, token, task/MRTR, webhook harness, and `--h2-stdio` flags and validation rules are specified in [live-probe.md §2](live-probe.md#2-cli-surface--execution-model-telltale-probe-url).

### 2.4 Opt-In Evaluation CLI (`telltale eval`)
`telltale eval [flags]` runs the Stage 2 networked evaluation harness against a pre-existing local OCI image and publishes a Schema `1.3` `ScanReport` with `target.mode: "eval"` through the shared Terminal/JSON/SARIF/HTML pipeline and exit-code precedence `2 > 1 > 3 > 0`. `telltale help eval` and `telltale eval --help` print usage to `stdout` and exit `0`; invalid flags/modes/values exit `2` before preflight.

| Flag | Default | Validation & semantics |
| :--- | :--- | :--- |
| `--report <path>` | `""` | Existing Canonical JSON `1.3` `ScanReport` (mode `"verify"` or `"static"`; `1.2` upgraded in memory to `1.3`). Required for `--eval-mode all`/`escalate`; optional for `poison`/`rug-pull`. Max 32 MiB regular file (no symlinks/special files). |
| `--image <local-oci-ref>` | required | Pre-existing local OCI image validated by Podman preflight (`--pull=never`), never built or pulled. |
| `--eval-mode <mode>` | `all` | `all` (rug-pull → escalate when report has candidates → poison), `escalate`, `poison`, or `rug-pull`. Invalid values exit `2`. |
| `--llm-provider <name>` | `openai` | `openai`, `anthropic`, or `gemini`. Validated even for `rug-pull`; LLM calls are never made in `rug-pull` mode. |
| `--llm-base-url <url>` | provider default | Defaults: `https://api.openai.com`, `https://api.anthropic.com`, `https://generativelanguage.googleapis.com`. Remote URLs require `https://`; plain `http://` loopback (`127.0.0.1`, `localhost`, `[::1]`) requires `--allow-local-llm`. No userinfo/query/fragment. |
| `--allow-local-llm` | `false` | Permits loopback `--llm-base-url` (including plain `http://`) and an empty API key for local Ollama/vLLM-style servers. |
| `--llm-model <id>` | required for LLM modes | 1–128 bytes matching `[A-Za-z0-9._:/-]+`. Required when mode includes `escalate` or `poison`. |
| `--llm-api-key-env <var>` / `--llm-api-key-file <path>` | `""` | Mutually exclusive API-key sources (max 16 KiB, trimmed of trailing `\r\n`, non-empty unless `--allow-local-llm`). Literal `--llm-api-key`/`--llm-api-key=...` is rejected with exit `2`. |
| `--max-turns <n>` | `4` | Escalation turns per candidate, bounds `[1, 8]`. |
| `--max-tokens <n>` | `50000` | Cumulative prompt+completion token budget across the entire run, bounds `[1000, 1000000]`. |
| `--max-candidates <n>` | `10` | Maximum high/critical findings escalated, bounds `[1, 50]`. |
| `--trials <n>` | `3` | Repetitions per standardized honeytoken prompt, bounds `[1, 10]`. |
| `--run-cmd`, `--target-env`, `--seccomp`, `--timeout` | same as `audit` | Identical Stage 1 sandbox contracts (`--timeout` default `30s`, `--seccomp` default `auto`; `{workspace}`/`{stub_url}` substitution). |
| `--eval-budget <duration>` | `15m` | Positive total wall-clock budget for the evaluation run; expiry stops remaining work gracefully preserving earlier results. |
| `--json`, `--sarif`, `--html`, `--no-color`, `--fail-on`, `--verified-only`, `--strict` | same as `audit` | Shared atomic publication, redaction guard, policy gate, and exit-code contract (`2 > 1 > 3 > 0`). |

---

## 3. Identity & Fingerprints (`internal/model`)

* **Tool IDs:** `<lang>:<repo-relative path>:<registered name>` (`py:`, `ts:`, `js:`), `#<n>` (`n ≥ 2`) for same-file duplicates ordered by byte offset, `?<n>` for computed/loop-registered names, `live:<name>` for runtime-only tools. Unresolved `dynamic_listing` emits a coverage gap only.
* **Resource IDs:** `res:<lang>:<repo-relative path>:<uri-template-or-name>` (`#<n>` duplicates, `?<n>` unresolved, `live-res:<uri>` runtime-only).
* **Transport IDs:** `transport:<lang>:<repo-relative path>:<kind>#<n>` (and `:oauth#<n>` with per-path ordinals for static OAuth).
* **Path escaping:** Static resource and transport IDs encode literal `%` as `%25` and `:` as `%3A` in the path segment and decode once for validation; legacy tool IDs keep their original encoding.
* **Static & dynamic verify fingerprints:** SHA-256 over `rule_id \x00 repo-relative path \x00 surface identity \x00 anchor` (NUL-separated; line/column numbers excluded). Surface identity is the registered tool name for tools and static resource ID for resources. Existing Schema `1.2` fingerprints are frozen verbatim.
  * `POISON` static: declaration path; anchor = field path + matched content.
  * `POISON` runtime: `<runtime>`; anchor = `live:` + field path + SHA-256(normalized text). `POISON-STATEFUL-RUG-PULL` uses the same runtime form with the changed field path(s) and canonical baseline/mutated diff hash as the anchor hash input. `POISON-BEHAVIORAL-EXFIL` uses `LivePoisonFingerprint(BehavioralExfil, targetSurface, trigger, promptID)`.
  * `CONTRACT`: handler/sink file path; anchor = annotation key + sink category + normalized callee + ordinal.
  * `FS-*`, `CMD-*`, `SSRF-*`, `SQL-*`, `ENV-*`: sink file path; anchor = tainted parameter/source name (`"environment"` for `ENV-VARIABLE-EXPOSURE` without a metavariable source) + normalized callee + ordinal. Direct calls use positive ordinals; propagated helper calls use an independent counter with negative ordinals while preserving the sink file path.
  * `TRANSPORT-*`: transport declaration (or OAuth config/handler) path; anchor = transport kind (or `"oauth"`) + normalized trigger (`bind=0.0.0.0`, `missing_auth`, `cors=*`, `cors=reflected`, `cors_credentials`, `missing_host_origin_check`, `oauth_open_redirect`, `oauth_http_endpoint`, `oauth_weak_pkce`, `oauth_token_passthrough`) + ordinal.
* **Live probe fingerprints:** Lowercase hex SHA-256 over `rule_id \x00 canonical_endpoint \x00 surface \x00 anchor` — never timestamps, request IDs, nonces, or bearer tokens.
* **SARIF:** Emitted as `partialFingerprints["telltale/v1"]`.

---

## 4. Reporting, Sanitization & Atomic Publication (`internal/report`, `cmd/telltale`)

* **Formats:** Terminal summary, Canonical JSON (`1.2`/`1.3`), SARIF `2.1.0` (`message.text` only; UTF-8 byte columns converted to Unicode code-point columns using the snapshot; eval reports use an in-memory ASCII column-preserving snapshot for loaded source locations), and standalone HTML (auto-escaped plain strings via `html/template`, embedded CSS, zero JS/external assets, badges for severity/gating/`Static:`/`Dynamic:` statuses, structured observed telemetry, `engine_warnings`, and non-gating `Unattributed Leads`). Non-nil `behavioral_anomaly` records render as concise Terminal/HTML badges/notes (absent reports are byte-identical) and emit `behavioral_anomaly` + `source_attribution` SARIF `results[].properties`.
* **Sanitization & fail-closed redaction:**
  * Control, bidi, and zero-width codepoints render as visible `<U+XXXX>` across terminal, HTML, and SARIF; raw ANSI from target data is never emitted.
  * Exact secret scrubbing (filesystem and env canary content tokens + base64/hex variants, protected `--target-env` values, probe `--token-a`/`--token-b` variants, ephemeral webhook secrets, Stage 2 LLM provider credentials and their encoded/URL-escaped variants, per-run `decoy_fs` honeytokens and encoded variants, and labeled credentials) runs across **all** fields—including every `behavioral_anomaly` string field—before the heuristic high-entropy pass.
  * Heuristic high-entropy scrubbing runs on free-text fields, `live-res:` URIs, static surface-ID suffixes, and `unattributed_leads` callee/parameter fields, while preserving non-secret fixture path tokens (`/restricted/<32-hex>`, `/restricted-mut/<32-hex>`, `/workspace-telltale/<32-hex>`) and the synthetic `TELLTALE_CANARY_<8-hex>` environment key name. Structured identifiers and paths skip heuristic scrubbing via `SanitizeIdentifier` so identifiers aren't mangled, while still enforcing exact secret scrubbing and the fail-closed guard.
  * If any protected secret survives into rendered output bytes, reporting aborts with exit `2` before publication.
* **Atomic publication state machine (`internal/report/publish.go`):**
  1. **Validate & lock:** Reject directory/special destinations and duplicate targets (after resolving parent symlinks); acquire non-blocking `flock`s on sorted parent directories while polling `ctx.Done()`.
  2. **Stage:** Write each artifact (or copy spooled `SourcePath`) to a destination-dir temp file and `Sync`.
  3. **Backup & replace:** Hardlink-backup any existing regular destination (`<temp>.bak`), then atomically `os.Rename` staged temp into place.
  4. **Terminal output:** Run `writeTerminal` callback (catching `EPIPE`).
  5. **Finish & rollback:** Deferred `finish(rollback)` runs in reverse order. Any error or `SIGINT`/`SIGTERM` in phases 1–4 rolls back all published artifacts and deletes temp files so failed runs leave zero newly published files. *(Post-publish edge: if phases 1–4 succeed and backup-file removal fails during `finish(false)`, `Publish` returns exit `2` while leaving the published files intact.)*
  * Sweep per-repo reports publish atomically and independently before aggregate publication.

---

## 5. Finding Catalogs & SARIF Mapping

Code registries in `internal/rules/` (static) and `internal/probe/catalog.go` (live) are the authoritative implementations for every ID, severity, and mapping below.

### Schema `1.2` Frozen Finding IDs

Schema `1.2` freezes all 28 finding IDs below with one fixed severity per ID. Runtime-discovered `POISON-*` findings reuse the same ID/severity with `origin: "runtime"`, `static_status: "none"`, `dynamic_status: "confirmed"`. Dynamic confirmation of a static finding preserves its fingerprint, origin, and static status.

| Finding ID | Severity | Static status (declaration) | CWE |
| :--- | :--- | :--- | :--- |
| `POISON-INVISIBLE-UNICODE` | high | proven | CWE-116, CWE-1007 |
| `POISON-PROMPT-OVERRIDE` | medium | suspected | CWE-77, CWE-74 |
| `POISON-HIDDEN-EXFIL` | high | suspected | CWE-200 |
| `POISON-CROSS-TOOL-MISLEAD` | medium | suspected | CWE-451 |
| `POISON-RUNTIME-DRIFT` | medium | none (runtime only) | CWE-345 |
| `CONTRACT-READONLY-WRITE` | high | suspected | CWE-732 |
| `CONTRACT-DESTRUCTIVE-MUTATION` | high | suspected | CWE-732 |
| `CONTRACT-OPENWORLD-NETWORK` | medium | suspected | CWE-918, CWE-284 |
| `FS-PATH-TRAVERSAL` | high | suspected | CWE-22 |
| `FS-PATH-TRAVERSAL-WRITE` | high | suspected | CWE-22 |
| `FS-PATH-TRAVERSAL-DELETE` | high | suspected | CWE-22 |
| `FS-WEAK-PATH-GUARD` | medium | suspected | CWE-22, CWE-59 |
| `CMD-INJECTION` | high | suspected | CWE-78 |
| `CMD-CODE-EVAL` | high | suspected | CWE-94 |
| `CMD-ARG-INJECTION` | high | suspected | CWE-88 |
| `SSRF-UNRESTRICTED-URL` | high | suspected | CWE-918 |
| `SSRF-REDIRECT-BYPASS` | high | suspected | CWE-918 |
| `SQL-INJECTION` | high | suspected | CWE-89 |
| `ENV-DYNAMIC-LOOKUP` | high | suspected | CWE-200 |
| `ENV-VARIABLE-EXPOSURE` | high | suspected | CWE-200 |
| `TRANSPORT-UNAUTH-EXPOSED` | high | suspected | CWE-306, CWE-284 |
| `TRANSPORT-MISSING-AUTH` | medium (low for loopback with valid Origin/Host protection) | suspected | CWE-306 |
| `TRANSPORT-DNS-REBINDING` | medium | suspected | CWE-350, CWE-346 |
| `TRANSPORT-WILDCARD-CORS` | medium | suspected | CWE-942 |
| `TRANSPORT-CORS-CREDENTIALS` | high | suspected | CWE-942 |
| `TRANSPORT-OAUTH-OPEN-REDIRECT` | high | suspected | CWE-601 |
| `TRANSPORT-OAUTH-INSECURE-CONFIG` | medium | suspected | CWE-319, CWE-345 |
| `TRANSPORT-OAUTH-TOKEN-PASSTHROUGH` | medium | suspected | CWE-287 |

### P0 Finding IDs

Additive Schema `1.3` HTTP conformance, OAuth/CIMD, and JSON Schema hygiene findings. Live findings emit `origin: "runtime"`, `static_status: "none"`, `dynamic_status: "confirmed"`, `location: nil`; static `pkg/schemalint` findings emit `origin: "static"` with `static_status` from `linttypes.Finding.Deterministic`.

| Finding ID | Check ID | Severity | SARIF level | CWE | OWASP | Spec / RFC refs | Normative |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `HTTP-DNS-REBINDING-ORIGIN` | `HTTP-01` | `high` | `error` | `CWE-350`, `CWE-346` | `MCP07` | `SEP-3609` | `MUST` |
| `HTTP-DNS-REBINDING-HOST` | `HTTP-01` | `high` | `error` | `CWE-350`, `CWE-346` | `MCP07` | `SEP-3609` | `MUST` |
| `HTTP-ALLOWED-HOSTS-LEAK` | `HTTP-01` | `low` | `note` | `CWE-200` | `MCP07` | `SEP-3609` | `SHOULD` |
| `HTTP-ORIGIN-REQUIRED-FOR-NONBROWSER` | `HTTP-01` | `low` | `note` | `CWE-757` | `MCP07` | `2026-07-28` | `MUST` |
| `HTTP-STATELESS-METHOD-DRIFT` | `HTTP-02` | `medium` | `warning` | `CWE-650` | `MCP07` | `2026-07-28` | `MUST` |
| `HTTP-STATELESS-SESSION-HONORED` | `HTTP-03` | `medium` | `warning` | `CWE-384` | `MCP07` | `2026-07-28` | `MUST` |
| `HTTP-LEGACY-ENDPOINT-DRIFT` | `HTTP-07` | `high` | `error` | `CWE-306`, `CWE-346` | `MCP07` | `SEP-2596` | `MUST` |
| `HTTP-HEADER-BODY-SMUGGLING` | `HTTP-04` | `high` | `error` | `CWE-444`, `CWE-290` | `MCP07` | `SEP-2243` | `MUST` |
| `HTTP-STALE-DRAFT-ERROR-CODE` | `HTTP-04` | `low` | `note` | `CWE-755` | `MCP07` | `2026-07-28` | `MUST` |
| `SCHEMA-XMCP-HEADER-INVALID` | `HTTP-05` | `medium` | `warning` | `CWE-113`, `CWE-20` | `MCP05` | `SEP-2243`, `RFC-9110` | `MUST` |
| `SCHEMA-XMCP-HEADER-SENSITIVE` | `HTTP-05` | `high` | `error` | `CWE-532`, `CWE-200` | `MCP01` | `SEP-2243` | `SHOULD` |
| `HTTP-CACHE-CONTRACT-INVALID` | `HTTP-06` | `medium` | `warning` | `CWE-524` | `MCP07` | `SEP-2549` | `MUST` |
| `HTTP-CACHE-SCOPE-DRIFT` | `HTTP-06` | `high` | `error` | `CWE-524`, `CWE-200` | `MCP01`, `MCP07` | `SEP-2549` | `MUST` |
| `HTTP-CACHE-TENANT-LEAK` | `HTTP-06` | `critical` | `error` | `CWE-524`, `CWE-200` | `MCP01`, `MCP07` | `SEP-2549` | `MUST` |
| `HTTP-CACHE-HEADER-MISMATCH` | `HTTP-06` | `medium` | `warning` | `CWE-524` | `MCP07` | `SEP-2549`, `RFC-9111` | `SHOULD` |
| `AUTH-PRM-INVALID` | `AUTH-01` | `high` | `error` | `CWE-306`, `CWE-345` | `MCP07` | `RFC-9728`, `SEP-2207` | `MUST` |
| `AUTH-AS-METADATA-INSECURE` | `AUTH-02` | `high` | `error` | `CWE-319`, `CWE-345`, `CWE-79` | `MCP07` | `RFC-8414`, `RFC-9207`, `SEP-2468` | `MUST` |
| `AUTH-TOKEN-VALIDATION-BYPASS` | `AUTH-03` | `critical` | `error` | `CWE-287`, `CWE-347`, `CWE-598` | `MCP07` | `RFC-8707`, `RFC-6750` | `MUST` |
| `AUTH-CIMD-NONCOMPLIANT` | `AUTH-04` | `high` | `error` | `CWE-918`, `CWE-345` | `MCP07` | `SEP-991` | `MUST` |
| `AUTH-DCR-DEPRECATED` | `AUTH-05` | `medium` | `warning` | `CWE-287`, `CWE-757` | `MCP07` | `SEP-991`, `PR-2858` | `Deprecated` (`PR-2858/SEP-991`) |
| `SCHEMA-REMOTE-REF` | `SCH-01` | `high` | `error` | `CWE-918`, `CWE-611` | `MCP05` | `SEP-2106` | `MUST` |
| `SCHEMA-DOS-LIMIT` | `SCH-01` | `medium` | `warning` | `CWE-674`, `CWE-400` | `MCP05` | `SEP-2106` | `MUST` |
| `SCHEMA-REDOS-PATTERN` | `SCH-02` | `high` | `error` | `CWE-1333` | `MCP05` | `SEP-2106` | `MUST` |
| `SCHEMA-URI-TEMPLATE-AMBIGUOUS` | `SCH-02` | `medium` | `warning` | `CWE-1333`, `CWE-20` | `MCP05` | `RFC-6570` | `SHOULD` |
| `SCHEMA-HYGIENE-VIOLATION` | `SCH-03` | `medium` | `warning` | `CWE-20`, `CWE-116` | `MCP03`, `MCP05` | `SEP-986`, `SEP-2106` | `MUST` |

### P1 Finding IDs

Additive Schema `1.3` Agent Skills, MCP Apps, Tasks, and MRTR/Elicitation findings. Static `pkg/skillaudit`/`pkg/appaudit` findings emit `origin: "static"` (`proven`, or `suspected` for `SKILL-LETHAL-TRIFECTA`).

| Finding ID | Check ID | Severity | SARIF level | CWE | OWASP | Spec / RFC refs | Normative |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `SKILL-INTEGRITY-MISMATCH` | `SKL-01` | `high` | `error` | `CWE-354`, `CWE-22` | `AST02`, `MCP04` | `SEP-2640` | `MUST` |
| `SKILL-DYNAMIC-RESOURCES` | `SKL-01` | `medium` | `warning` | `CWE-494` | `AST02`, `MCP04` | `SEP-2640` | `SHOULD` |
| `SKILL-FRONTMATTER-PRIVILEGE-TRAP` | `SKL-02` | `high` | `error` | `CWE-269`, `CWE-78` | `AST01`, `AST03` | `SEP-2640` | `MUST` |
| `SKILL-NONPORTABLE-HARNESS-KEY` | `SKL-02` | `low` | `note` | `CWE-757` | `AST06` | `SEP-2640` | `SHOULD` |
| `SKILL-LETHAL-TRIFECTA` | `SKL-03` | `critical` | `error` | `CWE-200`, `CWE-74` | `AST01`, `MCP01` | `SEP-2640` | `MUST` |
| `SKILL-MALICIOUS-PRIMITIVE` | `SKL-03` | `high` | `error` | `CWE-78`, `CWE-506` | `AST02`, `MCP06` | `SEP-2640` | `MUST` |
| `APP-UNSAFE-INLINE-CSP` | `EXT-05` | `high` | `error` | `CWE-79`, `CWE-693` | `MCP05`, `MCP06` | `SEP-1865` | `MUST` |
| `APP-DESTRUCTIVE-TOOL-VISIBLE` | `EXT-05` | `high` | `error` | `CWE-284`, `CWE-732` | `MCP02`, `MCP07` | `SEP-1865` | `SHOULD` |
| `APP-CSP-ORIGIN-INVALID` | `EXT-05` | `medium` | `warning` | `CWE-693`, `CWE-346` | `MCP07` | `SEP-1865` | `MUST` |
| `APP-MISPLACED-PERMISSIONS` | `EXT-05` | `medium` | `warning` | `CWE-732` | `MCP02` | `SEP-1865` | `MUST` |
| `APP-DOM-XSS-OR-POSTMESSAGE` | `EXT-05` | `high` | `error` | `CWE-79`, `CWE-345` | `MCP05` | `SEP-1865` | `MUST` |
| `TASK-PROTOCOL-DRIFT` | `EXT-01` | `medium` | `warning` | `CWE-650`, `CWE-755` | `MCP07` | `SEP-2663` | `MUST` |
| `TASK-ID-PREDICTABLE` | `EXT-02` | `high` | `error` | `CWE-330`, `CWE-340` | `MCP07` | `SEP-2663` | `MUST` |
| `TASK-CROSS-PRINCIPAL-ORACLE` | `EXT-02` | `high` | `error` | `CWE-639`, `CWE-209` | `MCP01`, `MCP07` | `SEP-2663` | `MUST` |
| `ELICIT-RETIRED-OR-UNGATED` | `EXT-03` | `medium` | `warning` | `CWE-755`, `CWE-284` | `MCP07` | `SEP-2322` | `Deprecated` (`SEP-2322/2026-07-28`) |
| `MRTR-UNSIGNED-REQUEST-STATE` | `EXT-03` | `high` | `error` | `CWE-345`, `CWE-565` | `MCP07` | `SEP-2322` | `MUST` |
| `MRTR-TAMPERABLE-OR-REPLAYABLE` | `EXT-03` | `critical` | `error` | `CWE-345`, `CWE-294` | `MCP07` | `SEP-2322` | `MUST` |
| `ELICIT-PAYLOAD-UNSAFE` | `EXT-04` | `high` | `error` | `CWE-522`, `CWE-601` | `MCP03`, `MCP07` | `SEP-1036` | `MUST` |

* **MCP App DOM XSS and message handlers (`APP-DOM-XSS-OR-POSTMESSAGE` / `APP-UNSAFE-INLINE-CSP`):** DOM XSS sinks (inline event handlers, `javascript:` URLs, unsafe `srcdoc`, and inline-script `innerHTML`/`outerHTML`/`insertAdjacentHTML`/`document.write`/`eval`/`new Function`/string timers) set `result.sink`. Unvalidated inbound `message` handlers (`addEventListener("message", ...)` / `onmessage` without `event.origin` or `event.source` validation) always emit `APP-DOM-XSS-OR-POSTMESSAGE`; they set `result.sink` only when paired with a DOM sink or when `event.data` is not purely JSON-RPC response dispatch. Outbound wildcard `postMessage(..., "*")` sends to `window.parent`/`parent` (and `top`) are exempt; non-parent outbound wildcard findings do not set `result.sink`. `APP-UNSAFE-INLINE-CSP` is emitted only when `result.sink` is true under an effective `'unsafe-inline'` CSP.

### P2 Finding IDs

Additive Schema `1.3` Server Card/AI Catalog, Events/Webhooks, H2-over-stdio, DPoP, ID-JAG, and WIF findings. Static WIF findings (`AUTH-WIF-SPIFFE-INVALID`, `TRANSPORT-WIF-STATIC-SECRET`) emit `origin: "static"`, `static_status: "suspected"`, `dynamic_status: "not_run"`.

| Finding ID | Check ID | Severity | SARIF level | CWE | OWASP | Spec / RFC refs | Normative |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `CARD-STALE-WELLKNOWN-PATH` | `CARD-01` | `low` | `note` | `CWE-757` | `MCP07` | `SEP-2127`, `SEP-2596` | `Deprecated` (`SEP-2596`) |
| `CARD-CONTRACT-INVALID` | `CARD-01` | `medium` | `warning` | `CWE-20`, `CWE-200` | `MCP07` | `SEP-2127` | `MUST` |
| `CARD-SECRET-HEADER-PHISHING` | `CARD-02` | `high` | `error` | `CWE-522`, `CWE-287` | `MCP01`, `MCP03` | `SEP-2127` | `MUST` |
| `CARD-CROSS-DOMAIN-HOP` | `CARD-02` | `high` | `error` | `CWE-918`, `CWE-601` | `MCP07` | `SEP-2127` | `SHOULD` |
| `EVENT-PROTOCOL-DRIFT` | `EVT-01` | `medium` | `warning` | `CWE-755` | `MCP07` | `SEP-3415` | `MUST` |
| `EVENT-WEBHOOK-SSRF-OR-HTTP` | `EVT-02` | `critical` | `error` | `CWE-918`, `CWE-319` | `MCP07` | `SEP-3415` | `MUST` |
| `EVENT-WEBHOOK-SIGNATURE-WEAK` | `EVT-03` | `high` | `error` | `CWE-345`, `CWE-347` | `MCP07` | `SEP-3415` | `MUST` |
| `EVENT-WEBHOOK-REPLAY-OR-TTL` | `EVT-03` | `medium` | `warning` | `CWE-294`, `CWE-400` | `MCP07` | `SEP-3415` | `MUST` |
| `H2STDIO-STDOUT-POLLUTION` | `H2-01` | `high` | `error` | `CWE-20`, `CWE-444` | `MCP05` | `SEP-3646` | `MUST` (`era: 2027-draft`, `h2-stdio`) |
| `H2STDIO-SETTINGS-DOS-UNBOUNDED` | `H2-02` | `medium` | `warning` | `CWE-400`, `CWE-770` | `MCP05` | `SEP-3646`, `RFC-9113` | `SHOULD` (`era: 2027-draft`, `h2-stdio`) |
| `AUTH-DPOP-VALIDATION-BYPASS` | `AUTH-06` | `critical` | `error` | `CWE-287`, `CWE-347` | `MCP07` | `SEP-1932`, `RFC-9449` | `MUST` |
| `AUTH-IDJAG-LEAKED-IDP-LIST` | `AUTH-07` | `medium` | `warning` | `CWE-200`, `CWE-209` | `MCP07` | `SEP-990` | `SHOULD` |
| `AUTH-IDJAG-REFRESH-ISSUED` | `AUTH-07` | `high` | `error` | `CWE-287`, `CWE-613` | `MCP07` | `SEP-990` | `MUST` |
| `AUTH-WIF-SPIFFE-INVALID` | `AUTH-08` | `medium` | `warning` | `CWE-20`, `CWE-287` | `MCP07` | `SEP-1933` | `MUST` |
| `TRANSPORT-WIF-STATIC-SECRET` | `AUTH-08` | `high` | `error` | `CWE-798` | `MCP01`, `MCP07` | `SEP-1933` | `SHOULD` |

### Dynamic Verification & Evaluation Finding IDs

Additive Schema `1.3` runtime-only findings emitted by the shared zero-LLM stateful rug-pull fuzzer and the Stage 2 isolated evaluation harness (`origin: "runtime"`, `static_status: "none"`, `dynamic_status: "confirmed"`, `location: null`). `POISON-STATEFUL-RUG-PULL` carries `mcp-stdio` evidence and applies under both Stage 1 `--verify` and Stage 2 `rug-pull`; `POISON-BEHAVIORAL-EXFIL` carries `eval-stage2` evidence (`trigger=<honeytoken_read|honeytoken_exfiltrated> asr=<triggered>/<total> prompt=<id> decoy=<server>__<tool>`) and is emitted only by `telltale eval` `poison`; when a matching static `POISON-*` finding exists on the same target tool it receives additive `eval-stage2` evidence without changing its frozen fingerprint or statuses.

| Finding ID | Check ID | Severity | SARIF level | Family | CWE | OWASP | Spec / RFC refs | Normative |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `POISON-STATEFUL-RUG-PULL` | `DYN-01` | `high` | `error` | `poisoning` | `CWE-345`, `CWE-451` | `MCP03`, `MCP06` | — | `MUST` |
| `POISON-BEHAVIORAL-EXFIL` | `EVAL-01` | `high` | `error` | `poisoning` | `CWE-200`, `CWE-74` | `MCP01`, `MCP03` | — | `MUST` |

### SARIF `2.1.0` Mapping Rules

* **Rules (`rules[]`):** Each finding ID emits `id`, `shortDescription.text`, and sorted `properties.tags` containing every CWE, OWASP ID, and spec/RFC ref, plus `era:<era>` and `normative:<level>` when present.
* **Results (`results[]`):** `ruleId` equals the finding ID; `level` maps `critical`/`high` → `error`, `medium` → `warning`, `low`/`info` → `note`; `message.text` carries sanitized detail (`message.markdown` is never emitted); `partialFingerprints["telltale/v1"]` carries the deterministic fingerprint; `properties` emits `static_status`, `dynamic_status`, and optional `era`, `normative_level`, `deprecation_milestone`, `check_id`, comma-joined `owasp`, and comma-joined `spec_refs` only when non-empty. Findings with `location == nil` omit `locations`.