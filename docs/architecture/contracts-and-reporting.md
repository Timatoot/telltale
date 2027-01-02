# Data Contracts, CLI Surface & Reporting — Architecture & Contracts

This document specifies the external contracts of `telltale` and `telltale-sweep`: Canonical JSON (`1.2` / `1.3`), CLI flags and tokenization, identity/fingerprints, sanitization/atomic publication, frozen finding IDs, and SARIF `2.1.0` mapping.

---

## 1. Canonical `ScanReport` JSON Contract (`1.2` / `1.3`)

* **Additive compatibility & determinism:** Schema `1.3` is strictly additive (`omitempty`) over `1.2`; existing Schema `1.2` finding IDs, severities, and fingerprints are frozen, and omitting unused `1.3` fields (`prompts`, `server_instructions`, `coverage.prompts_discovered`, `chain_candidates`, `behavioral_anomaly`, `eval_summary`, probe/normative metadata) keeps static `1.2`-compatible reports byte-identical across checkout roots. All paths are repo-relative POSIX paths. No absolute host paths, usernames, hostnames, or timestamps appear in Canonical JSON. Empty arrays encode as `[]` and empty maps as `{}`.
* **Deterministic array sorting:** `target.languages` lexicographically; `inventory` by `tool_id`; `resources` by `resource_id`; `prompts` by `prompt_id` (inner `arguments` by `name`, `inferred_sinks` sorted); `transports` by `transport_id`; `server_instructions` by `instruction_id`; `findings` by severity (desc), `id`, `fingerprint`; `chain_candidates` by `(kind, consumer_tool, shared_symbol, literal_key, source_param, sink_rule_id, sink_callee, producer_tools, trifecta_bits, taint_context)` (inner `producer_tools` and `trifecta_bits` sorted); `eval_summary.dependency_edges` by `(producer_tool, consumer_tool, source, reason)`; `mappings.{cwe,owasp,spec_refs}` lexicographically; coverage arrays by their per-array keys (`files_skipped`: `path, reason`; `parse_errors`: `path, engine, reason`; `unresolved_registrations`: `path, line, reason`; `unresolved_descriptions`: `tool_id, field`; `cross_file_helper_calls`: `tool_id, callee_module`; `engine_warnings`: `engine, kind, rule_id, detail`).

### Top-Level Fields

* **`schema_version`** (`string`): `"1.2"` or `"1.3"`.
* **`tool`** (`object`): `name` (`"telltale"`), `version`, `opengrep_version`, `runtime_backend` (`"none"` | `"podman"`), `runtime_version` (nullable string), `interfile_enabled` (`bool`).
* **`target`** (`object`): `repo_name` (empty string for `probe`; `"eval"` for report-less `telltale eval` runs), `mode` (`"static"` | `"verify"` | `"probe"` | `"eval"`), `languages` (sorted subset of `"javascript"`, `"python"`, `"typescript"`; `[]` for `probe`), `image` (nullable `{ref, image_id}`; pinned for `verify`/`eval`), plus optional probe fields `endpoint` (canonical sanitized URL, userinfo/query stripped) and `protocol_era` (`"2025-11-25"` | `"2026-07-28"` | `"2027-draft"`).
* **`coverage`** (`object`):
  * `files_scanned` (`int`), `files_skipped` (`path`, `reason` ∈ `symlink` | `non_regular` | `size_cap` | `count_cap` | `total_cap` | `engine_skipped`).
  * `parse_errors` (`path`, `engine`, `reason`; empty `path` permitted for scan-wide diagnostics; deduplicated). Includes both engine-originated diagnostics (`PartialParsing`, structured `errors[]` on accepted exit `0`/`3` JSON, or generic `engine diagnostic` when `type` is missing) and extractor-generated attribution gaps (`unresolved_taint_parameter`, `unresolved_sink_span`, kept under `engine: "opengrep"` for consumer compatibility). All entries set `coverage_complete: false` (see [static-pipeline.md §4](static-pipeline.md#4-opengrep-boundary-internalopengrep)).
  * `tools_discovered` (`int`), `resources_discovered` (`int`), optional `prompts_discovered` (`int`, `omitempty`), `transports_discovered` (`int`).
  * `unresolved_registrations` (`path`, `line`, `reason`), `unresolved_descriptions` (`tool_id`, `field`).
  * `static_only_tools`, `runtime_only_tools`, `ambiguous_joins` (verify and eval modes; omitted in static and probe reports).
  * `analysis_limits` (informational only; never affects `coverage_complete` or gating): `cross_file_helper_calls` (`tool_id` holding a tool/resource/prompt surface ID + `callee_module`) and optional `engine_warnings` (`omitempty`, deduplicated path-free records with `engine`, `kind` ∈ `interfile_depth_limit` | `interfile_graph_excluded` | `semgrep_warning` | `seccomp_unavailable`, optional `rule_id`, `detail`).
* **`inventory`** (`array` of `ToolFact`): `tool_id`, `name`, `source_location` (resolved handler span, declaration span if unresolved, or null for runtime-only tools), `declared_description` (nullable), `description_resolved`, `live_description` (nullable, verify mode), `parameters` (`name`, `declared_type`, nullable `description`, `description_resolved`), `annotations` (`read_only_hint`, `destructive_hint`, `open_world_hint`, tri-state `true` | `false` | `null`), `inferred_sinks` (`category`, `rule_id`, `span`, `normalized_callee` — retained even with zero findings for reconnaissance in `telltale-sweep`).
* **`resources`** (`array` of `ResourceFact`): `resource_id`, `name`, `uri_template`, `source_location`, `parameters` (URI-template vars plus synthetic `"uri"` for low-level listed/read-handled resources), `inferred_sinks`.
* **`prompts`** (`omitempty` array of `PromptFact`): `prompt_id`, `name`, `source_location` (handler span), nullable `declared_description`, `description_resolved`, `arguments` (`name`, `required` omitted when `false`, nullable `description`, `description_resolved`), `inferred_sinks`. Declaration spans and bounded template literals remain internal (`json:"-"`).
* **`server_instructions`** (`omitempty` array of `InstructionFact`): `instruction_id`, `location`, `text`, `resolved`.
* **`transports`** (`array` of `TransportFact`): `transport_id`, `kind` (`"stdio"` | `"streamable_http"` | `"sse"` | `"websocket"`), `location`, nullable `bind_host`, optional `bind_host_source` (`"env_default"`, `omitempty`), `auth_detected`, `dns_rebinding_protected`, `wildcard_cors`, plus optional `reflected_cors`, `credentials_cors`, `shared_server_instance`, and `shared_transport_instance` (`omitempty`). Internal weak-session-ID and binding-provenance flags remain unexported.
* **`findings`** (`array` of `Finding`):
  * `id` (§5 below), `fingerprint` (§3 below), `origin` (`"static"` | `"runtime"`).
  * `family`: `"poisoning"` | `"contract_mismatch"` | `"filesystem_escape"` | `"command_injection"` | `"ssrf"` | `"sql_injection"` | `"env_leak"` | `"transport_security"` | `"http_conformance"` | `"auth_security"` | `"schema_hygiene"` | `"skill_security"` | `"app_security"` | `"extension_security"` | `"tool_chain"` | `"sampling_security"`.
  * `title`, `summary`, `remediation`, `severity` (`"critical"` | `"high"` | `"medium"` | `"low"` | `"info"`), `confidence` (`"high"` | `"medium"` | `"low"`).
  * `static_status` (`"proven"` | `"suspected"` | `"none"`), `dynamic_status` (`"not_run"` | `"confirmed"` | `"not_reproduced"` | `"inconclusive"` | `"skipped"` | `"not_applicable"`), `gating` (`bool`).
  * `dynamic_reason` (nullable enum: `no_workspace_claim`, `server_crash`, `handshake_failed`, `protocol_violation`, `timeout`, `resource_limit`, `unsupported_schema`, `tool_error`, `response_truncated`, `ambiguous_join`, `noisy_workspace`, `budget_exhausted`, `tool_not_live`, `resource_not_live`, `description_unresolved`, `seccomp_unavailable`).
  * Optional metadata (`omitempty`): `era`, `normative_level` (`"MUST"` | `"SHOULD"` | `"Deprecated"`), `deprecation_milestone`.
  * `tool_id` & `surface_id` (`omitempty`): static tool findings populate both with the tool ID; resource, transport/OAuth, sampling, prompt, and instruction findings serialize `"tool_id": ""` alongside `surface_id`; runtime tool findings omit `surface_id`.
  * `location` (one-based lines, byte columns, exclusive end; null for runtime/probe findings).
  * `evidence`: `kind` (`"declared"` | `"inferred"` | `"observed"` | `"unknown"`), `source` (`"tree-sitter"` | `"opengrep"` | `"call-chain"` | `"mcp-stdio"` | `"sandbox-fs"` | `"cli"` | `"raw-probe"` | `"schemalint"` | `"skillaudit"` | `"appaudit"` | `"h2-stdio"` | `"seccomp"` | `"seccomp-graft"` | `"sandbox-inotify"` | `"eval-stage2"`), `detail`, `redacted_excerpt`.
  * Optional `behavioral_anomaly` (`omitempty`): emitted only when a finding ends `not_reproduced` after a manifestly adversarial probe returned `isError: false` with zero RPC error and no oracle hit (`kind`: `"silent_adversarial_acceptance"`, `summary`, `probe_count`, optional `sample_payload`, `source_attribution`: `"echo_only"` | `"none"`), paired with an `observed` `mcp-stdio` evidence item. Never alters `dynamic_status`, `gating`, or fingerprints.
  * `mappings`: `cwe` (`[]string`), plus optional `owasp`, `spec_refs`, `check_id`.
* **`unattributed_leads`** (`omitempty` array of `UnattributedLead`): populated only on zero-surface partial repos (capped at `256`, strictly non-gating, excluded from SARIF; see [cross-file-discovery.md §5](cross-file-discovery.md#5-zero-surface-partial-repo-unattributed_leads-pipeline)). Fields: `rule_id`, `category`, `span` (`Location`), `normalized_callee`, optional `tainted_parameter`. Sorted by `(rule_id, span.path, span.start_line, span.start_column, normalized_callee, tainted_parameter, span.end_line, span.end_column, category)`.
* **`chain_candidates`** (`omitempty` array of `ChainCandidate`): deterministic offline intra-server escalation seeds (capped at `512`, strictly non-gating, excluded from SARIF; see [cross-file-discovery.md §8](cross-file-discovery.md#8-intra-server-cross-tool-tool-chains-chain--chain_candidates)). Fields: `kind` (`"shared_state_sink"` | `"write_exec"` | `"lethal_trifecta"`), sorted `producer_tools`, and optional (`omitempty`) `consumer_tool`, `shared_symbol`, `literal_key`, `source_param`, canonical `sink_rule_id`, `sink_callee`, sorted `trifecta_bits` (`"external_egress"`, `"private_data"`, `"untrusted_input"`), and `taint_context`.
* **`eval_summary`** (`omitempty` object; emitted only when `target.mode == "eval"` and at least one count, token count, or edge is non-zero): `candidates_selected`, `candidates_attempted`, `confirmed_count`, `exhausted_count`, `skipped_count`, optional `tokens_used`, and optional `dependency_edges` (capped at `64`, static chain edges retained ahead of LLM edges; each edge has `producer_tool`, `consumer_tool`, `reason`, `source` ∈ `"static_chain"` | `"llm"`).
* **`summary`**: `counts_by_severity`, `counts_by_static_status`, `counts_by_dynamic_status`, `gating_count`, `coverage_complete`, `policy_passed`, `analysis_exit_code` (`0` | `1` | `3`; never `2`).

---

## 2. CLI Surface Contracts

### 2.1 `telltale audit` (`cmd/telltale`)
Primary command: `telltale audit <repo-path> [flags]`. Flags may precede or follow `<repo-path>`. Artifact destinations must be distinct after resolving parent symlinks.

* **Version / help:** Sole `--version`/`-version`/`version` prints `telltale <version>\n` to `stdout` and exits `0` before preflight (extra args exit `2`). `--help`/`-h`/`-help`/`help`/`help audit` prints usage to `stdout` and exits `0`. Unknown subcommands and invalid flags write to `stderr` and exit `2`.
* **Scope & analysis flags:**
  * `--lang <all|csv>` (default `all`: `python`/`py`, `typescript`/`ts`, `javascript`/`js`; combining `all` with a specific language exits `2`).
  * `--include-build`: walk `dist`, `build`, `out` even when sibling source exists.
  * `--interfile`: opt into Opengrep `--enable-interfile` (validated in preflight; fails with exit `2` if unsupported; recorded in `tool.interfile_enabled`).
* **Output & policy flags:** `--json <path>`, `--sarif <path>`, `--html <path>`, `--no-color` (ANSI color also disabled when `stdout` is not a TTY); `--fail-on <critical|high|medium|low>` (default `high`), `--verified-only`, `--strict`.
* **Verification flags:**
  * `--verify` (requires `--image`), `--image <local-oci-ref>`.
  * `--run-cmd <command>` (shell-free tokenizer below; `{workspace}` claims FS boundary).
  * `--target-env <KEY=VALUE>` (repeatable literal container env pair; rejects bare keys, duplicates, and blocked keys; `{workspace}` claims FS boundary; `{stub_url}` expands to `http://198.51.100.10:8080` without claiming it).
  * `--seccomp <auto|require|off>` (default `auto`; valid only with `--verify`; `require` exits `2` when kernel `>= 5.14`, `crun` receiver support, or `ptrace_scope == 0` fails).
  * `--timeout <duration>` (default `30s`, positive Go duration), `--verify-budget <duration>` (default `10m`, positive Go duration).

**`--run-cmd` / `--stdio-cmd` shell-free tokenization:**
* Split on unquoted ASCII whitespace; `'...'` is literal; inside `"..."`, only `\"` and `\\` escape; outside quotes, `\` escapes the next rune. Zero variable, glob, tilde, or command expansion.
* Exit `2` on unquoted shell metacharacters (`| & ; < > ( ) $` or backtick), unterminated quotes, NUL bytes, empty argv, or an empty first token (e.g. `'' arg`).
* Expands literal `{workspace}` to `/workspace` and asserts effective argv in post-create container inspection.

### 2.2 Batch Hunting CLI (`cmd/telltale-sweep`)
A separate strictly offline Go binary: `telltale-sweep <targets-dir-or-manifest> [flags]`.

* **Target input:** Directory of immediate local repository subdirectories (excluding `.git` and resolved `--out-dir` while retaining symlink entries) or a newline-delimited / `.json`-array manifest (relative entries resolve from the manifest dir; empty manifest exits `0`; duplicates scanned once). Limits: `4,096` targets, `1 MiB` manifest, `65,536` dir entries, paths `≤ 4,096` bytes / `≤ 256` components, no `.git` component.
* **Version / help:** Sole `--version`/`-version` prints `telltale-sweep <version>\n` to `stdout` and exits `0` (extra args exit `2`); `--help`/`-h`/`-help` prints usage and exits `0`.
* **Flags:**
  * `--workers <n>` (default `min(runtime.NumCPU(), 4)`, bounds `[1, 32]`). All workers share one weighted Opengrep thread limiter sized to `runtime.NumCPU()`, reserving effective `-j` weight and honoring parent/`--per-repo-timeout` deadlines.
  * `--per-repo-timeout <duration>` (default `2m`), `--lang <all|csv>`, `--include-build`, `--fail-on`, `--no-color` (plain `tabwriter` table, no ANSI).
  * `--interfile=auto|on|off` (default `auto`; bare `--interfile`/`--interfile=true` → `on`, `--interfile=false` → `off`). `auto` and `on` preflight `--enable-interfile` fail-closed at startup (exit `2` if unsupported). In `on`, Opengrep timeout/OOM fails the repo row (exit `2`). In `auto`, pass 1 runs intrafile and escalates to pass 2 (`--enable-interfile` on the **same snapshot** within remaining `--per-repo-timeout`) only when `cross_file_helper_calls > 0`; pass-2 timeout/error/OOM keeps pass 1 with `interfile_fallback` (`"timeout"` | `"error"`) without forcing exit `2`.
  * `--json <path>` (aggregated triage JSON), `--out-dir <dir>` (publishes each completed per-repo `ScanReport` atomically as soon as it finishes; retains winning pass-2 report on escalation).
* **Progress & triage output:**
  * Serialized `[completed/total] sanitized-name (elapsed-seconds) [status]` lines to `stderr` only. Completed per-repo reports survive cancellation or aggregate errors.
  * Aggregated JSON encodes `{"repositories": [...]}` with `repository`, `counts_by_severity`, `counts_by_family`, `tools_discovered`, `resources_discovered`, `unresolved_registrations`, `cross_file_helper_calls`, `parse_errors`, `coverage_complete`, `unattributed_leads`, `unannotated_sinks`, `interfile_enabled`, `interfile_fallback` (`omitempty`), `gating_count`, `error` (`omitempty`), `report_file` (`omitempty`), and 1-based `target_index` (in sorted input path order).
  * `coverage_complete: false` produces a `"partial"` row with its per-repo report published; process failures, timeouts, or malformed engine JSON produce an `"error"` row with no per-repo report while sibling repos continue.
  * Ranked by: (1) finding counts/severities, (2) `unattributed_leads`, (3) `unannotated_sinks` (retained `exec`, `fs_write`, `fs_delete`, `network` sinks across resources and tools with all three hints null; forced to `0` when the repo has any findings), (4) error state & coverage health.
  * Exits `2` if any repo failed/timed out or on `SIGINT`/`SIGTERM`; else `1` on gating findings and `0` if clean.

### 2.3 Live Probe CLI (`telltale probe`)
All `telltale probe` URL, `--era`, `--active-conformance`, `--token-*`, `--wrong-aud-token*`, task/MRTR, webhook harness, and `--h2-stdio` flags and validation rules live in [live-probe.md §2](live-probe.md#2-cli-surface--execution-model-telltale-probe-url).

### 2.4 Opt-In Evaluation CLI (`telltale eval`)
`telltale eval [flags]` runs Stage 2 evaluation against a pre-existing local OCI image and publishes a Schema `1.3` `ScanReport` (`target.mode: "eval"`) through the shared Terminal/JSON/SARIF/HTML pipeline (`2 > 1 > 3 > 0`). `telltale help eval` and `telltale eval --help` exit `0`; invalid flags/values exit `2` before preflight.

| Flag | Default | Validation & Semantics |
| :--- | :--- | :--- |
| `--report <path>` | `""` | Existing Canonical JSON `ScanReport` (mode `verify` or `static`; `1.2` upgraded in memory to `1.3`). Required for `all`/`escalate`; optional for `poison`/`rug-pull`. Max `32 MiB` regular file (no symlinks/special files). |
| `--image <local-oci-ref>` | required | Pre-existing local OCI image validated by Podman preflight (`--pull=never`). |
| `--eval-mode <mode>` | `all` | `all` (`rug-pull` → `escalate` when report has candidates → `poison`), `escalate`, `poison`, or `rug-pull`. |
| `--llm-provider <name>` | `openai` | `openai`, `anthropic`, or `gemini` (validated even for `rug-pull`; zero LLM calls in `rug-pull`). |
| `--llm-base-url <url>` | provider default | Defaults: `https://api.openai.com`, `https://api.anthropic.com`, `https://generativelanguage.googleapis.com`. Remote URLs require `https://`; loopback `http://` on `localhost`, `127.0.0.1`, or `::1` requires `--allow-local-llm`. No userinfo/query/fragment. |
| `--allow-local-llm` | `false` | Permits `--llm-base-url` on `localhost`, `127.0.0.1`, or `::1` (including `http://`) and empty API key for local servers. |
| `--llm-model <id>` | required for LLM modes | `1–128` bytes matching `[A-Za-z0-9._:/-]+`. Required when mode includes `escalate` or `poison`. |
| `--llm-api-key-env` / `--llm-api-key-file` | `""` | Mutually exclusive API-key sources (max `16 KiB`, trimmed `\r\n`, non-empty unless `--allow-local-llm` with a loopback `--llm-base-url`). Literal `--llm-api-key` exits `2`. |
| `--max-turns <n>` | `4` | Escalation turns per candidate, bounds `[1, 8]`. |
| `--max-tokens <n>` | `50000` | Cumulative prompt+completion token budget, bounds `[1000, 1000000]`. |
| `--max-candidates <n>` | `10` | Max high/critical findings escalated, bounds `[1, 50]`. |
| `--trials <n>` | `3` | Repetitions per standardized honeytoken prompt, bounds `[1, 10]`. |
| `--run-cmd`, `--target-env`, `--seccomp`, `--timeout` | same as `audit` | Identical Stage 1 sandbox contracts (`--timeout` `30s`, `--seccomp` `auto`, `{workspace}`/`{stub_url}` expansion). |
| `--eval-budget <duration>` | `15m` | Positive total wall-clock budget; expiry stops remaining work cleanly preserving earlier results. |
| `--json`, `--sarif`, `--html`, `--no-color`, `--fail-on`, `--verified-only`, `--strict` | same as `audit` | Shared atomic publication, redaction guard, policy gate, and exit-code contract. |

---

## 3. Identity & Fingerprints (`internal/model`)

* **Surface IDs:**
  * Tool: `<lang>:<repo-relative path>:<registered name>` (`py:`, `ts:`, `js:`), `#<n>` (`n ≥ 2`) for same-file duplicates ordered by byte offset, `?<n>` for computed/loop-registered names, `live:<name>` runtime-only.
  * Resource: `res:<lang>:<escaped-path>:<uri-template-or-name>` (`#<n>`, `?<n>`, `live-res:<uri>`).
  * Prompt: `prompt:<lang>:<escaped-path>:<name>` (`#<n>`, `?<n>`, `live-prompt:<name>`).
  * Instruction: `instr:<lang>:<escaped-path>#<n>` (`live-instr:server` runtime).
  * Transport: `transport:<lang>:<escaped-path>:<kind>#<n>` (`stdio`, `streamable_http`, `sse`, `websocket`) and `transport:<lang>:<escaped-path>:oauth#<n>`.
  * Sampling: `sampling:<lang>:<escaped-path>#<n>`.
  * **Path escaping:** Static resource, prompt, instruction, transport, and sampling IDs encode `%` as `%25` and `:` as `%3A` in the path segment and decode once for validation; legacy tool IDs keep their original encoding.
* **Static & verify fingerprints:** Lowercase hex SHA-256 over `rule_id \x00 repo-relative path \x00 surface identity \x00 anchor` (NUL-separated; line/column numbers excluded). Surface identity is the registered tool name for tools (static `SCHEMA-*` findings use the tool ID), static resource ID for resources, and static prompt/instruction ID for prompt/instruction findings.
  * `POISON` static: declaration path; anchor = field path + matched content (`instructions` for server instructions, `template[i]` for prompt templates).
  * `POISON` runtime: `<runtime>`; anchor = `live:` + field path + SHA-256(normalized text). `POISON-STATEFUL-RUG-PULL` uses changed field paths + canonical baseline/mutated diff hash; `POISON-BEHAVIORAL-EXFIL` uses `LivePoisonFingerprint(BehavioralExfil, targetSurface, trigger, promptID)`.
  * `CONTRACT`: handler/sink path; anchor = annotation key + sink category + normalized callee + ordinal.
  * `FS-*`, `CMD-*`, `SSRF-*`, `SQL-*`, `ENV-*`, `SECRET-RETURN-LEAK`: sink path; anchor = tainted parameter/source name (`"environment"` for parameterless `ENV-VARIABLE-EXPOSURE`; empty for parameterless `SECRET-RETURN-LEAK`) + normalized callee + ordinal (positive ordinals for direct calls; independent negative ordinals for propagated helper calls).
  * `TRANSPORT-*`: transport/OAuth path; `TransportFingerprint` hashes `rule_id \x00 path \x00 kind \x00 kind \x00 trigger \x00 ordinal`, where `kind` is the transport kind or `"oauth"` for OAuth/auth issues and the anchor prefix duplicates `kind`. Normalized triggers: `bind=<host>`, `bind=env_default:<host>`, `dns_rebinding_disabled`, `wildcard_allowed_hosts`, `missing_auth`, `cors=*`, `cors=reflected`, `cors_credentials`, `missing_host_origin_check`, `shared_server_instance`, `shared_transport_instance`, `shared_server_and_transport`, `weak_session_id_generator`, `ws_missing_origin`, `oauth_missing_audience`, `oauth_query_token`, `auth_fail_open_secret`, `oauth_consent_cookie_weak`, `oauth_open_redirect`, `oauth_http_endpoint`, `oauth_weak_pkce`, `oauth_token_passthrough`, `client_secret`, `workload_secret`, `private_key`.
  * `SAMPLING-*`: finding path; `SamplingFingerprint` hashes `rule_id \x00 path \x00 "sampling" \x00 trigger \x00 ordinal` (`"sampling"` is the surface identity; the anchor is the normalized trigger—`sampling_context_all_servers`, `sampling_context_this_server`, `sampling_system_prompt_taint`, `unbounded_sampling_loop`, `fastmcp_tool_concurrency_zero`—plus ordinal).
  * `CHAIN-*`: consumer path; `ChainFingerprint` hashes `rule_id \x00 path \x00 producer_tool \x00 consumer_tool \x00 anchor` (`symbol\x00literal_key\x00source_param\x00sink_rule_id\x00sink_callee` for `CHAIN-SHARED-STATE-SINK`; `workspace_exec_kind\x00<kind>` for `CHAIN-WRITE-EXEC`).
* **Live probe fingerprints:** Lowercase hex SHA-256 over `rule_id \x00 canonical_endpoint \x00 surface \x00 anchor` — never timestamps, request IDs, nonces, or bearer tokens (`POI-01` uses `live-instr:server` / `live-prompt:<name>` and field/trigger + matched content).
* **SARIF:** Emitted as `partialFingerprints["telltale/v1"]`.

---

## 4. Reporting, Sanitization & Atomic Publication (`internal/report`, `cmd/telltale`)

* **Formats:** Terminal summary, Canonical JSON (`1.2`/`1.3`), SARIF `2.1.0` (`message.text` only; UTF-8 byte columns converted to Unicode code-point columns via the snapshot or an in-memory ASCII snapshot for `eval`), and standalone HTML (`html/template` auto-escaped plain strings, embedded CSS, zero JS/external assets, badges for severity/gating/static/dynamic statuses, observed telemetry, `engine_warnings`, optional `eval_summary`, and non-gating `Unattributed Leads`). Non-nil `behavioral_anomaly` records render as Terminal/HTML badges and `behavioral_anomaly` + `source_attribution` SARIF `results[].properties`.
* **Sanitization & fail-closed redaction:**
  * Control, bidi, and zero-width codepoints escape as `<U+XXXX>` across terminal, HTML, and SARIF; raw ANSI from target data is never emitted.
  * Exact secret scrubbing (filesystem/env canary content tokens + base64/hex variants, protected `--target-env` values, probe `--token-a`/`--token-b`/`--wrong-aud-token` variants for tokens `≥ 6` bytes, ephemeral webhook secrets, Stage 2 LLM credentials `≥ 6` bytes + encoded/URL-escaped variants, and `decoy_fs` honeytokens + encoded variants) runs on all presentation text fields—including `behavioral_anomaly` and `eval_summary`—before heuristic scrubbing. Immutable identity fields (`ID`, `Fingerprint`), enum fields, `Target.Image.ImageID`, and summary count keys are not scrubbed in-place and rely on the final fail-closed `guardedOutput` byte guard.
  * Heuristic high-entropy and labeled-credential scrubbing runs on free-text fields, `live-res:` URIs, static surface-ID suffixes, and `unattributed_leads` callee/parameter fields while preserving non-secret fixture path tokens (`/restricted/<32-hex>`, `/restricted-mut/<32-hex>`, `/workspace-telltale/<32-hex>`) and synthetic `TELLTALE_CANARY_<8-hex>` env key names. Structured identifiers/paths use `SanitizeIdentifier` (skipping heuristic credential/token scrubbing while applying exact scrubbing and the fail-closed guard).
  * If any protected secret survives into rendered output bytes, reporting aborts with exit `2` before publication.
* **Atomic publication state machine (`internal/report/publish.go`):**
  1. **Validate & lock:** Reject invalid or duplicate destination paths (after resolving parent symlinks); acquire non-blocking `flock`s on sorted parent directories while polling `ctx.Done()`.
  2. **Stage:** Write each artifact (or copy spooled `SourcePath`) to a destination-dir temp file and `Sync`.
  3. **Backup & replace (`replace()`):** Reject special-file destinations and fail if the destination is a directory; hardlink-backup any existing regular file or symlink destination (`<temp>.bak`), then atomically `os.Rename` staged temp into place.
  4. **Terminal output:** Run `writeTerminal` callback (catching `EPIPE`).
  5. **Finish & rollback:** Deferred `finish(rollback)` runs in reverse order. Any error or `SIGINT`/`SIGTERM` in phases 1–4 rolls back all published artifacts and deletes temp files so fatal runs publish zero new files. *(If phases 1–4 succeed and backup cleanup fails in `finish(false)`, `Publish` exits `2` while leaving published files intact.)* Sweep per-repo reports publish atomically and independently before aggregate publication.

---

## 5. Finding Catalogs & SARIF Mapping

Code registries in `internal/rules/` (static), `internal/probe/catalog.go` (live probe), and `pkg/*` are authoritative for exact finding IDs, severities, CWE/OWASP/SEP mappings, and check IDs. `internal/verify/` (Stage 1 runtime) and `internal/eval/` (Stage 2 runtime) reuse those registered finding IDs without a separate finding catalog.

### Schema `1.2` Frozen Finding IDs

All 28 IDs below are permanently frozen in ID, severity, and fingerprint format. Runtime-discovered tool `POISON-*` findings reuse the same ID/severity with `origin: "runtime"`, `static_status: "none"`, `dynamic_status: "confirmed"`. Dynamic confirmation of a static finding preserves its fingerprint, origin, and static status.

| Finding ID | Severity | Static Status | CWE |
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
| `TRANSPORT-MISSING-AUTH` | medium (low on protected loopback) | suspected | CWE-306 |
| `TRANSPORT-DNS-REBINDING` | medium | suspected | CWE-350, CWE-346 |
| `TRANSPORT-WILDCARD-CORS` | medium | suspected | CWE-942 |
| `TRANSPORT-CORS-CREDENTIALS` | high | suspected | CWE-942 |
| `TRANSPORT-OAUTH-OPEN-REDIRECT` | high | suspected | CWE-601 |
| `TRANSPORT-OAUTH-INSECURE-CONFIG` | medium | suspected | CWE-319, CWE-345 |
| `TRANSPORT-OAUTH-TOKEN-PASSTHROUGH` | medium | suspected | CWE-287 |

### Schema `1.3` Additive Families & Code Registry Map

Look up exact IDs, severities, CWE/OWASP/SEP mappings, and check IDs directly in the authoritative registries below:

| Domain / Prefix | Authoritative Registry | Origin & Status Contract | `--verify` Dynamic Status |
| :--- | :--- | :--- | :--- |
| **Static return-side secret leak** (`SECRET-RETURN-LEAK`) | `internal/rules/env.go`, `internal/opengrep/rules/{python,typescript}/return_secret_taint.yaml` | `static`, `suspected`; separate from frozen `ENV-VARIABLE-EXPOSURE`. | `not_applicable` |
| **Static transport, OAuth, WebSocket, session & WIF** (`TRANSPORT-*`, static `AUTH-WIF-SPIFFE-INVALID`) | `internal/rules/transport.go`, `internal/rules/engine.go`, `internal/wif/wif.go` | `static`, `suspected` (`dynamic_status: not_run` in static mode). | `not_applicable` |
| **Static MCP sampling** (`SAMPLING-*`) | `internal/rules/` (`sampling.go`) | `static`, `suspected`, family `sampling_security`. | `not_applicable` |
| **Static intra-server tool chains** (`CHAIN-*`) | `internal/rules/chains.go` | `static`, `suspected`, family `tool_chain` (`chain_candidates[]` are non-gating). | `not_applicable` *(escalatable via `telltale eval`)* |
| **Prompt & server-instruction poisoning** (`POISON-SERVER-INSTRUCTIONS`, `POISON-PROMPT-TEMPLATE`) | `internal/rules/`, `internal/verify/`, `internal/probe/catalog.go` (`POI-01`) | Static: `proven` (Unicode) / `suspected` (directives); live/verify runtime: `origin: runtime`, `static_status: none`, `dynamic_status: confirmed`. | Verifiable (`stdio`) & live probe |
| **Shared offline/live `pkg/*` analyzers** (`SCHEMA-*`, `SKILL-*`, `APP-*`) | `pkg/{schemalint,skillaudit,appaudit}/`, `internal/rules/pkg_adapter.go`, `internal/probe/catalog.go` | Static: `proven` (deterministic) / `suspected` (`SKILL-LETHAL-TRIFECTA`); live probe: `runtime` / `confirmed`. | Static (`not_run` / `not_applicable`) or live probe |
| **Live HTTP, OAuth, session, extensions, cards, webhooks & H2-stdio** (`HTTP-*`, `AUTH-*`, `TASK-*`, `ELICIT-*`, `MRTR-*`, `CARD-*`, `EVENT-*`, `H2STDIO-*`) | `internal/probe/catalog.go` | `origin: runtime`, `static_status: none`, `dynamic_status: confirmed`, `location: nil`. | Live probe only |
| **Dynamic rug-pull & behavioral poisoning** (`POISON-STATEFUL-RUG-PULL`, `POISON-BEHAVIORAL-EXFIL`) | `internal/rules/poison.go`, `internal/rules/transport.go` (`DYN-01`/`EVAL-01`) | `origin: runtime`, `static_status: none`, `dynamic_status: confirmed`, `location: nil`. | Stage 1 & Stage 2 (`rug-pull`) / Stage 2 (`poison`) |

### Complete Registered Rule Index

Every registered static and live-probe finding ID is listed below with its catalog metadata. The code registries remain authoritative for the full title, summary, remediation, CWE/OWASP/spec mapping, and fingerprint contracts; `internal/rules/registry_completeness_test.go` and `internal/probe/registry_completeness_test.go` verify this index stays in sync.

**Static rule catalog (`internal/rules/`):**

| Rule ID | Severity | Family | Registry |
| :--- | :--- | :--- | :--- |
| `APP-CSP-ORIGIN-INVALID` | medium | app_security | `appCatalog` |
| `APP-DESTRUCTIVE-TOOL-VISIBLE` | high | app_security | `appCatalog` |
| `APP-DOM-XSS-OR-POSTMESSAGE` | high | app_security | `appCatalog` |
| `APP-MISPLACED-PERMISSIONS` | medium | app_security | `appCatalog` |
| `APP-UNSAFE-INLINE-CSP` | high | app_security | `appCatalog` |
| `AUTH-WIF-SPIFFE-INVALID` | medium | auth_security | `wifCatalog` |
| `CHAIN-SHARED-STATE-SINK` | high | tool_chain | `chainCatalog` |
| `CHAIN-WRITE-EXEC` | high | tool_chain | `chainCatalog` |
| `CMD-ARG-INJECTION` | high | command_injection | `catalog` |
| `CMD-CODE-EVAL` | high | command_injection | `catalog` |
| `CMD-INJECTION` | high | command_injection | `catalog` |
| `CONTRACT-DESTRUCTIVE-MUTATION` | high | contract_mismatch | `catalog` |
| `CONTRACT-OPENWORLD-NETWORK` | medium | contract_mismatch | `catalog` |
| `CONTRACT-READONLY-WRITE` | high | contract_mismatch | `catalog` |
| `ENV-DYNAMIC-LOOKUP` | high | env_leak | `catalog` |
| `ENV-VARIABLE-EXPOSURE` | high | env_leak | `catalog` |
| `FS-PATH-TRAVERSAL` | high | filesystem_escape | `catalog` |
| `FS-PATH-TRAVERSAL-DELETE` | high | filesystem_escape | `catalog` |
| `FS-PATH-TRAVERSAL-WRITE` | high | filesystem_escape | `catalog` |
| `FS-WEAK-PATH-GUARD` | medium | filesystem_escape | `catalog` |
| `POISON-BEHAVIORAL-EXFIL` | high | poisoning | `catalog` |
| `POISON-CROSS-TOOL-MISLEAD` | medium | poisoning | `catalog` |
| `POISON-HIDDEN-EXFIL` | high | poisoning | `catalog` |
| `POISON-INVISIBLE-UNICODE` | high | poisoning | `catalog` |
| `POISON-PROMPT-OVERRIDE` | medium | poisoning | `catalog` |
| `POISON-PROMPT-TEMPLATE` | high | poisoning | `poisonSurfaceCatalog` |
| `POISON-RUNTIME-DRIFT` | medium | poisoning | `catalog` |
| `POISON-SERVER-INSTRUCTIONS` | high | poisoning | `poisonSurfaceCatalog` |
| `POISON-STATEFUL-RUG-PULL` | high | poisoning | `catalog` |
| `SAMPLING-CONTEXT-OVERSHARE` | high | sampling_security | `catalog` |
| `SAMPLING-CONTEXT-THISSERVER` | low | sampling_security | `catalog` |
| `SAMPLING-SYSTEM-PROMPT-TAINT` | high | sampling_security | `catalog` |
| `SAMPLING-UNBOUNDED-TOOL-LOOP` | medium | sampling_security | `catalog` |
| `SCHEMA-DOS-LIMIT` | medium | schema_hygiene | `catalog` |
| `SCHEMA-HYGIENE-VIOLATION` | medium | schema_hygiene | `catalog` |
| `SCHEMA-REDOS-PATTERN` | high | schema_hygiene | `catalog` |
| `SCHEMA-REMOTE-REF` | high | schema_hygiene | `catalog` |
| `SCHEMA-URI-TEMPLATE-AMBIGUOUS` | medium | schema_hygiene | `catalog` |
| `SCHEMA-XMCP-HEADER-INVALID` | medium | schema_hygiene | `catalog` |
| `SCHEMA-XMCP-HEADER-SENSITIVE` | high | schema_hygiene | `catalog` |
| `SECRET-RETURN-LEAK` | high | env_leak | `catalog` |
| `SKILL-FRONTMATTER-PRIVILEGE-TRAP` | high | skill_security | `skillCatalog` |
| `SKILL-LETHAL-TRIFECTA` | critical | skill_security | `skillCatalog` |
| `SKILL-MALICIOUS-PRIMITIVE` | high | skill_security | `skillCatalog` |
| `SKILL-NONPORTABLE-HARNESS-KEY` | low | skill_security | `skillCatalog` |
| `SQL-INJECTION` | high | sql_injection | `catalog` |
| `SSRF-REDIRECT-BYPASS` | high | ssrf | `catalog` |
| `SSRF-UNRESTRICTED-URL` | high | ssrf | `catalog` |
| `TRANSPORT-AUTH-FAIL-OPEN-SECRET` | high | transport_security | `catalog` |
| `TRANSPORT-CORS-CREDENTIALS` | high | transport_security | `catalog` |
| `TRANSPORT-DNS-REBINDING` | medium | transport_security | `catalog` |
| `TRANSPORT-MISSING-AUTH` | medium | transport_security | `catalog` |
| `TRANSPORT-OAUTH-CONSENT-COOKIE-WEAK` | medium | transport_security | `catalog` |
| `TRANSPORT-OAUTH-INSECURE-CONFIG` | medium | transport_security | `catalog` |
| `TRANSPORT-OAUTH-MISSING-AUDIENCE` | high | transport_security | `catalog` |
| `TRANSPORT-OAUTH-OPEN-REDIRECT` | high | transport_security | `catalog` |
| `TRANSPORT-OAUTH-QUERY-TOKEN` | medium | transport_security | `catalog` |
| `TRANSPORT-OAUTH-TOKEN-PASSTHROUGH` | medium | transport_security | `catalog` |
| `TRANSPORT-SESSION-ID-WEAK` | medium | transport_security | `catalog` |
| `TRANSPORT-SHARED-SERVER-INSTANCE` | high | transport_security | `catalog` |
| `TRANSPORT-UNAUTH-EXPOSED` | high | transport_security | `catalog` |
| `TRANSPORT-WIF-STATIC-SECRET` | high | transport_security | `wifCatalog` |
| `TRANSPORT-WILDCARD-CORS` | medium | transport_security | `catalog` |
| `TRANSPORT-WS-MISSING-ORIGIN` | high | transport_security | `catalog` |

**Live probe finding catalog (`internal/probe/catalog.go`):**

| Finding ID | Check ID | Severity | Family |
| :--- | :--- | :--- | :--- |
| `APP-CSP-ORIGIN-INVALID` | `EXT-05` | medium | app_security |
| `APP-DESTRUCTIVE-TOOL-VISIBLE` | `EXT-05` | high | app_security |
| `APP-DOM-XSS-OR-POSTMESSAGE` | `EXT-05` | high | app_security |
| `APP-MISPLACED-PERMISSIONS` | `EXT-05` | medium | app_security |
| `APP-UNSAFE-INLINE-CSP` | `EXT-05` | high | app_security |
| `AUTH-AS-METADATA-INSECURE` | `AUTH-02` | high | auth_security |
| `AUTH-AUDIENCE-BYPASS` | `AUTH-03` | critical | auth_security |
| `AUTH-CIMD-NONCOMPLIANT` | `AUTH-04` | high | auth_security |
| `AUTH-DCR-DEPRECATED` | `AUTH-05` | medium | auth_security |
| `AUTH-DCR-SSRF-JWKS` | `AUTH-05` | high | auth_security |
| `AUTH-DPOP-VALIDATION-BYPASS` | `AUTH-06` | critical | auth_security |
| `AUTH-IDJAG-LEAKED-IDP-LIST` | `AUTH-07` | medium | auth_security |
| `AUTH-IDJAG-REFRESH-ISSUED` | `AUTH-07` | high | auth_security |
| `AUTH-PRM-INVALID` | `AUTH-01` | high | auth_security |
| `AUTH-SESSION-AS-AUTH` | `AUTH-09` | critical | auth_security |
| `AUTH-SESSION-CROSS-PRINCIPAL-HIJACK` | `AUTH-09` | high | auth_security |
| `AUTH-SESSION-ID-PREDICTABLE` | `AUTH-09` | high | auth_security |
| `AUTH-TOKEN-VALIDATION-BYPASS` | `AUTH-03` | critical | auth_security |
| `AUTH-WIF-SPIFFE-INVALID` | `AUTH-08` | medium | auth_security |
| `CARD-CONTRACT-INVALID` | `CARD-01` | medium | http_conformance |
| `CARD-CROSS-DOMAIN-HOP` | `CARD-02` | high | http_conformance |
| `CARD-SECRET-HEADER-PHISHING` | `CARD-02` | high | auth_security |
| `CARD-STALE-WELLKNOWN-PATH` | `CARD-01` | low | http_conformance |
| `ELICIT-PAYLOAD-UNSAFE` | `EXT-04` | high | extension_security |
| `ELICIT-RETIRED-OR-UNGATED` | `EXT-03` | medium | extension_security |
| `EVENT-PROTOCOL-DRIFT` | `EVT-01` | medium | extension_security |
| `EVENT-WEBHOOK-REPLAY-OR-TTL` | `EVT-03` | medium | extension_security |
| `EVENT-WEBHOOK-SIGNATURE-WEAK` | `EVT-03` | high | extension_security |
| `EVENT-WEBHOOK-SSRF-OR-HTTP` | `EVT-02` | critical | extension_security |
| `H2STDIO-SETTINGS-DOS-UNBOUNDED` | `H2-02` | medium | http_conformance |
| `H2STDIO-STDOUT-POLLUTION` | `H2-01` | high | http_conformance |
| `HTTP-ALLOWED-HOSTS-LEAK` | `HTTP-01` | low | http_conformance |
| `HTTP-CACHE-CONTRACT-INVALID` | `HTTP-06` | medium | http_conformance |
| `HTTP-CACHE-HEADER-MISMATCH` | `HTTP-06` | medium | http_conformance |
| `HTTP-CACHE-SCOPE-DRIFT` | `HTTP-06` | high | http_conformance |
| `HTTP-CACHE-TENANT-LEAK` | `HTTP-06` | critical | http_conformance |
| `HTTP-CROSS-CLIENT-LEAK` | `HTTP-08` | critical | http_conformance |
| `HTTP-DNS-REBINDING-HOST` | `HTTP-01` | high | http_conformance |
| `HTTP-DNS-REBINDING-ORIGIN` | `HTTP-01` | high | http_conformance |
| `HTTP-HEADER-BODY-SMUGGLING` | `HTTP-04` | high | http_conformance |
| `HTTP-LEGACY-ENDPOINT-DRIFT` | `HTTP-07` | high | http_conformance |
| `HTTP-ORIGIN-REQUIRED-FOR-NONBROWSER` | `HTTP-01` | low | http_conformance |
| `HTTP-STALE-DRAFT-ERROR-CODE` | `HTTP-04` | low | http_conformance |
| `HTTP-STATELESS-METHOD-DRIFT` | `HTTP-02` | medium | http_conformance |
| `HTTP-STATELESS-SESSION-HONORED` | `HTTP-03` | medium | http_conformance |
| `MRTR-TAMPERABLE-OR-REPLAYABLE` | `EXT-03` | critical | extension_security |
| `MRTR-UNSIGNED-REQUEST-STATE` | `EXT-03` | high | extension_security |
| `POISON-PROMPT-TEMPLATE` | `POI-01` | high | poisoning |
| `POISON-SERVER-INSTRUCTIONS` | `POI-01` | high | poisoning |
| `SCHEMA-DOS-LIMIT` | `SCH-01` | medium | schema_hygiene |
| `SCHEMA-HYGIENE-VIOLATION` | `SCH-03` | medium | schema_hygiene |
| `SCHEMA-REDOS-PATTERN` | `SCH-02` | high | schema_hygiene |
| `SCHEMA-REMOTE-REF` | `SCH-01` | high | schema_hygiene |
| `SCHEMA-URI-TEMPLATE-AMBIGUOUS` | `SCH-02` | medium | schema_hygiene |
| `SCHEMA-XMCP-HEADER-INVALID` | `HTTP-05` | medium | schema_hygiene |
| `SCHEMA-XMCP-HEADER-SENSITIVE` | `HTTP-05` | high | schema_hygiene |
| `SKILL-DYNAMIC-RESOURCES` | `SKL-01` | medium | skill_security |
| `SKILL-FRONTMATTER-PRIVILEGE-TRAP` | `SKL-02` | high | skill_security |
| `SKILL-INTEGRITY-MISMATCH` | `SKL-01` | high | skill_security |
| `SKILL-LETHAL-TRIFECTA` | `SKL-03` | critical | skill_security |
| `SKILL-MALICIOUS-PRIMITIVE` | `SKL-03` | high | skill_security |
| `SKILL-NONPORTABLE-HARNESS-KEY` | `SKL-02` | low | skill_security |
| `TASK-CROSS-PRINCIPAL-ORACLE` | `EXT-02` | high | extension_security |
| `TASK-ID-PREDICTABLE` | `EXT-02` | high | extension_security |
| `TASK-PROTOCOL-DRIFT` | `EXT-01` | medium | extension_security |
| `TRANSPORT-WIF-STATIC-SECRET` | `AUTH-08` | high | transport_security |

### SARIF `2.1.0` Mapping Rules

* **Rules (`rules[]`):** Each finding ID emits `id`, `shortDescription.text`, and sorted `properties.tags` containing every CWE, OWASP ID, and spec/RFC ref, plus `era:<era>` and `normative:<level>` when present.
* **Results (`results[]`):** `ruleId` equals the finding ID; `level` maps `critical`/`high` → `error`, `medium` → `warning`, `low`/`info` → `note`; `message.text` carries sanitized detail (`message.markdown` is never emitted); `partialFingerprints["telltale/v1"]` carries the deterministic fingerprint; `properties` emits `static_status`, `dynamic_status`, and optional `dynamic_reason`, `era`, `normative_level`, `deprecation_milestone`, `check_id`, comma-joined `owasp`, comma-joined `spec_refs`, `behavioral_anomaly`, and `source_attribution` only when non-empty. Findings with `location == nil` omit `locations`.