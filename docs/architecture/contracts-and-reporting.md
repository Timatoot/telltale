# Data Contracts, CLI Surface & Reporting — Architecture & Contracts

This document specifies the external contracts of `telltale` and `telltale-sweep`: Canonical JSON reporting (`1.2` implemented in Stage 1 Slice 1), CLI flags and tokenization, identity/fingerprints, and output sanitization/publication.

> Stage 1 (Slices 1–12) implements schema `1.2`, the identity contracts, and offline batch reporting. v4 extends schema `1.2` with optional engine warnings and implements version queries and structured HTML evidence ([v4 release-gate evidence](test-matrix.md#v4-release-gate)). v5 adds `--help` usage output/exit `0` and exempts non-secret sandbox fixture paths from heuristic secret redaction ([v5 release-gate evidence](test-matrix.md#v5-release-gate)). v6 adds optional non-gating `unattributed_leads` (`omitempty`) in schema `1.2` and tri-state `--interfile=auto|on|off` auto-escalation in `cmd/telltale-sweep` ([v6 release-gate evidence](test-matrix.md#v6-release-gate)). **v7** ([PLAN_V7.md](../plan_archive/PLAN_V7.md), [v7 release-gate evidence](test-matrix.md#v7-release-gate)) adds 8 additive finding IDs in schema `1.2` (26 total), optional `omitempty` fields on `TransportFact`, and expands `unattributed_leads` to 9 high-severity taint rules; the environment-variable leak family adds `ENV-DYNAMIC-LOOKUP` and `ENV-VARIABLE-EXPOSURE` (28 total) and expands `unattributed_leads` to 11 high-severity taint rules. **v8 P0** adds Schema `1.3` (probe target era/endpoint and era-aware finding metadata) plus 25 additive P0 finding IDs (53 total) and validates probe JSON/SARIF/HTML through the P0 mock suite and release gate ([P0 release-gate evidence](test-matrix.md#p0-release-gate)). **v8 P1** adds the `pkg/skillaudit` and `pkg/appaudit` analyzers (using authorized `golang.org/x/net/html`) plus 18 additive P1 finding IDs (71 total) wired into offline `telltale audit` and live `telltale probe`, with static fixtures, offline TLS mocks, and SARIF validation ([P1 release-gate evidence](test-matrix.md#p1-release-gate)). **v8 P2** adds 15 additive P2 finding IDs (86 total with the preserved 28 Schema `1.2` IDs), SEP-2127 Server Cards/AI Catalog, SEP-3415 Events/Webhooks + ephemeral TLS harness, SEP-3646 HTTP/2-over-stdio, and SEP-1932/990/1933 DPoP/ID-JAG/WIF checks/flags, with P2 fixtures, mock suites, and SARIF schema validation ([P2 release-gate evidence](test-matrix.md#p2-release-gate)).

---

## 1. Canonical `ScanReport` JSON Contract (`1.1` → `1.2`)

Schema `1.2` *(Stage 1)* is a strictly additive evolution of `1.1` (`1.0` → `1.1` → `1.2`). All paths are repo-relative POSIX paths. No absolute host paths, usernames, hostnames, or timestamps appear in Canonical JSON. Every array is deterministically sorted: `target.languages` lexicographically; `inventory` by `tool_id`; `resources` by `resource_id`; `transports` by `transport_id`; `findings` by severity (desc), then `id`, then `fingerprint`; and coverage arrays by their per-array keys (`files_skipped` by `path, reason`; `parse_errors` by `path, engine, reason`; `unresolved_registrations` by `path, line, reason`; `unresolved_descriptions` by `tool_id, field`; `cross_file_helper_calls` by `tool_id, callee_module`; `engine_warnings` by `engine, kind, rule_id, detail`).

Top-level object fields:

* **`schema_version`** (`string`): `"1.1"` (v2) → `"1.2"` *(Stage 1)* → `"1.3"` *(v8 P0–P2; see [§5](#5-schema-13-p0-finding-ids--sarif-mapping))*.
* **`tool`** (`object`): `name` (`"telltale"`), `version`, `opengrep_version`, `runtime_backend` (`"none"` | `"podman"`), `runtime_version` (nullable string), `interfile_enabled` (`bool`, *(Stage 1)*).
* **`target`** (`object`): `repo_name`, `mode` (`"static"` | `"verify"`), `languages` (sorted subset of `"javascript"`, `"python"`, `"typescript"`), `image` (nullable: `ref`, `image_id`).
* **`coverage`** (`object`):
  * `files_scanned` (`int`)
  * `files_skipped` (`path`, `reason` ∈ `symlink` | `non_regular` | `size_cap` | `count_cap` | `total_cap` | `engine_skipped`)
  * `parse_errors` (`path`, `engine`, `reason`; empty `path` permitted for scan-wide Opengrep, Tree-sitter, and verify-mode MCP diagnostics). Duplicate records are compacted.
  * `tools_discovered` (`int`), `resources_discovered` (`int`, *(Stage 1)*), `transports_discovered` (`int`, *(Stage 1)*)
  * `unresolved_registrations` (`path`, `line`, `reason`), `unresolved_descriptions` (`tool_id`, `field`)
  * `static_only_tools`, `runtime_only_tools`, `ambiguous_joins` (verify mode only)
  * `analysis_limits`: `cross_file_helper_calls` (`tool_id` — holding either a tool ID or a resource ID — and `callee_module`) and optional `engine_warnings` (v4). Both are informational. Each warning marshals `engine`, `kind`, `rule_id` (`omitempty`), and `detail`. Warnings are sorted by engine, kind, rule ID, and detail, then deduplicated. The kind is `interfile_depth_limit`, `interfile_graph_excluded`, or `semgrep_warning`. Details contain no host or snapshot paths. Empty warning lists are omitted, preserving the JSON representation for reports with no warnings.
* **`inventory`** (`array` of `ToolFact`):
  * `tool_id`, `name`, `source_location` (resolved handler span, declaration span when the handler is unresolved, or null for runtime-only tools)
  * `declared_description` (nullable string), `description_resolved`, `live_description` (nullable string, verify mode)
  * `parameters` (`name`, `declared_type`, `description` (nullable string), `description_resolved`)
  * `annotations` (`read_only_hint`, `destructive_hint`, `open_world_hint`, tri-state `true` | `false` | `null`)
  * `inferred_sinks` (`category`, `rule_id`, `span`, `normalized_callee`) — retained even when zero findings fire, enabling unannotated-sink reconnaissance in `telltale-sweep`.
* **`resources`** (`array` of `ResourceFact`, *(Stage 1)*):
  * `resource_id`, `name`, `uri_template`, `source_location`, `parameters` (URI template variable names, plus synthetic `"uri"` for low-level listed/read-handled resources), `inferred_sinks`.
* **`transports`** (`array` of `TransportFact`, *(Stage 1 + v7)*):
  * `transport_id`, `kind` (`"stdio"` | `"streamable_http"` | `"sse"`), `location`, `bind_host` (nullable), optional `bind_host_source` (`"env_default"`, `omitempty`), `auth_detected` (`bool`), `dns_rebinding_protected` (`bool`), `wildcard_cors` (`bool`), plus *(v7, optional `omitempty`)* `reflected_cors` (`bool`) and `credentials_cors` (`bool`).
* **`findings`** (`array` of `Finding`):
  * `id`: one of the 28 implemented finding IDs in [SPEC §3](../SPEC.md#frozen-finding-ids-for-schema-1x).
  * `fingerprint` (§4 below)
  * `origin` (`"static"` | `"runtime"`)
  * `family` (`"poisoning"` | `"contract_mismatch"` | `"filesystem_escape"` | `"command_injection"` *(Stage 1)* | `"ssrf"` *(Stage 1)* | `"sql_injection"` *(Stage 1)* | `"env_leak"` | `"transport_security"` *(Stage 1)*)
  * `title`, `summary`, `remediation`
  * `severity` (`"critical"` | `"high"` | `"medium"` | `"low"` | `"info"`)
  * `confidence` (`"high"` | `"medium"` | `"low"`)
  * `static_status` (`"proven"` | `"suspected"` | `"none"`)
  * `dynamic_status` (`"not_run"` | `"confirmed"` | `"not_reproduced"` | `"inconclusive"` | `"skipped"` | `"not_applicable"`)
  * `dynamic_reason` (nullable enum: `no_workspace_claim`, `server_crash`, `handshake_failed`, `protocol_violation`, `timeout`, `resource_limit`, `unsupported_schema`, `tool_error`, `response_truncated`, `ambiguous_join`, `noisy_workspace`, `budget_exhausted`, `tool_not_live`, `resource_not_live` *(Stage 2)*, `description_unresolved`)
  * `gating` (`bool`)
  * `tool_id` & `surface_id` (`omitempty`): static tool findings populate both `tool_id` and `surface_id` with the tool ID (preserving full `1.1` compatibility); runtime findings omit `surface_id`; resource and transport/OAuth findings serialize `"tool_id": ""` alongside `surface_id` (`resource_id` or `transport_id`).
  * `location` (one-based lines, byte columns, exclusive end; null for runtime findings)
  * `evidence` (`kind`: `"declared"` | `"inferred"` | `"observed"` | `"unknown"`; `source`: `"tree-sitter"` | `"opengrep"` | `"call-chain"` *(Stage 1)* | `"mcp-stdio"` | `"sandbox-fs"` | `"cli"`; `detail`, `redacted_excerpt`)
  * `mappings`: `cwe` (`[]string`)
* **`unattributed_leads`** *(v6 + v7, optional `array` of `UnattributedLead`, omitted when empty)*:
  * Populated **only** on zero-surface partial repositories (`tools_discovered == 0 && resources_discovered == 0 && !coverage_complete`) from Opengrep's 11 high-severity taint rules outside `scripts/` (including `cmd-arg-exec`, `ssrf-redirect-bypass`, `env-dynamic-lookup`, and `env-exposure`), deduplicated and deterministically capped at 256 entries.
  * Fields: `rule_id` (`cmd-exec` | `cmd-arg-exec` *(v7)* | `cmd-eval` | `sql-query` | `fs-write-taint` | `fs-delete-taint` | `fs-read` | `ssrf-redirect-bypass` *(v7)* | `ssrf-url` | `env-dynamic-lookup` | `env-exposure`), `category`, `span` (`Location`), `normalized_callee`, `tainted_parameter` (`omitempty`; uses synthetic `"environment"` for `env-exposure` when no metavariable source is present, and normalizes TS/JS destructured shorthand `{url url}` → `{url}`).
  * Deterministically sorted by `(rule_id, span.path, span.start_line, span.start_column, span.end_line, span.end_column, category, normalized_callee, tainted_parameter)`. Strictly non-gating (never enters `findings[]`, never affects `summary` counts or exit code `1`, and excluded from SARIF `2.1.0`).
* **`summary`**: `counts_by_severity`, `counts_by_static_status`, `counts_by_dynamic_status`, `gating_count`, `coverage_complete`, `policy_passed`, `analysis_exit_code` (`0` | `1` | `3`; never `2`).

Empty arrays encode as `[]` and empty maps as `{}`. Static reports omit the three verify-only coverage arrays.

---

## 2. CLI Surface Contracts

### 2.1 `telltale audit` (`cmd/telltale`)
Primary command: `telltale audit <repo-path> [flags]`. Flags may precede or follow `<repo-path>`. Artifact destinations must be distinct after resolving parent symlinks.

* A **version query** (v4) takes `--version`, `-version`, or `version` as the sole argument. It prints `telltale <version>\n` to `stdout` and exits `0` before dependency preflight. Extra arguments exit `2`.
* A **help query** (`telltale --help`, `telltale -h`, `telltale -help`, `telltale help`, `telltale help audit`, or `telltale audit --help` / `-h` / `-help`) prints CLI usage to `stdout` and exits `0` before dependency preflight. Missing subcommands, unknown subcommands, and invalid flags still write diagnostics to `stderr` and exit `2`.

* **Scope & analysis flags:**
  * `--lang <all|csv>` (default `all`: `python`/`py`, `typescript`/`ts`, `javascript`/`js`; combining `all` with a specific language exits `2`)
  * `--include-build`: walk `dist`, `build`, `out` even when sibling source exists
  * `--interfile` *(Stage 1)*: opt into Opengrep `--enable-interfile` (validated in preflight; fails with exit `2` if unsupported). Successful audits record the selected mode in `tool.interfile_enabled` (default `false`).
* **Output flags:** `--json <path>`, `--sarif <path>`, `--html <path>`, `--no-color` (ANSI status color is also automatically disabled whenever `stdout` is not a character device)
* **Policy flags:** `--fail-on <critical|high|medium|low>` (default `high`), `--verified-only`, `--strict`
* **Verification flags:**
  * `--verify` (requires `--image`)
  * `--image <local-oci-ref>`
  * `--run-cmd <command>` (shell-free tokenizer below; `{workspace}` claims FS boundary)
  * `--target-env <KEY=VALUE>` *(Stage 2, repeatable)*: literal container env pair; rejects bare keys, duplicate keys, and blocked loader/runtime/proxy keys; `{workspace}` in value claims FS boundary
  * `--timeout <duration>` (default `30s`, positive Go duration; set at least `15s` when verifying patched FS-mutation or CMD targets to cover per-payload 1s settle windows)
  * `--verify-budget <duration>` (default `10m`, positive Go duration)

**`--run-cmd` shell-free tokenization:**
* Split on unquoted ASCII whitespace; `'...'` is literal; inside `"..."`, only `\"` and `\\` escape; outside quotes, `\` escapes the next rune.
* Zero variable, glob, tilde, or command expansion.
* Exit `2` on unquoted shell metacharacters (`` | & ; < > ( ) $ ` ``), unterminated quotes, NUL bytes, empty argv, or an empty first executable token (e.g., `'' arg`).
* Replaces every literal `{workspace}` with `/workspace` and asserts effective argv in post-create container inspection.

### 2.2 Batch Hunting CLI (`cmd/telltale-sweep`, *(Stage 1)*)
A separate Go binary keeping `cmd/telltale` strictly single-repo and stateless.

* Run the sweep with `telltale-sweep <targets-dir-or-manifest> [flags]`.
  * Accepts either a directory whose immediate subdirectories are local repository checkouts (excluding `.git` and the resolved `--out-dir` path while retaining symlink entries), or a newline-delimited manifest or JSON array of local repository paths (any manifest filename ending in `.json` must parse as a JSON array; an empty manifest succeeds with zero targets and exit `0`). Relative entries resolve from the manifest directory. Duplicate paths are scanned once. Input is limited to 4,096 targets, 1 MiB per manifest, 65,536 immediate directory entries, paths ≤ 4,096 bytes and ≤ 256 components, and rejects paths containing a `.git` component.
  * Strictly offline: never invokes `git`, never accesses the network, never executes target code, never runs containers.
* A **version query** (v4) takes `--version` or `-version` as the sole argument. It prints `telltale-sweep <version>\n` to `stdout` and exits `0` before dependency preflight. Extra arguments exit `2`.
* A **help query** (`telltale-sweep --help` / `-h` / `-help`) prints CLI usage to `stdout` and exits `0` before dependency preflight.
* **Flags:**
  * `--workers <n>` (default `min(runtime.NumCPU(), 4)`, bounded `[1, 32]`)
  * `--per-repo-timeout <duration>` (default `2m`)
  * `--lang <all|csv>`, `--include-build`, `--fail-on`, `--no-color` (accepted for CLI parity; sweep emits a plain `tabwriter` table with no ANSI color)
  * `--interfile`: backward-compatible tri-state `--interfile=auto|on|off` (default `auto`, with bare `--interfile` / `--interfile=true` mapping to `on`, `--interfile=false` mapping to `off`). `auto` and `on` preflight Opengrep `--enable-interfile` fail-closed at startup (exit `2` if unsupported). In `on` mode, Opengrep `Timeout` / `OutOfMemory` parse diagnostics fail the repository row (`"timeout"` / `"static audit failed"`, exiting `2`), matching `telltale --interfile`. In `auto` mode, pass 1 runs fast intrafile and escalates to pass 2 (`--enable-interfile` reusing the pass-1 snapshot within the remaining `--per-repo-timeout` budget) strictly when `cross_file_helper_calls > 0`; if pass 2 times out or errors (including Opengrep `Timeout` or `OutOfMemory` diagnostics), the sweep retains the valid pass-1 report and records `interfile_fallback` (`"timeout"` or `"error"`) without failing the repo or forcing exit `2`. (`cmd/telltale` retains explicit boolean `--interfile`.)
  * `--json <path>`: writes deterministic aggregated triage JSON
  * `--out-dir <dir>`: optionally writes each completed per-repo `ScanReport` JSON file atomically inside `<dir>` immediately (creating missing parent directories as needed; emitting the winning pass-2 report on successful escalation, or pass 1 otherwise)
* **Progress:** Each completed repository writes `[completed/total] sanitized-name (elapsed-seconds) [status]` to `stderr`, serialized across workers. Progress never enters `stdout` or deterministic JSON. Completed per-repo reports survive cancellation and later output errors; aggregate publication remains atomic.
* **Aggregated Triage Output:**
  * Aggregate JSON encodes `{"repositories": [...]}` where each `repoSummary` element has fields: `repository`, `counts_by_severity`, `counts_by_family`, `tools_discovered`, `resources_discovered`, `unresolved_registrations`, `cross_file_helper_calls`, `parse_errors`, `coverage_complete`, `unattributed_leads`, `unannotated_sinks`, `interfile_enabled`, `interfile_fallback` (`omitempty`), `gating_count`, `error` (`omitempty`, e.g. `"timeout"`, `"static audit failed"`, `"cannot open local repository directory"`, `"invalid repository report"`, `"internal audit failure"`), `report_file` (`omitempty`), and `target_index`.
  * Each repository has a one-based `target_index` in sorted input path order. This distinguishes duplicate basenames while keeping absolute paths out of the published summary.
  * Ranked summary of repositories ordered by: (1) count/severity of findings, (2) count of zero-surface partial-repo `unattributed_leads` (`Leads` column), (3) count of high-risk unannotated `inferred_sinks` (`exec`, `fs_write`, `fs_delete`, `network`) on zero-finding repos, (4) error state & coverage health (`tools_discovered`, `resources_discovered`, `unresolved_registrations`, `cross_file_helper_calls`, parse errors). `counts_by_family` is emitted for triage context and does not affect ordering.
  * The terminal triage table includes `Leads` and `Interfile` (`yes` | `no` | `fallback:timeout` | `fallback:error`) columns and displays `"complete"`, `"partial"`, or the repository's `error` string in its status column.
  * `unannotated_sinks` records the total retained `exec`, `fs_write`, `fs_delete`, and `network` sink records across tools with all three behavioral hints null and across resources. Null includes unresolved hints. It is zero whenever the repository has any findings. The terminal table displays the same count, and larger counts rank first after severity counts and `unattributed_leads`, and before coverage. This count supplies triage context and leaves the findings policy gate unchanged.
  * One failing or timed-out target repo is recorded as a per-repo error entry in the sweep summary without aborting remaining repos. The sweep publishes the summary and exits `2` even if another repo has gating findings. With all repos audited, the exit code is `1` for gating findings and `0` otherwise. Escalated pass-2 timeouts/errors fall back to pass 1 and do not set `error` or exit `2`; parent-context cancellation (`SIGINT`/`SIGTERM`) still exits `2`.

### 2.3 P2 `telltale probe` flags (`cmd/telltale/probe.go`, `internal/config/probe.go`)

Live probing remains isolated to `telltale probe`; these flags are validated before execution and never alter offline `telltale audit`/`telltale-sweep` behavior.

* **Webhook harness (requires `--active-conformance`):** `--webhook-listen <host:port>`, `--webhook-callback-url <https://...>` (no userinfo/query/fragment), and optional paired `--webhook-tls-cert <path>` / `--webhook-tls-key <path>`. Supplying any of these without `--active-conformance` exits `2`; omitted cert/key generate an ephemeral in-memory ECDSA P-256 self-signed certificate valid for 10 minutes only for the bounded per-run callback listener.
* **HTTP/2 over stdio:** `--h2-stdio` switches to H2/stdio mode (no positional URL, report endpoint `h2-stdio://stdio`, default era `2027-draft`). Rootless Podman default uses `--image <local-oci-ref>` plus optional `--run-cmd "<cmd>"` and repeatable `--target-env KEY=VALUE`; explicit local developer opt-in uses `--unsafe-host-stdio --stdio-cmd "<cmd>"` with shell-free tokenization. `--image`, `--run-cmd`, and `--target-env` require `--h2-stdio`; `--h2-stdio` requires `--image` or `--unsafe-host-stdio`; `--unsafe-host-stdio` requires `--stdio-cmd`, rejects positional args, and cannot combine with `--image`/`--run-cmd`/`--target-env`. All invalid combinations exit `2`; all Podman sessions reuse fail-closed `--network=none` isolation and unconditional cleanup.

---

## 3. Identity & Fingerprints (`internal/model`)

* **Tool IDs (v1/v2 preserved):** `<lang>:<repo-relative path>:<registered name>` (`py:`, `ts:`, `js:`), `#<n>` (n ≥ 2) for duplicate names in the same file ordered by byte offset, `?<n>` for tools with computed or loop-registered names, and `live:<name>` for runtime-only tools. An unresolved `dynamic_listing` return contributes a registration gap only.
* **Resource IDs *(Stage 1)*:** `res:<lang>:<repo-relative path>:<uri-template-or-name>` (`#<n>` for duplicates, `?<n>` for unresolved, `live-res:<uri>` for runtime-only).
* **Transport IDs *(Stage 1)*:** `transport:<lang>:<repo-relative path>:<kind>#<n>` (and `transport:<lang>:<repo-relative path>:oauth#<n>` with per-path ordinals for static OAuth findings).
* In static resource and transport IDs, encode a literal `%` in the path as `%25` and a literal `:` as `%3A`. For example, `src/a:b.ts` with URI `file://{p}` produces `res:ts:src/a%3Ab.ts:file://{p}`. Decode the path exactly once for validation. The URI or name suffix retains its own syntax, and legacy tool IDs retain their v1/v2 encoding.
* **Fingerprints:** SHA-256 over `rule_id \x00 repo-relative path \x00 surface identity \x00 anchor` (NUL-separated). The surface identity is the registered tool name for tools and the static resource ID for resources. Fingerprints exclude line and column numbers. Existing v1/v2 Python and TS/JS fingerprints are preserved verbatim.
  * `POISON` static: declaration path; anchor = field path + matched content.
  * `POISON` runtime: `<runtime>`; anchor = `live:` + field path + SHA-256(normalized text).
  * `CONTRACT`: handler/sink file path; anchor = annotation key + sink category + normalized callee + ordinal.
  * `FS-*` (read, write, delete, *(v7)* weak guard), `CMD-*` (shell, eval, *(v7)* arg injection), `SSRF-*` (unrestricted URL, *(v7)* redirect bypass), `SQL-*`, `ENV-*`: sink file path; anchor = tainted parameter/source name (using synthetic `"environment"` for `ENV-VARIABLE-EXPOSURE` when no metavariable source is present) + normalized callee + ordinal.
  * For `CONTRACT` and taint rules, direct calls retain their original positive ordinals. Propagated calls use an independent counter and negative ordinals. The path remains the sink file path across helper attribution modes.
  * `TRANSPORT-*`: transport declaration (or OAuth handler/config) file path; anchor = transport kind (or `"oauth"`) + normalized rule trigger (e.g., `bind=0.0.0.0`, `missing_auth`, `cors=*`, `cors=reflected`, `cors_credentials`, `missing_host_origin_check`, `oauth_open_redirect`, `oauth_http_endpoint`, `oauth_weak_pkce`, `oauth_token_passthrough`) + ordinal. Existing v3–v6 triggers and fingerprints are preserved verbatim.
* **SARIF:** Emitted as `partialFingerprints["telltale/v1"]`.

---

## 4. Reporting, Sanitization & Atomic Publication (`internal/report`, `cmd/telltale`)

* Report formats are terminal summary, Canonical JSON (`1.1` → `1.2`), SARIF `2.1.0`, and standalone HTML. SARIF emits messages only in `message.text` and converts UTF-8 byte columns into Unicode code-point columns using the snapshot.
* The v4 HTML report has badges for severity, policy gating, and the labeled `Static:` and `Dynamic:` statuses. Recognized observed telemetry displays its payload in a code block and its metadata in a description list. Other evidence keeps its plain-text detail. The terminal and HTML reports show engine warnings under analysis limits. When `unattributed_leads` is non-empty, both terminal and standalone HTML reports display a clearly labeled non-gating `Unattributed Leads` section (escaped and sanitized via the shared `presentation` pass and `html/template`; omitted from SARIF `2.1.0`). The HTML report passes untrusted text to `html/template` as plain strings for auto-escaping and uses embedded CSS with zero JavaScript or external assets.
* **Sanitization & redaction:**
  * Control, bidi, and zero-width codepoints rendered as visible `<U+XXXX>` escapes across terminal, HTML, and SARIF; raw ANSI from target data never emitted.
  * Reporters scrub canary content tokens (and their base64/hex variants) and non-trivial `--target-env` values across **all** fields, and run the heuristic high-entropy secret pass across free-text fields, `live-res:` URIs, static surface-ID suffixes, and `unattributed_leads` callee/parameter fields. Structured identifier and path fields (tool names, parameter names, repository-relative paths, legacy tool IDs, static surface-ID path prefixes, sink categories/rule IDs/normalized callees, CWE mappings) intentionally skip the heuristic pass via `SanitizeIdentifier` so identifiers and file paths are not mangled, while still enforcing exact canary/`--target-env` scrubbing and the fail-closed output guard. Exact secret and labeled credential scrubbing runs before the heuristic token pass. The heuristic pass preserves telltale's exact non-secret fixture path tokens (`/restricted/<32-lowercase-hex>` and `/restricted-mut/<32-lowercase-hex>`), including their use in traversal paths and `payload=` evidence. If a canary or protected environment value survives into rendered bytes, reporting aborts with exit `2` before publication.
* **Atomic publication state machine (`internal/report/publish.go`):**
  1. **Validation & locking:** Rejects directory/special destinations and duplicate targets (after resolving parent symlinks), then acquires non-blocking directory `flock`s on sorted parent directories while polling `ctx.Done()`.
  2. **Staging:** Writes each artifact's bytes (or copies from a spooled `SourcePath` file) to a per-target temp file in the destination directory and `Sync`s it.
  3. **Backup & atomic replace:** For any existing regular destination file, creates a hardlink backup (`<temp>.bak`), then atomically `os.Rename`s the staged temp file into place (clearing `a.temp` once renamed).
  4. **Terminal output:** Executes the `writeTerminal` callback (e.g., writing to `stdout`, catching `EPIPE` on closed pipes).
  5. **Finish & rollback:** A deferred `finish(rollback)` runs in reverse artifact order with `rollback := err != nil`. Any error or `SIGINT`/`SIGTERM` during phases 1–4 rolls back every published artifact (restoring backups or removing newly created files) and removes temp files so failed publishes leave zero partial artifacts. Note one post-publication edge: if phases 1–4 succeed (`err == nil`, so `rollback == false`) and removing a backup file in `finish(false)` then fails, `Publish` returns a non-nil error (exit `2`) while leaving the already-published files in place.
  * Sweep repository reports are separate atomic publications: each completed report remains available if a later repository, aggregate publication, or console write fails. The final aggregate rolls back independently.

---

## 5. Schema `1.3` P0 Finding IDs & SARIF Mapping

The 25 additive P0 finding IDs below preserve every Schema `1.2` ID, severity, and v1–v7 fingerprint. Each is registered with fixed metadata in `internal/probe/catalog.go` (live) and/or `internal/rules/engine.go` (static schema checks). Canonical JSON probe reports use `schema_version: "1.3"`, `target.mode: "probe"`, canonical `target.endpoint`, and `target.protocol_era`; live findings use `origin: "runtime"`, `static_status: "none"`, `dynamic_status: "confirmed"`, and `mappings` containing `cwe`, `owasp`, `spec_refs`, and `check_id`.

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
| `AUTH-DCR-DEPRECATED` | `AUTH-05` | `medium` | `warning` | `CWE-287`, `CWE-757` | `MCP07` | `SEP-991`, `PR-2858` | `Deprecated` |
| `SCHEMA-REMOTE-REF` | `SCH-01` | `high` | `error` | `CWE-918`, `CWE-611` | `MCP05` | `SEP-2106` | `MUST` |
| `SCHEMA-DOS-LIMIT` | `SCH-01` | `medium` | `warning` | `CWE-674`, `CWE-400` | `MCP05` | `SEP-2106` | `MUST` |
| `SCHEMA-REDOS-PATTERN` | `SCH-02` | `high` | `error` | `CWE-1333` | `MCP05` | `SEP-2106` | `MUST` |
| `SCHEMA-URI-TEMPLATE-AMBIGUOUS` | `SCH-02` | `medium` | `warning` | `CWE-1333`, `CWE-20` | `MCP05` | `RFC-6570` | `SHOULD` |
| `SCHEMA-HYGIENE-VIOLATION` | `SCH-03` | `medium` | `warning` | `CWE-20`, `CWE-116` | `MCP03`, `MCP05` | `SEP-986`, `SEP-2106` | `MUST` |

### SARIF `2.1.0` mappings and artifact checks

* **Rules:** each finding ID is a SARIF `rules[]` entry (`id`, `shortDescription.text`) with sorted `properties.tags` containing every CWE, OWASP ID, and spec/RFC ref, plus `era:<era>` and `normative:<level>`. `AUTH-DCR-DEPRECATED` carries `normative:Deprecated` and result `deprecation_milestone: "PR-2858/SEP-991"`; `ELICIT-RETIRED-OR-UNGATED` carries `normative:Deprecated` and `deprecation_milestone: "SEP-2322/2026-07-28"`.
* **Results:** `ruleId` is the finding ID; `level` maps `critical`/`high` → `error`, `medium` → `warning`, `low`/`info` → `note`; `message.text` carries title/surface/summary/evidence and `message.markdown` is never emitted; `partialFingerprints["telltale/v1"]` is the deterministic probe fingerprint (SHA-256 over finding ID, canonical endpoint, surface, anchor; never tokens/timestamps); `properties` includes `static_status`, `dynamic_status`, `era`, `normative_level`, `check_id`, comma-joined `owasp`, comma-joined `spec_refs`, and `deprecation_milestone` when present. Probe findings have no source location, so `locations` is omitted.
* **Evidence:** `TestP0ProbeCLIEndToEnd` validates CLI-generated JSON `1.3`, SARIF `2.1.0` via offline `check-jsonschema`, and HTML escaping/no-XSS for compliant/vulnerable `2026-07-28` TLS mocks and a legacy `2025-11-25` mock, with zero leaked `--token-a`/`--token-b` bytes. `TestP0LiveFindingClasses` covers all 25 live P0 IDs through the test-only secondary dial path and asserts the SARIF mapping fields (including `AUTH-DCR-DEPRECATED`). Complete gate results are recorded in [test-matrix.md § P0 release gate](test-matrix.md#p0-release-gate).

### P1 Finding IDs

The 18 additive P1 finding IDs below preserve every Schema `1.2` and P0 ID, severity, and fingerprint. Static `pkg/skillaudit`/`pkg/appaudit` findings use `origin: "static"` (`static_status` `proven`, or `suspected` for `SKILL-LETHAL-TRIFECTA`); P1 live findings are normalized to `origin: "runtime"`, `static_status: "none"`, `dynamic_status: "confirmed"`, and `location: nil`.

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
| `ELICIT-RETIRED-OR-UNGATED` | `EXT-03` | `medium` | `warning` | `CWE-755`, `CWE-284` | `MCP07` | `SEP-2322` | `Deprecated` |
| `MRTR-UNSIGNED-REQUEST-STATE` | `EXT-03` | `high` | `error` | `CWE-345`, `CWE-565` | `MCP07` | `SEP-2322` | `MUST` |
| `MRTR-TAMPERABLE-OR-REPLAYABLE` | `EXT-03` | `critical` | `error` | `CWE-345`, `CWE-294` | `MCP07` | `SEP-2322` | `MUST` |
| `ELICIT-PAYLOAD-UNSAFE` | `EXT-04` | `high` | `error` | `CWE-522`, `CWE-601` | `MCP03`, `MCP07` | `SEP-1036` | `MUST` |

* **P1 evidence:** `TestP1ProbeCLIEndToEnd` validates CLI-generated Canonical JSON `1.3`, structural SARIF `2.1.0`, and HTML XSS/token hygiene for compliant and vulnerable P1 TLS mocks (all 18 IDs, zero token leakage); `TestP1ProbeSARIFSchema` validates both reports offline via `check-jsonschema` under `-tags=staticacceptance`. `internal/audit/p1_fixtures_test.go` verifies static `testdata/fixtures/p1_skills/{vuln,benign}` and `p1_apps/{vuln,benign}` wiring. Complete gate results are recorded in [test-matrix.md § P1 release gate](test-matrix.md#p1-release-gate).

### P2 Finding IDs

The 15 additive P2 finding IDs below preserve every Schema `1.2`, P0, and P1 ID, severity, and fingerprint (86 total finding IDs). Live wire findings use `origin: "runtime"`, `static_status: "none"`, `dynamic_status: "confirmed"`, and `location: nil`; static `AUTH-WIF-SPIFFE-INVALID` / `TRANSPORT-WIF-STATIC-SECRET` findings use `origin: "static"`, `static_status: "suspected"`, and `dynamic_status: "not_run"` with tree-sitter evidence.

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

**P2 SARIF mapping:** P2 live findings follow the same catalog-driven P0/P1 SARIF `2.1.0` contract (`rules[].properties.tags`, result `properties`, deterministic `partialFingerprints["telltale/v1"]`, no `message.markdown`, omitted `locations`); `CARD-STALE-WELLKNOWN-PATH` emits `normative_level: "Deprecated"` and `deprecation_milestone: "SEP-2596"`; H2 findings emit `era: "2027-draft"` with evidence source `h2-stdio`. P2 evidence: `TestP2ProbeHTTPE2E` and `TestP2ProbeH2StdioE2E` validate compliant/vulnerable P2 reports, deterministic fingerprints, zero token/webhook/refresh-secret leakage, and HTML XSS escaping; `TestP2ProbeSARIFSchema` (`-tags=staticacceptance`) validates both HTTP and H2 P2 SARIF offline via `check-jsonschema`; `TestP2WIFFixtures` validates static positive/negative `testdata/fixtures/p2_wif/{vuln,benign}`. Complete gate results are recorded in [test-matrix.md § P2 release gate](test-matrix.md#p2-release-gate).

