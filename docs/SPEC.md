# telltale — Product Specification

---

## 1. Purpose & Surfaces

**telltale** is a local-first, static-first, canary-verified security scanner for Model Context Protocol (MCP) server repositories, paired with explicitly isolated networked surfaces for live endpoint probing and opt-in dynamic behavioral evaluation.

* **`telltale audit <repo-path>`** — Offline static security audit for MCP server repositories (currently Python, TypeScript, and JavaScript: tools, resources, prompts, server instructions, HTTP/SSE/WebSocket transports, static OAuth/WIF, sampling security, schemas, skills, MCP Apps, and intra-server tool chains), with opt-in offline `--verify` dynamic exploit confirmation inside hardened `--network=none` Rootless Podman containers (`stdio` only).
* **`telltale-sweep <dir-or-manifest>`** — Offline parallel batch scanner over local pinned repository checkouts, producing ranked triage summaries (`findings` > `unattributed_leads` > unannotated high-risk `inferred_sinks` > coverage health) with auto-escalating `--interfile=auto|on|off`.
* **Isolated Networked Surfaces** *(compile-time import-graph enforced)*:
  * **`telltale probe <url>`** *(or `--h2-stdio`)* — SSRF-hardened raw HTTP/MCP wire client (and optional local HTTP/2-over-stdio transport) for live protocol conformance, authentication and session security, caching, schema (`inputSchema`/`outputSchema`/`$id`), skill, app, and extension security checks.
  * **`telltale eval [flags]`** *(opt-in Stage 2)* — Isolated networked behavioral evaluation consuming an optional Canonical `ScanReport` (required for `all`/`escalate`) and a pre-existing local OCI image for oracle-gated multi-step exploit escalation (`escalate`, seeded from static `chain_candidates[]` and persisting `eval_summary`), zero-LLM stateful rug-pull fuzzing (`rug-pull`), live cross-server honeytoken poisoning (`poison`), or all three in sequence (`all`). Emits a Schema `1.3` `ScanReport` with `target.mode: "eval"` and shares `telltale audit` policy, redaction, and exit-code semantics.

**Signal philosophy:** Emit high-signal, evidence-backed findings without claiming that absence of findings proves safety. Unannotated dangerous sinks remain reconnaissance in `inventory[].inferred_sinks`, zero-surface partial-repo taint matches remain non-gating `unattributed_leads`, and cross-tool `chain_candidates[]` (including 3-bit Lethal Trifecta reconnaissance) remain non-gating escalation seeds rather than noisy findings.

---

## 2. Primary User Flows

* **Static Audit (`telltale audit`):** Inspects a private per-run snapshot of in-budget source files (plus bounded read-only `tsconfig.json` path aliases, `SKILL.md` bundles, and referenced `ui://` HTML) without executing target code, invoking `git`, or accessing the network. Combines Opengrep sink/taint analysis (including STDIO launcher, container-CLI argument injection, deserialization/SSTI/VM-escape sinks, bidirectional return-side secret leaks, and sampling system-prompt taint) with Tree-sitter extraction of tools, resources, MCP prompts, server instructions, HTTP/SSE/WebSocket transports, static OAuth/auth/consent-cookie configuration, and MCP sampling usage plus bounded cross-file linking and deterministic intra-server tool-chain analysis (`CHAIN-*` findings and non-gating `chain_candidates[]`), then publishes terminal, Canonical JSON, SARIF `2.1.0`, and standalone HTML reports atomically.
* **Offline Dynamic Verification (`telltale audit --verify --image <local-oci-ref>`, Stage 1):** Preflights Opengrep, local Rootless Podman, local image presence (never building or pulling), and optional Linux seccomp/`ptrace_scope` capability (`--seccomp=auto|require|off`, default `auto`; `require` exits `2` when unavailable, `off` disables cleanly). Runs isolated `--network=none` containers (warm read-only pool for read-only hypotheses; fresh disposable containers mandatory for mutating/exec hypotheses), proves every isolation setting via post-create `inspect` before `start`, speaks MCP over `stdio`, runs the bounded zero-LLM stateful rug-pull fuzzer when remaining `--verify-budget` is at least `10s`, assigns terminal `dynamic_status` via independent host-side kernel, filesystem, and canary oracles, and unconditionally cleans up all containers and fixtures.
* **Batch Sweep (`telltale-sweep`):** Audits local checkouts in parallel with per-repo failure isolation. In default `--interfile=auto` mode, runs intrafile first and escalates to `--enable-interfile` on the **exact same snapshot** when cross-file helper limits are hit, falling back gracefully to pass 1 on pass-2 timeout or error.
* **Live Probe (`telltale probe`):** Strictly read-only by default; every state-creating or mutating check requires `--active-conformance`. Negotiates protocol era (`--era auto` tries `2026-07-28` `server/discover` before `2025-11-25` `initialize`; explicit `--era` values never silently fall back). `--h2-stdio` defaults to `--network=none` Rootless Podman and requires explicit `--unsafe-host-stdio --stdio-cmd` for host execution.
* **Opt-In Networked Evaluation (`telltale eval`, Stage 2):** Operates behind the networked package boundary on an existing `ScanReport` (required for `--eval-mode all|escalate`, optional for `poison|rug-pull`) and a pre-existing local OCI image. `--eval-mode all` runs `rug-pull` → `escalate` → `poison`: zero-LLM stateful rug-pull fuzzing on the Stage 1 Podman sandbox; bounded multi-turn escalation (shared dependency map seeded from static `chain_candidates[]`, chain-consumer candidates prioritized) only on high/critical Stage 1-verifiable findings still `not_reproduced`/`inconclusive`/`not_run` (executing proposed tool-call sequences inside the Stage 1 `--network=none` Podman/seccomp/`inotify` sandbox with deterministic oracle-only confirmation); and live LLM cross-server honeytoken poisoning against in-process `decoy_fs`/`decoy_sink` servers. Escalation persists `eval_summary` counts (`candidates_selected`, `candidates_attempted`, `confirmed_count`, `exhausted_count`, `skipped_count`, `tokens_used`) and capped `dependency_edges` in the published report. LLM providers speak OpenAI-compatible, Anthropic, or Gemini wire dialects over stdlib HTTP with dial-time SSRF protection, strict turn/token/wall-clock budgets, and API keys accepted only via `--llm-api-key-env` or `--llm-api-key-file`. All runs publish Terminal/JSON/SARIF/HTML atomically through `report.Publish`, scrub LLM keys, `--target-env` values, Stage 1 canaries, and decoy honeytokens fail-closed, and guarantee container/fixture cleanup via `cleanupGuard` and `context.WithoutCancel`.

---

## 3. Scope, Detection Families & Documentation Map

### Detection Families
* **Offline static (`telltale audit`, `telltale-sweep`):** `POISON-*` (tool metadata, server instructions, and prompt templates/description/argument/template Unicode and directives; `POISON-SERVER-INSTRUCTIONS` and `POISON-PROMPT-TEMPLATE`), `CONTRACT-*` (annotation vs. sink mismatch), `FS-*` (read/write/delete traversal & weak path guards, including prompt-handler taint with `SurfaceID: prompt:*` and empty `tool_id`), `CMD-*` (shell, eval, CLI argument injection, STDIO launcher injection, container-CLI argument injection, and deserialization/SSTI/VM-escape sinks), `SSRF-*` (unrestricted URL & redirect bypass), `SQL-*` (raw SQL injection), `ENV-*` (dynamic env lookup & wholesale env exposure), `SECRET-RETURN-LEAK` (secret-named env reads, credential file reads, and inbound `Authorization` headers returned through MCP responses), `TRANSPORT-*` (HTTP/SSE/WebSocket bind/auth/DNS/CORS, shared server/transport instance reuse, session-ID entropy, OAuth audience/query-string tokens/fail-open env secrets/consent-cookie hygiene, static OAuth, and static WIF secrets), `SAMPLING-*` (context overshare, unguarded `thisServer`, system-prompt taint, unbounded sampling loops and FastMCP `tool_concurrency=0`), `CHAIN-*` (intra-server shared-state-to-sink `CHAIN-SHARED-STATE-SINK` and workspace write-to-execution `CHAIN-WRITE-EXEC`, plus non-gating `chain_candidates[]` including 3-bit Lethal Trifecta reconnaissance), plus shared offline `SCHEMA-*` (inputSchema and explicit outputSchema references, patterns, `$id` base URIs, and hygiene), `SKILL-*`, `APP-*`, and `AUTH-WIF-SPIFFE-INVALID` checks.
* **Offline dynamic `--verify` (Stage 1, `stdio` only):** Confirms `POISON-*` (including `POISON-SERVER-INSTRUCTIONS`, `POISON-PROMPT-TEMPLATE`, live `prompts/list` metadata and bounded read-only `prompts/get` text inspection, and runtime-only `POISON-STATEFUL-RUG-PULL` from cross-turn tool/resource/instruction/prompt mutations), `CONTRACT-*` (including `openWorldHint=false` via seccomp `connect()`), `FS-PATH-TRAVERSAL*` (requires `{workspace}` claim), `FS-WEAK-PATH-GUARD`, `CMD-*` (including deserialization/SSTI/VM-escape payload families and container-CLI `docker`/`podman`/`kubectl` argv probes), `SSRF-*` (via seccomp `connect()`, allowlisted loopback `SECCOMP_IOCTL_NOTIF_ADDFD` 302 grafting, and `file:///restricted/<file-id>` SSRF-to-LFI response-canary, seccomp `openat`/`openat2`, and host `inotify` oracles), and `ENV-*` (via per-run env canary). `SQL-*`, `TRANSPORT-*`, `SAMPLING-*`, `CHAIN-*`, and `SECRET-RETURN-LEAK` remain static-only under `--verify` (`not_applicable`; `CHAIN-*` is escalatable via `telltale eval`). When host kernel/seccomp telemetry is unavailable, seccomp-dependent hypotheses degrade cleanly to `skipped`/`inconclusive`.
* **Live probe (`telltale probe`):** `HTTP-*`, `AUTH-*`, `SCHEMA-*`, `SKILL-*`, `APP-*`, `TASK-*`, `ELICIT-*`, `MRTR-*`, `CARD-*`, `EVENT-*`, `H2STDIO-*`, and read-only `POI-01` (`POISON-SERVER-INSTRUCTIONS`, `POISON-PROMPT-TEMPLATE`) across `2025-11-25`, `2026-07-28`, and `2027-draft` eras.
* **Opt-in behavioral evaluation (`telltale eval`):** Graph-seeded multi-step stateful exploit escalation (dependency map seeded from static `chain_candidates[]`, chain-consumer candidates prioritized, oracle-gated via Stage 1, `eval_summary` counts and capped `dependency_edges` persisted), zero-LLM `POISON-STATEFUL-RUG-PULL` fuzzing, and cross-server honeytoken `POISON-BEHAVIORAL-EXFIL` evaluation over `all`, `escalate`, `poison`, and `rug-pull` modes.

### Subsystem Specifications (Load on Demand)
Read the relevant spoke doc before modifying a subsystem; treat code registries as authoritative for exact rule/catalog lists:

| Subsystem | Source of Truth |
| :--- | :--- |
| Architecture overview, tech stack & package layout | [ARCHITECTURE.md](ARCHITECTURE.md) |
| Ingestion, snapshot exclusions, Opengrep & static rule precision | [architecture/static-pipeline.md](architecture/static-pipeline.md), [architecture/opengrep-prefilter.md](architecture/opengrep-prefilter.md) |
| Cross-file discovery, schemas, routers, intra-server tool chains & `unattributed_leads` | [architecture/cross-file-discovery.md](architecture/cross-file-discovery.md) |
| HTTP/SSE/WebSocket transport linking, shared-instance/session/auth/OAuth/consent-cookie rules & MCP sampling security | [architecture/transport-and-oauth.md](architecture/transport-and-oauth.md), [architecture/static-pipeline.md](architecture/static-pipeline.md) |
| Rootless Podman isolation, seccomp/ADDFD/`inotify`, `stdio` client, Stage 1 oracles & Stage 2 boundary | [architecture/dynamic-verify.md](architecture/dynamic-verify.md) |
| Live `telltale probe`, SSRF client, H2-over-stdio, webhooks & `pkg/*` | [architecture/live-probe.md](architecture/live-probe.md) |
| Canonical JSON `1.2`/`1.3`, CLI flags, fingerprints, SARIF & finding catalogs | [architecture/contracts-and-reporting.md](architecture/contracts-and-reporting.md), `internal/rules/`, `internal/probe/catalog.go` |
| Edge-case test matrix & release-gate suites | [architecture/test-matrix.md](architecture/test-matrix.md) |

---

## 4. Core Product & Security Invariants

* **Offline / Network Boundary:** `telltale audit` (static and Stage 1 `--verify`), `telltale-sweep`, `internal/audit`, static packages, and `pkg/*` analyzers must never execute target code on the host, invoke `git`, open outbound network sockets, make LLM calls, or import networked packages (`internal/rawprobe`, `internal/probe`, or Stage 2 evaluation packages). Static `chain_candidates[]` are computed deterministically offline; `telltale eval` consumes them only across the Canonical JSON contract boundary. All outbound network code lives exclusively behind explicitly isolated networked surfaces, enforced by compile-time import-graph tests.
* **Public `pkg/*` Purity:** `pkg/linttypes`, `pkg/schemalint`, `pkg/skillaudit`, and `pkg/appaudit` remain pure-Go, deterministic, and free of `internal/` imports, network access, and subprocess execution.
* **No Image Builds or Pulls:** Never build container images or pull from registries (`--pull=never`); require pre-existing local images only.
* **Fail-Closed Container Isolation (`--verify` & Podman `--h2-stdio`):** Require local Rootless Podman (`crun`, cgroup v2 `cpu`/`memory`/`pids`). Inspect every container after `create` and before `start` (`--network=none`, non-root, `--cap-drop=ALL`, `no-new-privileges`, `--read-only`, private PID/IPC, resource limits, exact expected mounts—including conditional `/restricted-mut` or `/workspace-telltale` only on their dedicated sessions—zero devices, exact expected env, and optional `run.oci.seccomp.receiver` + custom seccomp profile only when syscall observation is enabled) and verify cgroups post-start. Any mismatch removes the container and exits `2`—never fall back to host execution. Host H2-stdio runs only on explicit `--unsafe-host-stdio --stdio-cmd` (shell-free argv). Allowlisted host-loopback FD grafting (`SECCOMP_IOCTL_NOTIF_ADDFD`) may serve synthetic RFC 5737 test endpoints on `127.0.0.1:0` while keeping `--network=none` intact.
* **Two-Tier Probe SSRF Defense:** `telltale probe` validates resolved IPs at dial time (unmapping IPv4-mapped IPv6, failing closed on dual-homed DNS) and never follows redirects (`http.ErrUseLastResponse`). Primary target private/loopback access requires `--allow-private-target`; server-supplied secondary URLs (`resource_metadata`, AS metadata, CIMD, Server Cards, AI Catalog, cross-domain hops, redirects) are **always** blocked from private/loopback/link-local/metadata/CGNAT/ULA ranges with zero CLI override.
* **Read-Only Probe Default:** State-creating or mutating probes (including active task sampling, MRTR retries, webhook harness, DPoP matrix, active CIMD/ID-JAG checks, concurrent client isolation `HTTP-08`, stateful session security `AUTH-09`, and active DCR `jwks_uri` SSRF probes `AUTH-05`) are strictly gated behind `--active-conformance` and record `skipped_opt_in` when disabled. Default probes remain read-only, including `POI-01` inspection of negotiated server instructions, paginated `prompts/list` metadata, and `{}`-argument `prompts/get` requests for up to 16 zero-required-argument prompts. MRTR retries always send `action: "decline"`.
* **Secret, Canary & Credential Hygiene:**
  * `--target-env` accepts literal `KEY=VALUE` only (bare keys and blocked loader/runtime/proxy keys exit `2`); `{workspace}` expands to `/workspace` and claims the FS boundary, while `{stub_url}` expands to `http://198.51.100.10:8080` without claiming it.
  * Canaries (filesystem and per-run env) and CMD markers use independent `crypto/rand` values; canary content tokens never appear in outgoing tool/resource inputs.
  * Canary tokens, protected `--target-env` values, `--token-a`/`--token-b`/`--wrong-aud-token` values (and encoded/JWT variants), DPoP private keys, ephemeral webhook secrets, Stage 2 LLM provider credentials (raw/base64/URL-encoded variants), and per-run `decoy_fs` honeytokens never appear in reports, fingerprints, or diagnostics. LLM API keys are accepted only via `--llm-api-key-env` or `--llm-api-key-file` (never a literal `--llm-api-key` flag). Fail-closed redaction aborts with exit `2` before any output can leak.
* **Honest Evidence, Deterministic Verdict Authority & Coverage Separation:**
  * Never collapse severity, confidence, static status, dynamic status, and coverage into an opaque trust score.
  * Dynamic outcomes can only *add* proof (`confirmed`); `not_reproduced`, `inconclusive`, and `skipped` never downgrade a static finding or remove it from gating. Confirmation of OS, filesystem, environment, or network vulnerabilities is strictly oracle-driven: Stage 2 LLM proposals can never confirm a finding without a deterministic Stage 1 kernel, filesystem, or canary oracle hit. Silent `isError: false` acceptance on manifestly adversarial input with no RPC error and no oracle hit is recorded on `not_reproduced` findings as additive `behavioral_anomaly` (`kind`, `summary`, `probe_count`, optional `sample_payload`, `source_attribution`: `echo_only` | `none`) plus observed `mcp-stdio` evidence, without downgrading the finding, altering gating, or fabricating `confirmed`.
  * `coverage_complete` is `false` on parse errors (including documented upstream engine `PartialParsing` limitations), unresolved registrations/resources, skipped candidate files, or ambiguous joins; informational `analysis_limits` (`cross_file_helper_calls`, `engine_warnings`) do not affect coverage or gating. When host kernel limits (e.g. `ptrace_scope > 0`) disable seccomp observation, emit an informational `seccomp_unavailable` diagnostic and mark seccomp-dependent hypotheses `skipped`/`inconclusive` (never `not_reproduced`).
  * `unattributed_leads` and `chain_candidates[]` (including intra-server 3-bit Lethal Trifecta reconnaissance) are strictly non-gating (excluded from `findings[]`, SARIF, and exit `1`). `telltale eval escalate` may seed its dependency map and prioritize chained targets from `chain_candidates[]`, but confirmation still requires a deterministic Stage 1 oracle hit. Handler AST parameter fallback always retains `unresolved_input_schema` and `ParametersIncomplete = true`.
* **Schema Backwards Compatibility & Determinism:** Schema `1.3` is strictly additive (`omitempty`) over `1.2`; existing Schema `1.2` finding IDs, severities, and fingerprints are frozen and byte-identical across checkout roots. `prompts`, `server_instructions`, `coverage.prompts_discovered`, and `chain_candidates` are omitted when empty, `eval_summary` is emitted only in `target.mode: "eval"` reports, and all arrays are sorted deterministically (`prompt_id`, `instruction_id`, prompt argument names, `chain_candidates`, `dependency_edges`, and inferred sinks). No host paths, usernames, or timestamps appear in Canonical JSON.
* **Safe Reporting:** Escape control/bidi/zero-width codepoints as `<U+XXXX>` across terminal, HTML, and SARIF; never emit raw ANSI from target data; render HTML strictly via `html/template` with zero JS/external assets; never emit SARIF `message.markdown`.
* **Untrusted Repo Metadata:** Never execute `package.json` scripts or trust `.gitignore`, `.semgrepignore`, or `tsconfig.json` `extends`/plugins; `tsconfig.json` is parsed strictly as bounded data-only JSONC for `baseUrl`/`paths` confined inside the snapshot.

---

## 5. Policy Gate & CLI Exit-Code Contract

### Policy Gate
A finding **gates** when `severity` ≥ `--fail-on` (default `high`) **and**:
* **Default:** `static_status` ∈ {`proven`, `suspected`} **or** `dynamic_status` = `confirmed`;
* **With `--verified-only`:** `static_status` = `proven` **or** `dynamic_status` = `confirmed`.

`confidence` never affects gating. Confirmed live probe findings (`origin: "runtime"`, `static_status: "none"`, `dynamic_status: "confirmed"`) gate under both modes.

### Exit Codes (`telltale audit`)

| Exit | Meaning | Conditions |
| :---: | :--- | :--- |
| `0` | **Pass** | Completed, artifacts written, zero gating findings, and (if `--strict`) `coverage_complete == true` with no `inconclusive`/`skipped` dynamic outcomes; or `--help`/`--version` printed to `stdout`. |
| `1` | **Policy Violation** | One or more gating findings. |
| `2` | **Fatal Error** | Invalid flags/args, unreadable path, traversal limit exceeded, missing/incompatible/crashed or malformed-output `opengrep`, standalone `--interfile` failure/timeout/OOM, failed Podman preflight/inspection/cgroup check, `SIGINT`/`SIGTERM`, cleanup failure, fail-closed redaction abort, artifact write failure, or unhandled error. Never exits `0`. |
| `3` | **Strict Failure** | Only with `--strict`: `coverage_complete == false`, or (verify mode) any finding ended `inconclusive` or `skipped` (`not_applicable` never triggers `3`). |

### Exit Codes (`telltale probe`)

| Exit | Meaning | Conditions |
| :---: | :--- | :--- |
| `0` | **Pass** | Completed, artifacts written, zero gating findings, and (if `--strict`) zero `inconclusive` executed probes; or probe `--help` printed to `stdout`. |
| `1` | **Policy Violation** | One or more gating findings. |
| `2` | **Fatal Error** | Invalid flags, URL, `--era`, token config (`--token-b*` without Principal A, mutually exclusive `--wrong-aud-token*` sources), webhook/H2-stdio flag combinations, `SIGINT`/`SIGTERM`, fail-closed redaction abort, artifact write failure, or unhandled error. Never exits `0`. |
| `3` | **Strict Failure** | Only with `--strict`: any executed probe ended `inconclusive` (`skipped_opt_in` never triggers `3`). |

### Exit Codes (`telltale eval`)

| Exit | Meaning | Conditions |
| :---: | :--- | :--- |
| `0` | **Pass** | Completed, artifacts written, zero gating findings, and (if `--strict`) `coverage_complete == true` with no `inconclusive`/`skipped` dynamic outcomes; or `eval --help` printed to `stdout`. |
| `1` | **Policy Violation** | One or more gating findings, including confirmed Stage 2 runtime findings (`POISON-STATEFUL-RUG-PULL`, `POISON-BEHAVIORAL-EXFIL`, or escalated static findings). |
| `2` | **Fatal Error** | Invalid flags/mode/budget bounds, missing required `--report`/`--image`, unsupported LLM provider/base URL or literal API key flag, failed Podman/seccomp preflight or image inspection, `SIGINT`/`SIGTERM`, cleanup failure, fail-closed redaction abort, artifact publication failure, or unhandled error. Never exits `0`. |
| `3` | **Strict Failure** | Only with `--strict`: `coverage_complete == false`, or any finding ended `inconclusive`/`skipped` under eval policy. |

### Sweep Exit Codes & Shared Rules
* **`telltale-sweep`:** Publishes the summary and exits `2` if any target repo fails or times out (even if others have gating findings); otherwise exits `1` on gating findings and `0` if clean. Under `--interfile=auto`, pass-2 timeout/error falls back to pass 1 (`interfile_fallback`) without forcing exit `2`; startup preflight failure and `SIGINT`/`SIGTERM` still exit `2`.
* **Precedence:** `2 > 1 > 3 > 0` across `telltale audit`, `telltale probe`, and opt-in Stage 2 evaluation.
* **Partial probe findings:** Inconclusive `telltale probe` checks preserve findings confirmed by earlier completed sub-probes; those findings still gate (exit `1`) ahead of strict incompleteness (exit `3`).
* **Target misbehavior is not fatal:** Target crashes, handshakes, timeouts, resource-limit kills, connection/TLS errors, and malformed/truncated wire responses map to `inconclusive`/`skipped`—never exit `2`.
* **Atomic artifact publication:** All output paths must be distinct files in existing directories, staged and rolled back atomically so fatal runs publish zero new artifacts (sweep per-repo reports publish independently before aggregate publication).

---

## 6. Explicit Non-Goals

The following are deliberately out of scope and must not be implemented without an explicit spec change:

* Building or pulling container images (`Dockerfile`/auto-containerization, entrypoint guessing).
* Docker, rootful Podman, remote Podman services, or any container runtime other than local Rootless Podman.
* Dynamic `--verify` over HTTP/SSE, or relaxing `--network=none` on untrusted target containers (allowlisted host-loopback FD grafting via `SECCOMP_IOCTL_NOTIF_ADDFD` while keeping `--network=none` intact is permitted).
* Invoking `git`, reading VCS metadata, or accessing the network outside explicitly isolated networked surfaces (`telltale probe` and opt-in Stage 2 evaluation); executing `package.json` scripts or trusting `.gitignore`, `.semgrepignore`, or `tsconfig.json` plugins/external `extends`.
* Persistent web GUI or HTTP API servers (the standalone offline HTML report, bounded opt-in probe webhook callback listener, and ephemeral loopback socket-grafting responder remain in scope).
* SQLite, databases, persistence layers, or cross-run scan history in `telltale` core.
* Auto-loaded repository config files or inline suppression directives (any future baseline/policy input must be explicitly passed via CLI flags, never discovered inside the scanned target).
* Non-Go verifier subprocesses or third-party plugin loaders.
* Serving interactive client capabilities (`roots`, `sampling`, `elicitation`) inside `internal/mcpclient` beyond explicit server-side probing (auditing MCP Prompts and static/live prompt surfaces is in scope).
* Consumer client-config (`mcp.json`) inventory or `mcp-lock.json` workstation tracking (intra-server cross-tool exposure analysis is in scope).
* Dependency CVE / SCA / SBOM scanning, or LLM-as-a-judge / LLM payload generation in default deterministic `audit`, `sweep`, and `probe` runs.
* Unapproved third-party Go dependencies: prefer Go stdlib, never use an auto-normalizing MCP SDK for wire probing, and do not add new third-party modules without explicit approval.

---

## 7. Release Acceptance Gates

Every release must pass the full verification suite documented in [architecture/test-matrix.md](architecture/test-matrix.md):

* **Static accuracy & cross-file discovery:** Positive/negative fixtures across all rule families and `pkg/*` analyzers (including `transport_oauth_sampling/{vuln,benign}`) with zero false positives on benign controls.
* **Schema determinism & SARIF:** Byte-identical Canonical JSON across checkout roots, frozen `1.2` fingerprints, offline SARIF `2.1.0` schema validation (`check-jsonschema`), and HTML escaping.
* **Offline & networked isolation:** Import-graph enforcement proving offline packages never import networked packages; hermetic `httptest`/`io.Pipe`/mock suites with fail-closed SSRF and zero credential leakage.
* **Rootless Podman fidelity:** Live Rootless Podman integration suites verifying isolation, `--target-env`, seccomp/`ADDFD`/`inotify` & host oracles, zero canary leakage, and zero orphaned containers/temp dirs across normal exit, timeout, `SIGINT`, and `SIGKILL`.
* **Held-out OSS corpus:** `TestHeldOutCorpus` passes all pinned repositories with zero parse errors, reviewed finding identities, and zero `proven` false positives.
