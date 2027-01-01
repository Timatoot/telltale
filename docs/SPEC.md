# telltale — Product Specification

---

## 1. Purpose & Surfaces

**telltale** is a local-first, static-first, canary-verified security scanner for Model Context Protocol (MCP) server repositories, paired with compile-time-isolated networked surfaces for live probing and opt-in dynamic evaluation.

* **`telltale audit <repo-path>`** — Offline static security audit for MCP server repositories (Python, TypeScript, JavaScript), with opt-in offline `--verify` dynamic exploit confirmation inside hardened `--network=none` Rootless Podman containers (`stdio` only).
* **`telltale-sweep <dir-or-manifest>`** — Offline parallel batch scanner over local pinned repository checkouts producing ranked triage summaries with auto-escalating `--interfile=auto|on|off`.
* **Isolated Networked Surfaces** *(compile-time import-graph enforced)*:
  * **`telltale probe <url>`** *(or `--h2-stdio`)* — SSRF-hardened raw HTTP/MCP wire client (and optional local HTTP/2-over-stdio transport) for live protocol conformance, auth/session, caching, schema, skill, app, and extension security checks.
  * **`telltale eval [flags]`** *(opt-in Stage 2)* — Isolated networked behavioral evaluation over a pre-existing local OCI image (and optional `ScanReport`) supporting oracle-gated multi-step exploit escalation (`escalate`), zero-LLM stateful rug-pull fuzzing (`rug-pull`), and live cross-server honeytoken poisoning (`poison`).

**Signal philosophy:** Emit high-signal, evidence-backed findings without claiming that absence of findings proves safety. Unannotated dangerous sinks remain reconnaissance in `inventory[].inferred_sinks`, zero-surface partial-repo taint matches remain non-gating `unattributed_leads`, and cross-tool `chain_candidates[]` (including 3-bit Lethal Trifecta reconnaissance) remain non-gating escalation seeds rather than noisy findings.

---

## 2. Subsystem Specifications (Load on Demand)

Read only the relevant spoke doc before modifying a subsystem. Treat `internal/rules/` and `internal/probe/catalog.go` as authoritative for exact finding IDs, severities, and check catalogs.

| Subsystem | Source of Truth |
| :--- | :--- |
| Architecture overview, execution pipelines, tech stack & package layout | [ARCHITECTURE.md](ARCHITECTURE.md) |
| Ingestion, snapshot boundary, Tree-sitter extraction, Opengrep & static rules | [architecture/static-pipeline.md](architecture/static-pipeline.md), [architecture/opengrep-prefilter.md](architecture/opengrep-prefilter.md) |
| Cross-file discovery, schemas, routers, intra-server tool chains & `unattributed_leads` | [architecture/cross-file-discovery.md](architecture/cross-file-discovery.md) |
| HTTP/SSE/WebSocket transport linking, auth/CORS, static OAuth & sampling | [architecture/transport-and-oauth.md](architecture/transport-and-oauth.md), [architecture/static-pipeline.md](architecture/static-pipeline.md) |
| Rootless Podman isolation, seccomp/`ADDFD`/`inotify`, `stdio` client, Stage 1 oracles & Stage 2 `eval` | [architecture/dynamic-verify.md](architecture/dynamic-verify.md) |
| Live `telltale probe`, SSRF client, H2-over-stdio, webhooks & `pkg/*` | [architecture/live-probe.md](architecture/live-probe.md) |
| Canonical JSON `1.2`/`1.3`, CLI flags, fingerprints, SARIF & finding catalogs | [architecture/contracts-and-reporting.md](architecture/contracts-and-reporting.md), `internal/rules/`, `internal/probe/catalog.go` |
| Canonical verification commands & edge-case test matrix | [architecture/test-matrix.md](architecture/test-matrix.md) |

---

## 3. Core Product & Security Invariants

* **Offline / Network Boundary:** `telltale audit` (static and Stage 1 `--verify`), `telltale-sweep`, `internal/audit`, static/Stage 1 packages, and `pkg/*` must never execute target code on the host, invoke `git`, open outbound network sockets, make LLM calls, or import networked packages (`internal/rawprobe`, `internal/probe`, `internal/eval`). Static `chain_candidates[]` are computed deterministically offline and consumed by `telltale eval` only across the Canonical JSON boundary. Enforced by compile-time import-graph tests.
* **Public `pkg/*` Purity:** `pkg/linttypes`, `pkg/schemalint`, `pkg/skillaudit`, and `pkg/appaudit` remain pure-Go, deterministic, and free of `internal/` imports, network access, and subprocess execution.
* **No Image Builds or Pulls:** Never build container images or pull from registries (`--pull=never`); require pre-existing local OCI images only.
* **Fail-Closed Container Isolation (`--verify`, `eval`, & Podman `--h2-stdio`):** Require local Rootless Podman (`crun`, cgroup v2 `cpu`/`memory`/`pids`). Inspect every container post-`create` / pre-`start` against expected isolation, mounts, env, and optional seccomp settings, and verify cgroups post-`start`. Any mismatch removes the container and exits `2`—never fall back to host execution. Host H2-stdio runs only on explicit `--unsafe-host-stdio --stdio-cmd` (shell-free argv). Allowlisted host-loopback FD grafting (`SECCOMP_IOCTL_NOTIF_ADDFD`) for synthetic RFC 5737 test endpoints keeps `--network=none` intact.
* **Two-Tier Probe SSRF Defense:** `telltale probe` validates resolved IPs at dial time (unmapping IPv4-mapped IPv6, failing closed on dual-homed DNS) and never follows redirects (`http.ErrUseLastResponse`). Primary target private/loopback access requires `--allow-private-target`; server-supplied secondary URLs always block private, loopback, link-local, metadata, CGNAT, and ULA ranges with zero CLI override.
* **Read-Only Probe Default:** All state-creating or mutating probes are gated behind `--active-conformance` and record `skipped_opt_in` when disabled. MRTR retries always send `action: "decline"`.
* **Secret, Canary & Credential Hygiene:** Canaries and CMD markers use independent `crypto/rand` values; canary content tokens never appear in outgoing probe inputs. `--target-env` accepts literal `KEY=VALUE` only (blocking loader/runtime/proxy keys). LLM API keys load only via `--llm-api-key-env` or `--llm-api-key-file` (never a literal `--llm-api-key` flag). All canaries, protected `--target-env` values, probe tokens (`>= 6` bytes), webhook secrets, DPoP private keys, LLM credentials (`>= 6` bytes), and decoy honeytokens pass through fail-closed redaction that aborts with exit `2` before any output can leak.
* **Honest Evidence, Oracle Authority & Coverage Separation:**
  * Never collapse severity, confidence, static status, dynamic status, and coverage into an opaque trust score.
  * Dynamic outcomes only *add* proof (`confirmed`); `not_reproduced`, `inconclusive`, and `skipped` never downgrade a static finding or alter gating. OS, filesystem, environment, and network confirmation is strictly oracle-driven: Stage 2 LLM proposals never confirm a finding without a deterministic Stage 1 kernel, filesystem, or canary oracle hit. Additive `behavioral_anomaly` observations never alter status, gating, or fingerprints.
  * `coverage_complete` stays `false` on parse errors (including upstream `PartialParsing` limitations), unresolved registrations/resources, skipped candidate files, or ambiguous joins; informational `analysis_limits` never affect coverage or gating. Unavailable host seccomp telemetry degrades seccomp-dependent hypotheses to `skipped`/`inconclusive` (never `not_reproduced`).
  * `unattributed_leads` and `chain_candidates[]` are strictly non-gating (excluded from `findings[]`, SARIF, and exit `1`). Handler AST parameter fallback always retains `unresolved_input_schema` and `ParametersIncomplete = true`.
* **Schema Compatibility & Determinism:** Schema `1.3` is strictly additive (`omitempty`) over `1.2`; frozen `1.2` finding IDs, severities, and fingerprints remain byte-identical across checkout roots. All report arrays are deterministically sorted, and Canonical JSON contains no host paths, usernames, or timestamps.
* **Safe Reporting & Untrusted Repo Metadata:** Escape control/bidi/zero-width codepoints as `<U+XXXX>`, never emit raw ANSI from target data, render HTML strictly via `html/template` with zero JS/external assets, and never emit SARIF `message.markdown`. Never execute `package.json` scripts or trust `.gitignore`, `.semgrepignore`, or `tsconfig.json` `extends`/plugins (`tsconfig.json` is parsed strictly as bounded data-only JSONC confined to the snapshot).

---

## 4. Explicit Non-Goals

Deliberately out of scope—do not implement without an explicit spec change:

* Building or pulling container images (`Dockerfile`/auto-containerization, entrypoint guessing).
* Docker, rootful Podman, remote Podman services, or any container runtime other than local Rootless Podman.
* Dynamic `--verify` over HTTP/SSE, or relaxing `--network=none` on untrusted target containers (allowlisted `ADDFD` loopback grafting under `--network=none` is permitted).
* Invoking `git`, reading VCS metadata, or accessing the network outside explicitly isolated networked surfaces (`telltale probe` and `telltale eval`); executing `package.json` scripts or trusting `.gitignore`/`.semgrepignore` or `tsconfig.json` plugins/external `extends`.
* Persistent web GUI or HTTP API servers (standalone offline HTML reports, bounded opt-in probe webhook listeners, and ephemeral loopback socket-grafting responders remain in scope).
* SQLite, databases, persistence layers, or cross-run scan history in `telltale` core.
* Auto-loaded repository config files or inline suppression directives (any future baseline/policy input must be explicitly passed via CLI flags, never discovered inside scanned targets).
* Non-Go verifier subprocesses or third-party plugin loaders.
* Serving interactive client capabilities (`roots`, `sampling`, `elicitation`) inside `internal/mcpclient` beyond explicit server-side probing.
* Consumer client-config (`mcp.json`) inventory or `mcp-lock.json` workstation tracking.
* Dependency CVE / SCA / SBOM scanning, or LLM-as-a-judge / LLM payload generation in default deterministic `audit`, `sweep`, and `probe` runs.
* Unapproved third-party Go dependencies: prefer Go stdlib, never use an auto-normalizing MCP SDK for wire probing, and do not add new third-party modules without explicit approval.

---

## 5. Policy Gate & CLI Exit-Code Contract

### Policy Gate
A finding **gates** when `severity` ≥ `--fail-on` (default `high`) **and**:
* **Default:** `static_status` ∈ {`proven`, `suspected`} **or** `dynamic_status` = `confirmed`;
* **With `--verified-only`:** `static_status` = `proven` **or** `dynamic_status` = `confirmed`.

`confidence` never affects gating. Confirmed live/runtime findings (`origin: "runtime"`, `static_status: "none"`, `dynamic_status: "confirmed"`) gate under both modes.

### Exit Codes (`telltale audit`, `telltale probe`, `telltale eval`)

| Exit | Meaning | Conditions |
| :---: | :--- | :--- |
| `0` | **Pass** | Completed, artifacts written, zero gating findings, and (if `--strict`) complete coverage with zero `inconclusive`/`skipped` outcomes (`audit`/`eval`) or zero `inconclusive` executed probes (`probe`); or `--help`/`--version` printed to `stdout`. |
| `1` | **Policy Violation** | One or more gating findings (including confirmed runtime or escalated Stage 2 findings). |
| `2` | **Fatal Error** | Invalid flags/args/mode/budgets, unreadable input or missing required `--report`/`--image`, traversal limit exceeded, missing/incompatible/crashed/malformed `opengrep`, standalone `--interfile` failure, failed Podman/seccomp/image preflight or container inspection/cgroup check, unsupported LLM provider/URL or literal API key flag, `SIGINT`/`SIGTERM`, cleanup failure, fail-closed redaction abort, artifact write failure, or unhandled error. Never exits `0`. |
| `3` | **Strict Failure** | Only with `--strict`: `coverage_complete == false` (`audit`/`eval`), any verifiable finding ended `inconclusive` or `skipped` (`audit`/`eval`), or any executed probe ended `inconclusive` (`probe`). `not_applicable` and `skipped_opt_in` never trigger `3`. |

### Sweep & Shared Rules
* **`telltale-sweep`:** Publishes the summary and exits `2` if any target repo fails or times out (even if others have gating findings); otherwise exits `1` on gating findings and `0` if clean. Under `--interfile=auto`, pass-2 timeout/error falls back to pass 1 (`interfile_fallback`) without forcing exit `2`; startup preflight failure and `SIGINT`/`SIGTERM` still exit `2`.
* **Precedence:** `2 > 1 > 3 > 0` across `telltale audit`, `telltale probe`, and `telltale eval`.
* **Partial probe findings:** Inconclusive `telltale probe` checks preserve findings confirmed by earlier completed sub-probes; those findings still gate (exit `1`) ahead of strict incompleteness (exit `3`).
* **Target misbehavior is not fatal:** Target crashes, handshake failures, timeouts, resource-limit kills, connection/TLS errors, and malformed/truncated wire responses map to `inconclusive`/`skipped`—never exit `2`.
* **Atomic artifact publication:** Output paths must be distinct files; audit/probe/eval report paths require existing parent directories, while `telltale-sweep --out-dir` may create missing/nested directories. They are staged and rolled back atomically so fatal runs publish zero new artifacts (sweep per-repo reports publish independently before aggregate publication).

---

## 6. Release Acceptance Gates

Every release must pass the canonical build, hermetic unit, lint, Opengrep validation, SARIF `2.1.0` schema, static E2E, held-out OSS corpus, Stage 2 eval unit, live Rootless Podman integration, and test-diff hygiene gates defined in [architecture/test-matrix.md](architecture/test-matrix.md).