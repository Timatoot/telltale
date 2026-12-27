# `telltale` — Architecture Overview & Index

> **System overview:** `telltale` pairs a strictly offline static audit pipeline (`telltale audit`, `telltale-sweep`) and opt-in offline `--network=none` Rootless Podman verifier (Stage 1 `--verify`, `stdio` only, with optional kernel seccomp/`ADDFD` loopback grafting and `inotify` oracles) with explicitly isolated networked surfaces: the live HTTP/MCP and H2-over-stdio probe (`telltale probe`) and an opt-in Stage 2 evaluation harness (oracle-gated multi-step escalation and live behavioral poisoning). Canonical JSON `1.3` is strictly additive over `1.2`, and public pure-Go analyzers (`pkg/*`) are shared across offline and live modes.
>
> For edge-case test mappings and release-gate suites, see [architecture/test-matrix.md](architecture/test-matrix.md).

---

## 1. Subsystem Architecture Index

Detailed contracts live in eight domain-aligned documents—load only the relevant doc when modifying a subsystem:

| Document | Scope |
| :--- | :--- |
| [static-pipeline.md](architecture/static-pipeline.md) | Repository snapshot boundary, bounded `tsconfig.json` aliases, Tree-sitter extraction (tools, resources, HTTP/SSE), Opengrep runner boundary, Go-side call-chain propagation, and static rule/sanitizer precision contracts. |
| [opengrep-prefilter.md](architecture/opengrep-prefilter.md) | Byte-level rule/sanitizer prefilter, `paths.include` routing & import-graph closures, coverage-probe rules, interfile sink-existence probe, intrafile LPT rule sharding, preflight staging, and `--taint-intrafile` / `source_in_call` attribution. |
| [cross-file-discovery.md](architecture/cross-file-discovery.md) | Multi-phase CST-free cross-module linking, TS/JS imported schemas & handler AST fallback, bounded server propagation, `const`/`Enum` resolution, `ListTools`/`CallTool` static routers, bounded loop unrolling, class/instance HTTP client propagation, and `unattributed_leads`. |
| [transport-and-oauth.md](architecture/transport-and-oauth.md) | Cross-file HTTP/SSE app/router/middleware/listener linking, env-fallback host resolution, Auth & CORS+Credentials evaluation matrix, and static OAuth security analysis (`TRANSPORT-*`). |
| [dynamic-verify.md](architecture/dynamic-verify.md) | Rootless Podman fail-closed isolation, `--target-env` & `{workspace}` claims, disposable mounts, kernel seccomp user-notify / `ADDFD` loopback grafting / `inotify`, warm read-only pooling, MCP `stdio` client, expanded `argsynth`, Stage 1 oracles, and the Stage 2 evaluation boundary. |
| [live-probe.md](architecture/live-probe.md) | Networked `telltale probe` boundary: `internal/rawprobe` two-tier dial-time SSRF defense, non-following redirects, finalized `2026-07-28` error codes, era negotiation, `--active-conformance`, webhook harness, H2-over-stdio, token redaction, live checks, and `pkg/*` contracts. |
| [contracts-and-reporting.md](architecture/contracts-and-reporting.md) | Canonical JSON `1.2`/`1.3` schema contract, complete Schema `1.2` & `1.3` finding ID catalogs, `telltale` / `telltale probe` / `telltale-sweep` CLI surfaces, identity/fingerprints, and Terminal/JSON/SARIF/HTML sanitization & atomic publication. |
| [test-matrix.md](architecture/test-matrix.md) | Edge-case test coverage and acceptance/integration gate verification. |

---

## 2. Execution Pipelines

`telltale` (`github.com/Timatoot/telltale`) is a stateless Go CLI with CGo-backed Tree-sitter parsers.

### Static Audit & Stage 1 Offline Dynamic Verify (`telltale audit`)
0. **Preflight** — `--help` and `--version` exit `0` before dependency checks. Audits validate CLI flags, Opengrep version/capability via lightweight embedded self-tests (plus interfile self-test when `--interfile` is set), and with `--verify`, local Rootless Podman capability, local image presence, and optional host seccomp/`ptrace_scope` capability. Any hard prerequisite failure exits `2`; host `ptrace_scope` restrictions degrade cleanly to filesystem/canary oracles.
1. **Ingestion & Snapshot** — Walks the repository via `os.Root` without following symlinks, excludes dependency/cache/test/shadowed-build paths, enforces file/size/traversal budgets, and copies candidate source files (plus bounded `SKILL.md` bundles and referenced `ui://` HTML) into a private per-run snapshot alongside bounded data-only `tsconfig.json` alias metadata. All later static stages read only this snapshot.
2. **Sink & Taint Analysis (`opengrep`)** — Runs prefiltered, sharded embedded Python and TS/JS rules against the snapshot (intrafile by default; `--enable-interfile` only with `--interfile`), returning normalized sink spans, taint traces, coverage diagnostics, and sanitized informational `engine_warnings`.
3. **Metadata & Cross-File Extraction (`go-tree-sitter`)** — Extracts MCP tools, resources, HTTP/SSE transports, and static OAuth/WIF declarations via CST-free module summaries, resolves intra-repo imports, `tsconfig.json` aliases, schemas, routers, and bounded static-array loops, and runs Go-side bounded call-chain propagation (depth `≤ 4`) to join helper sinks to MCP entry points. Zero-surface partial repos retain bounded non-gating `unattributed_leads`.
4. **Fact Model & Static Rule Engine** — Normalizes extracted surfaces and signals into a language-agnostic fact model, runs deterministic evaluators (`POISON-*`, `CONTRACT-*`, `FS-*`, `CMD-*`, `SSRF-*`, `SQL-*`, `ENV-*`, `TRANSPORT-*`, static WIF, and `pkg/*` adapters for `SCHEMA-*`, `SKILL-*`, `APP-*`), suppresses scalar non-string taint where applicable, and emits static findings plus verification hypotheses.
5. **Stage 1 Dynamic Verification (Optional, Offline, `--verify`, `stdio` Only)** — Runs an inventory session, then verifies hypotheses against a pre-existing local OCI image inside fail-closed `--network=none` Rootless Podman containers (warm read-only pool for read-only hypotheses; fresh disposable containers mandatory for mutating/exec hypotheses). Speaks MCP JSON-RPC 2.0 natively over `stdio`, runs expanded `argsynth` with bounded error-feedback retries, and assigns terminal `dynamic_status` via independent host-side kernel (`SECCOMP_RET_USER_NOTIF` + allowlisted loopback `SECCOMP_IOCTL_NOTIF_ADDFD`), `inotify` + `os.Root` filesystem, and canary oracles.
6. **Reporting Layer** — Renders Terminal, Canonical JSON (`1.2`/`1.3`), SARIF `2.1.0`, and Standalone HTML from one immutable `ScanReport`, enforcing fail-closed canary/`--target-env` redaction and atomic publication with rollback.

### Batch Orchestration (`telltale-sweep`)
A separate strictly offline Go CLI running bounded parallel `telltale` static audits over a local directory or manifest of checkouts and publishing ranked triage summaries (`findings` > `unattributed_leads` > unannotated high-risk `inferred_sinks` > coverage health). Default `--interfile=auto` runs intrafile first and escalates to `--enable-interfile` on the **same snapshot** when `cross_file_helper_calls > 0`, falling back cleanly to pass 1 on pass-2 timeout or error.

### Isolated Networked Surfaces (`telltale probe` & Stage 2 Evaluation)
All outbound network access is isolated behind compile-time import-graph-enforced surfaces:
* **`telltale probe`** (`cmd/telltale/probe.go`, `internal/config/probe.go`, `internal/probe`, `internal/rawprobe`, `internal/h2stdio`): Validates target URL/tokens/flags, negotiates protocol era, runs read-only checks by default (gating mutating checks and the ephemeral TLS webhook harness behind `--active-conformance`), feeds wire payloads through `pkg/*` analyzers, and publishes Schema `1.3` reports with fail-closed token redaction. `--h2-stdio` defaults to fail-closed `--network=none` Rootless Podman (or explicit `--unsafe-host-stdio`).
* **Stage 2 Evaluation Harness** (`cmd/telltale/eval.go`, `internal/eval`): Runs `telltale eval --eval-mode all|escalate|poison|rug-pull` against a pre-existing local OCI image. `rug-pull` reuses `verify.RunRugPullFuzz` with zero LLM/network access; `escalate` maps dependencies over sanitized inventory and runs bounded multi-turn sequences through `internal/eval/escalate` inside the Stage 1 Podman/seccomp/`inotify` sandbox with deterministic Stage 1 oracle-only confirmation; `poison` runs the in-process `decoy_fs`/`decoy_sink` honeytoken harness (`internal/eval/poison`) while the untrusted target stays in `--network=none` Podman; `internal/eval/llm` implements hardened stdlib-HTTP OpenAI-compatible, Anthropic, and Gemini clients with a cumulative token budget. API keys load only from env/file, all provider credentials/canaries/honeytokens feed fail-closed redaction, and `cmd/telltale/eval.go` shares the cleanup guard, two-stage signal handling, policy gate, atomic publication, and exit-code precedence.
* **Hard boundary:** `internal/audit`, `cmd/telltale-sweep`, static packages, Stage 1 offline verification packages, and `pkg/*` MUST NOT import networked packages (`internal/rawprobe`, `internal/probe`, or Stage 2 networked evaluation packages).

---

## 3. Technology Stack & Constraints

| Component | Choice | Constraints |
| :--- | :--- | :--- |
| **Core, Sweep & Verifiers** | Go (`≥ go.mod` directive), `linux/amd64` | Native `os.Root` symlink confinement, context cancellation, JSON-RPC, pure-Go kernel/seccomp/`inotify` supervision, zero external IPC layer. |
| **Static Extraction** | `go-tree-sitter` (CGo) + official language grammars | Sole CGo dependencies; never executes target code. |
| **Static Sink & Taint** | Native `opengrep` CLI `>= 2.0.0, < 3.0.0` + `go:embed` YAML rules | Version, flags, and parsers verified at preflight. |
| **Container Isolation** | CLI-backed local **Rootless Podman ≥ 5.0** (`crun`, cgroup v2) | Invoked via `exec.CommandContext` with explicit argv (zero shell) and allowlisted env. No Docker, rootful/remote Podman, or container SDKs. |
| **MCP Protocol Clients** | Pure-Go `stdio` JSON-RPC (`internal/mcpclient`), raw `net/http` (`internal/rawprobe`), H2-over-stdio (`internal/h2stdio`) | No auto-normalizing MCP SDK for wire probing; strict frame/body/timeout caps, dial-time SSRF validation, non-following redirects. |
| **Third-Party Modules** | Go stdlib plus approved `golang.org/x/net` (`x/net/html`, `x/net/http2`) and `golang.org/x/sys/unix` (Linux seccomp user-notify supervision, `process_vm_readv`, `ioctl`/`ADDFD`, and `inotify`) | No auto-normalizing MCP SDKs for wire probing; any new third-party module requires explicit approval. |
| **HTML Reporting** | Go `html/template` + embedded CSS | Auto-escaped standalone offline file; zero JS, zero external assets. |
| **Persistence / Servers** | None (Stateless) | No SQLite, DB, or persistent HTTP API server; opt-in webhook harness and loopback socket-grafting responder are bounded and ephemeral only. |

---

## 4. Package Layout

* `cmd/telltale/` — Single-repo `audit`, `probe`, and `eval` CLI entrypoints, signal handling, cleanup guard, atomic publication, and exit-code mapping.
* `cmd/telltale-sweep/` — Offline multi-repo batch scanner and ranked triage aggregator. **MUST NOT** import networked packages (`internal/rawprobe`, `internal/probe`, or Stage 2 evaluation packages).
* `internal/audit/` — Shared offline static audit pipeline (`ingest` → `opengrep` → `extract` → `rules` → `ScanReport`), snapshot-reuse entrypoint, and `unattributed_leads` collection. **MUST NOT** import networked packages.
* `internal/canary/` — Canary encoding/variant generator shared by dynamic verifiers and report redaction.
* `internal/config/` — CLI flag validation for `audit`, `probe`, and `eval`, shell-free `--run-cmd`/`--stdio-cmd` tokenizer, `{workspace}`/`{stub_url}` handling, target-env validation, and probe/eval API-key redaction variants.
* `internal/ingest/` — Symlink-safe traversal (`os.Root`), language/exclusion filtering, budgets, private snapshot creation, and bounded data-only `tsconfig.json` alias parsing.
* `internal/extract/` — Multi-language extraction dispatcher, cross-module call-chain linker, and shared CST-free fact structs (`facts/`), with language extractors in `python/` and `typescript/`.
* `internal/opengrep/` — Embedded Python and TS/JS YAML rules, sound byte-level prefilter/clause pruning, coverage & sink probes, LPT sharding, preflight self-tests, subprocess runner, and JSON parser.
* `internal/model/` — Canonical fact model (`ToolFact`, `ResourceFact`, `TransportFact`), findings, evidence, coverage, deterministic IDs/fingerprints, and `ScanReport` (`1.2`/`1.3`).
* `internal/rules/` — Pure, deterministic static evaluators, `pkg/linttypes` adapter, and verification hypothesis generator.
* `internal/wif/` — Shared SPIFFE URI validation used by both offline static WIF extraction and live `AUTH-08` probes.
* `internal/rawprobe/` — SSRF-hardened raw HTTP/MCP wire client, two-tier dial-time IP validation, era negotiation, and `2026-07-28`/stale-draft error-code constants. Networked-only.
* `internal/probe/` — Live probe check catalog, budget-enforced runner, Schema `1.3` report builder, live HTTP/auth/cache/extension/webhook checks, and offline `httptest` suites. Networked-only.
* `internal/h2stdio/` — Pure-Go HTTP/2-over-stdio `PipeConn` and prior-knowledge `Transport` (`x/net/http2`), stdout pollution sniffing, and SETTINGS bounds checks.
* `internal/sandbox/` — Rootless Podman CLI driver: preflight, `create` → `inspect`-assert → `start`, SELinux `:Z` disposable mounts, `--target-env` enforcement, `inotify` watcher, warm read-only pool, watchdog, and guaranteed teardown.
* `internal/sandbox/seccomp/` — Linux `SECCOMP_RET_USER_NOTIF` supervisor, `process_vm_readv` argument readers, pure-Go `ioctl`/`ADDFD` loopback grafter for RFC 5737 synthetic endpoints, and embedded default seccomp profile (`golang.org/x/sys/unix`).
* `internal/mcpclient/` — Bounded MCP JSON-RPC 2.0 `stdio` client (`tools/*` and `resources/*`).
* `internal/verify/` — Live inventory reconciler, bounded `argsynth` + URI-template synthesis + error-feedback retries, two-axis adjudication, stateful rug-pull fuzzer, and pure-Go Stage 1 dynamic verifiers.
* `internal/eval/` — Opt-in Stage 2 networked evaluation harness: `loader.go` (Schema `1.3` report loading/cloning), `runner.go` (mode orchestration, policy, secret aggregation, `ForceCleanup`), `escalate/` (dependency mapper + oracle-gated multi-step escalation), `poison/` (in-process decoy servers + honeytoken harness), and `llm/` (OpenAI-compatible/Anthropic/Gemini HTTP clients + token budget). **MUST NOT** be imported by offline packages.
* `internal/report/` — Terminal, Canonical JSON, SARIF `2.1.0`, and Standalone HTML reporters; shared sanitizer, fail-closed redaction guard, atomic publisher, and vendored SARIF schema.
* `internal/version/` — Build/CLI version string shared across binaries and reports.
* `pkg/linttypes/` — Zero-dependency shared `Finding`/`Severity` contract for public offline analyzers.
* `pkg/schemalint/` — Pure-Go JSON Schema 2020-12 & `x-mcp-header` hygiene analyzer. Zero `internal/` imports, zero network/exec.
* `pkg/skillaudit/` — Pure-Go `SKILL.md` frontmatter, privilege-trap, and Lethal Trifecta analyzer. Zero `internal/` imports, zero network/exec.
* `pkg/appaudit/` — Pure-Go MCP Apps (`ui://`) HTML/CSP/visibility/DOM-XSS analyzer (`x/net/html`). Zero `internal/` imports, zero network/exec.
* `internal/testutil/dynamicfixture/` — Integration-test harness building disposable local OCI fixture images from preloaded base images.
* `scripts/`, `testdata/fixtures/`, `testdata/corpus/` — Acceptance/diff wrappers, synthetic positive/negative static & dynamic fixtures, and pinned real-world OSS MCP corpus with triage expectations.