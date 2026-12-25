# `telltale` — Architecture Overview & Index

> **Implementation status:** Both v3 stages are implemented and verified end-to-end. Stage 1 provides the shared static audit pipeline and offline sweep, including Tool, Resource, and HTTP/SSE extraction and bounded cross-file analysis. Stage 2 adds isolated stdio verification for resource reads, filesystem mutation, and command and code injection, plus literal target environment configuration and the expanded offline corpus.
>
> The full v3 release gate—including live Rootless Podman integration suites—has passed. The subsystem entries retain the stage labels to identify feature provenance. [Slice 10 verification](plan_archive/PLAN_V3_STAGE2.md#slice-10-expanded-held-out-real-world-oss-corpus-test-matrix-audit-docs-sync--final-v3-release-gate)
>
> **v4 stabilization** expands MCP extraction and zero-surface coverage detection, improves static sanitizers, and adds informational Opengrep warnings, version queries, structured HTML evidence, and bounded Podman cleanup retries. [v4 release-gate evidence](architecture/test-matrix.md#v4-release-gate)
>
> **v5 stabilization** adds `--help` exit-`0` usage, fixture-path redaction exemption, test-directory/file ingest exclusions and `scripts/` diagnostic filtering, zero-surface indicator deduplication, scalar non-string taint filtering, and Python `list_tools()` imported `types.Tool` resolution. [v5 release-gate evidence](architecture/test-matrix.md#v5-release-gate)
>
> **v6 scanner upgrades** ([docs/plan_archive/PLAN_V6.md](plan_archive/PLAN_V6.md)) add zero-surface partial-repo `unattributed_leads`, cross-file official-SDK indirection & schema fallback across TS/JS and Python (imported schemas, `zodToJsonSchema`, handler AST parameter fallback, bounded server propagation, cross-file `const`/`Enum` names, `ListTools`/`CallTool` static routers, bounded static-array loop unrolling), and auto-escalating `--interfile=auto|on|off` in `telltale-sweep` with snapshot reuse and timeout fallback. [v6 release-gate evidence](architecture/test-matrix.md#v6-release-gate)
>
> **v7 rule-net expansion** ([docs/plan_archive/PLAN_V7.md](plan_archive/PLAN_V7.md)) adds 8 additive finding IDs in Schema `1.2` (26 total): `CMD-ARG-INJECTION` (with binary-aware offline Podman verification), `FS-WEAK-PATH-GUARD`, expanded SSRF sinks + cross-file class/instance fetcher propagation + `SSRF-REDIRECT-BYPASS`, cross-file HTTP/SSE transport linking & env-fallback host resolution, `TRANSPORT-MISSING-AUTH`, `TRANSPORT-CORS-CREDENTIALS`, and static OAuth security checks (`TRANSPORT-OAUTH-*`). [v7 release-gate evidence](architecture/test-matrix.md#v7-release-gate)
>
> **Environment-variable leak rules** add 2 additive finding IDs in Schema `1.2` (28 total): `ENV-DYNAMIC-LOOKUP` and `ENV-VARIABLE-EXPOSURE`.

---

## 1. Subsystem Architecture Index

To keep every boundary contract readable and maintainable, detailed contracts live in seven domain-aligned documents:

| Document | Scope |
| :--- | :--- |
| [static-pipeline.md](architecture/static-pipeline.md) | Repository snapshot boundary, bounded `tsconfig.json` aliases *(Stage 1)*, Tree-sitter extraction (Tools, Resources, HTTP/SSE), Opengrep boundary (single-file + `--interfile`), Go-side bounded call-chain propagation *(Stage 1 + v7 class fetchers)*, and static rule/sanitizer precision contracts (`CMD-ARG-INJECTION`, `FS-WEAK-PATH-GUARD`, expanded `SSRF-*`, `ENV-*`). |
| [opengrep-prefilter.md](architecture/opengrep-prefilter.md) | Byte-level rule/sanitizer prefilter (`prefilter.go`), `paths.include` routing & import-graph closures, coverage-probe rules, interfile sink-existence probe, intrafile LPT rule sharding, preflight staging policy, and `--taint-intrafile` / `source_in_call` attribution. |
| [cross-file-discovery.md](architecture/cross-file-discovery.md) | Multi-phase CST-free cross-module linking, TS/JS imported schemas & handler AST fallback, TS/JS & Python bounded server propagation, `const`/`Enum` resolution, `ListTools`/`CallTool` static routers, static-array loop unrolling, v7 cross-file class/instance HTTP client & transport linking, and zero-surface partial-repo `unattributed_leads`. |
| [transport-and-oauth.md](architecture/transport-and-oauth.md) | Cross-file HTTP/SSE app/router/middleware/listener linking, env-fallback host resolution, Auth & CORS+Credentials evaluation matrix, and static OAuth redirect/metadata/PKCE/token-passthrough analysis (`TRANSPORT-*`). |
| [dynamic-verify.md](architecture/dynamic-verify.md) | Rootless Podman fail-closed isolation, `--target-env` & `{workspace}` claims *(Stage 2)*, disposable `/restricted` & `/restricted-mut` mounts, MCP `stdio` wire protocol (`tools/*` + `resources/*`), bounded `argsynth`, verification state machine, and all verifier oracles (including v7 `CMD-ARG-INJECTION` binary-aware offline payloads). |
| [contracts-and-reporting.md](architecture/contracts-and-reporting.md) | Canonical JSON `1.1` → `1.2` schema contract (28 finding IDs, additive `TransportFact` fields, `unattributed_leads`), `telltale` CLI surface, `cmd/telltale-sweep` batch triage & auto-interfile contract, tool/resource/transport IDs & fingerprints, and Terminal/JSON/SARIF/HTML sanitization & atomic publication. |
| [test-matrix.md](architecture/test-matrix.md) | Edge-case tests and release-gate evidence through v7 (`V7-RISK-01`–`V7-RISK-06`). |

---

## 2. Pipeline Stages

`telltale` (`github.com/Timatoot/telltale`) is a stateless Go CLI with CGo-backed Tree-sitter parsers for Python, TypeScript, and JavaScript.

0. **Preflight** — Help and version queries exit before dependency preflight. Audits validate CLI flags (`--lang`, `--include-build`, `--run-cmd`, `--interfile` *(Stage 1)*, `--target-env` *(Stage 2)*), Opengrep version/capability across embedded Python and TS/JS `fs_read` capability-probe rulesets (plus multi-file preflight when `--interfile` is enabled; all 48 embedded YAML files / 64 rule entries are validated in the static acceptance suite), and with `--verify`, local Rootless Podman capability and local image presence. Any failed prerequisite exits `2`.
1. **Target Ingestion & Snapshot** — Walks the repository via `os.Root` without following symlinks, excludes dependency/cache directories, test directories/files, and shadowed build directories, enforces file type/size/count caps, copies candidate source files into a private per-run snapshot directory, and parses bounded read-only `tsconfig.json` `baseUrl`/`paths` metadata *(Stage 1)*. All later static stages read only this snapshot.
2. **Static Sink & Taint Analysis (`opengrep`)** — Runs embedded Python and TypeScript/JavaScript rules on the snapshot (single-file by default; `--enable-interfile` only with `--interfile` *(Stage 1)*) and returns normalized sink spans, parameter taint traces, JSON-derived coverage diagnostics, and sanitized informational `engine_warnings`.
3. **Static Metadata & Call-Chain Extraction (`go-tree-sitter`)** — Dispatches snapshot files to the `python` or `typescript` extractor, extracts MCP tools, resources *(Stage 1)*, and HTTP/SSE transport + static OAuth setups *(Stage 1 + v7 cross-file app/router/listener linking)*, resolves direct intra-repo handler imports, `tsconfig.json` aliases *(Stage 1)*, bounded Python tool descriptor imports (v5), and multi-phase cross-file server propagation, imported schemas with handler AST fallback, `const`/`Enum` names, static `ListTools`/`CallTool` routers, and bounded static-array loops (v6, [cross-file-discovery.md](architecture/cross-file-discovery.md)), and runs Go-side bounded call-chain propagation (depth ≤ 4) *(Stage 1 + v7 class/instance HTTP client methods)* to join helper taint/sink matches back to MCP entry points. It records registration gaps and deeper helper limits. The shared audit pipeline filters `scripts/` paths from registration/indicator diagnostics, promotes deduplicated zero-surface MCP indicators when extraction yields no tools, resources, or existing registration gaps, and collects bounded non-gating `unattributed_leads` from Opengrep's 11 high-severity taint rules (including `cmd-arg-exec`, `ssrf-redirect-bypass`, `env-dynamic-lookup`, and `env-exposure`) when a partial repository still yields zero tools and zero resources.
4. **Fact Model & Static Rule Engine** — Normalizes extracted surfaces and sink/taint signals into a language-agnostic fact model, runs deterministic evaluators (`POISON-*`, `CONTRACT-*`, `FS-*`, `CMD-*`, `SSRF-*`, `SQL-*`, `ENV-*`, `TRANSPORT-*`, including v7 overlap deduplication for `FS-WEAK-PATH-GUARD`, `SSRF-REDIRECT-BYPASS`, `TRANSPORT-MISSING-AUTH`, `TRANSPORT-CORS-CREDENTIALS`, and `TRANSPORT-OAUTH-*`), and emits static findings plus verification hypotheses. v5/v7 exclude statically known scalar non-string input types from filesystem (including `FS-WEAK-PATH-GUARD`), command/code (including `CMD-ARG-INJECTION`), and SQL taint findings and their hypotheses.
5. **Dynamic Verification Orchestrator (Optional, `--verify`, `stdio` Only)** — Runs one inventory session (`tools/list` + `resources/list` / `resources/templates/list` *(Stage 2)*), then one fresh hardened container per hypothesis using a pre-existing local OCI image. Speaks MCP JSON-RPC 2.0 over `stdio` natively in Go, records independent host-side observations (including v7 binary-aware offline payloads for `CMD-ARG-INJECTION`), and assigns terminal `dynamic_status` outcomes.
6. **Reporting Layer** — Renders Terminal, Canonical JSON (`1.1` → `1.2`), SARIF `2.1.0`, and Standalone HTML from one immutable `ScanReport`, redacting canaries and `--target-env` values, and writes artifacts atomically with rollback.

**Batch Orchestration (`cmd/telltale-sweep`, *(Stage 1)* + v6):** A separate offline Go CLI that runs bounded parallel `telltale` static audits across a local directory or manifest of pinned repository checkouts and aggregates findings, zero-surface partial-repo `unattributed_leads`, high-risk unannotated `inferred_sinks`, and coverage health into a ranked triage summary. Defaults to `--interfile=auto`, running a fast intrafile pass first and automatically re-running Opengrep `--enable-interfile` on the **same snapshot** when `cross_file_helper_calls > 0` (gracefully falling back to the pass-1 report on timeout/error). `cmd/telltale` itself remains strictly single-repo and stateless.

---

## 3. Technology Stack Choices

| Component | Choice | Rationale & Constraints |
| :--- | :--- | :--- |
| **Core, Sweep & Verifiers** | Go (≥ `go.mod` `go` directive), `linux/amd64`, pure Go | Strongly typed binaries with native `os.Root` symlink confinement, context cancellation, JSON-RPC, and zero external runtime IPC layer. |
| **Static Extraction** | `go-tree-sitter` (CGo) + official Python, TypeScript (TS & TSX), and JavaScript grammars | Accurate CST extraction across Python, TS/TSX, and JS/JSX without executing target code. Official Tree-sitter modules remain the sole CGo dependencies. |
| **Static Sink & Taint Engine** | Native `opengrep` CLI `>= 2.0.0, < 3.0.0` + embedded YAML rules (`go:embed`) | Fast single-file sink/taint analysis by default + opt-in `--interfile` *(Stage 1)*; version, flags, and parsers verified at preflight. |
| **Container Isolation** | CLI-backed `ContainerRuntime` for local **Rootless Podman ≥ 5.0** with `crun` on cgroup v2 | Invoked via `exec.CommandContext` with explicit argument slices (zero shell) and allowlisted env. No Docker, no rootful/remote Podman, no Go container SDKs. |
| **MCP Protocol Client** | Pure-Go JSON-RPC 2.0 over `stdio` | Language-agnostic transport covering `initialize`, `notifications/initialized`, paginated `tools/list`, `tools/call`, and `resources/*` *(Stage 2)* with strict frame/timeout caps. |
| **HTML Reporting** | Go `html/template` + embedded static CSS | Context-aware automatic HTML escaping, single offline standalone file, zero external requests, zero JavaScript required. |
| **Persistence / HTTP API** | None (Stateless) | No SQLite, no DB, no HTTP server in `telltale` core. |

---

## 4. Package Layout

* `cmd/telltale/` — Single-repo audit CLI entrypoint, flag parsing, signal handling, cleanup guard, atomic artifact publication, and exit-code mapping.
* `cmd/telltale-sweep/` *(Stage 1)* — Separate offline multi-repo batch scanner and ranked triage aggregator over local checkouts.
* `internal/audit/` *(Stage 1)* — Shared static audit pipeline (`ingest` → `opengrep` → `extract` → `rules` → `ScanReport` + policy) reused by `cmd/telltale` and `cmd/telltale-sweep` with upfront Opengrep preflight, `ScanSnapshot` snapshot-reuse entrypoint (v6), and zero-surface partial-repo `unattributed_leads` collection (`leads.go`, v6).
* `internal/canary/` — Shared canary encoding/variant generator (`encoding.go`) used by dynamic verifiers and report secret redaction.
* `internal/config/` — Validated CLI configuration (`--lang`, `--include-build`, `--interfile` *(Stage 1)*, `--target-env` *(Stage 2)*, `--run-cmd` shell-free tokenizer, `{workspace}` detection).
* `internal/ingest/` — Symlink-safe multi-language traversal (`os.Root`), language filtering, deferred build-dir exclusions, budgets, private snapshot creation, and bounded read-only `tsconfig.json` alias extraction *(Stage 1)*.
* `internal/extract/` — Multi-language extraction dispatcher and bounded cross-module call-chain linker *(Stage 1)*.
* `internal/extract/facts/` — Shared extraction result structs (`Tools`, `Resources` *(Stage 1)*, `Transports` *(Stage 1)*, attributed matches, CST callee enrichments (v6), coverage gaps).
* `internal/extract/python/` — Tree-sitter Python extractor (Tools, Resources *(Stage 1)*, HTTP/SSE transports *(Stage 1)*, bound methods, direct handler imports, call-chain summaries, bounded server propagation `server_prop.go` (v6), and static routers/loop unrolling `routers.go` (v6)).
* `internal/extract/typescript/` — Tree-sitter TS/TSX/JS/JSX extractor (Tools, Resources *(Stage 1)*, HTTP/SSE transports *(Stage 1)*, `const`/spread resolution, `tsconfig.json` aliases, barrel re-exports, call-chain summaries, cross-file schema exports `schema_export.go` (v6), bounded server propagation `server_prop.go` (v6), and static routers/loop unrolling `routers.go` (v6)).
* `internal/opengrep/` — Embedded YAML rules under `rules/python/` and `rules/typescript/` (48 files / 64 rule entries), sound byte-level prefilter & clause pruning (`prefilter.go`), coverage-probe rules, interfile sink-existence probe, intrafile LPT rule sharding, lightweight preflight self-tests (single-file + `--interfile` *(Stage 1)*), subprocess runner, and JSON coverage/taint parser.
* `internal/model/` — Canonical fact model (`ToolFact`, `ResourceFact` *(Stage 1)*, `TransportFact` *(Stage 1)*), findings, evidence items, coverage accounting, language-prefixed IDs/fingerprints, and `ScanReport` (`1.1` → `1.2`).
* `internal/rules/` — Pure, deterministic, language-agnostic static evaluators (`poison`, `contract`, `fs`, `cmd` *(Stage 1)*, `ssrf` *(Stage 1)*, `sql` *(Stage 1)*, `env`, `transport` *(Stage 1)*) and verification hypothesis generator.
* `internal/sandbox/` — Rootless Podman CLI driver: preflight, `create` → `inspect`-assert → `start`, SELinux `:Z` disposable mounts (`/workspace`, `/restricted`, `/restricted-mut` *(Stage 2)*), `--target-env` validation *(Stage 2)*, watchdog, and guaranteed teardown.
* `internal/mcpclient/` — Bounded MCP JSON-RPC 2.0 `stdio` client (`tools/*` + `resources/*` *(Stage 2)*).
* `internal/verify/` — Live inventory reconciler, bounded `argsynth` (+ URI-template synthesis *(Stage 2)*), and pure-Go dynamic verifiers (`contract`, `fs` read/write/delete, `cmd` *(Stage 2)*, `resources` *(Stage 2)*).
* `internal/report/` — Terminal, Canonical JSON, SARIF `2.1.0`, and Standalone HTML (`templates/report.html.tmpl`) reporters; shared sanitizer, canary / `--target-env` redaction guard, atomic publisher, and offline SARIF schema test fixture (`testdata/sarif-2.1.0.schema.json`).
* `internal/version/` — Build/CLI version string (`version.go`) shared by `cmd/telltale`, `cmd/telltale-sweep`, and `ScanReport.Tool.Version`.
* `internal/testutil/dynamicfixture/` — Integration-test harness (`image.go`) building disposable local OCI fixture images from preloaded base images.
* `scripts/` — Acceptance and verification wrappers (`check-acceptance.sh`, `check-test-diff.sh`).
* `testdata/fixtures/` — Positive (vulnerable), negative (benign), and real-CVE-pattern static/dynamic fixtures for Python and TS/JS, plus test-only `Containerfile`s.
* `testdata/corpus/` — Vendored, pinned, permissively licensed real-world Python and TS/JS MCP server repositories with checked-in triage expectations.
