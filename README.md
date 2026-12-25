# telltale

A local-first, static-first, canary-verified security scanner for Python, TypeScript, and JavaScript Model Context Protocol (MCP) server repositories.

`telltale` correlates statically extracted MCP tools, resources, and HTTP/SSE transport configurations with reachable code sinks and cross-file parameter dataflow—without executing untrusted repository code by default. When needed, it can optionally prove high-risk exploits inside hardened offline Rootless Podman containers over `stdio`, and includes `telltale-sweep` for parallel offline triage across local repository collections.

---

## Key Capabilities

- **Safe-by-default static auditing (`telltale audit`):** Copies candidate source files into a private per-run snapshot using `os.Root` without following symlinks, invoking `git`, accessing the network, or executing target code. Combines Tree-sitter CST extraction, embedded Opengrep rules, and bounded Go-side cross-file call-chain propagation (depth ≤ 4).
- **Multi-language MCP surface extraction:** Supports Python (`FastMCP`, `MCPServer`, low-level `Server`), TypeScript, and JavaScript (`@modelcontextprotocol/sdk`, `fastmcp`), including imported schemas, `tsconfig.json` path aliases (`baseUrl`/`paths` only), cross-file server propagation, `const`/`Enum` names, static `ListTools`/`CallTool` routers, and bounded static-array loops.
- **Opt-in offline dynamic verification (`--verify`, `stdio` only):** Executes pre-existing local OCI images inside fail-closed, `--network=none` Rootless Podman containers. Verifies live metadata drift, annotation contract violations, filesystem boundary escapes (reads, writes, deletes), and command/code/argument injection using independent host-side canary and filesystem-diff oracles.
- **Offline batch triage (`telltale-sweep`):** Audits directories or manifests of local checkouts in parallel with auto-escalating `--interfile=auto|on|off`, ranking repositories by findings, zero-surface partial-repo `unattributed_leads`, and unannotated high-risk sinks.
- **Deterministic, sanitized reporting:** Emits Terminal summaries, Canonical JSON (`1.2`), SARIF `2.1.0`, and standalone offline HTML (pure `html/template`, zero JS/external assets) with atomic file publication, `<U+XXXX>` control/bidi escaping, and canary/secret redaction.

---

## Requirements

- **OS / Architecture:** Linux (`linux/amd64`)
- **Build:** Go `1.26.11` (see [`go.mod`](go.mod)) and a C compiler (`CGO_ENABLED=1` for `go-tree-sitter`)
- **Static Engine:** `opengrep` `>= 2.0.0, < 3.0.0` on `PATH`
- **Dynamic Verification (`--verify` only):** Local **Rootless Podman ≥ 5.0** with `crun` and delegated cgroup v2 controllers (`cpu`, `memory`, `pids`), plus a pre-existing local OCI image (`telltale` never builds or pulls images)

---

## Build

```bash
# Build the single-repository scanner
CGO_ENABLED=1 go build -o bin/telltale ./cmd/telltale

# Build the offline batch scanner
CGO_ENABLED=1 go build -o bin/telltale-sweep ./cmd/telltale-sweep
```

Check installation:

```bash
./bin/telltale --version
./bin/telltale audit --help
./bin/telltale-sweep --help
```

---

## Quick Start

### 1. Static Audit (Default)

Audit a local repository and write JSON, SARIF, and standalone HTML reports:

```bash
./bin/telltale audit /path/to/mcp-repo \
  --json report.json \
  --sarif report.sarif \
  --html report.html
```

Enable deeper cross-file Opengrep taint analysis and enforce strict coverage:

```bash
./bin/telltale audit /path/to/mcp-repo --interfile --strict --fail-on medium
```

### 2. Hardened Dynamic Verification (`--verify`)

Run dynamic verification against a pre-existing local image (`stdio` transport only). Use `{workspace}` in `--run-cmd` or `--target-env` to declare that the server is configured to confine filesystem operations to `/workspace`:

```bash
./bin/telltale audit /path/to/mcp-repo \
  --verify \
  --image localhost/my-mcp-server:test \
  --run-cmd "python server.py {workspace}" \
  --target-env "API_KEY=synthetic-local-key" \
  --json verified-report.json
```

> **Note:** `--run-cmd` is parsed with a shell-free tokenizer (unquoted shell metacharacters such as `|`, `&`, `;`, `$`, and backticks are rejected). `--target-env` requires explicit literal `KEY=VALUE` pairs, rejects loader/runtime/proxy keys, and redacts secret-like values from reports.

### 3. Batch Advisory Sweep (`telltale-sweep`)

Scan a directory of local repository checkouts (or a newline-delimited / JSON-array manifest):

```bash
./bin/telltale-sweep /path/to/repos-dir \
  --workers 4 \
  --json sweep-summary.json \
  --out-dir per-repo-reports/
```

By default, `telltale-sweep` runs `--interfile=auto`: a fast intrafile pass runs first, and Opengrep `--enable-interfile` automatically re-runs on the same snapshot whenever `analysis_limits.cross_file_helper_calls` is non-empty (depth > 4, 64-edge cap, unresolved/dynamic imported helpers, or shallow sink-free imported helpers)—gracefully falling back to pass 1 on timeout or error.

---

## Detection Families

Schema `1.2` implements **28** finding IDs across 8 families (see [`docs/SPEC.md`](docs/SPEC.md#frozen-finding-ids-for-schema-1x) for full severity, status, and CWE mappings):

| Family | Finding IDs | Dynamic Verification (`--verify`) |
| :--- | :--- | :--- |
| **Tool & Schema Poisoning** | `POISON-INVISIBLE-UNICODE`, `POISON-PROMPT-OVERRIDE`, `POISON-HIDDEN-EXFIL`, `POISON-CROSS-TOOL-MISLEAD`, `POISON-RUNTIME-DRIFT` | Live `tools/list` reconciliation |
| **Tool Contract Mismatch** | `CONTRACT-READONLY-WRITE`, `CONTRACT-DESTRUCTIVE-MUTATION`, `CONTRACT-OPENWORLD-NETWORK` | Seeded `/workspace` quiescence + mutation diff (`openWorldHint` is static-only) |
| **Filesystem Boundary Escape** | `FS-PATH-TRAVERSAL`, `FS-PATH-TRAVERSAL-WRITE`, `FS-PATH-TRAVERSAL-DELETE`, `FS-WEAK-PATH-GUARD` | `/restricted` canary read & `/restricted-mut` write/delete oracles (requires `{workspace}` claim; `FS-WEAK-PATH-GUARD` is static-only) |
| **Command & Code Injection** | `CMD-INJECTION`, `CMD-CODE-EVAL`, `CMD-ARG-INJECTION` | Offline `--network=none` `/workspace` marker & `/restricted` canary oracles (including binary-aware flag injection) |
| **Server-Side Request Forgery** | `SSRF-UNRESTRICTED-URL`, `SSRF-REDIRECT-BYPASS` | Static-only (`--network=none` is never relaxed) |
| **SQL / Query Injection** | `SQL-INJECTION` | Static-only |
| **Environment-Variable Leak** | `ENV-DYNAMIC-LOOKUP`, `ENV-VARIABLE-EXPOSURE` | Static-only |
| **HTTP/SSE Transport & Static OAuth** | `TRANSPORT-UNAUTH-EXPOSED`, `TRANSPORT-MISSING-AUTH`, `TRANSPORT-DNS-REBINDING`, `TRANSPORT-WILDCARD-CORS`, `TRANSPORT-CORS-CREDENTIALS`, `TRANSPORT-OAUTH-OPEN-REDIRECT`, `TRANSPORT-OAUTH-INSECURE-CONFIG`, `TRANSPORT-OAUTH-TOKEN-PASSTHROUGH` | Static-only |

### Honest Coverage & Signal Model

- **Dynamic outcomes only add proof:** `not_reproduced`, `inconclusive`, and `skipped` never downgrade a static finding or remove it from the policy gate.
- **No noisy sink inflation:** Unannotated capabilities (`exec`, `fs_write`, `fs_delete`, `network`) without tainted inputs or contract violations are recorded under `inventory[].inferred_sinks` for triage rather than emitted as findings.
- **Zero-surface partial-repo leads:** When a partial repository yields zero extracted tools and zero resources (`coverage_complete: false`), high-severity taint matches outside `scripts/` are surfaced in a non-gating `unattributed_leads` section rather than entering `findings[]` or SARIF.

---

## CLI Reference

### `telltale audit <repo-path> [flags]`

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--lang <all\|csv>` | `all` | Languages to scan: `all` or comma-separated `python`/`py`, `typescript`/`ts`, `javascript`/`js` |
| `--include-build` | `false` | Include `dist`, `build`, and `out` directories even when sibling source exists |
| `--interfile` | `false` | Enable Opengrep `--enable-interfile` analysis |
| `--json <path>` | — | Write Canonical JSON `1.2` report |
| `--sarif <path>` | — | Write SARIF `2.1.0` report |
| `--html <path>` | — | Write standalone offline HTML report |
| `--no-color` | `false` | Disable ANSI colors in terminal output |
| `--fail-on <level>` | `high` | Minimum gating severity (`critical`, `high`, `medium`, `low`) |
| `--verified-only` | `false` | Gate only on `proven` static or `confirmed` dynamic findings |
| `--strict` | `false` | Exit `3` on incomplete coverage or `inconclusive`/`skipped` dynamic outcomes |
| `--verify` | `false` | Enable Rootless Podman `stdio` verification (requires `--image`) |
| `--image <ref>` | — | Pre-existing local OCI image ref for `--verify` |
| `--run-cmd <cmd>` | — | Shell-free override for container `ENTRYPOINT`/`CMD` (`{workspace}` claims FS boundary) |
| `--target-env <K=V>` | — | Repeatable literal container env pair (`{workspace}` claims FS boundary) |
| `--timeout <dur>` | `30s` | Per-verification-session timeout |
| `--verify-budget <dur>` | `10m` | Total wall-clock budget for dynamic verification |

### `telltale-sweep <targets-dir-or-manifest> [flags]`

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--workers <n>` | `min(NumCPU, 4)` | Parallel local audits (`1`–`32`) |
| `--per-repo-timeout <dur>` | `2m` | Maximum wall-clock time per repository audit |
| `--lang <all\|csv>` | `all` | Source languages to scan |
| `--include-build` | `false` | Include compiled build directories |
| `--interfile=<mode>` | `auto` | Interfile mode: `auto`, `on` (or bare `--interfile`), or `off` |
| `--fail-on <level>` | `high` | Minimum gating severity |
| `--no-color` | `false` | Accepted for CLI parity (sweep emits a plain `tabwriter` table with no ANSI colors) |
| `--json <path>` | — | Write aggregated triage JSON |
| `--out-dir <dir>` | — | Write per-repository `ScanReport` JSON files atomically |

### Exit Codes

| Code | Meaning (`telltale audit`) |
| :--- | :--- |
| `0` | Pass (no gating findings; `--strict` checks satisfied; or `--help`/`--version` query) |
| `1` | Policy violation (one or more gating findings) |
| `2` | Fatal execution error (invalid flags, missing prerequisites, Podman isolation mismatch, signal/cleanup/write failure) |
| `3` | Strict coverage failure (`--strict` only: incomplete coverage or `inconclusive`/`skipped` dynamic outcome) |

Precedence is `2 > 1 > 3 > 0`. In `telltale-sweep`, exit code is `2` if any target fails or times out (summary is still published), `1` if all targets finish and any repo has gating findings, and `0` otherwise.

---

## Security & Scope Boundaries

- **Fail-closed sandbox:** Every `--verify` container is created, inspected via `podman inspect` to assert `--network=none`, `--cap-drop=ALL`, `no-new-privileges`, `--read-only`, `--pull=never`, non-root user, private namespaces, exact mounts (with SELinux `:Z` only on fresh disposable temp dirs), and resource limits before `start`. Any mismatch aborts with exit `2`—never falling back to host execution.
- **Explicit non-goals:** `telltale` does not build or pull images, run Docker/rootful/remote Podman, perform dynamic HTTP/SSE or networked SSRF probing, invoke `git`, scan non-Python/TS/JS languages, perform SCA/CVE or LLM analysis, or maintain a persistent database or config/suppression files. See [`docs/SPEC.md`](docs/SPEC.md#6-explicit-non-goals).

---

## Development & Testing

```bash
# Hermetic unit tests (race-enabled)
go test -race -count=1 ./...

# Format and lint
golangci-lint fmt ./... && golangci-lint run ./...

# Validate and test embedded Opengrep rules
opengrep validate ./internal/opengrep/rules && opengrep test ./internal/opengrep/rules

# Offline static acceptance tests (requires opengrep 2.x; SARIF test requires check-jsonschema)
bash scripts/check-acceptance.sh ./internal/opengrep TestOpengrepIntegration
bash scripts/check-acceptance.sh ./internal/report TestSARIFSchema
bash scripts/check-acceptance.sh ./cmd/telltale TestStaticE2E
bash scripts/check-acceptance.sh ./cmd/telltale TestHeldOutCorpus

# Container integration tests (requires local Rootless Podman & preloaded python:3.12-alpine / node:22-alpine)
go test -tags=integration -race -count=1 ./internal/sandbox/... ./internal/verify/... ./cmd/telltale/...
```

See [`testdata/fixtures/README.md`](testdata/fixtures/README.md) for fixture details and container integration host prerequisites.

---

## Documentation

- [`docs/SPEC.md`](docs/SPEC.md) — Product specification, finding catalog, invariants, exit codes, and non-goals
- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) — Pipeline overview, technology choices, and package layout
- [`docs/architecture/static-pipeline.md`](docs/architecture/static-pipeline.md) — Snapshot boundary, Tree-sitter extraction, Opengrep runner, and rule contracts
- [`docs/architecture/opengrep-prefilter.md`](docs/architecture/opengrep-prefilter.md) — Opengrep byte-level prefilter, coverage probes, sink probe, LPT sharding, and `--taint-intrafile` attribution
- [`docs/architecture/cross-file-discovery.md`](docs/architecture/cross-file-discovery.md) — Multi-phase cross-module linking, schema resolution, routers, and `unattributed_leads`
- [`docs/architecture/transport-and-oauth.md`](docs/architecture/transport-and-oauth.md) — Cross-file HTTP/SSE transport linking, auth/CORS matrix, and static OAuth checks
- [`docs/architecture/dynamic-verify.md`](docs/architecture/dynamic-verify.md) — Rootless Podman isolation, MCP `stdio` client, `argsynth`, and verifier oracles
- [`docs/architecture/contracts-and-reporting.md`](docs/architecture/contracts-and-reporting.md) — Canonical JSON `1.2` schema, CLI contracts, fingerprints, and reporting
- [`docs/architecture/test-matrix.md`](docs/architecture/test-matrix.md) — Test matrix and release-gate evidence
