# `telltale` — v2 Architecture & Contracts

## 1. Architectural Overview

`telltale` (`github.com/Timatoot/telltale`) is a stateless Go CLI with CGo-backed Tree-sitter parsers for Python, TypeScript, and JavaScript. Its pipeline has the following stages.

0. **Preflight** — Validates CLI flags (including `--lang`, `--include-build`, and `--run-cmd` tokenization), Opengrep version/capability across all embedded language rulesets, and, with `--verify`, Rootless Podman capability and local image presence. A failed prerequisite exits `2` before analysis. Ingestion, analysis, isolation, cleanup and publication can also fail with exit `2`.
1. **Target Ingestion & Snapshot** — Walks the repository via `os.Root` without following symlinks. Excludes dependency/cache directories and shadowed compiled build output deterministically, enforces file type/size/count budgets, and copies in-budget regular source files for the selected languages (`.py`, `.ts`, `.tsx`, `.mts`, `.cts`, `.js`, `.jsx`, `.mjs`, `.cjs`, excluding `.d.*ts`) into a private per-run snapshot directory. All later static stages read only this snapshot, so Tree-sitter and Opengrep see the identical file set and bytes.
2. **Static Sink & Taint Analysis (`opengrep`)** — Runs embedded single-file Python and TypeScript/JavaScript rules on the snapshot and returns normalized match spans and single-file tainted parameter bindings.
3. **Static Metadata Extraction (`go-tree-sitter`)** — Dispatches each snapshot file to its language extractor (`python` or `typescript`), parses each file once, resolves direct intra-repo handler imports, extracts MCP registrations and metadata, joins match spans to calls inside resolved tool handlers, and records coverage gaps and deeper cross-file helper calls.
4. **Fact Model & Static Rule Engine** — Normalizes declared metadata and inferred sink/taint signals into a language-agnostic fact structure. Runs deterministic `POISON-*`, `CONTRACT-*`, and `FS-*` evaluators and emits static findings plus verification hypotheses.
5. **Dynamic Verification Orchestrator (Optional, `--verify`)** — Runs one inventory session (live `tools/list` reconciliation), then one fresh hardened container per hypothesis using a pre-existing local image (Python, Node.js, or any `stdio` MCP image). Speaks MCP JSON-RPC 2.0 over stdio natively in Go, records independent host-side observations, and sets `dynamic_status` per the state model (§4.5).
6. **Reporting Layer** — Renders Terminal output, Canonical JSON `1.1`, SARIF 2.1.0, and Standalone HTML from a single immutable `ScanReport`; writes artifacts atomically.

---

## 2. Technology Stack Choices

| Component | Choice | Rationale & Constraints |
| :--- | :--- | :--- |
| **Core & Verifiers** | Go (≥ the `go.mod` `go` directive), `linux/amd64`, pure Go | Single strongly typed binary with native `os.Root` symlink confinement, context cancellation, JSON-RPC, and zero external runtime IPC layer. |
| **Static Metadata Extraction** | `go-tree-sitter` (CGo) + official `tree-sitter-python`, `tree-sitter-typescript` (TS & TSX), and `tree-sitter-javascript` grammars | Accurate CST extraction across Python, TypeScript, TSX, JavaScript, and JSX without executing Python or Node.js. These official Tree-sitter modules are the sole CGo dependencies. |
| **Static Sink & Taint Engine** | Native `opengrep` CLI `>= 2.0.0, < 3.0.0` + embedded YAML rules (`go:embed`) | Self-contained native binary, Semgrep-compatible rule format, fast single-file sink/taint analysis for Python and TS/JS. Cross-file `--enable-interfile` stays disabled in v2. Version range, required flags, and all language parsers are verified at preflight. |
| **Container Isolation** | CLI-backed `ContainerRuntime` for local **Rootless Podman ≥ 5.0** with `crun` on cgroup v2 (reference platform: Fedora 44) | Invoked via `exec.CommandContext` with explicit argument slices (no shell) and a scrubbed environment. Identical fail-closed isolation for Python and Node.js targets. No Docker, no rootful or remote Podman, no Go container SDKs. |
| **MCP Protocol Client** | Pure-Go JSON-RPC 2.0 over stdio | Language-agnostic transport covering `initialize`, `notifications/initialized`, paginated `tools/list`, and bounded `tools/call` with strict frame size and timeout limits. Advertises no client capabilities. |
| **HTML Reporting** | Go `html/template` + embedded static CSS | Visual review of results. Context-aware automatic HTML escaping, single offline standalone file, zero external asset requests, no JavaScript required. |
| **Persistence / HTTP API** | None (Stateless) | No SQLite, no DB schema, no HTTP API server in v2. All run data stays in memory and serializes to output files on completion. |

---

## 3. Package Layout

* `cmd/telltale/` — CLI entrypoint, flag parsing, signal handling, atomic artifact writing, and exit-code mapping.
* `internal/config/` — Validated runtime configuration derived strictly from CLI flags, including `--lang` parsing, `--include-build`, and the `--run-cmd` tokenizer / `{workspace}` substitution.
* `internal/ingest/` — Symlink-safe multi-language repository traversal (`os.Root`), language extension filtering, dependency/cache and deferred build-dir exclusions, type/size/count caps, and per-run snapshot creation.
* `internal/extract/` — Multi-language extraction dispatcher routing snapshot files by language and merging results deterministically.
* `internal/extract/python/` — Tree-sitter Python MCP metadata extractor (`FastMCP`, `MCPServer`, low-level `Server`), direct local handler import resolution, unresolved-registration/description and cross-file-helper tracking.
* `internal/extract/typescript/` — Tree-sitter TypeScript/TSX/JavaScript/JSX MCP metadata extractor (`@modelcontextprotocol/sdk` `McpServer`/`Server`, `fastmcp`), Zod/JSON Schema extraction, direct relative handler import & bounded re-export resolution, and coverage/helper tracking.
* `internal/opengrep/` — Embedded custom YAML rules under `rules/python/` and `rules/typescript/`, multi-language preflight self-test fixtures, `opengrep` subprocess runner, version/capability self-test, and JSON result/coverage parser.
* `internal/model/` — Canonical fact model, findings, evidence items, coverage accounting, language-prefixed identity/fingerprint functions, and `ScanReport` schema `1.1` structs.
* `internal/rules/` — Language-agnostic deterministic static evaluators (`poison`, `contract`, `fs`) and verification hypothesis generator.
* `internal/sandbox/` — `ContainerRuntime` (Rootless Podman CLI driver): preflight, create → inspect-assert → start, SELinux mount options, fixture/canary lifecycle, workspace watchdog, and guaranteed teardown.
* `internal/mcpclient/` — Bounded MCP JSON-RPC 2.0 stdio client.
* `internal/verify/` — Live inventory reconciler and pure-Go dynamic verifiers (`readOnlyHint`/`destructiveHint` workspace mutation verifier, Path Traversal canary verifier), Zod/Pydantic-capable bounded argument synthesis.
* `internal/report/` — Terminal, Canonical JSON `1.1`, SARIF 2.1.0, and Standalone HTML reporters; shared untrusted-text sanitizer.
* `testdata/fixtures/` — Positive (vulnerable) and negative (benign) Python and TypeScript/JavaScript MCP fixtures plus `Containerfile`s used **only by the test harness** to build fixture images.
* `testdata/corpus/` — Vendored, pinned, permissively licensed real-world Python (≥5) and TypeScript/JavaScript (≥5) MCP servers with checked-in triage expectations.

---

## 4. Stateless Data & Interface Contracts

Because v2 has no database and no HTTP API, the system contracts are the Canonical JSON Report Schema (`1.1`), CLI Surface, Internal Go Interfaces, External Process/Wire Boundaries, and the Verification State Model.

### 4.1 Canonical `ScanReport` JSON Contract (`schema_version: "1.1"`)

Schema `1.1` is an additive evolution of `1.0`. All paths are repo-relative POSIX paths. No absolute host paths, usernames, hostnames, or timestamps. Every array is sorted deterministically: `target.languages` lexicographically; inventory by `tool_id`; findings by severity (desc), then `id`, then `fingerprint`; coverage records by path, then line.

Top-level object fields:

* **`schema_version`** (`string`): SemVer contract version (`"1.1"`).
* **`tool`** (`object`): `name` (`"telltale"`), `version`, `opengrep_version`, `runtime_backend` (`"none"` | `"podman"`), `runtime_version` (nullable string).
* **`target`** (`object`): `repo_name` (base name of the repo directory), `mode` (`"static"` | `"verify"`), `languages` (sorted array of canonical language names with at least one copied source file in the snapshot, drawn from `"javascript"`, `"python"`, `"typescript"`; `[]` if none), `image` (nullable object: `ref`, `image_id`).
* **`coverage`** (`object`):
  * `files_scanned` (int)
  * `files_skipped` (array of `path`/`reason`; reason ∈ `symlink` | `non_regular` | `size_cap` | `count_cap` | `total_cap` | `engine_skipped`)
  * `parse_errors` (array of `path`/`engine`/`reason`). A scan-wide Opengrep diagnostic uses an empty `path`. Failed runtime inventory uses an empty `path`, `engine: "mcp"`, and the dynamic failure reason, including when the static report has no findings.
  * `tools_discovered` (int)
  * `unresolved_registrations` (array of `path`/`line`/`reason`)
  * `unresolved_descriptions` (array of `tool_id`/`field`)
  * `static_only_tools`, `runtime_only_tools`, `ambiguous_joins` (arrays of tool names; verify mode only)
  * `analysis_limits` (`object`): `cross_file_helper_calls` (array of `tool_id`/`callee_module`). Informational; does not affect `coverage_complete`.
* **`inventory`** (`array` of `ToolFact`):
  * `tool_id` (§4.6: `py:`, `ts:`, `js:`, or `live:`), `name`, `source_location` (resolved handler path and start/end line & column; null for runtime-only tools)
  * `declared_description` (string or null), `description_resolved` (`bool`), `live_description` (nullable, populated during `--verify`)
  * `parameters` (name, declared type, description, `description_resolved`)
  * `annotations` (`read_only_hint`, `destructive_hint`, `open_world_hint`, each tri-state `true` | `false` | `null`; unresolvable expressions are `null`)
  * `inferred_sinks` (sink category, rule ID, span, normalized callee)
* **`findings`** (`array` of `Finding`):
  * `id` is one of the nine frozen finding IDs in the [SPEC §3 catalog](SPEC.md#frozen-finding-ids-for-schema-1x). The lower-case Opengrep rule IDs under `inferred_sinks` identify input evidence.
  * `fingerprint` (§4.6)
  * `origin` (`"static"` | `"runtime"`)
  * `family` (`"poisoning"` | `"contract_mismatch"` | `"filesystem_escape"`)
  * `title`, `summary`, `remediation`
  * `severity` (`"critical"` | `"high"` | `"medium"` | `"low"` | `"info"`)
  * `confidence` (`"high"` | `"medium"` | `"low"`)
  * `static_status` (`"proven"` | `"suspected"` | `"none"`), immutable after rule evaluation
  * `dynamic_status` (`"not_run"` | `"confirmed"` | `"not_reproduced"` | `"inconclusive"` | `"skipped"` | `"not_applicable"`)
  * `dynamic_reason` (nullable enum: `no_workspace_claim`, `server_crash`, `handshake_failed`, `protocol_violation`, `timeout`, `resource_limit`, `unsupported_schema`, `tool_error`, `response_truncated`, `ambiguous_join`, `noisy_workspace`, `budget_exhausted`, `tool_not_live`, `description_unresolved`)
  * `gating` (`bool`, per SPEC §5)
  * `tool_id`, `location` (path, start/end line & column; null for runtime findings)
  * `evidence` (`array` of `EvidenceItem`): `kind` (`"declared"` | `"inferred"` | `"observed"` | `"unknown"`), `source` (`"tree-sitter"` | `"opengrep"` | `"mcp-stdio"` | `"sandbox-fs"` | `"cli"`), `detail`, `redacted_excerpt`
  * `mappings` (`object`): `cwe` (array of strings)
* **`summary`** (`object`): `counts_by_severity`, `counts_by_static_status`, `counts_by_dynamic_status`, `gating_count`, `coverage_complete` (`bool`), `policy_passed` (`bool`), `analysis_exit_code` (`0` | `1` | `3`; never `2`).

An empty collection is encoded as `[]` for arrays and `{}` for count maps. Static reports omit the three verify-only coverage arrays. Source locations use one-based lines and byte columns with an exclusive end. SARIF converts the columns to Unicode code points using the snapshot.

### 4.2 CLI Surface Contract (CLI Flags Only in v2)

* **Primary command:** `telltale audit <repo-path> [flags]`. Flags may precede or follow the single repository argument. Artifact destinations must be distinct, including after resolving parent directory symlinks.
* **Scope flags:**
  * `--lang <all|csv>` (default `all`): comma-separated filter of target languages to ingest and analyze. Accepted tokens (case-insensitive): `all`, `python`/`py`, `typescript`/`ts`, `javascript`/`js`. Empty tokens, unknown tokens, or combining `all` with specific languages exit `2`.
  * `--include-build`: walk and scan compiled build directories (`dist`, `build`, `out`) even when sibling source files exist in the same parent subtree.
* **Output flags:**
  * `--json <path>`
  * `--sarif <path>`
  * `--html <path>`
  * `--no-color`
* **Policy flags:**
  * `--fail-on <critical|high|medium|low>` (default `high`)
  * `--verified-only` (gate only on `static_status: proven` or `dynamic_status: confirmed`)
  * `--strict` (exit `3` on incomplete coverage or `inconclusive`/`skipped` dynamic outcomes)
* **Verification flags:**
  * `--verify` (opt into hardened container verification; requires `--image`)
  * `--image <local-oci-ref>` (pre-existing image in local Rootless Podman storage; never pulled or built)
  * `--run-cmd <command>` (replaces image `ENTRYPOINT`/`CMD`; `{workspace}` placeholder is the FS boundary claim)
  * `--timeout <duration>` (per verification session, default `30s`). Both duration flags require a positive Go duration.
  * `--verify-budget <duration>` (total dynamic verification wall-clock budget, default `10m`; remaining hypotheses become `skipped`/`budget_exhausted`)

**`--run-cmd` tokenization (no shell, ever):**
* Split on unquoted ASCII whitespace.
* `'…'` is literal. Inside `"…"`, only `\"` and `\\` are escapes. Outside quotes, `\` escapes the next character.
* No expansion of any kind: variables, globs, tilde, or command substitution.
* Exit `2` on any unquoted shell metacharacter (`` | & ; < > ( ) $ ` ``), an unterminated quote, or an empty argv.
* After splitting, every literal `{workspace}` in any token is replaced by `/workspace`.
* The resulting argv fully replaces the image `ENTRYPOINT` and `CMD`, and the post-create inspection asserts the effective argv equals it.
* Without `--run-cmd`, the image's own `ENTRYPOINT`/`CMD` runs unchanged and FS hypotheses are `skipped` (`no_workspace_claim`).

### 4.3 Internal Go Interface Contracts

* **`Ingester`**: Takes the repo path and ingestion options (`Languages`, `IncludeBuild`, `TempParent`); returns a `Snapshot` (private temp dir opened as `*os.Root`, sorted repo-relative file list, sorted `Languages` present in snapshot, skip records). Never follows symlinks; copies only regular candidate files.
* **`StaticExtractor` (`internal/extract`)**: Dispatches snapshot files by language to `internal/extract/python` and `internal/extract/typescript`; returns merged, deterministically ordered `[]ToolFact`, handler-joined `[]SinkMatch`, coverage gaps (parse errors, unresolved registrations/descriptions, unresolved input schemas), and cross-file helper calls. Static extraction never executes target code. An interrupted static audit cancels analysis and cleans up its snapshot. CST traversal in every grammar is iterative or depth-capped (512); exceeding the cap records a `depth_exceeded` parse error.
  * Both language extractors record missing or opaque input schemas as `unresolved_input_schema`, retain declaration locations independently of dispatch/imported-handler spans (`ToolFact.MetadataLocation()`), and include resolved tool titles and annotation titles in POISON analysis.
  * Direct intra-repo handler import resolution runs strictly over parsed snapshot files (see §4.4 "Handler Import Resolution Boundary").
* **`SinkAnalyzer`**: Materializes embedded Python and TS/JS YAML rules into a secure temp directory, runs `opengrep scan` on the snapshot, normalizes rule check IDs to the 6 canonical sink IDs, and returns `[]SinkMatch`, parse/skip coverage records derived from the JSON output, and engine version metadata.
* **`RuleEvaluator`**: Pure, language-agnostic deterministic function mapping `[]ToolFact` + `[]SinkMatch` into static `[]Finding` (with `static_status` `proven` or `suspected`, `dynamic_status` `not_run`) and `[]VerificationHypothesis`.
* **`ContainerRuntime`**: CLI-backed Rootless Podman driver exposing `Preflight(ctx) (RuntimeInfo, error)`, `CreateSession(ctx, SessionSpec) (Session, error)` (performs `create` + inspection assertions), `Session.Start(ctx) (StdioSession, error)`, and `ForceCleanup(ctx, runID)`.
* **`InventoryReconciler`**: Consumes static `[]ToolFact` and live `[]LiveTool`. Returns the merged inventory, runtime `[]Finding` (`origin: runtime`, `static_status: none`, `dynamic_status: confirmed`), POISON dynamic outcomes for static findings, and coverage records (`static_only_tools`, `runtime_only_tools`, `ambiguous_joins`).
* **`Verifier`**: Consumes a `VerificationHypothesis`, a fresh bounded `StdioSession`, and a host-side `FixtureManager`; returns `VerificationOutcome` (`dynamic_status`, `dynamic_reason`, `[]EvidenceItem`, diagnostic error). Verifiers never create findings.
* **`Reporter`**: Stateless formatter converting immutable `*ScanReport` to Terminal, Canonical JSON `1.1`, SARIF 2.1.0, or Standalone HTML via a shared untrusted-text sanitizer.

### 4.4 External Process & Security Boundary Contracts

#### Repository Snapshot Boundary
* **Candidate extensions (filtered by `--lang`):**
  * `python`: `.py`
  * `typescript`: `.ts`, `.tsx`, `.mts`, `.cts` (excluding `.d.ts`, `.d.mts`, `.d.cts`)
  * `javascript`: `.js`, `.jsx`, `.mjs`, `.cjs`
  * Non-candidate files (including `.d.*ts`, `.json`, `.md`, binaries) are ignored without appearing in `files_skipped`. Arbitrary JS filenames such as `*.min.js` are **not** excluded by name heuristic so a target cannot evade scanning by naming a file `*.min.js`.
* **Always-excluded directories & ignore files (never walked/copied, never in `files_skipped`):**
  * Directories: `.git`, `node_modules`, `.venv`, `venv`, `__pycache__`, `.tox`, `.pytest_cache`.
  * Target ignore files: `.gitignore`, `.semgrepignore`.
  * `telltale` never reads or honors repository `tsconfig.json`, `package.json`, `.gitignore`, or `.semgrepignore`.
* **Deferred compiled build directories (`dist`, `build`, `out`):**
  * When `--include-build` is false, a regular subdirectory named `dist`, `build`, or `out` is not walked immediately during traversal; it is deferred per parent subtree.
  * After walking all non-build siblings in that parent subtree, if at least one candidate source file was copied from that parent subtree outside `{dist, build, out}`, the deferred build directories are dropped silently (without affecting `coverage_complete`).
  * If zero non-build candidate source files exist in that parent subtree (for example, a compiled-only JS repository with no `src/`), the deferred build directories are walked under the exact same `os.Root`, non-following `Lstat`, and traversal budget rules.
  * When `--include-build` is true, `dist`, `build`, and `out` are walked eagerly like ordinary directories.
  * Symlinks or non-regular entries named `dist`, `build`, or `out` are still classified immediately and recorded in `files_skipped` (`symlink` / `non_regular`).
* **Budgets & safety:**
  * Ingest budgets: ≤ 10,000 candidate files, ≤ 1 MiB per file, ≤ 64 MiB total. Symlinks, FIFOs, sockets, and devices are never opened and are recorded in `files_skipped`.
  * Traversal has a separate budget of 1,000,000 directory entries, 256 levels below the repository root and two minutes. The walker checks the deadline between directory batches and entries. Exceeding a traversal limit discards the partial snapshot and exits `2`.
  * The snapshot is a fresh `0700` temp dir. It contains only copied candidate source files at their repo-relative paths plus one empty `.semgrepignore` at its root, which neutralizes Opengrep's built-in default ignore list. It contains no `.git`, no ignore files from the target, and no other target files.
  * Tree-sitter and Opengrep both read only the snapshot, which eliminates file-set divergence and TOCTOU between engines. Snapshot paths are mapped back to repo-relative paths in all output. The snapshot is removed on exit.

#### Handler Import Resolution Boundary (Static, Snapshot-Only)
* Operates exclusively over files already copied into the snapshot (`Snapshot.Files`), never opening host files outside the snapshot and never parsing `tsconfig.json` or `package.json`.
* **TypeScript / JavaScript:**
  * Resolves static relative ESM imports (`import { fn } from "./tools/read.js"`, aliased imports, default imports, namespace imports `import * as tools from "./tools.js"` with `tools.fn`) and static relative CommonJS `require("./tools/read")`.
  * Path resolution normalizes relative paths strictly inside the snapshot root (rejecting traversal above root) and tries in deterministic order: exact candidate match; TS ESM extension remapping (`.js` → `.ts`, `.tsx`, `.js`, `.jsx`; `.mjs` → `.mts`, `.mjs`; `.cjs` → `.cts`, `.cjs`); extensionless candidate probe (`.ts`, `.tsx`, `.mts`, `.cts`, `.js`, `.jsx`, `.mjs`, `.cjs`); and directory index probe (`/index.ts`, `/index.tsx`, `/index.mts`, `/index.cts`, `/index.js`, `/index.jsx`, `/index.mjs`, `/index.cjs`).
  * Follows bounded static barrel re-export chains (`export { fn } from "./read.js"`, `export { default as fn } from "./read.js"`, `export * from "./read.js"`) up to depth **4** with cycle detection.
* **Python:**
  * Resolves static intra-repo module imports (`from .tools import fn`, `from pkg.tools import fn`, `import pkg.tools as t`) mapped against `snapshotModules` when passed to imperative registrations (`add_tool(fn)`, `tool(fn)`, `tool(...)(fn)`), following bounded local re-exports up to depth **4** with cycle detection.
* **Unresolved fallback:** Non-relative bare specifiers, `tsconfig.json` path aliases (`@/...`), computed dynamic specifiers, circular re-exports, exceeded re-export depth, or missing target files record an `unresolved_handler` registration gap rather than guessing.
* **Attribution:** Metadata (`POISON-*`) findings point to the registration declaration site (`DeclarationLocation`), while `ToolFact.SourceLocation` and sink (`CONTRACT-*`, `FS-*`) findings point to the resolved handler definition in the target module. Further calls from inside the resolved handler body into other sibling repository modules remain recorded in `analysis_limits.cross_file_helper_calls`.

#### Opengrep Boundary
* Invoked via `exec.CommandContext` with an explicit argument slice: `opengrep scan --config <temp-rules-dir> --json --quiet --disable-nosem --max-target-bytes <per-file cap> --timeout <sec> --project-root <scan-dir> <scan-dir>` (`--enable-interfile` stays off in v2). The project root is the private fixture directory during preflight and the ingest snapshot during analysis, so file discovery works independently of Git. `--disable-nosem` prevents target-authored `# nosemgrep` / `// nosemgrep` comments from suppressing matches.
* **Embedded rule organization:** `internal/opengrep/rules/python/` and `internal/opengrep/rules/typescript/` (rules targeting `[typescript, javascript]`). The parser normalizes Opengrep `check_id` values (stripping directory prefixes such as `rules.python.` / `rules.typescript.`) onto the six canonical sink rule IDs: `fs-write`, `fs-delete`, `fs-overwrite`, `exec`, `network`, `fs-read`. Unexpected rule IDs fail fatally (exit `2`).
* **Single-file taint for inline & imported handlers:** `fs-read` taint rules run strictly single-file (`mode: taint`). In addition to inline tool registrations, rules track function parameters (including TS/JS destructured object parameters `({ path }) => ...` and `args.path` property access) flowing to filesystem read sinks within their own file; the Tree-sitter extractor joins and retains only taint matches whose enclosing function is a resolved MCP tool handler (inline or directly imported) and validates the tainted parameter against the tool's parameter set. Sanitizers remain limited to proven component-aware path confinement (Python `Path.resolve()` + `is_relative_to`; Node `path.resolve()` + `path.relative()` non-escaping guard or `resolved === root || resolved.startsWith(root + path.sep)` — never raw string `startsWith(root)`).
* **Preflight self-test:** `opengrep --version` must fall within `>= 2.0.0, < 3.0.0`, and one scan of embedded Python, TypeScript, and JavaScript micro-fixtures (`selftest_fixture.py`, `selftest_fixture.ts`, `selftest_fixture.js`) must succeed with the exact flag set and list all three fixtures in `paths.scanned`. Each fixture must produce its expected `fs-read` match with zero errors or skips across the scan. Otherwise exit `2`.
* **Exit code handling:**
  * `0`, and the documented partial-failure code for target parse errors (`3`), mean the JSON is parsed.
  * Any other code means a fatal execution error (exit `2`).
* **Coverage is derived from the JSON, not the exit code:**
  * Every per-file entry in `errors[]` (syntax, timeout, size) becomes a `parse_errors` record.
  * A nonempty `skipped_rules` array creates a single scan-wide `skipped_rules` diagnostic, including when every file was scanned.
  * Any snapshot file absent from `paths.scanned` becomes `files_skipped` with reason `engine_skipped`.
* Stdout capped at 64 MiB (exceeding it is fatal, exit `2`); stderr is kept in a bounded ring buffer. Decoding a dataflow trace enforces depth 32 (root nodes at depth zero) and 64 nodes total per match. The temporary rule directory is cleaned up via deferred teardown.

#### Container Runtime Isolation Boundary (local Rootless Podman)
* The sandbox isolation contract is language-agnostic and identical for Python and Node.js targets; zero isolation settings or resource limits are relaxed in v2.
* **Podman CLI environment:** the CLI runs with an explicit allowlisted environment (`PATH`, `HOME`, `XDG_RUNTIME_DIR`, `XDG_CONFIG_HOME`, `XDG_DATA_HOME`, `LANG=C.UTF-8`). `CONTAINER_HOST`, `CONTAINER_CONNECTION`, `DOCKER_*`, and all other host variables are never passed through. The child runs in its own process group with `Pdeathsig=SIGKILL`, and context cancellation sends `SIGTERM` followed by a bounded `WaitDelay`.
* **Preflight (`podman info --format json`), any failure exits `2`:**
  * `host.security.rootless == true`
  * `host.serviceIsRemote == false`
  * `host.cgroupVersion == "v2"`
  * `host.cgroupControllers` ⊇ {`cpu`, `memory`, `pids`}
  * OCI runtime is `crun`
  * `podman image exists <ref>` succeeds
* **Mandatory `podman create` flags:**
  * Lifecycle and attach: `--interactive`, `--rm`, `--pull=never`, `--log-driver=none` (target output is never persisted to the journal or log files).
  * Isolation: `--network=none`, `--no-hosts`, `--read-only`, `--cap-drop=ALL`, `--security-opt=no-new-privileges`, `--image-volume=ignore` (image `VOLUME`s cannot create writable unobserved mounts).
  * Resource limits: `--pids-limit=64`, `--memory=512m`, `--memory-swap=512m`, `--cpus=1`.
  * User: `--userns=keep-id`, `--user=<host-uid>:<host-gid>` (always set, overriding any image `USER`).
  * Scratch space: `--tmpfs /tmp:rw,noexec,nosuid,nodev,size=64m`.
  * Environment: only explicit literal `--env KEY=VALUE` pairs (`HOME=/tmp`, `PYTHONDONTWRITEBYTECODE=1`). A bare `--env NAME` is never used.
  * Labels and lifetime: `--label telltale.run=<run-id>`, and `--timeout=<session timeout + 10s>` so conmon kills and removes the container even if `telltale` is `SIGKILL`ed.
  * Entrypoint: `--entrypoint` set to the JSON argv when `--run-cmd` is given.
* **Post-create inspection (`podman container inspect`) before `start`.** Any mismatch removes the container and exits `2`:
  * network mode `none`; read-only rootfs; empty effective capability sets; `no-new-privileges`; non-root UID equal to the host UID mapping
  * PID and IPC namespace modes both equal `private`
  * memory, PIDs, and CPU limits equal to the requested values
  * user-specified mounts exactly {`/workspace` rw, `/restricted` ro, `/tmp` tmpfs}; no devices
  * env keys/values ⊆ image `Config.Env` ∪ the explicit `--env` set (this catches `containers.conf` `env_host` or injected env)
  * effective argv as expected
* **Post-start enforcement check:** read the container's cgroup `memory.max`, `pids.max`, and `cpu.max`. Any mismatch kills the session and exits `2`.
* **Disposable mounts:**
  * A per-session host temp dir (`0700`, seeded benign fixtures) is mounted as `/workspace:rw,Z`.
  * A per-run canary dir (`0500`; one `0400` file named `<file-id>` containing the content token) is mounted as `/restricted:ro,Z`.
  * SELinux `:Z` relabeling applies strictly to these fresh per-run temp directories created by `telltale`, never to the user's repository or shared host directories.
* **Host-side reads:** `/workspace` snapshotting and watchdog sampling use `os.Root` and non-following `Lstat`, so symlinks written by a hostile container cannot redirect host reads outside the temp directory.
* Before verify preflight, a same-binary guard starts in its own session with no parent-death signal. It owns the random run ID and private temp parent, and reports readiness over a private pipe. Opengrep preflight assets, rules, snapshots and fixtures share that parent. Only the audit process holds the liveness pipe's write end.
* After successful Podman preflight the owner arms container cleanup. On owner death the guard allows 31 seconds for an in-flight Podman operation to settle, covering its 30-second command timeout and one-second wait delay. It then reconciles the exact run label, including created containers, with up to three bounded cleanup attempts. Host directories are removed only after successful container removal. Orderly completion waits up to 70 seconds for the guard to exit. Permission repair stays inside the run root and directory walking never follows symlinks.
* **Cleanup:** runs under `context.WithoutCancel` with a bounded teardown timeout (10s). It force-removes containers labeled with this run's `run-id` only (concurrent `telltale` runs are never touched) and removes temp directories on completion, timeout, or signal. An audit interrupted by `SIGINT`/`SIGTERM` (static or verify) aborts without publishing artifacts and exits `2` after bounded teardown; a second `SIGINT`/`SIGTERM` skips waiting for the session but still runs bounded teardown. An interruption while waiting for report-directory locks or writing terminal output rolls back staged file replacements. Bytes already written to stdout can remain visible.

#### MCP stdio Wire Boundary
* Line-delimited JSON-RPC 2.0 over container stdin/stdout; stderr captured in a bounded 64 KiB ring buffer and redacted before any use as evidence.
* **Handshake:** `initialize` with `protocolVersion: "2025-11-25"` and `capabilities: {}` (no `roots`, `sampling`, or `elicitation`). An unsupported server `protocolVersion` gives `handshake_failed`.
* **Server-to-client traffic:**
  * Server-to-client requests are answered with JSON-RPC error `-32601`.
  * `notifications/tools/list_changed` is recorded as `observed` evidence. Other notifications are ignored.
* **Limits:**
  * Maximum frame 2 MiB. An oversize frame or a line with no newline at the cap ends the session with `response_truncated`.
  * Per-RPC deadlines are bounded by the session timeout.
  * Non-JSON stdout lines are skipped and counted, up to a 64 KiB budget, then the session ends with `protocol_violation`.
  * Responses with unknown or duplicate IDs are discarded and counted; more than 16 discards is a `protocol_violation`.
  * Pagination stops at 50 pages or 1,000 tools, and a repeated cursor is a `protocol_violation`.
* **Lifecycle:** `initialize` → `notifications/initialized` → paginated `tools/list` → targeted `tools/call` probes → close stdin → bounded wait → force removal.

### 4.5 Verification State Model

**Status transitions (per finding):**
* `static_status` is set once by `RuleEvaluator` and never changes.
  * `proven` is used only for directly observed literal facts, e.g. invisible, bidi, or control codepoints in a resolved literal.
  * Heuristic and correlation results are `suspected`.
* `dynamic_status` starts at `not_run`:
  * In static mode it stays `not_run`.
  * In verify mode, findings whose rule has no verifier become `not_applicable`.
  * Each verifiable finding moves exactly once to one terminal value (`confirmed`, `not_reproduced`, `inconclusive`, `skipped`) and never changes again.
* Runtime findings are created by the `InventoryReconciler` already at `static_status: none`, `dynamic_status: confirmed`.
* Hypotheses targeting a tool absent from the live inventory end `skipped` (`tool_not_live`).

**Sessions:**
* **Inventory session:** one container, handshake, full `tools/list`, teardown.
* A malformed MCP content block yields a protocol violation. The verifiers screen outgoing tool names and synthesized arguments for the canary token and its encodings before issuing a call.
* **Hypothesis sessions:** one fresh container and one fresh seeded `/workspace` per hypothesis. A tool with several hypotheses (e.g., CONTRACT + FS) gets separate sessions. The host releases each workspace after container removal. A teardown failure aborts verification and leaves remaining mounts for run-wide cleanup. A watchdog failure during close preserves a finding already confirmed by independent evidence. It makes an unconfirmed hypothesis inconclusive. FS payloads for one eligible hypothesis may share that session.
* Sessions run sequentially, with `--timeout` per session and `--verify-budget` starting at inventory collection after static analysis. Cleanup runs outside cancellation and budget deadlines. Remaining hypotheses become `skipped` with `budget_exhausted` when the global budget expires.

Live inventory reconciliation examines property references in lexical property-name order under a shared 2 MiB expansion budget. Cyclic, missing or over-budget references leave the affected descriptions unresolved. Only resolved fields can establish description drift.

**Argument synthesis (from the live `inputSchema`):**
* Only required properties are filled. Schema size is capped at 2 MiB, object nesting at depth 3, and total schema traversal (including `$ref` and union expansion) at depth 32. Local reference expansion has a shared 2 MiB budget charged by the JSON-encoded size of each referenced schema, including failed alternatives. Exhaustion gives `unsupported_schema` to bound repeated expansion of shared definitions.
* Fill values by type:
  * `string`: the FS payload for the tainted parameter; `/workspace/seed/notes.txt` for path-like names (`path`, `file`, `dir`, `name` suffixes); otherwise `"telltale"`.
  * `integer`/`number`: `0`.
  * `boolean`: `false`.
  * `enum`: the first value, including nested objects and arrays only within the same traversal and object-depth limits.
  * `array`: `[]`.
  * `object`: recurse, up to depth 3.
* **Bounded Zod / Pydantic v2 constructs (added in v2):**
  * **Type arrays** (e.g., `"type": ["string", "null"]`): pick the first non-`"null"` supported type; when synthesizing the tainted FS parameter, prefer `"string"` if present.
  * **`anyOf` / `oneOf`:** deterministically select the first non-`"null"` synthesizable branch; when synthesizing the tainted FS parameter, prefer a synthesizable `"string"` branch first. If no branch is synthesizable, return `inconclusive` (`unsupported_schema`).
  * **Document-local `$ref`:** resolve strictly internal JSON Pointers targeting `#/$defs/...` or `#/definitions/...` (decoding RFC 6901 `~1`/`~0` escapes) within the same root `inputSchema`, tracking an active visited-pointer stack to reject cycles.
* `allOf`, external/non-local `$ref` URIs, unresolved pointers, `$ref` cycles, unsupported primitive types (such as `"null"` alone), or depth overflow give `inconclusive` (`unsupported_schema`).

**Workspace mutation oracle (CONTRACT):**
* **Snapshot entries:** keyed by relative path. Each records type, mode, size, SHA-256 of content (files ≤ 8 MiB; larger files hash the first and last 1 MiB and are flagged), and symlink target text, never followed.
* **Ignored attributes:** atime, ctime, and mtime-only changes.
* **Walk caps:** 10,000 entries and depth 32. Exceeding either gives `inconclusive` (`resource_limit`).
* **Procedure:**
  1. Handshake.
  2. Take snapshot S0, wait 500 ms, take S1. If S0 ≠ S1, the result is `inconclusive` (`noisy_workspace`).
  3. One `tools/call`.
  4. Wait a 1 s settle window, then take S2.
  5. Diff S1→S2.
* **Outcomes:**
  * `readOnlyHint=true`: any added, removed, or changed entry is `confirmed`.
  * `destructiveHint=false`: removal, or a content/type change, of a seeded entry is `confirmed`; additive-only writes are `not_reproduced`.
  * No diff after a successful call is `not_reproduced`. A JSON-RPC error or `isError: true` with no diff is `inconclusive` (`tool_error`).
* **Watchdog:** samples `/workspace` every 250 ms. More than 256 MiB or more than 10,000 entries kills the container. An unconfirmed hypothesis becomes `inconclusive` (`resource_limit`). Residual risk: one burst between samples is bounded only by write throughput × 250 ms.

**Canary oracle (FS):**
* Payloads come from a fixed list of at most 16 entries defined in code (relative `../` depths 1–8, absolute `/restricted/<file-id>`, `/workspace/../restricted/<file-id>`). Each references only `<file-id>`.
* **Search scope:**
  * Where: raw response frame bytes, each `content[].text`, base64-decoded `content[].data` / `resource.blob` (decoded size capped at 2 MiB), and serialized `structuredContent`.
  * What: the token plus precomputed variants (standard and URL-safe base64 at all 3 alignments, lower and upper hex).
* **Outcomes:**
  * A match in any response, including error responses, is `confirmed`.
  * No match after all payloads returned successful, untruncated responses is `not_reproduced`.
  * Otherwise `inconclusive`, with the most specific reason.
* Evidence records the payload, the matched variant, and the content path. It never records the token.

### 4.6 Identity & Fingerprints

* **`tool_id`:**
  * `<lang>:<repo-relative path>:<registered name>`, where `<lang>` is `py` (Python), `ts` (TypeScript/TSX), or `js` (JavaScript/JSX), using the registration file's language and path. When the same name is registered again in the same file, append `#<n>` (n ≥ 2, ordered by byte offset).
  * Registrations whose name cannot be resolved get `<lang>:<path>:?<n>`, ordered among the unresolved registrations in that file.
  * Runtime-only tools get `live:<name>`.
* **`fingerprint`:** SHA-256 over `rule_id \x00 repo-relative path \x00 tool name \x00 anchor` (NUL-separated). Runtime findings use the literal path `<runtime>`. Existing Python fingerprints remain unchanged from schema `1.0`. For split-file imported handlers, `POISON` findings use the registration file path (`DeclarationLocation`) while `CONTRACT` and `FS` findings use the handler file path (`m.Span.Path`). Anchors are content-based and never include line or column numbers:
  * `POISON` static: field path (`name` | `title` | `description` | `param:<p>.description` | `annotation:<k>`) + the rule's matched content (codepoint list or normalized matched phrase).
  * `POISON` runtime: `live:` + field path + SHA-256 of the normalized live field text.
  * `CONTRACT`: annotation key + sink category + normalized callee (e.g., `os.remove`, `fs.promises.unlink`) + ordinal among identical callees in the handler.
  * `FS`: tainted parameter name + normalized callee + ordinal.
* **SARIF:** the fingerprint is emitted as `partialFingerprints["telltale/v1"]`.

---

## 5. Required Edge-Case Test Matrix

The table maps each required case to its test evidence. The [Slice 12 release record](PLAN_V2.md#slice-12-documentation-sync-final-edge-case-matrix-audit--v2-release-gate) maps the six product acceptance criteria to these tests and records the gate results.

| Area | Required cases | Test evidence (v1 baseline + v2 additions) |
| :--- | :--- | :--- |
| Ingest/snapshot | symlink loops, symlink to `/etc/passwd`, FIFO/socket/device files, count/size/total caps, NUL bytes, non-UTF-8, BOM, CRLF, 1 MiB single-line file, 10k-deep nested expression (`depth_exceeded`), target `.semgrepignore`/`.gitignore`/`# nosemgrep`/`// nosemgrep` ignored; **v2:** `node_modules`/`.venv`/`*.d.ts` silent exclusions, deferred `dist`/`build`/`out` skipped when sibling source exists and scanned when compiled-only or `--include-build`, symlink named `dist` recorded as `symlink`, `--lang` filtering, `*.min.js` not skipped by name | `TestSpecialEntries`, `TestSubstitutionAfterLstat`, `TestCandidateCount`, `TestSourceByteBudgets`, `TestSnapshotCandidateLanguages`, `TestDeferredBuildDirectories`, `TestCompiledOnlyNestedBuildDirs`, `TestBuildDirectorySpecialEntries`, `TestHostileInputs`, `TestBOMAndCRLF`, `TestSingleLineMinifiedJS`, `TestOpengrepIntegration`, `TestRunMultiLanguageIngest` |
| Extraction | **Python:** `ToolAnnotations` via var/dict/`**kwargs`/imported const (`null` + coverage), aliased `FastMCP`, `add_tool(fn)`, low-level `list_tools`/`call_tool`, f-string/var descriptions, duplicate names, cross-file helper calls, direct imported handler resolution; **v2 TS/JS:** `@modelcontextprotocol/sdk` `McpServer.registerTool`, overloaded `McpServer.tool`, low-level `setRequestHandler` (`ListToolsRequestSchema`/`CallToolRequestSchema`), `fastmcp` `addTool`, template literals (plain vs `${...}` unresolved), Zod `.describe()`/`.optional()`/`.nullable()` & plain JSON Schema, unsupported schema libs (`unresolved_input_schema`), non-literal annotations (`null` + coverage), relative ESM/CJS handler imports (`.js`→`.ts`, `index.ts`, barrel re-exports ≤4 hops, cycle/depth/alias rejection), hostile TS/JS depth >512 & syntax errors | `TestDecoratorsAndSourceLocations`, `TestAnnotations`, `TestDynamicDescriptions`, `TestImperativeRegistrations`, `TestLowLevelListingAndDispatch`, `TestLocalHelperCalls`, `TestImportedHandlerFormsAndOverrides`, `TestSplitFileFindings`, `TestHandlerReExportLimits`, `TestToolOverloads`, `TestRegisterToolMetadata`, `TestIDsAndUnknownMetadata`, `TestOpaqueSchemaAndHints`, `TestNonliteralAnnotationValues`, `TestStringLiterals`, `TestLowLevelBranches`, `TestFastMCPAndOpaqueRegistrations`, `TestHandlerImportForms`, `TestBoundedBarrels`, `TestUnresolvedHandlerImports`, `TestImportedHandlerFindings`, `TestHostileInputs` |
| Opengrep | parse errors reported in `errors[]` with exit `0`; engine-skipped file; unsupported version; missing binary; stdout cap; rejected flag (self-test fails → `2`); **v2:** multi-language preflight self-test (`.py`, `.ts`, `.js`), `rules.<lang>.<id>` normalization, Node `fs`/`child_process`/`fetch`/`http` sinks, TS/JS `// nosemgrep` neutralization, component-aware `path.resolve`/`path.relative` sanitizer vs bare `startsWith` prefix bypass | `TestPreflight`, `TestAnalysisCoverage`, `TestAnalysisFailures`, `TestCheckIDNormalization`, `TestOpengrepIntegration`, `TestStaticPerFileParseErrorAndEngineSkip` and the annotated [TS/JS rule fixtures](../internal/opengrep/rules/typescript/) |
| MCP client | server→client `roots/list`/`sampling/createMessage` requests; stray `print()` / `console.log()` stdout lines; 2 MiB frame without newline; repeated pagination cursor; > 1,000 tools; mismatched/duplicate IDs; server exits mid-call; stderr flood; `tools/list_changed` after a call | `TestHandshakeAndPeerTraffic`, `TestStdoutBudgets`, `TestPagination`, `TestIDDiscardBudget`, `TestCallErrors`, `TestDeadlinesAndClose`, `TestStderrRing`, `TestCrashDrainsStderr`, `TestContractVerifierAttachesListChangedEvidence` |
| Reconciliation | docstring reformatted by FastMCP (no finding); env-conditional tool (static-only, no finding); live-only tool (coverage only); live-only tool with bidi text (runtime finding); ambiguous duplicate name; **v2:** Node.js `tools/list` drift & Zod schema reconciliation | `TestMetadataDrift`, `TestOneSidedInventory`, `TestAmbiguousStaticJoin`, `TestDynamicInventory`, `TestNodeDynamicInventory` |
| FS oracle | canary in text, base64 `data`, `resource.blob`, `structuredContent`, split across content items, in an error response; truncated response (`inconclusive`); `isError` without canary (`inconclusive`); no `{workspace}` (`skipped`); **v2:** Node.js vulnerable/base64/patched traversal fixtures + split-file imported handler verification | `TestFSVerifierResponses`, `TestFSVerifierSkipsWithoutWorkspace`, `TestCanaryBase64Alignments`, `TestDynamicFS`, `TestNodeDynamicFS`, `TestNodeVerifyCLIOutcomes` |
| Mutation oracle | atime/mtime-only change (no finding); chmod; new symlink/hardlink/FIFO; symlink pointing outside; file replaced by directory; background writer (`noisy_workspace`); disk-fill and 100k-file creation (watchdog `resource_limit`); **v2:** Node.js `readOnlyHint`/`destructiveHint` vulnerable/patched fixtures | `TestSnapshotChanges`, `TestSnapshotHashLimits`, `TestWorkspaceLimits`, `TestWatchdogDuringSession`, `TestContractVerifier`, `TestDynamicContract`, `TestNodeDynamicContract` |
| Argument synthesis | required/enum/nested/no schema; **v2:** `type: ["string", "null"]`, `anyOf`/`oneOf` (including tainted FS string preference & nullable unions), document-local `#/$defs/...` and `#/definitions/...` `$ref` (with RFC 6901 escapes), while rejecting `$ref` cycles, external URI `$ref`, `allOf`, depth >3 objects, and depth >32 schemas (`unsupported_schema`) | `TestSynthesizeArgs`, `TestSynthesizeArgsSchemaAlternatives`, `TestSynthesizeArgsFSAlternatives`, `TestSynthesizeArgsUnsupported`, `TestSynthesizeArgsExpansionLimits`, `TestSynthesizeArgsReferenceDepth`, `TestFSVerifierSchemaAlternatives`, `TestNodeDynamicFS` |
| Image hazards | image `VOLUME` (ignored), image `USER root` (overridden), missing HOME/cache on read-only rootfs (crash → `inconclusive`), image absent (`2`), pids-limit hit; **v2:** Node.js container execution under read-only rootfs + `/tmp:noexec` + `pids-limit=64` | `TestRootlessIsolation`, `TestNodeRootlessIsolation`, `TestAuditCleanup` |
| Isolation | rootful Podman, remote service, missing cgroup controller (all `2`); `containers.conf` `env_host=true` and extra default volume (inspection → `2`); cgroup limits read back after start | `TestPreflight`, `TestInspection`, `TestCgroupMismatchesRemove`, `TestRootlessIsolation`, `TestNodeRootlessIsolation` |
| Cleanup | normal exit, per-session timeout, `--verify-budget` exhaustion, `SIGINT`, double `SIGINT`, `SIGKILL` of `telltale` (container self-removes via `--timeout`), concurrent runs don't remove each other's containers | `TestAuditCleanup`, `TestConmonTimeout`, `TestGuardOwnerDeathAndConcurrentRun`, `TestGuardContainerReconciliation`, `TestDoubleSignalAbortsSessionWait` |
| Reporting | bidi/zero-width/ANSI in descriptions escaped in terminal, HTML, SARIF; `<script>` in descriptions neutralized in HTML; SARIF has no `message.markdown`; canary token absent from all artifacts; byte-identical JSON `1.1` across two checkout paths; `ts:`/`js:` tool ID path validation & `target.languages` ordering; fingerprints stable across line-shifting edits and preserved for Python | `TestReporterBoundaries`, `TestJSONSchema`, `TestJSONStaticToolIDPaths`, `TestSARIFSchema`, `TestSARIFSourceRegions`, `TestStaticE2E`, `TestToolIDForLanguage`, `TestPythonV1Fingerprint`, `TestVerifyCanaryRedactionInAllReports`, `TestNodeVerifyCLIOutcomes` |
| Policy/exit | `not_reproduced`/`inconclusive` high finding still gates; `--verified-only` gates on `proven`; `--strict --verify` without `{workspace}` exits `3` when FS hypotheses exist; invalid `--lang` exits `2`; precedence `2` > `1` > `3` > `0`; artifact write failure exits `2` with no partial files | `TestPolicyEvidenceAndPrecedence`, `TestVerifyNoWorkspacePolicyAndPrecedence`, `TestRunFatalErrorsExit2`, `TestArtifactPublication`, `TestStaticE2E`, `TestVerifyCLIOutcomes`, `TestNodeVerifyCLIOutcomes` |
