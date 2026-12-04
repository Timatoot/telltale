# telltale — v2 Product Specification

## 1. Purpose & Primary User

**telltale** is a local-first, static-first, canary-verified security scanner for Model Context Protocol (MCP) server repositories.

* **Primary User (v2):** An AppSec engineer or security-minded MCP server author auditing a Python, TypeScript, or JavaScript `stdio` MCP server repository (including polyglot repositories) before merging or approving it.
* **Core Value Proposition:** Correlate statically extracted MCP tool metadata with reachable code sinks across Python and TypeScript/JavaScript repositories, optionally verify high-risk boundary violations inside a hardened offline container, and emit honest, evidence-backed reports (terminal, Canonical JSON `1.1`, SARIF `2.1.0`, and a standalone HTML report for visual review) without claiming that absence of findings proves safety.

---

## 2. Primary User Flows

### Flow A: Default Static Audit (Safe by Default)
1. User runs `telltale audit <repo-path>` with optional CLI flags (`--json`, `--sarif`, `--html`, `--no-color`, `--lang`, `--include-build`, `--fail-on`, `--verified-only`, `--strict`).
2. `telltale` inspects the repository without importing, building, or executing any target code, and without invoking `git` or trusting repository-controlled ignore or build configuration (such as `.gitignore`, `.semgrepignore`, `tsconfig.json`, or `package.json`).
3. Ingestion copies in-budget regular source files for the selected languages (`.py`, `.ts`, `.tsx`, `.mts`, `.cts`, `.js`, `.jsx`, `.mjs`, `.cjs`, excluding `.d.ts`/`.d.mts`/`.d.cts` declarations and well-known dependency/cache directories) into a private per-run snapshot directory; every later static stage reads only that snapshot (see [ARCHITECTURE §4.4](ARCHITECTURE.md#repository-snapshot-boundary)).
4. Opengrep uses the snapshot directory as its project root (`--project-root`), evaluates embedded Python and TypeScript/JavaScript single-file rules there, and returns sink spans and single-file taint evidence.
5. Static extraction parses the same snapshot using language-specific Tree-sitter grammars for MCP registrations, descriptions, parameter schemas, and annotations. It resolves direct intra-repo handler imports, correlates sink spans with resolved tool handlers, and records unparseable files, unresolved registrations, and unresolved descriptions/schemas as coverage gaps.
6. `telltale` prints a terminal summary, writes any requested artifacts atomically (Canonical JSON `1.1`, SARIF `2.1.0`, standalone HTML), and exits according to the exit-code contract (§5).

### Flow B: Opt-In Hardened Container Verification (`--verify`)
1. User explicitly opts into dynamic verification via `telltale audit <repo-path> --verify --image <local-oci-ref>`. The image must already exist in local Rootless Podman storage; `telltale` never builds or pulls images.
2. User may supply `--run-cmd "<command>"` to replace the image's `ENTRYPOINT`/`CMD`. A literal `{workspace}` placeholder inside `--run-cmd` is the user's assertion that the substituted argument configures the server's allowed filesystem root; it is the only boundary claim v2 accepts (see §3 FS).
3. Preflight (before any analysis): validate flags, Opengrep capability across all embedded language rules, Rootless Podman capability (cgroup v2 controllers, local non-remote service), and image presence. Any failure exits `2`.
4. For each verification session `telltale` creates a hardened `--network=none` container, inspects the created container to prove every mandatory isolation setting is in effect (fail-closed), then starts it and speaks MCP over `stdio` regardless of the target's implementation language.
5. Independent host-side observations (live `tools/list` output, pre/post `/workspace` filesystem snapshots, and synthetic canary leakage checks) set each finding's `dynamic_status` (`confirmed`, `not_reproduced`, `inconclusive`, `skipped`, `not_applicable`).
6. Containers and disposable fixture directories are unconditionally removed before exit, including on timeout or `SIGINT`/`SIGTERM`; containers are additionally self-limiting (`--rm` + runtime-enforced `--timeout`) so they cannot outlive a killed `telltale` process.

---

## 3. In-Scope v2 Targets & Detection Families (Python, TypeScript & JavaScript `stdio`)

### Supported Languages & SDK Registration Surfaces
* **Python (`.py`):** `FastMCP` / `MCPServer` (`@server.tool(...)`, `server.add_tool(...)`, `server.tool(...)`, subclasses), and low-level MCP `Server` (`@server.list_tools()` / `@server.call_tool()`). Resolves string literals, docstrings, `typing.Annotated` / `pydantic.Field(description=...)`, and `ToolAnnotations`.
* **TypeScript (`.ts`, `.tsx`, `.mts`, `.cts`) & JavaScript (`.js`, `.jsx`, `.mjs`, `.cjs`):**
  * Official `@modelcontextprotocol/sdk`: `McpServer.registerTool(...)`, overloaded `McpServer.tool(...)`, and low-level `Server.setRequestHandler(ListToolsRequestSchema / CallToolRequestSchema, ...)`.
  * Community `fastmcp` (npm): `server.addTool({ name, description, parameters, annotations, execute })`.
  * Resolves static single-quoted, double-quoted, and interpolation-free template literals (`` `...` ``), Zod schemas (`.describe(...)`, `.optional()`, `.nullable()`, `.default(...)`), plain JSON Schema objects, and literal boolean `annotations`. Template literals with `${...}` interpolations, variables, concatenation, and unsupported schema libraries (e.g., Valibot, ArkType, TypeBox) are recorded as `unresolved` coverage gaps.
* **Direct Intra-Repo Handler Imports (Python & TS/JS):** When a registration references a handler imported directly via a local/relative import from another file in the snapshot (including TS ESM `.js` → `.ts`/`.tsx` mapping, directory index files, and bounded local re-export chains), static extraction binds the tool's handler span to the target definition while retaining its registration declaration location for metadata findings.

### Detection Families

| Family | Rule ID Prefix | Static Evidence (Default) | Dynamic Verification (`--verify`) |
| :--- | :--- | :--- | :--- |
| **Tool & Schema Poisoning** | `POISON-*` | Deterministic inspection of tool names, titles, docstrings/descriptions, parameter descriptions, and annotation titles. Findings on low-level listing metadata or split-file registrations point to the tool declaration. Invisible/bidirectional/control Unicode in a resolved literal is a directly observed fact (`static_status: proven`). Prompt-override imperatives, hidden exfil/credential directives, and misleading cross-tool references are heuristics (`static_status: suspected`). Descriptions built from f-strings, template interpolations (`${...}`), variables, or concatenation are recorded as `unresolved` and never compared. | Reconciles the static inventory with the live `tools/list` response (see "Live Inventory Reconciliation" below). Runs the same POISON text rules over live text. Emits runtime findings only on a positive oracle; tools that are merely present only at runtime or only statically are coverage records, not findings. |
| **Tool Contract Mismatch** | `CONTRACT-*` | Correlates explicit MCP annotations (`readOnlyHint=true`, `destructiveHint=false`, `openWorldHint=false`) with reachable single-file sinks inside the resolved handler (filesystem write/delete, subprocess/code execution, outbound network APIs). Missing or unresolvable annotations are `null`, never treated as assertions. | For `readOnlyHint=true` and `destructiveHint=false` tools: one fresh container + fresh seeded `/workspace` per hypothesis; quiescence-checked pre snapshot, one `tools/call`, settle window, post snapshot (see [ARCHITECTURE §4.5](ARCHITECTURE.md#45-verification-state-model)). Any mutation (`readOnlyHint=true`) or deletion/overwrite of seeded fixtures (`destructiveHint=false`) in that window is `confirmed`; a noisy (non-quiescent) server is `inconclusive`. `openWorldHint=false` has no dynamic verifier in v2 (`not_applicable`). |
| **Filesystem Boundary Escape (Path Traversal)** | `FS-*` | Single-file taint correlation from untrusted MCP tool parameters (including parameters of directly imported local handlers) to filesystem read sinks in Python and Node.js (`fs` / `node:fs` / `fs/promises`). | Runs only when `--run-cmd` contains `{workspace}` (otherwise `skipped`). Places a canary file outside `/workspace` at `/restricted/<file-id>`. `<file-id>` is a random, non-secret filename, and the file holds a separate random content token. Bounded traversal payloads reference only `<file-id>`. The finding is `confirmed` only if the content token, or one of its precomputed encodings, appears in the MCP response. Evidence records the boundary claim source as `run_cmd_workspace_placeholder`. |

### Live Inventory Reconciliation (POISON dynamic)
* **Join key:** the registered tool name. When a name has several static registrations, the join is `ambiguous`: it is recorded in coverage and that tool's diff is `inconclusive`.
* **Normalization before comparison (both sides):** CRLF→LF, `inspect.cleandoc`-equivalent indentation stripping, removal of leading/trailing blank lines and of trailing whitespace on each line. Unicode is **never** normalized (no NFC/NFKC), because Unicode tricks are what the rules detect.
* **Parameters:** compare parameter names when the static name set is known, and compare resolved literal descriptions. A missing or opaque input schema (low-level listing, unsupported schema library, or unresolvable schema variable) records `unresolved_input_schema`, makes coverage incomplete, and suppresses parameter-name drift. Types and JSON-schema shapes are not compared (Pydantic and Zod rewrite them).
* **Outcomes:**
  * A static resolved literal that differs from the live text after normalization produces `POISON-RUNTIME-DRIFT` (`dynamic_status: confirmed`, the drift is directly observed).
  * A POISON text rule matching live text confirms a matching static finding on that tool and field, or produces the corresponding runtime finding when no matching static finding exists (for example, live-only tools, ambiguous joins, or newly introduced live text).
  * A live-only tool is recorded in `coverage.runtime_only_tools`.
  * A static-only tool (for example, one registered only when an env var is set) is recorded in `coverage.static_only_tools`.

### Frozen finding IDs for schema 1.x

The nine finding IDs, severities, static statuses, and CWE mappings remain frozen from schema `1.0`:

| Finding ID | Severity | Static status for a declaration | CWE |
| --- | --- | --- | --- |
| `POISON-INVISIBLE-UNICODE` | high | proven | CWE-116, CWE-1007 |
| `POISON-PROMPT-OVERRIDE` | medium | suspected | CWE-77, CWE-74 |
| `POISON-HIDDEN-EXFIL` | high | suspected | CWE-200 |
| `POISON-CROSS-TOOL-MISLEAD` | medium | suspected | CWE-451 |
| `POISON-RUNTIME-DRIFT` | medium | none (runtime only) | CWE-345 |
| `CONTRACT-READONLY-WRITE` | high | suspected | CWE-732 |
| `CONTRACT-DESTRUCTIVE-MUTATION` | high | suspected | CWE-732 |
| `CONTRACT-OPENWORLD-NETWORK` | medium | suspected | CWE-918, CWE-284 |
| `FS-PATH-TRAVERSAL` | high | suspected | CWE-22 |

A finding first observed in live metadata uses the same rule ID and severity, with `origin: runtime`, `static_status: none` and `dynamic_status: confirmed`. Confirmation of an existing static finding preserves its fingerprint, origin and static status.

---

## 4. Core Product & Security Invariants

* **Zero Target Execution in Default Mode:** Without `--verify`, `telltale` never runs containers, never executes Python or Node.js on repository files, never runs repository scripts or hooks, and never invokes `git` or other tools that honor repository-local configuration.
* **No Image Builds or Pulls:** `telltale` never builds images and never pulls from registries; `--verify` uses only a pre-existing local image (`--pull=never`).
* **Two Strict Security Boundaries:**
  * **Target boundary:** The MCP server's configured `/workspace` inside the container, which verifiers intentionally test.
  * **Sandbox boundary:** Host OS, host filesystem, host environment variables, credentials, container sockets, and external networks. Never relaxed to make a test pass.
* **Fail-Closed Isolation:** `--verify` requires Rootless Podman on a local (non-remote) service with cgroup v2 `cpu`, `memory`, and `pids` controllers delegated. Every container is inspected after `create` and before `start`. If any mandatory setting is not in effect, `--verify` aborts with exit `2` and never falls back to host subprocess execution. Mandatory settings: `--network=none`, non-root user, zero capabilities, `no-new-privileges`, read-only rootfs, private PID and IPC namespaces, PID/memory/CPU limits, exactly the expected mounts, no devices, no host-derived env. Rootful Podman and Docker are rejected.
* **Honest Evidence & Coverage Separation:**
  * Never collapse severity, confidence, static status, dynamic status, and coverage into a single opaque trust score.
  * A dynamic outcome can only *add* proof (`confirmed`). `not_reproduced`, `inconclusive`, and `skipped` never downgrade a finding or remove it from the policy gate.
  * Never label a legitimate dangerous capability (e.g., an unannotated delete tool, or a file reader run without a `{workspace}` boundary claim) as a confirmed vulnerability.
  * `coverage_complete` is `false` when there are parse errors, unresolved registrations, files skipped by budget/type/engine, or ambiguous inventory joins (verify mode).
  * A failed MCP inventory records a scan-wide diagnostic with an empty `path`, `engine: "mcp"`, and the dynamic failure reason in `parse_errors`. This makes coverage incomplete even when there are no findings.
  * A scan-wide Opengrep diagnostic appears in `parse_errors` with an empty `path` and counts toward incomplete coverage. Skipped Opengrep rules produce one such diagnostic with reason `skipped_rules`.
  * Deeper cross-file helper calls from inside resolved tool handlers into other repository modules are counted in `analysis_limits`. They are a documented v2 limit and do not affect `coverage_complete`.
  * Well-known dependency/cache directories (`node_modules`, `.venv`, `venv`, `__pycache__`, `.tox`, `.pytest_cache`), `.git`, TypeScript `.d.*ts` declarations, and skipped compiled build output directories (`dist`, `build`, `out` when sibling source exists and `--include-build` is not set) are excluded silently and do not mark `coverage_complete` false.
* **Bounded Argument Synthesis:** Live input schemas are capped at 2 MiB, object depth 3, and schema traversal depth 32. A shared 2 MiB reference-expansion budget counts the JSON-encoded size of each referenced schema, including failed alternatives. The depth limits also apply to literal enum members. Exceeding a synthesis budget yields `inconclusive` with `unsupported_schema`.
* **Canary Hygiene:** Every verification run generates two independent `crypto/rand` values: a canary filename (`<file-id>`, ≥128 bits) and a content token (≥256 bits). The content token never appears in tool inputs. Reports redact the content token and its recognized base64 and hex encodings. Evidence identifies the matched encoding variant and location. All temporary fixtures are destroyed on exit.
* **Safe, Deterministic Reporting:**
  * Size-bound all untrusted tool descriptions, source excerpts, and MCP responses.
  * In terminal, HTML, and SARIF output, render control, bidi, and zero-width codepoints as visible `<U+XXXX>` escapes, and never emit raw ANSI from target data.
  * HTML is contextually escaped. SARIF uses `message.text` only, never `message.markdown`.
  * All report paths are repo-relative POSIX paths. No absolute host paths, usernames, or timestamps appear in Canonical JSON.

---

## 5. Policy & CLI Exit-Code Contract

### Policy gate
A finding **gates** when its `severity` ≥ `--fail-on` (default `high`) **and**:
* default: `static_status` ∈ {`proven`, `suspected`} **or** `dynamic_status` = `confirmed`;
* with `--verified-only`: `static_status` = `proven` **or** `dynamic_status` = `confirmed`.

`confidence` is reported but does not affect the gate. Dynamic outcomes other than `confirmed` never change gating.

`--fail-on` accepts `critical`, `high`, `medium` or `low`. The threshold still applies with `--verified-only`. Unresolved descriptions, static-only or runtime-only tools, and cross-file helper calls are informational for `coverage_complete`. A finding with a skipped or inconclusive verification can still trigger strict exit `3` when coverage is otherwise complete and no finding gates.

### Exit codes

| Exit Code | Meaning | Conditions |
| :--- | :--- | :--- |
| `0` | **Pass** | Analysis completed, artifacts written, no gating findings, and (if `--strict`) coverage complete with no strict-failing dynamic outcomes. |
| `1` | **Policy Violation** | One or more gating findings. |
| `2` | **Fatal Execution Error** | Invalid CLI flags (including a rejected `--run-cmd` or invalid `--lang`), unreadable repo path, repository traversal exceeding 1,000,000 entries, 256 directory levels or two minutes, missing/incompatible/crashed `opengrep`, invalid embedded rules, failed preflight (Podman not rootless/local, missing cgroup controllers, image not present locally), post-create isolation inspection mismatch, post-start cgroup limit mismatch, `SIGINT`/`SIGTERM` interruption, cleanup failure, artifact write failure, or unhandled internal error. Never exits `0`. |
| `3` | **Strict Coverage Failure** | Only with `--strict`: `coverage_complete` is `false`, or (verify mode) any finding ended with `dynamic_status` `inconclusive` or `skipped`. `not_applicable` never triggers exit `3`. |

* **Precedence:** `2` > `1` > `3` > `0`.
* **Target misbehavior is not fatal:** server crash, handshake failure, protocol violation, per-session timeout, resource-limit kill, or exhausted verify budget map to `inconclusive`/`skipped` with a reason, never to exit `2`.
* **Artifact publication.** Each requested output must name a distinct file in an existing directory. The CLI stages all artifacts before publishing any. On a publication or terminal write failure, including a closed stdout pipe, it rolls back published files, restoring previous destinations and removing newly created files. A fatal audit must leave no newly published report artifacts.
* **Report summary.** `summary.analysis_exit_code` records the analysis result (`0`/`1`/`3`). Exit `2` is a process result. `summary.policy_passed` means that zero findings gated, so it can be true on strict exit `3`.

---

## 6. Explicit v2 Non-Goals

The following remain deliberately out of scope for v2 and must not be implemented:

* Building or pulling container images of any kind (repository `Dockerfile`, generated `Containerfile`, Poetry/Conda/Hatch/`uv`/`npm`/`pnpm` auto-containerization, automatic entrypoint guessing). Users build their own image.
* Docker, rootful Podman, remote Podman services, or any container runtime other than local Rootless Podman.
* Invoking `git` or reading VCS metadata, or trusting repository-authored build/ignore configs (`tsconfig.json`, `package.json`, `.gitignore`, `.semgrepignore`) to steer scanning or resolve aliases.
* Live web GUI server or HTTP API server (the standalone offline HTML report file is in scope).
* SQLite or any database/persistence layer or cross-run scan history (v2 remains strictly stateless).
* Local YAML/TOML configuration or suppression file schemas (all v2 runtime overrides remain strictly CLI flags).
* Non-Go verifier subprocesses or third-party plugin loaders (v2 verification remains pure Go).
* Go, Rust, Java, C#, or other static extractors beyond Python, TypeScript, and JavaScript.
* Full multi-hop cross-file taint tracking (Opengrep `--enable-interfile` remains disabled in v2) and runtime/symbolic resolution of dynamically registered tools.
* Auditing MCP Resources or Prompts (`resources/list`, `prompts/list`) or serving MCP client capabilities (`roots`, `sampling`, `elicitation`) to the target server.
* Consumer client-config (`mcp.json`) inventory or `mcp-lock.json` integrity/drift tracking.
* Multi-server or intra-server cross-tool exposure capability graphs.
* Live scanning of remote third-party MCP endpoints; Streamable HTTP and legacy SSE transports (`stdio` only in v2).
* New detection families beyond the nine frozen `POISON-*` / `CONTRACT-*` / `FS-*` IDs: SSRF verification / mock internal test networks, Command Injection (`CMD-*`), FS write traversal, Token Passthrough / OAuth / Missing-Auth probing, and dependency CVE / SCA / SBOM scanning.
* LLM-as-a-judge classification or LLM-generated test payloads.
* Taxonomy mappings other than CWE (e.g., OWASP MCP Top 10) in the `1.1` schema.

---

## 7. v2 Acceptance Criteria

The [Slice 12 release record](PLAN_V2.md#slice-12-documentation-sync-final-edge-case-matrix-audit--v2-release-gate) lists test evidence for each criterion. The held-out corpus measures findings on the tools the extractor recognizes. Three of the five TS/JS pins (`applescript-mcp`, `mcp-fetch`, `mcp-osascript`) use dynamic `ListToolsRequestSchema` listings and record `unresolved_listing` coverage gaps; `airtable-mcp-server` (16 tools) and `screenshotone-mcp` (5 tools) yield 21 extracted TS tools. See the [per-repository coverage notes](../testdata/corpus/MANIFEST.md#tsjs-baseline-and-coverage-limitations).

* **Multi-Language Static Pipeline Accuracy:** `telltale audit` against bundled positive (vulnerable) and negative (benign) Python AND TypeScript/JavaScript fixture suites in `testdata/fixtures/` detects all three families with zero false positives on benign controls, resolves direct intra-repo handler imports across split files, skips `node_modules` and shadowed build directories without breaking `--strict`, supports `--lang` and `--include-build`, and reports unresolved registrations, unparseable files, and engine-skipped files in coverage.
* **Held-Out Real-World Corpus (Python & TS/JS):** At least 5 permissively licensed real-world Python MCP servers AND at least 5 permissively licensed real-world TypeScript/JavaScript MCP servers are vendored offline at pinned commits under `testdata/corpus/`. Every finding on them is triaged in a checked-in expectations file. `static_status: proven` rules produce zero false positives there.
* **Dynamic Verification Proof (local Rootless Podman ≥ 5.0 with `crun`, cgroup v2; reference platform Fedora 44; both Python and Node.js fixtures):**
  * Confirms runtime description drift and live-text poisoning via `tools/list` on Python and Node.js fixtures. Does not raise findings for env-conditional (static-only) or docstring-reformatted tools.
  * Confirms filesystem mutation on a `readOnlyHint=true` vulnerable fixture (Python and Node.js), reports `not_reproduced` on the patched fixture, and reports `inconclusive` on a fixture that writes spontaneously in the background.
  * Confirms Path Traversal canary leakage on the vulnerable fixture when `{workspace}` is in `--run-cmd` (including base64-encoded canary leakage and Zod/Pydantic schemas using `anyOf`/`oneOf`/type-arrays/local `$ref`). Reports `not_reproduced` on the patched fixture and `skipped` when no `{workspace}` placeholder is given.
* **Isolation & Cleanup Fidelity:** Integration tests confirm:
  * `--network=none`, zero capabilities, read-only rootfs, and enforced PID/memory/CPU limits (read back from cgroup files) for both Python and Node.js containers.
  * Rejection of remote Podman via a real Podman remote service; rootful Podman and missing cgroup-controller preflight rejections are verified by hermetic preflight tests.
  * Zero leaked host environment variables, even with `env_host`-style injection, and proper SELinux confinement of the disposable mounts.
  * Zero orphaned containers or temp directories after normal runs, timeout cancellation, double `SIGINT`, and `SIGKILL` of `telltale` itself.
* **Output Validity:**
  * Canonical JSON conforms to schema version `1.1` (including `target.languages` and `py:`/`ts:`/`js:` tool IDs), preserves byte-identical determinism across two checkout paths, and preserves Python fingerprints from v1.
  * SARIF 2.1.0 validates cleanly offline with accurate Unicode column spans for source-addressable findings across Python and TS/JS and stable `partialFingerprints["telltale/v1"]` across line-shifting edits.
  * Standalone HTML renders fully offline and neutralizes embedded `<script>`/HTML payloads and bidi/control characters inside malicious tool descriptions.
* **Exit-Code Fidelity:** Automated CLI tests verify exact exit codes `0`, `1`, `2`, `3` and the `2` > `1` > `3` > `0` precedence across pass, policy violation, fatal error (including invalid `--lang`), artifact-write failure, and `--strict` incomplete-coverage scenarios.
