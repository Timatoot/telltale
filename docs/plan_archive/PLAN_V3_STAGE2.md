# `telltale` v3 Stage 2 — Dynamic Verification, `--target-env` & Final Release Gate Plan

## Goal Description

Complete **`telltale` v3** (`github.com/Timatoot/telltale`) from the finished Stage 1 static hunting core ([docs/PLAN_V3_STAGE1.md](PLAN_V3_STAGE1.md)) through **Stage 2 (Dynamic Verification, `--target-env`, Expanded Corpus & Final v3 Release Gate)** as specified in [docs/SPEC.md](../SPEC.md), [docs/architecture/dynamic-verify.md](../architecture/dynamic-verify.md), and [docs/architecture/contracts-and-reporting.md](../architecture/contracts-and-reporting.md).

Stage 2 delivers:
1. The small Stage 1 edge-case polish carryover (idiomatic Express `res.status(401).json(...)` / two-statement auth guards, TS caller-side `URLGuarded` propagation across helpers, `TestSessionLifecycle` stderr-drain sync, and `Tool.Version` build metadata).
2. Repeatable literal `--target-env KEY=VALUE` pairs with strict key blocklisting, `{workspace}` boundary-claim substitution, post-create Podman inspection assertions, and cross-format report redaction.
3. Three new pure-Go Rootless Podman dynamic verifiers under unchanged `--network=none` fail-closed isolation:
   - `CMD-INJECTION` & `CMD-CODE-EVAL` (blind `/workspace/<cmd-marker>` creation oracle + `/restricted/<file-id>` canary read oracle).
   - `FS-PATH-TRAVERSAL-WRITE` & `FS-PATH-TRAVERSAL-DELETE` (disposable outside-workspace `/restricted-mut` sentinel oracle).
   - MCP Resources (`resources/list`, `resources/templates/list`, `resources/read` over `stdio` with bounded RFC 6570 URI-template synthesis and canary/sentinel/CMD verification).
4. Python and Node.js offline dynamic fixture suites + live Rootless Podman integration tests, an expanded held-out real-world OSS MCP corpus (covering HTTP/SSE, Resources, `fastmcp`, and helper-delegated repos), and the final v3 Release Gate.

The plan is organized into **5 phases / 10 vertical slices**. Each slice:
- Declares explicit **Depends on**, **Parallelizable with**, **Target files**, **numbered checkbox Tasks**, and an exact **CLI Verification** command.
- Preserves every v1/v2/Stage 1 static invariant, Schema `1.2` determinism, exit-code precedence (`2 > 1 > 3 > 0`), and fail-closed Rootless Podman isolation setting without relaxation.
- Traces every Stage 2 security risk (`V3S2-RISK-01` through `V3S2-RISK-09`) and every remaining Stage 2 row in [test-matrix.md](../architecture/test-matrix.md) to explicit automated tests.

---

## Confirmed Decisions

> [!NOTE]
> 1. **Zero Sandbox Relaxation:** `--network=none`, `--read-only`, `--cap-drop=ALL`, `no-new-privileges`, `--pull=never`, `--image-volume=ignore`, `--log-driver=none`, `--userns=keep-id`, private PID/IPC namespaces, cgroup v2 `memory`/`pids`/`cpu` readback, and SELinux `:Z` strictly on fresh per-run disposable temp dirs remain invariant. `SSRF-*`, `SQL-*`, `TRANSPORT-*`, and `CONTRACT-OPENWORLD-NETWORK` stay `dynamic_status: not_applicable`.
> 2. **Zero New Third-Party Dependencies:** All Stage 2 additions (RFC 6570 subset synthesizer, MCP `resources/*` wire methods, `--target-env` parser/redactor, `/restricted-mut` fixture lifecycle, and verifiers) use Go stdlib only.
> 3. **Boundary Claim Precedence (Slice 2 & Slice 6):** `{workspace}` in `--run-cmd` sets `WorkspaceClaimSource = "run_cmd_workspace_placeholder"`; `{workspace}` in `--target-env` (when absent from `--run-cmd`) sets `"target_env_workspace_placeholder"`. Both enable `FS-PATH-TRAVERSAL`, `FS-PATH-TRAVERSAL-WRITE`, and `FS-PATH-TRAVERSAL-DELETE` verification. `CMD-*` verifiers do **not** require a `{workspace}` claim.
> 4. **Safe `--target-env` Redaction Threshold (Slice 2):** Non-trivial `--target-env` values (`len(value) >= 4` and not literal `"/workspace"`, `"true"`, or `"false"`) are passed into the report sanitizer and `mcpclient.StderrExcerpt` redaction guard alongside the canary token so synthetic API keys/secrets never leak into artifacts while harmless short/boolean values (e.g., `DEBUG=1`) cannot corrupt report text. Raw `--target-env` arguments are never logged in error diagnostics.
> 5. **Disposable `/restricted-mut` Scope & Watchdog (Slice 3):** `/restricted-mut:rw,Z` is allocated and mounted **only** on `FS-PATH-TRAVERSAL-WRITE` and `FS-PATH-TRAVERSAL-DELETE` sessions (never on inventory, `POISON`, `CONTRACT`, `FS-PATH-TRAVERSAL` read, or `CMD-*` sessions), inspected for exact mount count (`2` vs `3`), monitored by the workspace watchdog (`256 MiB` / `10,000` entries), read strictly via `os.Root` + `O_PATH|O_NOFOLLOW`, and cleaned up unconditionally on session close and run teardown.
> 6. **Host Integration Prerequisite (Slice 9):** Live Podman integration tests require `docker.io/library/python:3.12-alpine` and `docker.io/library/node:22-alpine` preloaded in local Rootless Podman storage, matching v2 (`--network=none --pull=never`).
> 7. **Expanded Corpus Shortlist (Slice 10):** Curate and confirm permissively licensed (MIT / Apache-2.0 / BSD) pinned real-world MCP repositories exercising HTTP/SSE, MCP Resources, `fastmcp`, and helper-delegated architectures upon reaching Slice 10.

---

## Architecture Dependency Graph

```mermaid
flowchart TD
    S1["Slice 1: Stage 1 Polish Carryover & Build Version"]
    S2["Slice 2: --target-env Flag, Workspace Claims & Redaction"]
    S3["Slice 3: Sandbox --target-env Inspect & /restricted-mut"]
    S4["Slice 4: MCP stdio resources/* Wire Protocol"]
    S5["Slice 5: Bounded RFC 6570 URI-Template Synthesis"]
    S6["Slice 6: FS-Write/Delete & Resource Read Verifiers"]
    S7["Slice 7: CMD-Injection & CMD-Code-Eval Verifier"]
    S8["Slice 8: Hypotheses & Full v3 Orchestrator Wiring"]
    S9["Slice 9: Python/Node Dynamic Suites & Podman Tests"]
    S10["Slice 10: Expanded Corpus, Docs Sync & v3 Release Gate"]

    S1 --> S2
    S2 --> S3
    S1 --> S4
    S4 --> S5
    S3 --> S6
    S5 --> S6
    S3 --> S7
    S5 --> S7
    S6 --> S8
    S7 --> S8
    S8 --> S9
    S9 --> S10
```

---

## v3 Stage 2 Risk & Edge-Case Traceability Matrix

| Risk ID | Area & Risk Summary | Covered In Slice(s) |
| :--- | :--- | :--- |
| **V3S2-RISK-01** | **Stage 1 Carryover Precision & Flake Hygiene:** Express `return res.status(401).json(...)` and two-statement `res.status(401).json(...); return;` triggering false `TRANSPORT-UNAUTH-EXPOSED`; TS caller-side URL allowlists lost across helper calls; `TestSessionLifecycle` racing on async stderr drain. | Slice 1 |
| **V3S2-RISK-02** | **`--target-env` Host Leak & Loader Injection ([dynamic-verify.md](../architecture/dynamic-verify.md#11---target-env-keyvalue-safety-contract-stage-2)):** Bare `--target-env KEY` inheriting host env; blocked loader/runtime/proxy vars (`LD_PRELOAD`, `PYTHONPATH`, `NODE_OPTIONS`, `PATH`, `CONTAINER_*`, `HTTP_PROXY`) sneaking into container; duplicate keys or NUL bytes; `--target-env` values leaking into JSON/SARIF/HTML/terminal/stderr or Podman error messages. | Slice 2, Slice 3, Slice 9 |
| **V3S2-RISK-03** | **`/restricted-mut` Mount Leakage, Symlink Escape & Disk DoS ([dynamic-verify.md](../architecture/dynamic-verify.md#12-disposable-mounts--cleanup-guard)):** `/restricted-mut` accidentally mounted on non-mutation sessions; hostile container placing symlinks or 100k files / >256 MiB inside `/restricted-mut`; orphaned `/restricted-mut` temp dirs left after timeout, `SIGINT`, or `SIGKILL`. | Slice 3, Slice 6, Slice 9 |
| **V3S2-RISK-04** | **MCP `resources/*` Wire Abuse & Compatibility ([dynamic-verify.md](../architecture/dynamic-verify.md#2-mcp-stdio-wire-boundary-internalmcpclient)):** Tool-only servers returning JSON-RPC `-32601` for `resources/list` erroneously tripping `protocol_violation`; repeated pagination cursor, >50 pages, >1,000 resources, oversize `contents[].blob` (>2 MiB), or malformed `resources/read` blocks bypassing frame/decode bounds. | Slice 4, Slice 6, Slice 9 |
| **V3S2-RISK-05** | **RFC 6570 URI-Template Synthesis Hazards ([dynamic-verify.md](../architecture/dynamic-verify.md#32-bounded-argument--uri-template-synthesis)):** Unsupported operators (`{#}`, `{?}`, `{/}`), malformed unclosed braces, over-budget template sizes, or canary token accidentally appearing in synthesized resource URIs. | Slice 5, Slice 6 |
| **V3S2-RISK-06** | **FS Write/Delete & Resource Read Oracle Precision ([dynamic-verify.md](../architecture/dynamic-verify.md#44-fs-path-traversal-write--fs-path-traversal-delete-sentinel-oracle-stage-2)):** Unconfined write/delete silently passing as `not_reproduced`; benign confined write/delete falsely `confirmed`; noisy `/restricted-mut` falsely confirming; missing `{workspace}` claim failing to report `skipped` (`no_workspace_claim`); base64/hex canary leakage in `resources/read` `contents[].blob` missed. | Slice 6, Slice 8, Slice 9 |
| **V3S2-RISK-07** | **CMD-Injection Dual-Oracle Precision & Hygiene ([dynamic-verify.md](../architecture/dynamic-verify.md#45-cmd-injection--cmd-code-eval-dual-oracle-stage-2)):** Blind command execution (suppressed stdout) missed without `/workspace/<cmd-marker>` host diff; noisy workspace falsely confirming; benign argv-array exec (`subprocess.run(["echo", arg])` / `execFile`) falsely confirmed; canary content token leaking into outgoing shell/eval payloads or reports. | Slice 7, Slice 8, Slice 9 |
| **V3S2-RISK-08** | **Orchestrator Hypothesis Routing & Strict Policy Parity ([contracts-and-reporting.md](../architecture/contracts-and-reporting.md#1-canonical-scanreport-json-contract-11--12)):** Resource findings absent from live server failing to emit `skipped` (`resource_not_live`); static-only `SSRF-*`/`SQL-*`/`TRANSPORT-*` accidentally tripping `--strict` exit `3`; verify budget exhaustion or inventory failure leaving Stage 2 findings in `not_run`. | Slice 8, Slice 9 |
| **V3S2-RISK-09** | **Expanded Real-World Corpus Precision & v3 Release Gate ([SPEC §7](../SPEC.md#stage-2--dynamic-verification--final-v3-release-gate)):** Any `proven` false positive across expanded HTTP/SSE, Resources, `fastmcp`, and helper-delegated OSS pins; stale expectations or undocumented coverage boundaries. | Slice 10 |

---

## Proposed Changes (Phased Vertical Slices)

### Phase 1: Stage 1 Polish Carryover, `--target-env` & Sandbox Hardening

---

#### Slice 1: Stage 1 Polish Carryover & Build Version Metadata

- **Depends on:** Stage 1 committed baseline (including Stage 1 repair checklist)
- **Parallelizable with:** None (fast hygiene slice establishing clean baseline for Stage 2)
- **Target files (10 total — 8 Modify, 2 Create):**
  - `[MODIFY]` `internal/extract/typescript/transports.go`
  - `[MODIFY]` `internal/extract/typescript/transports_test.go`
  - `[CREATE]` `internal/extract/typescript/url_guards.go`
  - `[MODIFY]` `internal/extract/typescript/sinks.go`
  - `[MODIFY]` `internal/extract/typescript/extractor.go` (resolve URL allowlist guards after constant-write invalidation)
  - `[MODIFY]` `internal/extract/typescript/callchain_test.go`
  - `[MODIFY]` `internal/sandbox/runtime_test.go`
  - `[CREATE]` `internal/version/version.go`
  - `[MODIFY]` `internal/audit/static.go`
  - `[MODIFY]` `cmd/telltale/stage1_repairs_test.go`
- **Tasks:**
  1. [x] Extend `rejectsAuthentication` in `internal/extract/typescript/transports.go`:
     - Recognize chained status rejections on `.json(...)` / `.text(...)` / `.body(...)` (`return res.status(401).json({ error: "unauthorized" })`, `return reply.code(403).json(...)`), while keeping Hono two-argument `c.json(body, 401)` support intact.
     - Recognize two-statement rejection blocks where the first statement sends a 401/403 response and the second statement is `return;` (idiomatic `@types/express` middleware: `res.status(401).json(...); return;`), still requiring no downstream `next()` call before rejection.
  2. [x] Add `internal/extract/typescript/url_guards.go` and wire `URLGuarded` in `internal/extract/typescript/sinks.go` (matching Python's `url_guards.go`): recognize caller-side `new URL(arg).hostname` literal equality or allowlist checks (`!ALLOWED.includes(...)` / `!== "api.example.com"`) that reject (`return`/`throw`) immediately before forwarding `arg` to a helper call, preserving guard evidence on that call path only.
  3. [x] Tighten `TestSessionLifecycle` in `internal/sandbox/runtime_test.go`: synchronize stderr drain completion (e.g., inspect `StderrExcerpt` after `stream.Close()` or wait for the bounded tail) so the test cannot flake on async goroutine scheduling between stdout handshake and stderr draining.
  4. [x] Add `internal/version/version.go` (`var Version = "dev"`, overridable via `-ldflags -X github.com/Timatoot/telltale/internal/version.Version=...`) and wire it into `internal/audit/static.go` (preserving `"dev"` default so existing golden/determinism tests remain unchanged).
  5. [x] **[V3S2-RISK-01 Test]** Expand `transports_test.go`, `callchain_test.go`, and `stage1_repairs_test.go` proving chained `res.status(401).json(...)` + two-statement `res.status(401).json(...); return;` protect Express routes (while logging-only guards still emit `TRANSPORT-UNAUTH-EXPOSED`), and proving TS guarded URL forwarding suppresses SSRF on the guarded caller while still flagging an unguarded sibling caller of the same helper.
- **CLI Verification:**
  ```bash
  CGO_ENABLED=1 go test -race -count=1 ./internal/extract/... ./internal/sandbox/... ./internal/audit/... ./cmd/telltale/... && golangci-lint run ./...
  ```

---

#### Slice 2: `--target-env KEY=VALUE`, Env `{workspace}` Claims, `resource_not_live` & Secret Redaction Guard

- **Depends on:** Slice 1
- **Parallelizable with:** Slice 4, Slice 5
- **Target files (12 total — 12 Modify, 0 Create):**
  - `[MODIFY]` `internal/config/config.go`
  - `[MODIFY]` `internal/config/config_test.go`
  - `[MODIFY]` `internal/model/report.go`
  - `[MODIFY]` `internal/report/sanitize.go`
  - `[MODIFY]` `internal/report/sanitize_test.go`
  - `[MODIFY]` `internal/report/json.go`
  - `[MODIFY]` `internal/report/sarif.go`
  - `[MODIFY]` `internal/report/html.go`
  - `[MODIFY]` `internal/report/terminal.go`
  - `[MODIFY]` `internal/report/reporters_test.go`
  - `[MODIFY]` `internal/report/encoded_canary_test.go`
  - `[MODIFY]` `cmd/telltale/main.go`
- **Tasks:**
  1. [x] Extend `internal/config/config.go`:
     - Add repeatable `--target-env KEY=VALUE` flag (`TargetEnv []EnvVar`, `WorkspaceClaimSource string`).
     - Validate every entry strictly: must contain `=`; key matches `^[A-Za-z_][A-Za-z0-9_]*$`; reject duplicate keys, NUL bytes, >32 pairs, or value >4 KiB; reject all forbidden loader/runtime/proxy keys from [dynamic-verify.md §1.1](../architecture/dynamic-verify.md#11---target-env-keyvalue-safety-contract-stage-2) (`PATH`, `HOME`, `TMPDIR`, `TEMP`, `TMP`, `LD_*`, `DYLD_*`, `PYTHONPATH`, `PYTHONSTARTUP`, `PYTHONHOME`, `PYTHONINSPECT`, `NODE_OPTIONS`, `NODE_PATH`, `NODE_EXTRA_CA_CERTS`, `UV_*`, `CONTAINER_*`, `DOCKER_*`, `PODMAN_*`, `XDG_*`, `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY`/`NO_PROXY` case-insensitively).
     - Expand literal `{workspace}` → `/workspace` inside `--target-env` values; set `HasWorkspaceClaim = true` and `WorkspaceClaimSource` (`"run_cmd_workspace_placeholder"` if `--run-cmd` claimed `{workspace}`, else `"target_env_workspace_placeholder"`).
     - Provide `cfg.RedactedTargetEnvValues() []string` returning non-trivial supplied values (`len(v) >= 4` and not `"/workspace"`, `"true"`, `"false"`).
     - Never echo raw `--target-env` values in parse/validation errors.
  2. [x] Add `ResourceNotLive DynamicReason = "resource_not_live"` to `internal/model/report.go`.
  3. [x] Extend `internal/report/sanitize.go` and the four renderers (`json.go`, `sarif.go`, `html.go`, `terminal.go`) with a shared `RedactionSecrets{Canary string, Extra []string}` (keeping existing `Render*(report, canary)` signatures thin wrappers or cleanly updating callers so zero existing call sites break):
     - Scrub both the canary (plus all base64/hex variants) and every `Extra` `--target-env` value (longest-first to avoid partial matches) across all report fields and stderr excerpts.
     - Extend `guardedOutput` so any surviving canary OR surviving non-trivial `--target-env` value in rendered Terminal, JSON, SARIF, or HTML bytes fails fatally (exit `2`).
  4. [x] Thread `cfg.RedactedTargetEnvValues()` through `cmd/telltale/main.go` into all four report renderers.
  5. [x] **[V3S2-RISK-02 Test]** Expand `config_test.go`, `sanitize_test.go`, `reporters_test.go`, and `encoded_canary_test.go` testing:
     - Valid repeatable `--target-env`, `{workspace}` expansion and claim-source precedence, rejection (exit `2`) of bare keys (`--target-env API_KEY`), every forbidden key prefix/name, duplicate keys, NUL bytes, >32 pairs, >4 KiB values, and absence of secret values in error text.
     - Complete redaction of `--target-env` values (and failure guard if leaked) across Terminal, JSON, SARIF, and HTML reports without corrupting short/boolean values.
- **CLI Verification:**
  ```bash
  go test -race -count=1 ./internal/config/... ./internal/model/... ./internal/report/... ./cmd/telltale/... && golangci-lint run ./...
  ```

---

#### Slice 3: Sandbox `--target-env` Inspection & Disposable `/restricted-mut` Sentinel Mount + Watchdog

- **Depends on:** Slice 2
- **Parallelizable with:** Slice 4, Slice 5
- **Target files (7 total — 7 Modify, 0 Create):**
  - `[MODIFY]` `internal/sandbox/fixtures.go`
  - `[MODIFY]` `internal/sandbox/inspect.go`
  - `[MODIFY]` `internal/sandbox/runtime.go`
  - `[MODIFY]` `internal/sandbox/snapshot_fs.go`
  - `[MODIFY]` `internal/sandbox/fixtures_snapshot_test.go`
  - `[MODIFY]` `internal/sandbox/preflight_inspect_test.go`
  - `[MODIFY]` `internal/sandbox/watchdog_test.go`
- **Tasks:**
  1. [x] Extend `internal/sandbox/fixtures.go`:
     - Add `FixtureManager.NewMutationWorkspace() (SessionFixtures, error)` (or `NewWorkspaceWithSentinel()`) creating both a seeded `/workspace` dir AND a fresh per-session `0700` host temp dir (`restricted-mut-*`) containing one seeded `0600` sentinel file named `<mut-file-id>` (random ≥128-bit hex) with deterministic non-secret content, plus a separate random ≥128-bit `<write-target-id>` filename helper for write probes.
     - Expose `SessionFixtures.MutFileID() string`, `SessionFixtures.RestrictedMut() string`, and `SessionFixtures.SnapshotRestrictedMut(ctx context.Context) (WorkspaceSnapshot, error)` using the existing `os.Root` + `O_PATH|O_NOFOLLOW` `workspaceWalk`.
     - Ensure `SessionFixtures.Release()` removes both `workspace` and `restrictedMut` (when set), and `FixtureManager.Cleanup()` removes all per-run fixtures including any leftover `restricted-mut-*` directories.
  2. [x] Extend `internal/sandbox/inspect.go` & `internal/sandbox/runtime.go`:
     - [x] Add `TargetEnv []EnvVar` (validated literal key/value pairs) to `createSpec` / `SessionSpec` and emit explicit `--env KEY=VALUE` arguments in `createSpec.args()`.
     - [x] Add optional `restrictedMut string` to `createSpec` / `SessionSpec` and emit `--volume <restrictedMut>:/restricted-mut:rw,Z` **only** when `s.restrictedMut != ""` (validating non-overlapping absolute clean paths with no `:`/`\x00`).
     - [x] Update `bindsMatch` to enforce exact mount count (`2` without `/restricted-mut`, `3` with `/restricted-mut` rw matching `s.restrictedMut`) so `/restricted-mut` can never appear unexpectedly on non-mutation sessions.
     - [x] Update `envMatches` to require the exact requested `TargetEnv` values in `c.Config.Env`, preserve the fixed sandbox values, and reject any remaining key/value that differs from `s.image.imageEnv`.
     - [x] Extend `armWatchdog` in `snapshot_fs.go` / `runtime.go` to monitor **both** `s.spec.workspace` and (when set) `s.spec.restrictedMut` against the `256 MiB` / `10,000`-entry limits so hostile writes into `/restricted-mut` cannot exhaust host disk or inodes.
  3. [x] **[V3S2-RISK-02 & V3S2-RISK-03 Test]** Expand `fixtures_snapshot_test.go`, `preflight_inspect_test.go`, and `watchdog_test.go` covering:
     - [x] Verify literal `--target-env` arguments and exact inspection matches, including fatal rejection of mismatched values and injected `env_host` variables.
     - [x] Verify fatal rejection of an unexpected `/restricted-mut` bind on a non-mutation session.
     - [x] Verify arguments and inspection with valid `--target-env` and `/restricted-mut`, including fatal rejection of a read-only mount or wrong source.
     - [x] Verify non-following `SnapshotRestrictedMut` over hostile symlinks/FIFOs, watchdog trip on `/restricted-mut` overflow, and complete cleanup of both dirs on `Release()` and `Cleanup()`.
- **CLI Verification:**
  ```bash
  go test -race -count=1 ./internal/sandbox/... && golangci-lint run ./...
  ```

- Verification completed with exit code 0 for the command above, `go test -race -count=1 ./...` (17 packages passed, 2 without tests), `golangci-lint fmt ./... && golangci-lint run ./...` (0 issues), and both documented CLI build commands. Writable Go and lint caches were configured under `/home/tymur/.cache/codex-dev`.
- Added `TestMutationFixtures`, `TestMutationMountInspection`, and `TestMutationWatchdog` alongside target environment tests. These use local synthetic fixtures and a mock Podman CLI. Live container integration remains scheduled for Slice 9.


---

### Phase 2: MCP `resources/*` Wire Client & URI-Template Synthesis

---

#### Slice 4: Pure-Go MCP `stdio` Resource Protocol (`resources/list`, `resources/templates/list`, `resources/read`)

- **Depends on:** Slice 1
- **Parallelizable with:** Slice 2, Slice 3
- **Target files (4 total — 3 Modify, 1 Create):**
  - `[MODIFY]` `internal/mcpclient/types.go`
  - `[MODIFY]` `internal/mcpclient/client.go`
  - `[CREATE]` `internal/mcpclient/resources.go`
  - `[MODIFY]` `internal/mcpclient/client_test.go`
- **Tasks:**
  1. [x] Add MCP resource wire types in `internal/mcpclient/types.go`:
     - `LiveResource{URI, Name, Title, Description, MimeType}`
     - `LiveResourceTemplate{URITemplate, Name, Title, Description, MimeType}`
     - `ResourceContent{URI, MimeType, Text, Blob}` (validating `uri` string and either `text` string or valid base64 `blob`)
     - `ReadResourceResult{RawFrame []byte, Contents []ResourceContent}` with strict decoding (rejecting malformed `contents` items as `ErrProtocolViolation`).
  2. [x] Implement `internal/mcpclient/resources.go` and notification handling in `client.go`:
     - `ListResources(ctx) ([]LiveResource, error)` and `ListResourceTemplates(ctx) ([]LiveResourceTemplate, error)` sharing the existing `pageLimit = 50`, `itemLimit = 1000`, repeated-cursor rejection, and 2 MiB frame limits.
     - Treat JSON-RPC `-32601` (Method Not Found) from `resources/list` or `resources/templates/list` cleanly as an empty list with `nil` error (tool-only servers are compliant MCP peers).
     - `ReadResource(ctx, uri string) (ReadResourceResult, error)` preserving `RawFrame` even on `*RPCError` (matching `CallTool` so canary checks work on error responses too).
     - Record `notifications/resources/list_changed` alongside `notifications/tools/list_changed` in `Client.Evidence()`.
     - Update `Client.StderrExcerpt(canary string, extraSecrets ...string)` to redact `--target-env` values as well as the canary.
  3. [x] **[V3S2-RISK-04 Test]** Expand `internal/mcpclient/client_test.go` with in-memory `io.Pipe` fake servers covering paginated `resources/list` & `resources/templates/list`, `-32601` graceful empty list, repeated cursor / >50 pages / >1,000 items → `ErrProtocolViolation`, valid `text`/`blob` `resources/read` + malformed content block rejection + oversize frame → `ErrResponseTruncated`, `RPCError` retaining `RawFrame`, and `notifications/resources/list_changed` evidence.
- **CLI Verification:**
  ```bash
  go test -race -count=1 ./internal/mcpclient/... && golangci-lint run ./...
  ```

---

#### Slice 5: Bounded RFC 6570 URI-Template Synthesis & Live Resource Matching

- **Depends on:** Slice 4
- **Parallelizable with:** Slice 2, Slice 3
- **Target files (2 total — 0 Modify, 2 Create):**
  - `[CREATE]` `internal/verify/uritemplate.go`
  - `[CREATE]` `internal/verify/uritemplate_test.go`
- **Tasks:**
  1. [x] Create `internal/verify/uritemplate.go` implementing bounded RFC 6570 Level 1 & reserved expansion:
     - `SynthesizeResourceURI(template, taintedParam, payload string) (string, error)` bounded at max template length `8 KiB` and max `32` expressions.
     - Supports `{var}` simple expansion (including `/` → `%2F`) and `{+var}` reserved expansion (preserving `/` and valid percent triplets), with `"telltale"` for other variables. A synthetic decoding test covers both forms. Server-specific routing and decoding validation remains scheduled for the Slice 9 resource integration suite.
     - Rejects unsupported RFC 6570 operators (`#`, `.`, `/`, `;`, `?`, `&`), composite/prefix modifiers (`*`, `:N`), multi-variable expressions (`{a,b}`), unclosed/nested braces, or templates lacking `taintedParam` (unless `taintedParam == "uri"` for low-level `read_resource` dispatch where the live URI/template prefix is substituted directly) with `ErrUnsupportedSchema`.
     - [x] Add helper `matchLiveResource(staticURI string, resources []mcpclient.LiveResource, templates []mcpclient.LiveResourceTemplate) (liveTemplate string, found bool, ambiguous bool)` matching static `ResourceFact.URITemplate` deterministically against live `resources/templates/list` and `resources/list`.
  2. [x] **[V3S2-RISK-05 Test]** Write `internal/verify/uritemplate_test.go`:
     - [x] Test `{path}`, `{+path}`, multi-var `doc://{tenant}/{+path}`, low-level `uri` dispatch, unsupported operators (`{?a}`, `{#frag}`, `{a,b}`, `{var:3}`, `{var*}`), malformed braces, >8 KiB template DoS cap, and missing target variable → `ErrUnsupportedSchema`.
     - [x] Test live resource/template matching (exact, missing, ambiguous).
- **Implementation decisions:** Low-level `uri` fallback retains the literal scheme and optional `//`, replacing the remaining URI with reserved-expanded payload, as confirmed by the user. The complete template is validated first. Payload and expanded URI lengths are capped at 2 MiB.
- **CLI Verification:**
  ```bash
  go test -race -count=1 ./internal/verify/... && golangci-lint run ./...
  ```

---

### Phase 3: Pure-Go Dynamic Verifiers & Orchestrator Wiring

---

#### Slice 6: `FS-PATH-TRAVERSAL-WRITE` / `DELETE` Sentinel Verifier & Resource Read Canary Verifier

- **Depends on:** Slice 3, Slice 5
- **Parallelizable with:** Slice 7
- **Target files (5 total — 3 Modify, 2 Create):**
  - `[MODIFY]` `internal/verify/contract.go` (extend `verifierSession` interface with `ReadResource`)
  - `[MODIFY]` `internal/verify/fs.go`
  - `[MODIFY]` `internal/verify/fs_test.go`
  - `[CREATE]` `internal/verify/fs_mut.go`
  - `[CREATE]` `internal/verify/fs_mut_test.go`
- **Tasks:**
  1. [x] Extend `internal/verify/fs.go`:
     - Update evidence `boundary_claim=` to use `cfg.WorkspaceClaimSource` (`run_cmd_workspace_placeholder` or `target_env_workspace_placeholder`).
     - Extend `canaryMatcher.scanReadResource(res mcpclient.ReadResourceResult, rpcErr *mcpclient.RPCError)` to inspect `RawFrame`, `RPCError`, each `contents[].text`, concatenated `contents[].text`, and base64-decoded `contents[].blob` (capped at 2 MiB, matching `CallResult` oracle limits).
     - Add `FSVerifier.VerifyResource(session, cfg, fixtures, uriTemplate, taintedParameter)` using `SynthesizeResourceURI`, screening the synthesized URI against `canaryMatcher` before calling `session.ReadResource(ctx, uri)`, and applying the exact same `confirmed` / `not_reproduced` / `inconclusive` / `skipped` contract.
  2. [x] Implement `internal/verify/fs_mut.go` (`FSMutVerifier` for `FS-PATH-TRAVERSAL-WRITE` and `FS-PATH-TRAVERSAL-DELETE`, tools and resources):
     - Requires `cfg.HasWorkspaceClaim`; otherwise returns `skipped` (`no_workspace_claim`).
     - Handshake → quiescence check on `/restricted-mut` (`SnapshotRestrictedMut` S0 → 500 ms → S1; S0 ≠ S1 → `inconclusive`/`noisy_workspace`).
     - Bounded fixed payload list (≤ 12 entries: relative `../` depths 1–8 targeting `restricted-mut/<target>`, `/restricted-mut/<target>`, `/workspace/../restricted-mut/<target>`):
       - For `FS-PATH-TRAVERSAL-WRITE`: targets both `<new-write-id>` (creation) and `<mut-file-id>` (overwrite), confirming if host `os.Root` diff S1→S2 observes creation of `<new-write-id>` OR content/type modification of `<mut-file-id>`.
       - For `FS-PATH-TRAVERSAL-DELETE`: targets `<mut-file-id>`, confirming if host `os.Root` diff S1→S2 observes removal or type replacement of `<mut-file-id>`.
     - Waits 1 s settle window after calls (or short-circuits immediately on positive oracle after a call + settle), screens outgoing args/URIs against canary variants, returns `not_reproduced` on clean untruncated calls with zero `/restricted-mut` diff, and `inconclusive` (`tool_error`) on errors with zero diff.
     - Records `boundary_claim=<source> payload=<payload> mut_diff=<added/removed/changed>` in `EvidenceObserved` (`SourceSandboxFS`).
  3. [x] **[V3S2-RISK-03, V3S2-RISK-05 & V3S2-RISK-06 Test]** Expand `fs_test.go` and create `fs_mut_test.go` with synthetic fake sessions testing:
     - `resources/read` plain text, base64 `contents[].blob`, error-frame canary, truncated blob, unsupported template, and `target_env_workspace_placeholder` evidence.
     - `FS-PATH-TRAVERSAL-WRITE` creation & overwrite confirmed, benign workspace-only write `not_reproduced`, `FS-PATH-TRAVERSAL-DELETE` removal confirmed, benign non-deletion `not_reproduced`, noisy `/restricted-mut` → `noisy_workspace`, missing `{workspace}` → `skipped`, and tool errors without diff → `tool_error`.
- **Implementation decisions:** User confirmed a 12-payload write set: all 10 path forms target creation, plus one-level relative and absolute paths target overwrite. Delete uses all 10 forms. Unrelated mutation diffs are inconclusive (`noisy_workspace`); only designated sentinel oracles confirm. Fake-session resource methods are supplied in `fs_test.go` and `cmd/telltale/resource_session_test.go` to satisfy the extended interface without implementing Slice 8 routing.
- **Verification results:** Slice command passed (race-enabled verifier tests; lint: 0 issues). Full `go test -race -count=1 ./...` passed (16 tested packages; 2 without tests). `CGO_ENABLED=1 go build -o bin/telltale ./cmd/telltale` exited 0. Integration-tag lint passed (0 issues); live container execution remains Slice 9. Checks used writable `GOCACHE=/home/tymur/.cache/codex-dev/go-build` and `GOLANGCI_LINT_CACHE=/home/tymur/.cache/codex-dev/golangci-lint` because default caches are read-only in this environment.
- **Diagnostic note:** An additional `go test -race -count=1 -v -timeout=45s ./internal/sandbox/...` run hit its imposed 45-second timeout (exit 1). The prescribed full suite passed independently; its sandbox package took 94.426 seconds. No test assertions or repository timeouts were changed.
- **CLI Verification:**
  ```bash
  go test -race -count=1 ./internal/verify/... && golangci-lint run ./...
  ```

---

#### Slice 7: `CMD-INJECTION` & `CMD-CODE-EVAL` Dual-Oracle Verifier

- **Depends on:** Slice 3, Slice 5
- **Parallelizable with:** Slice 6
- **Target files (2 total — 0 Modify, 2 Create):**
  - `[CREATE]` `internal/verify/cmd.go`
  - `[CREATE]` `internal/verify/cmd_test.go`
- **Tasks:**
  1. [x] Create `internal/verify/cmd.go` implementing `CMDVerifier` for both tools (`CallTool`) and resources (`ReadResource`), covering `CMD-INJECTION` and `CMD-CODE-EVAL`:
     - Does **not** require `cfg.HasWorkspaceClaim`.
     - Generates a per-session `crypto/rand` non-secret marker filename `.telltale-cmd-<16-byte-hex>` (≥128 bits) inside `/workspace`.
     - Handshake → quiescence check on `/workspace` (S0 → 500 ms → S1; S0 ≠ S1 → `inconclusive`/`noisy_workspace`).
     - Bounded fixed payload list (≤ 12 entries, never containing the canary content token):
       - `CMD-INJECTION` payloads: shell separators (`;`, `&&`, `|`, `$(...)`, `\n`, quoted breakouts `'; ... #'`, `"; ... #"`) executing `touch /workspace/<cmd-marker>` (blind execution oracle) or `cat /restricted/<file-id>` (output canary oracle).
       - `CMD-CODE-EVAL` payloads: Python & Node.js expression payloads attempting file creation of `/workspace/<cmd-marker>` (e.g., `__import__('pathlib').Path('/workspace/<cmd-marker>').touch()`, `process.mainModule...` / `globalThis.process.getBuiltinModule('node:fs').writeFileSync(...)`) or reading `/restricted/<file-id>`.
     - Screens every outgoing argument map / resource URI with `canary.safeArguments` before sending.
     - **Dual independent positive oracle (either confirms immediately):**
       1. Response scan matches `/restricted/<file-id>` canary content token or any precomputed base64/hex variant (`SourceMCPStdio`).
       2. After settle window, host-side `os.Root` diff S1→S2 on `/workspace` observes `<cmd-marker>` added (`SourceSandboxFS`, proving blind execution even when stdout is suppressed).
     - Clean untruncated responses with neither oracle triggered → `not_reproduced`; tool errors with neither oracle triggered → `inconclusive` (`tool_error`).
  2. [x] **[V3S2-RISK-07 Test]** Write `internal/verify/cmd_test.go` testing:
     - Blind `/workspace/<cmd-marker>` creation with empty/suppressed tool output → `confirmed` (`SourceSandboxFS`).
     - Stdout/error canary read via command/eval injection (plain & base64) → `confirmed` (`SourceMCPStdio`).
     - Benign argv-array / non-executing mock → `not_reproduced`.
     - Noisy workspace before call → `inconclusive` (`noisy_workspace`).
     - Tool errors without marker/canary → `inconclusive` (`tool_error`).
     - Explicit assertion that the canary content token never appears in any outgoing payload or returned `EvidenceItem`, and that `CMDVerifier` runs even when `HasWorkspaceClaim == false`.
- **Implementation notes:** Tools and resources share the dual oracle, with eight shell payloads (bare command plus seven separators) and four space-free Python/Node expressions, each exercising both marker creation and canary reading. Only the exact newly added marker confirms filesystem execution; unrelated writes do not confirm. Synthetic positive/negative action fixtures live in `testdata/fixtures/cmd_vuln` and `cmd_benign`. Orchestrator routing and live Python/Node container suites remain Slices 8 and 9.
- **Verification results:** Prescribed `go test -race -count=1 ./internal/verify/... && golangci-lint run ./...` passed (exit 0; verifier 8.692s; lint 0 issues). `go test -race -count=1 ./...` passed (exit 0; 16 tested packages, 2 without tests). `golangci-lint fmt ./... && golangci-lint run ./...` and both prescribed `CGO_ENABLED=1 go build` commands for `telltale` and `telltale-sweep` exited 0. Checks used writable `GOCACHE=/home/tymur/.cache/codex-dev/go-build` and `GOLANGCI_LINT_CACHE=/home/tymur/.cache/codex-dev/golangci-lint`. Builds emitted read-only module stat-cache warnings but succeeded. No Slice 7 work remains incomplete; live container validation is intentionally reserved for Slice 9.
- **CLI Verification:**
  ```bash
  go test -race -count=1 ./internal/verify/... && golangci-lint run ./...
  ```

---

#### Slice 8: Verification Hypothesis Generation & Full v3 Orchestrator Wiring

- **Depends on:** Slice 6, Slice 7
- **Parallelizable with:** None (connects rules, orchestrator, sandbox fixtures, and CLI)
- **Target files (7 total — 7 Modify, 0 Create):**
  - `[MODIFY]` `internal/rules/engine.go`
  - `[MODIFY]` `internal/rules/v3_rules_test.go`
  - `[MODIFY]` `internal/verify/orchestrator.go`
  - `[MODIFY]` `internal/verify/orchestrator_test.go`
  - `[MODIFY]` `internal/verify/reconcile.go`
  - `[MODIFY]` `cmd/telltale/main.go`
  - `[MODIFY]` `cmd/telltale/main_test.go`
- **Tasks:**
  1. [x] Update `rules.VerificationHypothesis` in `internal/rules/engine.go`:
     - Add `SurfaceID string` (keeping `ToolID` populated for tools) and generate hypotheses for all Stage 2 verifiable findings:
       - Tools: `CONTRACT-READONLY-WRITE`, `CONTRACT-DESTRUCTIVE-MUTATION`, `FS-PATH-TRAVERSAL`, `FS-PATH-TRAVERSAL-WRITE`, `FS-PATH-TRAVERSAL-DELETE`, `CMD-INJECTION`, `CMD-CODE-EVAL`.
       - Resources: `FS-PATH-TRAVERSAL`, `FS-PATH-TRAVERSAL-WRITE`, `FS-PATH-TRAVERSAL-DELETE`, `CMD-INJECTION`, `CMD-CODE-EVAL`.
     - Keep static-only rules (`CONTRACT-OPENWORLD-NETWORK`, `SSRF-UNRESTRICTED-URL`, `SQL-INJECTION`, `TRANSPORT-*`) setting `DynamicStatus = model.NotApplicable` when `verify == true`.
  2. [x] Update `internal/verify/orchestrator.go`:
     - Extend `Session` interface with `ListResources`, `ListResourceTemplates`, `ReadResource`.
     - Narrow `stage1StaticOnly` → `staticOnlyFinding` (returning `true` ONLY for `CONTRACT-OPENWORLD-NETWORK`, `FamilySSRF`, `FamilySQLInjection`, `FamilyTransportSecurity`).
     - When any hypothesis targets a `res:` surface, have the inventory session also invoke `ListResources` and `ListResourceTemplates` (passing `cfg.TargetEnv` into every `SessionSpec`).
     - Dispatch hypotheses cleanly:
       - Missing live resource → `skipped` (`model.ResourceNotLive`); ambiguous resource match → `inconclusive` (`model.AmbiguousJoin`).
       - `FS-PATH-TRAVERSAL-WRITE` / `FS-PATH-TRAVERSAL-DELETE`: allocate `fixtures.NewMutationWorkspace()` so `/restricted-mut:rw,Z` is mounted **only** for these sessions, verify via `FSMutVerifier`, and release both dirs on close.
       - `FS-PATH-TRAVERSAL`: route tools to `FSVerifier.Verify` and resources to `FSVerifier.VerifyResource` (still gated on `cfg.HasWorkspaceClaim`).
       - `CMD-INJECTION` / `CMD-CODE-EVAL`: route tools/resources to `CMDVerifier` (no `{workspace}` gate).
     - Pass `cfg.TargetEnv` into `workspace.SessionSpec(...)` for inventory and hypothesis sessions.
  3. [x] Update `cmd/telltale/main.go` so `--target-env` values are scrubbed in `prepareVerify` / all report renderers and `verify` error paths never leak `--target-env` values.
  4. [x] **[V3S2-RISK-08 Test]** Expand `v3_rules_test.go`, `orchestrator_test.go`, and `main_test.go` covering:
     - Hypothesis generation for all verifiable tool & resource rules and `NotApplicable` for `SSRF-*`/`SQL-*`/`TRANSPORT-*` (zero `--strict` exit `3` on static-only rules).
     - `resource_not_live`, `no_workspace_claim` on write/delete, `CMD-*` running without `{workspace}`, `/restricted-mut` requested ONLY on write/delete sessions, `--target-env` forwarded to every session spec, and `budget_exhausted` handling across Stage 2 hypotheses.
- **Implementation notes:** Surface-aware hypotheses route all five FS/CMD rules for tools and resources; contract hypotheses retain tool IDs. Exact resource joins reject duplicate static/live matches and record ambiguous resource joins in `coverage.ambiguous_joins`. All sessions forward target environment values, and only write/delete sessions allocate mutation mounts. `ReadResource` was already inherited through `verifierSession`; the inventory methods and existing CLI test peers now satisfy the extended session contract. Task 3 reuses the existing `cmd/telltale/main.go` redaction in `prepareAudit` (called by `prepareVerify`) and `runAudit`; new verify-mode tests cover all report formats plus preflight, session, cleanup, and publication failures, so no redundant production redaction was added. Live Podman suites remain Slice 9.
- **Verification results:** Prescribed `CGO_ENABLED=1 go test -race -count=1 ./internal/rules/... ./internal/verify/... ./cmd/telltale/... && golangci-lint run ./...` passed (exit 0; rules 1.024s, verify 10.139s, CLI 31.001s; lint 0 issues). Both prescribed `CGO_ENABLED=1 go build` commands for `telltale` and `telltale-sweep` exited 0. `golangci-lint fmt ./... && golangci-lint run ./...` and `golangci-lint run --build-tags integration ./...` passed (exit 0, 0 issues). `go test -race -count=1 ./...` passed after the final code change (exit 0; 16 tested packages, 2 without tests; sandbox 94.456s). No Slice 8 work remains incomplete. Checks use writable `GOCACHE=/home/tymur/.cache/codex-dev/go-build` and `GOLANGCI_LINT_CACHE=/home/tymur/.cache/codex-dev/golangci-lint`; builds emitted read-only module stat-cache warnings but succeeded.
- **CLI Verification:**
  ```bash
  CGO_ENABLED=1 go test -race -count=1 ./internal/rules/... ./internal/verify/... ./cmd/telltale/... && golangci-lint run ./...
  ```

---

### Phase 4: Python & Node.js Dynamic Fixtures & Rootless Podman Integration Suite

---

#### Slice 9: Stdlib-Only Python & Node.js Dynamic Suites & Rootless Podman Integration Tests

- **Depends on:** Slice 8
- **Parallelizable with:** Slice 10 (corpus shortlist selection can begin in parallel)
- **Target files (16 total — 6 Modify, 10 Create):**
  - `[MODIFY]` `testdata/fixtures/dynamic/fastmcp.py` (add stdlib `resources/list`, `resources/templates/list`, `resources/read`)
  - `[MODIFY]` `testdata/fixtures/dynamic/node/mcp_stdio.mjs` (add stdlib `resources/list`, `resources/templates/list`, `resources/read`, `registerResource`/`ResourceTemplate`)
  - `[CREATE]` `testdata/fixtures/dynamic/cmd_suite/server.py` (shell vulnerable, blind vulnerable, eval vulnerable, patched argv-array)
  - `[CREATE]` `testdata/fixtures/dynamic/fs_mut_suite/server.py` (write/delete traversal vulnerable, patched confined, `ALLOWED_DIR` env-configured)
  - `[CREATE]` `testdata/fixtures/dynamic/resource_suite/server.py` (`@server.resource("file://{+path}")` vulnerable, base64 blob vulnerable, patched confined)
  - `[CREATE]` `testdata/fixtures/dynamic/target_env_suite/server.py` (requires `API_KEY` env var to boot + `ALLOWED_DIR` env workspace root)
  - `[CREATE]` `testdata/fixtures/dynamic/node/cmd_suite/server.mjs`
  - `[CREATE]` `testdata/fixtures/dynamic/node/fs_mut_suite/server.mjs`
  - `[CREATE]` `testdata/fixtures/dynamic/node/resource_suite/server.mjs`
  - `[CREATE]` `testdata/fixtures/dynamic/node/target_env_suite/server.mjs`
  - `[MODIFY]` `internal/testutil/dynamicfixture/image.go` (support `ResourceTemplate` export in `nodeSDKPkg`/stub if needed)
  - `[MODIFY]` `internal/sandbox/integration_test.go`
  - `[MODIFY]` `internal/verify/integration_test.go`
  - `[MODIFY]` `cmd/telltale/verify_integration_test.go`
  - `[MODIFY]` `testdata/fixtures/README.md`
  - `[MODIFY]` `internal/sandbox/cleanup_integration_test.go`
- **Tasks:**
  1. [x] Upgrade stdlib-only `fastmcp.py` and `node/mcp_stdio.mjs` test peers with MCP `2025-11-25` resource registration and `resources/list`, `resources/templates/list`, `resources/read` dispatch (zero pip/npm dependencies so offline `--network=none --pull=never` image builds keep working).
  2. [x] Author paired Python & Node.js dynamic suites (`cmd_suite`, `fs_mut_suite`, `resource_suite`, `resource_exec_mut_suite`, `target_env_suite`) that are both statically analyzable by Stage 1 rules AND dynamically verifiable inside Rootless Podman. Document all suites in `testdata/fixtures/README.md`.
  3. [x] **[V3S2-RISK-02, V3S2-RISK-03, V3S2-RISK-04, V3S2-RISK-06 & V3S2-RISK-07 Integration Test]** Add `//go:build integration` tests across `internal/sandbox`, `internal/verify`, and `cmd/telltale` proving on real local Rootless Podman (Python + Node.js):
     - **`--target-env` & Isolation:** server boots only when `--target-env API_KEY=<synthetic-secret> --target-env ALLOWED_DIR={workspace}` is supplied; blocked keys / bare keys exit `2`; `<synthetic-secret>` and canary never appear in Terminal, JSON `1.2`, SARIF `2.1.0`, or HTML outputs; `/restricted-mut` appears ONLY in mutation sessions and is cleaned up across normal, timeout, `SIGINT`, and `SIGKILL` runs.
     - **`CMD-INJECTION` & `CMD-CODE-EVAL`:** blind `/workspace` marker oracle AND canary read oracle confirm vulnerable Python & Node.js images without `{workspace}`; patched argv-array images report `not_reproduced`.
     - **`FS-PATH-TRAVERSAL-WRITE` & `DELETE`:** `/restricted-mut` sentinel creation/overwrite/deletion confirmed with `{workspace}` in `--run-cmd` AND in `--target-env`; patched confined images report `not_reproduced`; missing workspace claim reports `skipped`.
     - **`resources/read`:** URI-template traversal confirmed (plain text and base64 `contents[].blob`) on Python & Node.js images; patched confined images report `not_reproduced`.
     - **Static-only parity under `--verify --strict`:** repo with `SSRF-*`/`SQL-*`/`TRANSPORT-*` findings maps them to `not_applicable` without tripping exit `3`.
- **Implementation progress**
  - [x] All eight Python/Node.js suite files are implemented and documented, including vulnerable and patched command, mutation, and resource handlers. Static scans find the expected rule/surface pairs in both languages.
  - [x] Added tagged oracle and CLI regression tests for command output/blind execution, mutation creation/overwrite/deletion, argv/environment claims, missing claims, text/blob resource traversal, and patched controls. CLI checks retain static fingerprints and verify all report formats.
  - [x] Added protocol, environment/redaction, static-only strict parity, and mount lifecycle tests.
  - [x] Updated the existing Python contract integration expectations to retain all five findings, including the two helper-call write findings added by Stage 1 call-chain propagation.
- **Verification results**
  - `go test -race -count=1 ./...` passed across 16 tested packages.
  - Both prescribed CLI builds passed. `golangci-lint fmt ./... && golangci-lint run ./...` and integration-tag lint passed with zero issues.
  - `go test -tags=integration -race -count=1 -v -run '^TestStage2FixtureStatic$' ./internal/verify` passed all eight fixture cases. Python AST parsing and Node syntax checks passed for all eight suite sources.
  - The target-environment CLI validation subtest passed for bare and blocked keys.
  - [x] Execute the live Rootless Podman acceptance gate (Fedora 44, Rootless Podman 5.8.9, `crun`, cgroup v2, preloaded `python:3.12-alpine` and `node:22-alpine`). All live integration suites across `internal/sandbox`, `internal/verify`, and `cmd/telltale` passed, including the added paired Python/Node.js `resource_exec_mut_suite` covering `FS-PATH-TRAVERSAL-WRITE`, `FS-PATH-TRAVERSAL-DELETE`, blind `CMD-INJECTION`, and `CMD-CODE-EVAL` over `resources/read`.
- **CLI Verification:**
  ```bash
  CGO_ENABLED=1 go build -o bin/telltale ./cmd/telltale && go test -tags=integration -race -count=1 ./internal/sandbox/... ./internal/verify/... ./cmd/telltale/... && golangci-lint run ./...
  ```

---

### Phase 5: Expanded Held-Out Real-World Corpus, Docs Sync & Final v3 Release Gate

---

#### Slice 10: Expanded Held-Out Real-World OSS Corpus, Test Matrix Audit, Docs Sync & Final v3 Release Gate

- **Depends on:** Slice 9
- **Parallelizable with:** None (final v3 milestone gate)
- **Target files (10+ total — 8 Modify + vendored read-only corpus directories):**
  - `[CREATE]` `testdata/corpus/<new pinned permissively licensed OSS MCP server repos>/` (at least 4 new repos covering HTTP/SSE, MCP Resources, `fastmcp`, and helper-delegated architectures across Python and TS/JS)
  - `[MODIFY]` `testdata/corpus/MANIFEST.md`
  - `[MODIFY]` `testdata/corpus/expectations.json`
  - `[MODIFY]` `cmd/telltale/corpus_test.go`
  - `[MODIFY]` `docs/architecture/test-matrix.md`
  - `[MODIFY]` `docs/SPEC.md`
  - `[MODIFY]` `docs/ARCHITECTURE.md`
  - `[MODIFY]` `AGENTS.md`
  - `[MODIFY]` `docs/PLAN_V3_STAGE2.md` (record final release gate results)
- **Tasks:**
  1. [x] Propose and confirm a shortlist of ≥4 permissively licensed (MIT / Apache-2.0 / BSD) real-world MCP repositories covering **HTTP/SSE transport**, **MCP Resources**, **TypeScript/Python `fastmcp`**, and **multi-file helper delegation** (informed by real-world Stage 1 `telltale-sweep` experience). Vendor them offline at pinned commits under `testdata/corpus/` (preserving `LICENSE` files, stripping `.git`/`node_modules`/`.venv`, recording SHA-256 archive provenance in `testdata/corpus/MANIFEST.md`).
  2. [x] **[V3S2-RISK-09 Test]** Run `bin/telltale` and `bin/telltale-sweep` offline across the full expanded corpus (≥14 pinned repos), manually review every finding against pinned upstream source, update `testdata/corpus/expectations.json` and `testdata/corpus/MANIFEST.md`, extend `TestHeldOutCorpus` assertions (covering HTTP/SSE, Resources, and zero `proven` false positives), and verify `TestValidateCorpusFindings`.
  3. [x] Audit every row of [docs/architecture/test-matrix.md](../architecture/test-matrix.md) replacing all remaining Stage 2 `*Planned*` markers with implemented test names; verify every criterion in [docs/SPEC.md §7](../SPEC.md#7-v3-acceptance-criteria) has named passing tests.
  4. [x] Sync final v3 implementation status across `docs/SPEC.md`, `docs/ARCHITECTURE.md`, and `AGENTS.md` (marking v3 Stage 1 & Stage 2 implemented, removing any stale "planned" tags).
  5. [x] Execute the full v3 Release Gate below and record exact command outputs in this plan.
- **Implementation progress**
  - [x] Verified all four archive commit comments, SHA-256 hashes, licenses, and retained files. The [corpus manifest](../../testdata/corpus/MANIFEST.md#v3-stage-2--slice-10-expansion) records the shortlist, extraction gaps, and source review.
  - [x] Ran both binaries offline against all 14 pins. The direct audit exited `0` for 13 repositories and `1` for Airtable. The sweep exited `1` for the same gating finding, and all 14 per-repository Canonical JSON reports matched byte-for-byte. The review found one true positive and one suspected false positive, with zero `proven` false positives.
  - [x] Replaced all Stage 2 planned markers in the test matrix and verified every SPEC §7 criterion passes with named static and live Rootless Podman tests.
- **CLI Verification (Full v3 Release Gate):**
  ```bash
  CGO_ENABLED=1 go build -o bin/telltale ./cmd/telltale \
    && CGO_ENABLED=1 go build -o bin/telltale-sweep ./cmd/telltale-sweep \
    && go test -race -count=1 ./... \
    && golangci-lint fmt ./... && golangci-lint run ./... \
    && golangci-lint run --build-tags staticacceptance ./... \
    && golangci-lint run --build-tags integration ./... \
    && opengrep validate ./internal/opengrep/rules \
    && opengrep test ./internal/opengrep/rules \
    && opengrep test --enable-interfile ./internal/opengrep/rules \
    && bash scripts/check-acceptance.sh ./internal/opengrep TestOpengrepIntegration \
    && bash scripts/check-acceptance.sh ./internal/report TestSARIFSchema \
    && bash scripts/check-acceptance.sh ./cmd/telltale TestStaticE2E \
    && bash scripts/check-acceptance.sh ./cmd/telltale TestHeldOutCorpus \
    && go test -tags=integration -race -count=1 ./internal/sandbox/... ./internal/verify/... ./cmd/telltale/...
  ```

- **Release gate results (2026-12-06 — Final Pass)**
  - **Host & Tools:** Fedora 44, Rootless Podman `5.8.9` (`rootless: true`, `serviceIsRemote: false`, `crun 1.30`, cgroup v2 `cpu`/`io`/`memory`/`pids`, SELinux enabled, preloaded `docker.io/library/python:3.12-alpine` and `docker.io/library/node:22-alpine`), Opengrep `2.0.0`.
  - **Post-review hardening & live-test fixes:**
    - Refined `Config.RedactedTargetEnvValues()` to protect values `>= 8` bytes (excluding `{workspace}`/`/workspace` and plain lowercase ASCII words `< 16` bytes) so common startup config (`info`, `none`, `json`, `localhost`, `production`) does not trip `guardedOutput` while secrets and paths remain scrubbed and guarded.
    - Partitioned inventory `list_changed` evidence in `Orchestrator.Run` so `notifications/resources/list_changed` attaches to verified resource findings and `notifications/tools/list_changed` stays on `POISON-*` tool findings (`TestOrchestratorInventoryListChangedRouting`).
    - Fixed `checkDynamicOutputs` in `cmd/telltale/verify_integration_test.go` to verify `f.Surface()` (HTML-escaped for HTML) instead of `f.ToolID`, and scoped `TestStage2VerifyCLI/static-only_strict_parity` per language (`--lang python`/`typescript`/`javascript`) on multi-language `ssrf_source_vuln` and `sql_source_vuln` fixtures (eliminating false `ambiguous_joins` from cross-language duplicate tool names while retaining all-language `transport_auth_vuln`).
    - Added paired Python and Node.js `resource_exec_mut_suite` dynamic fixtures covering `FS-PATH-TRAVERSAL-WRITE`, `FS-PATH-TRAVERSAL-DELETE`, blind `CMD-INJECTION`, and `CMD-CODE-EVAL` over `resources/read`, and documented the ~15s practical `--timeout` floor for patched mutation/CMD targets.
  - **All Release Gate checks exited `0`:**
    - `CGO_ENABLED=1 go build -o bin/telltale ./cmd/telltale` & `./cmd/telltale-sweep` → **exit `0`**
    - `go test -race -count=1 ./...` → **exit `0`** (all 16 tested packages; 2 without tests)
    - `golangci-lint fmt ./... && golangci-lint run ./...` / `--build-tags staticacceptance` / `--build-tags integration` → **exit `0`** (`0 issues.` across all 3 profiles)
    - `opengrep validate ./internal/opengrep/rules && opengrep test ./internal/opengrep/rules && opengrep test --enable-interfile ./internal/opengrep/rules` → **exit `0`** (24/24 passed in both modes)
    - `scripts/check-acceptance.sh` for `TestOpengrepIntegration` (17.7s), `TestSARIFSchema` (45.6s), `TestStaticE2E` (244.3s), `TestHeldOutCorpus` (59.5s, all 14 pinned repos) → **exit `0`**
    - `go test -tags=integration -race -count=1 ./internal/sandbox/... ./internal/verify/...` (live Rootless Podman: `internal/sandbox` 365.9s, `internal/verify` including all 10 `TestStage2FixtureStatic` cases + Python/Node `resource_exec_mut_suite`) and `go test -tags=integration -race -count=1 ./cmd/telltale/...` (436.8s, all CLI integration tests including `TestStage2VerifyCLI` and `TestStage2OracleCLI`) → **exit `0`**

- **Earlier release gate run (2026-12-06, prior to host Podman execution)**
  - The Go and lint checks used writable caches at `/home/tymur/.cache/codex-dev/go-build` and `/home/tymur/.cache/codex-dev/golangci-lint`.
  - The first 14 commands exited `0`. Both builds succeeded with read-only Go module stat-cache warnings. The race-enabled unit suite passed in 16 packages. All three lint profiles reported `0 issues.` Both Opengrep rule test runs passed 24/24. All four static acceptance wrappers passed, including all 14 corpus subtests.
  - The final integration command and the full chain exited `1`. The live cases in `internal/sandbox`, `internal/verify`, and `cmd/telltale` failed while querying local Podman runtime information, before container startup. The in-sandbox preflight failed when setting permissions on `/run/user/1000/libpod`. A preflight outside the workspace sandbox also failed (exit `125`, `newuidmap: write to uid_map failed: Operation not permitted`). Tasks 3 and 5 remain open pending live acceptance on a host with functional rootless Podman.
  - Supplemental checks exited `0`. `TestValidateCorpusFindings` passed all ten subtests, `TestStage2FixtureStatic` passed all eight Python/Node.js cases, and `TestStage2VerifyCLI/invalid_target_environment` passed both invalid-input cases.

  <details>
  <summary>Full v3 release-gate command output</summary>

  ```text
  +zsh:5> CGO_ENABLED=1 go build -o bin/telltale ./cmd/telltale
  go: writing stat cache: open /home/tymur/go/pkg/mod/cache/download/github.com/!timatoot/telltale/@v/v0.0.0-20261206105941-667205c655c3.info481940784.tmp: read-only file system
  +zsh:6> CGO_ENABLED=1 go build -o bin/telltale-sweep ./cmd/telltale-sweep
  go: writing stat cache: open /home/tymur/go/pkg/mod/cache/download/github.com/!timatoot/telltale/@v/v0.0.0-20261206105941-667205c655c3.info183876480.tmp: read-only file system
  +zsh:7> go test -race '-count=1' ./...
  ok  	github.com/Timatoot/telltale/cmd/telltale	31.004s
  ok  	github.com/Timatoot/telltale/cmd/telltale-sweep	1.479s
  ok  	github.com/Timatoot/telltale/internal/audit	1.040s
  ?   	github.com/Timatoot/telltale/internal/canary	[no test files]
  ok  	github.com/Timatoot/telltale/internal/config	1.035s
  ok  	github.com/Timatoot/telltale/internal/extract	1.037s
  ok  	github.com/Timatoot/telltale/internal/extract/facts	1.024s
  ok  	github.com/Timatoot/telltale/internal/extract/python	1.339s
  ok  	github.com/Timatoot/telltale/internal/extract/typescript	1.815s
  ok  	github.com/Timatoot/telltale/internal/ingest	2.846s
  ok  	github.com/Timatoot/telltale/internal/mcpclient	2.318s
  ok  	github.com/Timatoot/telltale/internal/model	1.025s
  ok  	github.com/Timatoot/telltale/internal/opengrep	1.900s
  ok  	github.com/Timatoot/telltale/internal/report	1.146s
  ok  	github.com/Timatoot/telltale/internal/rules	1.043s
  ok  	github.com/Timatoot/telltale/internal/sandbox	94.538s
  ok  	github.com/Timatoot/telltale/internal/verify	12.051s
  ?   	github.com/Timatoot/telltale/internal/version	[no test files]
  +zsh:8> golangci-lint fmt ./...
  +zsh:8> golangci-lint run ./...
  0 issues.
  +zsh:9> golangci-lint run --build-tags staticacceptance ./...
  0 issues.
  +zsh:10> golangci-lint run --build-tags integration ./...
  0 issues.
  +zsh:11> opengrep validate ./internal/opengrep/rules
  16 files · 6 rules

  Configuration is valid - found 0 fatal errors, 0 skippable error(s), and 24 rule(s).
  +zsh:12> opengrep test ./internal/opengrep/rules
  [01.21][WARNING]: interfile mode not enabled: 14 interfile rules run per file only:
  cmd-exec
  cmd-eval
  fs-delete-taint
  fs-read
  fs-write-taint
  and 9 more, see --verbose
  hint: use --enable-interfile for cross-file analysis
  24/24: ✓ All tests passed
  No tests for fixes found.
  +zsh:13> opengrep test --enable-interfile ./internal/opengrep/rules
  24/24: ✓ All tests passed
  No tests for fixes found.
  +zsh:14> bash scripts/check-acceptance.sh ./internal/opengrep TestOpengrepIntegration
  === RUN   TestOpengrepIntegration
  === RUN   TestOpengrepIntegration/JavaScript_taint_annotations
  === RUN   TestOpengrepIntegration/interfile
  === RUN   TestOpengrepIntegration/symlinked_RunDir
  === RUN   TestOpengrepIntegration/target_gitignore_ignored
  --- PASS: TestOpengrepIntegration (12.70s)
      --- PASS: TestOpengrepIntegration/JavaScript_taint_annotations (1.14s)
      --- PASS: TestOpengrepIntegration/interfile (4.10s)
      --- PASS: TestOpengrepIntegration/symlinked_RunDir (2.32s)
      --- PASS: TestOpengrepIntegration/target_gitignore_ignored (2.36s)
  PASS
  ok  	github.com/Timatoot/telltale/internal/opengrep	13.720s
  +zsh:15> bash scripts/check-acceptance.sh ./internal/report TestSARIFSchema
  === RUN   TestSARIFSchema
  === RUN   TestSARIFSchema/callchain_alias
  === RUN   TestSARIFSchema/cmd_source_benign
  === RUN   TestSARIFSchema/cmd_source_vuln
  === RUN   TestSARIFSchema/fs_mutation_source_benign
  === RUN   TestSARIFSchema/fs_mutation_source_vuln
  === RUN   TestSARIFSchema/resources_source_benign
  === RUN   TestSARIFSchema/resources_source_vuln
  === RUN   TestSARIFSchema/sql_source_benign
  === RUN   TestSARIFSchema/sql_source_vuln
  === RUN   TestSARIFSchema/ssrf_source_benign
  === RUN   TestSARIFSchema/ssrf_source_vuln
  === RUN   TestSARIFSchema/transport_auth_benign
  === RUN   TestSARIFSchema/transport_auth_vuln
  --- PASS: TestSARIFSchema (35.56s)
      --- PASS: TestSARIFSchema/callchain_alias (2.65s)
      --- PASS: TestSARIFSchema/cmd_source_benign (2.61s)
      --- PASS: TestSARIFSchema/cmd_source_vuln (2.59s)
      --- PASS: TestSARIFSchema/fs_mutation_source_benign (2.61s)
      --- PASS: TestSARIFSchema/fs_mutation_source_vuln (2.63s)
      --- PASS: TestSARIFSchema/resources_source_benign (2.53s)
      --- PASS: TestSARIFSchema/resources_source_vuln (2.57s)
      --- PASS: TestSARIFSchema/sql_source_benign (2.62s)
      --- PASS: TestSARIFSchema/sql_source_vuln (2.65s)
      --- PASS: TestSARIFSchema/ssrf_source_benign (2.86s)
      --- PASS: TestSARIFSchema/ssrf_source_vuln (2.82s)
      --- PASS: TestSARIFSchema/transport_auth_benign (2.71s)
      --- PASS: TestSARIFSchema/transport_auth_vuln (2.66s)
  PASS
  ok  	github.com/Timatoot/telltale/internal/report	36.572s
  +zsh:16> bash scripts/check-acceptance.sh ./cmd/telltale TestStaticE2E
  === RUN   TestStaticE2E
  === RUN   TestStaticE2E/v3
  === RUN   TestStaticE2E/v3/cmd_source_vuln
  === RUN   TestStaticE2E/v3/cmd_source_benign
  === RUN   TestStaticE2E/v3/fs_mutation_source_vuln
  === RUN   TestStaticE2E/v3/fs_mutation_source_benign
  === RUN   TestStaticE2E/v3/ssrf_source_vuln
  === RUN   TestStaticE2E/v3/ssrf_source_benign
  === RUN   TestStaticE2E/v3/sql_source_vuln
  === RUN   TestStaticE2E/v3/sql_source_benign
  === RUN   TestStaticE2E/v3/resources_source_vuln
  === RUN   TestStaticE2E/v3/resources_source_benign
  === RUN   TestStaticE2E/v3/transport_auth_vuln
  === RUN   TestStaticE2E/v3/transport_auth_benign
  === RUN   TestStaticE2E/v3/callchain_alias
  === RUN   TestStaticE2E/v3/callchain_alias/false
  === RUN   TestStaticE2E/v3/callchain_alias/true
  === RUN   TestStaticE2E/v3/sweep
  === RUN   TestStaticE2E/Stage_1_repairs
  === RUN   TestStaticE2E/Stage_1_repairs/sink_fingerprint_identity
  === RUN   TestStaticE2E/Stage_1_repairs/sink_fingerprint_identity/cross-file=false
  === RUN   TestStaticE2E/Stage_1_repairs/sink_fingerprint_identity/cross-file=true
  === RUN   TestStaticE2E/Stage_1_repairs/transport_host_and_auth_policy
  === RUN   TestStaticE2E/Stage_1_repairs/transport_host_and_auth_policy/omitted
  === RUN   TestStaticE2E/Stage_1_repairs/transport_host_and_auth_policy/callback_overload
  === RUN   TestStaticE2E/Stage_1_repairs/transport_host_and_auth_policy/options_overload
  === RUN   TestStaticE2E/Stage_1_repairs/transport_host_and_auth_policy/explicit_loopback
  === RUN   TestStaticE2E/Stage_1_repairs/transport_host_and_auth_policy/explicit_wildcard_logging_guard
  === RUN   TestStaticE2E/Stage_1_repairs/transport_host_and_auth_policy/unresolved
  === RUN   TestStaticE2E/Stage_1_repairs/transport_host_and_auth_policy/enforcing
  === RUN   TestStaticE2E/Stage_1_repairs/transport_host_and_auth_policy/chained_JSON_rejection
  === RUN   TestStaticE2E/Stage_1_repairs/transport_host_and_auth_policy/send_rejection_then_return
  === RUN   TestStaticE2E/Stage_1_repairs/transport_host_and_auth_policy/continuation_before_guard
  === RUN   TestStaticE2E/Stage_1_repairs/transport_host_and_auth_policy/matching_mount
  === RUN   TestStaticE2E/Stage_1_repairs/transport_host_and_auth_policy/sibling_mount
  === RUN   TestStaticE2E/Stage_1_repairs/transport_host_and_auth_policy/late_mount
  === RUN   TestStaticE2E/Stage_1_repairs/transport_host_and_auth_policy/python_logging_guard
  === RUN   TestStaticE2E/Stage_1_repairs/transport_host_and_auth_policy/python_enforcing_guard
  === RUN   TestStaticE2E/Stage_1_repairs/transport_host_and_auth_policy/python_checking_for_missing_credentials
  === RUN   TestStaticE2E/Stage_1_repairs/transport_host_and_auth_policy/python_rejection_on_present_credentials
  === RUN   TestStaticE2E/Stage_1_repairs/guarded_URL_forwarding
  === RUN   TestStaticE2E/Stage_1_repairs/TypeScript_guarded_URL_forwarding
  === RUN   TestStaticE2E/Stage_1_repairs/interfile_evidence
  === RUN   TestStaticE2E/Stage_1_repairs/empty_resource_URI
  === RUN   TestStaticE2E/poison_vuln
  === RUN   TestStaticE2E/poison_benign
  === RUN   TestStaticE2E/contract_vuln
  === RUN   TestStaticE2E/contract_benign
  === RUN   TestStaticE2E/fs_vuln
  === RUN   TestStaticE2E/fs_benign
  === RUN   TestStaticE2E/ts_poison_vuln
  === RUN   TestStaticE2E/ts_poison_benign
  === RUN   TestStaticE2E/ts_contract_vuln
  === RUN   TestStaticE2E/ts_contract_benign
  === RUN   TestStaticE2E/ts_fs_vuln
  === RUN   TestStaticE2E/ts_fs_benign
  === RUN   TestStaticE2E/TypeScript_coverage
  === RUN   TestStaticE2E/TypeScript_coverage/source
  === RUN   TestStaticE2E/TypeScript_coverage/include_build
  === RUN   TestStaticE2E/compiled-only_JavaScript
  === RUN   TestStaticE2E/polyglot_checkout
  === RUN   TestStaticE2E/registration_forms_and_redaction
  === RUN   TestStaticE2E/broken_stdout_rolls_back_artifacts
  === RUN   TestStaticE2E/coverage
  === RUN   TestStaticE2E/helper_alone_preserves_complete_coverage
  === RUN   TestStaticE2E/checkout_independent_JSON
  === RUN   TestStaticE2E/line_independent_fingerprints/fs_vuln
  === RUN   TestStaticE2E/line_independent_fingerprints/ts_fs_vuln
  === RUN   TestStaticE2E/policy_and_exit_precedence
  === RUN   TestStaticE2E/policy_and_exit_precedence/default_high
  === RUN   TestStaticE2E/policy_and_exit_precedence/medium
  === RUN   TestStaticE2E/policy_and_exit_precedence/verified_only
  === RUN   TestStaticE2E/policy_and_exit_precedence/strict_gap
  === RUN   TestStaticE2E/policy_and_exit_precedence/ungated
  === RUN   TestStaticE2E/per-file_parse_error
  === RUN   TestStaticE2E/engine_skipped_file
  === RUN   TestStaticE2E/JS_destructured_default_param_FS_detection
  --- PASS: TestStaticE2E (224.26s)
      --- PASS: TestStaticE2E/v3 (92.26s)
          --- PASS: TestStaticE2E/v3/cmd_source_vuln (5.13s)
          --- PASS: TestStaticE2E/v3/cmd_source_benign (5.03s)
          --- PASS: TestStaticE2E/v3/fs_mutation_source_vuln (5.23s)
          --- PASS: TestStaticE2E/v3/fs_mutation_source_benign (4.52s)
          --- PASS: TestStaticE2E/v3/ssrf_source_vuln (5.09s)
          --- PASS: TestStaticE2E/v3/ssrf_source_benign (4.76s)
          --- PASS: TestStaticE2E/v3/sql_source_vuln (5.03s)
          --- PASS: TestStaticE2E/v3/sql_source_benign (4.96s)
          --- PASS: TestStaticE2E/v3/resources_source_vuln (5.18s)
          --- PASS: TestStaticE2E/v3/resources_source_benign (5.00s)
          --- PASS: TestStaticE2E/v3/transport_auth_vuln (4.80s)
          --- PASS: TestStaticE2E/v3/transport_auth_benign (4.91s)
          --- PASS: TestStaticE2E/v3/callchain_alias (11.16s)
              --- PASS: TestStaticE2E/v3/callchain_alias/false (5.27s)
              --- PASS: TestStaticE2E/v3/callchain_alias/true (5.89s)
          --- PASS: TestStaticE2E/v3/sweep (21.47s)
      --- PASS: TestStaticE2E/Stage_1_repairs (68.45s)
          --- PASS: TestStaticE2E/Stage_1_repairs/sink_fingerprint_identity (14.34s)
              --- PASS: TestStaticE2E/Stage_1_repairs/sink_fingerprint_identity/cross-file=false (6.83s)
              --- PASS: TestStaticE2E/Stage_1_repairs/sink_fingerprint_identity/cross-file=true (7.51s)
          --- PASS: TestStaticE2E/Stage_1_repairs/transport_host_and_auth_policy (30.74s)
              --- PASS: TestStaticE2E/Stage_1_repairs/transport_host_and_auth_policy/omitted (1.94s)
              --- PASS: TestStaticE2E/Stage_1_repairs/transport_host_and_auth_policy/callback_overload (1.96s)
              --- PASS: TestStaticE2E/Stage_1_repairs/transport_host_and_auth_policy/options_overload (1.97s)
              --- PASS: TestStaticE2E/Stage_1_repairs/transport_host_and_auth_policy/explicit_loopback (2.01s)
              --- PASS: TestStaticE2E/Stage_1_repairs/transport_host_and_auth_policy/explicit_wildcard_logging_guard (1.93s)
              --- PASS: TestStaticE2E/Stage_1_repairs/transport_host_and_auth_policy/unresolved (1.98s)
              --- PASS: TestStaticE2E/Stage_1_repairs/transport_host_and_auth_policy/enforcing (1.98s)
              --- PASS: TestStaticE2E/Stage_1_repairs/transport_host_and_auth_policy/chained_JSON_rejection (1.96s)
              --- PASS: TestStaticE2E/Stage_1_repairs/transport_host_and_auth_policy/send_rejection_then_return (1.98s)
              --- PASS: TestStaticE2E/Stage_1_repairs/transport_host_and_auth_policy/continuation_before_guard (1.97s)
              --- PASS: TestStaticE2E/Stage_1_repairs/transport_host_and_auth_policy/matching_mount (1.92s)
              --- PASS: TestStaticE2E/Stage_1_repairs/transport_host_and_auth_policy/sibling_mount (2.03s)
              --- PASS: TestStaticE2E/Stage_1_repairs/transport_host_and_auth_policy/late_mount (1.94s)
              --- PASS: TestStaticE2E/Stage_1_repairs/transport_host_and_auth_policy/python_logging_guard (1.29s)
              --- PASS: TestStaticE2E/Stage_1_repairs/transport_host_and_auth_policy/python_enforcing_guard (1.28s)
              --- PASS: TestStaticE2E/Stage_1_repairs/transport_host_and_auth_policy/python_checking_for_missing_credentials (1.30s)
              --- PASS: TestStaticE2E/Stage_1_repairs/transport_host_and_auth_policy/python_rejection_on_present_credentials (1.31s)
          --- PASS: TestStaticE2E/Stage_1_repairs/guarded_URL_forwarding (7.51s)
          --- PASS: TestStaticE2E/Stage_1_repairs/TypeScript_guarded_URL_forwarding (9.62s)
          --- PASS: TestStaticE2E/Stage_1_repairs/interfile_evidence (4.92s)
          --- PASS: TestStaticE2E/Stage_1_repairs/empty_resource_URI (1.33s)
      --- PASS: TestStaticE2E/poison_vuln (1.37s)
      --- PASS: TestStaticE2E/poison_benign (1.34s)
      --- PASS: TestStaticE2E/contract_vuln (1.36s)
      --- PASS: TestStaticE2E/contract_benign (1.34s)
      --- PASS: TestStaticE2E/fs_vuln (1.33s)
      --- PASS: TestStaticE2E/fs_benign (1.35s)
      --- PASS: TestStaticE2E/ts_poison_vuln (2.04s)
      --- PASS: TestStaticE2E/ts_poison_benign (2.03s)
      --- PASS: TestStaticE2E/ts_contract_vuln (1.97s)
      --- PASS: TestStaticE2E/ts_contract_benign (2.01s)
      --- PASS: TestStaticE2E/ts_fs_vuln (2.22s)
      --- PASS: TestStaticE2E/ts_fs_benign (1.95s)
      --- PASS: TestStaticE2E/TypeScript_coverage (4.65s)
          --- PASS: TestStaticE2E/TypeScript_coverage/source (2.29s)
          --- PASS: TestStaticE2E/TypeScript_coverage/include_build (2.36s)
      --- PASS: TestStaticE2E/compiled-only_JavaScript (2.01s)
      --- PASS: TestStaticE2E/polyglot_checkout (7.87s)
      --- PASS: TestStaticE2E/registration_forms_and_redaction (1.31s)
      --- PASS: TestStaticE2E/broken_stdout_rolls_back_artifacts (1.29s)
      --- PASS: TestStaticE2E/coverage (1.54s)
      --- PASS: TestStaticE2E/helper_alone_preserves_complete_coverage (1.61s)
      --- PASS: TestStaticE2E/checkout_independent_JSON (2.77s)
      --- PASS: TestStaticE2E/line_independent_fingerprints/fs_vuln (2.68s)
      --- PASS: TestStaticE2E/line_independent_fingerprints/ts_fs_vuln (4.44s)
      --- PASS: TestStaticE2E/policy_and_exit_precedence (7.44s)
          --- PASS: TestStaticE2E/policy_and_exit_precedence/default_high (1.46s)
          --- PASS: TestStaticE2E/policy_and_exit_precedence/medium (1.52s)
          --- PASS: TestStaticE2E/policy_and_exit_precedence/verified_only (1.49s)
          --- PASS: TestStaticE2E/policy_and_exit_precedence/strict_gap (1.47s)
          --- PASS: TestStaticE2E/policy_and_exit_precedence/ungated (1.50s)
      --- PASS: TestStaticE2E/per-file_parse_error (1.49s)
      --- PASS: TestStaticE2E/engine_skipped_file (1.40s)
      --- PASS: TestStaticE2E/JS_destructured_default_param_FS_detection (2.08s)
  PASS
  ok  	github.com/Timatoot/telltale/cmd/telltale	225.276s
  +zsh:17> bash scripts/check-acceptance.sh ./cmd/telltale TestHeldOutCorpus
  === RUN   TestHeldOutCorpus
  === RUN   TestHeldOutCorpus/airtable-mcp-server
  === RUN   TestHeldOutCorpus/applescript-mcp
  === RUN   TestHeldOutCorpus/arxiv-mcp-server
  === RUN   TestHeldOutCorpus/duckduckgo-mcp-server
  === RUN   TestHeldOutCorpus/google-calendar-mcp
  === RUN   TestHeldOutCorpus/mcp-fetch
  === RUN   TestHeldOutCorpus/mcp-hn
  === RUN   TestHeldOutCorpus/mcp-osascript
  === RUN   TestHeldOutCorpus/mcp-server-calculator
  === RUN   TestHeldOutCorpus/mcp-server-motherduck
  === RUN   TestHeldOutCorpus/mcp-server-qdrant
  === RUN   TestHeldOutCorpus/mcp-youtube
  === RUN   TestHeldOutCorpus/screenshotone-mcp
  === RUN   TestHeldOutCorpus/unsplash-smart-mcp-server
  --- PASS: TestHeldOutCorpus (54.44s)
      --- PASS: TestHeldOutCorpus/airtable-mcp-server (5.17s)
      --- PASS: TestHeldOutCorpus/applescript-mcp (4.03s)
      --- PASS: TestHeldOutCorpus/arxiv-mcp-server (5.85s)
      --- PASS: TestHeldOutCorpus/duckduckgo-mcp-server (1.65s)
      --- PASS: TestHeldOutCorpus/google-calendar-mcp (15.34s)
      --- PASS: TestHeldOutCorpus/mcp-fetch (3.54s)
      --- PASS: TestHeldOutCorpus/mcp-hn (1.49s)
      --- PASS: TestHeldOutCorpus/mcp-osascript (3.55s)
      --- PASS: TestHeldOutCorpus/mcp-server-calculator (1.49s)
      --- PASS: TestHeldOutCorpus/mcp-server-motherduck (1.91s)
      --- PASS: TestHeldOutCorpus/mcp-server-qdrant (1.70s)
      --- PASS: TestHeldOutCorpus/mcp-youtube (1.46s)
      --- PASS: TestHeldOutCorpus/screenshotone-mcp (2.82s)
      --- PASS: TestHeldOutCorpus/unsplash-smart-mcp-server (4.44s)
  PASS
  ok  	github.com/Timatoot/telltale/cmd/telltale	55.456s
  +zsh:18> go test '-tags=integration' -race '-count=1' ./internal/sandbox/... ./internal/verify/... ./cmd/telltale/...
  --- FAIL: TestConmonTimeout (0.01s)
      cleanup_integration_test.go:40: local rootless podman info: run Podman: exit status 1
  --- FAIL: TestAuditCleanup (0.01s)
      cleanup_integration_test.go:275: local rootless podman info: run Podman: exit status 1
  --- FAIL: TestRootlessIsolation (0.01s)
      integration_test.go:172: local rootless podman info: run Podman: exit status 1
  --- FAIL: TestNodeRootlessIsolation (0.01s)
      integration_test.go:299: sandbox: query runtime info: run Podman: exit status 1
  --- FAIL: TestRestrictedMutationMountLifecycle (0.02s)
      --- FAIL: TestRestrictedMutationMountLifecycle/docker.io/library/python:3.12-alpine (0.01s)
          integration_test.go:346: sandbox: query runtime info: run Podman: exit status 1
      --- FAIL: TestRestrictedMutationMountLifecycle/docker.io/library/node:22-alpine (0.01s)
          integration_test.go:346: sandbox: query runtime info: run Podman: exit status 1
  FAIL
  FAIL	github.com/Timatoot/telltale/internal/sandbox	93.484s
  --- FAIL: TestDynamicResourceProtocol (1.17s)
      --- FAIL: TestDynamicResourceProtocol/python (0.25s)
          integration_test.go:40: fixture image requires local rootless Podman and preloaded docker.io/library/python:3.12-alpine: sandbox: query runtime info: run Podman: exit status 1
      --- FAIL: TestDynamicResourceProtocol/node (0.92s)
          integration_test.go:40: fixture image requires local rootless Podman and preloaded docker.io/library/node:22-alpine: sandbox: query runtime info: run Podman: exit status 1
  --- FAIL: TestDynamicInventory (0.22s)
      integration_test.go:193: fixture image requires local rootless Podman and preloaded docker.io/library/python:3.12-alpine: sandbox: query runtime info: run Podman: exit status 1
  --- FAIL: TestDynamicContract (1.20s)
      --- FAIL: TestDynamicContract/normal (0.24s)
          integration_test.go:212: fixture image requires local rootless Podman and preloaded docker.io/library/python:3.12-alpine: sandbox: query runtime info: run Podman: exit status 1
      --- FAIL: TestDynamicContract/patched (0.25s)
          integration_test.go:212: fixture image requires local rootless Podman and preloaded docker.io/library/python:3.12-alpine: sandbox: query runtime info: run Podman: exit status 1
      --- FAIL: TestDynamicContract/noisy (0.23s)
          integration_test.go:212: fixture image requires local rootless Podman and preloaded docker.io/library/python:3.12-alpine: sandbox: query runtime info: run Podman: exit status 1
      --- FAIL: TestDynamicContract/size_limit (0.24s)
          integration_test.go:212: fixture image requires local rootless Podman and preloaded docker.io/library/python:3.12-alpine: sandbox: query runtime info: run Podman: exit status 1
      --- FAIL: TestDynamicContract/entry_limit (0.23s)
          integration_test.go:212: fixture image requires local rootless Podman and preloaded docker.io/library/python:3.12-alpine: sandbox: query runtime info: run Podman: exit status 1
  --- FAIL: TestDynamicFS (1.15s)
      --- FAIL: TestDynamicFS/raw_traversal (0.23s)
          integration_test.go:271: fixture image requires local rootless Podman and preloaded docker.io/library/python:3.12-alpine: sandbox: query runtime info: run Podman: exit status 1
      --- FAIL: TestDynamicFS/base64_traversal (0.23s)
          integration_test.go:271: fixture image requires local rootless Podman and preloaded docker.io/library/python:3.12-alpine: sandbox: query runtime info: run Podman: exit status 1
      --- FAIL: TestDynamicFS/patched (0.23s)
          integration_test.go:271: fixture image requires local rootless Podman and preloaded docker.io/library/python:3.12-alpine: sandbox: query runtime info: run Podman: exit status 1
      --- FAIL: TestDynamicFS/error (0.23s)
          integration_test.go:271: fixture image requires local rootless Podman and preloaded docker.io/library/python:3.12-alpine: sandbox: query runtime info: run Podman: exit status 1
      --- FAIL: TestDynamicFS/no_workspace_claim (0.24s)
          integration_test.go:271: fixture image requires local rootless Podman and preloaded docker.io/library/python:3.12-alpine: sandbox: query runtime info: run Podman: exit status 1
  --- FAIL: TestNodeDynamicInventory (0.91s)
      integration_test.go:303: fixture image requires local rootless Podman and preloaded docker.io/library/node:22-alpine: sandbox: query runtime info: run Podman: exit status 1
  --- FAIL: TestNodeDynamicContract (2.78s)
      --- FAIL: TestNodeDynamicContract/normal (0.91s)
          integration_test.go:322: fixture image requires local rootless Podman and preloaded docker.io/library/node:22-alpine: sandbox: query runtime info: run Podman: exit status 1
      --- FAIL: TestNodeDynamicContract/patched (0.92s)
          integration_test.go:322: fixture image requires local rootless Podman and preloaded docker.io/library/node:22-alpine: sandbox: query runtime info: run Podman: exit status 1
      --- FAIL: TestNodeDynamicContract/noisy (0.95s)
          integration_test.go:322: fixture image requires local rootless Podman and preloaded docker.io/library/node:22-alpine: sandbox: query runtime info: run Podman: exit status 1
  --- FAIL: TestNodeDynamicFS (5.45s)
      --- FAIL: TestNodeDynamicFS/raw_traversal (1.09s)
          integration_test.go:364: fixture image requires local rootless Podman and preloaded docker.io/library/node:22-alpine: sandbox: query runtime info: run Podman: exit status 1
      --- FAIL: TestNodeDynamicFS/base64_traversal (1.07s)
          integration_test.go:364: fixture image requires local rootless Podman and preloaded docker.io/library/node:22-alpine: sandbox: query runtime info: run Podman: exit status 1
      --- FAIL: TestNodeDynamicFS/patched (1.08s)
          integration_test.go:364: fixture image requires local rootless Podman and preloaded docker.io/library/node:22-alpine: sandbox: query runtime info: run Podman: exit status 1
      --- FAIL: TestNodeDynamicFS/error (1.12s)
          integration_test.go:364: fixture image requires local rootless Podman and preloaded docker.io/library/node:22-alpine: sandbox: query runtime info: run Podman: exit status 1
      --- FAIL: TestNodeDynamicFS/no_workspace_claim (1.10s)
          integration_test.go:364: fixture image requires local rootless Podman and preloaded docker.io/library/node:22-alpine: sandbox: query runtime info: run Podman: exit status 1
  --- FAIL: TestStage2DynamicOracles (13.48s)
      --- FAIL: TestStage2DynamicOracles/cmd_suite/normal/ (0.23s)
          integration_test.go:416: fixture image requires local rootless Podman and preloaded docker.io/library/python:3.12-alpine: sandbox: query runtime info: run Podman: exit status 1
      --- FAIL: TestStage2DynamicOracles/cmd_suite/patched/ (0.22s)
          integration_test.go:416: fixture image requires local rootless Podman and preloaded docker.io/library/python:3.12-alpine: sandbox: query runtime info: run Podman: exit status 1
      --- FAIL: TestStage2DynamicOracles/fs_mut_suite/normal/run_cmd_workspace_placeholder (0.22s)
          integration_test.go:416: fixture image requires local rootless Podman and preloaded docker.io/library/python:3.12-alpine: sandbox: query runtime info: run Podman: exit status 1
      --- FAIL: TestStage2DynamicOracles/fs_mut_suite/normal/target_env_workspace_placeholder (0.23s)
          integration_test.go:416: fixture image requires local rootless Podman and preloaded docker.io/library/python:3.12-alpine: sandbox: query runtime info: run Podman: exit status 1
      --- FAIL: TestStage2DynamicOracles/fs_mut_suite/overwrite/target_env_workspace_placeholder (0.22s)
          integration_test.go:416: fixture image requires local rootless Podman and preloaded docker.io/library/python:3.12-alpine: sandbox: query runtime info: run Podman: exit status 1
      --- FAIL: TestStage2DynamicOracles/fs_mut_suite/patched/run_cmd_workspace_placeholder (0.23s)
          integration_test.go:416: fixture image requires local rootless Podman and preloaded docker.io/library/python:3.12-alpine: sandbox: query runtime info: run Podman: exit status 1
      --- FAIL: TestStage2DynamicOracles/fs_mut_suite/patched/target_env_workspace_placeholder (0.24s)
          integration_test.go:416: fixture image requires local rootless Podman and preloaded docker.io/library/python:3.12-alpine: sandbox: query runtime info: run Podman: exit status 1
      --- FAIL: TestStage2DynamicOracles/fs_mut_suite/normal/ (0.23s)
          integration_test.go:416: fixture image requires local rootless Podman and preloaded docker.io/library/python:3.12-alpine: sandbox: query runtime info: run Podman: exit status 1
      --- FAIL: TestStage2DynamicOracles/resource_suite/normal/run_cmd_workspace_placeholder (0.22s)
          integration_test.go:416: fixture image requires local rootless Podman and preloaded docker.io/library/python:3.12-alpine: sandbox: query runtime info: run Podman: exit status 1
      --- FAIL: TestStage2DynamicOracles/resource_suite/base64/run_cmd_workspace_placeholder (0.24s)
          integration_test.go:416: fixture image requires local rootless Podman and preloaded docker.io/library/python:3.12-alpine: sandbox: query runtime info: run Podman: exit status 1
      --- FAIL: TestStage2DynamicOracles/resource_suite/patched/run_cmd_workspace_placeholder (0.23s)
          integration_test.go:416: fixture image requires local rootless Podman and preloaded docker.io/library/python:3.12-alpine: sandbox: query runtime info: run Podman: exit status 1
      --- FAIL: TestStage2DynamicOracles/node/cmd_suite/normal/ (0.93s)
          integration_test.go:416: fixture image requires local rootless Podman and preloaded docker.io/library/node:22-alpine: sandbox: query runtime info: run Podman: exit status 1
      --- FAIL: TestStage2DynamicOracles/node/cmd_suite/patched/ (0.90s)
          integration_test.go:416: fixture image requires local rootless Podman and preloaded docker.io/library/node:22-alpine: sandbox: query runtime info: run Podman: exit status 1
      --- FAIL: TestStage2DynamicOracles/node/fs_mut_suite/normal/run_cmd_workspace_placeholder (0.93s)
          integration_test.go:416: fixture image requires local rootless Podman and preloaded docker.io/library/node:22-alpine: sandbox: query runtime info: run Podman: exit status 1
      --- FAIL: TestStage2DynamicOracles/node/fs_mut_suite/normal/target_env_workspace_placeholder (1.01s)
          integration_test.go:416: fixture image requires local rootless Podman and preloaded docker.io/library/node:22-alpine: sandbox: query runtime info: run Podman: exit status 1
      --- FAIL: TestStage2DynamicOracles/node/fs_mut_suite/overwrite/target_env_workspace_placeholder (1.06s)
          integration_test.go:416: fixture image requires local rootless Podman and preloaded docker.io/library/node:22-alpine: sandbox: query runtime info: run Podman: exit status 1
      --- FAIL: TestStage2DynamicOracles/node/fs_mut_suite/patched/run_cmd_workspace_placeholder (1.05s)
          integration_test.go:416: fixture image requires local rootless Podman and preloaded docker.io/library/node:22-alpine: sandbox: query runtime info: run Podman: exit status 1
      --- FAIL: TestStage2DynamicOracles/node/fs_mut_suite/patched/target_env_workspace_placeholder (1.00s)
          integration_test.go:416: fixture image requires local rootless Podman and preloaded docker.io/library/node:22-alpine: sandbox: query runtime info: run Podman: exit status 1
      --- FAIL: TestStage2DynamicOracles/node/fs_mut_suite/normal/ (1.01s)
          integration_test.go:416: fixture image requires local rootless Podman and preloaded docker.io/library/node:22-alpine: sandbox: query runtime info: run Podman: exit status 1
      --- FAIL: TestStage2DynamicOracles/node/resource_suite/normal/run_cmd_workspace_placeholder (1.04s)
          integration_test.go:416: fixture image requires local rootless Podman and preloaded docker.io/library/node:22-alpine: sandbox: query runtime info: run Podman: exit status 1
      --- FAIL: TestStage2DynamicOracles/node/resource_suite/base64/run_cmd_workspace_placeholder (1.01s)
          integration_test.go:416: fixture image requires local rootless Podman and preloaded docker.io/library/node:22-alpine: sandbox: query runtime info: run Podman: exit status 1
      --- FAIL: TestStage2DynamicOracles/node/resource_suite/patched/run_cmd_workspace_placeholder (1.03s)
          integration_test.go:416: fixture image requires local rootless Podman and preloaded docker.io/library/node:22-alpine: sandbox: query runtime info: run Podman: exit status 1
  FAIL
  FAIL	github.com/Timatoot/telltale/internal/verify	43.344s
  --- FAIL: TestStage2VerifyCLI (0.82s)
      --- FAIL: TestStage2VerifyCLI/python (0.01s)
          verify_integration_test.go:244: fixture image requires local rootless Podman and preloaded docker.io/library/python:3.12-alpine: sandbox: query runtime info: run Podman: exit status 1
      --- FAIL: TestStage2VerifyCLI/node (0.02s)
          verify_integration_test.go:244: fixture image requires local rootless Podman and preloaded docker.io/library/node:22-alpine: sandbox: query runtime info: run Podman: exit status 1
      --- FAIL: TestStage2VerifyCLI/static-only_strict_parity (0.01s)
          verify_integration_test.go:269: fixture image requires local rootless Podman and preloaded docker.io/library/python:3.12-alpine: sandbox: query runtime info: run Podman: exit status 1
  --- FAIL: TestVerifyCLIOutcomes (7.94s)
      --- FAIL: TestVerifyCLIOutcomes/live_metadata (0.01s)
          verify_integration_test.go:352: fixture image requires local rootless Podman and preloaded docker.io/library/python:3.12-alpine: sandbox: query runtime info: run Podman: exit status 1
      --- FAIL: TestVerifyCLIOutcomes/fs_disclosure (0.03s)
          --- FAIL: TestVerifyCLIOutcomes/fs_disclosure/plain-text (0.01s)
              verify_integration_test.go:373: fixture image requires local rootless Podman and preloaded docker.io/library/python:3.12-alpine: sandbox: query runtime info: run Podman: exit status 1
          --- FAIL: TestVerifyCLIOutcomes/fs_disclosure/base64 (0.01s)
              verify_integration_test.go:373: fixture image requires local rootless Podman and preloaded docker.io/library/python:3.12-alpine: sandbox: query runtime info: run Podman: exit status 1
      --- FAIL: TestVerifyCLIOutcomes/fixture_error (0.01s)
          verify_integration_test.go:395: fixture image requires local rootless Podman and preloaded docker.io/library/python:3.12-alpine: sandbox: query runtime info: run Podman: exit status 1
      --- FAIL: TestVerifyCLIOutcomes/contract_suite (1.67s)
          verify_integration_test.go:424: fixture image requires local rootless Podman and preloaded docker.io/library/python:3.12-alpine: sandbox: query runtime info: run Podman: exit status 1
      --- FAIL: TestVerifyCLIOutcomes/fs_suite (1.74s)
          verify_integration_test.go:424: fixture image requires local rootless Podman and preloaded docker.io/library/python:3.12-alpine: sandbox: query runtime info: run Podman: exit status 1
  --- FAIL: TestNodeVerifyCLIOutcomes (3.36s)
      --- FAIL: TestNodeVerifyCLIOutcomes/live_metadata (0.01s)
          verify_integration_test.go:486: fixture image requires local rootless Podman and preloaded docker.io/library/node:22-alpine: sandbox: query runtime info: run Podman: exit status 1
      --- FAIL: TestNodeVerifyCLIOutcomes/fs_disclosure (0.02s)
          --- FAIL: TestNodeVerifyCLIOutcomes/fs_disclosure/plain-text (0.01s)
              verify_integration_test.go:507: fixture image requires local rootless Podman and preloaded docker.io/library/node:22-alpine: sandbox: query runtime info: run Podman: exit status 1
          --- FAIL: TestNodeVerifyCLIOutcomes/fs_disclosure/base64 (0.01s)
              verify_integration_test.go:507: fixture image requires local rootless Podman and preloaded docker.io/library/node:22-alpine: sandbox: query runtime info: run Podman: exit status 1
      --- FAIL: TestNodeVerifyCLIOutcomes/fixture_error (0.01s)
          verify_integration_test.go:529: fixture image requires local rootless Podman and preloaded docker.io/library/node:22-alpine: sandbox: query runtime info: run Podman: exit status 1
      --- FAIL: TestNodeVerifyCLIOutcomes/patched_contract (2.58s)
          verify_integration_test.go:542: fixture image requires local rootless Podman and preloaded docker.io/library/node:22-alpine: sandbox: query runtime info: run Podman: exit status 1
      --- FAIL: TestNodeVerifyCLIOutcomes/filesystem (0.01s)
          verify_integration_test.go:560: fixture image requires local rootless Podman and preloaded docker.io/library/node:22-alpine: sandbox: query runtime info: run Podman: exit status 1
  --- FAIL: TestStage2OracleCLI (11.33s)
      --- FAIL: TestStage2OracleCLI/cmd_suite (1.55s)
          --- FAIL: TestStage2OracleCLI/cmd_suite/normal (0.01s)
              verify_integration_test.go:613: fixture image requires local rootless Podman and preloaded docker.io/library/python:3.12-alpine: sandbox: query runtime info: run Podman: exit status 1
          --- FAIL: TestStage2OracleCLI/cmd_suite/patched (0.01s)
              verify_integration_test.go:613: fixture image requires local rootless Podman and preloaded docker.io/library/python:3.12-alpine: sandbox: query runtime info: run Podman: exit status 1
      --- FAIL: TestStage2OracleCLI/fs_mut_suite (1.41s)
          --- FAIL: TestStage2OracleCLI/fs_mut_suite/normal (0.01s)
              verify_integration_test.go:613: fixture image requires local rootless Podman and preloaded docker.io/library/python:3.12-alpine: sandbox: query runtime info: run Podman: exit status 1
          --- FAIL: TestStage2OracleCLI/fs_mut_suite/patched (0.01s)
              verify_integration_test.go:613: fixture image requires local rootless Podman and preloaded docker.io/library/python:3.12-alpine: sandbox: query runtime info: run Podman: exit status 1
          verify_integration_test.go:640: fixture image requires local rootless Podman and preloaded docker.io/library/python:3.12-alpine: sandbox: query runtime info: run Podman: exit status 1
      --- FAIL: TestStage2OracleCLI/resource_suite (1.38s)
          --- FAIL: TestStage2OracleCLI/resource_suite/normal (0.01s)
              verify_integration_test.go:613: fixture image requires local rootless Podman and preloaded docker.io/library/python:3.12-alpine: sandbox: query runtime info: run Podman: exit status 1
          --- FAIL: TestStage2OracleCLI/resource_suite/patched (0.01s)
              verify_integration_test.go:613: fixture image requires local rootless Podman and preloaded docker.io/library/python:3.12-alpine: sandbox: query runtime info: run Podman: exit status 1
      --- FAIL: TestStage2OracleCLI/node/cmd_suite (2.04s)
          --- FAIL: TestStage2OracleCLI/node/cmd_suite/normal (0.01s)
              verify_integration_test.go:613: fixture image requires local rootless Podman and preloaded docker.io/library/node:22-alpine: sandbox: query runtime info: run Podman: exit status 1
          --- FAIL: TestStage2OracleCLI/node/cmd_suite/patched (0.01s)
              verify_integration_test.go:613: fixture image requires local rootless Podman and preloaded docker.io/library/node:22-alpine: sandbox: query runtime info: run Podman: exit status 1
      --- FAIL: TestStage2OracleCLI/node/fs_mut_suite (2.09s)
          --- FAIL: TestStage2OracleCLI/node/fs_mut_suite/normal (0.01s)
              verify_integration_test.go:613: fixture image requires local rootless Podman and preloaded docker.io/library/node:22-alpine: sandbox: query runtime info: run Podman: exit status 1
          --- FAIL: TestStage2OracleCLI/node/fs_mut_suite/patched (0.01s)
              verify_integration_test.go:613: fixture image requires local rootless Podman and preloaded docker.io/library/node:22-alpine: sandbox: query runtime info: run Podman: exit status 1
          verify_integration_test.go:640: fixture image requires local rootless Podman and preloaded docker.io/library/node:22-alpine: sandbox: query runtime info: run Podman: exit status 1
      --- FAIL: TestStage2OracleCLI/node/resource_suite (2.17s)
          --- FAIL: TestStage2OracleCLI/node/resource_suite/normal (0.01s)
              verify_integration_test.go:613: fixture image requires local rootless Podman and preloaded docker.io/library/node:22-alpine: sandbox: query runtime info: run Podman: exit status 1
          --- FAIL: TestStage2OracleCLI/node/resource_suite/patched (0.01s)
              verify_integration_test.go:613: fixture image requires local rootless Podman and preloaded docker.io/library/node:22-alpine: sandbox: query runtime info: run Podman: exit status 1
  FAIL
  FAIL	github.com/Timatoot/telltale/cmd/telltale	53.534s
  FAIL
  ```

  </details>

  <details>
  <summary>Supplemental command output</summary>

  ```text
  $ go test -race -count=1 -v -run '^TestValidateCorpusFindings$' ./cmd/telltale
  === RUN   TestValidateCorpusFindings
  === PAUSE TestValidateCorpusFindings
  === CONT  TestValidateCorpusFindings
  === RUN   TestValidateCorpusFindings/valid_empty
  === RUN   TestValidateCorpusFindings/valid_true_positive
  === RUN   TestValidateCorpusFindings/valid_suspected_false_positive
  === RUN   TestValidateCorpusFindings/proven_false_positive_rejected
  === RUN   TestValidateCorpusFindings/stale_review_rejected
  === RUN   TestValidateCorpusFindings/unreviewed_finding_rejected
  === RUN   TestValidateCorpusFindings/duplicate_review_rejected
  === RUN   TestValidateCorpusFindings/invalid_disposition_rejected
  === RUN   TestValidateCorpusFindings/blank_rationale_rejected
  === RUN   TestValidateCorpusFindings/missing_rule_or_fingerprint_rejected
  --- PASS: TestValidateCorpusFindings (0.00s)
      --- PASS: TestValidateCorpusFindings/valid_empty (0.00s)
      --- PASS: TestValidateCorpusFindings/valid_true_positive (0.00s)
      --- PASS: TestValidateCorpusFindings/valid_suspected_false_positive (0.00s)
      --- PASS: TestValidateCorpusFindings/proven_false_positive_rejected (0.00s)
      --- PASS: TestValidateCorpusFindings/stale_review_rejected (0.00s)
      --- PASS: TestValidateCorpusFindings/unreviewed_finding_rejected (0.00s)
      --- PASS: TestValidateCorpusFindings/duplicate_review_rejected (0.00s)
      --- PASS: TestValidateCorpusFindings/invalid_disposition_rejected (0.00s)
      --- PASS: TestValidateCorpusFindings/blank_rationale_rejected (0.00s)
      --- PASS: TestValidateCorpusFindings/missing_rule_or_fingerprint_rejected (0.00s)
  PASS
  ok  	github.com/Timatoot/telltale/cmd/telltale	1.018s

  $ go test -tags=integration -race -count=1 -v -run '^TestStage2FixtureStatic$' ./internal/verify
  === RUN   TestStage2FixtureStatic
  === RUN   TestStage2FixtureStatic/cmd_suite
  === RUN   TestStage2FixtureStatic/fs_mut_suite
  === RUN   TestStage2FixtureStatic/resource_suite
  === RUN   TestStage2FixtureStatic/target_env_suite
  === RUN   TestStage2FixtureStatic/node/cmd_suite
  === RUN   TestStage2FixtureStatic/node/fs_mut_suite
  === RUN   TestStage2FixtureStatic/node/resource_suite
  === RUN   TestStage2FixtureStatic/node/target_env_suite
  --- PASS: TestStage2FixtureStatic (5.22s)
      --- PASS: TestStage2FixtureStatic/cmd_suite (0.26s)
      --- PASS: TestStage2FixtureStatic/fs_mut_suite (0.26s)
      --- PASS: TestStage2FixtureStatic/resource_suite (0.25s)
      --- PASS: TestStage2FixtureStatic/target_env_suite (0.21s)
      --- PASS: TestStage2FixtureStatic/node/cmd_suite (1.07s)
      --- PASS: TestStage2FixtureStatic/node/fs_mut_suite (1.06s)
      --- PASS: TestStage2FixtureStatic/node/resource_suite (1.12s)
      --- PASS: TestStage2FixtureStatic/node/target_env_suite (0.99s)
  PASS
  ok  	github.com/Timatoot/telltale/internal/verify	6.240s

  $ go test -tags=integration -race -count=1 -v -run '^TestStage2VerifyCLI$/^invalid_target_environment$' ./cmd/telltale
  === RUN   TestStage2VerifyCLI
  === RUN   TestStage2VerifyCLI/invalid_target_environment
  === RUN   TestStage2VerifyCLI/invalid_target_environment/LD_PRELOAD=synthetic
  === RUN   TestStage2VerifyCLI/invalid_target_environment/API_KEY
  --- PASS: TestStage2VerifyCLI (0.68s)
      --- PASS: TestStage2VerifyCLI/invalid_target_environment (0.01s)
          --- PASS: TestStage2VerifyCLI/invalid_target_environment/LD_PRELOAD=synthetic (0.00s)
          --- PASS: TestStage2VerifyCLI/invalid_target_environment/API_KEY (0.00s)
  PASS
  ok  	github.com/Timatoot/telltale/cmd/telltale	1.694s

  $ podman info --format '{{.Host.Security.Rootless}}'
  time="2026-12-06T06:08:15-05:00" level=warning msg="\"/\" is not a shared mount, this could cause issues or missing mounts with rootless containers"
  time="2026-12-06T06:08:15-05:00" level=error msg="running `/usr/sbin/newuidmap 13 0 1000 1 1 524288 65536`: newuidmap: write to uid_map failed: Operation not permitted\n"
  Error: cannot set up namespace using "/usr/sbin/newuidmap": exit status 1
  ```

  </details>
