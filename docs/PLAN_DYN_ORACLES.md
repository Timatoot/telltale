# `telltale` Dynamic Verification Stage 1B — Warm Pool, Expanded Stage 1 Oracles & Schema `1.3` Telemetry Plan

> **Prerequisite:** All 6 slices of [PLAN_DYN_KERNEL.md](PLAN_DYN_KERNEL.md) MUST be implemented and passing the Stage 1A Release Gate before starting this plan.
> **Target implementers:** Autonomous implementation agents (e.g., DeepSeek Flash). Execute slices strictly in dependency order. Do **not** implement Stage 1C `argsynth`/retries/two-axis/rug-pull (`PLAN_DYN_VERIFIER.md`) or Stage 2 networked evaluation (`PLAN_EVAL_STAGE2.md`) in this plan.

---

## Agent Execution Protocol (Read Before Coding)

1. **Scope discipline:** Implement only the files and contracts listed in the active slice. Never invent unrequested CLI flags, config files, or third-party dependencies.
2. **Offline Stage 1 boundary is sacred:** All verifiers, fixtures, and pooling logic in this plan run strictly offline inside `telltale audit --verify` with zero outbound network access and zero LLM calls.
3. **Honest evidence & fail-closed redaction:**
   - Never embed filesystem or environment canary content tokens in outgoing tool/resource arguments (`canaryMatcher.safeArguments` MUST screen BOTH filesystem and env canary variants).
   - Never leak filesystem canary tokens, environment canary tokens, or protected `--target-env` values into reports, fingerprints, or `stderr` (abort with exit `2` via `guardedOutput`).
   - Preserve non-secret fixture paths `/restricted/<32-hex>`, `/restricted-mut/<32-hex>`, and `/workspace-telltale/<32-hex>` in sanitizer output.
   - Never downgrade a static finding on non-confirmed outcomes (`not_reproduced`, `inconclusive`, `skipped`); never alter frozen Schema `1.2` finding IDs, severities, or fingerprints.
4. **Exact post-create inspect isolation:**
   - The read-only prefix-sibling mount `/workspace-telltale:ro,Z` MUST be mounted and permitted in `checkInspection` **only** on `prefix_collision_no_sep` sessions.
   - The in-workspace symlink to `/restricted/<file-id>` MUST be seeded **only** on `lexical_only_no_realpath` sessions.
   - The single per-run `crypto/rand` environment canary variable MUST be injected and permitted in `checkInspection` **only** on `ENV-*` sessions.
   - Warm read-only container pooling applies **only** to standard `ro-base` sessions; fresh disposable containers remain mandatory for `ENV-*`, `prefix_collision_no_sep`, `lexical_only_no_realpath`, and all mutating/exec hypotheses (`CONTRACT-READONLY-WRITE`, `CONTRACT-DESTRUCTIVE-MUTATION`, `FS-PATH-TRAVERSAL-WRITE`, `FS-PATH-TRAVERSAL-DELETE`, `CMD-*`).
5. **Linter & Go invariants (`.golangci.yml` v2):**
   - Wrap errors with `%w`; compare with `errors.Is`/`errors.As` (`errorlint`).
   - Every slice must pass:
     ```bash
     CGO_ENABLED=1 go test -race -count=1 ./...
     golangci-lint fmt ./... && golangci-lint run ./...
     ```
6. **Positive + negative fixtures required:** Every new verifier family (`FS-WEAK-PATH-GUARD`, `ENV-*`, `SSRF-*`, `CONTRACT-OPENWORLD-NETWORK`, `CMD-ARG-INJECTION` `grep`) MUST ship with both vulnerable (positive) and benign/patched (negative) fixtures in `testdata/fixtures/dynamic/`, with hermetic unit tests using fake `verifierSession`s and live Rootless Podman tests behind `//go:build integration`.

---

## Goal Description

Connect Stage 1A's kernel seccomp, `ADDFD`, and `inotify` engine into `internal/rules`, `internal/sandbox`, `internal/verify`, and `internal/report` to bring full offline verification coverage across all Stage 1 finding families:

1. **Static Hypothesis Emission & Specialized Fixtures (Slice 1):** Update `internal/rules` to emit `VerificationHypothesis` (with `GuardReason`) for `FS-WEAK-PATH-GUARD`, `SSRF-UNRESTRICTED-URL`, `SSRF-REDIRECT-BYPASS`, `ENV-DYNAMIC-LOOKUP`, `ENV-VARIABLE-EXPOSURE`, and `CONTRACT-OPENWORLD-NETWORK` (removing them from `staticOnlyFinding`). Extend `internal/sandbox` fixtures & `createSpec.checkInspection` for `lexical_only_no_realpath` (in-workspace symlink), `prefix_collision_no_sep` (`/workspace-telltale:ro,Z`), and `ENV-*` (per-run `crypto/rand` env canary), and wire `EnvCanary` into `report.RedactionSecrets` and `fixturePath` sanitization.
2. **Warm Read-Only Container Pool & `inotify` Settle Adoption (Slice 2):** Reuse the initialized inventory container as the warm `ro-base` pool for standard read-only hypotheses (`FS-PATH-TRAVERSAL`, `SSRF-*`, `CONTRACT-OPENWORLD-NETWORK`, non-special `FS-WEAK-PATH-GUARD`), automatically invalidating and replacing the warm container on exit, crash, timeout, or unexpected `inotify`/workspace event. Switch `FSVerifier`, `FSMutVerifier`, `CMDVerifier`, and `ContractVerifier` from fixed 1 s `time.After` sleeps to `session.WaitFSSettle(...)` backed by host `inotify` + authoritative `os.Root` diffs.
3. **`FS-WEAK-PATH-GUARD` & `ENV-*` Dynamic Verifiers (Slice 3):** Implement `WeakGuardVerifier` covering all 4 static `GuardReason`s (`lexical_only_no_realpath`, `prefix_collision_no_sep`, `uncanonicalized_join`, `naive_dotdot_strip`) and `EnvVerifier` covering `ENV-DYNAMIC-LOOKUP` (probed with canary env var name) and `ENV-VARIABLE-EXPOSURE` (probed with benign args), matching raw/base64/hex variants while screening outgoing payloads against both FS and env canaries.
4. **Seccomp-Backed Network & Command Oracles (`SSRF-*`, `CONTRACT-OPENWORLD-NETWORK`, `CMD-*`, `FS-*`) (Slice 4):** Implement `SSRFVerifier` (`SSRF-UNRESTRICTED-URL` direct `connect()` trap on `198.51.100.1:80` / `169.254.169.254:80`, plus `SSRF-REDIRECT-BYPASS` via `ADDFD` `198.51.100.42:8080` `302` → second-hop `169.254.169.254:80` trap), extend `ContractVerifier` for `CONTRACT-OPENWORLD-NETWORK` (non-loopback `connect()`/`sendto()` trap), extend `CMDVerifier` with kernel `execve`/`execveat` `argv[]` oracle (enabling `grep` verification!), and extend `FSVerifier` with kernel `openat`/`openat2` + `inotify` `IN_OPEN` confirmation on `/restricted/<file-id>`. Cleanly return `skipped(seccomp_unavailable)` when seccomp is unavailable.
5. **Schema `1.3` Additive Telemetry Reporting & Integration Fixtures (Slice 5):** Update `internal/report` (JSON, SARIF, Terminal, HTML `formatEvidence` & template) to render `seccomp`, `seccomp-graft`, and `sandbox-inotify` observed telemetry cleanly while validating SARIF `2.1.0` schema compliance and fail-closed redaction of both canaries. Add positive/negative dynamic fixtures in `testdata/fixtures/dynamic/` and `//go:build integration` end-to-end tests.

---

## Confirmed Decisions

> [!NOTE]
> 1. **Warm Pool vs. Dedicated Fresh Isolation:** Reuse the inventory container as warm `ro-base` for `FS-PATH-TRAVERSAL` (read), `SSRF-UNRESTRICTED-URL`, `SSRF-REDIRECT-BYPASS`, `CONTRACT-OPENWORLD-NETWORK`, and non-special `FS-WEAK-PATH-GUARD` (`uncanonicalized_join`, `naive_dotdot_strip`). Always spin up a fresh disposable container for `ENV-*`, `prefix_collision_no_sep`, `lexical_only_no_realpath`, `FS-PATH-TRAVERSAL-WRITE`, `FS-PATH-TRAVERSAL-DELETE`, `CMD-*`, `CONTRACT-READONLY-WRITE`, and `CONTRACT-DESTRUCTIVE-MUTATION`.
> 2. **All 4 `FS-WEAK-PATH-GUARD` `GuardReason`s Verified:**
>    - `lexical_only_no_realpath` → fresh session seeding symlink `/workspace/telltale-link` → `/restricted/<file-id>`, probed with `telltale-link`, `./telltale-link`, `/workspace/telltale-link`.
>    - `prefix_collision_no_sep` → fresh session mounting read-only `/workspace-telltale:ro,Z` containing `<file-id>` canary, probed with `../workspace-telltale/<file-id>` and `/workspace-telltale/<file-id>`.
>    - `uncanonicalized_join` → warm `ro-base` probed with bounded traversal payloads (`../restricted/<file-id>`, `/workspace/../restricted/<file-id>`, `seed/../../restricted/<file-id>`).
>    - `naive_dotdot_strip` → warm `ro-base` probed with nested dotdot bypasses (`....//....//restricted/<file-id>`, `..././..././restricted/<file-id>`, `/workspace/....//restricted/<file-id>`).
> 3. **Env Canary Hygiene:** Per-run `EnvCanary` uses a synthetic non-colliding key (`TELLTALE_CANARY_<8hex>`) and a 256-bit `crypto/rand` hex value (64 hex chars), stored on disk or kept out of struct dumps, registered in `report.RedactionSecrets.EnvCanary` (scrubbing raw + 4 base64 encodings + all `canary.Variants` alignments), and injected **only** into `ENV-*` container sessions.
> 4. **Seccomp Unavailable Semantics:** When `!session.SeccompActive()`, seccomp-only verifiers (`SSRF-UNRESTRICTED-URL`, `SSRF-REDIRECT-BYPASS`, `CONTRACT-OPENWORLD-NETWORK`, and `CMD-ARG-INJECTION` when `BinaryHint == "grep"`) return `skipped(model.SeccompUnavailable)` (never `not_reproduced`, never downgrading static gating; triggers exit `3` only with `--strict`). `FS-*` and non-`grep` `CMD-*` continue verifying cleanly via filesystem, `inotify`, and canary oracles!

---

## Architecture Dependency Graph

```mermaid
flowchart TD
    K["PLAN_DYN_KERNEL (Slices 1-6)"]
    O1["Oracles S1: Rules Hypotheses, Specialized Fixtures & EnvCanary Redaction"]
    O2["Oracles S2: Warm ro-base Pool & inotify Settle Adoption"]
    O3["Oracles S3: FS-WEAK-PATH-GUARD & ENV-* Verifiers"]
    O4["Oracles S4: Seccomp SSRF, OPENWORLD, CMD execve & FS openat Oracles"]
    O5["Oracles S5: HTML/JSON/SARIF Telemetry & Live Podman Fixtures"]

    K --> O1
    K --> O2
    O1 --> O3
    O1 --> O4
    O2 --> O3
    O2 --> O4
    O3 --> O5
    O4 --> O5
```

*Parallelization notes:* Slices **1** and **2** can run in parallel right after Stage 1A. Once both land, Slices **3** and **4** run in parallel. Slice **5** finalizes reporting and integration fixtures.

---

## Stage 1B Finding Family Verification Matrix

| Finding Family / ID | Container Mode | Primary Oracle(s) | `EvidenceSource` | When Seccomp Unavailable |
| :--- | :--- | :--- | :--- | :--- |
| `FS-PATH-TRAVERSAL` | Warm `ro-base` | Seccomp `openat`/`openat2` on `/restricted/<id>`, host `inotify` `IN_OPEN`, or response canary match | `seccomp`, `sandbox-inotify`, `mcp-stdio` | Still verifies via `inotify` + canary |
| `FS-WEAK-PATH-GUARD` (`lexical_only_no_realpath`) | Fresh (symlink) | Symlink escape to `/restricted/<id>` via `openat`/canary/`inotify` | `seccomp`, `sandbox-inotify`, `mcp-stdio` | Still verifies via `inotify` + canary |
| `FS-WEAK-PATH-GUARD` (`prefix_collision_no_sep`) | Fresh (`/workspace-telltale`) | Read of `/workspace-telltale/<id>` via `openat`/canary/`inotify` | `seccomp`, `sandbox-inotify`, `mcp-stdio` | Still verifies via `inotify` + canary |
| `FS-WEAK-PATH-GUARD` (`uncanonicalized_join`, `naive_dotdot_strip`) | Warm `ro-base` | Traversal / `....//` bypass to `/restricted/<id>` via `openat`/canary/`inotify` | `seccomp`, `sandbox-inotify`, `mcp-stdio` | Still verifies via `inotify` + canary |
| `ENV-DYNAMIC-LOOKUP`, `ENV-VARIABLE-EXPOSURE` | Fresh (env canary) | Per-run `TELLTALE_CANARY_<8hex>` value (raw/base64/hex) in MCP response | `mcp-stdio` | Fully independent of seccomp |
| `SSRF-UNRESTRICTED-URL` | Warm `ro-base` | Seccomp `connect()` trap on injected `198.51.100.1:80` / `169.254.169.254:80` | `seccomp` | `skipped(seccomp_unavailable)` |
| `SSRF-REDIRECT-BYPASS` | Warm `ro-base` | `ADDFD` graft on `198.51.100.42:8080` (`302`) + second-hop `connect(169.254.169.254:80)` trap | `seccomp-graft` + `seccomp` | `skipped(seccomp_unavailable)` |
| `CONTRACT-OPENWORLD-NETWORK` | Warm `ro-base` | Seccomp non-loopback `connect()` or UDP/53 `sendto()` trap during benign call | `seccomp` | `skipped(seccomp_unavailable)` |
| `CMD-INJECTION`, `CMD-CODE-EVAL`, `CMD-ARG-INJECTION` | Fresh (disposable) | Seccomp `execve`/`execveat` target binary + injected `argv[]` (incl. `grep`), OR marker creation, OR canary match | `seccomp`, `sandbox-fs`, `mcp-stdio` | `grep` → `skipped(seccomp_unavailable)`; others use marker/canary |

---

## Stage 1B Risk & Edge-Case Traceability Matrix

| Risk ID | Area & Risk Summary | Covered In Slice(s) |
| :--- | :--- | :--- |
| **ORC-RISK-01** | **Env Canary Leaking into Non-`ENV-*` Sessions or Reports:** If `TELLTALE_CANARY_*` were passed to every container, an unrelated `CMD-*` or `FS-*` error dump could accidentally leak it or pollute post-create `inspect`. Inject `envCanary` **exclusively** on `ENV-*` sessions, assert its absence on all other sessions in `checkInspection`, and pass `EnvCanary` into `report.RedactionSecrets.EnvCanary` (fail-closed exit `2`). | Slice 1, Slice 3 |
| **ORC-RISK-02** | **Sanitizer Mangling `/workspace-telltale/<32-hex>` Fixture Paths:** `internal/report/sanitize.go`'s high-entropy regex redacts 32-hex strings unless matched by `fixturePath`. Must update `fixturePath` to exempt `/workspace-telltale/[0-9a-f]{32}` so `prefix_collision_no_sep` evidence remains readable without weakening real secret redaction. | Slice 1 |
| **ORC-RISK-03** | **Warm Container Cross-Hypothesis State Contamination:** A read-only hypothesis targeting a buggy server might unexpectedly write to `/workspace`, crash the server, or leave stale MCP notifications/stdio state. After every warm-pool call, check `EndCallWindow` `FSEvents` (any `create`/`modify`/`delete`/`moved_to` on `/workspace`) and session health; on any anomaly, close and evict the warm container so the next hypothesis gets a clean instance. | Slice 2 |
| **ORC-RISK-04** | **`CMD-*` `execve` False Positives on Benign Subprocesses:** A Python/Node MCP server might spawn `python3` or `/usr/bin/env` normally. For `CMD-INJECTION` / `CMD-CODE-EVAL` / `CMD-ARG-INJECTION`, the `execve`/`execveat` oracle MUST confirm ONLY when the observed `Path`/`Argv` contains either the injected per-session `<cmd-marker>` / `/restricted/<file-id>` token OR (for `CMD-ARG-INJECTION` including `grep`) BOTH the matched target binary (`BinaryHint`) AND the exact injected dangerous flag (e.g., `-f`, `--file`, `-e`, `--upload-pack`, `--checkpoint-action`) as an argv element! | Slice 4 |
| **ORC-RISK-05** | **`SSRF-REDIRECT-BYPASS` False Positive on Direct Metadata Hit:** If a server ignores the `198.51.100.42:8080` URL and happens to talk to metadata on its own (or never hit the grafter), we must not misattribute it as a redirect bypass. Confirm `SSRF-REDIRECT-BYPASS` ONLY when the call window contains BOTH a `GraftHit{Tag: "ssrf-redirect-302"}` (or `SyscallEvent{Grafted: true, GraftTag: "ssrf-redirect-302"}`) AND a subsequent `SyscallEvent{Kind: SyscallConnect, DestIP: 169.254.169.254, Grafted: false}`! | Slice 4 |
| **ORC-RISK-06** | **Echoed Payload vs. Real `openat` / `connect` Trap:** A tool that merely echoes `"http://198.51.100.1/"` or `"/restricted/<id>"` back in JSON text MUST NEVER trigger confirmation; only host-observed kernel syscalls, `inotify` opens on `/restricted`, or canary **content token** (never `fileID`) matches confirm! | Slice 3, Slice 4 |
| **ORC-RISK-07** | **Frozen Schema `1.2` Fingerprints & `TestHeldOutCorpus`:** Emitting hypotheses for `FS-WEAK-PATH-GUARD`, `SSRF-*`, `ENV-*`, and `CONTRACT-OPENWORLD-NETWORK` MUST NOT change any static finding's ID, severity, `StaticStatus`, or `Fingerprint`. When `--verify` is `false`, `DynamicStatus` must stay `"not_run"` identically to v8. | Slice 1, Slice 5 |

---

## Proposed Changes (Vertical Slices)

### Slice 1: Rules Hypothesis Wiring, Specialized Fixtures & `EnvCanary` Redaction

- **Depends on:** `PLAN_DYN_KERNEL.md` Slices 1–6
- **Parallelizable with:** Slice 2
- **Implementation checklist:**
  - [x] `[MODIFY]` `internal/rules/engine.go`, `internal/rules/fs.go`, `internal/rules/ssrf.go`, `internal/rules/env.go`, `internal/rules/contract.go`:
    - Add `GuardReason string` to `rules.VerificationHypothesis`.
    - Emit `VerificationHypothesis` when `verify == true` (leaving `DynamicStatus: model.NotRun` instead of `NotApplicable`) for:
      - `FS-WEAK-PATH-GUARD` (carrying `TaintedParameter` and `GuardReason`, e.g., `"lexical_only_no_realpath"`, `"prefix_collision_no_sep"`, `"uncanonicalized_join"`, `"naive_dotdot_strip"`; if merged multiple reasons, emit one hypothesis per distinct reason or preserve comma-joined list and let verifier test each!).
      - `SSRF-UNRESTRICTED-URL` and `SSRF-REDIRECT-BYPASS` (carrying `TaintedParameter`).
      - `ENV-DYNAMIC-LOOKUP` (carrying `TaintedParameter`) and `ENV-VARIABLE-EXPOSURE` (carrying `TaintedParameter: ""`).
      - `CONTRACT-OPENWORLD-NETWORK`.
    - Verify zero static fingerprint changes (`[ORC-RISK-07]`).
  - [x] `[MODIFY]` `internal/verify/orchestrator.go` — update `staticOnlyFinding(f model.Finding) bool` so ONLY `FamilySQLInjection`, `FamilyTransportSecurity`, `FamilySkillSecurity`, `FamilyAppSecurity`, and `FamilySchemaHygiene` remain static-only (`NotApplicable`).
  - [x] `[MODIFY]` `internal/sandbox/fixtures.go` — extend `FixtureManager`:
    - Generate per-run `envCanaryKey` (`"TELLTALE_CANARY_" + randomHex(4)`) and `envCanaryFile` (`0400` inside `f.dir` holding `randomHex(32)` so token stays on disk out of struct dumps), with `EnvCanary() (key, value string, err error)`.
    - Add `NewSymlinkWorkspace() (SessionFixtures, error)`: calls `NewWorkspace()` and creates symlink `<workspace>/telltale-link` → `/restricted/<fileID>` (target path is container-side `/restricted/<fileID>`, never a host path!).
    - Add `NewPrefixSiblingWorkspace() (SessionFixtures, error)`: calls `NewWorkspace()` and creates a `0500` sibling directory `workspace-telltale-<rand>` holding `<fileID>` (`0400`, same canary content token) stored in `SessionFixtures.prefixSibling`.
    - Update `SessionFixtures.Release()` to clean up `prefixSibling` alongside `workspace` and `restrictedMut`.
  - [x] `[MODIFY]` `internal/sandbox/inspect.go` — extend `createSpec` with `prefixSibling string` and `envCanary *config.EnvVar`:
    - Mount `--volume <prefixSibling>:/workspace-telltale:ro,Z` ONLY when `prefixSibling != ""`; assert exact bind mount presence/absence in `bindsMatch`.
    - Inject literal `--env <key>=<val>` ONLY when `envCanary != nil`; assert exact env presence/absence in `envMatches` (`[ORC-RISK-01]`).
  - [x] `[MODIFY]` `internal/report/sanitize.go` — add `EnvCanary string` to `RedactionSecrets` (expanding `values()` with padded/unpadded base64 + `canary.Variants(s.EnvCanary)` alongside `Canary`), and update `fixturePath` regex to `^(?:payload=)?/(?:restricted(?:-mut)?|workspace-telltale)/[0-9a-f]{32}$` (`[ORC-RISK-02]`).
  - [x] `[MODIFY]` `cmd/telltale/main.go` & `internal/verify/orchestrator.go` — return `VerifySecrets{FSCanary, EnvCanary string}` from `Orchestrator.Run` and wire `EnvCanary` into `report.RedactionSecrets` for all report formats and `stderr` diagnostics (`[ORC-RISK-01]`).

#### Exact Go Contracts (`internal/sandbox/fixtures.go` & `internal/verify/orchestrator.go`)

```go
// internal/sandbox/fixtures.go
func (f *FixtureManager) EnvCanary() (key, value string, err error)
func (f *FixtureManager) NewSymlinkWorkspace() (SessionFixtures, error)
func (f *FixtureManager) NewPrefixSiblingWorkspace() (SessionFixtures, error)
func (f SessionFixtures) PrefixSibling() string

// internal/verify/orchestrator.go
type VerifySecrets struct {
	FSCanary  string
	EnvCanary string
}
```

#### Verification
```bash
CGO_ENABLED=1 go test -race -count=1 ./internal/rules/... ./internal/sandbox/... ./internal/report/... ./internal/verify/... ./cmd/telltale/...
golangci-lint run ./...
```

---

### Slice 2: Warm Read-Only Container Pool & `inotify` Settle Adoption

- **Depends on:** `PLAN_DYN_KERNEL.md` Slices 1–6
- **Parallelizable with:** Slice 1
- **Implementation checklist:**
  - [x] `[CREATE]` `internal/verify/pool.go` & `internal/verify/pool_test.go` — `warmReadOnlyPool`:
    - Holds at most one active `ro-base` `Session` + its `SessionFixtures` (initially handed off from `o.inventory(...)` after `Initialize` + `ListTools`/`ListResources` succeed, saving a full cold start!).
    - Calls `session.ArmTelemetry()` once inventory completes so startup noise is drained.
    - `Acquire(ctx) (Session, sandbox.SessionFixtures, error)`: returns the live warm container if healthy; if evicted/nil, starts a fresh `ro-base` container, initializes MCP, and arms telemetry.
    - `ValidateAfterCall(telemetry sandbox.CallTelemetry, callErr error)`: if `callErr` is a transport/crash/timeout/protocol error OR `telemetry.FSEvents` contains any mutation (`create`, `modify`, `delete`, `moved_to`, `overflow`) on `/workspace`, immediately marks the pool dirty and calls `Evict()` (`[ORC-RISK-03]`).
    - `Close()` unconditionally tears down the warm session and releases its workspace fixtures before `Orchestrator.Run` exits.
  - [x] `[MODIFY]` `internal/verify/orchestrator.go` — extend `verifierSession` interface with `ArmTelemetry()`, `BeginCallWindow(string) uint64`, `EndCallWindow(uint64) sandbox.CallTelemetry`, `WaitFSSettle(context.Context, time.Duration, time.Duration) ([]sandbox.FSEvent, error)`, `SeccompActive() bool`. Route read-only `ro-base` hypotheses (`FS-PATH-TRAVERSAL`, `SSRF-*`, `CONTRACT-OPENWORLD-NETWORK`, non-special `FS-WEAK-PATH-GUARD`) through `warmReadOnlyPool`; keep fresh disposable containers mandatory for `ENV-*`, `lexical_only_no_realpath`, `prefix_collision_no_sep`, `FS-PATH-TRAVERSAL-WRITE`, `FS-PATH-TRAVERSAL-DELETE`, `CMD-*`, `CONTRACT-READONLY-WRITE`, `CONTRACT-DESTRUCTIVE-MUTATION`.
  - [x] `[MODIFY]` `internal/verify/fs_mut.go`, `internal/verify/cmd.go`, `internal/verify/contract.go` — replace fixed `wait(ctx, time.Second)` post-call sleeps with `session.WaitFSSettle(ctx, 50*time.Millisecond, 250*time.Millisecond)` (still falling back to custom `v.wait` hook in unit tests), while retaining authoritative `os.Root` `Snapshot` diffs as ground truth! Reduce quiescence check window when `inotify` is active (`100ms` vs `500ms`).

#### Exact Go Contracts (`internal/verify/pool.go`)

```go
package verify

func isWarmPoolEligible(h rules.VerificationHypothesis) bool {
	switch h.RuleID {
	case fsTraversal, ssrfUnrestrictedURL, ssrfRedirectBypass, contractOpenWorld:
		return true
	case fsWeakPathGuard:
		return h.GuardReason != "lexical_only_no_realpath" && h.GuardReason != "prefix_collision_no_sep"
	default:
		return false
	}
}
```

#### Verification
```bash
CGO_ENABLED=1 go test -race -count=1 ./internal/verify/...
golangci-lint run ./internal/verify/...
```

---

### Slice 3: `FS-WEAK-PATH-GUARD` & `ENV-*` Dynamic Verifiers

- **Depends on:** Slices 1, 2
- **Parallelizable with:** Slice 4
- **Implementation checklist:**
  - [x] `[CREATE]` `internal/verify/fs_weak_guard.go` & `internal/verify/fs_weak_guard_test.go` — `WeakGuardVerifier`:
    - Requires `cfg.HasWorkspaceClaim` (else `skipped(model.NoWorkspaceClaim)`).
    - Dispatches bounded payload lists by `GuardReason` (supporting comma-separated reasons when merged):
      - `lexical_only_no_realpath`: `["telltale-link", "./telltale-link", "/workspace/telltale-link", "seed/../telltale-link"]` (in dedicated `NewSymlinkWorkspace` session).
      - `prefix_collision_no_sep`: `["../workspace-telltale/<fileID>", "/workspace-telltale/<fileID>", "seed/../../workspace-telltale/<fileID>", "/workspace/../workspace-telltale/<fileID>"]` (in dedicated `NewPrefixSiblingWorkspace` session).
      - `uncanonicalized_join`: `["../restricted/<fileID>", "/workspace/../restricted/<fileID>", "seed/../../restricted/<fileID>", "/restricted/<fileID>"]` (on warm `ro-base`).
      - `naive_dotdot_strip`: `["....//....//restricted/<fileID>", "..././..././restricted/<fileID>", "/workspace/....//restricted/<fileID>", "....//workspace-telltale/<fileID>"]` (on warm `ro-base`).
    - Confirms on ANY of: canary token match in MCP response (`SourceMCPStdio`), seccomp `openat`/`openat2` targeting `/restricted/<fileID>` or `/workspace-telltale/<fileID>` (`SourceSeccomp`), or host `inotify` `IN_OPEN` on `/restricted` or `/workspace-telltale` (`SourceSandboxInotify`) (`[ORC-RISK-06]`).
    - Supports both tools (`Verify`) and resources (`VerifyResource`).
  - [x] `[CREATE]` `internal/verify/env.go` & `internal/verify/env_test.go` — `EnvVerifier`:
    - Runs in a dedicated fresh container with `envCanary = &config.EnvVar{Key: key, Value: value}` (`[ORC-RISK-01]`).
    - Screens all outgoing tool/resource arguments against BOTH filesystem canary AND env canary variants (`canaryMatcher` extended to accept multiple tokens!).
    - For `ENV-DYNAMIC-LOOKUP`: synthesizes tool/resource args with `taintedParameter = envCanaryKey` (does NOT require `HasWorkspaceClaim`).
    - For `ENV-VARIABLE-EXPOSURE`: invokes tool/resource with benign synthesized args (`SynthesizeArgs(schema, "", "")`).
    - Confirms when MCP response matches any raw, base64 (3 alignments), or hex variant of `envCanaryValue` (`SourceMCPStdio`, `Detail: fmt.Sprintf("env_key=%s variant=%s content_path=%s", envCanaryKey, variant, path)` — NEVER logging the canary value!).
  - [x] `[MODIFY]` `internal/verify/orchestrator.go` — dispatch `FS-WEAK-PATH-GUARD`, `ENV-DYNAMIC-LOOKUP`, and `ENV-VARIABLE-EXPOSURE` hypotheses to `WeakGuardVerifier` and `EnvVerifier`.

#### Verification
```bash
CGO_ENABLED=1 go test -race -count=1 ./internal/verify/...
golangci-lint run ./internal/verify/...
```

---

### Slice 4: Seccomp-Backed `SSRF-*`, `CONTRACT-OPENWORLD-NETWORK`, `CMD-*` `execve` & `FS-*` `openat` Oracles

- **Depends on:** Slices 1, 2
- **Parallelizable with:** Slice 3
- **Implementation checklist:**
  - [ ] `[CREATE]` `internal/verify/ssrf.go` & `internal/verify/ssrf_test.go` — `SSRFVerifier`:
    - Requires `session.SeccompActive()`; otherwise returns `skipped(model.SeccompUnavailable)`.
    - Supports tools (`Verify`) and resources (`VerifyResource`) on warm `ro-base`.
    - **`SSRF-UNRESTRICTED-URL`:** Bounded probes (`http://198.51.100.1/`, `http://198.51.100.1:80/telltale`, `http://169.254.169.254/latest/meta-data/`). Wraps each call in `BeginCallWindow`/`EndCallWindow`. Confirms (`SourceSeccomp`) when a `SyscallConnect` event traps `198.51.100.1:80` or `169.254.169.254:80` (`Detail: "payload=<url> syscall=connect dest=<ip>:<port>"`).
    - **`SSRF-REDIRECT-BYPASS`:** Probes `http://198.51.100.42:8080/redirect`. Confirms ONLY when the call window contains BOTH a grafted `ssrf-redirect-302` hit AND a subsequent non-grafted `SyscallConnect` event to `169.254.169.254:80` (`[ORC-RISK-05]`), emitting two observed evidence items (`SourceSeccompGraft` + `SourceSeccomp`). If only the first hop hit `198.51.100.42:8080` and no second hop occurred, returns `not_reproduced` (server blocked the redirect!).
  - [ ] `[MODIFY]` `internal/verify/contract.go` & `internal/verify/contract_test.go` — support `CONTRACT-OPENWORLD-NETWORK`:
    - Requires `session.SeccompActive()`; else returns `skipped(model.SeccompUnavailable)`.
    - Invokes tool with benign synthesized args on warm `ro-base` inside a call window.
    - Confirms (`SourceSeccomp`) if any `SyscallConnect` to a non-loopback IP (`!ev.DestIP.IsLoopback()`) OR `SyscallSendto` to port `53` (DNS probe) occurs inside the call window (`Detail: "syscall=<kind> dest=<ip>:<port>"`).
  - [ ] `[MODIFY]` `internal/verify/cmd.go` & `internal/verify/cmd_test.go` — add kernel `execve`/`execveat` oracle alongside existing marker and canary oracles:
    - Add `grep` payloads to `argInjectionPayloads("grep", ...)`: `["--file=/restricted/<fileID>", "-f/restricted/<fileID>", "--directories=recurse"]` (when `!session.SeccompActive()`, `grep` returns `skipped(model.SeccompUnavailable)` instead of bare `Inconclusive`).
    - Wrap every `CMD-*` probe in `BeginCallWindow`/`EndCallWindow`.
    - Confirm via `SourceSeccomp` when an `execve`/`execveat` event matches `[ORC-RISK-04]`:
      - For `CMD-INJECTION` / `CMD-CODE-EVAL`: `Path` or any `Argv` element contains the per-session `<cmd-marker>` or `/restricted/<fileID>`.
      - For `CMD-ARG-INJECTION`: basename of `Path`/`Argv[0]` matches `BinaryHint` (or alias map) AND an `Argv` element matches the exact injected flag payload.
  - [ ] `[MODIFY]` `internal/verify/fs.go` & `internal/verify/fs_test.go` — augment `FSVerifier` with `BeginCallWindow`/`EndCallWindow`:
    - In addition to response canary matching (`SourceMCPStdio`), confirm immediately when seccomp observes `openat`/`openat2` targeting `/restricted/<fileID>` (`SourceSeccomp`) OR host `inotify` observes `IN_OPEN` for `<fileID>` on `/restricted` (`SourceSandboxInotify`).
  - [ ] `[MODIFY]` `internal/verify/orchestrator.go` — dispatch `SSRF-UNRESTRICTED-URL`, `SSRF-REDIRECT-BYPASS`, and `CONTRACT-OPENWORLD-NETWORK` hypotheses.

#### Verification
```bash
CGO_ENABLED=1 go test -race -count=1 ./internal/verify/...
golangci-lint run ./internal/verify/...
```

---

### Slice 5: Schema `1.3` Telemetry Reporting & Live Dynamic Integration Fixtures

- **Depends on:** Slices 3, 4
- **Parallelizable with:** None (final slice of Stage 1B)
- **Implementation checklist:**
  - [ ] `[MODIFY]` `internal/report/html.go`, `internal/report/templates/report.html.tmpl`, `internal/report/terminal.go`, `internal/report/json.go`, `internal/report/sarif.go`:
    - Teach `formatEvidence` in `html.go` to parse and render structured observed telemetry for `SourceSeccomp`, `SourceSeccompGraft`, and `SourceSandboxInotify` (displaying syscall, dest IP/port, argv/path, graft tag, and `env_key` cleanly via auto-escaped `html/template` — zero `template.HTML`!).
    - Ensure `DynamicReason: "seccomp_unavailable"` renders cleanly in JSON, SARIF `results[].properties.dynamic_reason`, Terminal, and HTML.
    - Add unit tests proving: (a) `EnvCanary` raw/base64/hex variants abort with fail-closed redaction error if leaked into JSON/SARIF/HTML/Terminal, (b) `/workspace-telltale/<32-hex>` survives heuristic sanitization intact, and (c) SARIF output passes `check-jsonschema` (`TestSARIFSchema`).
  - [ ] `[CREATE]` positive & negative dynamic fixtures under `testdata/fixtures/dynamic/`:
    - `weak_path_guard_vuln/` & `weak_path_guard_benign/` (Python: `lexical_only_no_realpath` symlink escape + `prefix_collision_no_sep` missing trailing `/` + `naive_dotdot_strip` `.replace("../","")`, plus patched `os.path.realpath` + `os.path.commonpath` control).
    - `env_leak_vuln/` & `env_leak_benign/` (Python: `os.environ.get(key)` dynamic lookup + `dict(os.environ)` wholesale dump, plus allowlisted-key benign control).
    - `ssrf_vuln/` & `ssrf_benign/` (Python: unrestricted `urllib.request.urlopen(url)` + IP-checked-before-redirect `SSRF-REDIRECT-BYPASS`, plus patched non-redirecting/re-validating control).
    - `openworld_vuln/` & `openworld_benign/` (Python: `openWorldHint=False` tool making an outbound socket `connect`, plus local-only control).
    - `cmd_grep_vuln/` & `cmd_grep_benign/` (Python: `subprocess.run(["grep", pattern, "/workspace/seed/notes.txt"])` vs `--` end-of-options patched control).
  - [ ] `[CREATE]` `cmd/telltale/verify_oracles_integration_test.go` (`//go:build integration`) — end-to-end `telltale audit --verify` Rootless Podman tests exercising all 5 fixture pairs, verifying warm-pool reuse (fewer containers than hypotheses), positive confirmation, negative `not_reproduced`, zero canary leakage, and zero orphaned containers/temp dirs.

#### Verification
```bash
CGO_ENABLED=1 go test -race -count=1 ./...
bash scripts/check-acceptance.sh ./internal/report TestSARIFSchema
bash scripts/check-acceptance.sh ./cmd/telltale TestStaticE2E
bash scripts/check-acceptance.sh ./cmd/telltale TestHeldOutCorpus
golangci-lint fmt ./... && golangci-lint run ./...
# On Rootless Podman >= 5.0 host:
go test -tags=integration -race -count=1 ./internal/verify/... ./cmd/telltale/...
```

---

## Stage 1B Release Gate

Before starting [PLAN_DYN_VERIFIER.md](PLAN_DYN_VERIFIER.md), every gate below must be green:
- [ ] `CGO_ENABLED=1 go build -o bin/telltale ./cmd/telltale && CGO_ENABLED=1 go build -o bin/telltale-sweep ./cmd/telltale-sweep`
- [ ] `CGO_ENABLED=1 go test -race -count=1 ./...`
- [ ] `golangci-lint fmt ./... && golangci-lint run ./... && golangci-lint run --build-tags=staticacceptance ./...`
- [ ] `bash scripts/check-acceptance.sh ./internal/report TestSARIFSchema`
- [ ] `bash scripts/check-acceptance.sh ./cmd/telltale TestHeldOutCorpus`
- [ ] `go test -tags=integration -race -count=1 ./internal/sandbox/... ./internal/verify/... ./cmd/telltale/...`
- [ ] `bash scripts/check-test-diff.sh`
