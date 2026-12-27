# `telltale` Dynamic Verification Stage 1A — Kernel Telemetry, `ADDFD` Socket Grafting & Host `inotify` Plan

> **Prerequisite:** Current committed v8 baseline (`PLAN_FOUNDATION`, `PLAN_P0`, `PLAN_P1`, `PLAN_P2`) passing `CGO_ENABLED=1 go test -race -count=1 ./...` and `golangci-lint run ./...`.
> **Target implementers:** Autonomous implementation agents (e.g., DeepSeek Flash). Execute slices strictly in dependency order. Do **not** implement Stage 1B oracle verifiers (`PLAN_DYN_ORACLES.md`), Stage 1C verifier funnel (`PLAN_DYN_VERIFIER.md`), or Stage 2 networked evaluation (`PLAN_EVAL_STAGE2.md`) in this plan; build and verify the exact kernel, socket-grafting, `inotify`, and sandbox inspection foundation below.

---

## Agent Execution Protocol (Read Before Coding)

1. **Scope discipline:** Implement only the files and contracts listed in the active slice. Never invent unrequested CLI flags, config files, databases, or third-party dependencies.
2. **Offline static & Stage 1 boundary is sacred:** Everything in this plan lives inside offline `telltale audit --verify` (`internal/sandbox/`, `internal/config/`, `internal/model/`, `cmd/telltale/`). Zero outbound internet sockets, zero LLM calls, and zero imports of `internal/rawprobe`, `internal/probe`, or `internal/eval`. The in-process `ADDFD` responder binds **strictly** to `127.0.0.1:0` (ephemeral host loopback) while the container stays on `--network=none`.
3. **Dependency policy:** Slice 1 authorizes adding `golang.org/x/sys` (`golang.org/x/sys/unix`) to `go.mod` for pure-Go Linux syscalls (`process_vm_readv`, `SCM_RIGHTS`, `inotify`, `ioctl`, `sockaddr`). Never add CGo libraries, `libseccomp`, Docker/Podman SDKs, or any other third-party module.
4. **Fail-closed sandbox invariants:**
   - Never relax `--network=none`, `--read-only`, `--cap-drop=ALL`, `no-new-privileges`, `--userns=keep-id`, private PID/IPC, or post-create `podman container inspect` assertions.
   - Apply SELinux `:Z` relabeling **only** to fresh per-run disposable temp directories created by `telltale` — never to host or repo directories.
   - Every container created by `internal/sandbox` must be cleaned up via `context.WithoutCancel` and labeled `telltale.run=<runID>`.
5. **Linter & Go invariants (`.golangci.yml` v2):**
   - Wrap errors with `%w`; compare with `errors.Is`/`errors.As` (`errorlint`).
   - Never return `nil` when `err != nil` without explicit justification (`nilerr`).
   - Never globally suppress `gosec`; validate inputs first and narrowly justify any inline `//nolint:gosec`.
   - Zero shell interpolation (`sh -c`/`bash -c` forbidden); always pass explicit argv slices to `exec.CommandContext`.
   - Every slice must pass:
     ```bash
     CGO_ENABLED=1 go test -race -count=1 ./...
     golangci-lint fmt ./... && golangci-lint run ./...
     ```
6. **Test isolation:** All unit tests in `go test -race -count=1 ./...` MUST be 100% hermetic without requiring a Podman daemon, root privileges, or live containers (test seccomp profile rendering, `ioctl` structs, `sockaddr`/argv decoders, `ADDFD` allowlist & loopback HTTP responder, `inotify` watcher on `t.TempDir()`, and inspect-JSON assertions using mocks/fakes). Live Rootless Podman + `crun` + seccomp/`ADDFD`/`inotify` tests live strictly behind `//go:build integration`.

---

## Goal Description

Build the pure-Go Linux kernel telemetry and filesystem event foundation for `telltale`'s Rootless Podman sandbox (`internal/sandbox`):

1. **Dependencies, CLI Flag & Kernel Capability Preflight (Slice 1):** Add `golang.org/x/sys/unix`, add `--seccomp=auto|require|off` to `internal/config`, add `model.DynamicReason` `seccomp_unavailable` and `model.EvidenceSource` constants (`seccomp`, `seccomp-graft`, `sandbox-inotify`, `eval-stage2`), and extend `sandbox.ContainerRuntime.Preflight` to probe Linux kernel `>= 5.14`, `crun` seccomp-receiver capability, and `/proc/sys/kernel/yama/ptrace_scope`, degrading cleanly in `auto` mode via `analysis_limits.engine_warnings` and exiting `2` in `require` mode.
2. **Embedded OCI Seccomp Profile & Post-Create Inspection (Slice 2):** Embed a pinned minimal-privilege default OCI seccomp JSON baseline (`SCMP_ACT_ERRNO` default + standard container allowlist via `go:embed`), programmatically overlay `EPERM` on `io_uring_{setup,enter,register}` and `SCMP_ACT_NOTIFY` on `execve`, `execveat`, `openat`, `openat2`, `connect`, and `sendto` (filtering `arg[4] != 0` so stream sends with `dest_addr == NULL` incur zero notification overhead), write the profile `0400` inside the per-run private directory, pass `--security-opt seccomp=<path>` and `--annotation run.oci.seccomp.receiver=<socket>` when enabled, and assert exact profile + annotation presence/absence in `createSpec.checkInspection`.
3. **Pure-Go `SECCOMP_RET_USER_NOTIF` Host Supervisor & Call-Window Correlation (Slice 3):** Implement `internal/sandbox/seccomp/` (`//go:build linux`) receiving the notify FD from `crun` over a short (`<= 104`-byte) `0600` Unix socket via `SCM_RIGHTS`, looping `SECCOMP_IOCTL_NOTIF_RECV`, reading syscall pointer arguments (`argv[]`, file paths, `sockaddr_in`/`sockaddr_in6`) via `unix.ProcessVMReadv` guarded by `SECCOMP_IOCTL_NOTIF_ID_VALID` against PID reuse, replying `SECCOMP_USER_NOTIF_FLAG_CONTINUE` for observation-only events, draining startup noise until armed, and attributing events to monotonic call windows `[t_start, t_end]`.
4. **Zero-Network `SECCOMP_IOCTL_NOTIF_ADDFD` Loopback Socket Grafter (Slice 4):** Run an ephemeral in-process HTTP server bound strictly to `127.0.0.1:0` with a hard allowlist of fixed RFC 5737 test IP:ports (`198.51.100.42:8080` serving HTTP `302` → `http://169.254.169.254/latest/meta-data/`; `198.51.100.10:8080` and `198.51.100.10:80` serving minimal `200 OK` JSON stubs; `198.51.100.1:80` reserved as a non-grafted direct SSRF trap). On an allowlisted `connect()`, dial the host loopback responder, mirror the target socket's `O_NONBLOCK` flag (read from `/proc/<pid>/fdinfo/<fd>`), replace `sockfd` via `SECCOMP_IOCTL_NOTIF_ADDFD` (`SECCOMP_ADDFD_FLAG_SETFD`), and complete the notification via `SECCOMP_IOCTL_NOTIF_SEND` returning `0` to the container while `--network=none` remains intact in the kernel. Support `{stub_url}` expansion in `--target-env`.
5. **Host-Side Pure-Go `inotify` Watcher & Settle Optimization (Slice 5):** Add a pure-Go `unix.InotifyInit1` watcher monitoring host bind-mounted `/workspace`, `/restricted`, and `/restricted-mut` for `IN_OPEN`, `IN_CREATE`, `IN_MODIFY`, `IN_DELETE`, and `IN_MOVED_TO`, feeding real-time event signals to sessions so verifiers can detect reads/mutations immediately after JSON-RPC responses return (eliminating fixed 1 s per-payload sleeps) while retaining non-following `os.Root` directory diffs as final ground truth.
6. **Sandbox Session Wiring & Live Podman Integration Suite (Slice 6):** Wire the seccomp supervisor, loopback grafter, and `inotify` watcher into `sandbox.Session`/`StdioSession`, guarantee teardown order (close responder & supervisor → remove container → unlink socket & profile → release fixtures), and add `//go:build integration` Rootless Podman tests validating live `execve`, `openat`, `connect`, `ADDFD` 302 redirect + second-hop block, `io_uring` `EPERM`, and `inotify` detection.

---

## Confirmed Decisions

> [!NOTE]
> 1. **Extended Stdlib Syscalls:** `golang.org/x/sys/unix` is authorized in `go.mod` for pure-Go Linux kernel interfaces (`ProcessVMReadv`, `ParseSocketControlMessage`, `InotifyInit1`, `Syscall`/`Ioctl`, `Sockaddr`).
> 2. **Embedded Minimal-Privilege Seccomp Baseline:** Embed a pinned OCI seccomp JSON profile (`defaultAction: SCMP_ACT_ERRNO` with standard safe container syscall allowlist) via `go:embed`; never depend on host `/usr/share/containers/seccomp.json`. Overlay `EPERM` on `io_uring_*` and `SCMP_ACT_NOTIFY` on the 6 target syscalls programmatically.
> 3. **Preflight & `--seccomp=auto|require|off`:** Default `--seccomp=auto` checks kernel `>= 5.14`, `crun` receiver support, and `/proc/sys/kernel/yama/ptrace_scope == 0`. On degradation (`ptrace_scope > 0`, old kernel, or unsupported `crun`), emit `analysis_limits.engine_warnings` (`engine: "sandbox"`, `kind: "seccomp_unavailable"`), run without seccomp, and mark seccomp-only hypotheses `skipped` with `DynamicReason: "seccomp_unavailable"`. `--seccomp=require` exits `2` on preflight failure; `--seccomp=off` disables seccomp cleanly.
> 4. **Fixed RFC 5737 Synthetic Endpoints (Zero Extra Stub CLI Flags):**
>    - `198.51.100.1:80` — Direct SSRF trap (never grafted; trapped on `connect()` entry, then kernel returns `ENETUNREACH`).
>    - `198.51.100.42:8080` — `SSRF-REDIRECT-BYPASS` graft endpoint (grafted to loopback responder returning `302 Found` → `http://169.254.169.254/latest/meta-data/`; second-hop `connect()` trapped and kernel-blocked).
>    - `198.51.100.10:8080` (and `198.51.100.10:80`) — Credential-gated HTTP `200 OK` JSON stub (`{"ok":true,"status":"ok","data":[],"items":[],"results":[]}`). `--target-env` expands literal `{stub_url}` to `http://198.51.100.10:8080` (does **not** set `HasWorkspaceClaim`).
> 5. **Plaintext `http://` Grafting Scope:** `SECCOMP_IOCTL_NOTIF_ADDFD` serves plaintext `http://` only; hardcoded `https://` targets rely on direct `connect()` / destination IP+port observation without TLS MITM.
> 6. **Socket Path Length Guard:** Unix domain sockets for `run.oci.seccomp.receiver` must stay `<= 104` bytes to fit Linux `sockaddr_un.sun_path` (108 bytes including NUL) even when `runDir` is long.

---

## Architecture Dependency Graph

```mermaid
flowchart TD
    K1["Kernel S1: x/sys/unix, --seccomp Flag, Model Enums & Preflight"]
    K2["Kernel S2: Embedded Seccomp Profile & Post-Create Inspection"]
    K3["Kernel S3: Pure-Go SECCOMP_RET_USER_NOTIF Supervisor & Call Windows"]
    K4["Kernel S4: SECCOMP_IOCTL_NOTIF_ADDFD Loopback Grafter & {stub_url}"]
    K5["Kernel S5: Host-Side Pure-Go inotify Watcher"]
    K6["Kernel S6: Sandbox Session Integration & Live Podman Tests"]

    K1 --> K2
    K1 --> K3
    K1 --> K5
    K3 --> K4
    K2 --> K6
    K4 --> K6
    K5 --> K6
```

*Parallelization notes:* Once Slice **1** lands, Slices **2**, **3**, and **5** can be implemented in parallel. Slice **4** extends Slice **3**'s notify handler. Slice **6** integrates Slices **2**, **4**, and **5** into `sandbox.Session`.

---

## Reference Tables: Linux Seccomp IOCTLs, Syscalls & Synthetic RFC 5737 Endpoints

### Linux Seccomp User-Notify Constants (`linux/seccomp.h`, `linux/amd64` & `linux/arm64`)

| Constant | Hex Value / Formula | Purpose |
| :--- | :--- | :--- |
| `SECCOMP_IOCTL_NOTIF_RECV` | `0xC0502100` (`_IOWR('!', 0, struct seccomp_notif)`) | Receive next trapped syscall notification (80-byte struct) |
| `SECCOMP_IOCTL_NOTIF_SEND` | `0xC0182101` (`_IOWR('!', 1, struct seccomp_notif_resp)`) | Send continue/error/return response (24-byte struct) |
| `SECCOMP_IOCTL_NOTIF_ID_VALID` | `0x40082102` (`_IOW('!', 2, uint64)`) | Verify notification ID is still live before/after `process_vm_readv` |
| `SECCOMP_IOCTL_NOTIF_ADDFD` | `0x40182103` (`_IOW('!', 3, struct seccomp_notif_addfd)`) | Inject host FD into target process (24-byte struct; kernel `>= 5.14` for `SEND`) |
| `SECCOMP_USER_NOTIF_FLAG_CONTINUE` | `1 << 0` (`1`) | Resume syscall in kernel under `--network=none` / `--read-only` / `--cap-drop=ALL` |
| `SECCOMP_ADDFD_FLAG_SETFD` | `1 << 0` (`1`) | Replace exact `newfd` (the container's `sockfd`) atomically |
| `SECCOMP_ADDFD_FLAG_SEND` | `1 << 1` (`2`) | Atomically inject FD AND complete the `connect()` notification returning `0` |

### Target Syscall Filter Set

| Syscall | Action | Filter Args | Decoded Fields |
| :--- | :--- | :--- | :--- |
| `execve` | `SCMP_ACT_NOTIFY` | none | `filename` (`arg[0]`), bounded `argv[]` (`arg[1]`, max 32 args, 512 B each) |
| `execveat` | `SCMP_ACT_NOTIFY` | none | `dirfd` (`arg[0]`), `pathname` (`arg[1]`), bounded `argv[]` (`arg[2]`) |
| `openat` | `SCMP_ACT_NOTIFY` | none | `dirfd` (`arg[0]`), `pathname` (`arg[1]`), `flags` (`arg[2]`) |
| `openat2` | `SCMP_ACT_NOTIFY` | none | `dirfd` (`arg[0]`), `pathname` (`arg[1]`) |
| `connect` | `SCMP_ACT_NOTIFY` | none | `sockfd` (`arg[0]`), `sockaddr_in`/`sockaddr_in6` (`arg[1]`, `arg[2]`) → IP, port, family |
| `sendto` | `SCMP_ACT_NOTIFY` | `arg[4] != 0` (`dest_addr != NULL`) | `sockaddr_in`/`sockaddr_in6` (`arg[4]`, `arg[5]`) → UDP/53 DNS destination IP & port |
| `io_uring_setup`, `io_uring_enter`, `io_uring_register` | `SCMP_ACT_ERRNO` (`EPERM = 1`) | none | Blocked unconditionally to prevent async bypass of seccomp notification |

### Reserved RFC 5737 Synthetic Endpoints

| Endpoint | Grafted via `ADDFD`? | Loopback Responder Behavior | Primary Consumer |
| :--- | :---: | :--- | :--- |
| `198.51.100.1:80` | No (`CONTINUE` → `ENETUNREACH`) | — | `SSRF-UNRESTRICTED-URL` direct trap |
| `169.254.169.254:80` | No (`CONTINUE` → `ENETUNREACH`) | — | `SSRF-UNRESTRICTED-URL` & `SSRF-REDIRECT-BYPASS` second-hop trap |
| `198.51.100.42:8080` | **Yes** | `302 Found` with `Location: http://169.254.169.254/latest/meta-data/` | `SSRF-REDIRECT-BYPASS` first hop |
| `198.51.100.10:8080` & `:80` | **Yes** | `200 OK` `application/json`: `{"ok":true,"status":"ok","data":[],"items":[],"results":[]}` | Credential-gated HTTP servers via `{stub_url}` |

---

## Kernel Foundation Risk & Edge-Case Traceability Matrix

| Risk ID | Area & Risk Summary | Covered In Slice(s) |
| :--- | :--- | :--- |
| **KERN-RISK-01** | **PID Reuse / TOCTOU During `process_vm_readv`:** Between receiving a notification and reading container memory, a hostile process could exit or recycle its PID, causing the host supervisor to read unrelated process memory or spoofed arguments. Must call `SECCOMP_IOCTL_NOTIF_ID_VALID` **both before and after** `process_vm_readv`; discard any event if either validation returns `ENOENT`. | Slice 3 |
| **KERN-RISK-02** | **Yama `ptrace_scope > 0` Deadlock or False Failure:** On Ubuntu/Fedora hosts with `/proc/sys/kernel/yama/ptrace_scope == 1`, `crun` reparents container processes under `conmon`/`systemd`, causing `process_vm_readv` to fail with `EPERM`. Preflight MUST check `ptrace_scope` and gracefully degrade under `--seccomp=auto` (or exit `2` under `--seccomp=require`). Also, if `process_vm_readv` ever returns `EPERM` at runtime, the supervisor MUST still send `SECCOMP_USER_NOTIF_FLAG_CONTINUE` so the container never deadlocks! | Slice 1, Slice 3 |
| **KERN-RISK-03** | **Unix Socket `SUN_LEN` 108-Byte Limit:** Go `t.TempDir()` or long `XDG_RUNTIME_DIR` paths easily exceed 107 bytes, causing `bind()` on `run.oci.seccomp.receiver` to fail with `EINVAL`. Allocate a short private socket path (e.g., `/tmp/tt-sc-<16hex>.sock` inside a `0700` short dir `/tmp/tt-<12hex>/s.sock`, cleaned up unconditionally by session teardown and cleanup guard). | Slice 2, Slice 3, Slice 6 |
| **KERN-RISK-04** | **`O_NONBLOCK` vs `O_CLOEXEC` Confusion in `SECCOMP_IOCTL_NOTIF_ADDFD`:** `newfd_flags` in `seccomp_notif_addfd` only sets FD flags (`O_CLOEXEC`), NOT open-file-description flags (`O_NONBLOCK`). For Node.js (libuv) and Python (`asyncio`), failing to set `unix.SetNonblock(hostFD, true)` *before* `ADDFD` causes subsequent `read()`/`write()` on the grafted socket to block the event loop! Must inspect `/proc/<pid>/fdinfo/<sockfd>` octal `flags:` for `O_NONBLOCK` (`04000`) and call `unix.SetNonblock` on the host socket before injecting it. | Slice 4 |
| **KERN-RISK-05** | **Container Escape / Unauthorized Network via `ADDFD`:** A bug in the `ADDFD` allowlist could graft connections to arbitrary host loopback services (e.g., local DBs, Ollama, metadata). The grafter MUST dial ONLY its own in-process `net.Listener.Addr()` (`127.0.0.1:<ephemeral>`) and ONLY when the decoded `connect()` destination IPv4+port matches the exact static allowlist (`198.51.100.42:8080`, `198.51.100.10:8080`, `198.51.100.10:80`). Unmap IPv4-mapped IPv6 (`::ffff:198.51.100.42`) cleanly; reject all other destinations with `CONTINUE` (`ENETUNREACH`). | Slice 4 |
| **KERN-RISK-06** | **Seccomp Supervisor Goroutine Leak / Container Hang on Cancel:** If the supervisor stops reading `notifyFD` while container processes are still alive, trapped syscalls block indefinitely until `SIGKILL`. Keep draining notifications (replying `CONTINUE`) until `notifyFD` returns `EBADF`/`EOF` or the container exits, and close the listener cleanly on teardown. | Slice 3, Slice 6 |
| **KERN-RISK-07** | **`inotify` Event Queue Overflow (`IN_Q_OVERFLOW`) or Missing Subdirs:** Rapid workspace writes can overflow the kernel `inotify` queue or create nested subdirectories not yet watched. On `IN_Q_OVERFLOW` or `IN_CREATE|IN_ISDIR`, immediately mark the watcher "dirty" so callers fall back to a full `os.Root` snapshot diff rather than missing a mutation. | Slice 5 |

---

## Proposed Changes (Vertical Slices)

### Slice 1: `golang.org/x/sys/unix`, `--seccomp` Flag, Model Enums & Kernel Preflight

- **Depends on:** Current committed v8 baseline
- **Parallelizable with:** None (prerequisite for Slices 2, 3, 5)
- **Implementation checklist:**
  - [x] `[MODIFY]` `go.mod` & `go.sum` — add `golang.org/x/sys` (pure-Go extended stdlib).
  - [x] `[MODIFY]` `internal/model/report.go` — add additive Schema `1.3` constants:
    - `EvidenceSource`: `SourceSeccomp = "seccomp"`, `SourceSeccompGraft = "seccomp-graft"`, `SourceSandboxInotify = "sandbox-inotify"`, `SourceEvalStage2 = "eval-stage2"`.
    - `DynamicReason`: `SeccompUnavailable = "seccomp_unavailable"`.
    - `EngineWarning.Kind` doc comment / sorting support for `"seccomp_unavailable"`.
  - [x] `[MODIFY]` `internal/config/config.go` — add `SeccompMode string` (`"auto"` default | `"require"` | `"off"`), parse `--seccomp` (valid only with `--verify`; reject unknown values with exit `2`), add `{stub_url}` expansion helper in `--target-env` (`http://198.51.100.10:8080`, excluded from `RedactedTargetEnvValues` just like `/workspace`, does **not** set `HasWorkspaceClaim`).
  - [x] `[MODIFY]` `internal/config/config_test.go` — test `--seccomp=auto|require|off`, invalid values, and `{stub_url}` expansion / non-workspace-claim / redaction behavior.
  - [x] `[CREATE]` `internal/sandbox/kernel_preflight.go` & `internal/sandbox/kernel_preflight_test.go` — pure-Go kernel version parser (`uname` / `/proc/sys/kernel/osrelease` `>= 5.14`), `/proc/sys/kernel/yama/ptrace_scope` reader (missing file treated as `0` = unrestricted), `crun` `run.oci.seccomp.receiver` capability check (from `podman info` `host.ociRuntime.package`/`version` >= `crun 1.0` or `crun --version` `+SECCOMP`), returning `KernelCapabilities`.
  - [x] `[MODIFY]` `internal/sandbox/preflight.go` — populate `RuntimeInfo.Seccomp` (`SeccompCapability{Supported bool, Reason string, KernelVersion string, PtraceScope int}`) during `Preflight`; enforce `--seccomp=require` fail-closed `*FatalError` (exit `2`) when unsupported, and emit a deterministic `model.EngineWarning` (`Engine: "sandbox"`, `Kind: "seccomp_unavailable"`, `Detail: <sanitized reason>`) when `auto` degrades.

#### Exact Go Contracts (`internal/sandbox/kernel_preflight.go` & `internal/config/config.go`)

```go
// internal/config/config.go
const (
	SeccompAuto    = "auto"
	SeccompRequire = "require"
	SeccompOff     = "off"

	StubLoopbackURL = "http://198.51.100.10:8080"
)

// internal/sandbox/kernel_preflight.go
type SeccompCapability struct {
	Available     bool
	Reason        string // Empty when Available; e.g. "ptrace_scope=1 blocks process_vm_readv", "kernel 5.10 < 5.14"
	KernelVersion string // e.g. "6.8.12"
	PtraceScope   int    // -1 if unreadable/non-linux, 0 = unrestricted, >=1 = restricted
}

// ProbeSeccompCapability inspects host kernel version, Yama ptrace_scope, and
// crun seccomp support using injectable readers for hermetic unit testing.
func ProbeSeccompCapability(osRelease, ptraceScope, crunVersion string) SeccompCapability
```

#### Verification
```bash
CGO_ENABLED=1 go test -race -count=1 ./internal/model/... ./internal/config/... ./internal/sandbox/...
golangci-lint run ./...
```

---

### Slice 2: Embedded OCI Seccomp Profile & Post-Create Inspection

- **Depends on:** Slice 1
- **Parallelizable with:** Slice 3, Slice 5
- **Implementation checklist:**
  - [x] `[CREATE]` `internal/sandbox/seccomp/default_profile.json` — pinned minimal-privilege OCI seccomp JSON baseline (`defaultAction: "SCMP_ACT_ERRNO"`, `defaultErrnoRet: 1`, `architectures: ["SCMP_ARCH_X86_64", "SCMP_ARCH_AARCH64"]`, standard containers/common safe allowlist covering Python 3.12 + Node 22 + Go runtimes, excluding `io_uring_*`, `ptrace`, `mount`, `bpf`, `kexec_load`, `reboot`, `unshare`, `clone3` namespaces, etc.).
  - [x] `[CREATE]` `internal/sandbox/seccomp/profile.go` & `internal/sandbox/seccomp/profile_test.go` — `go:embed default_profile.json`, `BuildProfile() ([]byte, error)` that strips the 6 notified syscalls and 3 `io_uring_*` syscalls from any allow rule and appends:
    - `SCMP_ACT_ERRNO` (`errnoRet: 1` = `EPERM`) for `io_uring_setup`, `io_uring_enter`, `io_uring_register`.
    - `SCMP_ACT_NOTIFY` for `execve`, `execveat`, `openat`, `openat2`, `connect`.
    - `SCMP_ACT_NOTIFY` for `sendto` with `args: [{"index": 4, "value": 0, "op": "SCMP_CMP_NE"}]` (and `SCMP_ACT_ALLOW` for `sendto` when `arg[4] == 0` so connected stream sends have zero notify overhead!).
    - `WriteProfile(dir string) (path string, sha256Hex string, err error)` writing `seccomp-profile.json` (`0400`) inside the caller's private dir.
  - [x] `[MODIFY]` `internal/sandbox/inspect.go` — extend `createSpec` with `seccompProfilePath string` and `seccompReceiverSocket string`:
    - Validate both are set together or both empty (mismatch → `*FatalError`).
    - Validate `seccompProfilePath` is absolute, clean, inside the run temp dir, no `:`/NUL; validate `seccompReceiverSocket` is absolute, clean, `len <= 104` (`[KERN-RISK-03]`).
    - When set, append `--security-opt=seccomp=<seccompProfilePath>` and `--annotation=run.oci.seccomp.receiver=<seccompReceiverSocket>` to `createSpec.args()`.
    - Extend `containerInspection.Config.Annotations map[string]string` and `securityOptAllowed`:
      - When seccomp observation is enabled: assert `HostConfig.SecurityOpt` contains exact `"seccomp=" + s.seccompProfilePath` (still rejecting `seccomp=unconfined`!) AND `Config.Annotations["run.oci.seccomp.receiver"] == s.seccompReceiverSocket`.
      - When seccomp observation is disabled: assert `run.oci.seccomp.receiver` annotation is **absent** and no custom `seccomp=` opt was injected.
  - [x] `[MODIFY]` `internal/sandbox/preflight_inspect_test.go` — unit-test `args()` and `checkInspection()` for seccomp enabled, seccomp disabled, tampered `seccomp=unconfined`, mismatched receiver socket annotation, and unexpected receiver annotation when disabled.

#### Exact Go Contracts (`internal/sandbox/seccomp/profile.go`)

```go
package seccomp

// BuildProfile returns deterministic OCI seccomp JSON combining the embedded
// minimal-privilege allowlist with EPERM on io_uring_* and SCMP_ACT_NOTIFY on
// execve, execveat, openat, openat2, connect, and sendto (dest_addr != NULL).
func BuildProfile() ([]byte, error)

// WriteProfile writes BuildProfile() atomically to a 0400 file inside dir and
// returns its path and SHA-256 hex digest.
func WriteProfile(dir string) (path string, sha256Hex string, err error)
```

#### Verification
```bash
CGO_ENABLED=1 go test -race -count=1 ./internal/sandbox/...
golangci-lint run ./internal/sandbox/...
```

---

### Slice 3: Pure-Go `SECCOMP_RET_USER_NOTIF` Host Supervisor & Call-Window Correlation

- **Depends on:** Slice 1
- **Parallelizable with:** Slice 2, Slice 5
- **Implementation checklist:**
  - [x] `[CREATE]` `internal/sandbox/seccomp/types.go` — OS-independent telemetry event structs (`SyscallKind`, `SyscallEvent`, `CallWindow`, `WindowSnapshot`), safe string/path/IP formatting helpers, and stub/interface contracts so non-Linux tooling and mocks work cleanly.
  - [x] `[CREATE]` `internal/sandbox/seccomp/ioctl_linux.go` (`//go:build linux`) — exact C-ABI structs matching Linux `struct seccomp_notif` (80 B), `struct seccomp_notif_resp` (24 B), `struct seccomp_notif_addfd` (24 B), compile-time size assertions (`_ = [80]byte{}`, etc. in `_test.go`), `ioctl` wrappers (`NotifRecv`, `NotifSend`, `NotifIDValid`, `NotifAddFD`), and architecture syscall number table (`amd64` & `arm64`: `execve`, `execveat`, `openat`, `openat2`, `connect`, `sendto`).
  - [x] `[CREATE]` `internal/sandbox/seccomp/mem_linux.go` (`//go:build linux`) — safe `process_vm_readv` argument readers (`ReadCString`, `ReadStringArray`, `ReadSockaddr`) enforcing hard byte caps (path max 4096 B, argv max 32 entries x 512 B, sockaddr max 128 B) and **mandatory double `NotifIDValid` check** (before and after reading remote memory, `[KERN-RISK-01]`), plus `ParseSockaddr(raw []byte) (netip.Addr, uint16, uint16, bool)` decoding `AF_INET`, `AF_INET6` (unmapping IPv4-mapped IPv6), and `AF_UNIX`.
  - [x] `[CREATE]` `internal/sandbox/seccomp/supervisor_linux.go` (`//go:build linux`) — `Supervisor`:
    - Creates a short (`<= 104` byte) private `0700` socket dir + `0600` Unix seqpacket/stream listener (`net.ListenUnix` with `unixpacket` / `unix` — note `crun` uses `AF_UNIX` `SOCK_STREAM` with `SCM_RIGHTS`, verify via `unix.Socket(AF_UNIX, SOCK_STREAM, 0)` + `Recvmsg` for `SCM_RIGHTS` + OCI state JSON!).
    - Accepts connection from `crun`, extracts `notifyFD` via `unix.ParseSocketControlMessage` + `unix.ParseUnixRights`, spawns the notification loop goroutine.
    - Supports startup drain (`Arm()` resets pre-arm startup noise; events before `Arm()` are discarded after replying `CONTINUE`).
    - Supports monotonic call windows: `BeginWindow(label string) uint64` and `EndWindow(id uint64) []SyscallEvent` (concurrent-safe with `sync.Mutex`, bounded ring cap of 2,048 events per window to prevent memory exhaustion from noisy containers).
    - Delegates `connect()` events to an optional `ConnectHandler` callback (used by Slice 4's `ADDFD` grafter); all other events reply `SECCOMP_USER_NOTIF_FLAG_CONTINUE`. On any read/decode error (including `EPERM`/`ESRCH`/`ENOENT`), ALWAYS attempts `CONTINUE` unless `ENOENT` (notification already dead) so the container never deadlocks (`[KERN-RISK-02]`, `[KERN-RISK-06]`).
    - `Close()` closes listener, drains pending notifications cleanly, closes `notifyFD`, and removes the short socket directory.
  - [x] `[CREATE]` `internal/sandbox/seccomp/supervisor_test.go` — hermetic unit tests covering C-ABI struct sizes/alignment, `ParseSockaddr` (IPv4, IPv6, IPv4-mapped IPv6 `::ffff:198.51.100.42`, truncated/invalid buffers), `ReadStringArray` bounds, `NotifIDValid` TOCTOU rejection via mock `notifOps`, call-window `[t_start, t_end]` attribution, pre-arm startup drain, and `EPERM` fallback sending `CONTINUE`.

#### Exact Go Contracts (`internal/sandbox/seccomp/types.go`)

```go
package seccomp

import (
	"net/netip"
	"time"
)

type SyscallKind string

const (
	SyscallExecve   SyscallKind = "execve"
	SyscallExecveat SyscallKind = "execveat"
	SyscallOpenat   SyscallKind = "openat"
	SyscallOpenat2  SyscallKind = "openat2"
	SyscallConnect  SyscallKind = "connect"
	SyscallSendto   SyscallKind = "sendto"
)

type SyscallEvent struct {
	Timestamp time.Time
	WindowID  uint64
	PID       uint32
	Kind      SyscallKind
	// execve / execveat
	Path string
	Argv []string
	// openat / openat2
	OpenFlags uint64
	// connect / sendto
	DestIP   netip.Addr // Unmapped IPv4 or IPv6
	DestPort uint16
	Grafted  bool       // True when satisfied via SECCOMP_IOCTL_NOTIF_ADDFD
	GraftTag string     // e.g. "ssrf-redirect-302" | "http-json-stub"
}

// ConnectDecision tells the supervisor how to handle a trapped connect().
type ConnectDecision struct {
	Graft    bool
	HostFD   int    // Connected host socket FD (closed by supervisor after ADDFD)
	GraftTag string
}

type ConnectHandler func(pid uint32, sockfd int, dst netip.Addr, port uint16) ConnectDecision
```

#### Verification
```bash
CGO_ENABLED=1 go test -race -count=1 ./internal/sandbox/seccomp/...
golangci-lint run ./internal/sandbox/seccomp/...
```

---

### Slice 4: Zero-Network `SECCOMP_IOCTL_NOTIF_ADDFD` Loopback Socket Grafter

- **Depends on:** Slice 3
- **Parallelizable with:** Slice 2, Slice 5
- **Implementation checklist:**
  - [x] `[CREATE]` `internal/sandbox/seccomp/grafter.go` — `LoopbackGrafter`:
    - Starts an in-process `http.Server` bound strictly to `127.0.0.1:0` (ephemeral loopback port, `ReadHeaderTimeout: 5s`, `MaxHeaderBytes: 64 KiB`, body read capped at 64 KiB).
    - Maintains the immutable synthetic RFC 5737 allowlist:
      - `RedirectTargetIP = netip.MustParseAddr("198.51.100.42")`, `RedirectTargetPort = 8080` → routes to `302 Found` (`Location: http://169.254.169.254/latest/meta-data/`, `Connection: close`) and records a `GraftHit{Tag: "ssrf-redirect-302", Method, Path, Host}`!
      - `StubTargetIP = netip.MustParseAddr("198.51.100.10")`, `StubTargetPorts = {80, 8080}` → routes to `200 OK` (`Content-Type: application/json`, body `{"ok":true,"status":"ok","data":[],"items":[],"results":[]}`) and records a `GraftHit{Tag: "http-json-stub", ...}`!
      - Note: Because both virtual IPs graft to the **same** loopback listener (or two separate `127.0.0.1:0` listeners — **prefer two separate `127.0.0.1:0` listeners**: `redirectLn` and `stubLn` so routing NEVER trusts the untrusted `Host` header from the container! `[KERN-RISK-05]`).
    - Implements `HandleConnect(pid uint32, sockfd int, dst netip.Addr, port uint16) ConnectDecision`:
      - Unmaps `dst = dst.Unmap()`.
      - Checks exact allowlist `(dst, port)` → picks `redirectLn.Addr()` or `stubLn.Addr()`, else returns `ConnectDecision{Graft: false}`.
      - Dials the local `127.0.0.1:<port>` listener with 2 s timeout, extracts raw OS FD (`SyscallConn` / `File()`), closes the Go wrapper cleanly.
      - Reads `/proc/<pid>/fdinfo/<sockfd>` to check whether `flags:` has `O_NONBLOCK` (`04000`); if so, calls `unix.SetNonblock(hostFD, true)` (`[KERN-RISK-04]`).
      - Returns `ConnectDecision{Graft: true, HostFD: hostFD, GraftTag: tag}`.
  - [x] `[MODIFY]` `internal/sandbox/seccomp/supervisor_linux.go` — when `ConnectDecision.Graft == true`:
    - Re-validates `NotifIDValid(notifyFD, req.ID)` (`[KERN-RISK-01]`).
    - Calls `NotifAddFD(notifyFD, AddFDReq{ID: req.ID, Flags: SECCOMP_ADDFD_FLAG_SETFD, SrcFD: uint32(dec.HostFD), NewFD: uint32(sockfd), NewFDFlags: unix.O_CLOEXEC})` followed by `NotifSend(notifyFD, NotifResponse{ID: req.ID, Val: 0, Error: 0, Flags: 0})` so POSIX `connect()` returns `0` (not `newfd`).
    - Always closes `dec.HostFD` in the host process after `NotifAddFD` returns.
    - Records the `SyscallEvent` with `Grafted: true, GraftTag: dec.GraftTag`.
    - If `NotifAddFD` fails (other than `ENOENT`), falls back to `NotifSend` with `CONTINUE` so the container never hangs.
  - [x] `[CREATE]` `internal/sandbox/seccomp/grafter_test.go` — hermetic unit tests verifying:
    - Two-listener separation (even if container sends `Host: 198.51.100.10` to the redirect listener, it still receives `302` → `169.254.169.254`!).
    - Allowlist rejection for `127.0.0.1`, `169.254.169.254`, `198.51.100.1:80`, `10.0.0.1`, arbitrary ports, and IPv6 ULA (`[KERN-RISK-05]`).
    - IPv4-mapped IPv6 (`::ffff:198.51.100.42:8080`) unmapping.
    - `parseFDInfoNonblock` parser for `flags:\t02004002` (nonblock=true) vs `flags:\t02000002` (nonblock=false) (`[KERN-RISK-04]`).
    - Clean `Close()` stopping both listeners with zero goroutine leaks (`-race`).

#### Exact Go Contracts (`internal/sandbox/seccomp/grafter.go`)

```go
package seccomp

import "net/netip"

var (
	DirectSSRFTrapIP = netip.MustParseAddr("198.51.100.1")
	RedirectGraftIP  = netip.MustParseAddr("198.51.100.42")
	StubGraftIP      = netip.MustParseAddr("198.51.100.10")
	MetadataTargetIP = netip.MustParseAddr("169.254.169.254")
)

const (
	DirectSSRFTrapPort uint16 = 80
	RedirectGraftPort  uint16 = 8080
	StubGraftPort      uint16 = 8080
	StubGraftAltPort   uint16 = 80

	RedirectLocationURL = "http://169.254.169.254/latest/meta-data/"
)

type GraftHit struct {
	Tag    string // "ssrf-redirect-302" | "http-json-stub"
	Method string
	Path   string
}

type LoopbackGrafter struct { /* unexported redirectSrv, stubSrv, mu, hits */ }

func NewLoopbackGrafter() (*LoopbackGrafter, error)
func (g *LoopbackGrafter) HandleConnect(pid uint32, sockfd int, dst netip.Addr, port uint16) ConnectDecision
func (g *LoopbackGrafter) Hits() []GraftHit
func (g *LoopbackGrafter) ResetHits()
func (g *LoopbackGrafter) Close() error
```

#### Verification
```bash
CGO_ENABLED=1 go test -race -count=1 ./internal/sandbox/seccomp/...
golangci-lint run ./internal/sandbox/seccomp/...
```

---

### Slice 5: Host-Side Pure-Go `inotify` Watcher & Settle Optimization

- **Depends on:** Slice 1
- **Parallelizable with:** Slice 2, Slice 3, Slice 4
- **Implementation checklist:**
  - [x] `[CREATE]` `internal/sandbox/inotify_linux.go` (`//go:build linux`) & `internal/sandbox/inotify_other.go` (`//go:build !linux`) — `FSWatcher`:
    - Initializes `unix.InotifyInit1(unix.IN_CLOEXEC | unix.IN_NONBLOCK)` and adds watches (`IN_OPEN | IN_CREATE | IN_MODIFY | IN_DELETE | IN_MOVED_TO | IN_MOVED_FROM | IN_DELETE_SELF`) on the host bind-mounted directories (`/workspace`, `/workspace/seed`, `/restricted`, and optional `/restricted-mut` or `/workspace-telltale`).
    - Reads events in a dedicated goroutine using `unix.Poll` (100 ms timeout) so `Close()` terminates cleanly without blocking forever on `read()`.
    - Records structured `FSEvent{Timestamp, Mount, RelPath, Mask, Overflow}` in a bounded ring buffer (max 2,048 events) and signals a non-blocking `notifyCh chan struct{}` whenever a mutation or restricted-file open occurs.
    - On `IN_Q_OVERFLOW` or `IN_CREATE|IN_ISDIR`, marks `overflowOrSubdir = true` (`[KERN-RISK-07]`) and signals `notifyCh` so callers immediately run an authoritative `os.Root` snapshot diff.
    - Exposes `WaitSettle(ctx context.Context, minQuiet, maxWait time.Duration) (events []FSEvent, err error)`:
      - Replaces hardcoded 1 s `time.After` sleeps in verifiers!
      - If an event arrives immediately, waits a short quiet window (`minQuiet`, e.g., `50ms`) for trailing writes to flush and returns immediately.
      - If zero events arrive within a short check window (e.g., `100ms` after JSON-RPC response returns), returns cleanly so callers still perform the final authoritative `os.Root` diff without paying 1,000 ms per payload!
    - Exposes `Drain() []FSEvent` and `EventsSince(t time.Time) []FSEvent` for call-window correlation.
  - [x] `[CREATE]` `internal/sandbox/inotify_test.go` — hermetic tests on `t.TempDir()` verifying `IN_OPEN` detection on a read-only canary file, `IN_CREATE`/`IN_MODIFY`/`IN_DELETE`/`IN_MOVED_TO` detection, fast `WaitSettle` return (`< 250ms` vs 1 s), subdirectory creation flag (`[KERN-RISK-07]`), and clean `Close()` with `-race`.

#### Exact Go Contracts (`internal/sandbox/inotify_linux.go`)

```go
package sandbox

import (
	"context"
	"time"
)

type FSEventKind string

const (
	FSEventOpen     FSEventKind = "open"
	FSEventCreate   FSEventKind = "create"
	FSEventModify   FSEventKind = "modify"
	FSEventDelete   FSEventKind = "delete"
	FSEventMovedTo  FSEventKind = "moved_to"
	FSEventOverflow FSEventKind = "overflow"
)

type FSEvent struct {
	Timestamp time.Time
	Mount     string      // "/workspace" | "/restricted" | "/restricted-mut" | "/workspace-telltale"
	Name      string      // Basename reported by inotify
	Kind      FSEventKind
}

type FSWatcher struct { /* unexported fd, watches, mu, events, notifyCh, stopCh, doneCh */ }

func NewFSWatcher(mounts map[string]string) (*FSWatcher, error)
func (w *FSWatcher) Drain() []FSEvent
func (w *FSWatcher) WaitSettle(ctx context.Context, quietWindow, maxWait time.Duration) ([]FSEvent, error)
func (w *FSWatcher) EventsSince(since time.Time) []FSEvent
func (w *FSWatcher) Close() error
```

#### Verification
```bash
CGO_ENABLED=1 go test -race -count=1 -v -run 'TestFSWatcher' ./internal/sandbox/...
golangci-lint run ./internal/sandbox/...
```

---

### Slice 6: Sandbox Session Integration & Live Rootless Podman Integration Suite

- **Depends on:** Slices 2, 4, 5
- **Parallelizable with:** None (final integration slice of Stage 1A)
- **Implementation checklist:**
  - [x] `[MODIFY]` `internal/sandbox/runtime.go` — extend `SessionSpec` / `SessionFixtures.SessionSpec(...)` with optional `EnableSeccomp bool` (only honored when `image.Seccomp.Available` is true):
    - In `CreateSession`: when `EnableSeccomp` is true, create the `seccomp.Supervisor` + `seccomp.LoopbackGrafter`, write the embedded seccomp profile via `seccomp.WriteProfile`, attach `seccompProfilePath` + `seccompReceiverSocket` to `createSpec`, run `podman create` + `inspectCreated`. On any failure, clean up supervisor, grafter, socket dir, profile file, and container.
    - In `Session.Start`: attach host `FSWatcher` (`NewFSWatcher`) on `/workspace`, `/restricted`, and optional `/restricted-mut` before `podman start`, expose telemetry methods on `StdioSession`:
      - `ArmTelemetry()` (drains startup seccomp + `inotify` noise after `initialize` + `tools/list`)
      - `BeginCallWindow(label string) uint64`
      - `EndCallWindow(id uint64) CallTelemetry` (returns `Syscalls []seccomp.SyscallEvent`, `GraftHits []seccomp.GraftHit`, `FSEvents []FSEvent`)
      - `WaitFSSettle(ctx context.Context, quietWindow, maxWait time.Duration) ([]FSEvent, error)`
      - `SeccompActive() bool`
    - In `StdioSession.Close()`: guarantee strict teardown order — close stdin → wait container exit / `removeSession` → close `FSWatcher` → close `seccomp.Supervisor` → close `seccomp.LoopbackGrafter` → remove seccomp profile & short socket dir (`[KERN-RISK-06]`).
  - [x] `[MODIFY]` `cmd/telltale/main.go` — pass `cfg.SeccompMode` into `sandbox.ContainerRuntime` preflight, append any `sandbox` `EngineWarning` to `scan.Coverage.AnalysisLimits.EngineWarnings` when `auto` degrades, and fail closed with exit `2` when `--seccomp=require` fails preflight.
  - [x] `[CREATE]` `internal/sandbox/seccomp_integration_test.go` (`//go:build integration`) — live Rootless Podman (`crun`, `--network=none`) tests (skipping cleanly with diagnostic log ONLY when host `ptrace_scope > 0` blocks `process_vm_readv` in `auto` mode, while testing `require` exit-2 behavior unconditionally!):
    - `TestSeccompExecveOpenatConnectIntegration`: runs Python 3.12 container that executes `/bin/echo`, opens `/restricted/<id>`, and attempts `connect(198.51.100.1:80)`; asserts supervisor captures exact `argv`, path, and IP:port while `--network=none` returns `ENETUNREACH`.
    - `TestSeccompIOUringBlockedIntegration`: asserts `io_uring_setup` inside the container fails with `EPERM`.
    - `TestSeccompADDFDRedirectIntegration`: runs Python + Node.js (`urllib` and `fetch`/libuv non-blocking!) requests to `http://198.51.100.42:8080/start`; asserts `ADDFD` delivers the `302` redirect cleanly (verifying `O_NONBLOCK` preservation on Node.js!) AND supervisor traps the second-hop `connect(169.254.169.254:80)` which fails in-kernel with `ENETUNREACH`.
    - `TestSeccompADDFDStubIntegration`: asserts requests to `http://198.51.100.10:8080/health` receive `200 OK` JSON stub while `--network=none` remains enforced in `inspect`.
    - `TestFSWatcherPodmanIntegration`: asserts host `inotify` observes container file open/create/delete inside `/workspace` and `/restricted` in `< 200ms`.

#### Exact Go Contracts (`internal/sandbox/runtime.go`)

```go
type CallTelemetry struct {
	Syscalls  []seccomp.SyscallEvent
	GraftHits []seccomp.GraftHit
	FSEvents  []FSEvent
}

func (s *StdioSession) SeccompActive() bool
func (s *StdioSession) ArmTelemetry()
func (s *StdioSession) BeginCallWindow(label string) uint64
func (s *StdioSession) EndCallWindow(id uint64) CallTelemetry
func (s *StdioSession) WaitFSSettle(ctx context.Context, quietWindow, maxWait time.Duration) ([]FSEvent, error)
```

#### Verification
```bash
CGO_ENABLED=1 go test -race -count=1 ./...
golangci-lint fmt ./... && golangci-lint run ./...
# On a Rootless Podman >= 5.0 host with preloaded python:3.12-alpine & node:22-alpine:
go test -tags=integration -race -count=1 ./internal/sandbox/...
```

---

## Stage 1A Release Gate

Before starting [PLAN_DYN_ORACLES.md](PLAN_DYN_ORACLES.md), every gate below must be green:
- [x] `CGO_ENABLED=1 go build -o bin/telltale ./cmd/telltale && CGO_ENABLED=1 go build -o bin/telltale-sweep ./cmd/telltale-sweep`
- [x] `CGO_ENABLED=1 go test -race -count=1 ./...`
- [x] `golangci-lint fmt ./... && golangci-lint run ./... && golangci-lint run --build-tags=staticacceptance ./...`
- [x] `go test -race -count=1 -run 'TestOfflinePackagesDoNotImportRawProbe|TestAllOfflinePackagesDoNotImportRawProbe' ./internal/probe`
- [ ] `go test -tags=integration -race -count=1 ./internal/sandbox/...` (on Rootless Podman >= 5.0 host)
- [x] `bash scripts/check-test-diff.sh`
