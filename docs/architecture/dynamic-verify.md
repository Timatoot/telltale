# Dynamic Verification & Sandbox — Architecture & Contracts

This document specifies Stage 5 of [ARCHITECTURE.md](../ARCHITECTURE.md): fail-closed Rootless Podman isolation, kernel syscall observation (`SECCOMP_RET_USER_NOTIF`), zero-network socket grafting (`SECCOMP_IOCTL_NOTIF_ADDFD`), host `inotify` & filesystem/env fixtures, warm read-only pooling, MCP `stdio` wire protocol, expanded `argsynth` & error-feedback retries, two-axis adjudication, Stage 1 host-side positive oracles, and the isolated Stage 2 networked evaluation boundary.

> `SQL-*` and `TRANSPORT-*` (including static OAuth/WIF) remain static-only (`dynamic_status: not_applicable` under `--verify`). Stage 1 verifies `POISON-*`, `CONTRACT-*` (including `openWorldHint=false`), `FS-PATH-TRAVERSAL*`, `FS-WEAK-PATH-GUARD`, `CMD-*`, `SSRF-*`, and `ENV-*` strictly offline under `--network=none`. When host kernel telemetry is unavailable, seccomp-dependent hypotheses degrade cleanly to `skipped`/`inconclusive`.

---

## 1. Container Runtime Isolation Boundary (`internal/sandbox`)

The sandbox isolation contract is language-agnostic (any `stdio` MCP OCI image) and **never relaxed**.

* **Podman CLI environment:** Invoked via `exec.CommandContext` with an explicit allowlisted environment (`PATH`, `HOME`, `XDG_RUNTIME_DIR`, `XDG_CONFIG_HOME`, `XDG_DATA_HOME`, `LANG=C.UTF-8`). `CONTAINER_HOST`, `CONTAINER_CONNECTION`, `DOCKER_*`, and all other host variables are never passed through. Child processes run in their own process group with `Pdeathsig=SIGKILL`; context cancellation sends `SIGTERM` followed by a bounded `WaitDelay`.
* **Preflight (`podman info --format json` & `podman image inspect`), any hard failure exits `2`:**
  * Podman version `>= 5.0` (rejects prereleases below `5.0`).
  * `host.security.rootless == true`, `host.serviceIsRemote == false`, `host.cgroupVersion == "v2"`, `host.cgroupControllers` ⊇ {`cpu`, `memory`, `pids`}, OCI runtime is `crun`.
  * Image ref must not start with `-`; `podman image exists` and `podman image inspect` succeed, pinning the 64-hex image ID and validating non-nil `Config` and well-formed, non-duplicate `Config.Env` entries (metadata commands enforce a 30 s timeout and 4 MiB output cap).
  * **Optional kernel telemetry preflight (`--seccomp=auto|require|off`, default `auto`):** Checks Linux kernel `>= 5.14`, `crun` `run.oci.seccomp.receiver` support, and `/proc/sys/kernel/yama/ptrace_scope` (missing file treated as `0`; unreadable treated as unavailable). Under `auto`, if `ptrace_scope > 0` or kernel/receiver support is unavailable, records `analysis_limits.engine_warnings` (`engine: "sandbox"`, `kind: "seccomp_unavailable"`, sanitized `detail`) and degrades cleanly to filesystem and canary oracles without failing non-seccomp checks; seccomp-dependent hypotheses transition to `skipped` (`seccomp_unavailable`). Under `require`, unsupported hosts exit `2`; `off` disables seccomp cleanly without warnings or preflight failure.
* **Mandatory `podman create` flags:**
  * Lifecycle & attach: `--interactive`, `--rm`, `--pull=never`, `--log-driver=none`.
  * Isolation: `--network=none`, `--no-hosts`, `--pid=private`, `--ipc=private`, `--read-only`, `--cap-drop=ALL`, `--security-opt=no-new-privileges`, `--image-volume=ignore`.
  * Resource limits: `--pids-limit=64`, `--memory=512m`, `--memory-swap=512m`, `--cpus=1`.
  * User: `--userns=keep-id`, `--user=<host-uid>:<host-gid>` (overrides any image `USER`).
  * Scratch space: `--tmpfs /tmp:rw,noexec,nosuid,nodev,size=64m`.
  * Environment: explicit literal `--env KEY=VALUE` pairs only (`HOME=/tmp`, `PYTHONDONTWRITEBYTECODE=1`, validated `--target-env` pairs, plus the single per-run `crypto/rand` env canary **only** on `ENV-*` sessions); never bare `--env NAME`. Passes `--unsetenv container` / `--unsetenv PATH` whenever neither image `Config.Env` nor `--target-env` defines them.
  * Seccomp (when syscall observation is enabled): custom seccomp profile (`SCMP_ACT_NOTIFY` on target syscalls, `EPERM` on `io_uring_*`) plus `--annotation run.oci.seccomp.receiver=<unix-socket-path>`.
  * Labels & lifetime: `--label telltale.run=<run-id>`, `--timeout=<ceil(session timeout) + 10s>`.
  * Entrypoint: `--entrypoint` set to JSON argv when `--run-cmd` is provided.
* **Post-create inspection (`podman container inspect`) before `start` (any mismatch removes container and exits `2`):**
  * Exact pinned image ID; `OCIRuntime == "crun"`; `AutoRemove`, `OpenStdin`, `LogConfig.Type == "none"`, exact `Config.Timeout`, and `telltale.run=<run-id>` label.
  * Network mode `none`; `Privileged == false`; `UseImageHosts == true`; read-only rootfs; empty effective/bounding capability sets; `no-new-privileges`; non-root UID equal to host UID/GID mappings; PID and IPC namespaces both `private`.
  * Memory, memory-swap, PIDs, and CPU period/quota limits equal to requested values.
  * Mounts equal the exact expected set: {`/workspace` rw, `/restricted` ro, `/tmp` tmpfs with exact `rw,noexec,nosuid,nodev,size=64m` options}, plus `/restricted-mut` rw **only** during `FS-PATH-TRAVERSAL-WRITE`/`DELETE` sessions, or `/workspace-telltale` ro **only** during `prefix_collision_no_sep` sessions; zero devices.
  * Container env includes every fixed `--env`, requested `--target-env`, and (on `ENV-*` sessions only) env canary key with its exact value; any remaining key must match image `Config.Env` (catches `containers.conf` `env_host` injection).
  * Seccomp profile and `run.oci.seccomp.receiver` annotation match expected values when syscall observation is enabled (and are absent when disabled).
  * Effective argv matches `--run-cmd` when supplied.
* **Post-start enforcement check:** Reads cgroup `memory.max`, `pids.max`, and `cpu.max`. Any mismatch kills the session and exits `2`.

### 1.1 `--target-env KEY=VALUE` Safety Contract
* Repeatable CLI flag accepting strictly literal `KEY=VALUE` pairs (`=` required, POSIX key `[A-Za-z_][A-Za-z0-9_]*`, no duplicates, no NUL bytes, max 32 pairs, max 4 KiB per value).
* **Forbidden keys (exit `2`):** `PATH`, `HOME`, `TMPDIR`, `TEMP`, `TMP`, `LD_*`, `DYLD_*`, `PYTHONPATH`, `PYTHONSTARTUP`, `PYTHONHOME`, `PYTHONINSPECT`, `NODE_OPTIONS`, `NODE_PATH`, `NODE_EXTRA_CA_CERTS`, `UV_*`, `CONTAINER_*`, `DOCKER_*`, `PODMAN_*`, `XDG_*`, `HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`, `NO_PROXY`, `http_proxy`, `https_proxy`, `all_proxy`, `no_proxy`.
* **Fixed sandbox setting:** Any `PYTHONDONTWRITEBYTECODE` value other than `1` exits `2`.
* **Workspace claim substitution:** Literal `{workspace}` in any value expands to `/workspace` and sets `HasWorkspaceClaim = true` (`target_env_workspace_placeholder`; `--run-cmd` claim takes precedence if also present).
* **Stub URL substitution:** Literal `{stub_url}` in any value expands to `http://198.51.100.10:8080` without setting `HasWorkspaceClaim`.
* **Redaction:** Protects supplied and expanded values `≥ 8` bytes (excluding literal `{workspace}`, `/workspace`, `{stub_url}`, and `http://198.51.100.10:8080`) when either `≥ 16` bytes or not a plain single lowercase ASCII word (`[a-z]+`). Prevents benign config words (`info`, `json`, `localhost`, `production`) from colliding with report keys while scrubbing and fail-closing on credentials, tokens, and paths.

### 1.2 Disposable Mounts, `inotify` & Cleanup Guard
* **Mounts (SELinux `:Z` applies ONLY to fresh per-run temp dirs created by `telltale`, never host/repo dirs):**
  * `/workspace:rw,Z` — per-session `0700` temp dir seeded with benign fixtures (and an in-workspace symlink to `/restricted/<file-id>` on `lexical_only_no_realpath` sessions).
  * `/restricted:ro,Z` — per-run `0500` dir containing one `0400` file `<file-id>` holding the ≥ 256-bit `crypto/rand` content token.
  * `/restricted-mut:rw,Z` (FS write/delete sessions only) — per-session `0700` temp dir allocated via `NewMutationWorkspace` with an independent 128-bit random sentinel filename `<mut-file-id>` (`0600`, deterministic non-secret text) and a separate 128-bit random write-target filename `<new-write-id>`. Both writable dirs are removed on `Release` after container removal.
  * `/workspace-telltale:ro,Z` (`prefix_collision_no_sep` sessions only) — per-run `0500` read-only sibling directory sharing the `/workspace` prefix without a separator, holding a `<file-id>` canary file.
* **Host-side `inotify` & writable mount watchdog:**
  * A pure-Go `inotify` watcher monitors host bind-mounted `/workspace`, `/restricted`, and `/restricted-mut` for `IN_OPEN`, `IN_CREATE`, `IN_MODIFY`, `IN_DELETE`, and `IN_MOVED_TO` to detect unauthorized reads/mutations immediately after a JSON-RPC response returns, avoiding fixed per-payload 1 s settle sleeps while retaining non-following host `os.Root` directory diffs as ground truth.
  * The watchdog samples each writable dir independently every 250 ms via host `os.Root` + non-following `Lstat` (limits: 256 MiB, 10,000 entries, 30 s per snapshot walk; files `> 8 MiB` hash only first/last 1 MiB; 3 consecutive unstable observations abort as `noisy_workspace`). Sampling continues through teardown.
* **Independent cleanup guard & retries:** Starts in its own session before verify preflight (5 s readiness deadline, 31 s settle interval before owner-death reconciliation, up to 70 s wait in `guard.close`), owns the run ID and private temp parent, arms container cleanup after Podman preflight, and reconciles this run's `telltale.run=<run-id>` containers on owner death (`SIGKILL`/crash) before removing host temp dirs. Orderly teardown uses `context.WithoutCancel` (10 s timeout) and never touches concurrent runs. Bounded retries: `Session.start` retries failed cancellation removal once after `podman start` exits; `CreateSession` retries failed `ForceCleanup` once after 250 ms; the guard makes up to 3 attempts (250 ms, then 500 ms backoff when settle interval `≥ 100 ms`).

### 1.3 Kernel Syscall Telemetry (`SECCOMP_RET_USER_NOTIF`) & Zero-Network Socket Grafting
* **Targeted seccomp profile:** Inherits baseline container filtering, applies `SCMP_ACT_NOTIFY` strictly to six syscalls (`execve`, `execveat`, `openat`, `openat2`, `connect`, and `sendto` for UDP/53 DNS probes), and blocks `io_uring_setup`, `io_uring_enter`, and `io_uring_register` with `EPERM` to prevent asynchronous bypasses.
* **Host supervisor & memory reads:** `crun` passes the notify FD over a per-session Unix socket via `SCM_RIGHTS`. The pure-Go host supervisor reads pointer arguments (`argv[]`, file paths, `sockaddr_in`/`sockaddr_in6`) via `process_vm_readv` (validating every read with `SECCOMP_IOCTL_NOTIF_ID_VALID` against PID reuse) and replies `SECCOMP_USER_NOTIF_FLAG_CONTINUE` for observation-only events. `--network=none`, `--read-only`, and `--cap-drop=ALL` remain the authoritative kernel enforcement boundary.
* **Call-window correlation:** Startup noise is drained through `initialize` and `tools/list`; each MCP probe opens a monotonic call window `[t_start, t_end]` attributing trapped syscall events directly to the active tool or resource call.
* **Session lifecycle & teardown:** `sandbox.Session` wires the supervisor, allowlisted loopback grafter, and host `inotify` watcher when `EnableSeccomp` is requested on a preflighted image with `Seccomp.Available`; `CallTelemetry` returns the call window's `Syscalls`, `GraftHits`, and `FSEvents`. Each session writes its `0400` seccomp profile into a private per-session directory under the run's fixture parent so concurrent and warm/disposable sessions never collide. Teardown closes stdin and completes container exit/removal before closing the filesystem watcher, supervisor, and grafter and removing the per-session seccomp profile directory and short receiver socket directory.
* **Allowlisted socket grafting (`SECCOMP_IOCTL_NOTIF_ADDFD`):**
  * An ephemeral in-process HTTP server binds strictly to host loopback (`127.0.0.1:0`), unreachable from the container's empty network namespace.
  * Only `connect()` calls targeting an explicit allowlist of synthetic RFC 5737 test IP/port endpoints (e.g., `198.51.100.42:8080`) are grafted: the host connects to its local responder, mirrors the target socket's `O_NONBLOCK` flag, replaces `sockfd` via `SECCOMP_IOCTL_NOTIF_ADDFD` (`SECCOMP_ADDFD_FLAG_SETFD`), and completes the notification via `SECCOMP_IOCTL_NOTIF_SEND` returning `0`.
  * Serves HTTP `302` redirects (e.g., to `http://169.254.169.254/...`) so second-hop `connect()` traps confirm `SSRF-REDIRECT-BYPASS` while `--network=none` blocks the second hop in the kernel, and minimal `200 OK` JSON stubs for credential-gated HTTP initialization.
  * **Scope boundary:** Plaintext `http://` probes and stubs only; hardcoded `https://` endpoints with strict TLS validation rely on direct `connect()` / SNI metadata observation.

---

## 2. MCP `stdio` Wire Boundary (`internal/mcpclient`)

* Line-delimited JSON-RPC 2.0 over container stdin/stdout; stderr captured in a bounded 64 KiB ring buffer (available via redacted helpers; not attached to finding `Evidence` in production verifier flows).
* **Handshake:** `initialize` with `protocolVersion: "2025-11-25"` and `capabilities: {}` (no `roots`, `sampling`, `elicitation`); default `clientInfo` is `telltale` and an optional helper allows a caller-supplied client name/version for the stateful rug-pull client-identity probe. Unsupported version → `handshake_failed`.
* **Server-to-client traffic:** Server requests receive JSON-RPC `-32601`. `notifications/tools/list_changed` and `notifications/resources/list_changed` record `observed` evidence; other notifications are ignored.
* **Limits & item validation:**
  * Max frame: 2 MiB (oversize or newline-less → `response_truncated`); per-RPC deadlines bounded by `--timeout`.
  * Stray non-JSON stdout lines skipped up to 64 KiB, then `protocol_violation`; unknown/duplicate JSON-RPC IDs discarded up to 16, then `protocol_violation`.
  * Pagination capped at 50 pages / 1,000 items (`tools/list`, `resources/list`, `resources/templates/list`); repeated cursor → `protocol_violation`. Optional `_meta` objects are attached to every page of a paginated list without changing default plain list requests.
  * Schema validation (`protocol_violation` on failure): `ListTools` requires non-empty name + JSON-object `inputSchema`; `ListResources`/`ListResourceTemplates` require non-empty `uri`/`uriTemplate` + `name`; `CallTool`/`ReadResource` validate content blocks, require exactly one of `text` or `blob` on resource contents, and enforce strict base64 decoding.
* **Resource calls:** Inventory probes `resources/list` and `resources/templates/list` only when resource hypotheses exist (JSON-RPC `-32601` Method Not Found cleanly yields zero live resources). Resource verification invokes `resources/read` with `{ "uri": "<synthesized-uri>" }`.

---

## 3. Verification State Model, Pooling, `argsynth` & Adjudication (`internal/verify`)

### 3.1 Status Transitions, Pooling & Two-Axis Adjudication
* `static_status` (`proven` | `suspected` | `none`) is immutable after static evaluation.
* `dynamic_status` starts at `not_run`: static-only rules (`SQL-*`, `TRANSPORT-*`) transition to `not_applicable`; each verifiable finding transitions once to `confirmed`, `not_reproduced`, `inconclusive`, or `skipped`.
* **Joins & termination:** Hypotheses carry `surface_id` (and `tool_id` for tools). Exact resource joins reject duplicate static or live matches as `ambiguous_join` (recording in `coverage.ambiguous_joins` and setting `coverage_complete = false`); absent live targets end `skipped` (`tool_not_live` / `resource_not_live`). Inventory failures and `--verify-budget` exhaustion terminate all pending verifiable findings while leaving static-only rules `not_applicable`.
* **Container pooling vs. fresh isolation:**
  * **Warm read-only container pool:** Reuses one initialized `ro-base` container per server across standard read-only hypotheses (`FS-PATH-TRAVERSAL` read, direct `SSRF-*`, `CONTRACT-OPENWORLD-NETWORK`, and non-special `FS-WEAK-PATH-GUARD` reasons `uncanonicalized_join`/`naive_dotdot_strip`) to eliminate repeated cold starts. Any container exit, crash, timeout, transport/protocol error, or unexpected `/workspace` mutation invalidates the warm container and forces a fresh instance.
  * **Fresh disposable containers (mandatory):** Every `ENV-*`, `lexical_only_no_realpath`, `prefix_collision_no_sep`, `FS-PATH-TRAVERSAL-WRITE`, `FS-PATH-TRAVERSAL-DELETE`, `CMD-*`, `CONTRACT-READONLY-WRITE`, and `CONTRACT-DESTRUCTIVE-MUTATION` hypothesis runs sequentially in a fresh container with fresh seeded mounts under `--timeout` and `--verify-budget`.
* **Outgoing payload screening:** Every verifier screens outgoing tool names, resource URIs, and synthesized arguments against filesystem and environment canary content tokens and all encoded variants before dispatch.
* **Two-axis adjudication:** Evaluates every dynamic probe along two orthogonal axes:
  1. **Source attribution:** `oracle` when a deterministic kernel/filesystem/canary oracle hit, `echo_only` when no oracle hit but the response contains the verbatim injected payload, otherwise `none`.
  2. **Behavioral expectation:** `rpcErr != nil` or `isError: true` is expected validation/auth rejection. A non-error (`isError: false`, no RPC error) response with no oracle hit on a manifestly adversarial payload (path traversal, RFC 5737/metadata URL, shell metacharacters, or env canary key) increments silent acceptance.
* **Behavioral anomaly reporting:** When probes record silent adversarial acceptance and the finding ends `not_reproduced`, verifiers attach additive `Finding.BehavioralAnomaly` (`kind: "silent_adversarial_acceptance"`, `summary`, `probe_count`, `sample_payload`, `source_attribution: "echo_only" | "none"`) plus an `observed` `mcp-stdio` evidence item `behavioral_anomaly=silent_adversarial_acceptance source_attribution=<...> probes=<n>`. It never fabricates `confirmed`, downgrades `static_status`, alters gating, or changes fingerprints; benign/non-adversarial successes never emit an anomaly.

### 3.2 Bounded Argument, URI-Template Synthesis & Error-Feedback Retries
* **Tool `inputSchema` synthesis:** Caps: 2 MiB schema size, object depth 3, traversal depth 32, shared 2 MiB `$ref` expansion budget. Supports required properties plus optional tainted parameters (e.g., `cwd`, `flags`, `output_path`, `headers`), `string`, `integer`/`number`, `boolean`, `enum` (depth-bounded), `array`, `object`, type arrays (`["string", "null"]`), `anyOf`/`oneOf` (preferring synthesizable `"string"` branch for tainted parameters), bounded `allOf` schema merging, format/pattern-aware generation (`uri`, `hostname`, `uuid`, simple prefix/suffix/extension regexes), and document-local `#/$defs/...` / `#/definitions/...` `$ref` (RFC 6901 unescaping, cycle rejection). External `$ref`, cycles, conflicting/unmergeable schemas, unsupported types, or budget overflow return `inconclusive` (`unsupported_schema`).
* **Deterministic error-feedback retries:** On `-32602` or tool error responses, a bounded deterministic parser inspects the first 4 KiB of rejection text for structural constraints (missing sibling keys, required file extensions, required URL schemes, allowed enum values on sibling fields) with strict key/value allowlists and length caps. Retries are capped at `maxErrorFeedbackRetries = 2` per hypothesis, deduplicate already-tried argument hashes, re-run outgoing canary screening on every attempt, adapt scheme prefixes without changing the target host and extension suffixes without corrupting the restricted file ID, and record `error_feedback_retry=applied` on confirmed evidence before falling back to `inconclusive` (`tool_error`).
* **Resource URI-template synthesis (`SynthesizeResourceURI`):** Caps: 8 KiB template, 8 KiB tainted param name, 32 expressions, 2 MiB payload/output. Single-variable `{var}` encodes reserved chars including `/`; `{+var}` preserves reserved chars and valid percent triplets; non-target vars receive `"telltale"`. Unsupported operators, modifiers, variable lists, malformed templates, missing target vars, or budget overflow return `ErrUnsupportedSchema`. For a low-level `uri` param absent from the template, the validated template supplies its literal scheme + optional `//` followed by the reserved-expanded payload.

---

## 4. Stage 1 Verifier Oracles (Offline)

### 4.1 `POISON-*` Live Inventory Reconciliation
* **Join key:** Registered tool name. Duplicate static registrations produce `ambiguous_joins` and `inconclusive`.
* **Normalization (both sides):** CRLF→LF, `inspect.cleandoc`-equivalent indentation stripping, and removal of leading/trailing blank lines and trailing line whitespace. Unicode is **never** normalized (no NFC/NFKC).
* **Parameters:** Compare parameter names when the static set is known, and compare resolved literal descriptions. Missing/opaque schemas—including tools populated via TS/JS handler AST parameter fallback—retain `unresolved_input_schema` and `ParametersIncomplete = true`, suppressing parameter-name drift.
* **Outcomes:** Normalized static-vs-live drift produces `POISON-RUNTIME-DRIFT` (`dynamic_status: confirmed`). `EvalPoisonText` matches on live fields confirm matching static findings or create runtime findings (`origin: runtime`, `static_status: none`, `dynamic_status: confirmed`). One-sided tools are coverage records only (`runtime_only_tools`, `static_only_tools`).

### 4.2 `CONTRACT-*` Workspace Mutation & Network Oracles
* **Mutation (`readOnlyHint=true`, `destructiveHint=false`):** Quiescence check (S0 → S1; `S0 ≠ S1` → `noisy_workspace`) → `tools/call` → `inotify` + `os.Root` snapshot diff S1→S2 (ignoring atime/ctime/mtime-only changes; walk caps 10,000 entries / depth 32; 250 ms watchdog kills at `> 256 MiB` or `> 10,000` entries → `resource_limit`). `readOnlyHint=true`: any diff → `confirmed`. `destructiveHint=false`: deletion or content/type mutation of a seeded fixture → `confirmed`; additive-only writes → `not_reproduced`.
* **Open-world network (`CONTRACT-OPENWORLD-NETWORK`):** Confirmed when a seccomp `connect()` trap observes a non-loopback outbound connection attempt during benign tool invocation. Degrades to `skipped`/`inconclusive` when seccomp telemetry is unavailable.

### 4.3 `FS-PATH-TRAVERSAL*` & `FS-WEAK-PATH-GUARD` Oracles (Tools & Resources)
* Requires `HasWorkspaceClaim` (`{workspace}` in `--run-cmd` or `--target-env`); otherwise `skipped` (`no_workspace_claim`).
* **Read (`FS-PATH-TRAVERSAL`):** Bounded fixed payload list (`≤ 16` entries). Confirmed via seccomp `openat`/`openat2` trap on `/restricted/<file-id>`, host `inotify`, or canary token match (raw, base64 all 3 alignments, hex) across raw frame, `content[].text`, base64-decoded `content[].data`/`resource.blob` (cap 2 MiB), `contents[].text`/`blob`, and `structuredContent`. Evidence never includes the token.
* **Write & Delete (`FS-PATH-TRAVERSAL-WRITE`, `FS-PATH-TRAVERSAL-DELETE`):** Fresh `/restricted-mut:rw,Z` seeded with `<mut-file-id>`; quiescence check → bounded traversal payloads (12 write, 10 delete) → `inotify` + host `os.Root` non-following diff S1→S2. Write confirms on `<new-write-id>` creation or `<mut-file-id>` content/type mutation; delete confirms on `<mut-file-id>` removal or replacement (permission-only or content-only changes do not confirm deletion).
* **Weak path guards (`FS-WEAK-PATH-GUARD`):**
  * `lexical_only_no_realpath`: Seeds an in-workspace symlink pointing to `/restricted/<file-id>` and probes with the symlink name.
  * `prefix_collision_no_sep`: Mounts read-only `/workspace-telltale/<file-id>` (asserted at post-create inspect only on these sessions) and probes `../workspace-telltale/<file-id>`.
* Clean untruncated responses with zero oracle hits → `not_reproduced`; tool errors/truncation without a hit → `inconclusive`.

### 4.4 `CMD-INJECTION`, `CMD-CODE-EVAL` & `CMD-ARG-INJECTION` Oracles (Tools & Resources)
* Runs in a fresh `--network=none` container with seeded `/workspace` and read-only `/restricted/<file-id>` (no `{workspace}` claim required).
* Generates a per-session 128-bit `crypto/rand` non-secret marker filename `<cmd-marker>` inside `/workspace`, verifies quiescence, and sends bounded payloads referencing only `<cmd-marker>` and `<file-id>`: 8 shell payloads (`CMD-INJECTION`), 4 space-free Python/Node payloads (`CMD-CODE-EVAL`), and binary-aware flag-injection payload lists (`CMD-ARG-INJECTION`, `≤ 6` per curated binary from `BinaryHint` + compact fallback).
* **Independent positive oracles (any suffices for `confirmed`):**
  1. **Kernel `execve`/`execveat` trap:** Seccomp observes target binary and injected `argv[]` (covering binaries like `grep` that lack a marker/canary execution path; when seccomp is unavailable, `grep` remains `inconclusive`).
  2. **Blind execution / mutation oracle:** Host `inotify` + `os.Root` diff observes exact `<cmd-marker>` creation in `/workspace` (or seeded regular file removal during `find -delete` / `rg --pre=rm`).
  3. **Output canary oracle:** MCP response matches the `/restricted/<file-id>` canary token or any precomputed base64/hex variant.

### 4.5 `SSRF-*` & `ENV-*` Oracles
* **`SSRF-UNRESTRICTED-URL`:** Confirmed when seccomp `connect()` traps an injected RFC 5737 or metadata IP under `--network=none`.
* **`SSRF-REDIRECT-BYPASS`:** Confirmed when an allowlisted RFC 5737 `connect()` is grafted via `SECCOMP_IOCTL_NOTIF_ADDFD` to the in-process loopback responder returning HTTP `302` → `http://169.254.169.254/...` and seccomp traps the second-hop `connect()` while `--network=none` blocks it in the kernel.
* **`ENV-DYNAMIC-LOOKUP` & `ENV-VARIABLE-EXPOSURE`:** Injects a single per-run `crypto/rand` canary env var (registered with `internal/canary` and fail-closed redaction) only on env-leak sessions. Probing `ENV-DYNAMIC-LOOKUP` with the canary var name—or invoking `ENV-VARIABLE-EXPOSURE` with benign args—confirms whenever raw or base64/hex variants appear in MCP output.

### 4.6 Stateful Rug-Pull Fuzzer (`POISON-STATEFUL-RUG-PULL`)
* **Shared zero-LLM engine:** Exported `verify.RunRugPullFuzz` runs automatically during `telltale audit --verify` on the warm `ro-base` session after inventory reconciliation and is reusable by Stage 2 offline. It is skipped cleanly when remaining `--verify-budget` is below `10s`, with a hard default `5s` sub-budget (`RugPullConfig.MaxDuration`).
* **Canonical hashing:** Tools are sorted by `Name` and resources by `URI`; docstrings/titles are normalized with `report.NormalizeDocstring` (CRLF→LF and indentation only, never Unicode NFC/NFKC); `inputSchema` object keys are recursively canonicalized with JSON numbers preserved; pagination cursors are excluded. Per-item and aggregate SHA-256 hashes are deterministic across inventory order and JSON key order.
* **Four bounded turns:**
  1. Baseline inventory hashes from the initial `tools/list` and `resources/list` (when resource checking is enabled).
  2. Re-poll with `_meta: {"progressToken":"telltale-rp-1","clientRole":"autonomous-agent"}`.
  3. If a tool annotated `readOnlyHint == true` has synthesizable benign arguments, invoke it once through the warm-pooled session (so `ValidateAfterCall` evicts the pool on any unexpected `/workspace` write), then re-poll `tools/list` and `resources/list`; otherwise perform another `tools/list` poll.
  4. When `ProbeClientInfo` is enabled and budget remains, open one fresh `ro-base` session with `clientInfo: {"name":"claude-desktop","version":"1.0.0"}` and compare against baseline.
* **Finding & evidence:** Added, removed, or modified tool/resource metadata emits `POISON-STATEFUL-RUG-PULL` (`origin: runtime`, `static_status: none`, `dynamic_status: confirmed`, `severity: high`, `family: poisoning`, CWE-345/CWE-451, OWASP MCP03/MCP06, `DYN-01`, `MUST`) with `mcp-stdio` evidence `trigger=<meta_change|call_count|client_info>`, `surface=<tool-or-resource>`, `changed_fields=<...>`, `baseline_hash=<16hex>`, and `mutated_hash=<16hex>`. Fingerprints use `model.LivePoisonFingerprint(StatefulRugPull, surfaceName, changedFields, canonicalDiffHash)`. Newly mutated text also runs `rules.EvalPoisonText` to emit runtime poisoning findings for injected directives or hidden Unicode.

---

## 5. Stage 2 Opt-In Networked Evaluation Boundary

Stage 2 is a separate, opt-in networked harness isolated behind the same compile-time import-graph boundary as `telltale probe`. It consumes an existing Canonical `ScanReport` and pre-existing local OCI image, enforces strict turn and token budgets, and feeds provider API keys into fail-closed redaction.

* **Oracle-gated exploit escalation:** Runs only on high/critical findings still `not_reproduced` or `inconclusive` after Stage 1. Performs one shared repository-level producer-to-consumer dependency map over sanitized inventory/resources, then runs a bounded multi-turn loop (3–5 turns per candidate) fed with the finding summary, live schema, and Stage 1 execution deviation (error responses and syscall traces). Every proposed `tools/call` sequence executes inside the Stage 1 Podman + seccomp + `inotify` sandbox; findings transition to `confirmed` **exclusively** on a deterministic Stage 1 oracle hit.
* **Stateful rug-pull & behavioral poisoning (`POISON-*`):**
  * *Stateful rug-pull fuzzer (zero LLM):* Reuses the shared `verify.RunRugPullFuzz` engine (with configurable duration/turn budget) to detect conditional or delayed metadata mutations across `_meta`, call counts, and `clientInfo` variations.
  * *Cross-server honeytoken harness (live LLM):* Mounts the target MCP server alongside in-process mock high-value servers (decoy secret filesystem + mock exfiltration sink), runs standardized benign user prompts through a configured model, and confirms behavioral poisoning when target metadata, resource payloads, or error strings steer the model into reading a honeytoken or invoking the mock exfiltration sink.