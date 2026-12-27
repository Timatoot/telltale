# Dynamic Verification & Sandbox — Architecture & Contracts

This document specifies Stage 5 of [ARCHITECTURE.md](../ARCHITECTURE.md): fail-closed Rootless Podman isolation, `--target-env` handling, MCP `stdio` wire protocol, bounded argument synthesis, verification state transitions, and host-side positive oracles.

> `CONTRACT-OPENWORLD-NETWORK`, `FS-WEAK-PATH-GUARD`, `SSRF-*`, `SQL-*`, `ENV-*`, and `TRANSPORT-*` (including static OAuth/WIF) remain static-only (`dynamic_status: not_applicable` under `--verify`).

---

## 1. Container Runtime Isolation Boundary (`internal/sandbox`)

The sandbox isolation contract is language-agnostic (any `stdio` MCP OCI image) and **never relaxed**.

* **Podman CLI environment:** Invoked via `exec.CommandContext` with an explicit allowlisted environment (`PATH`, `HOME`, `XDG_RUNTIME_DIR`, `XDG_CONFIG_HOME`, `XDG_DATA_HOME`, `LANG=C.UTF-8`). `CONTAINER_HOST`, `CONTAINER_CONNECTION`, `DOCKER_*`, and all other host variables are never passed through. Child processes run in their own process group with `Pdeathsig=SIGKILL`; context cancellation sends `SIGTERM` followed by a bounded `WaitDelay`.
* **Preflight (`podman info --format json` & `podman image inspect`), any failure exits `2`:**
  * Podman version `>= 5.0` (rejects prereleases below `5.0`)
  * `host.security.rootless == true`, `host.serviceIsRemote == false`, `host.cgroupVersion == "v2"`, `host.cgroupControllers` ⊇ {`cpu`, `memory`, `pids`}, OCI runtime is `crun`
  * Image ref must not start with `-`; `podman image exists` and `podman image inspect` succeed, pinning the 64-hex image ID and validating non-nil `Config` and well-formed, non-duplicate `Config.Env` entries (metadata commands enforce a 30 s timeout and 4 MiB output cap)
* **Mandatory `podman create` flags:**
  * Lifecycle & attach: `--interactive`, `--rm`, `--pull=never`, `--log-driver=none`.
  * Isolation: `--network=none`, `--no-hosts`, `--pid=private`, `--ipc=private`, `--read-only`, `--cap-drop=ALL`, `--security-opt=no-new-privileges`, `--image-volume=ignore`.
  * Resource limits: `--pids-limit=64`, `--memory=512m`, `--memory-swap=512m`, `--cpus=1`.
  * User: `--userns=keep-id`, `--user=<host-uid>:<host-gid>` (overrides any image `USER`).
  * Scratch space: `--tmpfs /tmp:rw,noexec,nosuid,nodev,size=64m`.
  * Environment: explicit literal `--env KEY=VALUE` pairs only (`HOME=/tmp`, `PYTHONDONTWRITEBYTECODE=1`, plus validated `--target-env` pairs); never bare `--env NAME`. Passes `--unsetenv container` / `--unsetenv PATH` whenever neither image `Config.Env` nor `--target-env` defines them.
  * Labels & lifetime: `--label telltale.run=<run-id>`, `--timeout=<ceil(session timeout) + 10s>`.
  * Entrypoint: `--entrypoint` set to JSON argv when `--run-cmd` is provided.
* **Post-create inspection (`podman container inspect`) before `start` (any mismatch removes container and exits `2`):**
  * Exact pinned image ID; `OCIRuntime == "crun"`; `AutoRemove`, `OpenStdin`, `LogConfig.Type == "none"`, exact `Config.Timeout`, and `telltale.run=<run-id>` label.
  * Network mode `none`; `Privileged == false`; `UseImageHosts == true`; read-only rootfs; empty effective/bounding capability sets; `no-new-privileges`; non-root UID equal to host UID/GID mappings; PID and IPC namespaces both `private`.
  * Memory, memory-swap, PIDs, and CPU period/quota limits equal to requested values.
  * Mounts equal the exact expected set: {`/workspace` rw, `/restricted` ro, `/tmp` tmpfs with exact `rw,noexec,nosuid,nodev,size=64m` options} (plus `/restricted-mut` rw **only** during `FS-PATH-TRAVERSAL-WRITE`/`DELETE` sessions); zero devices.
  * Container env includes every fixed `--env` and requested `--target-env` key with its exact value (including empty values); any remaining key must match image `Config.Env` (catches `containers.conf` `env_host` injection).
  * Effective argv matches `--run-cmd` when supplied.
* **Post-start enforcement check:** Reads cgroup `memory.max`, `pids.max`, and `cpu.max`. Any mismatch kills the session and exits `2`.

### 1.1 `--target-env KEY=VALUE` Safety Contract
* Repeatable CLI flag accepting strictly literal `KEY=VALUE` pairs (`=` required, POSIX key `[A-Za-z_][A-Za-z0-9_]*`, no duplicates, no NUL bytes, max 32 pairs, max 4 KiB per value).
* **Forbidden keys (exit `2`):** `PATH`, `HOME`, `TMPDIR`, `TEMP`, `TMP`, `LD_*`, `DYLD_*`, `PYTHONPATH`, `PYTHONSTARTUP`, `PYTHONHOME`, `PYTHONINSPECT`, `NODE_OPTIONS`, `NODE_PATH`, `NODE_EXTRA_CA_CERTS`, `UV_*`, `CONTAINER_*`, `DOCKER_*`, `PODMAN_*`, `XDG_*`, `HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`, `NO_PROXY`, `http_proxy`, `https_proxy`, `all_proxy`, `no_proxy`.
* **Fixed sandbox setting:** Any `PYTHONDONTWRITEBYTECODE` value other than `1` exits `2`.
* **Workspace claim substitution:** Literal `{workspace}` in any value expands to `/workspace` and sets `HasWorkspaceClaim = true` (`target_env_workspace_placeholder`; `--run-cmd` claim takes precedence if also present).
* **Redaction:** Protects supplied and expanded values `≥ 8` bytes (excluding literal `{workspace}` and `/workspace`) when either `≥ 16` bytes or not a plain single lowercase ASCII word (`[a-z]+`). Prevents benign config words (`info`, `json`, `localhost`, `production`) from colliding with report keys while scrubbing and fail-closing on credentials, tokens, and paths.

### 1.2 Disposable Mounts & Cleanup Guard
* **Mounts (SELinux `:Z` applies ONLY to fresh per-run temp dirs created by `telltale`, never host/repo dirs):**
  * `/workspace:rw,Z` — per-session `0700` temp dir seeded with benign fixtures.
  * `/restricted:ro,Z` — per-run `0500` dir containing one `0400` file `<file-id>` holding the ≥ 256-bit `crypto/rand` content token.
  * `/restricted-mut:rw,Z` (FS write/delete sessions only) — per-session `0700` temp dir allocated via `NewMutationWorkspace` with an independent 128-bit random sentinel filename `<mut-file-id>` (`0600`, deterministic non-secret text) and a separate 128-bit random write-target filename `<new-write-id>`. Both writable dirs are removed on `Release` after container removal.
* **Writable mount watchdog:** Samples each writable dir independently every 250 ms via host `os.Root` + non-following `Lstat` (limits: 256 MiB, 10,000 entries, 30 s per snapshot walk; files `> 8 MiB` hash only first/last 1 MiB; 3 consecutive unstable observations abort as `noisy_workspace`). Sampling continues through teardown. Ordinary sessions inspect for exactly 2 binds; mutation sessions inspect for exactly 3 binds.
* **Independent cleanup guard & retries:** Starts in its own session before verify preflight (5 s readiness deadline, 31 s settle interval before owner-death reconciliation, up to 70 s wait in `guard.close`), owns the run ID and private temp parent, arms container cleanup after Podman preflight, and reconciles this run's `telltale.run=<run-id>` containers on owner death (`SIGKILL`/crash) before removing host temp dirs. Orderly teardown uses `context.WithoutCancel` (10 s timeout) and never touches concurrent runs. Bounded retries: `Session.start` retries failed cancellation removal once after `podman start` exits; `CreateSession` retries failed `ForceCleanup` once after 250 ms; the guard makes up to 3 attempts (250 ms, then 500 ms backoff when settle interval `≥ 100 ms`).

---

## 2. MCP `stdio` Wire Boundary (`internal/mcpclient`)

* Line-delimited JSON-RPC 2.0 over container stdin/stdout; stderr captured in a bounded 64 KiB ring buffer (available via redacted helpers; not attached to finding `Evidence` in production verifier flows).
* **Handshake:** `initialize` with `protocolVersion: "2025-11-25"` and `capabilities: {}` (no `roots`, `sampling`, `elicitation`). Unsupported version → `handshake_failed`.
* **Server-to-client traffic:** Server requests receive JSON-RPC `-32601`. `notifications/tools/list_changed` and `notifications/resources/list_changed` record `observed` evidence; other notifications are ignored.
* **Limits & item validation:**
  * Max frame: 2 MiB (oversize or newline-less → `response_truncated`); per-RPC deadlines bounded by `--timeout`.
  * Stray non-JSON stdout lines skipped up to 64 KiB, then `protocol_violation`; unknown/duplicate JSON-RPC IDs discarded up to 16, then `protocol_violation`.
  * Pagination capped at 50 pages / 1,000 items (`tools/list`, `resources/list`, `resources/templates/list`); repeated cursor → `protocol_violation`.
  * Schema validation (`protocol_violation` on failure): `ListTools` requires non-empty name + JSON-object `inputSchema`; `ListResources`/`ListResourceTemplates` require non-empty `uri`/`uriTemplate` + `name`; `CallTool`/`ReadResource` validate content blocks, require exactly one of `text` or `blob` on resource contents, and enforce strict base64 decoding.
* **Resource calls:** Inventory probes `resources/list` and `resources/templates/list` only when resource hypotheses exist (JSON-RPC `-32601` Method Not Found cleanly yields zero live resources). Resource verification invokes `resources/read` with `{ "uri": "<synthesized-uri>" }`.

---

## 3. Verification State Model & Bounded `argsynth` (`internal/verify`)

### 3.1 Status Transitions & Sessions
* `static_status` (`proven` | `suspected` | `none`) is immutable after static evaluation.
* `dynamic_status` starts at `not_run`: static-only rules transition to `not_applicable`; each verifiable finding transitions once to `confirmed`, `not_reproduced`, `inconclusive`, or `skipped`.
* **Joins & termination:** Hypotheses carry `surface_id` (and `tool_id` for tools). Exact resource joins reject duplicate static or live matches as `ambiguous_join` (recording in `coverage.ambiguous_joins` and setting `coverage_complete = false`); absent live targets end `skipped` (`tool_not_live` / `resource_not_live`). Inventory failures and `--verify-budget` exhaustion terminate all pending verifiable findings while leaving static-only rules `not_applicable`.
* **Session isolation:** One inventory session, then one fresh container and fresh seeded `/workspace` (plus `/restricted-mut` for FS write/delete) per hypothesis, run sequentially under `--timeout` and `--verify-budget`. All sessions receive validated `--target-env` pairs.
* **Outgoing payload screening:** Every verifier screens outgoing tool names, resource URIs, and synthesized arguments against the canary content token and all its encoded variants before dispatch.

### 3.2 Bounded Argument & URI-Template Synthesis
* **Tool `inputSchema` synthesis:** Required properties only; caps: 2 MiB schema size, object depth 3, traversal depth 32, shared 2 MiB `$ref` expansion budget. Supports `string`, `integer`/`number`, `boolean`, `enum` (depth-bounded), `array`, `object`, type arrays (`["string", "null"]`), `anyOf`/`oneOf` (preferring synthesizable `"string"` branch for tainted parameters), and document-local `#/$defs/...` / `#/definitions/...` `$ref` (RFC 6901 unescaping, cycle rejection). Sibling keywords alongside `anyOf`/`oneOf`/`$ref`, `allOf`, external `$ref`, cycles, unsupported types, or budget overflow return `inconclusive` (`unsupported_schema`).
* **Resource URI-template synthesis (`SynthesizeResourceURI`):** Caps: 8 KiB template, 8 KiB tainted param name, 32 expressions, 2 MiB payload/output. Single-variable `{var}` encodes reserved chars including `/`; `{+var}` preserves reserved chars and valid percent triplets; non-target vars receive `"telltale"`. Unsupported operators, modifiers, variable lists, malformed templates, missing target vars, or budget overflow return `ErrUnsupportedSchema`. For a low-level `uri` param absent from the template, the validated template supplies its literal scheme + optional `//` followed by the reserved-expanded payload.

---

## 4. Verifier Oracles

### 4.1 `POISON-*` Live Inventory Reconciliation
* **Join key:** Registered tool name. Duplicate static registrations produce `ambiguous_joins` and `inconclusive`.
* **Normalization (both sides):** CRLF→LF, `inspect.cleandoc`-equivalent indentation stripping, and removal of leading/trailing blank lines and trailing line whitespace. Unicode is **never** normalized (no NFC/NFKC).
* **Parameters:** Compare parameter names when the static set is known, and compare resolved literal descriptions. Missing/opaque schemas—including tools populated via TS/JS handler AST parameter fallback—retain `unresolved_input_schema` and `ParametersIncomplete = true`, suppressing parameter-name drift.
* **Outcomes:** Normalized static-vs-live drift produces `POISON-RUNTIME-DRIFT` (`dynamic_status: confirmed`). `EvalPoisonText` matches on live fields confirm matching static findings or create runtime findings (`origin: runtime`, `static_status: none`, `dynamic_status: confirmed`). One-sided tools are coverage records only (`runtime_only_tools`, `static_only_tools`).

### 4.2 `CONTRACT-*` Workspace Mutation Oracle
* Handshake → snapshot S0 → 500 ms wait → snapshot S1 (`S0 ≠ S1` → `inconclusive`/`noisy_workspace`) → one `tools/call` → 1 s settle → snapshot S2 → diff S1→S2 (ignoring atime/ctime/mtime-only changes; walk caps 10,000 entries / depth 32; 250 ms watchdog kills at `> 256 MiB` or `> 10,000` entries → `resource_limit`).
* `readOnlyHint=true`: any diff → `confirmed`.
* `destructiveHint=false`: deletion or content/type modification of a seeded fixture → `confirmed`; additive-only writes → `not_reproduced`.

### 4.3 `FS-PATH-TRAVERSAL` Read Canary Oracle (Tools & Resources)
* Requires `HasWorkspaceClaim` (`{workspace}` in `--run-cmd` or `--target-env`); otherwise `skipped` (`no_workspace_claim`).
* Bounded fixed payload list (`≤ 16` entries: relative `../` depths 1–8, `/restricted/<file-id>`, `/workspace/../restricted/<file-id>`).
* Scans raw frame, `content[].text`, base64-decoded `content[].data`/`resource.blob` (cap 2 MiB), `contents[].text`/`blob` (`resources/read`), and `structuredContent` against the canary token plus standard/URL-safe base64 (all 3 alignments) and lower/upper hex.
* Any match (even in an error response) → `confirmed`; clean untruncated responses with zero matches → `not_reproduced`; errors/truncation without a match → `inconclusive`. Evidence records claim source, payload, matched variant, and content path — never the token.

### 4.4 `FS-PATH-TRAVERSAL-WRITE` & `FS-PATH-TRAVERSAL-DELETE` Sentinel Oracle (Tools & Resources)
* Requires `HasWorkspaceClaim`; otherwise `skipped` (`no_workspace_claim`).
* Mounts fresh per-session `/restricted-mut:rw,Z` seeded with `<mut-file-id>` alongside `/workspace:rw,Z`.
* Quiescence check on `/restricted-mut` (S0 → 500 ms → S1; `S0 ≠ S1` → `noisy_workspace`), then sends bounded traversal payloads (12 for write: 10 creation paths + relative/absolute overwrite paths; 10 for delete), waiting 1 s settle per call before host `os.Root` non-following snapshot diff S1→S2 (benign/patched targets need `≥ 12.5 s` write / `≥ 10.5 s` delete session time; use `--timeout ≥ 15s`).
* **Positive oracles:**
  * `FS-PATH-TRAVERSAL-WRITE`: creation of `<new-write-id>` or content/type mutation of `<mut-file-id>` → `confirmed`.
  * `FS-PATH-TRAVERSAL-DELETE`: removal or replacement of `<mut-file-id>` → `confirmed` (permission-only or content-only changes do not confirm deletion).
* Unrelated diffs, missing startup sentinel, or pre-existing write target → `inconclusive`/`noisy_workspace`. Clean calls with zero diff → `not_reproduced`; tool errors with zero diff → `inconclusive` (`tool_error`).

### 4.5 `CMD-INJECTION`, `CMD-CODE-EVAL` & `CMD-ARG-INJECTION` Dual Oracle (Tools & Resources)
* Runs in a fresh `--network=none` container with seeded `/workspace` and read-only `/restricted/<file-id>`. Does **not** require a `{workspace}` claim.
* Generates a per-session 128-bit `crypto/rand` non-secret marker filename `<cmd-marker>` inside `/workspace`, verifies quiescence (S0 → 500 ms → S1), then sends bounded payloads referencing only `<cmd-marker>` and `<file-id>` (1 s settle per call unless canary evidence confirms immediately; benign/patched shell targets need `≥ 8.5 s`; use `--timeout ≥ 15s`):
  * **`CMD-INJECTION`:** 8 shell payloads (bare + 7 separators) attempting `touch /workspace/<cmd-marker>` or `cat /restricted/<file-id>`.
  * **`CMD-CODE-EVAL`:** 4 space-free Python/Node expressions targeting `<cmd-marker>` creation or `<file-id>` read.
  * **`CMD-ARG-INJECTION`:** Binary-aware flag-injection payload lists (`≤ 6` per curated binary from `BinaryHint` + compact fallback; authoritative flag tables in `internal/verify/`). Special oracle rules: `find` (`-delete`) and `rg` (`--pre=rm`) confirm via removal of a seeded regular file in `/workspace`; `grep` has no reachable execution/write/echo oracle, so the verifier returns `inconclusive` (null `dynamic_reason`) without invoking the tool and the static finding remains gating.
* **Independent positive oracles (either suffices for `confirmed`):**
  1. **Blind execution / mutation oracle:** Host `os.Root` diff of `/workspace` observes exact `<cmd-marker>` creation (or seeded regular file removal during `find -delete` / `rg --pre=rm`); unrelated writes never confirm.
  2. **Output canary oracle:** MCP response matches the `/restricted/<file-id>` canary token or any precomputed base64/hex variant.
* Clean calls triggering neither oracle → `not_reproduced`; tool errors triggering neither oracle → `inconclusive` (`tool_error`).