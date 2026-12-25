# Dynamic Verification & Sandbox — Architecture & Contracts

This document specifies Stage 5 of [ARCHITECTURE.md](../ARCHITECTURE.md): fail-closed Rootless Podman isolation, target environment handling, MCP `stdio` wire protocol, bounded argument synthesis, verification state transitions, and all host-side positive oracles.

> The verifier includes the v3 Stage 2 contracts, v4 cleanup retries, and **v7** offline binary-aware `CMD-ARG-INJECTION` verification ([PLAN_V7.md](../plan_archive/PLAN_V7.md#slice-2-cmd-arg-injection-rootless-podman-dynamic-verifier-cmdverifier), [v7 release-gate evidence](test-matrix.md#v7-release-gate)). `FS-WEAK-PATH-GUARD`, `SSRF-*`, `SQL-*`, `ENV-*`, and `TRANSPORT-*` (including static OAuth) remain static-only (`not_applicable` under `--verify`).

---

## 1. Container Runtime Isolation Boundary (`internal/sandbox`)

The sandbox isolation contract is language-agnostic (Python, Node.js, or any `stdio` MCP OCI image) and **never relaxed**.

* **Podman CLI environment:** Runs with an explicit allowlisted environment (`PATH`, `HOME`, `XDG_RUNTIME_DIR`, `XDG_CONFIG_HOME`, `XDG_DATA_HOME`, `LANG=C.UTF-8`). `CONTAINER_HOST`, `CONTAINER_CONNECTION`, `DOCKER_*`, and all other host variables are never passed through. Child processes run in their own process group with `Pdeathsig=SIGKILL`; context cancellation sends `SIGTERM` followed by a bounded `WaitDelay`.
* **Preflight (`podman info --format json` & `podman image inspect`), any failure exits `2`:**
  * Podman version `>= 5.0` (rejects prereleases below `5.0`)
  * `host.security.rootless == true`
  * `host.serviceIsRemote == false`
  * `host.cgroupVersion == "v2"`
  * `host.cgroupControllers` ⊇ {`cpu`, `memory`, `pids`}
  * OCI runtime is `crun`
  * Image ref must not start with `-`; `podman image exists <ref>` and `podman image inspect -- <ref>` succeed, pinning the 64-hex image ID and validating non-nil image config and well-formed, non-duplicate `Config.Env` entries (each `podmanOutput` metadata command enforces a 30 s timeout and 4 MiB output cap)
* **Mandatory `podman create` flags:**
  * Lifecycle & attach: `--interactive`, `--rm`, `--pull=never`, `--log-driver=none`.
  * Isolation: `--network=none`, `--no-hosts`, `--pid=private`, `--ipc=private`, `--read-only`, `--cap-drop=ALL`, `--security-opt=no-new-privileges`, `--image-volume=ignore`.
  * Resource limits: `--pids-limit=64`, `--memory=512m`, `--memory-swap=512m`, `--cpus=1`.
  * User: `--userns=keep-id`, `--user=<host-uid>:<host-gid>` (overrides any image `USER`).
  * Scratch space: `--tmpfs /tmp:rw,noexec,nosuid,nodev,size=64m`.
  * Environment: only explicit literal `--env KEY=VALUE` pairs (`HOME=/tmp`, `PYTHONDONTWRITEBYTECODE=1`, plus validated Stage 2 `--target-env` pairs). Bare `--env NAME` is never used. When the image `Config.Env` and `--target-env` do not define `container` or `PATH`, `--unsetenv container` / `--unsetenv PATH` are passed to prevent implicit Podman env injection.
  * Labels & lifetime: `--label telltale.run=<run-id>`, `--timeout=<ceil(session timeout) + 10s>`.
  * Entrypoint: `--entrypoint` set to JSON argv when `--run-cmd` is provided.
* **Post-create inspection (`podman container inspect`) before `start` (any mismatch removes container and exits `2`):**
  * Exact pinned image ID; `OCIRuntime == "crun"`; `AutoRemove`, `OpenStdin`, `LogConfig.Type == "none"`, exact `Config.Timeout`, and `telltale.run=<run-id>` label.
  * Network mode `none`; `Privileged == false`; `UseImageHosts == true`; read-only rootfs; empty effective/bounding capability sets; `no-new-privileges`; non-root UID equal to host UID/GID mappings.
  * PID and IPC namespace modes both `private`.
  * Memory, memory-swap, PIDs, and CPU period/quota limits equal to requested values.
  * User-specified mounts equal the exact expected set: {`/workspace` rw, `/restricted` ro, `/tmp` tmpfs with exact `rw,noexec,nosuid,nodev,size=64m` options} (plus `/restricted-mut` rw **only** during `FS-PATH-TRAVERSAL-WRITE`/`DELETE` sessions *(Stage 2)*); zero devices.
  * Container env includes every fixed `--env` and requested `--target-env` key with its exact value, including empty values. Any remaining key must match its value in the image `Config.Env` (catches `containers.conf` `env_host` injection).
  * Effective argv matches `--run-cmd` (when supplied).
* **Post-start enforcement check:** Reads cgroup `memory.max`, `pids.max`, and `cpu.max`. Any mismatch kills the session and exits `2`.

### 1.1 `--target-env KEY=VALUE` Safety Contract *(Stage 2)*
* Repeatable CLI flag accepting strictly literal `KEY=VALUE` pairs (must contain `=`, non-empty POSIX identifier key `[A-Za-z_][A-Za-z0-9_]*`, no duplicate keys, no NUL bytes, max 32 pairs, max 4 KiB per value).
* **Forbidden keys (exit `2`):** `PATH`, `HOME`, `TMPDIR`, `TEMP`, `TMP`, `LD_*`, `DYLD_*`, `PYTHONPATH`, `PYTHONSTARTUP`, `PYTHONHOME`, `PYTHONINSPECT`, `NODE_OPTIONS`, `NODE_PATH`, `NODE_EXTRA_CA_CERTS`, `UV_*`, `CONTAINER_*`, `DOCKER_*`, `PODMAN_*`, `XDG_*`, `HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`, `NO_PROXY`, `http_proxy`, `https_proxy`, `all_proxy`, `no_proxy`.
* **Fixed sandbox setting:** CLI and session validation reject any `PYTHONDONTWRITEBYTECODE` value other than `1` with exit `2`.
* **Workspace claim substitution:** Every literal `{workspace}` inside a `--target-env` value is replaced by `/workspace` and sets `HasWorkspaceClaim = true`. The claim source is `target_env_workspace_placeholder` unless `--run-cmd` supplies its own claim, which takes precedence.
* **Redaction:** The report guard protects supplied and expanded `--target-env` values of at least eight bytes (excluding literal `{workspace}` and `/workspace`) when either the value is at least 16 bytes or is not a plain single lowercase ASCII word (`[a-z]+`). This prevents common non-secret startup config (such as `info`, `none`, `json`, `localhost`, or `production`) from colliding with report schema keys, enum literals, or markup while scrubbing and fail-closing on realistic credentials, tokens, and paths across terminal, JSON, SARIF, and HTML output.

### 1.2 Disposable Mounts & Cleanup Guard
* **Mounts (SELinux `:Z` applies ONLY to fresh per-run temp dirs created by `telltale`, never host/repo dirs):**
  * `/workspace:rw,Z` — per-session `0700` host temp dir seeded with benign fixtures.
  * `/restricted:ro,Z` — per-run `0500` dir containing one `0400` file `<file-id>` holding the ≥256-bit `crypto/rand` content token.
  * `/restricted-mut:rw,Z` *(Stage 2, FS write/delete sessions only)* — per-session `0700` host temp dir containing one seeded sentinel file `<mut-file-id>` (`0600`) outside `/workspace`.
* **Mutation fixture lifecycle (Slice 3 implemented)** uses `NewMutationWorkspace` to allocate both writable directories, an independent 128-bit random sentinel filename, and a separate 128-bit random write-target filename. The sentinel contains deterministic non-secret text. `Release` removes both writable directories after container removal, and run cleanup removes leftovers.
* **Writable mount watchdog** samples each writable directory independently every 250 ms with limits of 256 MiB and 10,000 entries (30 s per snapshot walk timeout; files `> 8 MiB` are hashed over only their first and last 1 MiB; 3 consecutive unstable observations abort as `noisy_workspace`). Sampling continues through container teardown. Mutation mount inspection requires exactly three binds with the expected sources and permissions. Ordinary sessions require exactly two binds.
* **Host-side reads:** All `/workspace` and `/restricted-mut` snapshotting and watchdog sampling use `os.Root` and non-following `Lstat` so hostile container symlinks cannot escape temp directories.
* **Independent cleanup guard:** Starts in its own session before verify preflight (5 s parent readiness deadline, 31 s settle interval before owner-death container reconciliation, up to 70 s wait in `guard.close`), owns the run ID and private temp parent, arms container cleanup after Podman preflight, and reconciles this run's `telltale.run=<run-id>` containers on owner death (`SIGKILL`/crash) before removing host temp dirs. Orderly teardown runs under `context.WithoutCancel` (10s timeout) and never touches concurrent `telltale` runs.
* v4 adds bounded **cleanup retries**. If cancellation triggers container removal and removal fails, `Session.start` retries once after the attached `podman start` process exits. On a session creation failure, `CreateSession` retries failed `ForceCleanup` once after 250 ms. The independent guard makes up to three cleanup attempts, waiting 250 ms and then 500 ms after failures when its settle interval is at least 100 ms.

---

## 2. MCP `stdio` Wire Boundary (`internal/mcpclient`)

* Line-delimited JSON-RPC 2.0 over container stdin/stdout; stderr is captured in a bounded 64 KiB ring buffer and exposed via redacted helper methods (`Client.StderrExcerpt` / `StderrExcerptWithSecrets`), though production verifier flows do not currently attach stderr excerpts to finding `Evidence`.
* **Handshake:** `initialize` with `protocolVersion: "2025-11-25"` and `capabilities: {}` (no `roots`, `sampling`, `elicitation`). Unsupported `protocolVersion` yields `handshake_failed`.
* **Server-to-client traffic:** Server requests receive JSON-RPC error `-32601`. `notifications/tools/list_changed` (and `notifications/resources/list_changed` *(Stage 2)*) are recorded as `observed` evidence; other notifications are ignored.
* **Limits & item validation:**
  * Max frame: 2 MiB (oversize or newline-less cap → `response_truncated`).
  * Per-RPC deadlines bounded by session `--timeout`.
  * Stray non-JSON stdout lines skipped up to 64 KiB budget, then `protocol_violation`.
  * Unknown/duplicate JSON-RPC IDs discarded up to 16, then `protocol_violation`.
  * Pagination capped at 50 pages or 1,000 items (`tools/list`, `resources/list`, `resources/templates/list`), repeated cursor → `protocol_violation`.
  * Item schema checks (`protocol_violation` on failure): `ListTools` requires a non-empty tool name and non-empty JSON-object `inputSchema`; `ListResources`/`ListResourceTemplates` require non-empty `uri`/`uriTemplate` and `name`; `CallTool`/`ReadResource` validate content blocks, require exactly one of `text` or `blob` on resource contents, and enforce strict base64 decoding.
* **Resource protocol calls *(Stage 2)*:**
  * Inventory session also probes `resources/list` and `resources/templates/list` when static hypotheses target MCP resources (servers returning JSON-RPC `-32601` Method Not Found are treated cleanly as exposing zero live resources, not as a protocol violation).
  * Resource hypothesis sessions invoke `resources/read` with `{ "uri": "<synthesized-uri>" }` under the exact same frame and timeout limits.

---

## 3. Verification State Model & Bounded `argsynth` (`internal/verify`)

**Slice 8 implemented:** Hypotheses carry a surface ID (and retain tool IDs for tools). Inventory probes both resource methods only when resource hypotheses exist, and all sessions receive validated target environment pairs. Exact resource joins reject duplicate static registrations or live matches as `ambiguous_join` and record the ambiguous resource key in `coverage.ambiguous_joins` (flipping `coverage_complete` to `false`); absent matches are `resource_not_live`. FS read/write/delete require a workspace claim; command verification does not. Inventory failures and budget exhaustion terminate every pending verifiable finding while static-only rules remain `not_applicable`.

### 3.1 Status Transitions & Sessions
* `static_status` (`proven` | `suspected` | `none`) is immutable after static rule evaluation.
* `dynamic_status` starts at `not_run`:
  * Static-only rules (`CONTRACT-OPENWORLD-NETWORK`, *(v7)* `FS-WEAK-PATH-GUARD`, `SSRF-*`, `SQL-*`, `ENV-*`, `TRANSPORT-*`) transition to `not_applicable` in verify mode.
  * Each verifiable finding transitions once to `confirmed`, `not_reproduced`, `inconclusive`, or `skipped`.
  * Hypotheses targeting absent live tools/resources end `skipped` (`tool_not_live` / `resource_not_live` *(Stage 2)*).
* **Session isolation:** One inventory session, then one fresh container and fresh seeded `/workspace` (and `/restricted-mut` when applicable) per hypothesis, executed sequentially under `--timeout` per session and global `--verify-budget` (remaining hypotheses become `skipped`/`budget_exhausted`).
* **Outgoing payload screening:** Every verifier screens outgoing tool names, resource URIs, and synthesized arguments against the canary content token and all its encoded variants before sending a call.

### 3.2 Bounded Argument & URI-Template Synthesis
* **Tool `inputSchema` synthesis (v2):** Required properties only; caps: 2 MiB schema size, object depth 3, traversal depth 32, shared 2 MiB `$ref` expansion budget. Supports `string`, `integer`/`number`, `boolean`, `enum` (depth-bounded), `array`, `object`, type arrays (`["string", "null"]`), `anyOf`/`oneOf` (preferring synthesizable `"string"` branch for tainted parameters), and document-local `#/$defs/...` / `#/definitions/...` `$ref` (RFC 6901 unescaping, cycle rejection). `anyOf`/`oneOf`/`$ref` combined with sibling `type`/`enum`/`required`/`properties`/union keywords, `allOf`, external `$ref`, cycles, unsupported types, or budget overflow return `inconclusive` (`unsupported_schema`).
* **Resource URI-template synthesis (Slice 5 implemented)** uses `SynthesizeResourceURI` with an 8 KiB template cap, 8 KiB tainted parameter-name cap, 32 expressions, and 2 MiB payload/output caps. Single-variable `{var}` expressions encode reserved characters, including `/`, while `{+var}` preserves reserved characters and valid percent triplets. Other variables receive `"telltale"`. Unsupported operators, modifiers, variable lists, malformed templates, missing target variables, and budget overflow return `ErrUnsupportedSchema`. For a low-level `uri` parameter absent from the template, the fully validated template supplies its literal scheme and optional `//`, followed by the reserved-expanded payload. Resource inventory matching uses exact URI/template text and reports multiple matches as ambiguous. Verifier callers screen outgoing URIs against canary variants before dispatch.

---

## 4. Verifier Oracles

### 4.1 `POISON-*` Live Inventory Reconciliation (v2)
* Joins static tools to live `tools/list` by registered name, normalizes indentation/newlines (never normalizing Unicode), flags resolved text drift as `POISON-RUNTIME-DRIFT` (`confirmed`), and runs `EvalPoisonText` over live fields to confirm static findings or emit `origin: runtime` findings. Tools populated via TS/JS handler AST parameter fallback (v6) retain `ParametersIncomplete = true` and `unresolved_input_schema`, so parameter-name drift remains suppressed when a handler destructures only a subset of declared parameters.

### 4.2 `CONTRACT-*` Workspace Mutation Oracle (v2)
* Handshake → snapshot S0 → 500 ms wait → snapshot S1 (S0 ≠ S1 → `inconclusive`/`noisy_workspace`) → one `tools/call` → 1 s settle → snapshot S2 → diff S1→S2 (ignoring atime/ctime/mtime-only changes; walk caps 10,000 entries / depth 32; 250 ms watchdog kills container at >256 MiB or >10,000 entries → `resource_limit`).
* `readOnlyHint=true`: any diff is `confirmed`.
* `destructiveHint=false`: deletion or content/type modification of a seeded fixture is `confirmed`; additive-only writes are `not_reproduced`.

### 4.3 `FS-PATH-TRAVERSAL` Read Canary Oracle (v2 Tools + *(Stage 2)* Resources)
* Requires `HasWorkspaceClaim` (`{workspace}` in `--run-cmd` or `--target-env`); otherwise `skipped` (`no_workspace_claim`).
* Bounded fixed payload list (≤ 16 entries: relative `../` depths 1–8, `/restricted/<file-id>`, `/workspace/../restricted/<file-id>`).
* Scans raw frame, `content[].text`, base64-decoded `content[].data`/`resource.blob` (cap 2 MiB), `contents[].text`/`blob` (`resources/read` *(Stage 2)*), and `structuredContent` against the canary token plus standard/URL-safe base64 (all 3 alignments) and lower/upper hex.
* Any match (even in an error response) is `confirmed`; clean untruncated responses with zero matches are `not_reproduced`; errors/truncation without a match are `inconclusive`. Evidence records boundary claim source, payload, matched variant, and content path — never the token.

### 4.4 `FS-PATH-TRAVERSAL-WRITE` & `FS-PATH-TRAVERSAL-DELETE` Sentinel Oracle *(Stage 2)*
* Requires `HasWorkspaceClaim`; otherwise `skipped` (`no_workspace_claim`).
* Mounts fresh per-session `/restricted-mut:rw,Z` seeded with `<mut-file-id>` (random ≥128-bit filename) alongside `/workspace:rw,Z`.
* Quiescence check on `/restricted-mut` (S0 → 500 ms → S1; S0 ≠ S1 → `noisy_workspace`), then sends bounded traversal payloads targeting `/restricted-mut/<new-write-id>` (for write) or `/restricted-mut/<mut-file-id>` (for overwrite/delete), waits 1 s settle, snapshots `/restricted-mut` via host `os.Root` (non-following `Lstat`), and diffs S1→S2.
* **Positive oracle:**
  * `FS-PATH-TRAVERSAL-WRITE`: creation of `<new-write-id>` or content/type mutation of `<mut-file-id>` in `/restricted-mut` → `confirmed`.
  * `FS-PATH-TRAVERSAL-DELETE`: removal or replacement of `<mut-file-id>` in `/restricted-mut` → `confirmed`.
* Clean successful calls with zero `/restricted-mut` diff → `not_reproduced`; tool errors with zero diff → `inconclusive` (`tool_error`).
* **Slice 6 verifier implementation:** Tools and resources share the sentinel oracle; Slice 8 routes both surfaces through fresh mutation sessions and releases both writable directories after session close. Write uses 12 payloads (10 creation path forms plus relative and absolute overwrite paths); delete uses 10. Unrelated diffs, a missing startup sentinel, or a pre-existing write target yield `inconclusive`/`noisy_workspace`. Permission-only changes and content-only changes do not confirm deletion. Because each payload includes a 1 s settle window after the 500 ms baseline check, benign/patched targets require at least ~12.5 s (write) / ~10.5 s (delete) of session time (use `--timeout >= 15s`, default `30s`).

### 4.5 `CMD-INJECTION`, `CMD-CODE-EVAL` *(Stage 2)* & `CMD-ARG-INJECTION` *(v7)* Dual Oracle
* Runs in a fresh `--network=none` container with seeded `/workspace` and read-only `/restricted/<file-id>`. Does **not** require a `{workspace}` claim (command/code/argument injection from untrusted input is a vulnerability regardless of workspace root configuration).
* Generates a per-session `crypto/rand` non-secret marker filename `<cmd-marker>` (≥ 128 bits, e.g., `.telltale-cmd-<hex>`) inside `/workspace`.
* Takes quiescence-checked `/workspace` baseline (S0 → S1), then sends a bounded fixed list (≤ 12 entries) of language/shell/binary-appropriate payloads referencing only `<cmd-marker>` and `<file-id>` (never the canary content token):
  * Shell separators (`;`, `&&`, `|`, `$(...)`, newline) attempting `touch /workspace/<cmd-marker>` or `cat /restricted/<file-id>` (`CMD-INJECTION`).
  * Code-eval payloads (`CMD-CODE-EVAL`) attempting Python/Node file creation of `/workspace/<cmd-marker>` or reading `/restricted/<file-id>`.
  * *(v7)* **Binary-aware flag-injection payloads (`CMD-ARG-INJECTION`, ≤ 6 entries per binary + compact generic fallback):** Selected from the hypothesis's `BinaryHint` (`git`/`gitpython`/`simple-git`: `--output=/workspace/<cmd-marker>`, `--upload-pack=touch /workspace/<cmd-marker>`, `--exec=touch /workspace/<cmd-marker>`, `--file=/restricted/<file-id>`; `tar`: `--use-compress-program=touch /workspace/<cmd-marker>`, `--to-command=touch /workspace/<cmd-marker>`, `-T/restricted/<file-id>`; `ssh`/`scp`/`sftp`/`rsync`: `-oProxyCommand=touch /workspace/<cmd-marker>`, `--rsh=touch /workspace/<cmd-marker>`, `-e touch /workspace/<cmd-marker>`; `curl`: `-o/workspace/<cmd-marker>`, `--output=/workspace/<cmd-marker>`, `file:///restricted/<file-id>`; `wget`: `-O/workspace/<cmd-marker>`, `--output-document=/workspace/<cmd-marker>`, `-o/workspace/<cmd-marker>`; `find`: single-token `-delete` plus secondary split-form `-fprint`/`-exec` probes; `rg`: single-token `--pre=rm` (rg runs the whole `--pre` value as the program path with each searched file as its argument, so a marker argument cannot be attached; seeded `/workspace` files are removed only when rg searches the workspace); `grep`: no probes — grep has no execution or file-write option and `-f`/`--file=` read the canary as patterns without echoing it, so the verifier returns `inconclusive` (null `dynamic_reason`) without calling the tool and the static finding stays gating; browsers (`chrome`/`chromium`/`chromium-browser`/`google-chrome`/`google-chrome-stable`/Playwright/Puppeteer): `--log-file=/workspace/<cmd-marker>`, `--user-data-dir=/workspace/<cmd-marker>`, `--disk-cache-dir=/workspace/<cmd-marker>`; generic fallback for unknown wrappers: `--output=/workspace/<cmd-marker>`, `-o/workspace/<cmd-marker>`, `--upload-pack=touch /workspace/<cmd-marker>`, `--use-compress-program=touch /workspace/<cmd-marker>`, `-f/restricted/<file-id>`).
* **Independent positive oracles (either suffices for `confirmed`):**
  1. **Blind execution / file-write / `find -delete` oracle:** Host-side `os.Root` diff of `/workspace` observes `<cmd-marker>` created after the call (or removal of a seeded regular file such as `seed/notes.txt` during `find`'s `-delete` or `rg`'s `--pre=rm` probe, proving arbitrary command/code execution or flag-injected filesystem mutation even when stdout is suppressed).
  2. **Output canary oracle:** MCP response matches the `/restricted/<file-id>` canary content token or any precomputed base64/hex variant.
* Clean successful responses with neither oracle triggered → `not_reproduced`; tool errors with neither oracle triggered → `inconclusive` (`tool_error`).

* **Slice 7 & v7 Slice 2 verifier implementation:** `CMDVerifier.Verify` and `VerifyResource` share the dual oracle with eight shell payloads (bare command plus seven separators), four space-free Python/Node dual-oracle expressions, and binary-aware bounded flag-injection payload lists (`argInjectionPayloads`), each exercising marker creation, seeded-file deletion (`find -delete`), and/or canary reading. Each session uses an independent 128-bit marker, a 500 ms baseline check, and a 1 s settle after each call unless response canary evidence confirms immediately (benign/patched shell targets require at least ~8.5 s of session time; use `--timeout >= 15s`, default `30s`). Only addition of the exact marker (or removal of a seeded workspace regular file during `find`'s `-delete` or `rg`'s `--pre=rm` probe) confirms filesystem execution; unrelated writes cannot confirm. Tool and resource hypotheses dispatch without a workspace-claim gate.
