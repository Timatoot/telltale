# `telltale` Gap Remediation — Opengrep Sinks, Return-Side Secret Leaks & Stage 1 Oracles Plan

> **Execution Track:** Track 3 of 5 (Opengrep Sinks, `SECRET-RETURN-LEAK` & Stage 1 Dynamic Oracles).
> **Shared-File Merge Order:** Touches `internal/opengrep/{parser,prefilter}.go`, `internal/rules/engine.go`, `internal/verify/{cmd,ssrf,retry}.go`, and `internal/eval/escalate/escalate.go`. Safe to develop in parallel with Tracks 1, 2, 4, and 5; rebase cleanly on `internal/opengrep/{parser,prefilter}.go` and `internal/rules/engine.go` before final merge.
> **Target implementers:** Autonomous implementation agents (e.g., DeepSeek Flash). Execute slices strictly in dependency order. All unit tests must run 100% offline; container tests stay behind `//go:build integration`.

---

## Agent Execution Protocol (Read Before Coding)

1. **Scope discipline:**
   - Implement ONLY the five gap areas covered here: STDIO launcher injection, container-CLI argument injection (`docker`/`podman`/`kubectl`), missing deserialization/SSTI/VM-escape sinks + Stage 1 payloads, Stage 1 `file:///` SSRF-to-LFI oracle, and `SECRET-RETURN-LEAK`.
   - Respect `docs/SPEC.md` §6: zero host execution of target code, zero network access in offline packages, zero new third-party dependencies.
2. **Offline vs. networked isolation (SACRED):**
   - Never import `internal/eval` from `internal/opengrep`, `internal/rules`, or `internal/verify`. Updating `isRecognizedArgBinary` in `internal/eval/escalate/escalate.go` is strictly a one-way consumer update.
3. **Honest canary & oracle invariants (SACRED):**
   - NEVER embed canary content tokens in any outgoing Stage 1 payload (`commandPayloads`, `argInjectionPayloads`, `file:///restricted/<file-id>`). Reference ONLY non-secret scanner-generated fixture paths (`/workspace/<marker>`, `/restricted/<file-id>`).
   - Never confirm a dynamic finding without an independent host-side kernel (`seccomp`), filesystem (`inotify` / `os.Root` workspace marker), or canary-content match oracle.
   - Preserve frozen Schema `1.2` finding IDs (`ENV-VARIABLE-EXPOSURE`, `CMD-INJECTION`, `CMD-CODE-EVAL`, `CMD-ARG-INJECTION`, `SSRF-UNRESTRICTED-URL`) and their existing fingerprints.
4. **Opengrep & Prefilter sync invariant:**
   - Every new rule file, rule ID, and sink token added under `internal/opengrep/rules/{python,typescript}/` MUST have matching prefilter tokens in `internal/opengrep/prefilter.go`, matching parser registration in `internal/opengrep/parser.go`, and passing paired `.py`/`.ts` rule test files (`opengrep validate` + `opengrep test`).
5. **Linter & Go invariants (`.golangci.yml` v2):**
   - Wrap errors with `%w`; compare via `errors.Is`/`errors.As` (`errorlint`).
   - Every slice must pass:
     ```bash
     opengrep validate ./internal/opengrep/rules && opengrep test ./internal/opengrep/rules
     CGO_ENABLED=1 go test -race -count=1 ./...
     golangci-lint fmt ./... && golangci-lint run ./...
     ```

---

## Goal Description

Expand static sink coverage and Stage 1 dynamic exploit confirmation across five high-severity vulnerability classes (covering CVE-2026-17626, CVE-2026-76404, CVE-2026-69256, and CVE-2026-25905):

1. **STDIO Launcher Injection (`StdioClientTransport` / `StdioServerParameters`) (Slice 1):**
   - Add Opengrep taint rules (and prefilter tokens `StdioClientTransport`, `StdioServerParameters`) tracing tool/resource/prompt inputs into `StdioClientTransport({ command, args })` (TS/JS) and `StdioServerParameters(command=..., args=...)` (Python).
   - Tainted `command` (or tainted `args` with an interpreter `command` such as `sh`/`bash`/`python`/`node`/`npx`/`uvx`) emits `CMD-INJECTION`; tainted `args` with a constant non-interpreter `command` emits `CMD-ARG-INJECTION` (populating `ArgBinaryHint` when recognized); constant `command` and `args` stay clean.
2. **Container-CLI Argument Injection (`docker`, `podman`, `kubectl` — CVE-2026-17626) Across All 5 Layers (Slice 2):**
   - Layer 1: Python & TS `cmd_arg_taint.yaml` and `cmd_sinks_extra.yaml` (+ prefilter tokens `docker`, `podman`, `kubectl` and `--` / hex-ID allowlist sanitizers).
   - Layer 2: `internal/opengrep/parser.go` `ArgBinaryHint`.
   - Layer 3: Python & TS extractor wrapper hints (`internal/extract/python/sinks.go`, `internal/extract/typescript/sinks.go`, e.g., `docker` SDK / `kubectl` wrappers).
   - Layer 4: `internal/eval/escalate/escalate.go` `isRecognizedArgBinary`.
   - Layer 5: `internal/verify/cmd.go` `argInjectionPayloads` (`-v /restricted:/mnt`, `--privileged`, etc. verified via seccomp `execve argv[]`) and `cmdBinaryAliases`.
3. **Deserialization, SSTI & VM-Escape Sinks + Stage 1 `CMD-CODE-EVAL` Payloads (Slice 3 — CVE-2026-76404, CVE-2026-69256, CVE-2026-25905):**
   - Python `code_eval_bridge.yaml` (+ prefilter tokens): add `cloudpickle.load`/`loads`, `joblib.load`, `mako.template.Template`, `yaml.unsafe_load_all`, `yaml.full_load`, AND move `pandas.read_pickle` exclusively out of `fs_read_sinks_extra.yaml` (and its fs-read prefilter tokens) into `code_eval_bridge.yaml` (`CMD-CODE-EVAL`).
   - TS/JS `code_eval_bridge.yaml` (+ prefilter tokens): add `node-serialize.unserialize`, `ejs.render`, `pug.render`, `nunjucks.renderString` (taint focused on the template-source argument only, not context data), `pyodide.runPythonAsync`, `vm2.NodeVM`/`vm2.VM`, and `isolated-vm`.
   - Stage 1 `internal/verify/cmd.go`: extend `commandPayloads(cmdCodeEval, marker, fileID)` with bounded base64 pickle `__reduce__`, PyYAML `!!python/object/apply`, Jinja2/Mako, and EJS marker payloads (prioritized by sink/callee hint when known; update `internal/verify/cmd_test.go`).
4. **Stage 1 `file:///` SSRF-to-LFI Oracle (Slice 4):**
   - Append `file:///restricted/<file-id>` to `internal/verify/ssrf.go` probes for `SSRF-UNRESTRICTED-URL` (running even without a `{workspace}` claim), allow `file://` in `internal/verify/retry.go`, and confirm `SSRF-UNRESTRICTED-URL` via seccomp `openat`/`openat2` on `/restricted/<file-id>`, host `inotify`, or response canary match.
5. **Bidirectional Return-Side Secret Leaks (`SECRET-RETURN-LEAK`), Fixtures & Docs Sync (Slice 5):**
   - Add additive Schema `1.3` Opengrep taint rule `return_secret_taint.yaml` (Python & TS/JS, registered in `parser.go`, `prefilter.go`, and `rules/engine.go`, strictly separate from frozen `ENV-VARIABLE-EXPOSURE`) emitting `SECRET-RETURN-LEAK` (`high`, `suspected`, `FamilyEnvLeak`, CWE-200/CWE-532, OWASP `MCP01`, static-only `not_applicable` in Stage 1 `--verify`).
   - Trace secret-named env keys (`SECRET|TOKEN|PASSWORD|API_KEY|PRIVATE_KEY|CREDENTIAL|DSN`), credential file literals (`.env`, `.aws/credentials`, `/var/run/secrets/kubernetes.io/serviceaccount/token`), and inbound `Authorization` headers into tool return values / `TextContent` / `CallToolResult`, sanitizing boolean presence checks, hashes (`sha256`), and redaction/masking helpers.

---

## Confirmed Decisions

> [!NOTE]
> 1. **STDIO Launcher Finding Split:** Tainted `command` (or tainted `args` paired with an interpreter `command`: `sh`, `bash`, `zsh`, `cmd`, `powershell`, `pwsh`, `python`, `python3`, `node`, `deno`, `bun`, `npx`, `uvx`, `ruby`, `perl`) emits `CMD-INJECTION` (`cmd-exec`, `high`, CWE-78). Tainted `args` paired with a constant non-interpreter `command` emits `CMD-ARG-INJECTION` (`cmd-arg-exec`, `high`, CWE-88, populating `BinaryHint` via `opengrep.ArgBinaryHint`). Constant `command` + constant `args` emit zero findings.
> 2. **`pandas.read_pickle` Deduplication:** Move `read_pickle` **exclusively** from `internal/opengrep/rules/python/fs_read_sinks_extra.yaml` into `internal/opengrep/rules/python/code_eval_bridge.yaml` (`CMD-CODE-EVAL`, CWE-502/CWE-94). Remove `read_pickle` from the fs-read prefilter token list in `internal/opengrep/prefilter.go:542` and add it to the code-eval prefilter token list so pickle RCE is never duplicated with path traversal.
> 3. **Stage 1 `file:///` SSRF-to-LFI Oracle:** Runs for `SSRF-UNRESTRICTED-URL` findings **even when `--target-env` / `--run-cmd` did not claim `{workspace}`** (since SSRF-to-LFI targets `/restricted/<file-id>` directly via URL). Confirms the existing `SSRF-UNRESTRICTED-URL` finding via any of three independent oracles: response canary match, seccomp `openat`/`openat2` targeting `/restricted/<file-id>`, or host `inotify` `IN_OPEN` on `/restricted/<file-id>`.
> 4. **Stage 1 `CMD-CODE-EVAL` Sink-Aware Payloads:** Extend `commandPayloads(cmdCodeEval, marker, fileID)` (adding a sink/callee hint parameter or helper `commandPayloadsForSink(ruleID, callee, marker, fileID)`) with bounded marker-touching payloads: base64 Python pickle `__reduce__`, PyYAML `!!python/object/apply`, Jinja2/Mako template expression, and EJS `<%= ... %>` template expression. When `callee` identifies a known sink family (`pickle`/`joblib`, `yaml`, `jinja`/`mako`, `ejs`), prioritize matching payloads first; otherwise send the full bounded list.
> 5. **`SECRET-RETURN-LEAK` Contract:** Additive Schema `1.3` rule ID `SECRET-RETURN-LEAK`, `Severity: model.High`, `StaticStatus: model.Suspected`, `Family: model.FamilyEnvLeak`, `CWE: ["CWE-200", "CWE-532"]`, `OWASP: ["MCP01"]`, `NormativeLevel: model.NormativeMUST`, static-only (`dynamic_status: "not_applicable"` under `--verify`). Completely separate from frozen Schema `1.2` `ENV-VARIABLE-EXPOSURE`.

---

## Additive Finding Catalog (Schema `1.3`)

| Finding ID | Severity | SARIF level | Family | CWE | OWASP | Normative | Dynamic `--verify` |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `SECRET-RETURN-LEAK` | `high` | `error` | `env_leak` | `CWE-200`, `CWE-532` | `MCP01` | `MUST` | `not_applicable` |

*(STDIO launcher injection, container-CLI arg injection, and deserialization/SSTI/VM-escape sinks reuse existing frozen Schema `1.2` IDs `CMD-INJECTION`, `CMD-ARG-INJECTION`, and `CMD-CODE-EVAL`; `file:///` SSRF-to-LFI confirms existing `SSRF-UNRESTRICTED-URL`.)*

---

## Architecture Dependency Graph

```mermaid
flowchart TD
    S1["Slice 1: STDIO Launcher Injection (StdioClientTransport / StdioServerParameters)"]
    S2["Slice 2: Container-CLI Arg Injection (docker/podman/kubectl across 5 layers)"]
    S3["Slice 3: Deserialization, SSTI & VM-Escape Sinks + Stage 1 CMD-CODE-EVAL Payloads"]
    S4["Slice 4: Stage 1 file:/// SSRF-to-LFI Oracle"]
    S5["Slice 5: Bidirectional SECRET-RETURN-LEAK, Fixtures & Living Docs Sync"]

    S1 --> S2
    S2 --> S3
    S3 --> S5
    S4 --> S5
```

*Parallelization notes:* Slice 4 (`verify/ssrf.go` + `verify/retry.go`) touches completely disjoint files from Slices 1–3 and can run in parallel with them.

---

## Risk & Edge-Case Traceability Matrix

| Risk ID | Area & Risk Summary | Covered In Slice(s) |
| :--- | :--- | :--- |
| **SRK-RISK-01** | **STDIO Constant-Command False Positives:** Flagging benign `new StdioClientTransport({ command: "node", args: ["server.js"] })` or `StdioServerParameters(command="python", args=["-m", "pkg"])` when no untrusted input reaches `command` or `args`. Must use taint mode with clean constant-arg negative tests. | Slice 1 |
| **SRK-RISK-02** | **Container-CLI Sanitizer & Seccomp Oracle Fidelity:** Benign `docker logs -- <hex-container-id>` or `kubectl get pod -- <validated-name>` must be sanitized by `--` end-of-options or hex/strict-ID regex allowlists. In Stage 1 `verify/cmd.go`, `docker`/`podman`/`kubectl` binaries may not exist inside `python:3.12-alpine`/`node:22-alpine` images, so seccomp `execve` `argv[]` interception MUST confirm option injection even if `execve` returns `ENOENT` or non-zero! | Slice 2 |
| **SRK-RISK-03** | **Template Context Data False Positives:** In `ejs.render(STATIC_TPL, { name: userInput })`, `pug.render(STATIC_TPL, { user: userInput })`, and `nunjucks.renderString(STATIC_TPL, { user: userInput })`, taint in the **second** (data/context) argument is NOT SSTI! Opengrep rules MUST focus taint exclusively on the first (template source) parameter (`focus-metavariable`). | Slice 3 |
| **SRK-RISK-04** | **`pandas.read_pickle` Existing Test Regression:** Removing `read_pickle` from `fs_read_sinks_extra.yaml` requires checking existing `fs_read_sinks_extra.py` tests and moving the `read_pickle` test case cleanly to `code_eval_bridge.py` + verifying `TestHeldOutCorpus`. | Slice 3 |
| **SRK-RISK-05** | **Stage 1 `file:///` SSRF Without Seccomp vs With Seccomp:** `verify/ssrf.go` currently returns `skipped(SeccompUnavailable)` if `!session.SeccompActive()`. Confirm whether `file:///` response-canary / `inotify` confirmation should still run when seccomp is active (preserving existing seccomp gate on `SSRFVerifier`) AND ensure `retry.go` does not accidentally rewrite `file://` payloads into `http://` when an error suggests `http://`. | Slice 4 |
| **SRK-RISK-06** | **`SECRET-RETURN-LEAK` Noise on Health/Status Checks:** Flagging `return {"has_token": bool(os.getenv("API_KEY"))}`, `return hashlib.sha256(secret.encode()).hexdigest()`, or `return mask_secret(token)` would create high-volume false positives. Must explicitly sanitize boolean checks, hash functions, length checks, and redaction/masking helpers. | Slice 5 |

---

## Proposed Changes (Vertical Slices)

### Slice 1: STDIO Launcher Injection (`StdioClientTransport` / `StdioServerParameters`)

- **Depends on:** Current `main` baseline
- **Implementation checklist:**
  - [ ] `[MODIFY]` `internal/opengrep/rules/typescript/cmd_taint.yaml` & `cmd_arg_taint.yaml` (plus paired `.ts` test files):
    - Trace untrusted input into `new StdioClientTransport({ command: $CMD, ... })` → `cmd-exec` (`CMD-INJECTION`).
    - Trace untrusted input into `new StdioClientTransport({ command: "...", args: $ARGS, ... })`: emit `cmd-exec` when constant `command` is an interpreter (`sh`, `bash`, `zsh`, `cmd`, `powershell`, `pwsh`, `python`, `python3`, `node`, `deno`, `bun`, `npx`, `uvx`, `ruby`, `perl`), and `cmd-arg-exec` (`CMD-ARG-INJECTION`) when constant `command` is a non-interpreter executable (`[SRK-RISK-01]`).
  - [ ] `[MODIFY]` `internal/opengrep/rules/python/cmd_taint.yaml` & `cmd_arg_taint.yaml` (plus paired `.py` test files):
    - Trace untrusted input into `StdioServerParameters(command=$CMD, ...)` → `cmd-exec`.
    - Trace untrusted input into `StdioServerParameters(command="...", args=$ARGS, ...)` with the exact same interpreter vs non-interpreter split (`[SRK-RISK-01]`).
  - [ ] `[MODIFY]` `internal/opengrep/prefilter.go`:
    - Add `"StdioClientTransport"` (TS/JS) and `"StdioServerParameters"` (Python) to the `cmd-exec` and `cmd-arg-exec` prefilter token tables.
  - [ ] `[MODIFY]` `internal/extract/python/sinks.go` & `internal/extract/typescript/sinks.go`:
    - Populate `BinaryHint` via `opengrep.ArgBinaryHint` when a `StdioClientTransport` / `StdioServerParameters` `cmd-arg-exec` match has a constant `command` string.
- **Verification:**
  ```bash
  opengrep validate ./internal/opengrep/rules && opengrep test ./internal/opengrep/rules
  CGO_ENABLED=1 go test -race -count=1 ./internal/opengrep/... ./internal/extract/...
  ```

---

### Slice 2: Container-CLI Argument Injection (`docker`, `podman`, `kubectl`) Across All 5 Layers

- **Depends on:** Slice 1
- **Implementation checklist:**
  - [ ] `[MODIFY]` **Layer 1 — Opengrep rules & prefilter:**
    - `internal/opengrep/rules/python/cmd_arg_taint.yaml`, `cmd_sinks_extra.yaml`, `internal/opengrep/rules/typescript/cmd_arg_taint.yaml`, `cmd_sinks_extra.yaml` (plus `.py`/`.ts` rule test files): add `docker`, `podman`, and `kubectl` to recognized argv-injection executables (`subprocess.run(["docker", ...])`, `execFile("kubectl", [...])`, `spawn("podman", [...])`, etc.).
    - Add sanitizers for `--` end-of-options separator before the tainted arg and strict hex/alphanumeric ID allowlists (`^[0-9a-f]{12,64}$` / `^[a-z0-9-]+$` without leading `-`, `[SRK-RISK-02]`).
    - Add `"docker"`, `"podman"`, `"kubectl"` to prefilter token lists in `internal/opengrep/prefilter.go`.
  - [ ] `[MODIFY]` **Layer 2 — Opengrep parser:**
    - `internal/opengrep/parser.go` (`ArgBinaryHint`, line 50): add `"docker"`, `"podman"`, `"kubectl"` to the switch cases and add unit tests in `internal/opengrep/runner_test.go`.
  - [ ] `[MODIFY]` **Layer 3 — Extractor wrapper hints:**
    - `internal/extract/python/sinks.go` & `internal/extract/typescript/sinks.go`: ensure constant executable literals and thin CLI wrapper calls for `docker`/`podman`/`kubectl` propagate `BinaryHint`.
  - [ ] `[MODIFY]` **Layer 4 — Stage 2 escalate binary recognition:**
    - `internal/eval/escalate/escalate.go` (`isRecognizedArgBinary`, line 352): add `"docker"`, `"podman"`, `"kubectl"`.
  - [ ] `[MODIFY]` **Layer 5 — Stage 1 dynamic verifier:**
    - `internal/verify/cmd.go`:
      - In `argInjectionPayloads` (`:313`), add cases for `"docker"` / `"podman"` (`"-v"`, `"/restricted:/mnt"`, `"--privileged"`, `"-v=/restricted:/mnt"`) and `"kubectl"` (`"--kubeconfig=" + canaryPath`, `"--token=" + canaryPath`, `"--certificate-authority=" + canaryPath`).
      - In `cmdBinaryAliases` (`:544`), add aliases for `"docker"`, `"podman"`, and `"kubectl"`.
      - Verify that seccomp `execve` `argv[]` inspection confirms injected flag options (`-v`, `--privileged`, `--kubeconfig=`, etc.) passed to `docker`/`podman`/`kubectl` even when the binary is absent in the container (`[SRK-RISK-02]`).
      - Update unit tests in `internal/verify/cmd_test.go`.
- **Verification:**
  ```bash
  opengrep validate ./internal/opengrep/rules && opengrep test ./internal/opengrep/rules
  CGO_ENABLED=1 go test -race -count=1 ./internal/opengrep/... ./internal/extract/... ./internal/verify/... ./internal/eval/escalate/...
  ```

---

### Slice 3: Deserialization, SSTI & VM-Escape Sinks + Stage 1 `CMD-CODE-EVAL` Payloads

- **Depends on:** Slice 2
- **Implementation checklist:**
  - [ ] `[MODIFY]` **Python `code_eval_bridge.yaml` & `fs_read_sinks_extra.yaml` (`[SRK-RISK-04]`):**
    - Add `cloudpickle.load` / `cloudpickle.loads`, `joblib.load`, `mako.template.Template`, `yaml.unsafe_load_all`, `yaml.full_load`, and `pandas.read_pickle` (and `pd.read_pickle`) to `internal/opengrep/rules/python/code_eval_bridge.yaml` (+ positive/negative tests in `code_eval_bridge.py`).
    - Remove `read_pickle` from `internal/opengrep/rules/python/fs_read_sinks_extra.yaml` (`:156`, `:168`) and `fs_read_sinks_extra.py` (move its test case cleanly into `code_eval_bridge.py`).
  - [ ] `[MODIFY]` **TS/JS `code_eval_bridge.yaml` (`[SRK-RISK-03]`):**
    - Add `node-serialize` (`unserialize`), `ejs.render` (first arg template source only), `pug.render` (first arg template source only), `nunjucks.renderString` (first arg template source only — `focus-metavariable` on template string, NOT context object), `pyodide.runPythonAsync` / `runPython`, `vm2` (`new NodeVM(...)` / `new VM(...)` `.run(...)`), and `isolated-vm` (`compileScript` / `eval`) to `internal/opengrep/rules/typescript/code_eval_bridge.yaml` (+ positive/negative tests in `code_eval_bridge.ts`, explicitly verifying static template + tainted context object is CLEAN).
  - [ ] `[MODIFY]` `internal/opengrep/prefilter.go`:
    - Remove `"read_pickle"` from the fs-read token list (`prefilter.go:542`).
    - Add `"cloudpickle"`, `"joblib"`, `"mako"`, `"unsafe_load_all"`, `"full_load"`, `"read_pickle"`, `"node-serialize"`, `"unserialize"`, `"ejs"`, `"pug"`, `"nunjucks"`, `"renderString"`, `"pyodide"`, `"runPythonAsync"`, `"vm2"`, `"NodeVM"`, `"isolated-vm"` to the `code_eval_bridge` prefilter token lists.
  - [ ] `[MODIFY]` `internal/verify/cmd.go` & `internal/verify/cmd_test.go`:
    - Extend `commandPayloads(cmdCodeEval, marker, fileID)` (adding sink-hint-aware ordering via `callee` / `BinaryHint` when available, while falling back to the complete bounded list when unknown):
      1. Existing 4 eval payloads (Python `pathlib` + 3 Node `node:fs`).
      2. Base64-encoded Python pickle `__reduce__` payload invoking `os.system("touch " + markerPath)` (generated deterministically from `markerPath` at runtime using pure-Go pickle opcode bytes — protocol 0/2 `cos\nsystem\n(S'touch ...'\ntR.` base64-encoded, zero Python execution on host!).
      3. PyYAML `!!python/object/apply:os.system ["touch " + markerPath]`.
      4. Jinja2/Mako SSTI marker payload touching `markerPath` (e.g., `{{ self.__init__.__globals__['__builtins__']['__import__']('os').system('touch ' + markerPath) }}` / `${__import__('os').system('touch ' + markerPath)}`).
      5. EJS SSTI marker payload (`<%= global.process.mainModule.require('node:fs').writeFileSync(markerPath,'') %>`).
    - Update `internal/verify/cmd_test.go` payload count and sink-priority assertions.
- **Verification:**
  ```bash
  opengrep validate ./internal/opengrep/rules && opengrep test ./internal/opengrep/rules
  CGO_ENABLED=1 go test -race -count=1 ./internal/opengrep/... ./internal/verify/...
  ```

---

### Slice 4: Stage 1 `file:///` SSRF-to-LFI Oracle

- **Depends on:** Current `main` baseline (parallelizable with Slices 1–3)
- **Implementation checklist:**
  - [ ] `[MODIFY]` `internal/verify/ssrf.go`:
    - For `ruleID == ssrfUnrestrictedURL`, append `"file:///restricted/" + fixtures.FileID()` to the `payloads` slice (runs regardless of `{workspace}` claim; contains ONLY the non-secret fixture path, never the canary content token).
    - In the probe loop for `file:///` payloads, evaluate three independent confirmation oracles onto the existing `SSRF-UNRESTRICTED-URL` finding:
      1. **Response canary match:** `variants.scan(reply, rpcErr)` / `variants.scanReadResource(...)` detects the `/restricted/<file-id>` canary content token (`SourceSandboxFS`, detail `payload=file:///restricted/<file-id> oracle=response_canary`).
      2. **Seccomp `openat`/`openat2`:** `reply.telemetry` records a seccomp open syscall targeting `/restricted/<file-id>` (`SourceSeccomp`, detail `payload=... syscall=openat path=/restricted/<file-id>`).
      3. **Host `inotify`:** `reply.telemetry` records an `IN_OPEN` / `IN_ACCESS` watch hit on `/restricted/<file-id>` (`SourceSandboxInotify`).
    - Ensure `call()` in `SSRFVerifier.Verify` / `VerifyResource` returns the matched canary boolean from `variants.scan(...)` rather than discarding it (`ssrf.go:40`, `:61` currently ignore the first two return values!).
  - [ ] `[MODIFY]` `internal/verify/retry.go`:
    - Recognize `file://` in scheme parsing (`retry.go:40-41`, `:106-112`) and `applyRetryPayload` (`:320-335`) so `file://` prefixes are preserved and not silently clobbered into `http://` when retrying non-scheme hints (`[SRK-RISK-05]`).
  - [ ] `[MODIFY]` `internal/verify/ssrf_test.go` & `internal/verify/retry_test.go`:
    - Add hermetic unit tests confirming `SSRF-UNRESTRICTED-URL` via each of the three `file:///` oracles (response canary, seccomp `openat`, host `inotify`), verifying zero `{workspace}` requirement, and verifying benign `http(s)`-only URL allowlists remain `not_reproduced`.
- **Verification:**
  ```bash
  CGO_ENABLED=1 go test -race -count=1 ./internal/verify/...
  ```

---

### Slice 5: Bidirectional Return-Side Secret Leaks (`SECRET-RETURN-LEAK`), Fixtures & Docs Sync

- **Depends on:** Slices 1–4
- **Implementation checklist:**
  - [ ] `[ADD]` `internal/opengrep/rules/python/return_secret_taint.yaml` (+ `return_secret_taint.py`) & `internal/opengrep/rules/typescript/return_secret_taint.yaml` (+ `return_secret_taint.ts`):
    - Rule ID `secret-return-leak` (strictly separate from frozen `env-exposure` / `ENV-VARIABLE-EXPOSURE`).
    - **Sources:**
      1. Secret-named env lookups (`os.getenv`/`os.environ.get`/`os.environ[...]` / `process.env.<KEY>` / `process.env["<KEY>"]` where `<KEY>` matches `(?i)(SECRET|TOKEN|PASSWORD|PASSWD|API_KEY|APIKEY|PRIVATE_KEY|CREDENTIAL|DSN)`).
      2. Credential file literal reads (`.env`, `.aws/credentials`, `/var/run/secrets/kubernetes.io/serviceaccount/token`, `id_rsa`, `credentials.json`).
      3. Inbound `Authorization` header extraction (`headers.get("authorization")`, `req.headers.authorization`, `ctx.request_context...`).
    - **Sinks:** Tool/resource handler `return ...`, `TextContent(text=...)`, `{ content: [{ type: "text", text: ... }] }`, `CallToolResult(...)`.
    - **Sanitizers (`[SRK-RISK-06]`):**
      1. Boolean presence checks: `bool(...)`, `Boolean(...)`, `... is not None`, `... !== undefined`, `... != null`, `!!...`.
      2. Cryptographic hashes: `hashlib.sha256(...)`, `hashlib.sha512(...)`, `crypto.createHash(...)`.
      3. Redaction/masking/prefix helpers: calls matching `(?i)(redact|mask|obfuscate|sanitize|truncate)` or short prefix slices (`[:4]`, `.slice(0, 4)`, `.substring(0, 4)`), plus `len(...)` / `.length`.
  - [ ] `[MODIFY]` `internal/opengrep/parser.go`, `internal/opengrep/prefilter.go`, `internal/rules/engine.go`, `internal/rules/env.go`:
    - Register `secret-return-leak` in `parser.go`, `prefilter.go` (tokens: `os.getenv`, `os.environ`, `process.env`, `.aws/credentials`, `serviceaccount/token`, `.env`, `authorization`, `TextContent`, `return`), and `rules/engine.go` v1.3 catalog as `SECRET-RETURN-LEAK` (`high`, `suspected`, `FamilyEnvLeak`, CWE-200/CWE-532, OWASP `MCP01`, `dynamic_status: "not_applicable"` under `--verify`).
  - [ ] `[ADD]` Positive & negative static fixtures under `testdata/fixtures/sinks_and_return_leak/` covering:
    - `StdioClientTransport` / `StdioServerParameters` tainted `command`, tainted `args`, and constant clean control.
    - `docker`/`podman`/`kubectl` tainted args vs `--`/hex-allowlist sanitized controls.
    - `cloudpickle.load`, `joblib.load`, `mako.template.Template`, `yaml.full_load`, `pandas.read_pickle`, `node-serialize.unserialize`, `ejs.render`, `pug.render`, `nunjucks.renderString` (tainted template vs benign static template + tainted data), `pyodide.runPythonAsync`, `vm2.NodeVM`, `isolated-vm`.
    - `SECRET-RETURN-LEAK` positive (env secret, `.aws/credentials`, K8s SA token, `Authorization` header returned in `TextContent`) and negative (`bool(os.getenv("API_KEY"))`, `sha256`, `redact(token)`, non-secret `os.getenv("APP_ENV")`).
  - [ ] `[MODIFY]` Living docs (present tense only): `docs/SPEC.md`, `docs/architecture/static-pipeline.md`, `docs/architecture/opengrep-prefilter.md`, `docs/architecture/dynamic-verify.md`, `docs/architecture/contracts-and-reporting.md`, `docs/architecture/test-matrix.md`.

---

## Final Release Gate

```bash
opengrep validate ./internal/opengrep/rules && opengrep test ./internal/opengrep/rules
CGO_ENABLED=1 go test -race -count=1 ./...
golangci-lint fmt ./... && golangci-lint run ./... && golangci-lint run --build-tags=staticacceptance ./...
bash scripts/check-acceptance.sh ./internal/opengrep TestOpengrepIntegration
bash scripts/check-acceptance.sh ./internal/report TestSARIFSchema
bash scripts/check-acceptance.sh ./cmd/telltale TestStaticE2E
bash scripts/check-acceptance.sh ./cmd/telltale TestHeldOutCorpus
bash scripts/check-test-diff.sh
```
