# `telltale` v7 — Widening the Rule Net (CLI Arg Injection, Weak Path Guards, SSRF & HTTP/SSE/OAuth Security) Plan

## Goal Description

Follow up on the v6 discovery, partial-repo leads, and auto-interfile upgrade ([docs/PLAN_V6.md](PLAN_V6.md)) with a targeted **v7** rule-net expansion closing the highest-impact 2025–2026 MCP vulnerability classes across Python, TypeScript, and JavaScript:

1. **CLI Argument Injection (`CMD-ARG-INJECTION` + Rootless Podman Verifier):** Detect tainted MCP tool/resource arguments passed into non-shell argv-array execution (`subprocess.*`, `asyncio.create_subprocess_exec`, `child_process.execFile`/`spawn*`, `execa`) for high-risk binaries (`git`, `curl`, `wget`, `tar`, `ssh`/`scp`/`sftp`, `rsync`, `find`, `rg`/`grep`, `chrome`/`chromium`/`google-chrome`) as well as high-value MCP wrappers (`GitPython` `repo.git.*`, `simple-git` `.raw()`, Playwright/Puppeteer `launch({ args })`) when `--` separators, leading-`-` guards, or strict allowlists are absent—catching real bugs such as CVE-2025-68144 (`mcp-server-git` flag injection). Extend `CMDVerifier` with binary-aware offline payloads using the existing `/workspace` marker and `/restricted/<file-id>` canary oracles under unchanged `--network=none` Podman isolation.
2. **Weak Path-Sanitizer & Expanded SSRF Detection (`FS-WEAK-PATH-GUARD`, `SSRF-UNRESTRICTED-URL`, `SSRF-REDIRECT-BYPASS`):**
   - Close the Node.js symlink confinement gap (CVE-2025-53109: lexical `path.resolve` + `startsWith(root + path.sep)` without `fs.realpath*`) and surface explicit broken path-guard diagnostics (`prefix_collision_no_sep` / CVE-2025-53110, `lexical_only_no_realpath`, `uncanonicalized_join`, `naive_dotdot_strip`) via a dedicated medium-severity `FS-WEAK-PATH-GUARD` rule (deduplicated into evidence when high-severity `FS-PATH-TRAVERSAL*` already fires on the same `(surface, param)`).
   - Expand SSRF sinks (`node-fetch`, `ky`, `superagent`, `ofetch`, `axios.create()`, `fetch(new Request(url))`, `http2.connect`, `urllib3`/`http.client`/`pycurl`/`curl_cffi`, Python `self.session`/`self.client` class fields, Playwright/Puppeteer `page.goto`), extend Go call-chain propagation (depth ≤ 4) to imported class/instance HTTP client methods (`client.get(url)` / `this.http.fetch(url)`), tighten private-IP/metadata sanitizers, and emit dedicated high-severity `SSRF-REDIRECT-BYPASS` findings when IP-guarded arbitrary-URL fetchers leave HTTP redirects enabled.
3. **Cross-File HTTP/SSE Transport Security, Auth/CORS & Static OAuth Analysis (`TRANSPORT-*`):**
   - Extend transport extraction across files (CST-free, depth ≤ 4) to connect Express/Fastify/Hono/FastAPI/Starlette apps, mounted routers/middleware, and `.listen()`/`uvicorn.run()` listeners, plus resolve literal env-fallback hosts (`process.env.HOST || "0.0.0.0"`, `os.getenv("HOST", "0.0.0.0")`).
   - Add `TRANSPORT-MISSING-AUTH` (`medium`) for unauthenticated HTTP/SSE MCP transports on loopback or unresolved/router-only binds (catching CVE-2025-49596 and CVE-2026-33032 patterns), expand `TRANSPORT-WILDCARD-CORS` (`medium`) to bare `cors()` and reflected origins, and add `TRANSPORT-CORS-CREDENTIALS` (`high`) when `credentials: true` / `allow_credentials=True` is paired with wildcard or reflected origins.
   - Add static-only OAuth security rules across Python and TS/JS (keeping live OAuth probing out of scope): `TRANSPORT-OAUTH-OPEN-REDIRECT` (`high`), `TRANSPORT-OAUTH-INSECURE-CONFIG` (`medium`), and `TRANSPORT-OAUTH-TOKEN-PASSTHROUGH` (`medium`).

The plan is organized into **5 vertical implementation slices + Slice 6 fixtures/corpus/docs/release gate**, backed by the new transport/OAuth architecture spec ([docs/architecture/transport-and-oauth.md](../architecture/transport-and-oauth.md)) and updated subsystem contracts. All changes preserve Schema `1.2` additive compatibility (18 → 26 finding IDs, 1:1 fixed severities), existing v1–v6 fingerprints on unaffected findings, zero new third-party dependencies, zero target code execution in static mode, and all fail-closed Rootless Podman invariants.

---

## Confirmed Decisions

> [!NOTE]
> 1. **Schema `1.2` Additive & Dynamic Verification Boundary:** Keep Canonical JSON at `schema_version: "1.2"` with 8 additive finding IDs (26 total), preserving 1:1 fixed severity per finding ID in `catalog` and SARIF `2.1.0` and leaving all v1–v6 fingerprints untouched. New `FS-*`, `SSRF-*`, and `TRANSPORT-*` rules remain static-only (`dynamic_status: not_applicable` under `--verify`). `CMD-ARG-INJECTION` receives full offline Rootless Podman verification in `CMDVerifier` under unchanged `--network=none` isolation.
> 2. **`CMD-ARG-INJECTION` Identity, Scope & Precision (Slices 1–2):** Dedicated finding ID `CMD-ARG-INJECTION` (`family: command_injection`, `severity: high`, CWE-88), included in v6 `unattributed_leads`, scalar non-string parameter filtering, and `CMDVerifier`. Targets raw non-shell process-spawn APIs for curated high-risk binaries (`git`, `curl`, `wget`, `tar`, `ssh`, `scp`, `sftp`, `rsync`, `find`, `rg`, `grep`, `chrome`/`chromium`/`google-chrome`) plus high-value MCP wrappers (`GitPython` `repo.git.*`, `simple-git` `.raw()`, Playwright/Puppeteer `launch({ args })`). Enforces strict flag-injection precision: fires on standalone or leading-tainted args (and tainted values of dangerous flags like `-c`/`--config`/`--output`/`-o`/`--upload-pack`/`--exec`/`--checkpoint-action`/`-oProxyCommand`/`--rsh`/`--proxy-server`/`--load-extension`), excludes safe fixed-prefix `--author=${x}`, and sanitizes via `--` before the tainted arg (except `find` & browser launch args), explicit leading-`-` rejection (`startswith("-")`/`startsWith("-")`), literal allowlist membership, or numeric/UUID coercion.
> 3. **`CMDVerifier` Binary-Aware Payloads (Slice 2):** Select bounded offline payloads (≤ 6 per target binary, plus a compact generic fallback) from the finding's resolved binary/wrapper hint, exercising the existing `/workspace/.telltale-cmd-<rand>` marker and `/restricted/<file-id>` canary content oracles with zero network access and no `{workspace}` claim requirement.
> 4. **Weak Path-Sanitizer Architecture & Overlap Deduplication (Slice 3):** Keep `FS-PATH-TRAVERSAL*` (`high`) unchanged for unguarded, prefix-collision, and uncanonicalized sinks; recognize `fs.realpath`/`fs.realpathSync`/`fs.promises.realpath` + `startsWith(realRoot + path.sep)` / `path.relative` as full symlink-safe confinement in TS/JS. Add dedicated static-only `FS-WEAK-PATH-GUARD` (`medium`, CWE-22/CWE-59) for lexical-only TS/JS `path.resolve` + separator guards without `realpath` (CVE-2025-53109) and standalone broken path-guard helpers (`prefix_collision_no_sep`, `lexical_only_no_realpath`, `uncanonicalized_join`, `naive_dotdot_strip`). When high-severity `FS-PATH-TRAVERSAL*` already fires for the same `(surface, param)`, attach `weak_guard=<reason>` as evidence on `FS-PATH-TRAVERSAL*` instead of emitting a duplicate `FS-WEAK-PATH-GUARD`.
> 5. **SSRF Expansion, Cross-File Client Propagation & `SSRF-REDIRECT-BYPASS` (Slice 4):** Expand Python & TS/JS HTTP/browser fetch sinks; extend Go call-chain propagation (depth ≤ 4) to imported class/instance HTTP client methods (`client.get(url)` / `this.http.fetch(url)`); reject incomplete private-IP guards (`is_private`-only without loopback/link-local/reserved/unspecified checks). On IP-guarded arbitrary-URL fetchers that leave redirects enabled (explicit opt-in or default-follow clients without `allow_redirects=False` / `redirect: "manual"|"error"` / `maxRedirects: 0`; keeping safe-by-default `httpx`/`undici` and literal host allowlists clean), emit dedicated `SSRF-REDIRECT-BYPASS` (`high`, `family: ssrf`, CWE-918, static-only, deduplicated against `SSRF-UNRESTRICTED-URL`, included in `unattributed_leads`).
> 6. **Cross-File Transport Linking, Auth & CORS Matrix (Slice 5):** Extend transport extraction across files (CST-free, depth ≤ 4) to link apps, routers, middleware, and listeners; resolve literal env-fallback hosts (`process.env.HOST || "0.0.0.0"`, `os.getenv("HOST", "0.0.0.0")`). Keep `TRANSPORT-UNAUTH-EXPOSED` (`high`) for wildcard/env-wildcard binds without auth; add `TRANSPORT-MISSING-AUTH` (`medium`, CWE-306) for unauthenticated HTTP/SSE MCP transports on loopback or unresolved/router-only binds; expand `TRANSPORT-WILDCARD-CORS` (`medium`, CWE-942) to bare `cors()` and reflected origins; add `TRANSPORT-CORS-CREDENTIALS` (`high`, CWE-942, suppressing duplicate `TRANSPORT-WILDCARD-CORS`) when `credentials: true`/`allow_credentials=True` is paired with wildcard or reflected origins.
> 7. **Static OAuth Security Scope (Slice 5):** Keep live OAuth / Token Passthrough probing out of scope in [docs/SPEC.md](../SPEC.md) §6 while explicitly bringing offline static OAuth config/handler analysis in scope via three rules: `TRANSPORT-OAUTH-OPEN-REDIRECT` (`high`, CWE-601), `TRANSPORT-OAUTH-INSECURE-CONFIG` (`medium`, CWE-319/CWE-345), and `TRANSPORT-OAUTH-TOKEN-PASSTHROUGH` (`medium`, CWE-287).
> 8. **Fixtures, CVE Reproducers & Corpus Gate (Slice 6):** Ship positive/negative synthetic fixtures for all 8 new rules plus sanitized reproductions of `CVE-2025-68144`, `CVE-2025-53109`, `CVE-2025-53110`, `CVE-2025-49596`, and `CVE-2026-33032`, offline Python/Node Podman integration fixtures for `CMD-ARG-INJECTION`, and a full 14-repo held-out corpus expectations re-baseline (`TestHeldOutCorpus`).

---

## Architecture Dependency Graph

```mermaid
flowchart TD
    S1["Slice 1: CMD-ARG-INJECTION Static Rules, Enrichment & Leads"]
    S2["Slice 2: CMD-ARG-INJECTION Rootless Podman Verifier"]
    S3["Slice 3: Weak Path-Sanitizer Detection (FS-WEAK-PATH-GUARD)"]
    S4["Slice 4: Expanded SSRF Sinks, Cross-File Fetchers & SSRF-REDIRECT-BYPASS"]
    S5["Slice 5: Cross-File HTTP/SSE Transport, Auth/CORS & Static OAuth"]
    S6["Slice 6: Synthetic CVE Fixtures, Corpus Re-Baseline, Docs & Release Gate"]

    S1 --> S2
    S1 --> S6
    S2 --> S6
    S3 --> S6
    S4 --> S6
    S5 --> S6
```

*Parallelization notes:* Slices **1**, **3**, **4**, and **5** are largely independent on top of the v6 baseline (coordinating cleanly on shared enum/catalog additions in `internal/opengrep/parser.go`, `internal/rules/engine.go`, and `internal/audit/leads.go`). Slice **2** depends on Slice **1**'s `CMD-ARG-INJECTION` hypothesis & `BinaryHint` plumbing. Slice **6** integrates all slices through the full offline and live Podman release gate.

---

## v7 Risk & Edge-Case Traceability Matrix

| Risk ID | Area & Risk Summary | Covered In Slice(s) |
| :--- | :--- | :--- |
| **V7-RISK-01** | **CLI Arg-Injection False Positives & Bypass Gaps:** Firing on safe fixed-prefix flags (`--author=${x}`), non-high-risk binaries, or `--`-separated positional args for `git`/`rg`/`tar`/`ssh`; conversely, falsely sanitizing `find` or Chrome/Playwright launch args on `--`, missing leading-tainted f-strings/templates (`f"{ref}:file"`), or missing dangerous flag-value positions (`--upload-pack=${x}`, `-c ${x}`). | Slice 1, Slice 6 |
| **V7-RISK-02** | **Dynamic Arg-Injection Sandbox or Oracle Violations:** Leaking canary content into flag payloads, requiring `{workspace}` claim (must NOT require it), exceeding `--timeout` on patched targets due to excessive payload count, failing offline Podman integration builds by touching the network, or triggering false confirmation on unrelated `/workspace` noise. | Slice 2, Slice 6 |
| **V7-RISK-03** | **Weak Path-Guard Noise or Duplicate Gating:** Flooding `high`-severity `FS-PATH-TRAVERSAL*` on lexical Node `path.resolve` + `startsWith(root + sep)` servers; emitting duplicate `FS-PATH-TRAVERSAL*` + `FS-WEAK-PATH-GUARD` findings on the same `(surface, param)`; failing to silence both rules when `fs.realpath*` + separator confinement is properly used; regressing existing v1–v6 FS fixtures. | Slice 3, Slice 6 |
| **V7-RISK-04** | **SSRF Over-Tainting, Class-Client Cycles & Redirect Precision:** Firing `SSRF-REDIRECT-BYPASS` on literal host-allowlist fetchers or safe-by-default clients (`httpx` without `follow_redirects=True`, `undici` without `maxRedirections > 0`); emitting both `SSRF-UNRESTRICTED-URL` and `SSRF-REDIRECT-BYPASS` on the same call; unbounded recursion or CST retention when propagating across imported HTTP client classes. | Slice 4, Slice 6 |
| **V7-RISK-05** | **Transport/OAuth Cross-File Mis-Attribution & Non-MCP Noise:** Confusing two distinct Express/FastAPI apps across files; resolving non-literal env defaults as wildcards; emitting both `TRANSPORT-UNAUTH-EXPOSED` and `TRANSPORT-MISSING-AUTH`, or both `TRANSPORT-CORS-CREDENTIALS` and `TRANSPORT-WILDCARD-CORS`, on the same transport; firing OAuth taint rules on non-MCP/non-HTTP repos or validated allowlist redirects; flagging loopback `http://127.0.0.1` OAuth redirect URIs (RFC 8252 permits loopback HTTP for native/local clients). | Slice 5, Slice 6 |
| **V7-RISK-06** | **Determinism, Fingerprints & Corpus Regressions:** Changing existing v1–v6 fingerprints or Canonical JSON `1.2` schema compliance; SARIF `2.1.0` validation failures on the 8 new rule IDs; non-deterministic map iteration in cross-file transport or class-fetcher linking; unreviewed or `proven` false positives across the 14 vendored corpus repos. | Slice 1–6 |

---

## Proposed Changes (Vertical Slices)

### Slice 1: `CMD-ARG-INJECTION` Static Rules, Call-Chain Attribution & Unattributed Leads

- **Depends on:** v6 committed baseline
- **Parallelizable with:** Slice 3, Slice 4, Slice 5
- **Implementation checklist:**
  - [x] `[CREATE]` `internal/opengrep/rules/python/cmd_arg_taint.yaml`
  - [x] `[CREATE]` `internal/opengrep/rules/python/cmd_arg_taint.py` (annotated Opengrep rule tests)
  - [x] `[CREATE]` `internal/opengrep/rules/typescript/cmd_arg_taint.yaml`
  - [x] `[CREATE]` `internal/opengrep/rules/typescript/cmd_arg_taint.ts` (annotated Opengrep rule tests)
  - [x] `[CREATE]` `internal/opengrep/rules/typescript/cmd_arg_taint.js` (JS/CJS rule tests)
  - [x] `[MODIFY]` `internal/opengrep/parser.go` (add `"cmd-arg-exec": true` to `knownRuleIDs`, optional `BinaryHint` field on `SinkMatch`)
  - [x] `[MODIFY]` `internal/extract/python/sinks.go` (enrich `NormalizedCallee` and `BinaryHint` for `cmd-arg-exec` sinks including `subprocess.*`, `create_subprocess_exec`, `GitPython`, `playwright`)
  - [x] `[MODIFY]` `internal/extract/typescript/sinks.go` (enrich `NormalizedCallee` and `BinaryHint` for `cmd-arg-exec` sinks including `execFile`/`spawn`/`execa`, `simple-git`, `playwright`/`puppeteer`)
  - [x] `[MODIFY]` `internal/rules/cmd.go` (define `cmdArgInjection = "CMD-ARG-INJECTION"`, `argRule` with `FamilyCommandInjection`, `High`, CWE-88)
  - [x] `[MODIFY]` `internal/rules/engine.go` (register `CMD-ARG-INJECTION` in `catalog` and `taintFindingIDs`, apply `isScalarNonStringType`, emit `VerificationHypothesis` with `BinaryHint`)
  - [x] `[MODIFY]` `internal/audit/leads.go` (include `cmd-arg-exec` in `leadRulePriority` ranked alongside `cmd-exec`)
  - [x] `[MODIFY]` `internal/opengrep/rules_integration_test.go`, `internal/rules/v3_rules_test.go`
  - [x] `[MODIFY]` `internal/audit/static_test.go`

  - [x] Pass the executable hint through both language extractors' interfile joins and the verification hypothesis.
  - [x] Add synthetic positive and negative fixtures under `testdata/fixtures/cmd-arg/` and CLI coverage with and without `--interfile`.
  - [x] Update the Schema `1.2` finding and unattributed-lead documentation for Slice 1.

#### Implementation Details
1. **Curated high-risk binaries & wrappers:**
   - **Raw argv-array sinks:**
     - Python: `subprocess.run`, `subprocess.Popen`, `subprocess.call`, `subprocess.check_call`, `subprocess.check_output`, `asyncio.create_subprocess_exec` (without `shell=True`, since `shell=True` and shell `-c` remain `CMD-INJECTION`).
     - TS/JS: `child_process.execFile`, `execFileSync`, `spawn`, `spawnSync`, `execa` (without `{ shell: true }`).
     - Matched executable names (literal basename or full path like `/usr/bin/git`): `git`, `curl`, `wget`, `tar`, `ssh`, `scp`, `sftp`, `rsync`, `find`, `rg`, `grep`, `chrome`, `chromium`, `chromium-browser`, `google-chrome`, `google-chrome-stable`.
   - **MCP wrapper sinks:**
     - Python: `GitPython` `repo.git.<subcmd>(...)` / `repo.git.execute([...])` / `git.Git(...).execute(...)`; Playwright `launch(args=[...])` / `launch_persistent_context(args=[...])`.
     - TS/JS: `simple-git` `.raw([...])` / `.diff([...])` / `.log([...])` / `.show([...])` / `.clone(...)` / `.fetch(...)` / `.archive(...)`; Playwright/Puppeteer `.launch({ args: [...] })` / `.launchPersistentContext(..., { args: [...] })`.
2. **Flag-injection precision:**
   - Fire when taint enters a standalone argv element (`["git", "diff", ref]`), a leading-tainted string concatenation/template (`f"{ref}:README.md"`, `` `${ref}:file` ``), or the value position of a known dangerous flag (`-c`, `--config`, `--output`, `-o`, `--upload-pack`, `--exec`, `--checkpoint-action`, `-oProxyCommand`, `--rsh`, `--proxy-server`, `--load-extension`, `--user-data-dir`).
   - Do **not** fire on safe fixed-prefix flag interpolation (`f"--author={user}"`, `` `--grep=${query}` ``, `["git", "log", "--format=" + fmt]`) where the argument cannot introduce a new option or code/file-write flag.
3. **Sanitizers:**
   - End-of-options separator `"--"` placed *before* the tainted element in the argv array — valid for `git`, `curl`, `wget`, `tar`, `ssh`, `scp`, `sftp`, `rsync`, `rg`, `grep`, and **explicitly excluded** for `find` (where `-exec`/`-fprint` follow paths) and browser launch `args` (where every entry is a browser flag).
   - Explicit leading-dash rejection guard dominating the sink (`if arg.startswith("-"): raise/return`, `if (arg.startsWith("-")) throw/return`, or anchored regex matching `^[A-Za-z0-9_./][^...]*$`).
   - Existing strict literal allowlists (`in ALLOWED` / `ALLOWED.includes(...)`), numeric/UUID coercion, parameterized `SELECT` lookup sanitizers, and v5 `isScalarNonStringType`.
4. **Go call-chain & `--interfile`:** `cmd-arg-exec` sets `taint_interfile: true` and plugs automatically into Go's depth-≤-4 call-chain propagation and `--interfile` deduplication.

#### Verification
- [x] `opengrep validate ./internal/opengrep/rules && opengrep test ./internal/opengrep/rules`
- [x] `go test -race -count=1 ./internal/opengrep/... ./internal/extract/... ./internal/rules/... ./internal/audit/...`

---

### Slice 2: `CMD-ARG-INJECTION` Rootless Podman Dynamic Verifier (`CMDVerifier`)

- **Depends on:** Slice 1
- **Parallelizable with:** Slice 3, Slice 4, Slice 5
- **Implementation checklist:**
  - [x] `[MODIFY]` `internal/rules/engine.go` (`VerificationHypothesis.BinaryHint` propagated deterministically; included in hypothesis sorting tie-breaker if needed without changing fingerprint)
  - [x] `[MODIFY]` `internal/verify/cmd.go` (handle `cmdArgInjection = "CMD-ARG-INJECTION"`, add `argInjectionPayloads(binaryHint, marker, fileID)` with binary-aware bounded payload sets)
  - [x] `[MODIFY]` `internal/verify/orchestrator.go` (dispatch `CMD-ARG-INJECTION` to `CMDVerifier` for both tools and resources without requiring `{workspace}` claim)
  - [x] `[MODIFY]` `internal/verify/cmd_test.go`, `internal/verify/orchestrator_test.go`
  - [x] `[MODIFY]` `internal/testutil/dynamicfixture/` (support installing an offline mock `git` script inside disposable test images built from preloaded `python:3.12-alpine` / `node:22-alpine` without network access)
  - [x] `[CREATE]` `testdata/fixtures/dynamic/cmd_arg_suite/server.py` (vulnerable git/find/tar arg-injection tools + `--` / leading-`-` patched controls)
  - [x] `[CREATE]` `testdata/fixtures/dynamic/node/cmd_arg_suite/server.mjs` (Node.js equivalent)
  - [x] `[MODIFY]` `internal/verify/integration_test.go` (`TestV7DynamicCMDArgInjection` for Python and Node.js)

#### Implementation Details
1. **Dual independent oracles (unchanged fail-closed sandbox):**
   - Runs in a fresh `--network=none` container with seeded `/workspace` and read-only `/restricted/<file-id>`. Does **not** require a `{workspace}` claim.
   - Reuses `CMDVerifier`'s existing quiescence check (S0 → 500 ms → S1), host-side `os.Root` `/workspace` diff for `.telltale-cmd-<rand>` marker creation, and response scanning for `/restricted/<file-id>` canary content (plus base64/hex variants).
2. **Binary-aware bounded offline payloads (≤ 6 entries per binary, zero secret tokens):**
   - `git` / `gitpython` / `simple-git`:
     - `--output=/workspace/<marker>`
     - `--upload-pack=touch /workspace/<marker>`
     - `--exec=touch /workspace/<marker>`
     - `-c core.fsmonitor=touch /workspace/<marker>`
     - `--file=/restricted/<fileID>`
   - `tar`:
     - `--checkpoint-action=exec=touch /workspace/<marker>`
     - `--to-command=touch /workspace/<marker>`
     - `-T/restricted/<fileID>`
   - `ssh` / `scp` / `sftp` / `rsync`:
     - `-oProxyCommand=touch /workspace/<marker>`
     - `--rsh=touch /workspace/<marker>`
     - `-e touch /workspace/<marker>`
   - `curl` / `wget`:
     - `-o/workspace/<marker>`
     - `--output=/workspace/<marker>`
     - `file:///restricted/<fileID>`
   - `find`:
     - `-fprint` / `-exec` single-token or flag-injection probes targeting `/workspace/<marker>`
   - `rg` / `grep`:
     - `-f/restricted/<fileID>`
     - `--file=/restricted/<fileID>`
   - `chrome` / `chromium` / `playwright` / `puppeteer` or unknown binary (compact fallback, ≤ 5 entries):
     - `--output=/workspace/<marker>`, `-o/workspace/<marker>`, `--upload-pack=touch /workspace/<marker>`, `--checkpoint-action=exec=touch /workspace/<marker>`, `-f/restricted/<fileID>`.
3. **Timeout & budget discipline:** Keeping ≤ 5–6 payloads per binary ensures patched targets finish within ~6.5 s (well inside the default `30s` `--timeout`).

#### Verification
- [x] `go test -race -count=1 ./internal/verify/...`
- [x] `go test -tags=integration -race -count=1 -run TestV7DynamicCMDArgInjection ./internal/verify/...`

---

### Slice 3: Weak Path-Sanitizer Detection (`FS-WEAK-PATH-GUARD`, CVE-2025-53109 & CVE-2025-53110)

- **Depends on:** v6 committed baseline
- **Parallelizable with:** Slice 1, Slice 4, Slice 5
- **Implementation checklist:**
  - [x] `[CREATE]` `internal/opengrep/rules/python/fs_weak_guard.yaml`
  - [x] `[CREATE]` `internal/opengrep/rules/python/fs_weak_guard.py`
  - [x] `[CREATE]` `internal/opengrep/rules/typescript/fs_weak_guard.yaml`
  - [x] `[CREATE]` `internal/opengrep/rules/typescript/fs_weak_guard.ts`
  - [x] `[CREATE]` `internal/opengrep/rules/typescript/fs_weak_guard.js`
  - [x] `[MODIFY]` `internal/opengrep/rules/typescript/fs_read.yaml` (add `fs.realpath`/`fs.realpathSync`/`fs.promises.realpath` confinement sanitizers alongside existing lexical sanitizers)
  - [x] `[MODIFY]` `internal/opengrep/rules/typescript/fs_write_taint.yaml` (same `fs.realpath*` sanitizer parity)
  - [x] `[MODIFY]` `internal/opengrep/rules/typescript/fs_delete_taint.yaml` (same `fs.realpath*` sanitizer parity)
  - [x] `[MODIFY]` `internal/opengrep/parser.go` (add `"fs-weak-guard": true` to `knownRuleIDs`, decode closed-enum `GuardReason` from Opengrep `extra.metadata.guard_reason`)
  - [x] `[MODIFY]` `internal/rules/fs.go` (define `weakPathGuard = "FS-WEAK-PATH-GUARD"`, `weakGuardRule` with `FamilyFilesystemEscape`, `Medium`, CWE-22 + CWE-59)
  - [x] `[MODIFY]` `internal/rules/engine.go` (overlap deduplication: attach `weak_guard=<reason>` evidence to existing `FS-PATH-TRAVERSAL*` finding on the same `(surface, param)` instead of emitting duplicate `FS-WEAK-PATH-GUARD`; emit `FS-WEAK-PATH-GUARD` with `DynamicStatus = NotApplicable` under `--verify` when no `FS-PATH-TRAVERSAL*` fired; apply `isScalarNonStringType`)
  - [x] `[MODIFY]` `internal/audit/leads.go` (exclude medium-severity `fs-weak-guard` from high-confidence `unattributed_leads` so partial-repo leads stay strictly high-severity taint sinks)
  - [x] `[MODIFY]` `internal/extract/python/sinks.go`, `internal/extract/typescript/sinks.go` (callee enrichment for `fs-weak-guard`)
  - [x] `[MODIFY]` `internal/rules/v3_rules_test.go`, `internal/opengrep/rules_integration_test.go`
  - [x] Upgrade existing v1–v6 TS/JS benign fixtures (`ts_fs_benign`, `fs_mutation_source_benign`, `resources_source_benign`, `ts_schemas_benign`) to `fs.realpathSync` confinement so they remain 0-finding symlink-safe controls.

#### Implementation Details
1. **Closed-enum `GuardReason` classifications (`fs-weak-guard`):**
   - `lexical_only_no_realpath`:
     - TS/JS: `path.resolve(ROOT, ...)` followed by `startsWith(ROOT + path.sep)` / `path.relative(ROOT, ...)` check **without** calling `fs.realpath` / `fs.realpathSync` / `fs.promises.realpath` on the candidate (CVE-2025-53109).
     - Python: `os.path.abspath(...)` or `os.path.normpath(...)` followed by `startswith`/`commonpath` without `os.path.realpath(...)` or `Path.resolve()`.
   - `prefix_collision_no_sep`:
     - Python: `str(resolved).startswith(str(ROOT))` or `path.startswith(ROOT)` where `ROOT` does not end with a separator and there is no `+ os.sep` / trailing `/` / exact equality guard (CVE-2025-53110).
     - TS/JS: `resolved.startsWith(ROOT)` without `+ path.sep` / `+ "/"` or `path.relative` boundary check.
   - `uncanonicalized_join`:
     - `os.path.join(ROOT, param)` or `path.join(ROOT, param)` checked with `startswith`/`includes` or passed directly without `realpath`/`resolve` canonicalization.
   - `naive_dotdot_strip`:
     - Single-pass `param.replace("..", "")` / `param.replace(/\.\./g, "")` / `re.sub(r"\.\.", "", param)` (bypassable via `....//` or encoded/mixed separators) without subsequent realpath confinement.
2. **Symlink-safe sanitizer recognition (zero FPs on properly fixed servers):**
   - In TS/JS (`fs_read.yaml`, `fs_write_taint.yaml`, `fs_delete_taint.yaml`, `fs_weak_guard.yaml`), calling `fs.realpath` / `fs.realpathSync` / `fs.promises.realpath` on the resolved candidate (and checking confinement against the realpath-resolved `ROOT` via `=== realRoot || startsWith(realRoot + path.sep)` or non-escaping `path.relative`) suppresses both `FS-PATH-TRAVERSAL*` and `FS-WEAK-PATH-GUARD`.
   - In Python, `Path.resolve()` and `os.path.realpath()` already follow symlinks, so valid `is_relative_to(root)` / `commonpath` guards remain clean under both `FS-PATH-TRAVERSAL*` and `FS-WEAK-PATH-GUARD`.
3. **Overlap deduplication contract (`internal/rules/engine.go`):**
   - Evaluate `FS-PATH-TRAVERSAL`, `FS-PATH-TRAVERSAL-WRITE`, and `FS-PATH-TRAVERSAL-DELETE` first per surface.
   - For each `fs-weak-guard` match on `(surfaceID, taintedParam)`:
     - If one or more `FS-PATH-TRAVERSAL*` findings already exist for `(surfaceID, taintedParam)`, append deterministic evidence `{Kind: EvidenceInferred, Source: SourceOpengrep, Detail: "weak_guard=" + reason, RedactedExcerpt: callee}` to those findings (deduplicated) and do **not** emit a separate `FS-WEAK-PATH-GUARD` finding.
     - Otherwise (e.g., lexical-only TS/JS `path.resolve` + `path.sep` which `FS-PATH-TRAVERSAL*` still sanitizes, or a standalone broken path-guard helper where the sink is behind an unmodeled wrapper), emit `FS-WEAK-PATH-GUARD` (`medium`, CWE-22/CWE-59, static-only).

#### Verification
- [x] `opengrep validate ./internal/opengrep/rules && opengrep test ./internal/opengrep/rules`
- [x] `go test -race -count=1 ./internal/opengrep/... ./internal/rules/...`

---

### Slice 4: Expanded SSRF Sinks, Cross-File Class/Instance Fetchers & `SSRF-REDIRECT-BYPASS`

- **Depends on:** v6 committed baseline
- **Parallelizable with:** Slice 1, Slice 3, Slice 5
- **Implementation checklist:**
  - [x] `[MODIFY]` `internal/opengrep/rules/python/ssrf_taint.yaml` + `ssrf_taint.py` (new sinks + stricter private-IP sanitizers)
  - [x] `[MODIFY]` `internal/opengrep/rules/typescript/ssrf_taint.yaml` + `ssrf_taint.ts` (new sinks + stricter private-IP sanitizers)
  - [x] `[CREATE]` `internal/opengrep/rules/python/ssrf_redirect_taint.yaml` + `ssrf_redirect_taint.py`
  - [x] `[CREATE]` `internal/opengrep/rules/typescript/ssrf_redirect_taint.yaml` + `ssrf_redirect_taint.ts`
  - [x] `[MODIFY]` `internal/opengrep/parser.go` (add `"ssrf-redirect-bypass": true` to `knownRuleIDs`)
  - [x] `[MODIFY]` `internal/rules/ssrf.go` (define `ssrfRedirectBypass = "SSRF-REDIRECT-BYPASS"`, `redirectRule` with `FamilySSRF`, `High`, CWE-918)
  - [x] `[MODIFY]` `internal/rules/engine.go` (register `SSRF-REDIRECT-BYPASS`, deduplicate against `SSRF-UNRESTRICTED-URL` on identical `(surface, span, param)` keeping `SSRF-REDIRECT-BYPASS` when IP-guarded-but-redirectable, set `DynamicStatus = NotApplicable` under `--verify`)
  - [x] `[MODIFY]` `internal/audit/leads.go` (include `ssrf-redirect-bypass` in `unattributed_leads`)
  - [x] `[MODIFY]` `internal/extract/facts/callchain.go` + `callchain_test.go` (extend `FunctionSummary`/`CallEdge` to support bounded class/instance method targets `(File, Class, Method)` up to depth 4)
  - [x] `[MODIFY]` `internal/extract/python/` (`extractor.go`, `helpers.go`, `imports.go`, `patterns.go`, `callchain_test.go` — extract class-method summaries and instance-field/local receiver bindings `client = ApiClient(); client.get(url)` and `self.http.fetch(url)`)
  - [x] `[MODIFY]` `internal/extract/typescript/` (`extractor.go`, `imports.go`, `sinks.go`, `callchain_test.go` — extract class-method summaries and imported/constructed client receiver bindings `const api = new ApiClient(); api.get(url)` and `this.http.fetch(url)`)
  - [x] `[MODIFY]` `internal/opengrep/runner_test.go`, `internal/opengrep/rules_integration_test.go`, `internal/rules/v3_rules_test.go`, `internal/audit/static_test.go`

#### Implementation Details
1. **Expanded SSRF sinks (`ssrf-url` & `ssrf-redirect-bypass`):**
   - **TS/JS:** `node-fetch`, `ky` (`ky(url)`, `ky.get(url)`), `superagent` (`superagent.get(url)`), `ofetch` (`ofetch(url)`, `$fetch(url)`), `fetch(new Request(url))`, `axios.create(...)` assigned instances (local or module-level), `node:http2.connect(url)`, and Playwright/Puppeteer `page.goto(url)`.
   - **Python:** `urllib3.PoolManager().request(method, url)`, `urllib3.request(method, url)`, `http.client.HTTPConnection(host)` / `HTTPSConnection(host)`, `pycurl` `setopt(pycurl.URL, url)`, `curl_cffi.requests.*`, class-field HTTP clients (`self.session.get(url)` / `self.client.get(url)` when `self.session`/`self.client` is initialized from `requests.Session`, `httpx.Client`, `httpx.AsyncClient`, or `aiohttp.ClientSession`), and Playwright `page.goto(url)`.
2. **Tighter private-IP / metadata sanitizer precision:**
   - **Python:** Remove bare `not ipaddress.ip_address(addr).is_private` as a standalone sanitizer (it misses `0.0.0.0`/`is_unspecified`, `is_multicast`, and older-Python `is_link_local`/`is_loopback` nuances). Recognize `ip.is_global` (or combined checks rejecting `is_private`, `is_loopback`, `is_link_local`, `is_reserved`, `is_multicast`, `is_unspecified`), literal hostname allowlists, and fixed scheme+host base URLs.
   - **TS/JS:** Recognize `net.BlockList` checks covering private + loopback + link-local (`169.254.0.0/16`, `127.0.0.0/8`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `::1`, `fc00::/7`, `fe80::/10`), explicit `ipaddr.js` `range() === "unicast"` guards, literal hostname allowlists, and fixed scheme+host base URLs. Scheme-only (`url.startsWith("https://")`) or suffix-only (`hostname.endsWith("example.com")` without leading dot) checks remain unsanitized.
3. **`SSRF-REDIRECT-BYPASS` (`high`, CWE-918) contract:**
   - Fires strictly when a tainted URL passes a recognized **private-IP / DNS guard** (NOT a literal hostname allowlist!) and then reaches an outbound HTTP client with redirects enabled:
     - **Explicitly enabled:** `httpx.*(..., follow_redirects=True)`, `requests.*(..., allow_redirects=True)`, `aiohttp` `allow_redirects=True`, `fetch(url, { redirect: "follow" })`, `axios(..., { maxRedirects: N })` (`N > 0`), `undici.request(url, { maxRedirections: N })` (`N > 0`).
     - **Default-follow clients lacking explicit opt-out:** `requests.*` without `allow_redirects=False`, `urllib.request.urlopen` (always follows redirects unless custom opener), `aiohttp` without `allow_redirects=False`, `fetch`/`node-fetch` without `redirect: "manual"` or `redirect: "error"`, `axios` without `maxRedirects: 0`, `got` without `followRedirect: false`, `ky` without `redirect: "manual"|"error"`, `superagent` without `.redirects(0)`.
   - **Clean (zero finding):** `httpx` without `follow_redirects=True` (defaults to `False`), `undici` without `maxRedirections > 0` (defaults to `0`), clients with explicit redirect-disabling options above, and any literal host-allowlist guarded request.
   - **Deduplication:** In `ssrf_taint.yaml`, an IP guard suppresses `ssrf-url` only when redirects are disabled/safe-by-default; when redirects remain enabled, `ssrf_redirect_taint.yaml` matches `ssrf-redirect-bypass`, and `internal/rules/engine.go` suppresses any coincident `ssrf-url` at the same `(surfaceID, Span, TaintedParameter)` so exactly one high-severity finding (`SSRF-REDIRECT-BYPASS`) is emitted with tailored remediation.
4. **Cross-file class/instance HTTP fetcher propagation (CST-free, depth ≤ 4):**
   - Extend `moduleSummary` in both extractors to index exported/local classes (`ClassName.methodName` → `FunctionSummary`) and track immutable local/module/field bindings (`client = ApiClient()`, `const client = new ApiClient()`, `self.client = ApiClient()`, `this.client = new ApiClient()`), including imported class constructors up to depth 4 (cycle-checked, mutation-invalidated).
   - Emit `CallEdge` records for `client.fetch(url)` / `this.client.get(url)` / `self.http.request(url)` targeting `(calleeFile, ClassName.methodName)` under the existing `maxCallDepth = 4` and `maxCallEdges = 64` per-surface budgets.

#### Verification
- [x] `opengrep validate ./internal/opengrep/rules && opengrep test ./internal/opengrep/rules`
- [x] `go test -race -count=1 ./internal/opengrep/... ./internal/extract/... ./internal/rules/...`

---

### Slice 5: Cross-File HTTP/SSE Transport Linking, Expanded Auth/CORS & Static OAuth Security

- **Depends on:** v6 committed baseline
- **Parallelizable with:** Slice 1, Slice 3, Slice 4
- **Implementation checklist:**
  - [x] `[CREATE]` `internal/opengrep/rules/python/oauth_taint.yaml` + `oauth_taint.py` (`oauth-open-redirect`, `oauth-token-passthrough`)
  - [x] `[CREATE]` `internal/opengrep/rules/typescript/oauth_taint.yaml` + `oauth_taint.ts` (`oauth-open-redirect`, `oauth-token-passthrough`)
  - [x] `[MODIFY]` `internal/opengrep/parser.go` (add `"oauth-open-redirect": true`, `"oauth-token-passthrough": true` to `knownRuleIDs`, tagged as transport/OAuth rules excluded from MCP-tool `unattributed_leads`)
  - [x] `[MODIFY]` `internal/model/report.go` (additive `omitempty` fields on `TransportFact`: `CredentialsCORS bool` (`credentials_cors,omitempty`), `ReflectedCORS bool` (`reflected_cors,omitempty`), `BindHostSource string` (`bind_host_source,omitempty` — `"env_default"` when resolved from env fallback), plus internal `OAuthConfigIssues []OAuthIssue` carried from extract to rules)
  - [x] `[MODIFY]` `internal/extract/facts/transports.go` (CST-free cross-file `TransportModuleSummary` + bounded depth-≤-4 `LinkTransports` connecting exported apps, mounted routers, middleware, and cross-file `.listen()`/`uvicorn.run()` calls deterministically)
  - [x] `[MODIFY]` `internal/extract/python/transports.go` + `transports_test.go` (cross-file app/router/uvicorn export & linking, `os.getenv`/`os.environ.get` fallback host extraction, `CORSMiddleware(allow_credentials=True, allow_origin_regex=".*")`, static OAuth config/metadata extraction for `mcp.server.auth.*` / `AuthSettings` / `/.well-known/oauth-*` / wildcard `redirect_uris`)
  - [x] `[MODIFY]` `internal/extract/typescript/transports.go` + `transports_test.go` (cross-file Express/Fastify/Hono/http export & `.listen()` linking, `process.env.HOST || "..."` / `?? "..."` fallback host extraction, bare `cors()`, `cors({ origin: true, credentials: true })`, `req.headers.origin` reflection, `Access-Control-Allow-Credentials: true`, static OAuth config/metadata extraction for `@modelcontextprotocol/sdk/server/auth/*` / `mcpAuthRouter` / `ProxyOAuthServerProvider` / `/.well-known/oauth-*` / wildcard `redirect_uris`)
  - [x] `[MODIFY]` `internal/extract/extract.go` (exclude transport-scoped OAuth matches from MCP tool/resource attribution; cross-file transport linking runs per language partition after per-file parses)
  - [x] `[MODIFY]` `internal/rules/transport.go` + `transport_test.go` (evaluate `TRANSPORT-MISSING-AUTH`, `TRANSPORT-CORS-CREDENTIALS`, `TRANSPORT-OAUTH-OPEN-REDIRECT`, `TRANSPORT-OAUTH-INSECURE-CONFIG`, `TRANSPORT-OAUTH-TOKEN-PASSTHROUGH` with overlap suppression and deterministic fingerprints)
  - [x] `[MODIFY]` `internal/rules/engine.go` (register all 5 new `TRANSPORT-*` rules in `catalog`)
  - [x] `[MODIFY]` `internal/audit/static.go` (pass transport-scoped OAuth Opengrep matches into `rules.EvaluateTransports` / `EvaluateOAuth`)
  - [x] `[MODIFY]` `internal/report/json.go` (project new additive `TransportFact` fields)

#### Implementation Details
1. **Cross-file transport linking (CST-free, depth ≤ 4):**
   - Each file exports CST-free summaries for named/default-exported web apps (`app`, `router`, `createApp()`), middleware builders, and external `.listen()` / `uvicorn.run(importedApp, host=...)` / `app.use("/mcp", importedRouter)` / `app.include_router(importedRouter)` edges.
   - `facts.LinkTransports` merges inherited host binds, auth middleware, DNS-rebinding guards, CORS settings, and credentials flags across files up to depth 4 with cycle detection, distinct-app isolation (two separate Express/FastAPI apps never cross-bleed middleware), and sorted deterministic traversal.
2. **Env-fallback host resolution:**
   - Python: `os.getenv("HOST", "0.0.0.0")`, `os.environ.get("HOST", "0.0.0.0")`, `os.getenv("HOST") or "0.0.0.0"`.
   - TS/JS: `process.env.HOST || "0.0.0.0"`, `process.env.HOST ?? "0.0.0.0"`.
   - When the fallback is a literal host string, populate `BindHost` with that literal and set `BindHostSource = "env_default"` so wildcard defaults (`"0.0.0.0"`, `"::"`, `""`) trigger `TRANSPORT-UNAUTH-EXPOSED` (`high`) when unauthenticated. Dynamic expressions with no literal fallback remain `BindHostUnresolved = true`.
3. **Auth & CORS evaluation matrix (`internal/rules/transport.go`):**
   - **Auth:**
     - Wildcard (`""`, `"0.0.0.0"`, `"::"`, including omitted Node TCP host and env-default wildcards) + `!AuthDetected` → `TRANSPORT-UNAUTH-EXPOSED` (`high`, CWE-306/CWE-284).
     - Loopback (`"localhost"`, `"127.0.0.1"`, `"::1"`) OR `BindHostUnresolved` (e.g., mounted router or dynamic `process.env.HOST` with no default) + `!AuthDetected` → `TRANSPORT-MISSING-AUTH` (`medium`, CWE-306). Never duplicates `TRANSPORT-UNAUTH-EXPOSED` on the same transport.
     - Loopback + `!DNSRebindingProtected` → continues emitting `TRANSPORT-DNS-REBINDING` (`medium`, CWE-350/CWE-346).
   - **CORS:**
     - Wildcard (`*`, bare `cors()`) or unvalidated reflected origin (`origin: true`, `allow_origin_regex=".*"`, `Access-Control-Allow-Origin: req.headers.origin`) **with** `CredentialsCORS == true` → `TRANSPORT-CORS-CREDENTIALS` (`high`, CWE-942), suppressing `TRANSPORT-WILDCARD-CORS` on that transport.
     - Same wildcard or reflected origin **without** credentials → `TRANSPORT-WILDCARD-CORS` (`medium`, CWE-942).
4. **Static OAuth security (`TRANSPORT-OAUTH-*`):**
   - **Scope guard (zero non-MCP noise):** OAuth config and OAuth Opengrep taint rules emit findings only when the repository contains at least one HTTP/SSE MCP transport OR an explicit MCP OAuth SDK import (`@modelcontextprotocol/sdk/server/auth/*`, `mcp.server.auth.*`) or MCP OAuth well-known metadata route (`/.well-known/oauth-protected-resource`, `/.well-known/oauth-authorization-server`).
   - **`TRANSPORT-OAUTH-OPEN-REDIRECT` (`high`, CWE-601):**
     - Opengrep `oauth-open-redirect`: request query/body `redirect_uri`/`callback`/`next` flowing into HTTP redirect responses (`res.redirect`, `RedirectResponse`, `Response.redirect`, `Location` header) in OAuth authorize/callback handlers without allowlist / registered-client URI comparison.
     - Tree-sitter config: wildcard `"*"` or unrestricted regex in `redirect_uris` / client registration config.
   - **`TRANSPORT-OAUTH-INSECURE-CONFIG` (`medium`, CWE-319, CWE-345):**
     - Tree-sitter config/metadata: non-loopback `http://` URLs (explicitly exempting `http://localhost`, `http://127.0.0.1`, `http://[::1]` per RFC 8252) in `issuer`, `issuer_url`, `authorization_endpoint`, `token_endpoint`, `resource_server_url`, `service_documentation_url`, or `/.well-known/oauth-*` metadata objects; OR PKCE explicitly disabled / `code_challenge_methods_supported` containing `"plain"` or empty when declared.
   - **`TRANSPORT-OAUTH-TOKEN-PASSTHROUGH` (`medium`, CWE-287):**
     - Opengrep `oauth-token-passthrough`: inbound MCP HTTP request `Authorization` / `Bearer` header (`req.headers.authorization`, `request.headers.get("authorization")`) forwarded directly into an outbound HTTP client `Authorization` header (`fetch`, `axios`, `got`, `undici`, `requests`, `httpx`, `aiohttp`) without token exchange/re-issuance.
   - All OAuth findings use deterministic `TransportFingerprint` / `OAuthFingerprint` anchors (path-based, line-independent) and map to `DynamicStatus = NotApplicable` under `--verify`.

#### Verification
- [x] `opengrep validate ./internal/opengrep/rules && opengrep test ./internal/opengrep/rules`
- [x] `go test -race -count=1 ./internal/extract/... ./internal/rules/... ./internal/audit/... ./internal/report/...`

---

### Slice 6: Synthetic CVE Fixtures, 14-Repo Corpus Re-Baseline, Docs Sync & Final v7 Release Gate

- **Depends on:** Slices 1, 2, 3, 4, 5
- **Parallelizable with:** None (integration gate)
- **Target files:**
  - [x] `[CREATE]` Synthetic positive & negative fixtures under `testdata/fixtures/`:
    - [x] `cmd_arg_guards_vuln/` & `cmd_arg_guards_benign/` (Python + TS/JS: CVE-2025-68144 `git` flag injection, `tar`/`ssh`/`curl`/`find`/Playwright args vs `--` / `startswith("-")` / fixed-prefix `--author=` controls)
    - [x] `weak_path_guard_vuln/` & `weak_path_guard_benign/` (Python + TS/JS: CVE-2025-53109 Node lexical `path.resolve` without `realpath`, CVE-2025-53110 prefix collision without sep, `naive_dotdot_strip`, overlap deduplication vs `fs.realpath` + `Path.resolve` controls)
    - [x] `ssrf_redirect_vuln/` & `ssrf_redirect_benign/` (Python + TS/JS: cross-file `ApiClient`/`HttpClient` class fetchers, `axios.create()`, `page.goto`, `urllib3`, `SSRF-REDIRECT-BYPASS` on IP-guarded default-follow clients vs `allow_redirects=False`/`redirect: "manual"`/`httpx` default/literal host allowlist controls)
    - [x] `transport_oauth_crossfile_vuln/` & `transport_oauth_crossfile_benign/` (Python + TS/JS: cross-file Express/FastAPI app+listen, env-default `0.0.0.0`, CVE-2025-49596 unauthenticated loopback + reflected CORS + credentials, CVE-2026-33032 unauthenticated mounted HTTP/SSE route, OAuth open redirect / insecure `http://` metadata / `"plain"` PKCE / token passthrough vs authenticated, strict-CORS, HTTPS/S256 OAuth controls)
  - [x] `[MODIFY]` `cmd/telltale/static_e2e_test.go` + `[CREATE]` `cmd/telltale/v7_static_e2e_test.go` (`TestStaticE2E/v7` verifying all positive/negative fixture pairs, byte-identical determinism across checkout roots, overlap deduplication, and `telltale-sweep` ranking)
  - [x] `[MODIFY]` `internal/report/schema_acceptance_test.go` (`TestSARIFSchema` offline validation across all v7 fixture directories)
  - [x] `[MODIFY]` `testdata/corpus/expectations.json` & `testdata/corpus/MANIFEST.md` (source-review every new finding emitted across all 14 vendored corpus repos; confirm zero `proven` false positives)
  - [x] `[MODIFY]` `testdata/fixtures/README.md` (document v7 static & dynamic fixtures)
  - [x] `[MODIFY]` `docs/SPEC.md`, `docs/ARCHITECTURE.md`, `docs/architecture/*.md`, `AGENTS.md` (flip v7 status from planned to verified and record exact v7 release-gate evidence in `docs/architecture/test-matrix.md`)

#### Release Gate Verification Commands
- [x] 1. `CGO_ENABLED=1 go build -o bin/telltale ./cmd/telltale && CGO_ENABLED=1 go build -o bin/telltale-sweep ./cmd/telltale-sweep`
- [x] 2. `./bin/telltale --version && ./bin/telltale-sweep --version`
- [x] 3. `go test -race -count=1 ./...`
- [x] 4. `golangci-lint fmt ./... && golangci-lint run ./...`
- [x] 5. `opengrep validate ./internal/opengrep/rules && opengrep test ./internal/opengrep/rules`
- [x] 6. `bash scripts/check-acceptance.sh ./internal/opengrep TestOpengrepIntegration`
- [x] 7. `bash scripts/check-acceptance.sh ./internal/report TestSARIFSchema`
- [x] 8. `bash scripts/check-acceptance.sh ./cmd/telltale TestStaticE2E`
- [x] 9. `bash scripts/check-acceptance.sh ./cmd/telltale TestHeldOutCorpus`
- [x] 10. `go test -tags=integration -race -count=1 ./internal/sandbox/... ./internal/verify/... ./cmd/telltale/...` (confirm zero leaked `telltale.run` containers)
