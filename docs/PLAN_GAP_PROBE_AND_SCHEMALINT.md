# `telltale` Gap Remediation — `outputSchema` / `$id` Linting & Live `telltale probe` Hardening Plan

> **Execution Track:** Track 4 of 5 (`outputSchema` / `$id` Linting & Live `telltale probe` Hardening).
> **Shared-File Merge Order:** Touches `internal/model/report.go` (`ToolFact.RawOutputSchema`), `internal/probe/catalog.go`, `internal/probe/runner.go`, `internal/config/probe.go`, and `cmd/telltale/probe.go`. Safe to develop in parallel with Tracks 1–3 and 5; rebase cleanly on `internal/model/report.go` and `internal/probe/{catalog,runner}.go` before final merge.
> **Target implementers:** Autonomous implementation agents (e.g., DeepSeek Flash). Execute slices strictly in dependency order. All `pkg/schemalint` and `internal/probe` tests MUST remain 100% offline (`httptest` / `io.Pipe` only — zero external network access!).

---

## Agent Execution Protocol (Read Before Coding)

1. **Scope discipline:**
   - Implement ONLY the `outputSchema`/`$id` extraction & linting changes and the live probe checks (`HTTP-01`, `HTTP-08`, `AUTH-01`, `AUTH-03`, `AUTH-04`, `AUTH-05`, `AUTH-09`, `SCH-01`) listed below.
   - Respect `docs/SPEC.md` §6: zero new third-party dependencies, zero auto-normalizing MCP SDKs in `rawprobe`/`probe`, zero external network calls in tests.
2. **Public `pkg/schemalint` purity (SACRED):**
   - `pkg/schemalint` MUST remain pure Go with zero `internal/` imports, zero network access, and zero subprocess execution.
3. **Offline vs. networked boundary (SACRED):**
   - `internal/extract/*`, `internal/rules/*`, `internal/audit/*`, and `pkg/schemalint` MUST NEVER import `internal/probe` or `internal/rawprobe`.
   - All live probe changes live solely in `internal/rawprobe/`, `internal/probe/`, `internal/config/probe.go`, and `cmd/telltale/probe.go`.
4. **Two-tier SSRF, Read-Only Default & Fail-Closed Redaction (SACRED):**
   - Never relax `rawprobe.DoSecondary` private/loopback/link-local/metadata/CGNAT/ULA blocking or `http.ErrUseLastResponse` no-redirect enforcement.
   - Mutating/state-creating probe checks (`HTTP-08`, `AUTH-09`, and the `AUTH-05` DCR `jwks_uri` SSRF submission) MUST be gated behind `RequiresOptIn` (`--active-conformance`) and record `skipped_opt_in` (never `--strict` exit `3`) when disabled.
   - All `--wrong-aud-token` / `--wrong-aud-token-env` / `--wrong-aud-token-file` values (and base64/URL/JWT variants) MUST flow into `Config.RedactedProbeSecrets()` so fail-closed redaction aborts with exit `2` before any credential can leak.
5. **Linter & Go invariants (`.golangci.yml` v2):**
   - Wrap errors with `%w`; compare via `errors.Is`/`errors.As` (`errorlint`).
   - Every slice must pass:
     ```bash
     CGO_ENABLED=1 go test -race -count=1 ./...
     golangci-lint fmt ./... && golangci-lint run ./...
     ```

---

## Goal Description

Close four major schema-linting and live-probing security gaps (covering CVE-2026-116686, CVE-2026-111770, CVE-2026-25536, CVE-2026-111771, CVE-2026-52869, CVE-2026-33252, CVE-2026-45609, and CVE-2026-51994):

1. **`outputSchema` Extraction & `$id` Base-URI Inspection (Slice 1 — CVE-2026-116686):**
   - Add `RawOutputSchema json.RawMessage` (`json:"-"`) to `model.ToolFact` and capture explicit `outputSchema` / `output_schema` JSON Schema literals in Python (`FastMCP`/`MCPServer`) and TypeScript (`McpServer.registerTool` / config objects, removing `"outputSchema"` from ignored keys in `reg_wrapper.go`, `routers.go`, and `wrapper_table.go`).
   - Lint `outputSchema` alongside `inputSchema` in `pkg/schemalint` (and `internal/rules/pkg_adapter.go`) with an `outputSchema` field-path anchor, and decode/lint `outputSchema` in `internal/probe/schema.go` (`SCH-01`).
   - Extend `pkg/schemalint/refs.go` to inspect `$id` keys at any schema depth and emit `SCHEMA-REMOTE-REF` (`high`, CWE-918/CWE-611, `fieldPath` ending in `$id`) on absolute/remote `$id` URLs affecting base-URI resolution.
2. **Parallel `rawprobe` Helper & `HTTP-08` Concurrent Client Isolation (`CheckConcurrentIsolation`) (Slice 2 — CVE-2026-111770, CVE-2026-25536):**
   - Add a bounded concurrent request helper in `internal/rawprobe/` preserving per-request isolation and deadlines.
   - Add `HTTP-08` (`CheckConcurrentIsolation`, `RequiresOptIn: true`, `RequiresDiscovery: true`) in `internal/probe/` pairing two disjoint read-only JSON-RPC methods (e.g., `tools/list` vs `ping`, or `tools/list` vs `prompts/list` when available) with identical `id: 1` across 3–5 concurrent pairs (using separate sessions on `2025-11-25`) and emitting `HTTP-CROSS-CLIENT-LEAK` (`critical`, CWE-362/CWE-200) on cross-stream payload mismatch.
3. **`HTTP-01` `text/plain` CSRF, `AUTH-01` HTTPS PRM, `AUTH-03` `--wrong-aud-token`, `AUTH-04` CIMD SSRF & `AUTH-05` DCR `jwks_uri` SSRF (Slice 3 — CVE-2026-111771, CVE-2026-33252, CVE-2026-45609, CVE-2026-51994):**
   - Extend `HTTP-01` (`CheckDNSRebinding`) with read-only `Content-Type: text/plain` and `Content-Type: application/x-www-form-urlencoded` JSON-RPC POST probes carrying a spoofed `Origin`, flagging `200`/`202` JSON-RPC responses under `HTTP-DNS-REBINDING-ORIGIN` (distinct `content-type:...` anchor) while treating `400`/`401`/`403`/`415` as benign.
   - Tighten `AUTH-01` (`isAbsoluteOAuthURL`) to require `https://` for `resource_metadata` URLs under `AUTH-PRM-INVALID` (updating the HTTP metadata test fixture in `internal/probe/oauth_test.go`).
   - Add `--wrong-aud-token`, `--wrong-aud-token-env`, and `--wrong-aud-token-file` in `internal/config/probe.go` (mutually exclusive, wired into `RedactedProbeSecrets`, skipped cleanly when omitted) and extend `AUTH-03` (`CheckOAuthTokenValidation`) to test the valid-signature wrong-audience token and emit `AUTH-AUDIENCE-BYPASS` (`critical`, CWE-287/CWE-346) on `200`/`202`.
   - Expand `AUTH-04` `cimdNegativeClientIDs` with loopback (`127.0.0.1`, `[::1]`), RFC 1918 private IPs (`10.0.0.1`, `172.16.0.1`, `192.168.1.1`), and private DNS targets (`localhost`, `internal.local`).
   - Extend `AUTH-05` (`CheckOAuthDCR`) when `cc.ActiveConformance` is enabled (`--active-conformance`) to submit a DCR registration request carrying loopback/IMDS `jwks_uri` targets (`http://127.0.0.1/jwks.json`, `http://169.254.169.254/latest/meta-data/`) and emit `AUTH-DCR-SSRF-JWKS` (`high`, CWE-918) unless rejected with `400`/`403`.
4. **`AUTH-09` Stateful `Mcp-Session-Id` Security (`CheckSessionSecurity`) & Shared Entropy Analyzer (Slice 4 — CVE-2026-52869):**
   - Refactor `analyzeTaskIDPredictability` in `internal/probe/tasks.go` into a shared internal helper `analyzeIDPredictability(ids []string, now time.Time) (string, bool)` reused by both `EXT-02` (`tasks.go`) and `AUTH-09`.
   - Add `AUTH-09` (`CheckSessionSecurity`, `RequiresOptIn: true`, `RequiresDiscovery: true`), active ONLY when negotiated era is `2025-11-25` and `Negotiation.SessionID != ""` (cleanly returning `StatusCompleted` with `not_applicable` detail on stateless `2026-07-28` / `2027-draft` or empty session ID).
   - Emit:
     - `AUTH-SESSION-AS-AUTH` (`critical`, CWE-287): replay Principal A's `Mcp-Session-Id` **without** `Authorization` when `AuthRequired && TokenA != ""`.
     - `AUTH-SESSION-CROSS-PRINCIPAL-HIJACK` (`high`, CWE-639/CWE-863, runs when `HasTokenB()`): verify Principal B authenticates independently and `TokenA != TokenB`, then replay Principal A's `Mcp-Session-Id` with `TokenB`.
     - `AUTH-SESSION-ID-PREDICTABLE` (`high`, CWE-330): sample 10 session IDs via `initialize` (tearing each down with best-effort `DELETE /mcp`, treating `404`/`405` as non-fatal) and evaluate via `analyzeIDPredictability`.
5. **SARIF Acceptance Coverage, Fixtures & Living Docs Sync (Slice 5).**

---

## Confirmed Decisions

> [!NOTE]
> 1. **Finding ID Mappings:**
>    - `HTTP-01` `text/plain` & `application/x-www-form-urlencoded` CSRF with spoofed `Origin` → reuses `HTTP-DNS-REBINDING-ORIGIN` (`high`, distinct anchor `content-type:text/plain:origin:...`).
>    - `AUTH-05` DCR `jwks_uri` SSRF acceptance (under `--active-conformance`) → new `AUTH-DCR-SSRF-JWKS` (`high`, CWE-918, OWASP `MCP07`, `AUTH-05`).
>    - `AUTH-03` `--wrong-aud-token` acceptance → new `AUTH-AUDIENCE-BYPASS` (`critical`, CWE-287/CWE-346, OWASP `MCP07`, `AUTH-03`); cleanly skipped when `--wrong-aud-token*` is omitted (never `inconclusive`).
>    - `pkg/schemalint/refs.go` absolute/remote `$id` URLs → reuses `SCHEMA-REMOTE-REF` (`high`, CWE-918/CWE-611, `SCH-01`, `fieldPath` ending in `$id`).
> 2. **`HTTP-08` Concurrent Isolation Pair Selection:** Send 3–5 concurrent pairs of two mutually disjoint read-only MCP methods (`tools/list` whose result contains `"tools"` vs `ping` whose result is `{}` — or `prompts/list` when advertised) using identical `"id": 1`. On `2025-11-25`, initialize two distinct sessions so each stream owns its session ID. Flag `HTTP-CROSS-CLIENT-LEAK` (`critical`) ONLY when Stream A receives Stream B's characteristic payload shape (e.g. `ping` receives `"tools": [...]`, or `tools/list` receives `{}` / `"prompts"`), preventing false positives from normal latency/error differences.
> 3. **`AUTH-09` Session Sampling & `DELETE /mcp` Tolerance:** Sample 10 session IDs (within the 8–16 target range) via `initialize`. Issue best-effort `DELETE /mcp` with each sampled `Mcp-Session-Id` to avoid leaking server memory; treat `404`/`405` on `DELETE` as non-fatal so servers that don't expose `DELETE` are still entropy-evaluated.
> 4. **Zero Credential Leaks:** `--wrong-aud-token`, `--wrong-aud-token-env`, and `--wrong-aud-token-file` follow the exact same mutual-exclusion, max-16KiB regular-file, whitespace-trim, and `RedactedProbeSecrets()` variant-expansion rules as `--token-a*` / `--token-b*`.

---

## Additive Finding Catalog (Schema `1.3`)

| Finding ID | Check ID | Severity | SARIF level | Family | CWE | OWASP | Spec / RFC refs | Normative |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `HTTP-CROSS-CLIENT-LEAK` | `HTTP-08` | `critical` | `error` | `http_conformance` | `CWE-362`, `CWE-200` | `MCP01`, `MCP07` | `2025-11-25`, `2026-07-28` | `MUST` |
| `AUTH-AUDIENCE-BYPASS` | `AUTH-03` | `critical` | `error` | `auth_security` | `CWE-287`, `CWE-346` | `MCP07` | `RFC-8707`, `RFC-6750` | `MUST` |
| `AUTH-DCR-SSRF-JWKS` | `AUTH-05` | `high` | `error` | `auth_security` | `CWE-918`, `CWE-345` | `MCP07` | `RFC-7591`, `SEP-991` | `MUST` |
| `AUTH-SESSION-AS-AUTH` | `AUTH-09` | `critical` | `error` | `auth_security` | `CWE-287` | `MCP07` | `2025-11-25` | `MUST` |
| `AUTH-SESSION-CROSS-PRINCIPAL-HIJACK` | `AUTH-09` | `high` | `error` | `auth_security` | `CWE-639`, `CWE-863` | `MCP01`, `MCP07` | `2025-11-25` | `MUST` |
| `AUTH-SESSION-ID-PREDICTABLE` | `AUTH-09` | `high` | `error` | `auth_security` | `CWE-330` | `MCP07` | `2025-11-25` | `MUST` |

---

## Architecture Dependency Graph

```mermaid
flowchart TD
    S1["Slice 1: outputSchema Capture + pkg/schemalint outputSchema & $id + SCH-01"]
    S2["Slice 2: rawprobe Parallel Helper + HTTP-08 Concurrent Isolation"]
    S3["Slice 3: HTTP-01 text/plain + AUTH-01/03/04/05 Hardening & --wrong-aud-token"]
    S4["Slice 4: Shared Entropy Analyzer + AUTH-09 Session Security"]
    S5["Slice 5: Probe SARIF Acceptance, Fixtures & Living Docs Sync"]

    S1 --> S5
    S2 --> S5
    S3 --> S4
    S4 --> S5
```

*Parallelization notes:* Slices 1, 2, and 3 touch largely independent subsystems and can be implemented in parallel once shared `catalog.go` constants are coordinated.

---

## Risk & Edge-Case Traceability Matrix

| Risk ID | Area & Risk Summary | Covered In Slice(s) |
| :--- | :--- | :--- |
| **PRB-RISK-01** | **`outputSchema` Extraction Ignored Keys:** TS `reg_wrapper.go` (`:1028`, `:3062`), `routers.go` (`:3939`, `:4037`, `:4086`), and `wrapper_table.go` (`:842`, `:2834`) currently skip `"outputSchema"` in config-key switches; failing to capture it everywhere leaves TS `registerTool` blind. | Slice 1 |
| **PRB-RISK-02** | **`$id` vs `$schema` Confusion:** `$schema` legitimately holds `https://json-schema.org/draft/2020-12/schema` and MUST NOT be flagged as `SCHEMA-REMOTE-REF`; `$id` defines the schema's own base URI for resolving relative `$ref`s and MUST flag any absolute/remote URL (`http://`, `https://`, `file://`, `//...`). | Slice 1 |
| **PRB-RISK-03** | **`HTTP-08` False Positives from Transient Errors:** Network jitter or HTTP 429/500 responses must map to `inconclusive` or benign skip, NEVER `HTTP-CROSS-CLIENT-LEAK`. Require positive identification of the sibling stream's disjoint JSON-RPC result structure. | Slice 2 |
| **PRB-RISK-04** | **`AUTH-01` Existing HTTP Fixture Breakage:** Tightening `isAbsoluteOAuthURL` to HTTPS-only will trigger on existing `httptest.NewServer` (plain HTTP) PRM tests in `internal/probe/oauth_test.go` unless updated to `httptest.NewTLSServer` (or an explicit negative test for plain HTTP PRM). | Slice 3 |
| **PRB-RISK-05** | **`--wrong-aud-token` Redaction Leak:** Failing to add `WrongAudToken` variants to `Config.RedactedProbeSecrets()` could leak a real JWT into findings, SARIF, or stderr. Must enforce exact + base64/JWT-payload variant scrubbing + unit tests in `internal/config/probe_test.go` and `cmd/telltale/probe_test.go`. | Slice 3 |
| **PRB-RISK-06** | **`AUTH-09` Stateless `2026-07-28` False Positives & Principal-B Degenerate Check:** Running `AUTH-09` on `2026-07-28` stateless servers or without verifying Principal B authenticates independently and `TokenA != TokenB` would produce spurious findings. Gate strictly on `Era == Era20251125 && SessionID != ""`. | Slice 4 |
| **PRB-RISK-07** | **Read-Only Default Regression (`--active-conformance`):** Running `HTTP-08`, `AUTH-09`, or `AUTH-05` DCR `POST` without `--active-conformance` violates `docs/SPEC.md` §4 (Read-Only Probe Default). Verify `skipped_opt_in` behavior in unit tests. | Slice 2, Slice 3, Slice 4 |

---

## Proposed Changes (Vertical Slices)

### Slice 1: `outputSchema` Extraction & `pkg/schemalint` `$id` / `outputSchema` Linting

- **Depends on:** Current `main` baseline
- **Implementation checklist:**
  - [x] `[MODIFY]` `internal/model/report.go`:
    - Add `RawOutputSchema json.RawMessage` (`json:"-"`) to `ToolFact` alongside `RawInputSchema`.
  - [x] `[MODIFY]` `internal/extract/python/patterns.go` & `internal/extract/python/schema_capture.go` (or existing schema capture helper):
    - Capture explicit `output_schema=` / `outputSchema=` dict/JSON-schema literals on `FastMCP` / `MCPServer` `@mcp.tool(...)` and `add_tool(...)` into `ToolFact.RawOutputSchema` (using the same bounded literal serializer as `RawInputSchema`).
  - [x] `[MODIFY]` `internal/extract/typescript/reg_wrapper.go`, `internal/extract/typescript/routers.go`, `internal/extract/typescript/wrapper_table.go`, `internal/extract/typescript/patterns.go`:
    - Remove `"outputSchema"` from the ignored config-key cases (`reg_wrapper.go:1028,3062`, `routers.go:3939,4037,4086`, `wrapper_table.go:842,2834`, `[PRB-RISK-01]`).
    - Extract explicit JSON Schema literal objects (and bounded static const references) assigned to `outputSchema` into `ToolFact.RawOutputSchema` (leave Zod expressions cleanly skipped without parse errors, matching `inputSchema` behavior).
  - [x] `[MODIFY]` `pkg/schemalint/lint.go` & `pkg/schemalint/refs.go`:
    - Add `LintOutputSchema(surface string, raw json.RawMessage, opts Options) []linttypes.Finding` (or `OutputSchema json.RawMessage` on `ToolInput` so `LintTool` lints both `inputSchema` and `outputSchema`, prefixing `outputSchema` finding `FieldPath`s with `"outputSchema"` / `"outputSchema.<path>"` while keeping `inputSchema` anchors unchanged!).
    - In `pkg/schemalint/refs.go`, walk `$id` string properties across the schema tree (bounded to `opts.MaxDepth+8`, never touching `$schema`, `[PRB-RISK-02]`): when `$id` is an absolute or remote URI (`strings.Contains(val, "://") || strings.HasPrefix(val, "//")` or non-fragment relative path modifying base URI), emit `remoteRefFinding(surface, fieldPath, "remote $id URI "+...+" alters base-URI resolution", excerpt)` (`SCHEMA-REMOTE-REF`, `high`, CWE-918/CWE-611).
  - [x] `[MODIFY]` `internal/rules/pkg_adapter.go` & `internal/rules/engine.go`:
    - Pass `tool.RawOutputSchema` alongside `tool.RawInputSchema` into `pkg/schemalint` during static evaluation.
  - [x] `[MODIFY]` `internal/probe/schema.go` & `internal/probe/schema_test.go`:
    - Decode optional `OutputSchema json.RawMessage` (`json:"outputSchema,omitempty"`) on each `tools/list` entry and pass it to `schemalint` with the `"outputSchema"` anchor (`SCH-01`).
  - [x] `[ADD]` Unit tests in `pkg/schemalint/schemalint_test.go`, `internal/extract/{python,typescript}/`, and `internal/probe/schema_test.go` covering: `outputSchema` remote `$ref`, `outputSchema` ReDoS pattern, absolute/remote `$id` (`https://evil.example/base.json`), local fragment `$id` (`#foo`, clean), and benign `$schema` (`https://json-schema.org/draft/2020-12/schema`, clean).
- **Verification:**
  ```bash
  CGO_ENABLED=1 go test -race -count=1 ./pkg/schemalint/... ./internal/extract/... ./internal/rules/... ./internal/probe/...
  ```

---

### Slice 2: Parallel `rawprobe` Helper & `HTTP-08` Concurrent Client Isolation (`CheckConcurrentIsolation`)

- **Depends on:** Current `main` baseline
- **Implementation checklist:**
  - [x] `[MODIFY]` `internal/rawprobe/client.go`:
    - Add `DoParallel(ctx context.Context, reqs []Request) ([]*Response, []error)` (capped at e.g. 16 concurrent requests, synchronized via a start barrier `close(start)` so paired requests arrive simultaneously, returning results in deterministic input index order without data races).
    - Add unit tests in `internal/rawprobe/client_test.go` verifying synchronized dispatch and clean cancellation.
  - [x] `[MODIFY]` `internal/probe/catalog.go` & `internal/probe/runner.go`:
    - Register `findingHTTPCrossClientLeak = "HTTP-CROSS-CLIENT-LEAK"` (`CheckID: "HTTP-08"`, `Severity: model.Critical`, `Family: model.FamilyHTTPConformance`, `CWE: []string{"CWE-362", "CWE-200"}`, `OWASP: []string{"MCP01", "MCP07"}`, `NormativeLevel: model.NormativeMUST`).
    - Register `{Name: "http-concurrent-isolation", CheckID: "HTTP-08", RequiresOptIn: true, RequiresDiscovery: true, Run: CheckConcurrentIsolation}` in `DefaultChecks()` (`[PRB-RISK-07]`).
  - [x] `[MODIFY]` `internal/probe/http_transport.go` & `internal/probe/http_transport_test.go`:
    - Implement `CheckConcurrentIsolation(cc *CheckContext) CheckResult`:
      - Choose two disjoint read-only JSON-RPC methods with identical `"id": 1`: primary pair `tools/list` (expecting JSON result object containing `"tools"` array) and `ping` (expecting empty JSON result object `{}` without `"tools"`), or `prompts/list` (expecting `"prompts"`) when advertised.
      - On stateful `2025-11-25`, initialize two distinct sessions via `initialize` (with best-effort `DELETE /mcp` cleanup via `defer`) so Stream A and Stream B carry independent `Mcp-Session-Id` headers.
      - Run 4 concurrent pairs via `cc.Client.DoParallel`. Emit `HTTP-CROSS-CLIENT-LEAK` (`critical`) ONLY when Stream A's response contains Stream B's characteristic payload or vice versa (`[PRB-RISK-03]`).
    - Add offline `httptest` tests simulating: (a) buggy shared-transport server swapping responses across concurrent `id: 1` streams → `HTTP-CROSS-CLIENT-LEAK` (`critical`), (b) properly isolated concurrent server → zero findings, (c) `--active-conformance` disabled → `skipped_opt_in`.
- **Verification:**
  ```bash
  CGO_ENABLED=1 go test -race -count=1 ./internal/rawprobe/... ./internal/probe/...
  ```

---

### Slice 3: `HTTP-01` `text/plain` CSRF & `AUTH-01`/`03`/`04`/`05` Hardening + `--wrong-aud-token`

- **Depends on:** Current `main` baseline
- **Implementation checklist:**
  - [x] `[MODIFY]` `internal/config/probe.go`, `internal/config/probe_test.go`, `cmd/telltale/probe.go`, `cmd/telltale/probe_test.go`:
    - Add `WrongAudToken`, `WrongAudTokenEnv`, `WrongAudTokenFile` fields and CLI flags `--wrong-aud-token`, `--wrong-aud-token-env`, `--wrong-aud-token-file` (mutually exclusive, max 16 KiB regular file, whitespace trimmed).
    - Wire `WrongAudToken` into `Config.RedactedProbeSecrets()` with identical raw/base64/URL/JWT-payload variant expansion (`[PRB-RISK-05]`) and pass `WrongAudToken` into `probe.Config` and `probe.CheckContext`.
  - [x] `[MODIFY]` `internal/probe/http_transport.go` & `internal/probe/http_transport_test.go`:
    - In `CheckDNSRebinding` (`HTTP-01`), add read-only POST probes carrying `Content-Type: text/plain` (and `Content-Type: application/x-www-form-urlencoded`) with a JSON-RPC body and spoofed `Origin: http://evil.example`.
    - Flag `200`/`202` JSON-RPC execution responses via `probeExecuted(resp)` under `HTTP-DNS-REBINDING-ORIGIN` with anchor `"content-type:text/plain:origin:" + badProbeOrigin` (and `"content-type:form:origin:" + badProbeOrigin`). Treat `400`/`401`/`403`/`415` as benign.
  - [x] `[MODIFY]` `internal/probe/catalog.go`:
    - Register `findingAuthAudienceBypass = "AUTH-AUDIENCE-BYPASS"` (`CheckID: "AUTH-03"`, `Severity: model.Critical`, `Family: model.FamilyAuthSecurity`, `CWE: []string{"CWE-287", "CWE-346"}`, `OWASP: []string{"MCP07"}`, `SpecRefs: []string{"RFC-8707", "RFC-6750"}`, `NormativeLevel: model.NormativeMUST`).
    - Register `findingAuthDCRSSRFJWKS = "AUTH-DCR-SSRF-JWKS"` (`CheckID: "AUTH-05"`, `Severity: model.High`, `Family: model.FamilyAuthSecurity`, `CWE: []string{"CWE-918", "CWE-345"}`, `OWASP: []string{"MCP07"}`, `SpecRefs: []string{"RFC-7591", "SEP-991"}`, `NormativeLevel: model.NormativeMUST`).
  - [x] `[MODIFY]` `internal/probe/oauth.go` & `internal/probe/oauth_test.go`:
    - **`AUTH-01` (`isAbsoluteOAuthURL`, line 908):** Tighten to require `strings.EqualFold(parsed.Scheme, "https")` (reject plain `http://` `resource_metadata` URLs under `AUTH-PRM-INVALID`, anchor `"insecure_resource_metadata_scheme"`). Update existing `httptest` fixtures in `oauth_test.go` to TLS where benign PRM is expected and add an explicit positive test confirming plain-HTTP `resource_metadata` emits `AUTH-PRM-INVALID` (`[PRB-RISK-04]`).
    - **`AUTH-03` (`CheckOAuthTokenValidation`):** When `cc.WrongAudToken != ""`, send an MCP request with `Authorization: Bearer <WrongAudToken>`; if the server accepts (`200`/`202` JSON-RPC execution), emit `AUTH-AUDIENCE-BYPASS` (`critical`); if `401`/`403`, record clean; if `WrongAudToken == ""`, skip cleanly (never `inconclusive`).
    - **`AUTH-04` (`cimdNegativeClientIDs`, line 874):** Expand with loopback (`https://127.0.0.1/client.json`, `https://[::1]/client.json`), RFC 1918 private IPs (`https://10.0.0.1/client.json`, `https://172.16.0.1/client.json`, `https://192.168.1.1/client.json`), and private DNS targets (`https://localhost/client.json`, `https://metadata.google.internal/client.json`).
    - **`AUTH-05` (`CheckOAuthDCR`):** When `cc.ActiveConformance` is true and a `registration_endpoint` is advertised in AS metadata (`[PRB-RISK-07]`), POST bounded DCR payloads containing loopback/IMDS `jwks_uri` targets (`http://127.0.0.1/jwks.json`, `http://169.254.169.254/latest/meta-data/`); emit `AUTH-DCR-SSRF-JWKS` (`high`) if the AS fails to reject with HTTP `400` or `403`.
- **Verification:**
  ```bash
  CGO_ENABLED=1 go test -race -count=1 ./internal/config/... ./internal/probe/... ./cmd/telltale/...
  ```

---

### Slice 4: Shared ID-Entropy Analyzer & `AUTH-09` Stateful Session Security (`CheckSessionSecurity`)

- **Depends on:** Slice 3
- **Implementation checklist:**
  - [x] `[MODIFY]` `internal/probe/tasks.go`:
    - Extract/rename `analyzeTaskIDPredictability` (`tasks.go:709`) into shared package-internal helper `analyzeIDPredictability(ids []string, now time.Time) (string, bool)` (keep a thin `analyzeTaskIDPredictability` wrapper if referenced by `tasks_test.go`).
  - [x] `[MODIFY]` `internal/probe/catalog.go`, `internal/probe/runner.go`, `internal/probe/types.go`:
    - Register `findingAuthSessionAsAuth = "AUTH-SESSION-AS-AUTH"` (`critical`, CWE-287), `findingAuthSessionCrossPrincipalHijack = "AUTH-SESSION-CROSS-PRINCIPAL-HIJACK"` (`high`, CWE-639/CWE-863), and `findingAuthSessionIDPredictable = "AUTH-SESSION-ID-PREDICTABLE"` (`high`, CWE-330) all under `CheckID: "AUTH-09"`, `Family: model.FamilyAuthSecurity`, `Era: model.Era20251125`, `NormativeLevel: model.NormativeMUST`.
    - Register `{Name: "oauth-session-security", CheckID: "AUTH-09", RequiresOptIn: true, RequiresDiscovery: true, Run: CheckSessionSecurity}` in `DefaultChecks()`.
  - [x] `[ADD]` `internal/probe/session.go` & `internal/probe/session_test.go`:
    - Implement `CheckSessionSecurity(cc *CheckContext) CheckResult`:
      - Gate strictly on `cc.Era == model.Era20251125 && cc.Negotiation.SessionID != ""`; otherwise return `CheckResult{Status: StatusCompleted, Detail: "not_applicable: stateless era or no Mcp-Session-Id"}` (`[PRB-RISK-06]`).
      - **Sub-check 1 (`AUTH-SESSION-AS-AUTH`):** When `cc.Negotiation.AuthRequired && cc.HasTokenA()` (or unauthenticated baseline returns 401), replay Principal A's `Mcp-Session-Id` on a read-only `tools/list` / `ping` request **without** `Authorization`. If `probeExecuted(resp)`, emit `AUTH-SESSION-AS-AUTH` (`critical`).
      - **Sub-check 2 (`AUTH-SESSION-CROSS-PRINCIPAL-HIJACK`):** When `cc.HasTokenA() && cc.HasTokenB() && cc.TokenA != cc.TokenB`, first verify Principal B authenticates independently (e.g., `initialize` or `tools/list` succeeds with `TokenB`, tearing down B's session). Then replay Principal A's `Mcp-Session-Id` with `Authorization: Bearer <TokenB>`. If `probeExecuted(resp)`, emit `AUTH-SESSION-CROSS-PRINCIPAL-HIJACK` (`high`).
      - **Sub-check 3 (`AUTH-SESSION-ID-PREDICTABLE`):** Issue 10 `initialize` calls to collect up to 10 `Mcp-Session-Id` values (issuing best-effort `DELETE /mcp` after each sample, treating `404`/`405` cleanly as non-fatal). Pass collected IDs to `analyzeIDPredictability(ids, time.Now())`; if predictable, emit `AUTH-SESSION-ID-PREDICTABLE` (`high`) with the predictability reason (never logging raw tokens).
    - Add comprehensive offline `httptest` tests covering all 3 findings, benign controls (session bound to principal + CSPRNG UUIDv4 IDs), stateless `2026-07-28` `not_applicable`, `405` on `DELETE /mcp`, and `--active-conformance` disabled (`skipped_opt_in`).
- **Verification:**
  ```bash
  CGO_ENABLED=1 go test -race -count=1 ./internal/probe/...
  ```

---

### Slice 5: SARIF Acceptance Tests, Fixtures & Living Docs Sync

- **Depends on:** Slices 1–4
- **Implementation checklist:**
  - [x] `[MODIFY]` `internal/probe/p2_sarif_acceptance_test.go` (or add `p3_sarif_acceptance_test.go`):
    - Validate SARIF `2.1.0` schema compliance (`check-jsonschema`) across every new finding ID (`HTTP-CROSS-CLIENT-LEAK`, `AUTH-AUDIENCE-BYPASS`, `AUTH-DCR-SSRF-JWKS`, `AUTH-SESSION-AS-AUTH`, `AUTH-SESSION-CROSS-PRINCIPAL-HIJACK`, `AUTH-SESSION-ID-PREDICTABLE`).
  - [x] `[ADD]` Static positive & negative `outputSchema` / `$id` fixtures under `testdata/fixtures/output_schema/`.
  - [x] `[MODIFY]` Living docs (present tense only): `docs/SPEC.md`, `docs/architecture/live-probe.md`, `docs/architecture/contracts-and-reporting.md`, `docs/architecture/static-pipeline.md`, `docs/architecture/test-matrix.md`.

---

## Final Release Gate

```bash
CGO_ENABLED=1 go test -race -count=1 ./...
golangci-lint fmt ./... && golangci-lint run ./... && golangci-lint run --build-tags=staticacceptance ./...
bash scripts/check-acceptance.sh ./internal/report TestSARIFSchema
go test -tags=staticacceptance -race -count=1 -run 'TestP[0123]ProbeSARIFSchema' ./internal/probe
bash scripts/check-acceptance.sh ./cmd/telltale TestStaticE2E
bash scripts/check-test-diff.sh
```
