# `telltale` v3 Stage 1 — Static Hunting Core & Batch Sweep Plan

## Goal Description

Evolve **`telltale`** (`github.com/Timatoot/telltale`) from the completed v2 multi-language `stdio` scanner ([docs/PLAN_V2.md](PLAN_V2.md)) through **v3 Stage 1 (Static Hunting Core + `cmd/telltale-sweep`)** as specified in [docs/SPEC.md](../SPEC.md) and [docs/ARCHITECTURE.md](../ARCHITECTURE.md).

Stage 1 delivers an **early hunting checkpoint**: once all 12 slices pass the Stage 1 gate, `telltale` and `telltale-sweep` can safely sweep dozens or hundreds of pinned local open-source Python, TypeScript, and JavaScript MCP repositories to surface high-signal advisory candidates (`CMD-*`, `FS-*` read/write/delete, `SSRF-*`, `SQL-*`, `TRANSPORT-*`, `POISON-*`, `CONTRACT-*`, and `resources/read` traversal) plus ranked unannotated `inferred_sinks`. Stage 2 (dynamic verification for `CMD-*`, `FS-WRITE`/`DELETE`, `resources/read`, and `--target-env`) will be planned separately in `docs/PLAN_V3_STAGE2.md` using empirical lessons from Stage 1 real-world sweeps.

The plan is organized into **5 phases / 12 vertical slices**. Each numbered slice:
- Declares explicit **Depends on**, **Parallelizable with**, **Target files**, **numbered checkbox Tasks**, and an exact **CLI Verification** command.
- Preserves all v1/v2 behavior, Python & TS/JS fingerprints, exit-code precedence, and fail-closed Rootless Podman invariants without regression.
- Maps every Stage 1 security risk (`V3S1-RISK-01` through `V3S1-RISK-10`) and every Stage 1 entry in [test-matrix.md](../architecture/test-matrix.md) to explicit automated tests.
- Strictly enforces the v3 non-goals and zero-third-party-dependency freeze in [AGENTS.md](../../AGENTS.md).

---

## Confirmed Decisions

> [!NOTE]
> 1. **Zero New Third-Party Dependencies:** All Stage 1 additions (bounded JSONC `tsconfig.json` stripper, Go-side call-chain propagation, `cmd/telltale-sweep`, Schema `1.2`, and evaluators) use Go stdlib + existing `go-tree-sitter` grammars only.
> 2. **Additive Canonical JSON `1.2` (Slice 1):** Preserves all 9 v1/v2 frozen finding IDs, `tool_id` formats, and `partialFingerprints["telltale/v1"]` verbatim; adds 9 new high-signal finding IDs (18 total), `tool.interfile_enabled`, `resources`, `transports`, `surface_id`, and `call-chain` evidence.
> 3. **Hybrid Cross-File Taint (Slices 6 & 9):** Go-side bounded call-chain propagation (depth ≤ 4, cycle-checked, max 64 edges/surface) runs by default over single-file Opengrep matches for fast, deterministic batch sweeps; `--interfile` opts into Opengrep `--enable-interfile` (validated via dedicated two-file preflight fixtures) and deduplicates overlapping matches.
> 4. **Safe Stage 1 Verify Compatibility (Slice 10):** Static-only v3 rules (`SSRF-*`, `SQL-*`, `TRANSPORT-*`) map to `dynamic_status: not_applicable` under `--verify`. Stage 2 verifiable families (`CMD-*`, `FS-PATH-TRAVERSAL-WRITE`, `FS-PATH-TRAVERSAL-DELETE`, and resource hypotheses) also remain `not_applicable` under `--verify` during Stage 1 so existing `--verify --strict` runs never fail before Stage 2 verifiers land.
> 5. **Shared Static Pipeline for `cmd/telltale-sweep` (Slice 11):** Extract a clean `internal/audit` static pipeline package so `cmd/telltale-sweep` runs Opengrep preflight once at startup and executes bounded parallel local repo audits with isolated snapshots and per-repo timeouts—zero `git`, zero network, zero target execution.

---

## Architecture Dependency Graph

```mermaid
flowchart TD
    S1["Slice 1: Schema 1.2, IDs, CLI --interfile & Reporters"]
    S2["Slice 2: Bounded Read-Only tsconfig.json Ingestion"]
    S3["Slice 3: TS/JS const, Zod Spreads, Bound Methods & Aliases"]
    S4["Slice 4: Python Bound Methods & MCP Resource Extraction"]
    S5["Slice 5: HTTP/SSE Transport Extraction & TRANSPORT-* Rules"]
    S6["Slice 6: Opengrep --interfile, Preflight & Taint Parser"]
    S7["Slice 7: Python v3 Taint Rules (CMD/FS-Write/SSRF/SQL)"]
    S8["Slice 8: TS/JS v3 Taint Rules (CMD/FS-Write/SSRF/SQL)"]
    S9["Slice 9: Go-Side Call-Chain Propagation & Dedup"]
    S10["Slice 10: 18-Rule Static Evaluator & Resource Attribution"]
    S11["Slice 11: Shared Static Pipeline & cmd/telltale-sweep"]
    S12["Slice 12: v3 Static Fixtures, Corpus Uplift & Stage 1 Gate"]

    S1 --> S2
    S1 --> S4
    S1 --> S5
    S1 --> S6
    S2 --> S3
    S3 --> S4
    S3 --> S9
    S4 --> S9
    S6 --> S7
    S6 --> S8
    S6 --> S9
    S7 --> S10
    S8 --> S10
    S9 --> S10
    S5 --> S10
    S10 --> S11
    S10 --> S12
    S11 --> S12
```

---

## v3 Stage 1 Risk & Edge-Case Traceability Matrix

| Risk ID | Area & Risk Summary | Covered In Slice(s) |
| :--- | :--- | :--- |
| **V3S1-RISK-01** | **Schema `1.2` Back-Compat & ID Path Safety ([contracts-and-reporting.md](../architecture/contracts-and-reporting.md#1-canonical-scanreport-json-contract-11--12)):** Breaking v1/v2 Python or TS/JS fingerprints; `res:`/`transport:` IDs allowing path traversal (`res:ts:../etc/passwd:x`); non-deterministic ordering of `resources`, `transports`, or `call-chain` evidence. | Slice 1, Slice 12 |
| **V3S1-RISK-02** | **Hostile `tsconfig.json` Parsing & Snapshot Escape ([static-pipeline.md](../architecture/static-pipeline.md#bounded-tsconfigjson-alias-ingestion-stage-1)):** Symlink `tsconfig.json` leaking host files; >256 KiB / deeply nested JSONC causing OOM/hang; `paths` mapping (`../../etc/*`) escaping snapshot root; honoring external `extends` or leaking `tsconfig.json` into Opengrep's `files_scanned`. | Slice 2, Slice 3 |
| **V3S1-RISK-03** | **Cyclic/Deep Constant & Zod Spread Resolution ([static-pipeline.md](../architecture/static-pipeline.md#21-tool-extraction-v2--stage-1-upgrades)):** Cyclic `const A = { ...B }; const B = { ...A }` or deep constant chains hanging CST extraction; mutable `let` or dynamic `.flatMap(...)` silently treated as static literals instead of coverage gaps. | Slice 3, Slice 4 |
| **V3S1-RISK-04** | **Resource URI-Template & Low-Level Attribution ([static-pipeline.md](../architecture/static-pipeline.md#22-mcp-resource-extraction-stage-1)):** URI-template parameters (`file://{+path}`) failing to bind to Opengrep taint sources; `ReadResourceRequestSchema` handlers dropping non-literal dispatch coverage gaps. | Slice 4, Slice 10, Slice 12 |
| **V3S1-RISK-05** | **HTTP/SSE Transport False Positives ([static-pipeline.md](../architecture/static-pipeline.md#5-static-rule-precision--sanitizer-contracts-internalrules--embedded-yaml)):** Flagging authenticated `0.0.0.0` servers as `TRANSPORT-UNAUTH-EXPOSED`, flagging `stdio`-only servers with transport rules, or missing `enableDnsRebindingProtection: true` / `TrustedHostMiddleware` protections. | Slice 5, Slice 12 |
| **V3S1-RISK-06** | **Opengrep `--interfile` Capability & Cross-File Trace Safety ([static-pipeline.md](../architecture/static-pipeline.md#4-opengrep-boundary-internalopengrep)):** Installed Opengrep silently ignoring or failing `--enable-interfile` without exit `2`; cross-file `dataflow_trace` spans dropped by single-file `rel == wantRel` filter or escaping snapshot root; duplicate findings when both Go call-chain and `--interfile` match. | Slice 6, Slice 9, Slice 12 |
| **V3S1-RISK-07** | **High-Signal Taint Precision & Sanitizer Bypasses ([static-pipeline.md](../architecture/static-pipeline.md#5-static-rule-precision--sanitizer-contracts-internalrules--embedded-yaml)):** Flagging safe argv-array `subprocess.run(["git", arg])` / `execFile`, parameterized SQL queries, or hardcoded-host `fetch("https://api.example.com/" + id)` as high-severity findings; conversely failing to catch `shell=True`, raw `startsWith(root)` prefix bypasses on write/delete, or unguarded `fetch(url)` SSRF. | Slice 7, Slice 8, Slice 12 |
| **V3S1-RISK-08** | **Go Call-Chain Propagation DoS & Attribution Drift ([static-pipeline.md](../architecture/static-pipeline.md#32-go-side-bounded-call-chain-propagation-stage-1)):** Recursive helper cycles (`a() -> b() -> a()`) or fan-out blowups hanging linking; depth > 4 silently dropped without `analysis_limits.cross_file_helper_calls`; non-MCP utility functions leaking findings. | Slice 9, Slice 10, Slice 12 |
| **V3S1-RISK-09** | **Batch Sweep Isolation, Determinism & Safety ([contracts-and-reporting.md](../architecture/contracts-and-reporting.md#22-batch-hunting-cli-cmdtelltale-sweep-stage-1)):** One hostile/crashing/timed-out repo aborting a 100-repo sweep; race conditions across parallel workers; non-deterministic sweep JSON ordering; symlinked repo manifest entries escaping intended directory; leaking partial files in `--out-dir`. | Slice 11, Slice 12 |
| **V3S1-RISK-10** | **Held-Out Real-World Corpus Precision & Uplift ([SPEC §7](../SPEC.md#stage-1--static-hunting-checkpoint)):** Any `proven` false positive on the 10 pinned real-world repos; regressions on v2 discovered tools; stale triage expectations after extraction uplift on `mcp-fetch`, `mcp-osascript`, `airtable-mcp-server`, `screenshotone-mcp`, and `mcp-server-qdrant`. | Slice 12 |

---

## Proposed Changes (Phased Vertical Slices)

### Phase 1: Schema `1.2`, CLI `--interfile` & Bounded `tsconfig.json` Ingestion

---

#### Slice 1: Schema `1.2` Model, Resource/Transport IDs, CLI `--interfile` & Reporters

- **Depends on:** None (builds directly on completed v2 checkout)
- **Parallelizable with:** None (establishes the shared `1.2` model, config, and reporter contracts)
- **Target files (14 total — 14 Modify, 0 Create):**
  - `[MODIFY]` `internal/config/config.go`
  - `[MODIFY]` `internal/config/config_test.go`
  - `[MODIFY]` `internal/model/report.go`
  - `[MODIFY]` `internal/model/identity.go`
  - `[MODIFY]` `internal/model/identity_test.go`
  - `[MODIFY]` `internal/model/policy.go`
  - `[MODIFY]` `internal/model/policy_test.go`
  - `[MODIFY]` `internal/report/json.go`
  - `[MODIFY]` `internal/report/json_test.go`
  - `[MODIFY]` `internal/report/sarif.go`
  - `[MODIFY]` `internal/report/terminal.go`
  - `[MODIFY]` `internal/report/templates/report.html.tmpl`
  - `[MODIFY]` `internal/report/reporters_test.go`
  - `[MODIFY]` `cmd/telltale/main.go` (plus schema `1.2` version expectations in existing `cmd/telltale/*_test.go`)
- **Tasks:**
  1. [x] Add `--interfile` (`bool`, default `false`) to `internal/config/config.go` and unit tests in `config_test.go` (validating flag placement before/after `<repo-path>` and zero regressions on existing flags).
     - Until Slice 6 provides engine support, requesting `--interfile` exits `2` before analysis or publication.
  2. [x] Update `internal/model/report.go`:
     - Bump `SchemaVersion = "1.2"`.
     - Add `Tool.InterfileEnabled bool` (`json:"interfile_enabled"`).
     - Add new `Family` constants (`FamilyCommandInjection`, `FamilySSRF`, `FamilySQLInjection`, `FamilyTransportSecurity`) and `SourceCallChain = "call-chain"`.
     - Add `ResourceFact`, `TransportFact`, `ScanReport.Resources`, `ScanReport.Transports`, `Coverage.ResourcesDiscovered`, `Coverage.TransportsDiscovered`, and `Finding.SurfaceID` (`json:"surface_id,omitempty"`).
     - Extend `ScanReport.Sort()` to sort `Resources` by `ResourceID` (and their `Parameters`/`InferredSinks`) and `Transports` by `TransportID` deterministically.
  3. [x] Update `internal/model/identity.go`:
     - Add `ResourceIDForLanguage(lang, path string, uriOrName *string, ordinal int) string` (`res:<lang>:<path>:<uri>` / `#<n>` / `?<n>`) and `LiveResourceID(uri string) string` (`live-res:<uri>`).
     - Add `TransportIDForLanguage(lang, path, kind string, ordinal int) string` (`transport:<lang>:<path>:<kind>#<n>`).
     - Encode literal `%` and `:` in the path of new static IDs as `%25` and `%3A`. Resource URI/name suffixes and v1/v2 tool IDs retain their original encoding.
     - Add `TaintSinkFingerprint(ruleID, path, surfaceName, param, callee string, ordinal int) string` (compatible with `FSFingerprint` so existing `FS-PATH-TRAVERSAL` hashes are bit-identical) and `TransportFingerprint(ruleID, path, kind, trigger string, ordinal int) string`.
  4. [x] Update `internal/report/json.go`, `sarif.go`, `terminal.go`, and `templates/report.html.tmpl`:
     - Project empty `Resources`/`Transports` as `[]` (never `null`), populate `schema_version: "1.2"`, and validate static path components inside `res:<lang>:` and `transport:<lang>:` IDs against absolute paths / `..` traversal in `presentation.id`.
     - Render `resources_discovered`, `transports_discovered`, `call-chain` evidence, and resource/transport finding surfaces safely in Terminal, SARIF (`partialFingerprints["telltale/v1"]`, `message.text` only), and HTML (`html/template`).
  5. [x] **[V3S1-RISK-01 Test]** Expand `internal/model/identity_test.go`, `internal/report/json_test.go`, and `internal/report/reporters_test.go` asserting byte-identical v1/v2 Python & TS/JS fingerprints, deterministic sorting of `resources`/`transports`/`call-chain`, and rejection of hostile `res:ts:../escape:file://{p}` / `transport:py:/etc/passwd:sse#1` IDs.
- **CLI Verification:**
  ```bash
  CGO_ENABLED=1 go build -o bin/telltale ./cmd/telltale && go test -race -count=1 ./... && golangci-lint fmt ./... && golangci-lint run ./...
  ```

---

#### Slice 2: Bounded Read-Only `tsconfig.json` Alias Ingestion

- **Depends on:** Slice 1
- **Parallelizable with:** Slice 5, Slice 6
- **Target files (4 total — 2 Modify, 2 Create):**
  - `[CREATE]` `internal/ingest/tsconfig.go`
  - `[CREATE]` `internal/ingest/tsconfig_test.go`
  - `[MODIFY]` `internal/ingest/snapshot.go`
  - `[MODIFY]` `internal/ingest/snapshot_test.go`
- **Tasks:**
  1. [x] Create `internal/ingest/tsconfig.go` implementing a pure-Go bounded JSONC preprocessor (stripping `//` line comments, `/* ... */` block comments, and trailing commas while respecting quoted strings) and parser extracting only `compilerOptions.baseUrl` and `compilerOptions.paths`.
  2. [x] Enforce strict limits per [static-pipeline.md](../architecture/static-pipeline.md#bounded-tsconfigjson-alias-ingestion-stage-1): ≤ 256 KiB per `tsconfig.json`, ≤ 64 `tsconfig.json` files per repo, ≤ 256 path patterns, ≤ 8 targets per pattern; ignore `extends`/`plugins`/`references`; normalize `baseUrl` and mapped target prefixes relative to the `tsconfig.json` directory and reject any absolute path or `..` escaping the snapshot root.
  3. [x] Integrate `tsconfig.json` discovery into `internal/ingest/snapshot.go` during the existing `os.Root` / `O_NOFOLLOW` traversal (only when `typescript` or `javascript` is in `opts.Languages`), storing sorted `Snapshot.TSConfigs []TSConfigAliases` without copying `tsconfig.json` into the snapshot directory or incrementing `FilesScanned`. Symlink/FIFO entries named `tsconfig.json` are skipped safely without following.
  4. [x] **[V3S1-RISK-02 Test]** Add `internal/ingest/tsconfig_test.go` and extend `snapshot_test.go` testing:
     - Valid JSONC with comments, trailing commas, `baseUrl: "."`, `paths: { "@/*": ["src/*"], "~/*": ["./lib/*"] }`, and nested monorepo `packages/a/tsconfig.json`.
     - Rejection/ignoring of symlink `tsconfig.json`, >256 KiB file, malformed JSONC, external `extends: "@tsconfig/node22/tsconfig.json"`, absolute targets (`/etc/*`), and `../../outside/*` root escapes.
     - Verification that `tsconfig.json` never appears in `Snapshot.Files` or `snap.Dir()`.
- **CLI Verification:**
  ```bash
  go test -race -count=1 ./internal/ingest/... && golangci-lint run ./...
  ```

---

### Phase 2: Static Extraction Coverage Uplift (Tools, Resources & HTTP/SSE)

---

#### Slice 3: TS/JS `const` Resolution, Zod Composition, Bound Methods & `tsconfig.json` Aliases

- **Depends on:** Slice 2
- **Parallelizable with:** Slice 5, Slice 6
- **Target files (9 total — 8 Modify, 1 Create):**
  - `[MODIFY]` `internal/extract/extract.go`
  - `[MODIFY]` `internal/extract/typescript/extractor.go`
  - `[MODIFY]` `internal/extract/typescript/patterns.go`
  - `[MODIFY]` `internal/extract/typescript/schema.go`
  - `[MODIFY]` `internal/extract/typescript/imports.go`
  - `[MODIFY]` `internal/extract/typescript/patterns_test.go`
  - `[MODIFY]` `internal/extract/typescript/imports_test.go`
  - `[MODIFY]` `internal/extract/typescript/extractor_test.go`
  - `[CREATE]` `internal/extract/typescript/const_resolution_test.go`
- **Tasks:**
  1. [x] Track immutable same-file `const` bindings (string literals, Zod expressions/object shapes, and tool-listing array literals) in `internal/extract/typescript/extractor.go` with bounded lookup depth ≤ 4 and visited-identifier cycle protection (never resolving reassigned `let`/`var` bindings).
  2. [x] Upgrade `internal/extract/typescript/patterns.go` low-level `ListToolsRequestSchema` extraction to resolve:
     - Top-level/local `const TOOLS = [...]` returned directly (`return { tools: TOOLS }`) or via object shorthand (`return { tools }`).
     - Class/bound-method registrations: `this.server.tool(...)`, `this.server.registerTool(...)`, and `.bind(this)` handler references (e.g., `this.handleRead.bind(this)`).
  3. [x] Upgrade `internal/extract/typescript/schema.go` and `extractor.go` to resolve:
     - `const` description/title literals (`const DESC = "..."`, matching `screenshotone-mcp`).
     - `const` Zod schemas (`const INPUT = z.object({...})`, matching `screenshotone-mcp`).
     - Zod object spreads (`{ ...baseFields, ...extra }`, matching `airtable-mcp-server`) and `.extend({...})` / `.merge(otherSchema)` referencing same-file resolved Zod shapes (depth ≤ 4, cycle-checked); unresolvable/imported spreads still record `unresolved_input_schema`.
  4. [x] Thread `snap.TSConfigs` from `internal/extract/extract.go` into `internal/extract/typescript/imports.go`: for non-relative import specifiers, find the nearest enclosing `tsconfig.json` and apply bounded `paths`/`baseUrl` wildcard matching strictly inside `Snapshot.Files`, falling back to `unresolved_handler` for unmapped bare packages.
  5. [x] **[V3S1-RISK-02 & V3S1-RISK-03 Test]** Write `const_resolution_test.go` and update `imports_test.go`/`patterns_test.go` covering `const TOOLS` + `{ tools }` shorthand, `const` Zod schemas/descriptions, `{ ...shared }` spreads + `.extend()`/`.merge()`, `this.server.tool` + `.bind(this)`, cyclic `const`/spread rejection without hang, `@/tools/read` alias resolution, and root-escape alias rejection.
- **CLI Verification:**
  ```bash
  CGO_ENABLED=1 go test -race -count=1 ./internal/extract/... && golangci-lint run ./...
  ```

---

#### Slice 4: Python Bound Methods, Local Constants & Cross-Language MCP Resource Extraction

- **Depends on:** Slice 1, Slice 3
- **Parallelizable with:** Slice 5, Slice 6
- **Target files (11 total — 7 Modify, 4 Create):**
  - `[MODIFY]` `internal/extract/facts/result.go`
  - `[MODIFY]` `internal/extract/python/extractor.go`
  - `[MODIFY]` `internal/extract/python/patterns.go`
  - `[CREATE]` `internal/extract/python/resources.go`
  - `[CREATE]` `internal/extract/python/resources_test.go`
  - `[MODIFY]` `internal/extract/python/patterns_test.go`
  - `[CREATE]` `internal/extract/typescript/resources.go`
  - `[CREATE]` `internal/extract/typescript/resources_test.go`
  - `[MODIFY]` `internal/extract/typescript/extractor.go`
  - `[MODIFY]` `internal/extract/typescript/patterns.go`
  - `[MODIFY]` `internal/extract/extract_test.go`
- **Tasks:**
  1. [x] Extend `internal/extract/facts/result.go` with `Resources []model.ResourceFact` (and merge logic in `Result.Merge`).
  2. [x] Upgrade `internal/extract/python/patterns.go` and `extractor.go`:
     - Resolve class/bound method handlers registered via `self.tool(...)`, `self.add_tool(...)`, `server.add_tool(self.method)`, or local closure functions defined inside `setup_tools` and their direct aliases. The pinned `mcp-server-qdrant` conditionally replaces its aliases with signature-changing wrappers, which retain `unresolved_handler` coverage gaps.
     - Resolve immutable module-level literal constants for tool names and descriptions (depth ≤ 4, cycle-checked).
  3. [x] Implement `internal/extract/python/resources.go` extracting:
     - `@server.resource("scheme://{param}")` and `server.add_resource(...)` (parsing RFC 6570 `{var}` / `{+var}` URI-template parameters into `ResourceFact.Parameters` and binding handler spans + `res:py:` IDs).
     - Low-level `@server.list_resources()` / `@server.read_resource()` (marking the `uri` parameter as tainted and recording `unresolved_resource` coverage gaps on opaque listings).
  4. [x] Implement `internal/extract/typescript/resources.go` (and wire `ListResourcesRequestSchema`, `ListResourceTemplatesRequestSchema`, `ReadResourceRequestSchema`, `ResourceTemplate` roles in `extractor.go`/`patterns.go`) extracting:
     - `McpServer.registerResource(...)`, `McpServer.resource(name, uriOrTemplate, ...)`, `new ResourceTemplate("scheme://{param}", ...)`.
     - Community `fastmcp` `server.addResource(...)` / `server.addResourceTemplate(...)`.
     - Low-level `Server.setRequestHandler(ListResourcesRequestSchema | ListResourceTemplatesRequestSchema | ReadResourceRequestSchema, ...)` with `res:ts:` / `res:js:` IDs.
  5. [x] **[V3S1-RISK-03 & V3S1-RISK-04 Test]** Write `resources_test.go` (Python & TS/JS) and update `patterns_test.go` verifying bound-method registration, URI-template parameter extraction (`file://{+path}`, `db://{table}/{id}`), direct imported resource handlers, duplicate/unresolved resource IDs, and low-level `ReadResourceRequestSchema` dispatch.
- **CLI Verification:**
  ```bash
  CGO_ENABLED=1 go test -race -count=1 ./internal/extract/... && golangci-lint run ./...
  ```

---

#### Slice 5: Static HTTP/SSE Transport Extraction & `TRANSPORT-*` Rule Evaluation

- **Depends on:** Slice 1
- **Parallelizable with:** Slice 2, Slice 3, Slice 4, Slice 6
- **Target files (11 total — 4 Modify, 7 Create):**
  - `[MODIFY]` `internal/extract/facts/result.go`
  - `[CREATE]` `internal/extract/python/transports.go`
  - `[CREATE]` `internal/extract/python/transports_test.go`
  - `[MODIFY]` `internal/extract/python/extractor.go`
  - `[CREATE]` `internal/extract/typescript/transports.go`
  - `[CREATE]` `internal/extract/typescript/transports_test.go`
  - `[MODIFY]` `internal/extract/typescript/extractor.go`
  - `[CREATE]` `internal/rules/transport.go`
  - `[CREATE]` `internal/rules/transport_test.go`
  - `[MODIFY]` `internal/rules/engine.go`
  - `[MODIFY]` `cmd/telltale/main.go`
- **Tasks:**
  1. [x] Add `Transports []model.TransportFact` to `internal/extract/facts/result.go` and wire `scan.Transports` and `Coverage.TransportsDiscovered` into `cmd/telltale/main.go`.
  2. [x] Implement `internal/extract/python/transports.go`: detect `stdio` (`run()`, `stdio_server`), `sse` (`run(transport="sse", ...)`, `SseServerTransport`), and `streamable_http` (`run(transport="streamable-http", ...)`, `StreamableHTTPSessionManager`); extract host bindings (`host="0.0.0.0"` / `"::"` / `"127.0.0.1"` via `FastMCP(...)`, `run(...)`, `uvicorn.run(...)`), auth middleware/dependencies (`Depends`, `HTTPBearer`, `APIKeyHeader`, `Authorization` check), `CORSMiddleware(allow_origins=["*"])`, and `TrustedHostMiddleware` / `Origin` header checks / FastMCP `TransportSecuritySettings`.
  3. [x] Implement `internal/extract/typescript/transports.go`: detect `StdioServerTransport`, `SSEServerTransport`, `StreamableHTTPServerTransport`, and `fastmcp` HTTP/SSE `start({ transportType: "httpStream" | "sse", ... })`; extract `.listen(port, host)` bind address, `cors({ origin: "*" })` / `Access-Control-Allow-Origin: *`, auth middleware presence (Express/Fastify/Hono middleware checking `authorization`/bearer/API key), and SDK DNS-rebinding options (`enableDnsRebindingProtection: true`, `allowedHosts`, `allowedOrigins`, or explicit `req.headers.origin`/`host` checks).
  4. [x] Implement `internal/rules/transport.go` and register the 3 `TRANSPORT-*` rules in `internal/rules/engine.go`:
     - `TRANSPORT-UNAUTH-EXPOSED` (`high`, CWE-306/CWE-284): HTTP/SSE transport bound to `0.0.0.0` / `::` with `auth_detected == false`.
     - `TRANSPORT-DNS-REBINDING` (`medium`, CWE-350/CWE-346): local HTTP/SSE transport (`127.0.0.1`/`localhost`/default) with `dns_rebinding_protected == false`.
     - `TRANSPORT-WILDCARD-CORS` (`medium`, CWE-942): HTTP/SSE transport with `wildcard_cors == true`.
  5. [x] **[V3S1-RISK-05 Test]** Write `transports_test.go` (Python & TS/JS) and `transport_test.go` verifying positive triggers and negative controls (`stdio`-only servers emit zero transport findings; authenticated `0.0.0.0` server emits zero `TRANSPORT-UNAUTH-EXPOSED`; `enableDnsRebindingProtection: true` / `TrustedHostMiddleware` emits zero `TRANSPORT-DNS-REBINDING`; explicit origin allowlist emits zero `TRANSPORT-WILDCARD-CORS`).
- **CLI Verification:**
  ```bash
  CGO_ENABLED=1 go test -race -count=1 ./internal/extract/... ./internal/rules/... && golangci-lint run ./...
  ```

---

### Phase 3: Opengrep `--interfile` Engine & Embedded v3 Taint Rules

---

#### Slice 6: Opengrep `--interfile` Runner, Multi-File Preflight & Extended Taint Parser

- **Depends on:** Slice 1
- **Parallelizable with:** Slice 2, Slice 3, Slice 4, Slice 5
- **Target files (11 total — 7 Modify, 4 Create):**
  - `[MODIFY]` `internal/opengrep/embed.go`
  - `[MODIFY]` `internal/opengrep/runner.go`
  - `[MODIFY]` `internal/opengrep/parser.go`
  - `[MODIFY]` `internal/opengrep/runner_test.go`
  - `[MODIFY]` `internal/opengrep/parser_limits_test.go`
  - `[MODIFY]` `internal/opengrep/rules_integration_test.go`
  - `[CREATE]` `internal/opengrep/selftest_interfile_entry.py`
  - `[CREATE]` `internal/opengrep/selftest_interfile_helper.py`
  - `[CREATE]` `internal/opengrep/selftest_interfile_entry.ts`
  - `[CREATE]` `internal/opengrep/selftest_interfile_helper.ts`
  - `[MODIFY]` `cmd/telltale/main.go`
- **Tasks:**
  1. [x] Add `Interfile bool` field to `opengrep.SinkAnalyzer`: when `true`, pass `--enable-interfile` in the explicit `exec.CommandContext` argv slice (never shell) and run an additional embedded two-file preflight self-test (`selftest_interfile_entry.{py,ts}` → `selftest_interfile_helper.{py,ts}`) verifying cross-file `fs-read` taint detection with zero errors/skips. Any unsupported flag or preflight mismatch returns `*FatalError` (exit `2`).
  2. [x] Update `internal/opengrep/parser.go`:
     - Extend `knownRuleIDs` with the 6 Stage 1 tainted sink IDs: `cmd-exec`, `cmd-eval`, `fs-write-taint`, `fs-delete-taint`, `ssrf-url`, `sql-query`, and add `SinkMatch.IsTaintRule() bool`.
     - Decode focused input metavariable propagation spans for both `$PATH` and `$INPUT` (keeping `$PATH` for backward compatibility and standardizing new rules on `$INPUT` or `$PATH`).
     - Update `collectTrace` so cross-file `source`/`through` trace locations within `repoRel` (strictly inside the snapshot) are retained instead of dropped by `rel == wantRel`, while still enforcing `maxTraceDepth = 32` and `maxTraceSpans = 64`.
     - Add `SurfaceID string` and `CallChain []string` fields to `SinkMatch` for downstream attribution.
  3. [x] Wire `cfg.Interfile` into `cmd/telltale/main.go` (`SinkAnalyzer{Interfile: cfg.Interfile}` and `scan.Tool.InterfileEnabled = cfg.Interfile`).
  4. [x] **[V3S1-RISK-06 Test]** Expand `runner_test.go`, `parser_limits_test.go`, and `rules_integration_test.go` covering:
     - `--interfile` preflight success on real Opengrep 2.x (and exit `2` on fake binary rejecting `--enable-interfile` or failing cross-file match).
     - Cross-file `TaintTrace` decoding strictly rejecting paths outside the snapshot manifest.
     - Check-ID normalization for all 12 canonical rule IDs and fatal rejection of unknown IDs.
- **CLI Verification:**
  ```bash
  go test -race -count=1 ./internal/opengrep/... && bash scripts/check-acceptance.sh ./internal/opengrep TestOpengrepIntegration && golangci-lint run ./...
  ```

---

#### Slice 7: Python Embedded Taint Rules (`cmd-exec`, `cmd-eval`, `fs-write-taint`, `fs-delete-taint`, `ssrf-url`, `sql-query`)

- **Depends on:** Slice 6
- **Parallelizable with:** Slice 8, Slice 9
- **Target files (10 total — 0 Modify, 10 Create):**
  - `[CREATE]` `internal/opengrep/rules/python/cmd_taint.yaml`
  - `[CREATE]` `internal/opengrep/rules/python/cmd_taint.py`
  - `[CREATE]` `internal/opengrep/rules/python/fs_write_taint.yaml`
  - `[CREATE]` `internal/opengrep/rules/python/fs_write_taint.py`
  - `[CREATE]` `internal/opengrep/rules/python/fs_delete_taint.yaml`
  - `[CREATE]` `internal/opengrep/rules/python/fs_delete_taint.py`
  - `[CREATE]` `internal/opengrep/rules/python/ssrf_taint.yaml`
  - `[CREATE]` `internal/opengrep/rules/python/ssrf_taint.py`
  - `[CREATE]` `internal/opengrep/rules/python/sql_taint.yaml`
  - `[CREATE]` `internal/opengrep/rules/python/sql_taint.py`
- **Tasks:**
  1. [x] Author `cmd_taint.yaml` (`cmd-exec` & `cmd-eval`) with module-level/handler parameter sources:
     - `cmd-exec`: `subprocess.*(..., shell=True)`, `os.system`, `os.popen`, `asyncio.create_subprocess_shell`, and explicit shell argv `["sh"|"bash"|"/bin/sh", "-c", $INPUT]`. Exclude safe argv-array `subprocess.run(["git", arg])` without `shell=True`. Sanitizers: `shlex.quote`, strict allowlist membership guard, `int`/`uuid.UUID` coercion.
     - `cmd-eval`: `eval($INPUT, ...)`, `exec($INPUT, ...)`, `compile($INPUT, ...)`.
  2. [x] Author `fs_write_taint.yaml` (`fs-write-taint`) and `fs_delete_taint.yaml` (`fs-delete-taint`):
     - Write sinks: `open($PATH, mode="w"|"a"|"x"|...)`, `io.open`, `aiofiles.open`, `Path.write_text`/`write_bytes`/`open("w")`, `shutil.copy*`/`move`, `tarfile`/`zipfile` extractall/extract.
     - Delete sinks: `os.remove`, `os.unlink`, `os.rmdir`, `os.removedirs`, `Path.unlink`, `Path.rmdir`, `shutil.rmtree`.
     - Sanitizers: proven component-aware `Path.resolve()` + `is_relative_to(root)` / `os.path.commonpath([resolved, root]) == root` (never bare `startswith`).
  3. [x] Author `ssrf_taint.yaml` (`ssrf-url`):
     - Sinks: `requests.*`, `httpx.*`, `urllib.request.urlopen`/`urlretrieve`, `aiohttp.ClientSession.*` where tainted input controls the full URL or scheme/host (e.g., `requests.get(url)` or `f"https://{host}/..."`), excluding hardcoded scheme+host prefixes where taint enters only a path/query segment.
     - Sanitizers: explicit hostname allowlist check or DNS-resolved private/loopback/link-local IP guard (`ipaddress.ip_address(...).is_global` / `is_private`).
  4. [x] Author `sql_taint.yaml` (`sql-query`):
     - Sinks: `.execute`, `.executemany`, `.executescript` receiving tainted f-string, `%`, `.format()`, or `+` concatenated query strings; exclude parameterized queries (`cursor.execute("SELECT ... ?", (param,))`) and static string literals.
  5. [x] **[V3S1-RISK-07 Test]** Author comprehensive `# ruleid:` / `# ok:` annotated Python test files for every rule (including class methods and helper functions for Go call-chain joining) and verify with `opengrep validate` and `opengrep test`.
- **CLI Verification:**
  ```bash
  opengrep validate ./internal/opengrep/rules && opengrep test ./internal/opengrep/rules && go test -race -count=1 ./internal/opengrep/...
  ```

---

#### Slice 8: TypeScript & JavaScript Embedded Taint Rules (`cmd-exec`, `cmd-eval`, `fs-write-taint`, `fs-delete-taint`, `ssrf-url`, `sql-query`)

- **Depends on:** Slice 6
- **Parallelizable with:** Slice 7, Slice 9
- **Target files (11 total — 0 Modify, 11 Create):**
  - `[CREATE]` `internal/opengrep/rules/typescript/cmd_taint.yaml`
  - `[CREATE]` `internal/opengrep/rules/typescript/cmd_taint.ts`
  - `[CREATE]` `internal/opengrep/rules/typescript/fs_write_taint.yaml`
  - `[CREATE]` `internal/opengrep/rules/typescript/fs_write_taint.ts`
  - `[CREATE]` `internal/opengrep/rules/typescript/fs_delete_taint.yaml`
  - `[CREATE]` `internal/opengrep/rules/typescript/fs_delete_taint.ts`
  - `[CREATE]` `internal/opengrep/rules/typescript/ssrf_taint.yaml`
  - `[CREATE]` `internal/opengrep/rules/typescript/ssrf_taint.ts`
  - `[CREATE]` `internal/opengrep/rules/typescript/sql_taint.yaml`
  - `[CREATE]` `internal/opengrep/rules/typescript/sql_taint.ts`
  - `[CREATE]` `internal/opengrep/rules/typescript/v3_taint.js`
- **Tasks:**
  1. [x] Author `cmd_taint.yaml` (`cmd-exec` & `cmd-eval`) targeting `[typescript, javascript]`:
     - `cmd-exec`: `child_process` (`exec`, `execSync`, `spawn`/`spawnSync`/`execFile` with `{ shell: true }`), `execaCommand` / `execa(..., { shell: true })`, `shelljs.exec`, and explicit `["sh"|"bash", "-c", $INPUT]`. Exclude safe `execFile`/`spawn` argv-array calls without shell.
     - `cmd-eval`: `eval($INPUT)`, `new Function(..., $INPUT)`, `Function(..., $INPUT)`, `vm.runIn*($INPUT)` / `new vm.Script($INPUT)`.
  2. [x] Author `fs_write_taint.yaml` (`fs-write-taint`) and `fs_delete_taint.yaml` (`fs-delete-taint`) covering ESM/CJS `fs`, `node:fs`, `fs/promises`, `node:fs/promises`, and `fs-extra`:
     - Write sinks: `writeFile*`, `appendFile*`, `createWriteStream`, `copyFile*`, `rename*`, `outputFile*`, `writeJson*`.
     - Delete sinks: `unlink*`, `rm*`, `rmdir*`, `remove*`, `emptyDir*`.
     - Sanitizers: proven component-aware `path.resolve` + `path.relative` non-escaping guard or `resolved === root || resolved.startsWith(root + path.sep)` (never bare `startsWith(root)`).
  3. [x] Author `ssrf_taint.yaml` (`ssrf-url`) covering `fetch`, `axios`, `got`, `undici`, `http`/`https.request`/`get` when tainted input controls the full URL or host (excluding hardcoded scheme+host base URLs); sanitizers: hostname allowlist or `net.BlockList` / private-IP guard after DNS lookup.
  4. [x] Author `sql_taint.yaml` (`sql-query`) covering `.query`, `.execute`, `.raw`, `.exec`, `sql.unsafe` receiving template-literal `${...}` or `+` concatenated SQL strings; exclude parameterized queries (`pool.query("SELECT ... $1", [id])`) and tagged safe query builders.
  5. [x] **[V3S1-RISK-07 Test]** Author comprehensive `// ruleid:` / `// ok:` annotated `.ts` and `.js` test files covering ESM, CJS, destructured params, and helper functions; verify with `opengrep validate` and `opengrep test`.
- **CLI Verification:**
  ```bash
  opengrep validate ./internal/opengrep/rules && opengrep test ./internal/opengrep/rules && go test -race -count=1 ./internal/opengrep/...
  ```

---

### Phase 4: Go-Side Call-Chain Propagation & Full 18-Rule Static Evaluator

---

#### Slice 9: Go-Side Bounded Call-Chain Propagation (Depth ≤ 4) & Interfile Deduplication

- **Depends on:** Slice 3, Slice 4, Slice 6
- **Parallelizable with:** Slice 7, Slice 8
- **Target files (14 total — 10 Modify, 4 Create):**
  - `[CREATE]` `internal/extract/facts/callchain.go`
  - `[CREATE]` `internal/extract/facts/callchain_test.go`
  - `[MODIFY]` `internal/extract/python/helpers.go`
  - `[MODIFY]` `internal/extract/python/sinks.go`
  - `[MODIFY]` `internal/extract/python/extractor.go`
  - `[MODIFY]` `internal/extract/python/{imports,patterns,resources}.go`
  - `[CREATE]` `internal/extract/python/callchain_test.go`
  - `[MODIFY]` `internal/extract/typescript/sinks.go`
  - `[MODIFY]` `internal/extract/typescript/imports.go`
  - `[MODIFY]` `internal/extract/typescript/extractor.go`
  - `[MODIFY]` `internal/extract/typescript/resources.go`
  - `[CREATE]` `internal/extract/typescript/callchain_test.go`
- **Tasks:**
  1. [x] Create `internal/extract/facts/callchain.go` defining the shared language-agnostic bounded call-graph summary & DFS propagation engine:
     - `FunctionSummary`: module path, function name/ID, parameter names/positions, direct single-file sink/taint matches keyed by parameter name, and outgoing call edges `(targetRef, argParamBindings)`.
     - Propagates tainted entry parameters from each resolved MCP tool and resource handler across local and imported helper calls up to **max depth 4**, with an active cycle set and max **64 visited edges per surface**.
     - Builds deterministic `CallChain []string` evidence (`entry(p) -> path:helper(q) -> sink`) and propagates contract sinks (`fs-write`, `fs-delete`, `fs-overwrite`, `exec`, `network`) from bounded helpers back to annotated tools.
     - Deduplicates identical `(SurfaceID, RuleID, Span, TaintedParameter)` matches when `--interfile` also produces the same cross-file hit.
  2. [x] Wire Python function/call summaries in `internal/extract/python/{helpers,sinks,extractor}.go`: track positional, keyword, and simple local-variable parameter forwarding into local and intra-repo imported helpers (including `self.method(...)`); preserve depth > 4 or dynamic calls in `CrossFileHelperCalls`.
  3. [x] Wire TS/JS function/call summaries in `internal/extract/typescript/{sinks,imports,extractor}.go`: track positional, destructured object (`helper({ path })`), member access (`helper(args.path)`), `tsconfig.json`-aliased imports, and `this.method(...)` forwarding into local and imported helpers; preserve depth > 4 or dynamic calls in `CrossFileHelperCalls`.
  4. [x] **[V3S1-RISK-06 & V3S1-RISK-08 Test]** Write `callchain_test.go` (shared, Python, and TS/JS) proving:
     - 1-, 2-, 3-, and 4-hop local & cross-file parameter propagation (`server.ts` → `core.ts` → `exec.ts`, `server.py` → `hn.py` → `fs.py`) attributes taint to the MCP tool/resource with exact `CallChain` evidence.
     - Depth 5 stops cleanly and records `analysis_limits.cross_file_helper_calls` without failing `coverage_complete`.
     - Recursive helper cycles (`a -> b -> a`) terminate immediately; non-MCP helper chains emit zero matches; overlapping `--interfile` matches deduplicate cleanly.
- **CLI Verification:**
  ```bash
  CGO_ENABLED=1 go test -race -count=1 ./internal/extract/... && golangci-lint run ./...
  ```

---

#### Slice 10: 18-Rule Static Evaluator (`CMD-*`, `FS-WRITE`/`DELETE`, `SSRF-*`, `SQL-*`, Resources)

- **Depends on:** Slice 5, Slice 7, Slice 8, Slice 9
- **Parallelizable with:** None (wires all static extractors and Opengrep taint rules into the unified rule engine)
- **Target files (11 total — 4 Modify, 7 Create):**
  - `[MODIFY]` `internal/rules/engine.go`
  - `[MODIFY]` `internal/rules/fs.go`
  - `[CREATE]` `internal/rules/cmd.go`
  - `[CREATE]` `internal/rules/ssrf.go`
  - `[CREATE]` `internal/rules/sql.go`
  - `[CREATE]` `internal/rules/v3_rules_test.go`
  - `[MODIFY]` `internal/rules/engine_test.go`
  - `[MODIFY]` `internal/verify/orchestrator.go`
  - `[MODIFY]` `internal/verify/orchestrator_test.go`
  - `[MODIFY]` `cmd/telltale/main.go`
  - `[MODIFY]` `cmd/telltale/main_test.go`
- **Tasks:**
  1. [x] Register all 6 remaining Stage 1 finding IDs in `internal/rules/engine.go` catalog with exact severities and CWEs from [SPEC §3](../SPEC.md#frozen-finding-ids-for-schema-1x): `FS-PATH-TRAVERSAL-WRITE` (`high`, CWE-22), `FS-PATH-TRAVERSAL-DELETE` (`high`, CWE-22), `CMD-INJECTION` (`high`, CWE-78), `CMD-CODE-EVAL` (`high`, CWE-94), `SSRF-UNRESTRICTED-URL` (`high`, CWE-918), `SQL-INJECTION` (`high`, CWE-89).
  2. [x] Implement `cmd.go`, `ssrf.go`, `sql.go`, and extend `fs.go` + `engine.go`:
     - Evaluate matches attributed to **both** `Tools` (`inventory`) and `Resources` (`resources`), setting `SurfaceID` (and `ToolID` for tools), populating `InferredSinks` on both tools and resources, and attaching inferred `call_chain` evidence whenever a finding crosses helper calls. Go propagation uses `SourceCallChain`. Engine-only attribution uses `SourceOpengrep` and the repository-relative positions from its trace.
     - Keep `TaintSinkFingerprint` bit-identical to `FSFingerprint` for existing `FS-PATH-TRAVERSAL` findings.
  3. [x] Update `internal/verify/orchestrator.go`: mark static-only v3 rules (`SSRF-UNRESTRICTED-URL`, `SQL-INJECTION`, `TRANSPORT-*`) and Stage 2-deferred verifiers (`CMD-*`, `FS-PATH-TRAVERSAL-WRITE`, `FS-PATH-TRAVERSAL-DELETE`, resource findings) as `NotApplicable` during Stage 1 `--verify` runs so existing `--verify --strict` pipelines never regress before Stage 2 verifiers are added.
  4. [x] Wire `result.Resources`, `result.Transports`, and `eval.Resources` into `cmd/telltale/main.go`.
  5. [x] **[V3S1-RISK-04, V3S1-RISK-07 & V3S1-RISK-08 Test]** Write `v3_rules_test.go` and expand `engine_test.go` / `orchestrator_test.go` verifying all 18 rule IDs, severities, CWE mappings, call-chain evidence formatting, resource vs tool attribution, fingerprint stability across intermediate helper edits, and `--verify --strict` handling of `not_applicable` v3 rules.
- **CLI Verification:**
  ```bash
  CGO_ENABLED=1 go test -race -count=1 ./internal/rules/... ./internal/verify/... ./cmd/telltale/... && golangci-lint run ./...
  ```

---

### Phase 5: Batch Hunting CLI (`cmd/telltale-sweep`), Static Fixtures & Stage 1 Checkpoint Gate

---

#### Slice 11: Shared Static Pipeline (`internal/audit`) & Offline Batch CLI (`cmd/telltale-sweep`)

- **Depends on:** Slice 10
- **Parallelizable with:** Slice 12 (fixture authoring can start once Slice 10 lands)
- **Target files (9 total — 2 Modify, 7 Create):**
  - `[CREATE]` `internal/audit/static.go`
  - `[CREATE]` `internal/audit/static_test.go`
  - `[MODIFY]` `cmd/telltale/main.go`
  - `[CREATE]` `cmd/telltale-sweep/main.go`
  - `[CREATE]` `cmd/telltale-sweep/config.go`
  - `[CREATE]` `cmd/telltale-sweep/runner.go`
  - `[CREATE]` `cmd/telltale-sweep/report.go`
  - `[CREATE]` `cmd/telltale-sweep/sweep_test.go`
  - `[MODIFY]` `AGENTS.md` (add `cmd/telltale-sweep` build command if helpful)
- **Tasks:**
  1. [x] Extract `internal/audit/static.go` encapsulating the static pipeline (`ingest.CreateSnapshotWithOptions` → `opengrep.Analyze` → `extract.ExtractWithMatches` → `rules.Evaluate` → `model.ScanReport` + `ApplyPolicy`) with a single upfront `Preflight(ctx)` hook, and refactor `cmd/telltale/main.go` to call it with zero behavioral change.
  2. [x] Implement `cmd/telltale-sweep`:
     - [x] CLI flags per [contracts-and-reporting.md](../architecture/contracts-and-reporting.md#22-batch-hunting-cli-cmdtelltale-sweep-stage-1): `<targets-dir-or-manifest>`, `--workers` (`[1, 32]`, default `min(NumCPU, 4)`), `--per-repo-timeout` (default `2m`), `--lang`, `--include-build`, `--interfile`, `--fail-on`, `--no-color`, `--json <path>`, `--out-dir <dir>`.
     - [x] Strictly offline: reads local subdirectories or newline/JSON manifests of local repo paths (rejecting symlinks/non-dirs safely), never invokes `git` or networking, never executes target code.
     - [x] Runs Opengrep preflight **once** before fanning out bounded worker goroutines with isolated per-repo snapshots and `context.WithTimeout`. A failing or timed-out target repo records an error entry without aborting other repos.
     - [x] Rank repositories deterministically by finding counts at each severity, with coverage health and stable repository order as tie-breakers.
     - [x] Include high-risk unannotated `inferred_sinks` (`exec`, `fs_write`, `fs_delete`, `network`) on zero-finding repos as the secondary ranking criterion before coverage health.
     - [x] Writes aggregated `--json` and optional per-repo `--out-dir` JSON files atomically (using sanitized unique filenames and staging/rename).
  3. [x] **[V3S1-RISK-09 Test]** Write `internal/audit/static_test.go` and `cmd/telltale-sweep/sweep_test.go` testing parallel race safety (`-race`), deterministic ranked output across worker counts (`--workers 1` vs `--workers 4`), per-repo error/timeout isolation, unannotated `inferred_sinks` recon ranking on zero-finding repos, manifest vs directory inputs, and atomic `--json`/`--out-dir` writes.
     - [x] Cover shared pipeline policy and cleanup, preflight reuse, worker overlap and deterministic output, isolated failures and timeouts, both manifest formats, input boundaries, and atomic publication rollback.
     - [x] Cover unannotated-sink reconnaissance ranking on zero-finding repositories.
- **CLI Verification:**
  ```bash
  CGO_ENABLED=1 go build -o bin/telltale ./cmd/telltale && CGO_ENABLED=1 go build -o bin/telltale-sweep ./cmd/telltale-sweep && go test -race -count=1 ./internal/audit/... ./cmd/telltale/... ./cmd/telltale-sweep/... && golangci-lint run ./...
  ```

---

#### Slice 12: Comprehensive v3 Static Fixture Suite, Corpus Uplift Re-Baseline & Stage 1 Hunting Checkpoint Gate

- **Depends on:** Slice 10, Slice 11
- **Parallelizable with:** None (final Stage 1 hunting checkpoint gate)
- **Target files (24+ total — 6 Modify, 18+ Create):**
  - `[CREATE]` `testdata/fixtures/cmd_source_vuln/{server.py,src/index.ts}` & `testdata/fixtures/cmd_source_benign/{server.py,src/index.ts}`
  - `[CREATE]` `testdata/fixtures/fs_mutation_source_vuln/{server.py,src/index.ts}` & `testdata/fixtures/fs_mutation_source_benign/{server.py,src/index.ts}`
  - `[CREATE]` `testdata/fixtures/ssrf_source_vuln/{server.py,src/index.ts}` & `testdata/fixtures/ssrf_source_benign/{server.py,src/index.ts}`
  - `[CREATE]` `testdata/fixtures/sql_source_vuln/{server.py,src/index.ts}` & `testdata/fixtures/sql_source_benign/{server.py,src/index.ts}`
  - `[CREATE]` `testdata/fixtures/resources_source_vuln/{server.py,src/index.ts}` & `testdata/fixtures/resources_source_benign/{server.py,src/index.ts}`
  - `[CREATE]` `testdata/fixtures/transport_auth_vuln/{server.py,src/index.ts}` & `testdata/fixtures/transport_auth_benign/{server.py,src/index.ts}`
  - `[CREATE]` `testdata/fixtures/callchain_alias/{server.py,helper.py,tsconfig.json,src/index.ts,src/core/exec.ts}`
  - `[MODIFY]` `testdata/fixtures/README.md`
  - `[MODIFY]` `cmd/telltale/static_e2e_test.go`
  - `[MODIFY]` `cmd/telltale/corpus_test.go`
  - `[MODIFY]` `testdata/corpus/expectations.json`
  - `[MODIFY]` `testdata/corpus/MANIFEST.md`
  - `[MODIFY]` `internal/report/schema_acceptance_test.go`
  - `[MODIFY]` `docs/architecture/test-matrix.md`
- **Tasks:**
  1. [x] Author positive (vulnerable, modeled on real MCP CVE patterns) and negative (benign control) Python + TS/JS fixtures for every Stage 1 family (`CMD-*`, `FS-WRITE`/`DELETE`, `SSRF-*`, `SQL-*`, `resources/read`, `TRANSPORT-*`, and multi-file call-chain + `tsconfig.json` `@/` alias). Document them in `testdata/fixtures/README.md`.
  2. [x] **[V3S1-RISK-01, V3S1-RISK-06 & V3S1-RISK-07 Test]** Extend `TestStaticE2E` and `TestSARIFSchema` (`staticacceptance`) to run the built `bin/telltale` and `bin/telltale-sweep` binaries across all v3 fixtures and verify:
     - Exact expected findings on every vulnerable fixture; zero findings and exit `0` on every benign control.
     - Multi-file call-chain evidence (`call-chain`) and `@/` alias resolution in both default and `--interfile` modes without duplicate findings.
     - Byte-identical Canonical JSON `1.2` across two checkout paths, offline SARIF `2.1.0` validation, and `bin/telltale-sweep` ranked triage output.
  3. [x] **[V3S1-RISK-10 Test]** Re-run `TestHeldOutCorpus` across all 10 pinned real-world repos in `testdata/corpus/`, inspect every newly discovered tool and any newly surfaced finding against the pinned upstream source, update `testdata/corpus/expectations.json` and `testdata/corpus/MANIFEST.md` recording the Stage 1 extraction uplift (especially `mcp-fetch`, `mcp-osascript`, `airtable-mcp-server`, `screenshotone-mcp`, `mcp-server-qdrant`), and confirm **zero `proven` false positives**.
  4. [x] Update [docs/architecture/test-matrix.md](../architecture/test-matrix.md) replacing all Stage 1 `*Planned*` markers with implemented test names and record the Stage 1 Hunting Checkpoint gate results below.
  5. [ ] Run the complete Stage 1 Checkpoint Verification Gate with zero warnings or failures.
     - [x] Execute every gate command successfully (exit `0`), including all four acceptance wrappers; no test failures or lint issues.
     - [ ] Literal zero-warning condition: Opengrep 2.0.0 emits `interfile mode not enabled: 14 interfile rules run per file only` for the prescribed default `opengrep test` command. The additional `opengrep test --enable-interfile ./internal/opengrep/rules` passes 24/24 without warnings. Default-mode testing remains intact and the advisory has not been suppressed.
- **CLI Verification (Full Stage 1 Hunting Checkpoint Gate):**
  ```bash
  CGO_ENABLED=1 go build -o bin/telltale ./cmd/telltale \
    && CGO_ENABLED=1 go build -o bin/telltale-sweep ./cmd/telltale-sweep \
    && go test -race -count=1 ./... \
    && golangci-lint fmt ./... && golangci-lint run ./... \
    && opengrep validate ./internal/opengrep/rules && opengrep test ./internal/opengrep/rules \
    && bash scripts/check-acceptance.sh ./internal/opengrep TestOpengrepIntegration \
    && bash scripts/check-acceptance.sh ./internal/report TestSARIFSchema \
    && bash scripts/check-acceptance.sh ./cmd/telltale TestStaticE2E \
    && bash scripts/check-acceptance.sh ./cmd/telltale TestHeldOutCorpus
  ```


### Slice 12 verification record — 2026-12-05

The complete command chain above exited `0` with Opengrep 2.0.0. Writable Go/module/lint caches were selected under `/home/tymur/.cache/codex-dev` because the default caches are read-only in this workspace sandbox; no repository configuration or dependencies changed.

| Exact command | Observed result |
| --- | --- |
| `CGO_ENABLED=1 go build -o bin/telltale ./cmd/telltale` | Exit 0 |
| `CGO_ENABLED=1 go build -o bin/telltale-sweep ./cmd/telltale-sweep` | Exit 0 |
| `go test -race -count=1 ./...` | Exit 0; all tested packages pass |
| `golangci-lint fmt ./... && golangci-lint run ./...` | Exit 0; 0 issues |
| `opengrep validate ./internal/opengrep/rules` | Exit 0; 24 valid rules, 0 fatal/skippable errors |
| `opengrep test ./internal/opengrep/rules` | Exit 0; 24/24 pass; default-mode advisory described above |
| `bash scripts/check-acceptance.sh ./internal/opengrep TestOpengrepIntegration` | Exit 0; named test and all subtests pass |
| `bash scripts/check-acceptance.sh ./internal/report TestSARIFSchema` | Exit 0; all 13 v3 fixture reports validate offline, plus existing schema and invalid-level checks |
| `bash scripts/check-acceptance.sh ./cmd/telltale TestStaticE2E` | Exit 0; existing and v3 suites pass, including both helper modes and sweep worker counts |
| `bash scripts/check-acceptance.sh ./cmd/telltale TestHeldOutCorpus` | Exit 0; all 10 pinned repositories pass; 121 files, 53 tools, one reviewed suspected finding, zero proven false positives |
| `opengrep test --enable-interfile ./internal/opengrep/rules` | Exit 0; 24/24 pass without warnings |
| `golangci-lint run --build-tags staticacceptance ./cmd/telltale/... ./internal/report/...` | Exit 0; 0 issues in tagged acceptance code |

The user explicitly authorized narrow detector corrections discovered by Slice 12 validation. Those changes cover fixed-authority Python f-strings, literal single-host SSRF guards (including shadow/rebind controls), brace-free TypeScript deletes, and confined resource `contents` reads. Existing assertions were retained; corpus expectations were updated only after source review. New acceptance helpers live in `cmd/telltale/v3_static_e2e_test.go` and are invoked by `TestStaticE2E`.

Remaining corpus limitations are recorded in [MANIFEST.md](../../testdata/corpus/MANIFEST.md#v3-stage-1--slice-12-re-baseline): imported Airtable schemas, Qdrant runtime-generated wrappers, dynamic low-level dispatch/listings, and opaque schema conversion. These remain explicit coverage gaps under the existing static bounds. Task 5 remains unchecked solely for its literal zero-warning requirement; implementation and correctness verification are complete.

---

## Stage 1 Checkpoint Hand-Off to Stage 2

Once Slice 12 passes:
1. `telltale` and `telltale-sweep` are ready to sweep real-world pinned OSS MCP repositories for advisory hunting immediately.
2. Findings, coverage gaps, startup env-var patterns, and real `CMD-*` / `FS-WRITE` / `resources/read` candidates discovered during initial sweeps will directly inform `docs/PLAN_V3_STAGE2.md` (implementing `--target-env`, Podman dynamic verifiers, and the expanded Stage 2 held-out corpus).
