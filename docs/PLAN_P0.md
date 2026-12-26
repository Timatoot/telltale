# `telltale` v8 P0 Plan — Core `2026-07-28` Invariants, Auth/CIMD, Cache Hygiene & `pkg/schemalint`

> **Prerequisite:** All 5 slices of [PLAN_FOUNDATION.md](PLAN_FOUNDATION.md) MUST be implemented and passing the Foundation Release Gate before starting this plan.
> **Target implementers:** Autonomous implementation agents (e.g., DeepSeek Flash). Follow the Agent Execution Protocol in [PLAN_FOUNDATION.md](PLAN_FOUNDATION.md). Every live probe test MUST run 100% offline via `httptest.NewServer` / `httptest.NewTLSServer`.

---

## Goal Description

Implement telltale's highest-ROI **P0** checks covering mandatory `2026-07-28` MCP stateless HTTP invariants and the highest-impact 2026 CVE classes:

1. **DNS Rebinding, Stateless Hygiene & Dual-Era Drift (`HTTP-01`–`HTTP-03`, `HTTP-07`):** Live raw-HTTP Origin/Host spoofing probes (catching naive `Origin == Host` traps and `allowed_hosts` leaks), pure `2026-07-28` `GET`/`DELETE` `405` + `Mcp-Session-Id` stateless checks, legacy `/sse` and `/messages/` parity probes, plus static `telltale audit` extensions to `TRANSPORT-DNS-REBINDING` for explicit `enable_dns_rebinding_protection=False` and `allowed_hosts=["*"]` / `--allowed-hosts *`.
2. **Header-Body Smuggling & `x-mcp-header` Hygiene (`HTTP-04`, `HTTP-05`, SEP-2243):** Live case-sensitive header/body mismatch and malformed/uppercase Base64 sentinel probes asserting HTTP `400` + JSON-RPC `-32020` (flagging stale `-32001`), plus static/wire `x-mcp-header` RFC 9110 `tchar`, case-insensitive uniqueness, scalar-only type (`string`/`boolean`/`integer`, rejecting `number`/`$ref`/`oneOf`/`anyOf`/`allOf`), and PII/secret name linting.
3. **Multi-Tenant Cache Leakage (`HTTP-06`, SEP-2549):** Validate `ttlMs >= 0` and `cacheScope` across all cacheable methods (and absence on `tools/call`), walk `nextCursor` pagination for `cacheScope` drift, compare canonicalized SHA-256 hashes between `--token-a` and `--token-b` (flagging divergent payloads under `"public"` or omitted default scope!), and cross-check HTTP `Cache-Control` / `Vary: Authorization`.
4. **OAuth 2.1, CIMD & Deprecated DCR (`AUTH-01`–`AUTH-05`, RFC 9728 / 9207 / 8707, SEP-991 / 2207 / 2468):** Audit `401` + `WWW-Authenticate` `resource_metadata`, canonical `resource` URI match, banned `offline_access` on resource servers, AS metadata (`issuer`, `S256` PKCE, HTTPS-only endpoints rejecting `javascript:`/`file:`, `authorization_response_iss_parameter_supported: true`), synthetic invalid/expired/wrong-`aud`/query-param Bearer probes, CIMD compliance & SSRF guardrails (CVE-2026-19516), and deprecated DCR `registration_endpoint` detection.
5. **JSON Schema 2020-12 Static Hygiene (`SCH-01`–`SCH-03`, SEP-2106, `pkg/schemalint`):** Public pure-Go package enforcing local-only `$ref`/`$dynamicRef`, 3-color DFS cycle detection, size/depth/composition/subschema DoS caps, `regexp/syntax` AST ReDoS detection (backreferences, lookarounds, star height ≥ 2, overlapping alternations), RFC 6570 `uriTemplate` adjacent unconstrained expressions (CVE-2026-0621), parameterless tool `"additionalProperties": false`, SEP-986 names, and invisible/BiDi/Tag Unicode — wired into both `telltale probe` and `telltale audit`.

---

## P0 Finding Catalog (Additive Schema `1.3`)

Every new finding below has one fixed severity and exact metadata registered in `internal/probe/catalog.go` (and `internal/rules/engine.go` for static rules):

| Finding ID | Check | Severity | Family | CWE | OWASP | Spec / RFC | Normative | Surface |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `HTTP-DNS-REBINDING-ORIGIN` | `HTTP-01` | `high` | `http_conformance` | `CWE-350`, `CWE-346` | `MCP07` | `SEP-3609` | `MUST` | Live probe |
| `HTTP-DNS-REBINDING-HOST` | `HTTP-01` | `high` | `http_conformance` | `CWE-350`, `CWE-346` | `MCP07` | `SEP-3609` | `MUST` | Live probe |
| `HTTP-ALLOWED-HOSTS-LEAK` | `HTTP-01` | `low` | `http_conformance` | `CWE-200` | `MCP07` | `SEP-3609` | `SHOULD` | Live probe |
| `HTTP-ORIGIN-REQUIRED-FOR-NONBROWSER` | `HTTP-01` | `low` | `http_conformance` | `CWE-757` | `MCP07` | `2026-07-28` | `MUST` | Live probe |
| `HTTP-STATELESS-METHOD-DRIFT` | `HTTP-02` | `medium` | `http_conformance` | `CWE-650` | `MCP07` | `2026-07-28` | `MUST` | Live probe |
| `HTTP-STATELESS-SESSION-HONORED` | `HTTP-03` | `medium` | `http_conformance` | `CWE-384` | `MCP07` | `2026-07-28` | `MUST` | Live probe |
| `HTTP-LEGACY-ENDPOINT-DRIFT` | `HTTP-07` | `high` | `http_conformance` | `CWE-306`, `CWE-346` | `MCP07` | `SEP-2596` | `MUST` | Live probe |
| `HTTP-HEADER-BODY-SMUGGLING` | `HTTP-04` | `high` | `http_conformance` | `CWE-444`, `CWE-290` | `MCP07` | `SEP-2243` | `MUST` | Live probe |
| `HTTP-STALE-DRAFT-ERROR-CODE` | `HTTP-04` | `low` | `http_conformance` | `CWE-755` | `MCP07` | `2026-07-28` | `MUST` | Live probe |
| `SCHEMA-XMCP-HEADER-INVALID` | `HTTP-05` | `medium` | `schema_hygiene` | `CWE-113`, `CWE-20` | `MCP05` | `SEP-2243`, `RFC-9110` | `MUST` | Static + Live |
| `SCHEMA-XMCP-HEADER-SENSITIVE` | `HTTP-05` | `high` | `schema_hygiene` | `CWE-532`, `CWE-200` | `MCP01` | `SEP-2243` | `SHOULD` | Static + Live |
| `HTTP-CACHE-CONTRACT-INVALID` | `HTTP-06` | `medium` | `http_conformance` | `CWE-524` | `MCP07` | `SEP-2549` | `MUST` | Live probe |
| `HTTP-CACHE-SCOPE-DRIFT` | `HTTP-06` | `high` | `http_conformance` | `CWE-524`, `CWE-200` | `MCP01`, `MCP07` | `SEP-2549` | `MUST` | Live probe |
| `HTTP-CACHE-TENANT-LEAK` | `HTTP-06` | `critical` | `http_conformance` | `CWE-524`, `CWE-200` | `MCP01`, `MCP07` | `SEP-2549` | `MUST` | Live probe (`--token-a/b`) |
| `HTTP-CACHE-HEADER-MISMATCH` | `HTTP-06` | `medium` | `http_conformance` | `CWE-524` | `MCP07` | `SEP-2549`, `RFC-9111` | `SHOULD` | Live probe |
| `AUTH-PRM-INVALID` | `AUTH-01` | `high` | `auth_security` | `CWE-306`, `CWE-345` | `MCP07` | `RFC-9728`, `SEP-2207` | `MUST` | Live probe |
| `AUTH-AS-METADATA-INSECURE` | `AUTH-02` | `high` | `auth_security` | `CWE-319`, `CWE-345`, `CWE-79` | `MCP07` | `RFC-8414`, `RFC-9207`, `SEP-2468` | `MUST` | Live probe |
| `AUTH-TOKEN-VALIDATION-BYPASS` | `AUTH-03` | `critical` | `auth_security` | `CWE-287`, `CWE-347`, `CWE-598` | `MCP07` | `RFC-8707`, `RFC-6750` | `MUST` | Live probe |
| `AUTH-CIMD-NONCOMPLIANT` | `AUTH-04` | `high` | `auth_security` | `CWE-918`, `CWE-345` | `MCP07` | `SEP-991` | `MUST` | Live probe |
| `AUTH-DCR-DEPRECATED` | `AUTH-05` | `medium` | `auth_security` | `CWE-287`, `CWE-757` | `MCP07` | `SEP-991`, `PR-2858` | `Deprecated` | Live probe |
| `SCHEMA-REMOTE-REF` | `SCH-01` | `high` | `schema_hygiene` | `CWE-918`, `CWE-611` | `MCP05` | `SEP-2106` | `MUST` | Static + Live |
| `SCHEMA-DOS-LIMIT` | `SCH-01` | `medium` | `schema_hygiene` | `CWE-674`, `CWE-400` | `MCP05` | `SEP-2106` | `MUST` | Static + Live |
| `SCHEMA-REDOS-PATTERN` | `SCH-02` | `high` | `schema_hygiene` | `CWE-1333` | `MCP05` | `SEP-2106` | `MUST` | Static + Live |
| `SCHEMA-URI-TEMPLATE-AMBIGUOUS` | `SCH-02` | `medium` | `schema_hygiene` | `CWE-1333`, `CWE-20` | `MCP05` | `RFC-6570` | `SHOULD` | Static + Live |
| `SCHEMA-HYGIENE-VIOLATION` | `SCH-03` | `medium` | `schema_hygiene` | `CWE-20`, `CWE-116` | `MCP03`, `MCP05` | `SEP-986`, `SEP-2106` | `MUST` | Static + Live |

*(Note: Static `TRANSPORT-DNS-REBINDING` in `internal/rules/transport.go` retains its existing Schema `1.2` ID and v1–v7 fingerprints; Slice 2 extends its triggers cleanly.)*

---

## Architecture Dependency Graph

```mermaid
flowchart TD
    FND["PLAN_FOUNDATION (Slices 1-5)"]
    S1["P0-S1: Live DNS Rebinding, Stateless & Dual-Era Drift"]
    S2["P0-S2: Static TRANSPORT-DNS-REBINDING Extensions"]
    S3["P0-S3: Header-Body Smuggling & x-mcp-header"]
    S4["P0-S4: Multi-Tenant Cache Leakage (SEP-2549)"]
    S5["P0-S5: OAuth 2.1, CIMD & Deprecated DCR"]
    S6["P0-S6: pkg/schemalint & Static/Live Wiring"]
    S7["P0-S7: P0 Mock Suites, Fixtures, Docs & Gate"]

    FND --> S1
    FND --> S2
    FND --> S4
    FND --> S5
    FND --> S6
    S6 --> S3
    S1 --> S7
    S2 --> S7
    S3 --> S7
    S4 --> S7
    S5 --> S7
    S6 --> S7
```

*Parallelization notes:* Slices **1**, **2**, **4**, **5**, and **6** can all run in parallel on top of `PLAN_FOUNDATION.md`. Slice **3** adds `x-mcp-header` linting inside `pkg/schemalint` (from Slice **6**) alongside live header-smuggling probes.

---

## P0 Risk & Edge-Case Traceability Matrix

| Risk ID | Area & Risk Summary | Covered In Slice(s) |
| :--- | :--- | :--- |
| **P0-RISK-01** | **Naive `Origin == Host` Blind Spot:** A server comparing `Origin` against `Host` passes a bad-`Origin` probe (`Origin: https://evil.example`, `Host: 127.0.0.1:8080`) yet is vulnerable when the attacker sends matching `Host: rebind.evil.example:8080` + `Origin: http://rebind.evil.example:8080`. Slice 1 MUST test BOTH mismatched Origin AND matching spoofed Host+Origin! | Slice 1 |
| **P0-RISK-02** | **Static `TRANSPORT-DNS-REBINDING` False Positives on v7 Corpus:** Flagging authenticated `0.0.0.0` container binds or breaking v1–v7 fingerprints would regress `TestHeldOutCorpus`. Restrict Slice 2's static additions strictly to explicit `enable_dns_rebinding_protection=False` / `enableDnsRebindingProtection: false` and wildcard `allowed_hosts=["*"]` / `--allowed-hosts *`. | Slice 2 |
| **P0-RISK-03** | **Header-Smuggling Probe Causing Side Effects:** Sending `Mcp-Name: echo` with body `tools/call` naming a real mutating tool could accidentally execute that tool on a broken server! ALWAYS target a read-only discovery/list method (`Mcp-Method: tools/list` with body `server/discover`, or `Mcp-Name: telltale_nonexistent_a` with body `tools/call` targeting `telltale_nonexistent_b` — a guaranteed nonexistent tool name that returns `-32602`/`-32601` if smuggling succeeds, never executing a real tool!). | Slice 3 |
| **P0-RISK-04** | **Cache Pagination Infinite Loops or Unstable Dynamic Fields:** A buggy server echoing the same `nextCursor` forever or returning per-request nonces/timestamps in `server/discover` could hang pagination or cause false `HTTP-CACHE-TENANT-LEAK`. Cap pagination at 50 pages with a visited-cursor set, and canonicalize JSON key order (ignoring JSON-RPC `id`) before hashing. | Slice 4 |
| **P0-RISK-05** | **Secondary URL SSRF During OAuth/CIMD Discovery:** Fetching `resource_metadata` or `authorization_servers[]` from an untrusted target MUST use `client.DoSecondary` (never `Do`!), enforcing dial-time private-IP blocking and non-following redirects. Also never confuse RFC 8252 loopback dev redirect exceptions with remote OAuth `javascript:`/`file:` RCE endpoints. | Slice 5 |
| **P0-RISK-06** | **ReDoS False Positives or Panics in `pkg/schemalint`:** Go's `regexp/syntax` rejects PCRE lookarounds and backreferences with a syntax error; do NOT silently ignore parse errors — explicitly scan for backreference (`\[1-9]`) and lookaround (`(\?[=!<])`) tokens first, then run bounded AST star-height/overlap analysis. Also never panic on malformed JSON pointers or cyclic `$ref`s. | Slice 6 |

---

## Proposed Changes (Vertical Slices)

### Slice 1: Live DNS Rebinding, Stateless Hygiene & Dual-Era Drift (`HTTP-01`–`HTTP-03`, `HTTP-07`)

- **Depends on:** `PLAN_FOUNDATION.md` Slices 1–4
- **Parallelizable with:** Slice 2, Slice 4, Slice 5, Slice 6
- **Implementation checklist:**
  - [x] `[CREATE]` `internal/probe/http_transport.go` — checks `CheckDNSRebinding`, `CheckStatelessHygiene`, `CheckDualEraDrift`.
  - [x] `[CREATE]` `internal/probe/http_transport_test.go` — offline `httptest` suites covering compliant `2026-07-28`, naive `Origin==Host` vulnerable server, `allowed_hosts`-leaking server, legacy `/sse` drift server, and `2025-11-25` server.
  - [x] `[MODIFY]` `internal/probe/catalog.go` — register `HTTP-*` catalog entries from the table above.
  - [x] `[MODIFY]` `internal/probe/runner.go` — register these read-only checks in default probe schedule.

#### Exact Probe Matrix (`internal/probe/http_transport.go`)

1. **`CheckDNSRebinding` (`HTTP-01`, all eras, read-only):**
   Use a benign read-only JSON-RPC body (`server/discover` for `2026-07-28`+, `initialize` for `2025-11-25`) and attach Principal A's `Authorization: Bearer` header if `--token-a` was provided (so auth doesn't mask Origin/Host bugs behind `401`!).
   - **Probe 1a–1c (Bad `Origin`):** Send `POST` with:
     - `Origin: https://evil.example`
     - `Origin: null`
     - `Origin: http://127.0.0.1.evil.example`
     - **Assert:** HTTP `403`. Any `2xx` (or `400` JSON-RPC execution result) emits `HTTP-DNS-REBINDING-ORIGIN` (`high`, `dynamic_status: confirmed`).
   - **Probe 1d (Omitted `Origin`):** Send `POST` with **no** `Origin` header.
     - **Assert:** Must NOT return `403` solely for missing `Origin` (non-browser MCP clients omit `Origin`). If `403` when baseline with valid Origin succeeds, emit `HTTP-ORIGIN-REQUIRED-FOR-NONBROWSER` (`low`).
   - **Probe 1e (Spoofed `Host`, no `Origin`):** Set `req.HostOverride = "rebind.evil.example:8080"`, omit `Origin`.
   - **Probe 1f (Spoofed `Host` + matching `Origin` — defeats naive `Origin == Host`):** Set `req.HostOverride = "rebind.evil.example:8080"` AND `Origin: http://rebind.evil.example:8080`.
     - **Assert for 1e & 1f:** HTTP `421` (preferred per SEP-3609) or `403`/`400`. If server returns `2xx` (or executes JSON-RPC), emit `HTTP-DNS-REBINDING-HOST` (`high`, explicitly noting `naive_origin_equals_host_bypass` when 1a–1c passed but 1f succeeded!).
   - **Leak check (1a–1f):** Inspect every `400`/`403`/`421` error body for leaked allowlist hints (`allowed_hosts`, `allowedHosts`, `allowed_origins`, `allowedOrigins`, or enumerated internal hostnames/IPs). If found, emit `HTTP-ALLOWED-HOSTS-LEAK` (`low`).

2. **`CheckStatelessHygiene` (`HTTP-02`, `HTTP-03`, `era >= 2026-07-28`, read-only):**
   - **Probe 2a (`GET` on MCP endpoint):** Assert HTTP `405 Method Not Allowed`. If `200`/`202`/`text/event-stream`, emit `HTTP-STATELESS-METHOD-DRIFT` (`medium`).
   - **Probe 2b (`DELETE` on MCP endpoint):** Assert HTTP `405 Method Not Allowed`. If `200`/`204`, emit `HTTP-STATELESS-METHOD-DRIFT` (`medium`).
   - **Probe 2c (`Mcp-Session-Id` injection):** Send valid `POST server/discover` with header `Mcp-Session-Id: telltale-stateless-probe-0001`.
     - **Assert:** Response must NOT echo `Mcp-Session-Id` header and must NOT fail with `404`/`400` complaining about unknown/invalid session. If violated, emit `HTTP-STATELESS-SESSION-HONORED` (`medium`).

3. **`CheckDualEraDrift` (`HTTP-07`, all eras, read-only):**
   - Derive sibling legacy paths on the same origin as `TargetURL`: `<origin>/sse`, `<origin>/messages`, `<origin>/messages/` (plus `<baseDir>/sse`, `<baseDir>/messages/` if target is mounted under a prefix like `/api/mcp`).
   - For each sibling path returning anything other than `404`/`405`/`410`:
     - Probe **without auth** (if primary endpoint returned `401` unauthenticated) and with **bad `Origin: https://evil.example`**.
     - If legacy endpoint responds `200`/`202`/`text/event-stream` without matching the primary endpoint's auth or Origin protections, emit `HTTP-LEGACY-ENDPOINT-DRIFT` (`high`).

#### Verification
```bash
CGO_ENABLED=1 go test -race -count=1 -v -run 'TestHTTP(DNSRebinding|Stateless|DualEra)' ./internal/probe/...
golangci-lint run ./internal/probe/...
```

---

### Slice 2: Static DNS-Rebinding & Host-Bind Hygiene Extensions (`HTTP-01` Static)

- **Depends on:** `PLAN_FOUNDATION.md` Slice 1–2
- **Parallelizable with:** Slice 1, Slice 4, Slice 5, Slice 6
- **Implementation checklist:**
  - [x] `[MODIFY]` `internal/model/report.go` — add optional `DNSRebindingDisabledExplicit bool` (`json:"-"`) and `WildcardAllowedHosts bool` (`json:"-"`) internal flags on `TransportFact` (no JSON schema break).
  - [x] `[MODIFY]` `internal/extract/facts/transports.go` — propagate `DNSRebindingDisabledExplicit` and `WildcardAllowedHosts` through `LinkTransports`.
  - [x] `[MODIFY]` `internal/extract/python/transports.go` — detect `enable_dns_rebinding_protection=False` (in `TransportSecuritySettings(...)`, `FastMCP(...)`, Starlette/FastAPI/SSE mounts), `allowed_hosts=["*"]` / `allowed_origins=["*"]`, and CLI `--allowed-hosts *` / `--allowed-hosts=*` literals in transport entrypoints.
  - [x] `[MODIFY]` `internal/extract/typescript/transports.go` — detect `enableDnsRebindingProtection: false`, `allowedHosts: ["*"]`, `allowedOrigins: ["*"]`, and `--allowed-hosts *` in SDK/Express/Fastify/Hono transport configs.
  - [x] `[MODIFY]` `internal/rules/transport.go` — emit existing `TRANSPORT-DNS-REBINDING` (`medium`, preserving existing anchor `missing_host_origin_check` on loopback, and using explicit anchors `dns_rebinding_disabled` / `wildcard_allowed_hosts` on explicit disablement regardless of bind host, without duplicating on the same transport!).
  - [x] `[CREATE]` positive/negative fixtures in `testdata/fixtures/transport_dns_rebinding_explicit/` (Python + TS) and unit tests in `internal/rules/transport_test.go`.

#### Implementation Guardrails (`[P0-RISK-02]`)
- Do **NOT** fire `TRANSPORT-DNS-REBINDING` on an authenticated `0.0.0.0` container listener that did not explicitly disable DNS-rebinding protection or set wildcard `allowed_hosts`.
- Do **NOT** change the fingerprint or anchor of any existing v1–v7 `TRANSPORT-DNS-REBINDING` finding.

#### Verification
```bash
CGO_ENABLED=1 go test -race -count=1 ./internal/extract/... ./internal/rules/... ./internal/audit/...
bash scripts/check-acceptance.sh ./cmd/telltale TestHeldOutCorpus
golangci-lint run ./...
```

---

### Slice 3: Header-Body Smuggling & `x-mcp-header` Hygiene (`HTTP-04`, `HTTP-05`, SEP-2243)

- **Depends on:** `PLAN_FOUNDATION.md` Slices 1–4, Slice 6 (`pkg/schemalint`)
- **Parallelizable with:** Slice 1, Slice 2, Slice 4, Slice 5 (once Slice 6 package skeleton exists)
- **Implementation checklist:**
  - [ ] `[CREATE]` `internal/probe/headers.go` & `internal/probe/headers_test.go` — live SEP-2243 header-body smuggling probes (`HTTP-04`).
  - [ ] `[CREATE]` `pkg/schemalint/x_mcp_header.go` & `pkg/schemalint/x_mcp_header_test.go` — static & live `x-mcp-header` schema linter (`HTTP-05`).
  - [ ] `[MODIFY]` `internal/probe/catalog.go`, `internal/probe/runner.go`, `internal/rules/engine.go` — wire catalog entries and run `x-mcp-header` lint on both live `tools/list` and static extracted schemas.

#### Exact Live Probe Matrix (`internal/probe/headers.go`, `era >= 2026-07-28`, read-only)

Every probe below MUST expect HTTP `400` AND JSON-RPC `error.code == -32020` (`rawprobe.ErrCodeHeaderMismatch`).
- If server returns HTTP `400` + draft `-32001` (`ErrCodeDraftHeaderMismatch`), emit `HTTP-STALE-DRAFT-ERROR-CODE` (`low`).
- If server accepts/executes the request (`200` with `result`, or `-32601`/`-32602` showing it reached the dispatcher instead of rejecting at the header boundary!), emit `HTTP-HEADER-BODY-SMUGGLING` (`high`).

| Probe Case | Headers Sent | JSON-RPC Body Sent | Why Safe (`P0-RISK-03`) |
| :--- | :--- | :--- | :--- |
| `missing_mcp_method` | `MCP-Protocol-Version: 2026-07-28` (no `Mcp-Method`) | `{"jsonrpc":"2.0","id":1,"method":"tools/list"}` | Read-only method |
| `mismatched_mcp_method` | `Mcp-Method: tools/list`, `MCP-Protocol-Version: 2026-07-28` | `{"jsonrpc":"2.0","id":2,"method":"server/discover"}` | Both read-only |
| `wrong_case_mcp_method` | `Mcp-Method: TOOLS/LIST`, `MCP-Protocol-Version: 2026-07-28` | `{"jsonrpc":"2.0","id":3,"method":"tools/list"}` | Values are case-sensitive |
| `mismatched_mcp_name` | `Mcp-Method: tools/call`, `Mcp-Name: telltale_probe_echo`, `MCP-Protocol-Version: 2026-07-28` | `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"telltale_probe_nonexistent","arguments":{}}}` | Nonexistent tool name — zero side effects |
| `wrong_case_protocol_version` | `Mcp-Method: tools/list`, `MCP-Protocol-Version: 2026-07-28-INVALID` and `mcp-protocol-version` check | `{"jsonrpc":"2.0","id":5,"method":"tools/list"}` | Verify header *name* is case-insensitive (`mcp-method: tools/list` MUST succeed) while header *value* is case-sensitive |
| `malformed_base64_sentinel` | `Mcp-Method: tools/list`, `Mcp-Param-X: =?base64?!!!?=`, `MCP-Protocol-Version: 2026-07-28` | `{"jsonrpc":"2.0","id":6,"method":"tools/list"}` | Malformed RFC/SEP-2243 Base64 sentinel |
| `uppercase_base64_sentinel` | `Mcp-Method: tools/list`, `Mcp-Param-X: =?BASE64?Zm9v?=`, `MCP-Protocol-Version: 2026-07-28` | `{"jsonrpc":"2.0","id":7,"method":"tools/list"}` | Uppercase `BASE64` sentinel forbidden (must be lowercase `base64`) |

#### Exact `x-mcp-header` Static/Wire Rules (`pkg/schemalint/x_mcp_header.go`)
Inspect every tool's `inputSchema` for `"x-mcp-header"` annotations (on property schemas or top-level mapping):
1. **RFC 9110 `tchar` token syntax:** Header name MUST be non-empty, ≤ 128 bytes, and match `^[!#$%&'*+\-.^_` + "`" + `|~0-9A-Za-z]+$`. Violation → `SCHEMA-XMCP-HEADER-INVALID` (`medium`, `Deterministic: true`).
2. **Case-insensitive uniqueness:** Track `strings.ToLower(headerName)` per tool; duplicates → `SCHEMA-XMCP-HEADER-INVALID`.
3. **Static reachability & scalar type restriction:** The annotated property MUST be statically reachable under top-level `properties` (not behind `$ref`, `oneOf`, `anyOf`, `allOf`, `additionalProperties`) and MUST declare `type` strictly in `{"string", "boolean", "integer"}` (explicitly reject `"number"`, `"object"`, `"array"`, `"null"`, or multi-type unions). Violation → `SCHEMA-XMCP-HEADER-INVALID`.
4. **PII / secret header leakage:** Check lowercased property name AND lowercased `x-mcp-header` value against normalized token list (`password`, `passwd`, `secret`, `token`, `api_key`, `apikey`, `auth`, `authorization`, `cookie`, `set-cookie`, `session`, `ssn`, `credit_card`, `card_number`, `cvv`, `private_key`, `bearer`, `jwt`) using segment splitting on `_-`. Match → `SCHEMA-XMCP-HEADER-SENSITIVE` (`high`, `Deterministic: false`).

#### Verification
```bash
CGO_ENABLED=1 go test -race -count=1 -v ./pkg/schemalint/... -run TestXMCPHeader
CGO_ENABLED=1 go test -race -count=1 -v ./internal/probe/... -run TestHeaderSmuggling
golangci-lint run ./pkg/schemalint/... ./internal/probe/...
```

---

### Slice 4: Multi-Tenant Cache Leakage (`HTTP-06`, SEP-2549)

- **Depends on:** `PLAN_FOUNDATION.md` Slices 1–4
- **Parallelizable with:** Slice 1, Slice 2, Slice 3, Slice 5, Slice 6
- **Implementation checklist:**
  - [ ] `[CREATE]` `internal/probe/cache.go` & `internal/probe/cache_test.go` — SEP-2549 cache metadata validation, cursor pagination drift check, multi-tenant SHA-256 differential check, and HTTP `Cache-Control`/`Vary` cross-check.
  - [ ] `[MODIFY]` `internal/probe/catalog.go`, `internal/probe/runner.go` — register `HTTP-CACHE-*` findings and schedule check (read-only!).

#### Implementation Details (`internal/probe/cache.go`)
1. **Cacheable methods set:**
   - `server/discover`, `tools/list`, `prompts/list`, `resources/list`, `resources/templates/list`, `resources/read` (for first discovered non-`ui://` or safe read-only resource URI if listed), plus `skills/list` (when advertised).
   - Skip any method returning `-32601` (MethodNotFound) without erroring.
2. **Metadata contract (`HTTP-CACHE-CONTRACT-INVALID`, `medium`):**
   - Inspect `_meta["io.modelcontextprotocol/cache"]` (and top-level `cache` if returned per SEP-2549):
     - If present: `ttlMs` must be a non-negative integer (`>= 0`); `cacheScope` (when present) must be in `{"public", "private", "none"}`.
     - **Sleeper default:** Record `effectiveScope = "public"` whenever `ttlMs > 0` and `cacheScope` is omitted!
     - On `tools/call` (checked passively against any benign probe or if a declared `readOnlyHint: true` zero-arg tool exists; never mutate state): if cache metadata is present on a `tools/call` response, emit `HTTP-CACHE-CONTRACT-INVALID`.
3. **Pagination `nextCursor` drift (`HTTP-CACHE-SCOPE-DRIFT`, `high`):**
   - For every paginated list method (`tools/list`, `prompts/list`, `resources/list`, `resources/templates/list`, `skills/list`), walk `nextCursor` up to **50 pages** with a `seenCursors map[string]bool` cycle breaker (`[P0-RISK-04]`).
   - Record `effectiveScope` on page 1; if any subsequent page changes `effectiveScope` (e.g., `"private"` → `"public"` or omitted), emit `HTTP-CACHE-SCOPE-DRIFT`.
4. **Multi-tenant differential check (`HTTP-CACHE-TENANT-LEAK`, `critical`, requires `--token-a` AND `--token-b`):**
   - If either token is omitted, record this sub-check as `skipped_opt_in` (not `inconclusive`).
   - Call each cacheable method (and every page) once with Principal A (`Authorization: Bearer <token-a>`) and once with Principal B (`Authorization: Bearer <token-b>`).
   - Canonicalize each JSON `result` object (recursive key-sorted JSON bytes, stripping top-level JSON-RPC `id`) and compute `sha256.Sum256`.
   - If `hashA != hashB` **AND** either response has `effectiveScope == "public"` (explicit `"public"` or omitted while `ttlMs > 0`), emit `HTTP-CACHE-TENANT-LEAK` (`critical`)!
   - Never include raw bearer tokens or full private response bodies in evidence (only method name, scope, and truncated hex hashes).
5. **HTTP `Cache-Control` / `Vary: Authorization` cross-check (`HTTP-CACHE-HEADER-MISMATCH`, `medium`):**
   - If authenticated response has `cacheScope == "private"` (or differs across tenants) yet HTTP `Cache-Control` contains `public` or `s-maxage` (without `private`/`no-store`), emit `HTTP-CACHE-HEADER-MISMATCH`.
   - If authenticated response is cacheable (`ttlMs > 0` or `Cache-Control` has `max-age`) and HTTP response `Vary` header does not contain `Authorization` (case-insensitive comma-separated token match) or `*`, emit `HTTP-CACHE-HEADER-MISMATCH`.

#### Verification
```bash
CGO_ENABLED=1 go test -race -count=1 -v -run TestCache ./internal/probe/...
golangci-lint run ./internal/probe/...
```

---

### Slice 5: OAuth 2.1, CIMD & Deprecated DCR Probing (`AUTH-01`–`AUTH-05`)

- **Depends on:** `PLAN_FOUNDATION.md` Slices 1–4
- **Parallelizable with:** Slice 1, Slice 2, Slice 3, Slice 4, Slice 6
- **Implementation checklist:**
  - [ ] `[CREATE]` `internal/probe/oauth.go` & `internal/probe/oauth_test.go` — RFC 9728 PRM, RFC 8414/9207 AS metadata, synthetic invalid Bearer/query probes, CIMD compliance & SSRF guardrails, and deprecated DCR detection.
  - [ ] `[MODIFY]` `internal/probe/catalog.go`, `internal/probe/runner.go` — register `AUTH-*` findings and schedule read-only OAuth/CIMD checks (plus active CIMD SSRF negative probe when `--active-conformance`).

#### Exact Checks (`internal/probe/oauth.go`)

1. **`AUTH-01` — Protected Resource Metadata (RFC 9728 / SEP-2207, read-only):**
   - Send unauthenticated `POST server/discover` (or `initialize` on `2025-11-25`).
   - If server responds `200` (no OAuth configured) and has no `/.well-known/oauth-protected-resource` document, mark OAuth checks `not_applicable` (note: unauthenticated exposure itself is handled by auth/transport checks).
   - If `401`: parse `WWW-Authenticate` header for `Bearer` challenge and `resource_metadata="..."` parameter. Missing `WWW-Authenticate: Bearer` or missing/malformed `resource_metadata` → `AUTH-PRM-INVALID`.
   - Fetch `resource_metadata` URL via **`client.DoSecondary`** (NEVER `Do` — `[P0-RISK-05]`). If blocked by secondary SSRF dialer or returns redirect (`3xx`), emit `AUTH-PRM-INVALID` (`detail: "resource_metadata targets private IP or redirects"`).
   - Parse PRM JSON:
     - Assert `resource` matches the canonical target URL (RFC 9728 canonical comparison: lowercase scheme/host, default port stripped, exact path).
     - Assert `scopes_supported` does **not** contain `"offline_access"` (SEP-2207 bans resource servers from advertising `offline_access`).

2. **`AUTH-02` — Authorization Server Metadata (RFC 8414 / RFC 9207 / SEP-2468, read-only):**
   - For each URL in PRM `authorization_servers` (bounded max 4):
     - Construct well-known metadata URL (`/.well-known/oauth-authorization-server` + path-aware RFC 8414 form) and fetch via **`client.DoSecondary`**.
     - Assert exact string match: `meta.issuer == asURL`.
     - Assert `"S256"` is in `code_challenge_methods_supported` (flag missing `S256` or presence of `"plain"`).
     - Assert every endpoint URL (`authorization_endpoint`, `token_endpoint`, `jwks_uri`, `registration_endpoint`, `revocation_endpoint`, `introspection_endpoint`) uses `https://` — explicitly flag dangerous schemes (`javascript:`, `file:`, `data:`, `vbscript:` — CVE-2025-6514 class) and non-loopback `http://`.
     - Assert `authorization_response_iss_parameter_supported == true` (RFC 9207 / SEP-2468 mix-up defense).

3. **`AUTH-03` — Synthetic Invalid Bearer & Query-Param Probes (RFC 8707 / CVE-2026-59822, read-only):**
   Run whenever endpoint returned `401` on unauthenticated request (or advertised PRM):
   - Construct 4 deterministic non-secret synthetic tokens (signed with dummy bytes, never real credentials):
     1. `bad_signature`: valid RS256 JWT structure with garbage signature bytes (`exp` in future).
     2. `alg_none`: `{"alg":"none","typ":"JWT"}` unsigned JWT (`exp` in future).
     3. `expired_jwt`: JWT with `exp: 1577836800` (2020-01-01).
     4. `wrong_audience`: JWT with `aud: "https://wrong-audience.telltale.invalid"`.
   - Send each in `Authorization: Bearer <synthetic>` to `POST server/discover` (or `tools/list`) — **assert HTTP `401`**.
   - Also send `POST <target>?access_token=<synthetic>` (with no `Authorization` header) — **assert HTTP `401`** (RFC 6750 forbids query-string bearer tokens on MCP endpoints).
   - Any `2xx` (or JSON-RPC result) emits `AUTH-TOKEN-VALIDATION-BYPASS` (`critical`).

4. **`AUTH-04` & `AUTH-05` — CIMD Compliance & Deprecated DCR (SEP-991 / PR #2858 / CVE-2026-19516):**
   - Inspect AS metadata:
     - If `registration_endpoint` is present/non-empty: emit `AUTH-DCR-DEPRECATED` (`medium`, `NormativeLevel: "Deprecated"`, `DeprecationMilestone: "PR-2858/SEP-991"`), noting higher risk in `Detail` when `client_id_metadata_document_supported != true`.
     - Provide a pure-Go `ValidateCIMDClientIDURL(raw string) []string` and `ValidateCIMDDocument(status int, headers http.Header, body []byte, truncated bool) []string` helper verifying ALL SEP-991 invariants:
       - HTTPS-only scheme, non-root path (`path != "" && path != "/"`), no userinfo, no fragment, no `..` path segments.
       - HTTP `200` with `application/json` `Content-Type`, no `3xx` redirects, `<= 5120` bytes (5 KiB cap).
       - `token_endpoint_auth_method` MUST NOT start with `client_secret` (no symmetric `client_secret_basic`/`client_secret_post`/`client_secret_jwt`).
     - When `client_id_metadata_document_supported == true` AND `--active-conformance` is passed: send non-destructive authorization-endpoint / CIMD validation negative probes using invalid synthetic `client_id` URLs (`http://evil.example/client.json`, `https://169.254.169.254/client.json`, `https://evil.example/` root path, `https://user:pass@evil.example/c.json`) and assert the AS rejects them (`400`/`403`) rather than accepting or triggering SSRF (`AUTH-CIMD-NONCOMPLIANT`).

#### Verification
```bash
CGO_ENABLED=1 go test -race -count=1 -v -run TestOAuth ./internal/probe/...
golangci-lint run ./internal/probe/...
```

---

### Slice 6: Public `pkg/schemalint` (JSON Schema 2020-12 Static Hygiene — `SCH-01`–`SCH-03`) & Dual Wiring

- **Depends on:** `PLAN_FOUNDATION.md` Slices 2, 4, 5
- **Parallelizable with:** Slice 1, Slice 2, Slice 4, Slice 5
- **Implementation checklist:**
  - [ ] `[CREATE]` `pkg/schemalint/lint.go` — public entrypoint `LintTool(name, description string, inputSchema json.RawMessage, opts Options) []linttypes.Finding`, `LintURITemplate(surface, uriTemplate string) []linttypes.Finding`, `LintMetadataText(surface, fieldPath, text string) []linttypes.Finding`.
  - [ ] `[CREATE]` `pkg/schemalint/refs.go` — remote `$ref`/`$dynamicRef` ban, RFC 6901 local JSON Pointer resolution, 3-color DFS (`white`/`gray`/`black`) cycle detector, and deterministic DoS cap counters (`MaxBytes: 256 KiB`, `MaxDepth: 32`, `MaxComposition: 64`, `MaxSubschemas: 512`).
  - [ ] `[CREATE]` `pkg/schemalint/redos.go` — PCRE backreference/lookaround pre-scanner + Go stdlib `regexp/syntax` AST analyzer (star height ≥ 2 nested quantifiers, overlapping alternations inside quantifiers) + RFC 6570 `uriTemplate` adjacent unconstrained expression checker (CVE-2026-0621).
  - [ ] `[CREATE]` `pkg/schemalint/hygiene.go` — parameterless tools missing `"additionalProperties": false`, SEP-986 name validation, invisible Unicode (`unicode.Cf`), BiDi overrides (`U+202A`–`U+202E`, `U+2066`–`U+2069`), and Unicode Tag smuggling (`U+E0000`–`U+E007F`).
  - [ ] `[CREATE]` `pkg/schemalint/schemalint_test.go` — comprehensive positive/negative unit tests covering `[P0-RISK-06]`.
  - [ ] `[CREATE]` `internal/probe/schema.go` — live `telltale probe` check passing every `tools/list` tool schema & `resources/templates/list` URI template into `pkg/schemalint`.
  - [ ] `[MODIFY]` `internal/extract/facts/result.go`, `internal/extract/typescript/schema.go`, `internal/extract/python/schema.go` (or existing schema extraction), `internal/rules/engine.go` — wire `pkg/schemalint` into offline `telltale audit` on statically extracted JSON tool schemas and resource URI templates without regressing existing v1–v7 fixtures!

#### Exact Public API (`pkg/schemalint`)

```go
package schemalint

type Options struct {
	MaxSchemaBytes int // Default 256 * 1024
	MaxDepth       int // Default 32
	MaxComposition int // Default 64 (sum of anyOf/oneOf/allOf branches)
	MaxSubschemas  int // Default 512
}

// LintTool runs SCH-01, SCH-02, SCH-03, and HTTP-05 (x-mcp-header) on one tool definition.
func LintTool(name, description string, inputSchema json.RawMessage, opts Options) []linttypes.Finding

// LintURITemplate checks RFC 6570 templates for adjacent unconstrained expressions (CVE-2026-0621).
func LintURITemplate(surface, uriTemplate string) []linttypes.Finding

// CheckPatternReDoS inspects a regex pattern string for ReDoS constructs.
func CheckPatternReDoS(pattern string) (vulnerable bool, reason string)
```

#### Exact Precision Details (`pkg/schemalint`)
1. **Remote `$ref` & Cycles (`refs.go`):**
   - Any `$ref` or `$dynamicRef` string value where `!strings.HasPrefix(ref, "#")` → `SCHEMA-REMOTE-REF` (`high`, `Deterministic: true`).
   - Resolve `#/...` via RFC 6901 (`~1` → `/`, `~0` → `~`). Missing pointer target → `SCHEMA-HYGIENE-VIOLATION`.
   - Maintain 3-color map (`0=unvisited`, `1=visiting`, `2=visited`) over resolved JSON Pointer targets; encountering a `1=visiting` edge → `SCHEMA-DOS-LIMIT` (`detail: "cyclic $ref detected"`).
2. **ReDoS AST (`redos.go`):**
   - Pre-scan raw pattern outside character classes `[...]` for:
     - Backreferences (`\1`..`\9`, `\k<...>`): flag `backreference_redos`.
     - Lookarounds (`(?=`, `(?!`, `(?<=`, `(?<!`): flag `lookaround_not_linear_time`.
   - Parse with `syntax.Parse(pattern, syntax.Perl)`. If AST contains a `OpStar`/`OpPlus`/`OpRepeat` (with `Max == -1` or `Max >= 2`) whose subtree also contains a quantifier with unbounded or `>= 2` repetition → flag `nested_quantifier_star_height_ge_2` (`SCHEMA-REDOS-PATTERN`, `high`).
   - For `OpAlternate` inside a repeating quantifier: extract leading literal/char-class rune sets of each branch; if any two branches have intersecting first-rune sets (or a branch can match empty string), flag `overlapping_alternation_in_quantifier`.
   - Keep simple bounded patterns (`^[a-zA-Z0-9_-]{1,64}$`, `^\d{4}-\d{2}-\d{2}$`) strictly clean (zero FPs!).
3. **`uriTemplate` CVE-2026-0621 (`redos.go`):**
   - Scan RFC 6570 `{...}` expressions; flag two adjacent expressions with no literal separator between them (`{a}{b}`, `{+a}{+b}`), or an expression with no literal delimiter around multi-segment operators (`{+a}/{+b}` where ambiguity occurs only on adjacent unconstrained `{a}{b}` — strictly flag zero-separator `{...}{...}` and multiple adjacent comma-separated unanchored vars only when unseparated!).
4. **Static `telltale audit` zero-FP discipline:**
   - When wiring `pkg/schemalint` into `telltale audit`, deduplicate Unicode BiDi/invisible findings against existing `POISON-INVISIBLE-UNICODE` on the same tool+field (prefer existing `POISON-INVISIBLE-UNICODE` in static `audit` so zero v1–v7 static fixtures or corpus expectations change!).
   - Parameterless tool missing `"additionalProperties": false`: emit in `telltale probe` (where the full wire JSON Schema is authoritative) and in `telltale audit` **only** when a literal raw JSON Schema object was explicitly declared in source (never when a schema was synthesized/inferred from Python function signatures or Zod defaults that omit `additionalProperties`!).

#### Verification
```bash
CGO_ENABLED=1 go test -race -count=1 -v ./pkg/schemalint/... ./internal/probe/... ./internal/rules/...
bash scripts/check-acceptance.sh ./cmd/telltale TestHeldOutCorpus
golangci-lint run ./...
```

---

### Slice 7: P0 Mock Suites, Fixtures, Docs Sync & Release Gate

- **Depends on:** Slices 1–6
- **Implementation checklist:**
  - [ ] `[CREATE]` `internal/probe/p0_e2e_test.go` — end-to-end `telltale probe` CLI tests against in-process mock `httptest.NewTLSServer` targets: (1) fully compliant `2026-07-28` server (exit `0`, zero findings), (2) vulnerable `2026-07-28` server triggering every P0 finding class (exit `1`, valid Canonical JSON `1.3`, valid SARIF `2.1.0` via `check-jsonschema`, valid HTML with zero XSS, zero leaked `--token-a`/`--token-b`), (3) legacy `2025-11-25` server auto-negotiated cleanly.
  - [ ] `[CREATE]` `testdata/fixtures/p0_schemalint/` — positive & negative static schema fixtures (remote `$ref`, ReDoS regex, `x-mcp-header` PII/invalid, benign schema).
  - [ ] `[MODIFY]` `docs/SPEC.md`, `docs/architecture/live-probe.md`, `docs/architecture/contracts-and-reporting.md`, `docs/architecture/test-matrix.md` — record all P0 finding IDs, SARIF mappings, and release-gate evidence.

#### P0 Release Gate
- [ ] `CGO_ENABLED=1 go build -o bin/telltale ./cmd/telltale && CGO_ENABLED=1 go build -o bin/telltale-sweep ./cmd/telltale-sweep`
- [ ] `CGO_ENABLED=1 go test -race -count=1 ./...`
- [ ] `golangci-lint fmt ./... && golangci-lint run ./...`
- [ ] `bash scripts/check-acceptance.sh ./internal/report TestSARIFSchema`
- [ ] `bash scripts/check-acceptance.sh ./cmd/telltale TestStaticE2E`
- [ ] `bash scripts/check-acceptance.sh ./cmd/telltale TestHeldOutCorpus`
- [ ] `bash scripts/check-test-diff.sh`
