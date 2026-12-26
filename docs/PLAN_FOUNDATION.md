# `telltale` v8 Foundation — Shared Probe Architecture, Schema `1.3`, Era-Aware SARIF & Reusable Analyzers Plan

> **Target implementers:** Autonomous implementation agents (e.g., DeepSeek Flash). Execute slices strictly in dependency order. Do **not** implement P0/P1/P2 check logic in this plan; build and verify the exact shared contracts below so [PLAN_P0.md](PLAN_P0.md), [PLAN_P1.md](PLAN_P1.md), and [PLAN_P2.md](PLAN_P2.md) can execute cleanly in parallel slices.

---

## Agent Execution Protocol (Read Before Coding)

1. **Scope discipline:** Implement only the files and contracts listed in the active slice. Never invent unrequested flags, config files, databases, or third-party dependencies.
2. **Offline static boundary is sacred:** `telltale audit` and `telltale-sweep` MUST remain 100% offline with zero network access and zero target code execution. All live HTTP/MCP network code lives exclusively behind the new `telltale probe` subcommand (`internal/rawprobe/`, `internal/probe/`, `cmd/telltale/probe.go`).
3. **Dependency policy:** Keep `go.mod` strictly at stdlib + existing `go-tree-sitter` modules in this foundation plan. `golang.org/x/net` is authorized only when first imported in [PLAN_P1.md](PLAN_P1.md) (`x/net/html`) and [PLAN_P2.md](PLAN_P2.md) (`x/net/http2`). Never add third-party YAML, JWT, HTTP, or MCP SDK packages.
4. **Linter & Go invariants (`.golangci.yml` v2):**
   - Wrap errors with `%w`; compare with `errors.Is`/`errors.As` (`errorlint`).
   - Never swallow `err != nil` returning `nil` without justification (`nilerr`).
   - Never globally suppress `gosec`; validate inputs and narrowly justify any inline `//nolint:gosec`.
   - Zero shell interpolation (`sh -c`/`bash -c` forbidden).
   - Every slice must pass:
     ```bash
     CGO_ENABLED=1 go test -race -count=1 ./...
     golangci-lint fmt ./... && golangci-lint run ./...
     ```
5. **Hermetic offline tests:** Every unit/integration test for `internal/rawprobe` and `internal/probe` MUST run 100% offline against `httptest.NewServer` / `httptest.NewTLSServer` using the test-only dial hook — zero external internet calls.

---

## Goal Description

Establish the shared v8 architectural foundation required by telltale's 2026–2027 MCP conformance and security upgrade (`2026-07-28` stateless HTTP-native MCP + `2025-11-25` dual-era compatibility + `2027-draft` watchlist):

1. **Spec & Boundary Evolution (Slice 1):** Update `docs/SPEC.md`, `docs/ARCHITECTURE.md`, `AGENTS.md`, and create `docs/architecture/live-probe.md` to cleanly separate offline `telltale audit`/`telltale-sweep` from networked `telltale probe <url>`, authorize `golang.org/x/net` (for P1/P2), and define additive Canonical JSON Schema `1.3`.
2. **Additive Canonical JSON Schema `1.3` & Era-Aware OWASP-Mapped SARIF `2.1.0` (Slice 2):** Evolve `internal/model` and `internal/report` additively so every finding can carry negotiated protocol era (`2025-11-25`, `2026-07-28`, `2027-draft`), normative level (`MUST`, `SHOULD`, `Deprecated`), SEP-2596 removal milestone, SEP/RFC references, report check codes (`HTTP-01`, `AUTH-05`, etc.), and OWASP `MCP01`–`MCP10` / `AST01`–`AST10` mappings — while preserving 100% backward compatibility and identical fingerprints for all 28 existing static rules.
3. **SSRF-Hardened Raw HTTP/MCP Wire Client (`internal/rawprobe`, Slice 3):** Build a dedicated raw `net/http` probing client (not an auto-normalizing MCP SDK) with non-following redirects (`http.ErrUseLastResponse`), two-tier dial-time IP blocking, exact `req.Host` spoofing, bounded body reads, finalized `2026-07-28` wire error-code constants, and protocol era auto-negotiation (`server/discover` → `initialize` fallback).
4. **`telltale probe <url>` CLI Surface, Multi-Tenant Token Hygiene & Runner Orchestrator (Slice 4):** Add the `telltale probe` subcommand with `--era`, `--active-conformance`, `--allow-private-target`, `--token-a`/`--token-a-env`/`--token-a-file`, `--token-b`/`--token-b-env`/`--token-b-file`, fail-closed output redaction across all formats, policy gating, and exit code parity (`2 > 1 > 3 > 0`).
5. **Public Offline Analyzer Contract (`pkg/`, Slice 5):** Define the shared package boundary conventions for CI-reusable pure-Go packages (`pkg/schemalint` in P0, `pkg/skillaudit` and `pkg/appaudit` in P1) so they have zero `internal/` imports, zero network/exec access, and deterministic adapters into `internal/rules/` and `internal/probe/`.

---

## Confirmed Decisions

> [!NOTE]
> 1. **Subcommand Isolation:** Live HTTP/OAuth/MCP probing ships as `telltale probe <url>` inside `cmd/telltale`. `telltale audit <repo-path>` and `telltale-sweep` remain strictly offline with zero network access. Offline analyzers (`pkg/schemalint`, `pkg/skillaudit`, `pkg/appaudit`) run automatically in both `telltale audit` (on repo snapshots) and `telltale probe` (on live wire payloads).
> 2. **Four-Plan Organization:** `docs/PLAN_FOUNDATION.md` (this file) → `docs/PLAN_P0.md` → `docs/PLAN_P1.md` → `docs/PLAN_P2.md`. No `pkg/configaudit`; static server/transport/SDK config checks extend `internal/extract/` and `internal/rules/`.
> 3. **Dependency Policy:** Pure-Go extended stdlib `golang.org/x/net` is authorized for P1 (`x/net/html`) and P2 (`x/net/http2`). `SKILL.md` frontmatter uses a bounded stdlib parser (no third-party YAML library). DPoP uses stdlib `crypto/ecdsa` + `crypto/sha256` (no third-party JWT library).
> 4. **Additive Schema `1.3`:** Bump `model.SchemaVersion` to `"1.3"`. All new `Target`, `Finding`, `Mappings`, and `Coverage` fields use `omitempty` so static `telltale audit` reports preserve existing fields, ordering, and v1–v7 fingerprints.
> 5. **Two-Tier SSRF Policy in `rawprobe.Client`:**
>    - **Secondary / server-supplied URLs** (`resource_metadata`, AS metadata, CIMD, Server Card, AI Catalog, redirects): **unconditionally** block loopback (`127.0.0.0/8`, `::1`), RFC 1918 (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), link-local / cloud metadata (`169.254.0.0/16`, `fe80::/10`), CGNAT (`100.64.0.0/10`), multicast, and unspecified (`0.0.0.0/8`, `::`) at **dial time** (post-DNS resolution, IPv4-mapped IPv6 unmapped via `netip.Addr.Unmap()`), with **zero CLI override**.
>    - **Primary user-supplied target URL:** block private/loopback IPs by default; allow only when `--allow-private-target` is explicitly passed (enabling local dev and DNS-rebinding testing safely).
> 6. **Token Hygiene (`--token-a` / `--token-b`):** Support `--token-a-env`, `--token-a-file`, and literal `--token-a` (and identical `b` variants; mutually exclusive per principal). Feed every supplied token — plus raw, Base64/Base64URL, URL-encoded, and JWT-signature-segment variants — into `report.RedactionSecrets.Extra` so fail-closed `guardedOutput` aborts with exit `2` before any leak reaches stdout, stderr, JSON, SARIF, or HTML.
> 7. **Descriptive Finding IDs + Traceability Codes:** Keep telltale's descriptive uppercase kebab-case IDs (e.g., `HTTP-DNS-REBINDING`, `AUTH-DCR-DEPRECATED`, `SCHEMA-REMOTE-REF`) and record the report's check code (`HTTP-01`, `AUTH-05`, `SCH-01`, etc.) in `Mappings.CheckID`. All 28 existing Schema `1.2` IDs remain untouched.
> 8. **Era Auto-Negotiation + Override:** Default `--era auto` probes `2026-07-28` (`POST` `server/discover` with `MCP-Protocol-Version: 2026-07-28`, `Mcp-Method: server/discover`) and falls back to `2025-11-25` (`initialize`) on `-32022`, `-32601`, or `404`/`405` indicating legacy protocol. `--era 2025-11-25|2026-07-28|2027-draft` forces the era without silent fallback.
> 9. **Policy Gate & Exit Codes for `telltale probe`:** Confirmed live wire findings use `Origin: "runtime"`, `StaticStatus: "none"`, `DynamicStatus: "confirmed"` (so they gate under both default policy and `--verified-only`). `--strict` exits `3` when any executed probe is `inconclusive` (timeout, transport error, truncated/malformed response), and does **not** exit `3` merely because opt-in suites (`--active-conformance`, `--token-b`, P2 flags) were not enabled.

---

## Architecture Dependency Graph

```mermaid
flowchart TD
    F1["Foundation S1: Spec, AGENTS & live-probe.md"]
    F2["Foundation S2: Schema 1.3 & Era-Aware OWASP SARIF"]
    F3["Foundation S3: internal/rawprobe Hardened Client & Era Negotiator"]
    F4["Foundation S4: telltale probe CLI, Token Hygiene & Runner"]
    F5["Foundation S5: pkg/ Public Analyzer Contract & Adapters"]

    P0["PLAN_P0: HTTP, Cache, OAuth/CIMD, pkg/schemalint"]
    P1["PLAN_P1: pkg/skillaudit, pkg/appaudit, Tasks, MRTR/Elicitation"]
    P2["PLAN_P2: Server Cards, Events/Webhooks, H2/Stdio, DPoP/ID-JAG/WIF"]

    F1 --> F2
    F1 --> F3
    F2 --> F4
    F3 --> F4
    F2 --> F5
    F4 --> P0
    F5 --> P0
    P0 --> P1
    P1 --> P2
```

*Parallelization notes:* Foundation Slices **2**, **3**, and **5** can be built in parallel once Slice **1** lands. Slice **4** integrates Slices **2** and **3**. After Foundation completes, all slices inside `PLAN_P0.md` unlock immediately.

---

## Wire-Level Reference: Finalized `2026-07-28` JSON-RPC Error Codes

All probes across Foundation, P0, P1, and P2 MUST import these constants from `internal/rawprobe/errcodes.go` rather than hardcoding integers:

| Constant Name | Code | HTTP | Normative Meaning (`2026-07-28`) | Stale Draft Code to Flag |
| :--- | :---: | :---: | :--- | :--- |
| `ErrCodeHeaderMismatch` | `-32020` | `400` | Missing, mismatched, or invalid `Mcp-Method`, `Mcp-Name`, `MCP-Protocol-Version`, `Mcp-Param-*` | `-32001` (`ErrCodeDraftHeaderMismatch`) |
| `ErrCodeMissingRequiredClientCapability` | `-32021` | `400` | Required client capability/extension omitted from `_meta` | `-32003` (`ErrCodeDraftMissingCapability`) |
| `ErrCodeUnsupportedProtocolVersion` | `-32022` | `400` | Unsupported `MCP-Protocol-Version`; carries `supported`/`requested` in `error.data` | `-32004` (`ErrCodeDraftUnsupportedVersion`) |
| `ErrCodeCallbackEndpointError` | `-32027` | JSON-RPC | SEP-3415 Events webhook validation/delivery failure | `-32015` (`ErrCodeDraftCallbackError`) |
| `ErrCodeInvalidParams` | `-32602` | `400` / JSON-RPC | Resource not found (moved from `-32002`), missing `_meta`, invalid/unauthorized `taskId`, non-HTTPS webhook | `-32002` (`ErrCodeDraftResourceNotFound`) |
| `ErrCodeMethodNotFound` | `-32601` | JSON-RPC | Removed/unknown JSON-RPC method (e.g. `tasks/list`, `tasks/result` on `2026-07-28`) | — |
| `ErrCodeRetiredURLElicitationRequired` | `-32042` | Legacy | Retired under `2026-07-28`; flag if emitted when negotiating `2026-07-28`+ | — |

---

## Foundation Risk & Edge-Case Traceability Matrix

| Risk ID | Area & Risk Summary | Covered In Slice(s) |
| :--- | :--- | :--- |
| **FND-RISK-01** | **SSRF / DNS Rebinding Against Telltale Itself:** A malicious MCP server returns `resource_metadata: "http://169.254.169.254/..."`, `http://[::ffff:127.0.0.1]/...`, a `302` redirect to `127.0.0.1`, or a DNS name resolving to RFC 1918 on second lookup (TOCTOU). Must block post-resolution IPs inside `DialContext` on the actual dialed IP, unmap IPv4-mapped IPv6, and disable redirects (`http.ErrUseLastResponse`). | Slice 3 |
| **FND-RISK-02** | **Accidental Network Access in `telltale audit` / `telltale-sweep`:** Importing `internal/rawprobe` or `internal/probe` from `internal/audit` or `cmd/telltale-sweep` would violate the offline static boundary. Enforce package isolation and verify via an import-graph unit test (`TestOfflinePackagesDoNotImportRawProbe`). | Slice 1, Slice 4 |
| **FND-RISK-03** | **Schema `1.3` / SARIF `2.1.0` Regressions:** Changing `SchemaVersion` to `"1.3"` or adding SARIF `properties` could break `check-jsonschema` validation against `sarif-2.1.0.schema.json`, break `presentation.report` on `mode: "probe"`, or alter v1–v7 static fingerprints. | Slice 2 |
| **FND-RISK-04** | **Bearer Token Leakage (`--token-a` / `--token-b`):** Raw tokens, Base64 encodings, or JWT signatures leaking into JSON evidence excerpts, SARIF messages, HTML reports, terminal output, or fatal error diagnostics on `stderr`. Must feed all variants into `RedactionSecrets.Extra` and fail closed with exit `2`. | Slice 4 |
| **FND-RISK-05** | **Silent Era Misclassification or SDK Normalization:** Using Go's `http.Request` default header canonicalization when probing case-sensitive header *values* or raw `Host`, or silently falling back to `2025-11-25` when `--era 2026-07-28` was explicitly requested. | Slice 3 |
| **FND-RISK-06** | **Memory/Hang DoS from Hostile Live Servers:** Infinite response streams, tarpit TCP sockets, or giant error bodies from untrusted endpoints exhausting memory or hanging CI. Enforce per-request timeout, overall `--probe-budget`, TLS handshake/header timeouts, and strict `io.LimitReader` response caps. | Slice 3, Slice 4 |

---

## Proposed Changes (Vertical Slices)

### Slice 1: Spec, Architecture & Agent Boundary Update

- **Depends on:** Current committed v7 + `ENV-*` baseline
- **Parallelizable with:** None (fast doc prerequisite)
- **Implementation checklist:**
  - [x] `[MODIFY]` `docs/SPEC.md` — add Flow D (`telltale probe <url>`), update §3/§5/§6 to document the `audit` (offline) vs `probe` (networked, SSRF-hardened) boundary, Schema `1.3` additive evolution, and `golang.org/x/net` approval.
  - [x] `[MODIFY]` `docs/ARCHITECTURE.md` — index `docs/architecture/live-probe.md` and new packages (`internal/rawprobe`, `internal/probe`, `pkg/schemalint`, `pkg/skillaudit`, `pkg/appaudit`).
  - [x] `[MODIFY]` `AGENTS.md` — update the stop-rule and dependency freeze paragraphs so implementing agents know `telltale probe`, `pkg/{schemalint,skillaudit,appaudit}`, Schema `1.3`, and `golang.org/x/net` are explicitly in scope, while `telltale audit`/`telltale-sweep` stay strictly offline and zero-target-exec.
  - [x] `[CREATE]` `docs/architecture/live-probe.md` — document the `rawprobe.Client` two-tier SSRF contract, finalized `2026-07-28` error codes, era negotiation state machine, `--active-conformance` mutation boundary, and multi-tenant token redaction contract.

#### Verification
```bash
git diff --stat docs/ AGENTS.md
```

---

### Slice 2: Additive Canonical JSON Schema `1.3` & Era-Aware OWASP-Mapped SARIF `2.1.0`

- **Depends on:** Slice 1
- **Parallelizable with:** Slice 3, Slice 5
- **Implementation checklist:**
  - [x] `[MODIFY]` `internal/model/report.go` — bump `SchemaVersion = "1.3"`, add additive enums/fields, update `ScanReport.Sort()`.
  - [x] `[MODIFY]` `internal/model/fingerprint.go` — add `ProbeFingerprint(ruleID, endpoint, surface, anchor string) string` (leaving all existing static fingerprint functions byte-identical).
  - [x] `[MODIFY]` `internal/report/json.go` — allow `Target.Mode == "probe"`, sanitize `Target.Endpoint`/`Target.ProtocolEra`, sanitize new `Finding` & `Mappings` fields while preserving `omitempty` cleanliness on static reports.
  - [x] `[MODIFY]` `internal/report/sarif.go` — emit era, normative level, deprecation milestone, spec refs, check ID, CWE, and OWASP tags into SARIF `2.1.0`-valid `rules[].properties.tags` and `results[].properties`.
  - [x] `[MODIFY]` `internal/report/terminal.go` & `internal/report/templates/report.html.tmpl` — render `Target.Endpoint`, `Target.ProtocolEra`, `Mappings.OWASP`, `Mappings.SpecRefs`, and `NormativeLevel` cleanly (strictly via `html/template` auto-escaping, zero `template.HTML`).
  - [x] `[MODIFY]` existing tests asserting `schema_version == "1.2"` (`internal/report/*_test.go`, `cmd/telltale/*_test.go`, `internal/audit/*_test.go`) to expect `"1.3"`, and add `[FND-RISK-03]` unit tests including offline `check-jsonschema` SARIF validation.

#### Exact Go Contracts (`internal/model/report.go`)

```go
const SchemaVersion = "1.3"

type ProtocolEra string

const (
	Era20251125 ProtocolEra = "2025-11-25"
	Era20260728 ProtocolEra = "2026-07-28"
	Era2027Draft ProtocolEra = "2027-draft"
)

type NormativeLevel string

const (
	NormativeMUST       NormativeLevel = "MUST"
	NormativeSHOULD     NormativeLevel = "SHOULD"
	NormativeDeprecated NormativeLevel = "Deprecated"
)
```

Additive `Family` constants:
```go
const (
	FamilyHTTPConformance Family = "http_conformance"
	FamilyAuthSecurity    Family = "auth_security"
	FamilySchemaHygiene   Family = "schema_hygiene"
	FamilySkillSecurity   Family = "skill_security"
	FamilyAppSecurity     Family = "app_security"
	FamilyExtensionSec    Family = "extension_security"
)
```

Additive `EvidenceSource` constants:
```go
const (
	SourceRawProbe   EvidenceSource = "raw-probe"
	SourceSchemaLint EvidenceSource = "schemalint"
	SourceSkillAudit EvidenceSource = "skillaudit"
	SourceAppAudit   EvidenceSource = "appaudit"
	SourceH2Stdio    EvidenceSource = "h2-stdio"
)
```

Additive fields on existing structs (strictly `omitempty` so static reports omit them when unused):
```go
type Target struct {
	RepoName    string      `json:"repo_name"`
	Mode        string      `json:"mode"` // "static" | "verify" | "probe"
	Languages   []string    `json:"languages"`
	Image       *Image      `json:"image"`
	Endpoint    string      `json:"endpoint,omitempty"`     // Canonical probe URL (userinfo/query stripped)
	ProtocolEra ProtocolEra `json:"protocol_era,omitempty"` // Negotiated or forced MCP era
}

type Finding struct {
	// ... existing 17 fields unchanged ...
	Era                  ProtocolEra    `json:"era,omitempty"`
	NormativeLevel       NormativeLevel `json:"normative_level,omitempty"`
	DeprecationMilestone string         `json:"deprecation_milestone,omitempty"` // e.g., "SEP-2596/2027-03-30"
}

type Mappings struct {
	CWE      []string `json:"cwe"`
	OWASP    []string `json:"owasp,omitempty"`     // e.g., "MCP01", "MCP07", "AST02"
	SpecRefs []string `json:"spec_refs,omitempty"` // e.g., "SEP-2243", "RFC-9728"
	CheckID  string   `json:"check_id,omitempty"`  // e.g., "HTTP-04", "AUTH-01", "SCH-01"
}
```

#### Implementation Details
1. **Deterministic sorting (`ScanReport.Sort()`):** Also sort `f.Mappings.OWASP` and `f.Mappings.SpecRefs` lexicographically (`slices.Sort`) alongside `f.Mappings.CWE`.
2. **Presentation validation (`internal/report/json.go`):**
   - Accept `Target.Mode` in `{"static", "verify", "probe"}`.
   - When `Target.Mode == "probe"`: allow `Target.RepoName == ""` (skip repository basename validation), require non-empty sanitized `Target.Endpoint`, allow empty `Target.Languages` (`[]`).
   - Sanitize `Target.Endpoint`, `Target.ProtocolEra`, `Finding.Era`, `Finding.NormativeLevel`, `Finding.DeprecationMilestone`, `Mappings.CheckID`, `Mappings.OWASP`, and `Mappings.SpecRefs` through `p.ident` / `p.text`.
3. **SARIF `2.1.0` schema compliance (`internal/report/sarif.go`):**
   - On each `sarifRule`, add optional `Properties *sarifRuleProperties` (`json:"properties,omitempty"`) containing `Tags []string` (`json:"tags,omitempty"`) populated with CWEs, OWASP IDs, SpecRefs, `era:<era>`, and `normative:<level>` when present.
   - On each `sarifResult.Properties`, emit `era`, `normative_level`, `deprecation_milestone`, `check_id`, `owasp` (comma-joined), and `spec_refs` (comma-joined) only when non-empty.
   - Never use `message.markdown`. Keep `Locations` omitted when `f.Location == nil` (probe findings have `Location: nil`, matching existing runtime POISON findings).
4. **Fingerprint contract (`internal/model/fingerprint.go`):**
   - `ProbeFingerprint(ruleID, endpoint, surface, anchor string) string`: SHA-256 hex over `ruleID + "\x00" + endpoint + "\x00" + surface + "\x00" + anchor`. Never include ephemeral timestamps, request IDs, or bearer tokens.

#### Verification
```bash
CGO_ENABLED=1 go test -race -count=1 ./internal/model/... ./internal/report/... ./internal/audit/... ./cmd/telltale/...
bash scripts/check-acceptance.sh ./internal/report TestSARIFSchema
golangci-lint run ./...
```

---

### Slice 3: SSRF-Hardened Raw HTTP/MCP Wire Client (`internal/rawprobe`)

- **Depends on:** Slice 1
- **Parallelizable with:** Slice 2, Slice 5
- **Implementation checklist:**
  - [x] `[CREATE]` `internal/rawprobe/errcodes.go` — finalized `2026-07-28` + stale draft JSON-RPC error code constants and classification helpers.
  - [x] `[CREATE]` `internal/rawprobe/ssrf.go` — `IsBlockedAddr(netip.Addr) bool` and `NewHardenedDialer(allowPrivate bool, dialer *net.Dialer) DialFunc` implementing dial-time DNS resolution + IPv4-mapped IPv6 unmapping + blocked-CIDR rejection.
  - [x] `[CREATE]` `internal/rawprobe/client.go` — `Client`, `Config`, `Request`, `Response`, `Do(ctx, Request)`, `DoSecondary(ctx, Request)`, `PostJSONRPC(ctx, RPCRequest)`, non-following redirects (`http.ErrUseLastResponse`), strict response size caps, exact `req.Host` override, raw header injection.
  - [x] `[CREATE]` `internal/rawprobe/negotiate.go` — `NegotiateEra(ctx, client, forcedEra)` implementing `2026-07-28` `server/discover` probe with `2025-11-25` `initialize` fallback.
  - [x] `[CREATE]` `internal/rawprobe/client_test.go` — exhaustive offline `httptest` tests covering `[FND-RISK-01]`, `[FND-RISK-05]`, `[FND-RISK-06]`.

#### Exact Go Contracts (`internal/rawprobe`)

```go
package rawprobe

type Config struct {
	TargetURL          string        // Primary MCP endpoint (http:// or https://)
	AllowPrivateTarget bool          // Primary target only; secondary URLs NEVER allow private IPs
	RequestTimeout     time.Duration // Default 10s
	MaxResponseBytes   int64         // Default 2 << 20 (2 MiB)
	UserAgent          string        // Default "telltale/<version>"
	TLSConfig          *tls.Config   // Optional; used by offline httptest.NewTLSServer tests
	// Test-only dial hooks (nil in production); allow offline httptest suites to test secondary URLs safely.
	PrimaryDialContext   func(ctx context.Context, network, addr string) (net.Conn, error)
	SecondaryDialContext func(ctx context.Context, network, addr string) (net.Conn, error)
}

type Request struct {
	Method          string
	URL             string      // Defaults to client primary TargetURL when empty
	HostOverride    string      // Sets http.Request.Host verbatim (for DNS rebinding probes)
	Headers         http.Header // Exact headers; nil map sends no Origin/Mcp-* unless explicitly set
	RawHeaders      [][2]string // Optional exact-key/exact-value headers bypassing CanonicalMIMEHeaderKey if needed
	Body            []byte
	MaxResponseBytes int64      // Per-request override (e.g., 5120 for CIMD 5 KiB cap); 0 uses client default
}

type Response struct {
	StatusCode int
	Headers    http.Header
	Body       []byte
	Truncated  bool
	Duration   time.Duration
}

type RPCRequest struct {
	JSONRPC string `json:"jsonrpc"` // Always "2.0"
	ID      any    `json:"id,omitempty"`
	Method  string `json:"method"`
	Params  any    `json:"params,omitempty"`
}

type RPCError struct {
	Code    int             `json:"code"`
	Message string          `json:"message"`
	Data    json.RawMessage `json:"data,omitempty"`
}

type RPCResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   *RPCError       `json:"error,omitempty"`
}

type EraNegotiation struct {
	Era               model.ProtocolEra
	FallbackUsed      bool
	DiscoverResult    json.RawMessage // Populated on 2026-07-28+
	InitializeResult  json.RawMessage // Populated on 2025-11-25
	SessionID         string          // Populated only on 2025-11-25
	SupportedVersions []string        // Extracted from -32022 error.data.supported if returned
	StaleErrorCode    int             // Non-zero if server emitted draft -32004 instead of -32022
}
```

#### Implementation Details
1. **Hardened `DialContext` (`ssrf.go`):**
   - Resolve host via `net.DefaultResolver.LookupNetIP(ctx, "ip", host)`.
   - For every resolved `ip`, call `ip = ip.Unmap()` (defeats `::ffff:127.0.0.1` bypasses).
   - `IsBlockedAddr(ip)` returns `true` for: `!ip.IsValid()`, `ip.IsLoopback()`, `ip.IsPrivate()`, `ip.IsLinkLocalUnicast()`, `ip.IsLinkLocalMulticast()`, `ip.IsMulticast()`, `ip.IsUnspecified()`, CGNAT `100.64.0.0/10`, documentation/benchmark ranges (`192.0.2.0/24`, `198.18.0.0/15`), IPv6 ULA (`fc00::/7`), and `0.0.0.0/8`.
   - If `!allowPrivate` and **any** resolved IP is blocked (fail-closed on dual-homed DNS!), return a typed `*BlockedAddressError` without opening a socket.
   - Dial the validated literal IP address directly (`net.JoinHostPort(selectedIP.String(), port)`) so DNS cannot rebind between check and connect!
   - Separate `http.Transport` instances for `primaryHTTP` (respects `AllowPrivateTarget`) and `secondaryHTTP` (**always** `allowPrivate = false`, `DisableKeepAlives: true`, `CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }`).
2. **Header fidelity (`client.go`):**
   - Never auto-inject `Origin`, `Mcp-Session-Id`, `Mcp-Method`, `Mcp-Name`, or `MCP-Protocol-Version` inside `Do()`. Callers control every single header explicitly.
   - Never retry 4xx/5xx responses automatically.
   - Read at most `limit + 1` bytes via `io.LimitReader(resp.Body, limit+1)`; if `len > limit`, truncate to `limit` and set `Response.Truncated = true`.
3. **Era Negotiation (`negotiate.go`):**
   - If `forcedEra == ""` or `"auto"`:
     1. Send `POST` `server/discover` with `Content-Type: application/json`, `Accept: application/json`, `MCP-Protocol-Version: 2026-07-28`, `Mcp-Method: server/discover`.
     2. If HTTP `200` and valid JSON-RPC `result` (no `error`): return `Era20260728` + `DiscoverResult`.
     3. If HTTP `401` (auth required before discovery): record `Era20260728` tentatively if `MCP-Protocol-Version` response header or `WWW-Authenticate` indicates 2026-07-28, or retry with `--token-a` if supplied!
     4. If JSON-RPC error `-32022` (or draft `-32004`), `-32601`, or HTTP `404`/`400` indicating unsupported `server/discover`: fall back to `2025-11-25` `initialize` (`protocolVersion: "2025-11-25"`, `clientInfo: {name: "telltale", version: ...}`, `capabilities: {}`) and capture `Mcp-Session-Id` if returned.
   - If `forcedEra` is explicit (`2025-11-25`, `2026-07-28`, `2027-draft`): use that era strictly without silent fallback.

#### Verification
```bash
CGO_ENABLED=1 go test -race -count=1 -v ./internal/rawprobe/...
golangci-lint run ./internal/rawprobe/...
```

---

### Slice 4: `telltale probe` CLI Surface, Token Hygiene & Runner Orchestrator

- **Depends on:** Slice 2, Slice 3
- **Parallelizable with:** Slice 5
- **Implementation checklist:**
  - [ ] `[CREATE]` `internal/config/probe.go` & `internal/config/probe_test.go` — parse & validate `telltale probe <url> [flags]`, resolve `--token-{a,b}` / `--token-{a,b}-env` / `--token-{a,b}-file`, sanitize target URL (strip userinfo/query for report display), build redaction secret variants.
  - [ ] `[MODIFY]` `internal/config/config.go` — dispatch `telltale probe` and update `topLevelHelp` (`telltale help probe`, `telltale probe --help`).
  - [ ] `[CREATE]` `internal/probe/types.go` — `Check`, `CheckContext`, `CheckResult`, `Status` (`completed` | `skipped_opt_in` | `inconclusive`), `ProbeReportBuilder`.
  - [ ] `[CREATE]` `internal/probe/runner.go` — budget-enforced deterministic check runner assembling `model.ScanReport` (`Mode: "probe"`, `SchemaVersion: "1.3"`), applying telltale's existing policy gate and exit-code precedence (`2 > 1 > 3 > 0`).
  - [ ] `[CREATE]` `internal/probe/runner_test.go` — offline `httptest` runner tests, `--strict` exit-3 semantics, token redaction fail-closed test (`[FND-RISK-04]`), and import-graph isolation test (`[FND-RISK-02]` verifying `internal/audit` and `cmd/telltale-sweep` never import `internal/rawprobe` or `internal/probe`).
  - [ ] `[CREATE]` `cmd/telltale/probe.go` & `[MODIFY]` `cmd/telltale/main.go` — wire `telltale probe` through signal handling, atomic `report.Publish`, and fail-closed redaction on `stderr`.

#### Exact CLI Surface (`telltale probe <url> [flags]`)

| Flag | Default | Validation & Semantics |
| :--- | :--- | :--- |
| `<url>` (positional) | required | Must be `http://` or `https://` with non-empty host, no userinfo, no fragment. Flags may precede or follow `<url>`. |
| `--era` | `auto` | One of `auto`, `2025-11-25`, `2026-07-28`, `2027-draft`. Invalid value exits `2`. |
| `--active-conformance` | `false` | Gates all state-creating / mutating probes (task entropy sampling, MRTR replay, webhook harness, DPoP negative matrix). Default scan is strictly read-only. |
| `--allow-private-target` | `false` | Allows loopback/RFC1918 on the **primary target URL only**; never relaxes secondary SSRF blocking. |
| `--token-a` / `--token-a-env` / `--token-a-file` | `""` | Principal A Bearer token (mutually exclusive; trimmed of trailing `\r\n` for file; max 16 KiB; non-empty if flag passed). |
| `--token-b` / `--token-b-env` / `--token-b-file` | `""` | Principal B Bearer token for multi-tenant differential tests (same rules; requires Principal A to also be set, else exit `2`). |
| `--timeout` | `10s` | Per-HTTP-request timeout (positive Go duration). |
| `--probe-budget` | `2m` | Total wall-clock probe budget (positive Go duration). |
| `--json`, `--sarif`, `--html`, `--no-color` | `""` / `false` | Identical atomic publication contract as `telltale audit`. |
| `--fail-on`, `--verified-only`, `--strict` | `high` / `false` / `false` | Identical policy gate; `--strict` exits `3` on `inconclusive` probes (transport/timeout/parse failure), NOT on `skipped_opt_in` (`--active-conformance` / `--token-b` omitted). |

#### Token Redaction Variant Builder (`internal/config/probe.go`)
For each supplied token `T` (if `len(T) >= 6`), `RedactedProbeSecrets()` returns:
1. `T` verbatim
2. `base64.StdEncoding.EncodeToString([]byte(T))` and `base64.RawURLEncoding.EncodeToString([]byte(T))`
3. `url.QueryEscape(T)`
4. If `T` has 3 dot-separated JWT segments (`h.p.s`) and `len(s) >= 8`: the signature segment `s` and payload segment `p`

Pass this slice into `report.RedactionSecrets{Extra: cfg.RedactedProbeSecrets()}` for Terminal, JSON, SARIF, HTML, AND `stderr` error reporting!

#### Verification
```bash
CGO_ENABLED=1 go test -race -count=1 ./internal/config/... ./internal/probe/... ./cmd/telltale/...
golangci-lint run ./...
```

---

### Slice 5: Public Offline Analyzer Contract (`pkg/`)

- **Depends on:** Slice 2
- **Parallelizable with:** Slice 3, Slice 4
- **Implementation checklist:**
  - [ ] `[CREATE]` `pkg/linttypes/types.go` — tiny zero-dependency shared result contract (`Finding`, `Severity`, `Location`, `Evidence`) OR keep each `pkg/{schemalint,skillaudit,appaudit}` completely self-contained with matching field shapes (prefer tiny `pkg/linttypes` so CI callers importing multiple `pkg/*` packages get one unified `Finding` type!).
  - [ ] `[CREATE]` `internal/rules/pkg_adapter.go` — deterministic adapter converting `linttypes.Finding` into `model.Finding` (applying catalog metadata, `OriginStatic` vs `OriginRuntime`, `StaticStatus`, `DynamicStatus`, `Fingerprint`, `Era`, `NormativeLevel`, `Mappings`).
  - [ ] `[CREATE]` `internal/rules/pkg_adapter_test.go` — verify deterministic sorting, fingerprint stability, and zero `internal/` imports inside `pkg/...` via `go/parser` import test.

#### Exact Contract (`pkg/linttypes/types.go`)

```go
package linttypes

type Severity string

const (
	SeverityCritical Severity = "critical"
	SeverityHigh     Severity = "high"
	SeverityMedium   Severity = "medium"
	SeverityLow      Severity = "low"
	SeverityInfo     Severity = "info"
)

// Finding is the pure-Go, zero-internal-dependency output emitted by
// pkg/schemalint, pkg/skillaudit, and pkg/appaudit for CI reuse.
type Finding struct {
	RuleID         string   // Canonical telltale ID, e.g. "SCHEMA-REMOTE-REF"
	CheckID        string   // Report check code, e.g. "SCH-01"
	Severity       Severity
	Deterministic  bool     // true -> StaticStatus=proven; false -> StaticStatus=suspected
	Title          string
	Summary        string
	Remediation    string
	Surface        string   // Tool name, resource URI, or relative file path
	FieldPath      string   // JSON pointer, frontmatter key, or HTML element/attr anchor
	Line           int      // Optional 1-based line (0 if wire-only)
	Detail         string
	Excerpt        string
	CWE            []string
	OWASP          []string
	SpecRefs       []string
	NormativeLevel string   // "MUST" | "SHOULD" | "Deprecated"
}
```

#### Verification
```bash
CGO_ENABLED=1 go test -race -count=1 ./pkg/... ./internal/rules/...
golangci-lint run ./...
```

---

## Foundation Release Gate

Before starting [PLAN_P0.md](PLAN_P0.md), every gate below must be green:
- [ ] `CGO_ENABLED=1 go build -o bin/telltale ./cmd/telltale && CGO_ENABLED=1 go build -o bin/telltale-sweep ./cmd/telltale-sweep`
- [ ] `CGO_ENABLED=1 go test -race -count=1 ./...`
- [ ] `golangci-lint fmt ./... && golangci-lint run ./...`
- [ ] `bash scripts/check-acceptance.sh ./internal/report TestSARIFSchema`
- [ ] `bash scripts/check-acceptance.sh ./cmd/telltale TestStaticE2E`
- [ ] `bash scripts/check-acceptance.sh ./cmd/telltale TestHeldOutCorpus`
- [ ] `bash scripts/check-test-diff.sh`
