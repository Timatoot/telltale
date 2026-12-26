# Live HTTP/MCP Probing & Reporting — Architecture & Contracts

This document specifies the v8 networked `telltale probe <url>` boundary defined by [PLAN_FOUNDATION.md](../PLAN_FOUNDATION.md): the raw HTTP/MCP wire client (`internal/rawprobe`), two-tier dial-time SSRF defense, finalized `2026-07-28` error codes, era negotiation state machine, read-only vs `--active-conformance` mutation boundary, multi-tenant token redaction, Schema `1.3` probe reports, and the shared public offline analyzer contracts (`pkg/*`).

> **Boundary:** Live network access exists **only** behind `telltale probe <url>` (`internal/rawprobe`, `internal/probe`, `internal/config/probe.go`, `cmd/telltale/probe.go`). `telltale audit`, `telltale audit --verify`, `telltale-sweep`, and all offline static packages remain strictly offline with zero network access and zero target code execution. All `rawprobe`/`probe` tests run 100% offline against `httptest.NewServer` / `httptest.NewTLSServer` using test-only dial hooks.

---

## 1. Offline Audit vs Networked Probe Boundary

* **Offline surface:** `cmd/telltale` audit flow, `cmd/telltale-sweep`, `internal/audit`, `internal/ingest`, `internal/extract`, `internal/opengrep`, `internal/rules`, `internal/model`, `internal/report`, and `pkg/*` analyzers must never open network sockets, execute target code, or import `internal/rawprobe` / `internal/probe`. `telltale audit --verify` stays `stdio`-only inside `--network=none` Rootless Podman containers.
* **Networked surface:** `cmd/telltale/probe.go`, `internal/config/probe.go`, `internal/probe`, and `internal/rawprobe` are the only code allowed to construct outbound HTTP clients or fetch remote URLs. Probe tests are hermetic (`httptest` only; zero external internet calls).
* **Enforced isolation (`FND-RISK-02`):** `TestOfflinePackagesDoNotImportRawProbe` parses package imports to prove `internal/audit` and `cmd/telltale-sweep` never import `internal/rawprobe` or `internal/probe`. Any future import-graph regression fails the unit suite.
* **Public analyzers:** `pkg/linttypes`, `pkg/schemalint`, `pkg/skillaudit`, and `pkg/appaudit` are pure-Go, deterministic, and free of `internal/` imports, network calls, and subprocess execution. They run on both offline repository snapshots and live probe wire payloads.

---

## 2. CLI Surface & Execution Model (`telltale probe <url>`)

`telltale probe <url> [flags]` is a subcommand of `cmd/telltale`. Flags may precede or follow `<url>`; `telltale help probe` and `telltale probe --help` print usage to `stdout` and exit `0`. Missing/invalid flags or positional arguments write diagnostics to `stderr` and exit `2`.

### 2.1 Positional URL & Flags

| Flag / Argument | Default | Validation & Semantics |
| :--- | :--- | :--- |
| `<url>` (positional) | required | Must parse as `http://` or `https://` with non-empty host, no userinfo, and no fragment. Query parameters are stripped from the displayed/reported target URL. |
| `--era` | `auto` | One of `auto`, `2025-11-25`, `2026-07-28`, `2027-draft`; any other value exits `2`. Explicit eras never silently fall back. |
| `--active-conformance` | `false` | Gates all state-creating / mutating probes (task entropy sampling, MRTR replay, webhook harness, DPoP negative matrix, active CIMD negative probes, etc.). Default schedule is strictly read-only. |
| `--allow-private-target` | `false` | Allows loopback/RFC 1918/private addresses on the **primary target URL only**; secondary server-supplied URLs remain strictly blocked. |
| `--token-a` / `--token-a-env` / `--token-a-file` | `""` | Principal A bearer token. The three sources are mutually exclusive; passing an empty value or an unset env/file exits `2`. File values trim trailing `\r\n`. Max 16 KiB. |
| `--token-b` / `--token-b-env` / `--token-b-file` | `""` | Principal B bearer token for multi-tenant differential checks (same rules). Requires Principal A to also be configured, else exit `2`. |
| `--elicitation-tool` | `""` | Explicit read-only elicitation tool name for active MRTR `requestState` probes (`--active-conformance`). Must be non-empty when supplied. |
| `--timeout` | `10s` | Positive Go duration; per-HTTP-request timeout. |
| `--probe-budget` | `2m` | Positive Go duration; total wall-clock probe budget across the run. |
| `--task-tool` | `""` | Explicit tool name for active task sampling. Rejects empty, control-character, or >256-byte values with exit `2`. Bypasses automatic `tools/list` safe-tool selection. |
| `--task-sample-count` | `16` | Active task sampling count bounded to `[10, 30]`; values outside the bounds exit `2`. |
| `--json`, `--sarif`, `--html`, `--no-color` | `""` / `false` | Identical distinct-path, staging, atomic-publication, and rollback contract as `telltale audit`. |
| `--fail-on`, `--verified-only`, `--strict` | `high` / `false` / `false` | Same policy gate and severity threshold as `telltale audit`; probe-specific `--strict` semantics below. |

### 2.2 Probe Statuses & Exit Codes

Every scheduled check records one status: `completed` (with zero or more findings or clean observations), `skipped_opt_in` (disabled by an opt-in flag such as `--active-conformance` or missing `--token-b`), or `inconclusive` (timeout, transport/TLS error, truncated or malformed response, or unparseable protocol data). Inconclusive checks never produce confirmed findings.

| Exit Code | Meaning | Conditions |
| :--- | :--- | :--- |
| `0` | Pass | Probe completed, artifacts written, no gating findings, and (if `--strict`) zero `inconclusive` executed probes; or a help query printed to `stdout`. |
| `1` | Policy Violation | One or more gating findings. Live wire findings use `origin: "runtime"`, `static_status: "none"`, `dynamic_status: "confirmed"`, so they gate under both default policy and `--verified-only`. |
| `2` | Fatal Execution Error | Invalid flags/URL/era/token configuration, `SIGINT`/`SIGTERM`, fail-closed output redaction abort, artifact publication/write failure, or unhandled internal error. Never exits `0`. |
| `3` | Strict Probe Failure | Only with `--strict`: any executed probe ended `inconclusive`. Disabled opt-in suites (`skipped_opt_in`) do **not** trigger exit `3`. |

* **Precedence:** `2` > `1` > `3` > `0`.
* Target misbehavior (connection refused, TLS failure, timeout, malformed JSON-RPC, truncated body) maps to `inconclusive` — never exit `2` — and only becomes exit `3` under `--strict`.

---

## 3. Raw HTTP/MCP Wire Client (`internal/rawprobe`)

`rawprobe.Client` is a dedicated raw `net/http` probing client, **not** an auto-normalizing MCP SDK. It preserves wire-level bytes/headers required to probe case-sensitive header values, raw `Host`, malformed/upstream behavior, and stateless protocol handling.

### 3.1 Configuration Contract

```go
type Config struct {
	TargetURL            string        // Primary MCP endpoint (http:// or https://)
	AllowPrivateTarget   bool          // Primary target only; secondary URLs NEVER allow private IPs
	RequestTimeout       time.Duration // Default 10s
	MaxResponseBytes     int64         // Default 2 << 20 (2 MiB)
	UserAgent            string        // Default "telltale/<version>"
	TLSConfig            *tls.Config   // Optional; used by offline httptest.NewTLSServer tests
	PrimaryDialContext   func(ctx context.Context, network, addr string) (net.Conn, error)
	SecondaryDialContext func(ctx context.Context, network, addr string) (net.Conn, error)
}
```

`PrimaryDialContext` and `SecondaryDialContext` are **test-only hooks** (nil in production) that let offline `httptest` suites exercise secondary URL fetching safely while still validating the hardened dialer behavior. `TLSConfig` exists for `httptest.NewTLSServer` trust roots.

### 3.2 Request/Response & Header Fidelity

```go
type Request struct {
	Method           string
	URL              string      // Defaults to client primary TargetURL when empty
	HostOverride     string      // Sets http.Request.Host verbatim (for DNS rebinding probes)
	Headers          http.Header // Exact headers; nil sends no Origin/Mcp-* unless explicitly set
	RawHeaders       [][2]string // Optional exact-key/exact-value headers bypassing CanonicalMIMEHeaderKey
	Body             []byte
	MaxResponseBytes int64       // Per-request override (e.g., 5120 for CIMD 5 KiB cap); 0 uses client default
	SkipBody         bool        // Stop after reading response headers (e.g., open SSE probes)
}

type Response struct {
	StatusCode int
	Headers    http.Header
	Body       []byte
	Truncated  bool
	Duration   time.Duration
}
```

* **No implicit headers:** `Do()` never auto-injects `Origin`, `Mcp-Session-Id`, `Mcp-Method`, `Mcp-Name`, or `MCP-Protocol-Version`. Callers explicitly control every header.
* **Exact header/Host control:** `HostOverride` sets `http.Request.Host` verbatim; `RawHeaders` allow exact header-key spelling/value fidelity where Go canonicalization would mask a probe.
* **No automatic redirect following:** Redirects are never followed (`CheckRedirect` returns `http.ErrUseLastResponse`), so a hostile `3xx` to a private/loopback address cannot turn into SSRF and probes can inspect the `3xx` response itself.
* **No automatic retries:** `4xx`/`5xx` responses are returned once, never retried.
* **Bounded bodies (`FND-RISK-06`):** Reads use `io.LimitReader(resp.Body, limit+1)` where `limit` is `Request.MaxResponseBytes` or `Config.MaxResponseBytes`. If more than `limit` bytes are available, the body is truncated to exactly `limit` bytes and `Response.Truncated = true` (callers treat truncated protocol bodies as `inconclusive` when full parse is required).
* **Timeouts & budget:** Per-request timeout (`Config.RequestTimeout`, default `10s`) covers DNS/TCP/TLS/headers/body; TLS handshakes and header waits are bounded; the runner enforces the overall `--probe-budget` via context cancellation. Tarpit/infinite streams cannot hang or exhaust memory.
* **JSON-RPC helpers:** `PostJSONRPC` encodes `RPCRequest` (`jsonrpc: "2.0"`, `id`, `method`, optional `params`) and decodes `RPCResponse` (`jsonrpc`, raw `id`, raw `result`, optional `*RPCError {code, message, data}`) while preserving raw `result`/`data` bytes for era negotiation and evidence.

---

## 4. Two-Tier SSRF Contract (`FND-RISK-01`)

`internal/rawprobe` separates primary user-supplied targets from server-supplied secondary URLs with two independent `http.Transport` instances (`primaryHTTP` and `secondaryHTTP`) and separate hardened dialers.

| Tier | Used For | Private/loopback addresses | Redirects | Keep-alives |
| :--- | :--- | :--- | :--- | :--- |
| **Primary** (`Do`) | User-supplied `<url>` and paths on that same origin | Blocked by default; allowed **only** with `--allow-private-target` | Never followed (`http.ErrUseLastResponse`) | Normal bounded transport |
| **Secondary** (`DoSecondary`) | Any server-supplied URL: `resource_metadata`, authorization-server metadata, CIMD documents, Server Cards, AI Catalog entries, cross-domain hops, and any redirect target | **Always blocked; zero CLI override** | Never followed (`http.ErrUseLastResponse`) | Disabled (`DisableKeepAlives: true`) |

Secondary lookups must call `DoSecondary`, never `Do`, even when `--allow-private-target` is set.

### 4.1 Dial-Time Validation (`internal/rawprobe/ssrf.go`)

`IsBlockedAddr(netip.Addr) bool` returns `true` for:

* invalid addresses and any interface-scoped (zoned) address (`ip.Zone() != ""`), loopback (`127.0.0.0/8`, `::1`), private/RFC 1918 (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`) and IPv6 ULA (`fc00::/7`) via `IsPrivate`;
* link-local unicast/multicast (`169.254.0.0/16`, `fe80::/10`) and multicast;
* unspecified (`0.0.0.0/8`, `::`);
* CGNAT (`100.64.0.0/10`);
* IETF protocol, documentation, discard, reserved/broadcast, benchmarking, and NAT64 ranges (`192.0.0.0/24`, `192.0.2.0/24`, `198.18.0.0/15`, `198.51.100.0/24`, `203.0.113.0/24`, `240.0.0.0/4`, `100::/64`, `2001:db8::/32`, `64:ff9b::/96`, `64:ff9b:1::/48`).

Hardened dial sequence (`NewHardenedDialer(allowPrivate bool, dialer *net.Dialer)`), executed on **every** dial:

1. Resolve the host via `net.DefaultResolver.LookupNetIP(ctx, "ip", host)`.
2. For every resolved IP, call `ip = ip.Unmap()` to defeat IPv4-mapped IPv6 bypasses such as `::ffff:127.0.0.1`.
3. If `!allowPrivate` and **any** resolved IP is blocked (fail-closed on dual-homed DNS), return a typed `*BlockedAddressError` **without opening a socket**.
4. Select a validated resolved IP and dial its literal address directly via `net.JoinHostPort(selectedIP.String(), port)`. DNS is never consulted again between validation and connect, defeating DNS rebinding/TOCTOU.
5. Secondary dialers always set `allowPrivate = false`; primary dialers pass `Config.AllowPrivateTarget`.

`*BlockedAddressError` is a typed error so probes can distinguish SSRF policy rejection from ordinary transport failures and report it as an observed blocking behavior rather than an internal crash.

---

## 5. Finalized `2026-07-28` Wire Error Codes (`internal/rawprobe/errcodes.go`)

All probes across Foundation, P0, P1, and P2 **must import these constants** from `internal/rawprobe/errcodes.go` rather than hardcoding integers. Stale draft codes are retained only for detection/flagging.

| Constant Name | Code | HTTP | Normative Meaning (`2026-07-28`) | Stale Draft Code to Flag |
| :--- | :---: | :---: | :--- | :--- |
| `ErrCodeHeaderMismatch` | `-32020` | `400` | Missing, mismatched, or invalid `Mcp-Method`, `Mcp-Name`, `MCP-Protocol-Version`, `Mcp-Param-*` | `-32001` (`ErrCodeDraftHeaderMismatch`) |
| `ErrCodeMissingRequiredClientCapability` | `-32021` | `400` | Required client capability/extension omitted from `_meta` | `-32003` (`ErrCodeDraftMissingCapability`) |
| `ErrCodeUnsupportedProtocolVersion` | `-32022` | `400` | Unsupported `MCP-Protocol-Version`; carries `supported`/`requested` in `error.data` | `-32004` (`ErrCodeDraftUnsupportedVersion`) |
| `ErrCodeCallbackEndpointError` | `-32027` | JSON-RPC | SEP-3415 Events webhook validation/delivery failure | `-32015` (`ErrCodeDraftCallbackError`) |
| `ErrCodeInvalidParams` | `-32602` | `400` / JSON-RPC | Resource not found (moved from `-32002`), missing `_meta`, invalid/unauthorized `taskId`, non-HTTPS webhook | `-32002` (`ErrCodeDraftResourceNotFound`) |
| `ErrCodeMethodNotFound` | `-32601` | JSON-RPC | Removed/unknown JSON-RPC method (e.g., `tasks/list`, `tasks/result` on `2026-07-28`) | — |
| `ErrCodeRetiredURLElicitationRequired` | `-32042` | Legacy | Retired under `2026-07-28`; flag if emitted when negotiating `2026-07-28`+ | — |

Classification helpers identify stale draft codes and expose their normative replacements; emitting a stale draft code where `2026-07-28` requires the finalized code is itself a finding (e.g., `HTTP-STALE-DRAFT-ERROR-CODE`, `EXT-*` drift checks).

---

## 6. Protocol Era Negotiation State Machine (`internal/rawprobe/negotiate.go`)

Supported eras: `2025-11-25` (`Era20251125`), `2026-07-28` (`Era20260728`, stateless HTTP-native target era), and `2027-draft` (`Era2027Draft`, watchlist/forced era).

```go
func NegotiateEra(ctx context.Context, client *Client, forcedEra model.ProtocolEra) (EraNegotiation, error)

type EraNegotiation struct {
	Era                  model.ProtocolEra
	FallbackUsed         bool
	AuthRequired         bool            // True when discovery/initialize returned HTTP 401
	AuthChallengeHeaders http.Header     // Cloned headers from the 401 challenge response
	DiscoverResult       json.RawMessage // Populated on 2026-07-28+
	InitializeResult     json.RawMessage // Populated on 2025-11-25
	SessionID            string          // Populated only on 2025-11-25
	SupportedVersions    []string        // Extracted from -32022 error.data.supported if returned
	StaleErrorCode       int             // Non-zero if server emitted draft -32004 instead of -32022
}
```

### 6.1 `--era auto` (Default)

1. **Discover (`2026-07-28`):** Send `POST` to the target with body `{"jsonrpc":"2.0","id":1,"method":"server/discover"}`, headers `Content-Type: application/json`, `Accept: application/json`, `MCP-Protocol-Version: 2026-07-28`, and `Mcp-Method: server/discover`. Do not send a session header. Attach `Authorization: Bearer <token-a>` when supplied.
2. **Success:** HTTP `200` with valid JSON-RPC response carrying `result` and no `error` → return `Era20260728`, `FallbackUsed: false`, populated `DiscoverResult`.
3. **Auth challenge (`401`):** Record `AuthRequired: true` and `AuthChallengeHeaders` alongside tentative `Era20260728` when the response `MCP-Protocol-Version` header or `WWW-Authenticate` challenge indicates `2026-07-28` — or when both `server/discover` and fallback `initialize` return `401`. In `internal/probe`, an auth-challenged target still runs checks that do not require authenticated discovery (`AUTH-*`, unauthenticated `HTTP-*`, etc.); checks marked `RequiresDiscovery: true` record `skipped_opt_in` when `--token-a` was omitted, or `inconclusive` when a supplied `--token-a` was rejected with `401`. Do not silently fall back from a forced era.
4. **Legacy fallback triggers:** JSON-RPC error `-32022` (or stale draft `-32004`, recording `StaleErrorCode = -32004` and extracting `SupportedVersions` from `error.data.supported` when present), JSON-RPC `-32601`, or HTTP `404` / `405` (or a `400` indicating unsupported `server/discover`) → fall back to `2025-11-25`.
5. **Initialize fallback (`2025-11-25`):** Send `POST` JSON-RPC `initialize` with `params: {"protocolVersion":"2025-11-25","clientInfo":{"name":"telltale","version":"<version>"},"capabilities":{}}` and `Accept: application/json, text/event-stream` as appropriate. On success return `Era20251125`, `FallbackUsed: true`, populated `InitializeResult`, and `SessionID` from the `Mcp-Session-Id` response header when present. Legacy session headers are only populated on `2025-11-25`; `2026-07-28` is stateless and never echoes `Mcp-Session-Id`.
6. **Errors:** If neither path succeeds, return a typed error so the runner records `inconclusive` (or exit `2` only for explicit invalid `--era` flags), never a fabricated era.

### 6.2 Explicit `--era` Override (`FND-RISK-05`)

An explicit `--era 2025-11-25 | 2026-07-28 | 2027-draft` is enforced strictly with **no silent fallback**:

* `2025-11-25` probes the legacy `initialize` path (`FallbackUsed: false`).
* `2026-07-28` requires the `server/discover`/stateless contract; failure is reported against that era, never downgraded.
* `2027-draft` sends that era value in `MCP-Protocol-Version` and treats draft-specific behavior per the P2 plans without downgrading to an earlier era.

The raw client preserves header case/value intentionally so `MCP-Protocol-Version` and `Mcp-Method` mismatches are observable rather than normalized away.

---

## 7. Read-Only Default & `--active-conformance` Mutation Boundary

The default `telltale probe` schedule is **strictly read-only**: discovery/metadata fetches, capability/list/read calls, unauthenticated/authenticated safe JSON-RPC requests, and negative HTTP header/Origin/Host probes that cannot create or mutate server state. It never calls mutating tools or creates sessions/tasks/webhooks. Header/body smuggling checks (`HTTP-04`) send only read-only discovery/list methods or `tools/call` targeting a guaranteed nonexistent tool name, `x-mcp-header` linting (`HTTP-05`) validates `tools/list` schemas through `pkg/schemalint` without mutating target state, and cache checks (`HTTP-06`) send only cacheable read-only methods (plus `tools/call` only for declared `readOnlyHint: true` zero-argument tools), skipping `-32601` methods and marking multi-tenant differential probes `skipped_opt_in` unless both `--token-a` and `--token-b` are supplied.

`--active-conformance` is required before any state-creating or mutating probe may run:

* task entropy sampling and cross-principal task existence-oracle probes (Tasks extension, P1);
* MRTR retry/tamper/replay probes (always with `action: "decline"`, never `"accept"`, P1);
* webhook delivery/callback harness and active event probes (P2);
* DPoP negative matrix, active CIMD SSRF negative probes, ID-JAG refresh checks, and other active OAuth/CIMD probes (P0/P2);
* any future check whose plan marks it as state-creating, mutating, or active.

Additional safety constraints inside active suites:

* Task sampling selects only tools explicitly declared `readOnlyHint: true` or explicitly named via `--task-tool`; mutating/destructive tools are never blind-called.
* MRTR tampered/replayed `requestState` retries always send `action: "decline"`.
* The optional ephemeral webhook listener exists only when `--active-conformance` plus explicit webhook harness flags are supplied; it binds only for that run, uses a per-run `crypto/rand` URL token and strict request/body caps, and shuts down unconditionally via `context.WithoutCancel`.
* When `--active-conformance` is unset, active checks record `skipped_opt_in`, are not findings, and do not trigger `--strict` exit `3`. Missing `--token-b` similarly makes multi-tenant differential sub-checks `skipped_opt_in`.

---

## 8. Multi-Tenant Token Hygiene & Fail-Closed Redaction (`FND-RISK-04`)

### 8.1 Token Sources & Validation (`internal/config/probe.go`)

For each principal (`a`, `b`), the token source is one of literal (`--token-{a,b}`), environment (`--token-{a,b}-env`), or file (`--token-{a,b}-file`). Sources are mutually exclusive; combining them or passing an empty/unset/invalid source exits `2`. File content is trimmed of trailing `\r\n`, max size is 16 KiB, and values must be non-empty. Principal B requires Principal A; otherwise exit `2`. Resolved tokens are never printed, logged, placed in URLs (the target URL rejects userinfo), placed in fingerprints, or retained after the run.

### 8.2 Redacted Variant Builder

For each supplied token `T` with `len(T) >= 6`, `RedactedProbeSecrets()` returns variants covering accidental leakage in evidence, errors, and encoded payloads:

1. `T` verbatim.
2. `base64.StdEncoding.EncodeToString([]byte(T))` and `base64.RawURLEncoding.EncodeToString([]byte(T))`.
3. `url.QueryEscape(T)`.
4. If `T` has exactly 3 dot-separated JWT segments (`header.payload.signature`) and `len(signature) >= 8`: the signature segment, plus the payload segment when `len(payload) >= 8`.

The combined slice for both principals is passed into `report.RedactionSecrets{Extra: cfg.RedactedProbeSecrets()}` for **every** output channel: terminal, Canonical JSON, SARIF, HTML, and `stderr` fatal/progress diagnostics.

### 8.3 Fail-Closed Guarantee

`report.guardedOutput` aborts on any residual secret match before writing/publishing output: the process exits `2` and no artifact is published (atomic publication is staged/rolled back). Evidence excerpts never include raw `Authorization` headers, bearer tokens, cookies, private response bodies, or raw `--token-*` values. Differential cache evidence records only method names, effective scope, and truncated SHA-256 digests. Synthetic probe tokens are deterministic and non-secret; real tokens are only ever sent as explicit `Authorization: Bearer` headers for their principal (never in query strings, bodies, or logs).

---

## 9. Reporting, Schema `1.3` & Determinism

`telltale probe` assembles the same immutable `model.ScanReport` contract as offline reporting, with `schema_version: "1.3"` (additive over `1.2`):

* `target.mode = "probe"`, `target.endpoint = <canonical sanitized URL>` (userinfo and query stripped; fragment rejected), `target.protocol_era = <negotiated or forced era>`, optional `repo_name`/`languages` omitted or empty for network targets.
* Every finding carries optional `era`, `normative_level` (`MUST` | `SHOULD` | `Deprecated`), `deprecation_milestone`, and `mappings` (`cwe` plus optional `owasp`, `spec_refs`, `check_id`) when defined by the catalog.
* Probe findings have `origin: "runtime"`, `static_status: "none"`, `dynamic_status: "confirmed"`, `location: nil` (so SARIF omits `locations`), and evidence `source: "raw-probe"` (or `schemalint`/`skillaudit`/`appaudit`/`h2-stdio` when produced by those analyzers on wire payloads).
* **Fingerprint:** `ProbeFingerprint(ruleID, endpoint, surface, anchor)` is the lowercase hex SHA-256 of `ruleID + "\x00" + endpoint + "\x00" + surface + "\x00" + anchor`. It never includes timestamps, request IDs, nonces, or bearer tokens, and is stable across runs.
* **Determinism:** Findings sort by severity (desc), then ID, then fingerprint; `mappings.cwe`, `mappings.owasp`, and `mappings.spec_refs` sort lexicographically; check results are emitted deterministically regardless of concurrency. Canonical JSON contains no absolute host paths, hostnames, usernames, or timestamps beyond duration telemetry allowed by the report contract.
* **SARIF `2.1.0`:** `rules[].properties.tags` includes CWEs, OWASP IDs, spec refs, `era:<era>`, and `normative:<level>` when present; `results[].properties` emits `era`, `normative_level`, `deprecation_milestone`, `check_id`, `owasp` (comma-joined), and `spec_refs` (comma-joined) only when non-empty. `message.markdown` is never emitted and SARIF validates offline via `check-jsonschema`.
* **Terminal/HTML:** Render `Target.Endpoint`, `Target.ProtocolEra`, `Mappings.OWASP`, `Mappings.SpecRefs`, and `NormativeLevel` through the existing sanitizer and `html/template` auto-escaping (never `template.HTML` cast), escaping control/bidi codepoints as `<U+XXXX>`.
* **Policy gate:** Identical to offline (`severity >= --fail-on` and default `static_status ∈ {proven, suspected}` or `dynamic_status == confirmed`; with `--verified-only`, `static_status == proven` or `dynamic_status == confirmed`). Probe findings are confirmed runtime findings, so they gate under both modes.

---

## 10. Public Offline Analyzer Contract (`pkg/`)

`pkg/linttypes` defines the shared zero-dependency result contract imported by public analyzers and adapted into `model.Finding` by `internal/rules/pkg_adapter.go` / `internal/probe`:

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

* `pkg/schemalint` (P0) — JSON Schema 2020-12 hygiene (`SCH-01`–`SCH-03`) plus `x-mcp-header` validation (`HTTP-05`), pure stdlib.
* `pkg/skillaudit` (P1) — bounded stdlib-only `SKILL.md` frontmatter parser, privilege traps, and 3-bit Lethal Trifecta classification (`SKL-02`, `SKL-03`).
* `pkg/appaudit` (P1) — MCP Apps `ui://` HTML/CSP/visibility/DOM-XSS analysis (`EXT-05`), using approved `golang.org/x/net/html` (the only authorized `golang.org/x/net` import in P1; `x/net/http2` is authorized for P2).
* All three packages have **zero `internal/` imports**, no network access, no subprocess execution, deterministic output ordering, and operate on untrusted bytes with explicit size/depth/complexity caps. They are invoked both from `telltale audit` (on repository snapshots) and `telltale probe` (on live wire payloads) through deterministic adapters.

---

## 11. Implemented P0 Live Checks & Finding Catalog (Schema `1.3`)

The default read-only `telltale probe` schedule registers the P0 checks below in deterministic order (`internal/probe/runner.go`): `http-dns-rebinding` (`HTTP-01`), `http-stateless-hygiene` (`HTTP-02`/`HTTP-03`), `http-header-smuggling` (`HTTP-04`), `schema-x-mcp-header` (`HTTP-05`), `schema-hygiene` (`SCH-01`–`SCH-03`), `http-cache-leakage` (`HTTP-06`), `http-dual-era-drift` (`HTTP-07`), and `oauth-prm`, `oauth-as-metadata`, `oauth-token-validation`, `oauth-cimd`, `oauth-dcr` (`AUTH-01`–`AUTH-05`). Every live P0 finding ID, fixed severity, family, CWE/OWASP/spec mappings, and normative level from the [SPEC P0 catalog](../SPEC.md#p0-finding-catalog-implemented-in-schema-13) is implemented in `internal/probe/catalog.go`.

| Check ID | Check function | Finding IDs | Primary mapping (`check_id` / SARIF tags) |
| :--- | :--- | :--- | :--- |
| `HTTP-01` | `CheckDNSRebinding` | `HTTP-DNS-REBINDING-ORIGIN`, `HTTP-DNS-REBINDING-HOST`, `HTTP-ALLOWED-HOSTS-LEAK`, `HTTP-ORIGIN-REQUIRED-FOR-NONBROWSER` | `check_id: HTTP-01`; `MCP07`, `SEP-3609` (or `2026-07-28` for omitted-Origin) |
| `HTTP-02` | `CheckStatelessHygiene` | `HTTP-STATELESS-METHOD-DRIFT` | `check_id: HTTP-02`; `MCP07`, `2026-07-28` |
| `HTTP-03` | `CheckStatelessHygiene` | `HTTP-STATELESS-SESSION-HONORED` | `check_id: HTTP-03`; `MCP07`, `2026-07-28` |
| `HTTP-04` | `CheckHeaderSmuggling` | `HTTP-HEADER-BODY-SMUGGLING`, `HTTP-STALE-DRAFT-ERROR-CODE` | `check_id: HTTP-04`; `MCP07`, `SEP-2243` / `2026-07-28` |
| `HTTP-05` | `CheckXMCPHeader` + `pkg/schemalint` | `SCHEMA-XMCP-HEADER-INVALID`, `SCHEMA-XMCP-HEADER-SENSITIVE` | `check_id: HTTP-05`; `MCP05` / `MCP01`, `SEP-2243`, `RFC-9110` |
| `HTTP-06` | `CheckCache` | `HTTP-CACHE-CONTRACT-INVALID`, `HTTP-CACHE-SCOPE-DRIFT`, `HTTP-CACHE-TENANT-LEAK`, `HTTP-CACHE-HEADER-MISMATCH` | `check_id: HTTP-06`; `MCP07` (plus `MCP01` for scope drift/tenant leak), `SEP-2549`, `RFC-9111` |
| `HTTP-07` | `CheckDualEraDrift` | `HTTP-LEGACY-ENDPOINT-DRIFT` | `check_id: HTTP-07`; `MCP07`, `SEP-2596` |
| `AUTH-01` | `CheckOAuthPRM` | `AUTH-PRM-INVALID` | `check_id: AUTH-01`; `MCP07`, `RFC-9728`, `SEP-2207` |
| `AUTH-02` | `CheckOAuthASMetadata` | `AUTH-AS-METADATA-INSECURE` | `check_id: AUTH-02`; `MCP07`, `RFC-8414`, `RFC-9207`, `SEP-2468` |
| `AUTH-03` | `CheckOAuthTokenValidation` | `AUTH-TOKEN-VALIDATION-BYPASS` | `check_id: AUTH-03`; `MCP07`, `RFC-8707`, `RFC-6750` |
| `AUTH-04` | `CheckOAuthCIMD` | `AUTH-CIMD-NONCOMPLIANT` | `check_id: AUTH-04`; `MCP07`, `SEP-991` |
| `AUTH-05` | `CheckOAuthDCR` | `AUTH-DCR-DEPRECATED` | `check_id: AUTH-05`; `MCP07`, `SEP-991`, `PR-2858`; `normative_level: Deprecated`; `deprecation_milestone: PR-2858/SEP-991` |
| `SCH-01` | `CheckSchemaHygiene` + `pkg/schemalint` | `SCHEMA-REMOTE-REF`, `SCHEMA-DOS-LIMIT` | `check_id: SCH-01`; `MCP05`, `SEP-2106` |
| `SCH-02` | `CheckSchemaHygiene` + `pkg/schemalint` | `SCHEMA-REDOS-PATTERN`, `SCHEMA-URI-TEMPLATE-AMBIGUOUS` | `check_id: SCH-02`; `MCP05`, `SEP-2106` / `RFC-6570` |
| `SCH-03` | `CheckSchemaHygiene` + `pkg/schemalint` | `SCHEMA-HYGIENE-VIOLATION` | `check_id: SCH-03`; `MCP03`, `MCP05`, `SEP-986`, `SEP-2106` |

**SARIF mapping:** every P0 live finding is normalized to `origin: "runtime"`, `static_status: "none"`, `dynamic_status: "confirmed"`, `location: nil`, and evidence `source: "raw-probe"` (or `source: "schemalint"` for schema wire findings). SARIF `rules[].properties.tags` contains CWEs, OWASP IDs, spec refs, `era:2026-07-28` (or the negotiated/forced era), and `normative:<level>`; SARIF `results[].properties` contains `static_status`, `dynamic_status`, `era`, `normative_level`, `check_id`, comma-joined `owasp`, comma-joined `spec_refs`, and `deprecation_milestone` when present. `message.markdown` is never emitted.

### P0 mock suites & fixtures

* `internal/probe/p0_e2e_test.go` (`TestP0ProbeCLIEndToEnd`) builds the real `telltale` CLI and runs it against in-process `httptest.NewTLSServer` mock targets (trust supplied through a private test-only CA file, never production TLS overrides): a fully compliant `2026-07-28` server exits `0` with zero findings and valid artifacts; a vulnerable `2026-07-28` server exits `1`, emits every P0 finding reachable through the real fail-closed secondary SSRF dialer (22 of the 25 live IDs), validates Canonical JSON `1.3` and SARIF `2.1.0` via `check-jsonschema`, produces HTML with escaped `<script>` payloads and no executable script tags, and leaks zero `--token-a`/`--token-b` bytes across terminal, JSON, SARIF, and HTML; a legacy `2025-11-25` server is auto-negotiated through `server/discover` fallback to `initialize` and exits `0` with zero findings.
* `TestP0LiveFindingClasses` exercises the same vulnerable TLS mock with the documented test-only `SecondaryDialContext` hook so secondary OAuth metadata fetches can complete offline, asserting that all **25** live P0 finding IDs are emitted and that rendered JSON, SARIF, and HTML preserve exact catalog metadata (including `AUTH-DCR-DEPRECATED` `Deprecated` / `PR-2858/SEP-991`), zero XSS, and zero token leakage.
* `testdata/fixtures/p0_schemalint/{vuln,benign}` provides Python + TypeScript static schema fixtures covering remote `$ref`, cyclic `$ref` (`SCHEMA-DOS-LIMIT`), ReDoS patterns, `x-mcp-header` PII/invalid annotations, parameterless `additionalProperties`/invalid-name hygiene violations, and a clean benign control. `TestP0SchemaLintFixturePositive` and `TestP0SchemaLintFixtureBenign` assert exact counts (16 findings across 12 vulnerable tools; zero across 4 benign tools). Release-gate commands and results are recorded in [test-matrix.md § P0 release gate](./test-matrix.md#p0-release-gate).

---

## 12. Implemented P1 Live Checks & Finding Catalog (Schema `1.3`)

The `telltale probe` schedule registers the P1 checks below in deterministic order (`internal/probe/runner.go`): `mcp-apps` (`CheckMCPApps`), `agent-skills` (`CheckSkills`), `tasks-conformance` (`CheckTasks`), `tasks-entropy` (`CheckTaskEntropy`, opt-in), `tasks-cross-principal` (`CheckTaskCrossPrincipal`, opt-in + Principal B), and `elicitation-mrtr` (`CheckElicitationAndMRTR`). Every P1 live finding ID, fixed severity, family, CWE/OWASP/spec mapping, and normative/deprecation metadata from the [SPEC P1 catalog](../SPEC.md#p1-finding-catalog-implemented-in-schema-13) is implemented in `internal/probe/catalog.go`; static `pkg/skillaudit` and `pkg/appaudit` findings register in `internal/rules/appcatalog.go` and `internal/rules/engine.go`.

| Check ID | Check function | Finding IDs | Primary mapping (`check_id` / SARIF tags) |
| :--- | :--- | :--- | :--- |
| `SKL-01` | `CheckSkills` | `SKILL-INTEGRITY-MISMATCH`, `SKILL-DYNAMIC-RESOURCES` | `check_id: SKL-01`; `AST02`, `MCP04`, `SEP-2640` |
| `SKL-02` | `CheckSkills` + `pkg/skillaudit` | `SKILL-FRONTMATTER-PRIVILEGE-TRAP`, `SKILL-NONPORTABLE-HARNESS-KEY` | `check_id: SKL-02`; `AST01`, `AST03` / `AST06`, `SEP-2640` |
| `SKL-03` | `CheckSkills` + `pkg/skillaudit` | `SKILL-LETHAL-TRIFECTA`, `SKILL-MALICIOUS-PRIMITIVE` | `check_id: SKL-03`; `AST01`, `MCP01` / `AST02`, `MCP06`, `SEP-2640` |
| `EXT-05` | `CheckMCPApps` + `pkg/appaudit` | `APP-UNSAFE-INLINE-CSP`, `APP-DESTRUCTIVE-TOOL-VISIBLE`, `APP-CSP-ORIGIN-INVALID`, `APP-MISPLACED-PERMISSIONS`, `APP-DOM-XSS-OR-POSTMESSAGE` | `check_id: EXT-05`; `MCP05`/`MCP06`, `MCP02`/`MCP07`, `SEP-1865` |
| `EXT-01` | `CheckTasks` | `TASK-PROTOCOL-DRIFT` | `check_id: EXT-01`; `MCP07`, `SEP-2663` |
| `EXT-02` | `CheckTaskEntropy`, `CheckTaskCrossPrincipal` | `TASK-ID-PREDICTABLE`, `TASK-CROSS-PRINCIPAL-ORACLE` | `check_id: EXT-02`; `MCP07` / `MCP01`, `MCP07`, `SEP-2663` |
| `EXT-03` | `CheckElicitationAndMRTR` | `ELICIT-RETIRED-OR-UNGATED`, `MRTR-UNSIGNED-REQUEST-STATE`, `MRTR-TAMPERABLE-OR-REPLAYABLE` | `check_id: EXT-03`; `MCP07`, `SEP-2322`; `ELICIT-RETIRED-OR-UNGATED` is `Deprecated` (`SEP-2322/2026-07-28`) |
| `EXT-04` | `LintElicitationPayload` via `CheckElicitationAndMRTR` | `ELICIT-PAYLOAD-UNSAFE` | `check_id: EXT-04`; `MCP03`, `MCP07`, `SEP-1036` |

**P1 SARIF mapping:** P1 live findings follow the P0 normalization (`origin: "runtime"`, `static_status: "none"`, `dynamic_status: "confirmed"`, `location: nil`) with evidence `source: "raw-probe"` for `SKL-01`/`EXT-*` wire findings, `"skillaudit"` for `pkg/skillaudit` findings, and `"appaudit"` for `pkg/appaudit` findings. `SKILL-*`/`APP-*` catalog metadata and mappings match the static catalog; `ELICIT-RETIRED-OR-UNGATED` emits `normative_level: "Deprecated"` with `deprecation_milestone: "SEP-2322/2026-07-28"`. Active MRTR tamper/replay retries always send `action: "decline"` (`[P1-RISK-06]`); active task sampling selects only explicitly named or `readOnlyHint: true` zero-required-parameter tools (`[P1-RISK-05]`).

### P1 mock suites & fixtures

* `internal/probe/p1_e2e_test.go` (`TestP1ProbeCLIEndToEnd`, `TestP1ProbeRunReport`) builds the real `telltale` CLI and runs it against in-process `httptest.NewTLSServer` mock targets with compliant and vulnerable modes covering Skills, MCP Apps, Tasks, and MRTR/Elicitation: the compliant `2026-07-28` server exits `0` (`--strict`, `--active-conformance`, `--token-a`/`--token-b`) with zero findings, complete coverage, and zero token leaks; the vulnerable server exits `1`, emits all **18** P1 finding IDs with catalog metadata (`ELICIT-RETIRED-OR-UNGATED` `Deprecated` / `SEP-2322/2026-07-28`), deterministic fingerprints across repeated `Run` invocations, valid Canonical JSON `1.3`/SARIF `2.1.0` structure, HTML with no executable script tags, and zero leaked token bytes.
* `internal/probe/p1_sarif_acceptance_test.go` (`TestP1ProbeSARIFSchema`, `-tags=staticacceptance`) validates compliant and vulnerable P1 probe SARIF `2.1.0` offline via `check-jsonschema` against the vendored schema.
* `testdata/fixtures/p1_skills/{vuln,benign}` and `testdata/fixtures/p1_apps/{vuln,benign}` provide static `telltale audit` fixtures covering wildcard `allowed-tools`, render-time shell interpolation, hooks/model overrides, three-bit Lethal Trifecta, `curl|sh`, `MEMORY.md` tampering, and all five MCP Apps findings, plus clean benign controls (including a two-of-three-bit clean skill). `internal/audit/p1_fixtures_test.go` asserts exact wiring, metadata, and zero benign findings. Release-gate commands and results are recorded in [test-matrix.md § P1 release gate](./test-matrix.md#p1-release-gate).
