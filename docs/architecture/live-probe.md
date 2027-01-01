# Live HTTP/MCP Probing & Reporting — Architecture & Contracts

This document specifies the networked `telltale probe` boundary: the raw HTTP/MCP wire client (`internal/rawprobe`), two-tier dial-time SSRF defense, finalized `2026-07-28` error codes, protocol era negotiation, read-only vs. `--active-conformance` gating, multi-tenant token redaction, HTTP/2-over-stdio, live checks, and shared public offline analyzers (`pkg/*`).

> **Boundary:** Outbound network access exists **only** behind explicitly isolated networked surfaces: `telltale probe` (`cmd/telltale/probe.go`, `internal/config/probe.go`, `internal/rawprobe`, `internal/probe`, `internal/h2stdio`) and the opt-in Stage 2 evaluation harness (see [dynamic-verify.md §5](dynamic-verify.md#5-stage-2-opt-in-networked-evaluation-boundary)). All offline audit/sweep/Stage-1-verify packages and `pkg/*` analyzers remain strictly offline with zero network sockets and zero target code execution. All probe tests run 100% offline against `httptest` and `io.Pipe`.

---

## 1. Offline vs. Networked Boundary

* **Offline surface:** `cmd/telltale` audit/Stage-1-verify flow, `cmd/telltale-sweep`, `internal/audit`, `internal/ingest`, `internal/extract`, `internal/opengrep`, `internal/rules`, `internal/model`, `internal/report`, `internal/sandbox`, `internal/verify`, and `pkg/*` must never open outbound network sockets, execute target code on the host, or import networked packages (`internal/rawprobe`, `internal/probe`, or Stage 2 evaluation packages). `telltale audit --verify` stays `stdio`-only inside `--network=none` Rootless Podman containers.
* **Enforced isolation:** Compile-time import-graph tests (`TestOfflinePackagesDoNotImportRawProbe` and Stage 2 equivalents) parse package imports to prove offline packages never import networked packages.
* **Public analyzers (`pkg/*`):** `pkg/linttypes`, `pkg/schemalint`, `pkg/skillaudit`, and `pkg/appaudit` are pure-Go, deterministic, and free of `internal/` imports, network access, and subprocess execution. They run on both offline snapshots and live probe wire payloads via deterministic adapters (`internal/rules/pkg_adapter.go`, `internal/probe/`).

---

## 2. CLI Surface & Execution Model (`telltale probe <url>`)

`telltale probe <url> [flags]` (or `telltale probe --h2-stdio [flags]`). Flags may precede or follow `<url>`; `telltale help probe` and `telltale probe --help` print usage to `stdout` and exit `0`. Invalid flags or arguments write diagnostics to `stderr` and exit `2`.

### 2.1 Arguments & Flags

| Flag / Argument | Default | Validation & Semantics |
| :--- | :--- | :--- |
| `<url>` (positional) | required (HTTP mode) | `http://` or `https://`, non-empty host, no userinfo, no fragment. Query stripped from reported `target.endpoint`. Rejected in `--h2-stdio` / `--unsafe-host-stdio` mode. |
| `--era` | `auto` | `auto`, `2025-11-25`, `2026-07-28`, or `2027-draft`; any other value exits `2`. Explicit eras never silently fall back. |
| `--active-conformance` | `false` | Gates all state-creating or mutating probes. Default schedule is strictly read-only. |
| `--allow-private-target` | `false` | Permits loopback/RFC 1918/private IPs on the **primary target URL only**; server-supplied secondary URLs stay strictly blocked. |
| `--token-a` / `--token-a-env` / `--token-a-file` | `""` | Principal A bearer token. Mutually exclusive sources; empty/unset/invalid source exits `2`. File trims trailing `\r\n`, max 16 KiB. |
| `--token-b` / `--token-b-env` / `--token-b-file` | `""` | Principal B bearer token for multi-tenant differential checks (same rules). Requires Principal A, else exit `2`. |
| `--wrong-aud-token` / `--wrong-aud-token-env` / `--wrong-aud-token-file` | `""` | Valid-signature wrong-audience bearer token for `AUTH-03` (`AUTH-AUDIENCE-BYPASS`). Mutually exclusive sources; max 16 KiB; files trim trailing `\r\n`; empty/whitespace-only/control-character values exit `2`. Omitted probes skip cleanly (never `inconclusive`). Values and encoded/JWT variants feed `RedactedProbeSecrets()`. |
| `--timeout` | `10s` | Positive Go duration; per-HTTP-request timeout. |
| `--probe-budget` | `2m` | Positive Go duration; total wall-clock budget for the run. |
| `--task-tool` | `""` | Explicit tool name for active task sampling (rejects empty, control chars, or `> 256` bytes). Bypasses automatic safe-tool selection. |
| `--task-sample-count` | `16` | Active task sample count bounded to `[10, 30]`; out-of-range exits `2`. |
| `--elicitation-tool` | `""` | Explicit read-only elicitation tool name for active MRTR `requestState` probes (`--active-conformance`); non-empty when supplied. |
| `--webhook-listen` | `""` | Ephemeral callback listener `host:port` (requires `--active-conformance`; rejects invalid host/port or control chars). |
| `--webhook-callback-url` | `""` | Externally reachable `https://` base URL matching the listener (no userinfo/query/fragment; requires `--active-conformance`). |
| `--webhook-tls-cert` / `--webhook-tls-key` | `""` | Optional TLS cert/key pair (must be supplied together; requires `--active-conformance`). Omitted pair auto-generates an ephemeral in-memory ECDSA P-256 self-signed cert valid for 10 minutes. |
| `--h2-stdio` | `false` | Switches to HTTP/2-over-stdio mode (no `<url>`, endpoint `h2-stdio://stdio`, default era `2027-draft`). Requires `--image` or explicit `--unsafe-host-stdio`. |
| `--image` | `""` | Pre-existing local OCI image ref for `--h2-stdio` Rootless Podman execution (`--pull=never`, rejects empty or leading `-`; requires `--h2-stdio`). |
| `--run-cmd` | `""` | Optional shell-free `--h2-stdio` container command override (`config.TokenizeRunCmd`; requires `--h2-stdio`). |
| `--target-env` | `""` | Repeatable literal `KEY=VALUE` env for Podman `--h2-stdio` (same validation/redaction as audit `--target-env`; requires `--h2-stdio`). |
| `--unsafe-host-stdio` | `false` | Explicit local developer opt-in to execute `--stdio-cmd` on the host instead of Rootless Podman. Cannot combine with `<url>`, `--image`, `--run-cmd`, or `--target-env`. |
| `--stdio-cmd` | `""` | Shell-free host argv for `--unsafe-host-stdio` (zero `sh -c`; required with and rejected without `--unsafe-host-stdio`). |
| `--json`, `--sarif`, `--html`, `--no-color` | `""` / `false` | Same distinct-path, staging, atomic-publication, and rollback contract as `telltale audit`. |
| `--fail-on`, `--verified-only`, `--strict` | `high` / `false` / `false` | Same policy gate as `telltale audit`; `--strict` fails only on `inconclusive` executed probes, never `skipped_opt_in`. |

### 2.2 Check Outcomes & Exit Codes
Every check records `completed` (zero or more findings/observations), `skipped_opt_in` (disabled by opt-in flag or missing `--token-b`), or `inconclusive` (timeout, transport/TLS error, truncated/malformed response). Findings confirmed before a later sub-probe is inconclusive are preserved and still gate; strict-only incomplete coverage reports exit `3` only when no gating finding raises exit `1`. See [SPEC §5](../SPEC.md#5-policy-gate--cli-exit-code-contract) for exit-code precedence (`2 > 1 > 3 > 0`) and policy gating.

---

## 3. Raw HTTP/MCP Wire Client (`internal/rawprobe`)

`rawprobe.Client` is a dedicated raw `net/http` client (never an auto-normalizing MCP SDK) preserving exact wire headers, `Host`, and malformed responses.

* **Client bounds & hooks (`Config`):** Defaults to `10s` per-request timeout, `2 MiB` max response body, and `User-Agent: telltale/<version>`. `PrimaryDialContext`, `SecondaryDialContext`, and `TLSConfig` are test-only hooks (`nil` in production) for offline `httptest` suites. `PrimaryTransport` injects `internal/h2stdio.Transport` in `--h2-stdio` mode without bypassing response caps or redirect policy.
* **No implicit headers:** `Do()` never auto-injects `Origin`, `Mcp-Session-Id`, `Mcp-Method`, `Mcp-Name`, or `MCP-Protocol-Version`. `HostOverride` sets `http.Request.Host` verbatim; `RawHeaders` bypass `CanonicalMIMEHeaderKey` when exact header-key spelling matters; `SkipBody` stops after headers (used for open `text/event-stream` SSE probes).
* **No redirects or retries:** `CheckRedirect` always returns `http.ErrUseLastResponse`; `4xx`/`5xx` responses are returned once without retrying.
* **Bounded reads:** Uses `io.LimitReader(resp.Body, limit+1)` (per-request `MaxResponseBytes` override, e.g. `5120` for CIMD, or client default). Overflow truncates to `limit` bytes and sets `Response.Truncated = true` (callers treat truncated protocol bodies as `inconclusive`).
* **JSON-RPC helpers:** `PostJSONRPC` encodes JSON-RPC 2.0 requests and preserves raw `result`/`error.data` bytes for era negotiation and evidence.
* **Bounded parallel dispatch:** `DoParallel(ctx, reqs)` runs at most 16 concurrent primary requests released together from a shared start barrier, returns responses and per-request errors in deterministic input index order without shared mutable state, and honors context cancellation.

---

## 4. Two-Tier SSRF Contract (`internal/rawprobe/ssrf.go`)

`rawprobe.Client` isolates primary targets from server-supplied URLs using two separate `http.Transport` instances and hardened dialers:

| Tier | Used For | Private / Loopback IPs | Redirects | Keep-Alives |
| :--- | :--- | :--- | :--- | :--- |
| **Primary** (`Do`) | User-supplied `<url>` and paths on that origin | Blocked by default; allowed **only** with `--allow-private-target` | Never followed | Normal bounded transport |
| **Secondary** (`DoSecondary`) | Any server-supplied URL (`resource_metadata`, AS metadata, CIMD, Server Cards, AI Catalog entries, cross-domain hops, redirect targets) | **Always blocked; zero CLI override** | Never followed | Disabled (`DisableKeepAlives: true`) |

Secondary lookups must always call `DoSecondary`, even when `--allow-private-target` is set.

### Dial-Time Validation (`IsBlockedAddr` & `NewHardenedDialer`)
`IsBlockedAddr(netip.Addr)` blocks: invalid or zoned (`ip.Zone() != ""`) addresses; loopback (`127.0.0.0/8`, `::1`); RFC 1918 (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`) and IPv6 ULA (`fc00::/7`); link-local (`169.254.0.0/16`, `fe80::/10`) and multicast; unspecified (`0.0.0.0/8`, `::`); CGNAT (`100.64.0.0/10`); and IETF protocol/documentation/discard/reserved/benchmarking/NAT64 ranges (`192.0.0.0/24`, `192.0.2.0/24`, `198.18.0.0/15`, `198.51.100.0/24`, `203.0.113.0/24`, `240.0.0.0/4`, `100::/64`, `2001:db8::/32`, `64:ff9b::/96`, `64:ff9b:1::/48`).

Every dial executes:
1. Resolve via `net.DefaultResolver.LookupNetIP(ctx, "ip", host)`.
2. Call `ip = ip.Unmap()` on every resolved IP to defeat IPv4-mapped IPv6 (`::ffff:127.0.0.1`).
3. If `!allowPrivate` and **any** resolved IP is blocked (fail-closed on dual-homed DNS), return `*BlockedAddressError` without opening a socket.
4. Dial the validated literal IP directly via `net.JoinHostPort(selectedIP.String(), port)` so DNS is never re-queried between validation and connect (defeating DNS-rebinding TOCTOU).

---

## 5. Finalized `2026-07-28` Wire Error Codes (`internal/rawprobe/errcodes.go`)

All probes must import these constants rather than hardcoding integers; emitting a stale draft code where `2026-07-28` requires the finalized code is itself a finding.

| Constant | Code | HTTP | Normative Meaning (`2026-07-28`) | Stale Draft Code to Flag |
| :--- | :---: | :---: | :--- | :--- |
| `ErrCodeHeaderMismatch` | `-32020` | `400` | Missing/mismatched/invalid `Mcp-Method`, `Mcp-Name`, `MCP-Protocol-Version`, `Mcp-Param-*` | `-32001` (`ErrCodeDraftHeaderMismatch`) |
| `ErrCodeMissingRequiredClientCapability` | `-32021` | `400` | Required client capability/extension omitted from `_meta` | `-32003` (`ErrCodeDraftMissingCapability`) |
| `ErrCodeUnsupportedProtocolVersion` | `-32022` | `400` | Unsupported `MCP-Protocol-Version` (`error.data.supported`/`requested`) | `-32004` (`ErrCodeDraftUnsupportedVersion`) |
| `ErrCodeCallbackEndpointError` | `-32027` | JSON-RPC | SEP-3415 Events webhook validation/delivery failure | `-32015` (`ErrCodeDraftCallbackError`) |
| `ErrCodeInvalidParams` | `-32602` | `400` / JSON-RPC | Resource not found, missing `_meta`, invalid/unauthorized `taskId`, non-HTTPS webhook | `-32002` (`ErrCodeDraftResourceNotFound`) |
| `ErrCodeMethodNotFound` | `-32601` | JSON-RPC | Removed/unknown JSON-RPC method (e.g. `tasks/list`, `tasks/result` on `2026-07-28`) | — |
| `ErrCodeRetiredURLElicitationRequired` | `-32042` | Legacy | Retired under `2026-07-28`; flag if emitted on `2026-07-28`+ | — |

---

## 6. Protocol Era Negotiation (`internal/rawprobe/negotiate.go`)

Supported eras: `2025-11-25`, `2026-07-28` (stateless HTTP-native), and `2027-draft`.

* **`--era auto` (default):**
  1. Sends `POST` JSON-RPC `server/discover` with `MCP-Protocol-Version: 2026-07-28`, `Mcp-Method: server/discover`, no session header, and `Authorization: Bearer <token-a>` if configured.
  2. HTTP `200` with JSON-RPC `result` and no `error` → `2026-07-28` (`FallbackUsed: false`).
  3. HTTP `401` → records `AuthRequired: true` and challenge headers with tentative `2026-07-28` when headers indicate `2026-07-28` or both `server/discover` and fallback `initialize` return `401`. Unauthenticated checks (`AUTH-*`, `HTTP-*`) still run; `RequiresDiscovery` checks record `skipped_opt_in` without `--token-a` or `inconclusive` if supplied `--token-a` got `401`.
  4. JSON-RPC `-32022` (or stale `-32004`, capturing `StaleErrorCode` and `error.data.supported`), `-32601`, or HTTP `404`/`405`/`400` indicating unsupported `server/discover` → falls back to `2025-11-25` `initialize`, recording `SessionID` from `Mcp-Session-Id` only on `2025-11-25` (`2026-07-28` never echoes session headers).
  5. If neither path succeeds, returns a typed error (`inconclusive`), never a fabricated era.
* **Explicit `--era`:** Enforced strictly with **no silent fallback**; failures report against the forced era.
* **Negotiation captures:** Both `initialize` (`2025-11-25`) and `server/discover` (`2026-07-28` / `2027-draft`) results preserve optional top-level `instructions` and the `capabilities.prompts` advertisement on `EraNegotiation` (`Instructions string`, `SupportsPrompts bool`) without altering existing era/session/challenge fields.

---

## 7. Read-Only Default & `--active-conformance` Boundary

The default probe schedule is strictly read-only (metadata fetches, list/read calls, negative header/Origin/Host checks, nonexistent-tool `HTTP-04` probes, `POI-01` server-instruction inspection plus paginated `prompts/list` and `{}`-argument `prompts/get` for up to 16 zero-required-argument prompts, and `readOnlyHint: true` zero-arg cache checks). It never invokes mutating tools or creates tasks, sessions, or webhooks.

`--active-conformance` is required for every state-creating or mutating check:
* Task entropy sampling (`EXT-02`, selecting only `readOnlyHint: true` zero-required-param tools or explicit `--task-tool`) and cross-principal task existence oracle (requires `--token-b`).
* MRTR `requestState` tamper and cross-principal replay probes (`EXT-03`, **always** sending `action: "decline"`, never `"accept"`).
* Active webhook SSRF rejection probes (`EVT-02`) and the opt-in ephemeral TLS callback harness (`EVT-03`, requiring `--webhook-listen` + `--webhook-callback-url`).
* Active CIMD SSRF negative probes (`AUTH-04`), DCR `jwks_uri` SSRF probes (`AUTH-05`), DPoP seven-probe negative matrix (`AUTH-06`), ID-JAG refresh-token issuance (`AUTH-07`), concurrent client isolation (`HTTP-08`), and stateful `Mcp-Session-Id` security (`AUTH-09`).

Disabled opt-in suites record `skipped_opt_in` and never trigger `--strict` exit `3`.

---

## 8. Multi-Tenant Token Hygiene & Fail-Closed Redaction

* **Token loading (`internal/config/probe.go`):** Mutually exclusive literal/env/file sources per token (`--token-a`, `--token-b`, `--wrong-aud-token`); Principal B requires Principal A; max 16 KiB per file (trailing `\r\n` trimmed); never logged, embedded in URLs, or placed in fingerprints.
* **Redaction variants (`RedactedProbeSecrets()`):** For each supplied token `T` (`--token-a`, `--token-b`, `--wrong-aud-token`; `len(T) >= 6`), builds:
  1. `T` verbatim;
  2. `base64.StdEncoding` and `base64.RawURLEncoding` of `T`;
  3. `url.QueryEscape(T)`;
  4. For 3-segment JWTs (`header.payload.signature`), the signature segment (`len >= 8`) and payload segment (`len >= 8`).
* **Fail-closed guard:** Combined `--token-a`/`--token-b`/`--wrong-aud-token` variants plus ephemeral webhook secrets feed `report.RedactionSecrets` across terminal, JSON, SARIF, HTML, and `stderr`. Any surviving match aborts with exit `2` before publishing artifacts. Evidence never includes raw `Authorization` headers, cookies, private response bodies, or DPoP private keys (differential cache evidence records only method names, effective scope, and truncated SHA-256 digests).

---

## 9. Reporting & Shared Public Analyzers (`pkg/*`)

* **Probe reports:** Emit `ScanReport` with `schema_version: "1.3"`, `target.mode: "probe"`, canonical `target.endpoint` (or `h2-stdio://stdio`), `target.protocol_era`, `origin: "runtime"`, `static_status: "none"`, `dynamic_status: "confirmed"`, and `location: nil`. See [contracts-and-reporting.md](contracts-and-reporting.md) for Schema `1.3` fields, probe fingerprints, SARIF `2.1.0` rules, and sanitization.
* **Public analyzers (zero `internal/` imports, zero network/exec, explicit size/depth caps):**
  * `pkg/linttypes` — Shared zero-dependency `Finding`/`Severity` result contract (`Deterministic: true` → `static_status: "proven"`, `false` → `"suspected"`).
  * `pkg/schemalint` — Pure-stdlib JSON Schema 2020-12 (`SCH-01`–`SCH-03`) and `x-mcp-header` (`HTTP-05`) analyzer for `inputSchema` and explicit `outputSchema` documents, including remote/relative `$id` base-URI detection (`$schema` dialect identifiers are ignored).
  * `pkg/skillaudit` — Pure-stdlib bounded `SKILL.md` frontmatter parser (64 KiB / 2,000-line caps), privilege-trap checks, and 3-bit Lethal Trifecta classifier (`SKL-02`, `SKL-03`).
  * `pkg/appaudit` — MCP Apps `ui://` HTML/CSP/visibility/DOM-XSS analyzer (`EXT-05`) using approved `golang.org/x/net/html`.

---

## 10. Live Probe Checks & Behavioral Contracts

Full finding IDs, severities, CWE/OWASP/SEP mappings, and SARIF metadata live in [contracts-and-reporting.md §5](contracts-and-reporting.md#5-finding-catalogs--sarif-mapping) and `internal/probe/catalog.go`.

### 10.1 Check Schedule (`internal/probe/runner.go` & `h2stdio.go`)

| Check ID | Function | Finding IDs | Opt-In / Mode |
| :--- | :--- | :--- | :--- |
| `HTTP-01` | `CheckDNSRebinding` | `HTTP-DNS-REBINDING-ORIGIN`, `HTTP-DNS-REBINDING-HOST`, `HTTP-ALLOWED-HOSTS-LEAK`, `HTTP-ORIGIN-REQUIRED-FOR-NONBROWSER` | Default |
| `HTTP-02` / `03` | `CheckStatelessHygiene` | `HTTP-STATELESS-METHOD-DRIFT`, `HTTP-STATELESS-SESSION-HONORED` | Default |
| `HTTP-04` | `CheckHeaderSmuggling` | `HTTP-HEADER-BODY-SMUGGLING`, `HTTP-STALE-DRAFT-ERROR-CODE` | Default (+ H2) |
| `HTTP-05` | `CheckXMCPHeader` + `pkg/schemalint` | `SCHEMA-XMCP-HEADER-INVALID`, `SCHEMA-XMCP-HEADER-SENSITIVE` | Default |
| `HTTP-06` | `CheckCache` | `HTTP-CACHE-CONTRACT-INVALID`, `HTTP-CACHE-SCOPE-DRIFT`, `HTTP-CACHE-TENANT-LEAK`, `HTTP-CACHE-HEADER-MISMATCH` | Default (`--token-a/b` for tenant leak) (+ H2) |
| `HTTP-07` | `CheckDualEraDrift` | `HTTP-LEGACY-ENDPOINT-DRIFT` | Default |
| `HTTP-08` | `CheckConcurrentIsolation` | `HTTP-CROSS-CLIENT-LEAK` | `--active-conformance` + discovery |
| `AUTH-01`–`05` | `CheckOAuth{PRM,ASMetadata,TokenValidation,CIMD,DCR}` | `AUTH-PRM-INVALID`, `AUTH-AS-METADATA-INSECURE`, `AUTH-TOKEN-VALIDATION-BYPASS`, `AUTH-AUDIENCE-BYPASS`, `AUTH-CIMD-NONCOMPLIANT`, `AUTH-DCR-DEPRECATED`, `AUTH-DCR-SSRF-JWKS` | Default (active CIMD probes and active DCR `jwks_uri` probes require `--active-conformance`; `AUTH-AUDIENCE-BYPASS` requires `--wrong-aud-token*` and otherwise skips cleanly) |
| `AUTH-06` | `CheckDPoP` | `AUTH-DPOP-VALIDATION-BYPASS` | `--active-conformance` + `--token-a` |
| `AUTH-07` | `CheckIDJAG` | `AUTH-IDJAG-LEAKED-IDP-LIST`, `AUTH-IDJAG-REFRESH-ISSUED` | Default (refresh check requires `--active-conformance`) |
| `AUTH-08` | `CheckWIF` (+ offline extract) | `AUTH-WIF-SPIFFE-INVALID`, `TRANSPORT-WIF-STATIC-SECRET` (static) | Default |
| `AUTH-09` | `CheckSessionSecurity` | `AUTH-SESSION-AS-AUTH`, `AUTH-SESSION-CROSS-PRINCIPAL-HIJACK`, `AUTH-SESSION-ID-PREDICTABLE` | `--active-conformance` + discovery (stateful `2025-11-25` only) |
| `SCH-01`–`03` | `CheckSchemaHygiene` + `pkg/schemalint` | `SCHEMA-REMOTE-REF`, `SCHEMA-DOS-LIMIT`, `SCHEMA-REDOS-PATTERN`, `SCHEMA-URI-TEMPLATE-AMBIGUOUS`, `SCHEMA-HYGIENE-VIOLATION` | Default (+ H2); lints `inputSchema` and explicit `outputSchema` and `$id` base URIs |
| `SKL-01`–`03` | `CheckSkills` + `pkg/skillaudit` | `SKILL-INTEGRITY-MISMATCH`, `SKILL-DYNAMIC-RESOURCES`, `SKILL-FRONTMATTER-PRIVILEGE-TRAP`, `SKILL-NONPORTABLE-HARNESS-KEY`, `SKILL-LETHAL-TRIFECTA`, `SKILL-MALICIOUS-PRIMITIVE` | Default |
| `EXT-01`–`02` | `CheckTasks`, `CheckTaskEntropy`, `CheckTaskCrossPrincipal` | `TASK-PROTOCOL-DRIFT`, `TASK-ID-PREDICTABLE`, `TASK-CROSS-PRINCIPAL-ORACLE` | Passive default; entropy/oracle require `--active-conformance` (+ `--token-b`) |
| `EXT-03`–`04` | `CheckElicitationAndMRTR`, `LintElicitationPayload` | `ELICIT-RETIRED-OR-UNGATED`, `MRTR-UNSIGNED-REQUEST-STATE`, `MRTR-TAMPERABLE-OR-REPLAYABLE`, `ELICIT-PAYLOAD-UNSAFE` | Passive default; MRTR tamper/replay requires `--active-conformance` |
| `EXT-05` | `CheckMCPApps` + `pkg/appaudit` | `APP-UNSAFE-INLINE-CSP`, `APP-DESTRUCTIVE-TOOL-VISIBLE`, `APP-CSP-ORIGIN-INVALID`, `APP-MISPLACED-PERMISSIONS`, `APP-DOM-XSS-OR-POSTMESSAGE` | Default |
| `CARD-01`–`02` | `CheckServerCards` | `CARD-STALE-WELLKNOWN-PATH`, `CARD-CONTRACT-INVALID`, `CARD-SECRET-HEADER-PHISHING`, `CARD-CROSS-DOMAIN-HOP` | Default |
| `EVT-01`–`03` | `CheckEventsAndWebhooks` | `EVENT-PROTOCOL-DRIFT`, `EVENT-WEBHOOK-SSRF-OR-HTTP`, `EVENT-WEBHOOK-SIGNATURE-WEAK`, `EVENT-WEBHOOK-REPLAY-OR-TTL` | `EVT-01` default; `EVT-02` active; `EVT-03` active + webhook flags |
| `H2-01`–`02` | `RunH2Stdio` (`internal/h2stdio`) | `H2STDIO-STDOUT-POLLUTION`, `H2STDIO-SETTINGS-DOS-UNBOUNDED` | `--h2-stdio` (`2027-draft`, delegates `HTTP-04`/`HTTP-06`/`SCH-*`) |
| `POI-01` | `CheckPromptAndInstructionPoison` | `POISON-SERVER-INSTRUCTIONS`, `POISON-PROMPT-TEMPLATE` | Default (+ discovery) |

### 10.2 Key Wire-Check Contracts
* **DNS rebinding, smuggling & cache (`HTTP-01`–`07`):** `HTTP-01` tests spoofed matching `Host == Origin` to catch naive `Origin == Host` checks, sends read-only JSON-RPC POST probes with `Content-Type: text/plain` and `application/x-www-form-urlencoded` carrying a spoofed `Origin` (flagging `200`/`202` execution under `HTTP-DNS-REBINDING-ORIGIN` with distinct `content-type:text/plain:origin:...` / `content-type:form:origin:...` anchors while treating `400`/`401`/`403`/`415` as benign), and uses `SkipBody` on open SSE streams. `HTTP-04` sends only read-only methods or nonexistent `tools/call` names and validates lowercase header-name acceptance. `HTTP-06` caps pagination at 50 pages with visited cursors, canonicalizes results ignoring JSON-RPC `id`, skips `-32601`, and avoids false positives on `no-store`/`max-age=0`.
* **Concurrent client isolation (`HTTP-08`):** Under `--active-conformance`, sends 4 concurrent pairs of two disjoint read-only MCP methods (`tools/list` vs. `ping`, or `prompts/list` when advertised) with identical JSON-RPC `id: 1`; stateful `2025-11-25` targets initialize two independent sessions (torn down best-effort with `DELETE`). Emits `HTTP-CROSS-CLIENT-LEAK` (`critical`) only when one stream receives the sibling stream's characteristic result structure (e.g. `ping` receives `"tools"`, or `tools/list` receives `{}` / `"prompts"`); transport errors, non-2xx responses, malformed envelopes, and unknown shapes never classify as leaks (inconclusive when no pair evaluates).
* **OAuth hardening (`AUTH-01`/`03`/`04`/`05`):** `AUTH-01` requires `https://` for `resource_metadata` URLs (plain `http://` emits `AUTH-PRM-INVALID` `insecure_resource_metadata_scheme`). `AUTH-03` sends synthetic invalid bearer tokens and query tokens, and when `--wrong-aud-token*` is configured sends that valid-signature wrong-audience token, emitting `AUTH-AUDIENCE-BYPASS` (`critical`) on `200`/`202` JSON-RPC execution and cleanly skipping when omitted. `AUTH-04` active CIMD probes include loopback IPv4/IPv6, RFC 1918 private IPs, and private DNS (`localhost`, `internal.local`, `metadata.google.internal`) client IDs. `AUTH-05` emits `AUTH-DCR-DEPRECATED` and, under `--active-conformance`, POSTs bounded registration payloads with loopback/IMDS `jwks_uri` targets (`http://127.0.0.1/jwks.json`, `http://169.254.169.254/latest/meta-data/`), emitting `AUTH-DCR-SSRF-JWKS` on `2xx` acceptance (treating `400`/`401`/`403`/`404`/`405`/`422` as clean rejections and unexpected statuses as `inconclusive`).
* **Stateful session security (`AUTH-09`):** Under `--active-conformance`, runs only on stateful `2025-11-25` targets with a negotiated `Mcp-Session-Id` (stateless eras or empty session IDs complete with `not_applicable`). Replays Principal A's session ID without `Authorization` (`AUTH-SESSION-AS-AUTH`, `critical`), verifies Principal B authenticates independently before replaying Principal A's session ID with Principal B's token (`AUTH-SESSION-CROSS-PRINCIPAL-HIJACK`, `high`), and samples 10 `initialize` session IDs (torn down best-effort with `DELETE`, tolerating `404`/`405`) through the shared entropy analyzer (`AUTH-SESSION-ID-PREDICTABLE`, `high`).
* **Schema hygiene (`SCH-01`–`03`):** Lints both `inputSchema` and explicit `outputSchema` documents (output findings anchored under `outputSchema` while input anchors stay unchanged) and flags any non-fragment `$id` at any schema depth that alters base-URI resolution as `SCHEMA-REMOTE-REF` (`high`); `$schema` dialect identifiers are never flagged.
* **MCP Apps (`EXT-05`):** Performs mandatory `resources/read` for every `ui://` resource; content-item `_meta.ui` overrides `resources/list` metadata. `pkg/appaudit` exempts parent/top outbound wildcard `postMessage`, keeps non-parent outbound wildcard findings from setting `result.sink`, and emits unvalidated inbound `message` handler findings that set `result.sink` only for DOM-sink pairings or non-JSON-RPC-response data handling.
* **Server Cards & AI Catalog (`CARD-*`):** Expects HTTP `200` with `Content-Type: application/mcp-server-card+json` at `GET <endpoint>/server-card`; flags wrong media type/JSON, inline `tools[]`, internal/private hosts, and `isSecret: true` header templates; warns on HTTP `200` JSON at stale `/.well-known/mcp*` paths. Caps `/.well-known/ai-catalog.json` at 16 entries and audits cross-domain refs via `DoSecondary` with no redirects (max 16 refs/card, 4 refs/entry, 32 total).
* **Events & Webhooks (`EVT-*`):** Inactive unless `capabilities.extensions["io.modelcontextprotocol/events"]` is advertised (and `not_applicable` on `2025-11-25`). Passive checks paginate `events/list` (cap 50), test `Mcp-Name` mismatch (`-32020`), and flag stale `-32015`. Under `--active-conformance`, `EVT-02` asserts non-HTTPS/metadata/loopback `delivery.url` rejection (`-32602`/`-32027`). With webhook harness flags, binds an ephemeral TLS listener with a 128-bit `crypto/rand` path token `/telltale-wh/<32-hex>`, 256-bit shared secret (`whsec_...`, redacted), `ReadHeaderTimeout: 5s`, `MaxHeaderBytes: 16 KiB`, 64 KiB body cap, 32-request cap, optional user cert/key or 10-minute P-256 self-signed cert, raw-byte HMAC-SHA256 (`hmac.Equal`), `webhook-id != eventId`, `refreshBefore` clamped `≤ 7` days, and unconditional `events/unsubscribe` + `srv.Shutdown(context.WithoutCancel)`.
* **HTTP/2 over Stdio (`H2-*`):** `internal/h2stdio.PipeConn` wraps stdio in a deadline-aware `net.Conn` sniffing leading non-HTTP/2 bytes before initial `SETTINGS` (`H2-01`; pollution makes `H2-02` `inconclusive`). `H2-02` enforces initial `MAX_CONCURRENT_STREAMS ≤ 1024`, `MAX_HEADER_LIST_SIZE ≤ 65536`, `MAX_FRAME_SIZE ≤ 1048576`, and `INITIAL_WINDOW_SIZE ≤ 16777216`. Default execution uses fail-closed Rootless Podman (`--network=none`, reusing `internal/sandbox`); host execution requires explicit `--unsafe-host-stdio --stdio-cmd`.
* **Prompt & instruction poisoning (`POI-01`):** Evaluates `EraNegotiation.Instructions` via `rules.EvalPoisonText("description", ...)` (preserving multiline layout and the 64-byte negation lookbehind) and emits `POISON-SERVER-INSTRUCTIONS` (`high`, `POI-01`, `CWE-74`/`CWE-116`, `MCP03`/`MCP06`, `MUST`) on surface `live-instr:server` with `ProbeFingerprint` and evidence detail `instructions:<trigger>`. Probes `prompts/list` with `MCP-Protocol-Version`/`Mcp-Method` headers for `2026-07-28`+ (omitted on `2025-11-25`), paginates up to 50 pages with a 1 MiB per-page cap and visited-cursor cycle stop, treats `-32601` as `not_applicable` (still reporting any instruction findings), and evaluates prompt `name`, `title`, `description`, and `arguments[].description` via `EvalPoisonText`. For up to 16 deterministically ordered zero-required-argument prompts it sends read-only `prompts/get` with `arguments: {}` and evaluates returned text content blocks; `-32601` and `-32602` are clean non-fatal skips. Prompt findings emit `POISON-PROMPT-TEMPLATE` on surface `live-prompt:<name>` with detail `<field>:<trigger>` (e.g. `message[0].text:prompt_override`) and matched-content excerpts, while truncated pages/malformed envelopes become `inconclusive` (preserving any instructions or prompt findings already confirmed by earlier sub-probes) and transport errors never fabricate findings.
* **DPoP, ID-JAG & WIF (`AUTH-06`–`08`):** `CheckDPoP` uses stdlib `crypto/ecdsa` P-256 + `crypto/sha256` (fresh ephemeral keys per run, never logged) and runs the 7-probe ES256 negative matrix (`bearer_downgrade`, `wrong_htm`, `wrong_htu`, `wrong_ath`, `bad_cnf_jkt`, `expired_iat`, `alg_none`). `CheckIDJAG` probes `token_endpoint` via `DoSecondary` with synthetic `https://untrusted-idp.telltale.invalid`, flags leaked IdP allowlists and active `refresh_token` issuance, and **never** flags spec-allowed ID-JAG token reuse. `CheckWIF` applies `internal/wif.ValidateSPIFFEURI` across discovery/PRM/AS metadata (shared with offline static WIF extraction).