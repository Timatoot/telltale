# Live HTTP/MCP Probing & Reporting — Architecture & Contracts

This document specifies the networked `telltale probe` boundary: the raw HTTP/MCP wire client (`internal/rawprobe`), two-tier dial-time SSRF defense, finalized `2026-07-28` error codes, protocol era negotiation, read-only vs. `--active-conformance` gating, multi-tenant token redaction, HTTP/2-over-stdio, live checks, and shared public offline analyzers (`pkg/*`).

> **Boundary:** Outbound network access exists **only** behind compile-time-isolated networked surfaces: `telltale probe` (`cmd/telltale/probe.go`, `internal/config/probe.go`, `internal/rawprobe`, `internal/probe`, `internal/h2stdio`) and Stage 2 `telltale eval` (see [dynamic-verify.md §5](dynamic-verify.md#5-stage-2-opt-in-networked-evaluation-boundary)). All offline audit/sweep/Stage-1-verify packages and `pkg/*` analyzers remain strictly offline with zero network sockets and zero host target code execution. All probe tests run 100% offline against `httptest` and `io.Pipe`.

---

## 1. Offline vs. Networked Boundary

* **Offline surface:** `cmd/telltale` audit/Stage-1-verify flow, `cmd/telltale-sweep`, `internal/audit`, `internal/ingest`, `internal/extract`, `internal/opengrep`, `internal/rules`, `internal/model`, `internal/report`, `internal/sandbox`, `internal/verify`, and `pkg/*` must never open outbound network sockets, execute target code on the host, or import networked packages (`internal/rawprobe`, `internal/probe`, `internal/eval`). `telltale audit --verify` stays `stdio`-only inside `--network=none` Rootless Podman containers.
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
| `--token-a` / `--token-a-env` / `--token-a-file` | `""` | Principal A bearer token. Mutually exclusive sources; empty/unset/invalid source exits `2`. File trims trailing `\r\n`, max `16 KiB`. |
| `--token-b` / `--token-b-env` / `--token-b-file` | `""` | Principal B bearer token for multi-tenant differential checks (same rules). Requires Principal A, else exit `2`. |
| `--wrong-aud-token` / `--wrong-aud-token-env` / `--wrong-aud-token-file` | `""` | Valid-signature wrong-audience bearer token for `AUTH-03` (`AUTH-AUDIENCE-BYPASS`). Mutually exclusive sources; max `16 KiB`; trims `\r\n`; empty/whitespace/control chars exit `2`. Omitted skips cleanly (never `inconclusive`). Feeds `RedactedProbeSecrets()`. |
| `--timeout` | `10s` | Positive Go duration; per-HTTP-request timeout. |
| `--probe-budget` | `2m` | Positive Go duration; total wall-clock budget for the run. |
| `--task-tool` | `""` | Explicit tool name for active task sampling (rejects empty, control chars, or `> 256` bytes). Bypasses automatic safe-tool selection. |
| `--task-sample-count` | `16` | Active task sample count bounded to `[10, 30]`; out-of-range exits `2`. |
| `--elicitation-tool` | `""` | Explicit read-only elicitation tool name for active MRTR `requestState` probes (`--active-conformance`); non-empty when supplied. |
| `--webhook-listen` | `""` | Ephemeral callback listener `host:port` (requires `--active-conformance`; rejects invalid host/port or control chars). |
| `--webhook-callback-url` | `""` | Externally reachable `https://` base URL used for callback construction (no userinfo/query/fragment; requires `--active-conformance`; not required to match `--webhook-listen` host/port). |
| `--webhook-tls-cert` / `--webhook-tls-key` | `""` | Optional TLS cert/key pair (must be supplied together; requires `--active-conformance`). Omitted pair auto-generates an ephemeral in-memory ECDSA P-256 self-signed cert valid for `10m`. |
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
* **No implicit headers:** `Do()` never auto-injects `Origin`, `Mcp-Session-Id`, `Mcp-Method`, `Mcp-Name`, or `MCP-Protocol-Version`. `HostOverride` sets `http.Request.Host` verbatim; `RawHeaders` bypass `CanonicalMIMEHeaderKey` when exact casing matters; `SkipBody` stops after headers (used for open `text/event-stream` SSE probes).
* **No redirects or retries:** `CheckRedirect` always returns `http.ErrUseLastResponse`; `4xx`/`5xx` responses return once without retrying.
* **Bounded reads:** Uses `io.LimitReader(resp.Body, limit+1)` (per-request `MaxResponseBytes` override, e.g. `5120` for CIMD, or client default). Overflow truncates to `limit` bytes and sets `Response.Truncated = true` (callers treat truncated protocol bodies as `inconclusive`).
* **JSON-RPC & parallel dispatch:** `PostJSONRPC` encodes JSON-RPC 2.0 requests preserving raw `result`/`error.data` bytes. `DoParallel(ctx, reqs)` runs at most `16` concurrent primary requests from a shared start barrier, returning deterministic input-order results with no shared mutable state.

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

Every dial validates IPs before opening a socket:
1. Literal IP hosts parse directly via `netip.ParseAddr`; hostnames resolve via `net.DefaultResolver.LookupNetIP(ctx, "ip", host)`.
2. Call `ip = ip.Unmap()` on every resolved IP to defeat IPv4-mapped IPv6 (`::ffff:127.0.0.1`).
3. If `!allowPrivate` and **any** resolved IP is blocked (fail-closed on dual-homed DNS), return `*BlockedAddressError` without opening a socket.
4. Dial the validated literal IP directly via `net.JoinHostPort(selectedIP.String(), port)` so DNS is never re-queried between validation and connect (defeating DNS-rebinding TOCTOU).

---

## 5. Finalized `2026-07-28` Wire Error Codes (`internal/rawprobe/errcodes.go`)

All probes import these constants rather than hardcoding integers; emitting a stale draft code where `2026-07-28` requires the finalized code is itself a finding.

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
* **Negotiation captures:** Both `initialize` (`2025-11-25`) and `server/discover` (`2026-07-28`/`2027-draft`) preserve optional top-level `instructions` and `capabilities.prompts` on `EraNegotiation` (`Instructions`, `SupportsPrompts`).

---

## 7. Read-Only Default & `--active-conformance` Boundary

The default probe schedule is strictly read-only (metadata fetches, list/read calls, negative header/Origin/Host checks, nonexistent-tool `HTTP-04` probes, `POI-01` instruction/prompt inspection, and `readOnlyHint: true` zero-arg cache checks). It never invokes mutating tools or creates tasks, sessions, or webhooks.

`--active-conformance` is required for every state-creating or mutating check:
* Task entropy sampling (`EXT-02`, selecting only `readOnlyHint: true` zero-required-param tools or explicit `--task-tool`) and cross-principal task existence oracle (requires `--token-b`).
* MRTR `requestState` tamper and cross-principal replay probes (`EXT-03`, **always** sending `action: "decline"`, never `"accept"`).
* Active webhook SSRF rejection probes (`EVT-02`) and the opt-in ephemeral TLS callback harness (`EVT-03`, requiring `--webhook-listen` + `--webhook-callback-url`).
* Active CIMD SSRF negative probes (`AUTH-04`), DCR `jwks_uri` SSRF probes (`AUTH-05`), DPoP seven-probe negative matrix (`AUTH-06`), ID-JAG refresh-token issuance (`AUTH-07`), concurrent client isolation (`HTTP-08`), and stateful `Mcp-Session-Id` security (`AUTH-09`).

Disabled opt-in suites record `skipped_opt_in` and never trigger `--strict` exit `3`.

---

## 8. Multi-Tenant Token Hygiene & Fail-Closed Redaction

* **Token loading (`internal/config/probe.go`):** Mutually exclusive literal/env/file sources per token (`--token-a`, `--token-b`, `--wrong-aud-token`); Principal B requires Principal A; max `16 KiB` per file (trailing `\r\n` trimmed); never logged, embedded in URLs, or placed in fingerprints.
* **Redaction variants (`RedactedProbeSecrets()`):** For each supplied token `T` (`len(T) >= 6`), builds verbatim `T`, `base64.StdEncoding`, `base64.RawURLEncoding`, `url.QueryEscape(T)`, and for 3-segment JWTs, signature and payload segments (`len >= 8`).
* **Fail-closed guard:** Combined token variants plus ephemeral webhook secrets feed `report.RedactionSecrets` across terminal, JSON, SARIF, HTML, and `stderr`. Any surviving match aborts with exit `2` before publication. Evidence never includes raw `Authorization` headers, cookies, private response bodies, or DPoP private keys (differential cache evidence records only method names, effective scope, and truncated SHA-256 digests).

---

## 9. Reporting & Shared Public Analyzers (`pkg/*`)

* **Probe reports:** Emit Schema `1.3` `ScanReport` with `target.mode: "probe"`, canonical `target.endpoint` (or `h2-stdio://stdio`), `target.protocol_era`, `origin: "runtime"`, `static_status: "none"`, `dynamic_status: "confirmed"`, and `location: nil` (see [contracts-and-reporting.md](contracts-and-reporting.md)).
* **Public analyzers (zero `internal/` imports, zero network/exec, explicit size/depth caps):**
  * `pkg/linttypes` — Shared zero-dependency `Finding`/`Severity` result contract (`Deterministic: true` → `static_status: "proven"`, `false` → `"suspected"`).
  * `pkg/schemalint` — Pure-stdlib JSON Schema 2020-12 (`SCH-01`–`SCH-03`) and `x-mcp-header` (`HTTP-05`) analyzer for `inputSchema` and explicit `outputSchema` documents, flagging non-fragment `$id` base-URI changes (`$schema` dialect identifiers are ignored).
  * `pkg/skillaudit` — Pure-stdlib bounded `SKILL.md` frontmatter parser (`64 KiB` / `2,000`-line caps), privilege-trap checks, and 3-bit Lethal Trifecta classifier (`SKL-02`, `SKL-03`).
  * `pkg/appaudit` — MCP Apps `ui://` HTML/CSP/visibility/DOM-XSS analyzer (`EXT-05`) using approved `golang.org/x/net/html`.

---

## 10. Live Probe Checks & Behavioral Contracts

Authoritative finding IDs, severities, and CWE/OWASP/SEP mappings live in `internal/probe/catalog.go` (summarized in [contracts-and-reporting.md §5](contracts-and-reporting.md#5-finding-catalogs--sarif-mapping)).

### 10.1 Check Schedule (`internal/probe/runner.go` & `h2stdio.go`)

| Check ID | Function | Scope | Opt-In / Mode |
| :--- | :--- | :--- | :--- |
| `HTTP-01` | `CheckDNSRebinding` | Origin/Host validation, non-browser CSRF `Content-Type` probes, allowed-hosts leak | Default |
| `HTTP-02`/`03` | `CheckStatelessHygiene` | Stateless `2026-07-28` method drift and honored legacy session headers | Default |
| `HTTP-04` | `CheckHeaderSmuggling` | `Mcp-Method`/`Mcp-Name` smuggling & stale draft error codes | Default (+ H2) |
| `HTTP-05` | `CheckXMCPHeader` + `pkg/schemalint` | `x-mcp-header` syntax & sensitive-header hygiene | Default |
| `HTTP-06` | `CheckCache` | Cache contract, scope drift, header mismatch & multi-tenant leak | Default (`--token-a/b` for tenant leak) (+ H2) |
| `HTTP-07` | `CheckDualEraDrift` | Legacy endpoint drift across eras | Default |
| `HTTP-08` | `CheckConcurrentIsolation` | Concurrent `id: 1` cross-client response leakage | `--active-conformance` + discovery |
| `AUTH-01`–`05` | `CheckOAuth{PRM,ASMetadata,TokenValidation,CIMD,DCR}` | PRM HTTPS, AS metadata, token/wrong-audience bypass, CIMD SSRF, DCR deprecation & `jwks_uri` SSRF | Default (active CIMD & DCR `jwks_uri` require `--active-conformance`; wrong-aud requires `--wrong-aud-token*`) |
| `AUTH-06` | `CheckDPoP` | 7-probe ES256 DPoP negative validation matrix | `--active-conformance` + `--token-a` |
| `AUTH-07` | `CheckIDJAG` | Leaked IdP allowlists & active refresh-token issuance | Default (refresh check requires `--active-conformance`) |
| `AUTH-08` | `CheckWIF` (+ offline extract) | SPIFFE URI validation & static WIF secrets | Default |
| `AUTH-09` | `CheckSessionSecurity` | Session-as-auth, cross-principal hijack & session-ID entropy | `--active-conformance` + discovery (`2025-11-25` stateful only) |
| `SCH-01`–`03` | `CheckSchemaHygiene` + `pkg/schemalint` | Remote/cyclic `$ref`, `$id` base URIs, DoS limits, ReDoS, URI templates, `inputSchema`/`outputSchema` hygiene | Default (+ H2) |
| `SKL-01`–`03` | `CheckSkills` + `pkg/skillaudit` | Skill integrity, dynamic resources, frontmatter privilege traps, Lethal Trifecta | Default |
| `EXT-01`–`02` | `CheckTasks`, `CheckTaskEntropy`, `CheckTaskCrossPrincipal` | Task protocol drift, task-ID predictability & cross-principal oracle | Passive default; entropy/oracle require `--active-conformance` (+ `--token-b`) |
| `EXT-03`–`04` | `CheckElicitationAndMRTR`, `LintElicitationPayload` | Retired elicitation, unsigned/tamperable/replayable MRTR `requestState`, unsafe payloads | Passive default; active MRTR probes (unsigned `requestState`, tamper, replay) require `--active-conformance` |
| `EXT-05` | `CheckMCPApps` + `pkg/appaudit` | `ui://` CSP, destructive visibility, permissions, DOM-XSS & `postMessage` | Default |
| `CARD-01`–`02` | `CheckServerCards` | Server Card media type/contract, stale well-known paths, phishing headers, AI Catalog cross-domain hops | Default |
| `EVT-01`–`03` | `CheckEventsAndWebhooks` | Event protocol drift, webhook SSRF/HTTPS rejection, ephemeral TLS callback HMAC/replay/TTL | `EVT-01` default; `EVT-02` active; `EVT-03` active + webhook flags |
| `H2-01`–`02` | `RunH2Stdio` (`internal/h2stdio`) | Stdout pollution sniffing & HTTP/2 `SETTINGS` DoS bounds | `--h2-stdio` (`2027-draft`, delegates `HTTP-04`/`HTTP-06`/`SCH-*`) |
| `POI-01` | `CheckPromptAndInstructionPoison` | Server instructions, `prompts/list` metadata & zero-arg `prompts/get` poisoning | Default (+ discovery) |

### 10.2 Key Wire-Check Contracts
* **DNS rebinding, smuggling & cache (`HTTP-01`–`07`):** `HTTP-01` tests spoofed matching `Host == Origin` to catch naive `Origin == Host` checks, sends read-only JSON-RPC POST probes with `Content-Type: text/plain` and `application/x-www-form-urlencoded` plus spoofed `Origin` (flagging `200`/`202` under `HTTP-DNS-REBINDING-ORIGIN`; `400`/`401`/`403`/`415` benign), and uses `SkipBody` on open SSE streams. `HTTP-04` sends only read-only methods or nonexistent `tools/call` names and checks lowercase header acceptance. `HTTP-06` caps pagination at `50` pages with visited cursors, canonicalizes results ignoring JSON-RPC `id`, skips `-32601`, and respects `no-store`/`max-age=0`.
* **Concurrent client isolation (`HTTP-08`):** Under `--active-conformance`, sends `4` concurrent pairs of disjoint read-only methods (`tools/list` vs. `ping`, or `prompts/list` when advertised) with identical `id: 1` (initializing two independent sessions on stateful `2025-11-25`, torn down best-effort with `DELETE`). Emits `HTTP-CROSS-CLIENT-LEAK` (`critical`) only when one stream receives the sibling stream's characteristic result structure; transport errors, non-2xx, malformed envelopes, and unknown shapes never classify as leaks.
* **OAuth hardening (`AUTH-01`/`03`/`04`/`05`):** `AUTH-01` requires `https://` for `resource_metadata` URLs. `AUTH-03` tests synthetic invalid bearer/query tokens and, when `--wrong-aud-token*` is set, emits `AUTH-AUDIENCE-BYPASS` (`critical`) on `200`/`202` execution (cleanly skipping when omitted). `AUTH-04` active CIMD probes test loopback IPv4/IPv6, RFC 1918 IPs, and private DNS (`localhost`, `internal.local`, `metadata.google.internal`). `AUTH-05` emits `AUTH-DCR-DEPRECATED` and, under `--active-conformance`, POSTs loopback/IMDS `jwks_uri` targets (`http://127.0.0.1/jwks.json`, `http://169.254.169.254/latest/meta-data/`), emitting `AUTH-DCR-SSRF-JWKS` on `2xx` (`400`/`401`/`403`/`404`/`405`/`422` benign; unexpected statuses `inconclusive`).
* **DPoP, ID-JAG, WIF & stateful sessions (`AUTH-06`–`09`):** `CheckDPoP` uses ephemeral stdlib P-256 keys (never logged) across the 7-probe ES256 negative matrix (`bearer_downgrade`, `wrong_htm`, `wrong_htu`, `wrong_ath`, `bad_cnf_jkt`, `expired_iat`, `alg_none`). `CheckIDJAG` probes `token_endpoint` via `DoSecondary` with `https://untrusted-idp.telltale.invalid`, flags leaked IdP allowlists and active `refresh_token` issuance, and **never** flags spec-allowed ID-JAG token reuse. `CheckWIF` applies `internal/wif.ValidateSPIFFEURI` across discovery/PRM/AS metadata. `AUTH-09` runs under `--active-conformance` only on stateful `2025-11-25` targets with a negotiated `Mcp-Session-Id` (stateless/empty → `not_applicable`), testing session-as-auth (`AUTH-SESSION-AS-AUTH`), verified cross-principal replay (`AUTH-SESSION-CROSS-PRINCIPAL-HIJACK`), and `10`-sample `initialize` entropy (`AUTH-SESSION-ID-PREDICTABLE`, tearing down with `DELETE` and tolerating `404`/`405`).
* **MCP Apps (`EXT-05` & `pkg/appaudit`):** Performs mandatory `resources/read` for every `ui://` resource; content-item `_meta.ui` overrides `resources/list` metadata. DOM-XSS sinks (inline handlers, `javascript:`, unsafe `srcdoc`, inline-script DOM/eval sinks) set `result.sink`. Unvalidated inbound `message` handlers always emit `APP-DOM-XSS-OR-POSTMESSAGE` and set `result.sink` only when paired with a DOM sink or non-JSON-RPC-response data handling. Outbound wildcard `postMessage(..., "*")` to `window.parent`/`parent`/`top` is exempt; non-parent outbound wildcards do not set `result.sink`. `APP-UNSAFE-INLINE-CSP` fires only when `result.sink` is true under an effective `'unsafe-inline'` CSP.
* **Server Cards & AI Catalog (`CARD-*`):** Expects HTTP `200` with `Content-Type: application/mcp-server-card+json` at `GET <endpoint>/server-card`; flags wrong media type/JSON, inline `tools[]`, internal/private hosts, `isSecret: true` header templates, and HTTP `200` JSON at stale `/.well-known/mcp*` paths. Caps `/.well-known/ai-catalog.json` at `16` entries and audits cross-domain refs via `DoSecondary` with no redirects (`16` refs/card, `4` refs/entry, `32` total).
* **Events & Webhooks (`EVT-*`):** Inactive unless `capabilities.extensions["io.modelcontextprotocol/events"]` is advertised (`not_applicable` on `2025-11-25`). Passive checks paginate `events/list` (cap `50`), test `Mcp-Name` mismatch (`-32020`), and flag stale `-32015`. Active `EVT-02` asserts non-HTTPS `delivery.url` rejection with `-32602`, and metadata/loopback `delivery.url` rejection with `-32602`/`-32027`. Active `EVT-03` binds an ephemeral TLS listener with a 128-bit `crypto/rand` path `<callback-base-path>/telltale-wh/<32-hex>`, 256-bit shared secret (`whsec_...`, redacted), `ReadHeaderTimeout: 5s`, `MaxHeaderBytes: 16 KiB`, `64 KiB` body cap, `32`-request cap, optional cert/key or `10m` P-256 self-signed cert, raw-byte HMAC-SHA256 (`hmac.Equal`), `webhook-id != eventId`, `refreshBefore ≤ 7d + 1m`, and unconditional `events/unsubscribe` + `srv.Shutdown(context.WithoutCancel)`.
* **HTTP/2 over Stdio (`H2-*`):** `internal/h2stdio.PipeConn` wraps stdio in a deadline-aware `net.Conn` sniffing leading non-HTTP/2 bytes before initial `SETTINGS` (`H2-01`; pollution makes `H2-02` `inconclusive`). `H2-02` enforces initial `MAX_CONCURRENT_STREAMS ≤ 1024`, `MAX_HEADER_LIST_SIZE ≤ 65536`, `MAX_FRAME_SIZE ≤ 1048576`, and `INITIAL_WINDOW_SIZE ≤ 16777216`. Defaults to fail-closed Rootless Podman (`--network=none`); host execution requires explicit `--unsafe-host-stdio --stdio-cmd`.
* **Prompt & instruction poisoning (`POI-01`):** Evaluates `EraNegotiation.Instructions` via multiline `rules.EvalPoisonText` (`POISON-SERVER-INSTRUCTIONS` on `live-instr:server`, detail `instructions:<trigger>`). Probes `prompts/list` (with `MCP-Protocol-Version`/`Mcp-Method` on `2026-07-28`+, omitted on `2025-11-25`) up to `50` pages / `1 MiB` per page with visited-cursor cycle stop (`-32601` → `not_applicable` while keeping instruction findings), and sends read-only `prompts/get` with `arguments: {}` for up to `16` deterministically ordered zero-required-arg prompts (`-32601`/`-32602` non-fatal). Emits `POISON-PROMPT-TEMPLATE` on `live-prompt:<name>` with detail `<field>:<trigger>`; truncated/malformed pages become `inconclusive` while preserving findings from earlier sub-probes.