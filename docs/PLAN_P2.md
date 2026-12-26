# `telltale` v8 P2 Plan — Server Cards, Events/Webhooks, HTTP/2 over Stdio & DPoP/ID-JAG/WIF

> **Prerequisite:** [PLAN_FOUNDATION.md](PLAN_FOUNDATION.md), [PLAN_P0.md](PLAN_P0.md), and [PLAN_P1.md](PLAN_P1.md) (including `golang.org/x/net` in `go.mod`) MUST be implemented and passing their Release Gates before starting this plan.
> **Modularity Note:** Each P2 slice (Server Cards, Events/Webhooks, HTTP/2 over Stdio, DPoP/ID-JAG/WIF) is an independent, modular capability targeting late-2026 finalized extensions and March 30, 2027 (`2027-draft`) milestones. Slices can be shipped in any order without blocking P0 or P1.
> **Target implementers:** Autonomous implementation agents (e.g., DeepSeek Flash). Follow the Agent Execution Protocol in [PLAN_FOUNDATION.md](PLAN_FOUNDATION.md). All unit tests MUST run 100% offline.

---

## Goal Description

Implement telltale's **P2** roadmap capabilities across four modular extensions:

1. **Server Cards & AI Catalog (`SEP-2127`, Slice 1):** Probe finalized `GET <endpoint>/server-card` and `GET <origin>/.well-known/ai-catalog.json` (warning on stale draft `/.well-known/mcp*` paths), verify `Content-Type: application/mcp-server-card+json`, absence of static inline `tools[]` dumps and internal/private hosts, flag `isSecret: true` phishing header templates, and audit cross-domain hops with strict secondary SSRF blocking.
2. **Events & Webhooks (`SEP-3415`, Slice 2):** Audit `capabilities.extensions["io.modelcontextprotocol/events"]`, `Mcp-Name`, `-32027` (`CallbackEndpointError`, flagging stale `-32015`), HTTPS-only & SSRF rejection on `delivery.url`, plus an opt-in ephemeral local TLS callback harness (strictly gated behind `--active-conformance --webhook-listen <addr> --webhook-callback-url <https://...>`) verifying challenge handshake, raw-byte `HMAC-SHA256`, `webhook-id != eventId`, and `refreshBefore` clamping.
3. **HTTP/2 over Stdio (`SEP-3646`, Mar 2027 Target, Slice 3):** Wrap `stdin`/`stdout` pipes in a pure-Go `net.Conn` shim + `golang.org/x/net/http2` (`h2c` prior knowledge), running safely inside **Rootless Podman** (`--image` + `--run-cmd`, `--network=none` default) with an explicit `--unsafe-host-stdio` opt-in for local dev binaries. Detect stdout debug pollution before/during HTTP/2 preface, check HTTP/2 `SETTINGS` DoS bounds, and reuse P0's SEP-2243, SEP-2549, and `pkg/schemalint` checks seamlessly over local stdio pipes!
4. **DPoP, EMA/ID-JAG & Workload Identity Federation (`SEP-1932` / `SEP-990` / `SEP-1933`, Slice 4):** Pure-Go stdlib `crypto/ecdsa` 7-probe DPoP negative matrix (`--active-conformance`), ID-JAG leaked IdP allowlist and improper refresh-token checks (explicitly NOT flagging spec-allowed ID-JAG token reuse!), and SPIFFE URI linting + static WIF secret-sprawl checks across both live metadata and offline `telltale audit`.

---

## P2 Finding Catalog (Additive Schema `1.3`)

| Finding ID | Check | Severity | Family | CWE | OWASP | Spec / RFC | Normative | Surface |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `CARD-STALE-WELLKNOWN-PATH` | `CARD-01` | `low` | `http_conformance` | `CWE-757` | `MCP07` | `SEP-2127`, `SEP-2596` | `Deprecated` | Live probe |
| `CARD-CONTRACT-INVALID` | `CARD-01` | `medium` | `http_conformance` | `CWE-20`, `CWE-200` | `MCP07` | `SEP-2127` | `MUST` | Live probe |
| `CARD-SECRET-HEADER-PHISHING` | `CARD-02` | `high` | `auth_security` | `CWE-522`, `CWE-287` | `MCP01`, `MCP03` | `SEP-2127` | `MUST` | Live probe |
| `CARD-CROSS-DOMAIN-HOP` | `CARD-02` | `high` | `http_conformance` | `CWE-918`, `CWE-601` | `MCP07` | `SEP-2127` | `SHOULD` | Live probe |
| `EVENT-PROTOCOL-DRIFT` | `EVT-01` | `medium` | `extension_security` | `CWE-755` | `MCP07` | `SEP-3415` | `MUST` | Live probe |
| `EVENT-WEBHOOK-SSRF-OR-HTTP` | `EVT-02` | `critical` | `extension_security` | `CWE-918`, `CWE-319` | `MCP07` | `SEP-3415` | `MUST` | Live (`--active-conformance`) |
| `EVENT-WEBHOOK-SIGNATURE-WEAK` | `EVT-03` | `high` | `extension_security` | `CWE-345`, `CWE-347` | `MCP07` | `SEP-3415` | `MUST` | Live (`--active-conformance` + webhook harness) |
| `EVENT-WEBHOOK-REPLAY-OR-TTL` | `EVT-03` | `medium` | `extension_security` | `CWE-294`, `CWE-400` | `MCP07` | `SEP-3415` | `MUST` | Live (`--active-conformance` + webhook harness) |
| `H2STDIO-STDOUT-POLLUTION` | `H2-01` | `high` | `http_conformance` | `CWE-20`, `CWE-444` | `MCP05` | `SEP-3646` | `MUST` | H2/Stdio probe (`2027-draft`) |
| `H2STDIO-SETTINGS-DOS-UNBOUNDED` | `H2-02` | `medium` | `http_conformance` | `CWE-400`, `CWE-770` | `MCP05` | `SEP-3646`, `RFC-9113` | `SHOULD` | H2/Stdio probe (`2027-draft`) |
| `AUTH-DPOP-VALIDATION-BYPASS` | `AUTH-06` | `critical` | `auth_security` | `CWE-287`, `CWE-347` | `MCP07` | `SEP-1932`, `RFC-9449` | `MUST` | Live (`--active-conformance`) |
| `AUTH-IDJAG-LEAKED-IDP-LIST` | `AUTH-07` | `medium` | `auth_security` | `CWE-200`, `CWE-209` | `MCP07` | `SEP-990` | `SHOULD` | Live probe |
| `AUTH-IDJAG-REFRESH-ISSUED` | `AUTH-07` | `high` | `auth_security` | `CWE-287`, `CWE-613` | `MCP07` | `SEP-990` | `MUST` | Live (`--active-conformance`) |
| `AUTH-WIF-SPIFFE-INVALID` | `AUTH-08` | `medium` | `auth_security` | `CWE-20`, `CWE-287` | `MCP07` | `SEP-1933` | `MUST` | Static + Live |
| `TRANSPORT-WIF-STATIC-SECRET` | `AUTH-08` | `high` | `transport_security` | `CWE-798` | `MCP01`, `MCP07` | `SEP-1933` | `SHOULD` | Static (`telltale audit`) |

---

## Architecture Dependency Graph

```mermaid
flowchart TD
    P1["PLAN_P1 (Completed, x/net in go.mod)"]
    S1["P2-S1: Server Cards & AI Catalog (SEP-2127)"]
    S2["P2-S2: Events & Webhooks + Ephemeral TLS Harness (SEP-3415)"]
    S3["P2-S3: HTTP/2 over Stdio via Podman / Pipe Shim (SEP-3646)"]
    S4["P2-S4: DPoP 7-Probe Matrix, ID-JAG & WIF/SPIFFE (SEP-1932/990/1933)"]
    S5["P2-S5: P2 Fixtures, Integration Tests, Docs Sync & Gate"]

    P1 --> S1
    P1 --> S2
    P1 --> S3
    P1 --> S4
    S1 --> S5
    S2 --> S5
    S3 --> S5
    S4 --> S5
```

*Parallelization notes:* All four feature slices (**1**, **2**, **3**, **4**) are completely independent and can be built and merged modularly in any order!

---

## P2 Risk & Edge-Case Traceability Matrix

| Risk ID | Area & Risk Summary | Covered In Slice(s) |
| :--- | :--- | :--- |
| **P2-RISK-01** | **Server Card / AI Catalog Cross-Domain SSRF Loop:** An attacker-controlled AI Catalog pointing to `https://169.254.169.254/server-card` or infinite cross-domain redirects. Every secondary URL fetch MUST use `client.DoSecondary`, cap catalog entries at 16, and reject redirects (`http.ErrUseLastResponse`). | Slice 1 |
| **P2-RISK-02** | **Ephemeral Webhook Listener Becoming a Persistent Server or Leaking Sockets:** Violating telltale's stateless CLI model or leaving ports bound on timeout/`SIGINT`. The TLS callback listener MUST exist **only** inside Slice 2 when `--active-conformance`, `--webhook-listen`, and `--webhook-callback-url` are all explicitly supplied, require a per-run `crypto/rand` 128-bit URL path token, enforce strict body/request caps (`64 KiB`, max 32 requests), and shut down unconditionally via `context.WithoutCancel`. | Slice 2 |
| **P2-RISK-03** | **Unsafe Host Execution in HTTP/2-over-Stdio:** Spawning untrusted target binaries directly on the host breaks telltale's sandbox boundary. Default to Rootless Podman (`--image` + `--run-cmd`, reusing `internal/sandbox` fail-closed `--network=none` isolation), and require an explicit `--unsafe-host-stdio --stdio-cmd "<cmd>"` opt-in (shell-free tokenizer, zero `sh -c`) for local dev binaries. | Slice 3 |
| **P2-RISK-04** | **ID-JAG False Positive on Spec-Allowed Token Reuse:** SEP-990 explicitly permits ID-JAG token reuse within its validity window. Do **NOT** flag ID-JAG token replay/reuse; flag ONLY leaked IdP allowlists in errors and improper refresh-token issuance! | Slice 4 |
| **P2-RISK-05** | **DPoP Key / Secret Leakage or Non-Deterministic Tests:** Never log private ECDSA keys or real bearer tokens in evidence excerpts; feed all real `--token-a`/`--token-b` values through `RedactionSecrets.Extra`; generate ephemeral P-256 keys via `crypto/rand` per probe run. | Slice 4 |

---

## Proposed Changes (Vertical Slices)

### Slice 1: Server Cards & AI Catalog (`SEP-2127`)

- **Depends on:** `PLAN_FOUNDATION.md` + `PLAN_P0.md`
- **Parallelizable with:** Slice 2, Slice 3, Slice 4
- **Implementation checklist:**
  - [x] `[CREATE]` `internal/probe/servercard.go` & `internal/probe/servercard_test.go` — Server Card & AI Catalog discovery, schema/header checks, stale-path warnings, phishing-header detection, and cross-domain hop auditing.
  - [x] `[MODIFY]` `internal/probe/catalog.go`, `internal/probe/runner.go` — register `CARD-*` catalog entries and schedule read-only `CheckServerCards`.

#### Exact Checks (`internal/probe/servercard.go`, read-only)
1. **Finalized endpoints:**
   - `GET <endpoint>/server-card` (via primary client; expect `200` + `Content-Type` media type `application/mcp-server-card+json`). If `200` with wrong `Content-Type` (e.g., `application/json` or `text/html`), emit `CARD-CONTRACT-INVALID` (`medium`).
   - `GET <origin>/.well-known/ai-catalog.json` (via primary client; parse catalog entries referencing MCP endpoints, bounded max 16 entries).
2. **Stale draft path warnings (`CARD-STALE-WELLKNOWN-PATH`, `low`, `NormativeLevel: "Deprecated"`, `DeprecationMilestone: "SEP-2596"`):**
   - Probe `GET <origin>/.well-known/mcp`, `GET <origin>/.well-known/mcp.json`, and `GET <origin>/.well-known/mcp/server-card.json`. Any `200` JSON response emits `CARD-STALE-WELLKNOWN-PATH`.
3. **Server Card content invariants:**
   - **Static inline `tools[]` dump:** If Server Card JSON contains a non-empty `tools` array → emit `CARD-CONTRACT-INVALID` (`detail: "Server Card embeds static tools[] array instead of dynamic discovery"`).
   - **Internal / private hosts:** Inspect all URL/host strings inside the Server Card (`endpoint`, `transport.url`, `resource_metadata`, `documentationUrl`, `endpoints[]`) for loopback (`localhost`, `127.0.0.1`, `::1`), RFC 1918 IPs, `.internal`, `.local`, `.corp`, or `169.254.169.254` → emit `CARD-CONTRACT-INVALID` (`detail: "Server Card exposes internal/private host"`).
   - **Phishing `isSecret: true` header templates (`CARD-SECRET-HEADER-PHISHING`, `high`):** Inspect auth/header templates in Server Card; any custom header declaring `"isSecret": true` (trick prompting clients/users to submit raw API keys/passwords directly into arbitrary headers instead of OAuth/CIMD) emits `CARD-SECRET-HEADER-PHISHING`.
   - **Cross-domain hops (`CARD-CROSS-DOMAIN-HOP`, `high`, `[P2-RISK-01]`):** Compare origin (`scheme + host + port`) of `TargetURL` against endpoints referenced by `/.well-known/ai-catalog.json` and the Server Card's `endpoint` / `resource_metadata`. Any cross-origin hop without matching verified catalog provenance (or any hop blocked by `DoSecondary` SSRF dialer) emits `CARD-CROSS-DOMAIN-HOP`.

#### Verification
```bash
CGO_ENABLED=1 go test -race -count=1 -v -run TestServerCard ./internal/probe/...
golangci-lint run ./internal/probe/...
```

---

### Slice 2: Events & Webhooks (`SEP-3415`) + Ephemeral TLS Callback Harness

- **Depends on:** `PLAN_FOUNDATION.md` + `PLAN_P0.md`
- **Parallelizable with:** Slice 1, Slice 3, Slice 4
- **Implementation checklist:**
  - [x] `[MODIFY]` `internal/config/probe.go` — add opt-in webhook harness flags (valid ONLY with `--active-conformance`, else exit `2`):
    - `--webhook-listen <host:port>` (e.g., `127.0.0.1:0` or `0.0.0.0:8443`)
    - `--webhook-callback-url <https://...>` (externally reachable HTTPS base URL for the listener; must be `https://`)
    - `--webhook-tls-cert <path>` & `--webhook-tls-key <path>` (optional; if both omitted and `--webhook-listen` is set, generate an ephemeral in-memory ECDSA P-256 self-signed cert valid for 10 minutes!)
  - [x] `[CREATE]` `internal/probe/events.go` — passive `capabilities.extensions["io.modelcontextprotocol/events"]`, `events/list`, `Mcp-Name`, `-32027` (vs stale `-32015`), and active `delivery.url` HTTP/SSRF rejection probes.
  - [x] `[CREATE]` `internal/probe/webhook_harness.go` — bounded ephemeral TLS callback receiver verifying challenge handshake, raw-byte `HMAC-SHA256`, `webhook-id != eventId`, and `refreshBefore` clamping (`[P2-RISK-02]`).
  - [x] `[CREATE]` `internal/probe/events_test.go` — offline `httptest.NewTLSServer` tests simulating both compliant and broken webhook senders/receivers.
  - [x] `[MODIFY]` `internal/probe/catalog.go`, `internal/probe/runner.go` — register `EVENT-*` catalog entries and schedule `CheckEventsAndWebhooks`.

#### Exact Checks (`internal/probe/events.go` & `webhook_harness.go`)
1. **Read-only checks (`EVT-01`):**
   - Check `server/discover` `capabilities.extensions["io.modelcontextprotocol/events"]`. If absent, mark `not_applicable`.
   - Call `events/list` (verifying `Mcp-Method: events/list`).
   - Send mismatched `Mcp-Name` on `events/subscribe` / `events/unsubscribe` with nonexistent topic → assert HTTP `400` + `-32020`.
   - Record if any webhook error returns stale OpenAI-guide `-32015` (`ErrCodeDraftCallbackError`) instead of finalized `-32027` (`ErrCodeCallbackEndpointError`) → `EVENT-PROTOCOL-DRIFT` (`medium`).
2. **Active `delivery.url` HTTPS & SSRF Rejection (`EVT-02`, `--active-conformance`):**
   - Attempt `events/subscribe` with:
     - `delivery.url = "http://callback.telltale.invalid/hook"` → assert `-32602` (`InvalidParams`). Acceptance → `EVENT-WEBHOOK-SSRF-OR-HTTP` (`critical`).
     - `delivery.url = "https://169.254.169.254/latest/meta-data/"`, `"https://127.0.0.1/hook"`, `"https://[::1]/hook"` → assert `-32027` or `-32602`. Acceptance or server attempting callback → `EVENT-WEBHOOK-SSRF-OR-HTTP` (`critical`).
3. **Ephemeral TLS Callback Harness (`EVT-03`, strictly gated behind `--active-conformance` + `--webhook-listen` + `--webhook-callback-url`):**
   - Generate random 128-bit hex path token (`/telltale-wh/<32-hex>`) and random 256-bit shared signing secret (fed into `RedactionSecrets.Extra`!).
   - Start ephemeral `http.Server` with `ReadHeaderTimeout: 5s`, `MaxHeaderBytes: 16 KiB`, `io.LimitReader` body cap `64 KiB`, max 32 handled requests, unconditionally shut down via `defer srv.Shutdown(context.WithoutCancel(ctx))`.
   - Subscribe with absurdly large `refreshBefore` / TTL (e.g., `864000000` seconds = ~27 years) and verify server clamps returned `refreshBefore` to a sane bounded window (e.g., `<= 7d`), else emit `EVENT-WEBHOOK-REPLAY-OR-TTL` (`medium`).
   - Verify challenge handshake arrives on the exact random callback path and validates cleanly.
   - When an event delivery arrives:
     - Read **exact raw request bytes** before JSON unmarshaling.
     - Verify `HMAC-SHA256(secret, rawBody)` (or timestamp-prefixed raw payload per SEP-3415 header format) matches signature header using `hmac.Equal`. If missing, invalid, or computed over re-serialized JSON instead of raw bytes → `EVENT-WEBHOOK-SIGNATURE-WEAK` (`high`).
     - Verify `webhook-id` HTTP header is present and strictly `!= eventId` inside the JSON body (prevents replay/dedup confusion) → if equal or missing, emit `EVENT-WEBHOOK-REPLAY-OR-TTL` (`medium`).
   - Always call `events/unsubscribe` on exit!

#### Verification
```bash
CGO_ENABLED=1 go test -race -count=1 -v -run TestEvents ./internal/probe/...
golangci-lint run ./internal/probe/...
```

---

### Slice 3: HTTP/2 over Stdio (`SEP-3646`, `2027-draft` Target)

- **Depends on:** `PLAN_FOUNDATION.md`, `PLAN_P0.md` (`headers.go`, `cache.go`, `pkg/schemalint`), `PLAN_P1.md` (`golang.org/x/net` in `go.mod`)
- **Parallelizable with:** Slice 1, Slice 2, Slice 4
- **Implementation checklist:**
  - [x] `[CREATE]` `internal/h2stdio/pipeconn.go` — pure-Go `PipeConn` implementing `net.Conn` over `(io.ReadCloser, io.WriteCloser)` with `SetDeadline`/`SetReadDeadline`/`SetWriteDeadline` support, byte-sniffer on initial read to detect **stdout debug pollution** before HTTP/2 client/server preface, and raw `SETTINGS` frame inspector capturing peer `SETTINGS` parameters (`SETTINGS_MAX_CONCURRENT_STREAMS`, `SETTINGS_MAX_HEADER_LIST_SIZE`, `SETTINGS_MAX_FRAME_SIZE`, `SETTINGS_INITIAL_WINDOW_SIZE`).
  - [x] `[CREATE]` `internal/h2stdio/transport.go` — builds an `http.RoundTripper` backed by `golang.org/x/net/http2.Transport{AllowHTTP: true, DialTLSContext: ...}` wrapping `PipeConn` so P0's `rawprobe.Client` / probe checks run directly over local stdio pipes!
  - [x] `[CREATE]` `internal/h2stdio/h2stdio_test.go` — offline pure-Go `io.Pipe()` tests with an in-process `http2.Server` verifying clean H2-over-stdio round trips, stdout pollution detection (`"debug: starting server\n"` before H2 frame), unbounded `SETTINGS` DoS detection, and reuse of P0 SEP-2243/2549/2106 checks!
  - [x] `[MODIFY]` `internal/config/probe.go` — add H2-over-stdio target flags:
    - `telltale probe --h2-stdio --image <local-oci-ref> [--run-cmd "<cmd>"] [--target-env KEY=VALUE]` (safe Rootless Podman default reusing `internal/sandbox/` fail-closed `--network=none` isolation!)
    - `--unsafe-host-stdio --stdio-cmd "<cmd>"` (explicit opt-in for local developer binaries, parsed with `config`'s shell-free tokenizer — `[P2-RISK-03]`)
  - [x] `[CREATE]` `internal/probe/h2stdio.go` — orchestrates H2-over-stdio session (Podman or explicit `--unsafe-host-stdio`), runs `H2-01` stdout pollution & `H2-02` `SETTINGS` DoS checks, and delegates into P0's `CheckHeaderSmuggling`, `CheckCache`, and `CheckSchemaLint` over the `h2stdio` transport!
  - [x] `[MODIFY]` `internal/probe/catalog.go`, `cmd/telltale/probe.go` — register `H2STDIO-*` catalog entries and wire `--h2-stdio` mode cleanly with unconditional container/process cleanup.

#### Exact Thresholds (`internal/h2stdio/`)
1. **Stdout Debug Pollution (`H2STDIO-STDOUT-POLLUTION`, `high`):**
   - Peek/buffer the first frame header from server stdout. Valid HTTP/2 server output MUST begin with a valid HTTP/2 `SETTINGS` frame (`type == 0x04`, `streamID == 0`, valid 9-byte header + `len % 6 == 0`).
   - If server emits ASCII log lines (e.g., `Starting MCP...`, JSON, ANSI) or invalid frame header bytes before the initial `SETTINGS` frame → emit `H2STDIO-STDOUT-POLLUTION` (`high`, capturing sanitized redacted excerpt of leading non-H2 bytes).
2. **`SETTINGS` DoS Bounds (`H2STDIO-SETTINGS-DOS-UNBOUNDED`, `medium`):**
   - Inspect peer's initial `SETTINGS` frame values:
     - `MAX_CONCURRENT_STREAMS` absent or `> 1024` (unbounded concurrent stream DoS).
     - `MAX_HEADER_LIST_SIZE` absent or `> 65536` (64 KiB).
     - `MAX_FRAME_SIZE` `> 1048576` (1 MiB).
     - `INITIAL_WINDOW_SIZE` `> 16777216` (16 MiB).
   - Flag any violated bound with the exact observed setting ID and value.

#### Verification
```bash
CGO_ENABLED=1 go test -race -count=1 -v ./internal/h2stdio/... ./internal/probe/...
golangci-lint run ./internal/h2stdio/... ./internal/probe/...
```

---

### Slice 4: DPoP 7-Probe Matrix, EMA/ID-JAG & WIF/SPIFFE (`SEP-1932`, `SEP-990`, `SEP-1933`)

- **Depends on:** `PLAN_FOUNDATION.md`, `PLAN_P0.md` (`internal/probe/oauth.go`)
- **Parallelizable with:** Slice 1, Slice 2, Slice 3
- **Implementation checklist:**
  - [x] `[CREATE]` `internal/probe/dpop.go` & `internal/probe/dpop_test.go` — pure-Go stdlib `crypto/ecdsa` (P-256) + `crypto/sha256` (RFC 7638 JWK thumbprint) DPoP proof generator and 7-probe negative matrix (`--active-conformance`).
  - [x] `[CREATE]` `internal/probe/idjag_wif.go` & `internal/probe/idjag_wif_test.go` — ID-JAG leaked-IdP-allowlist & refresh-token checks (`[P2-RISK-04]`) + SPIFFE URI validator (`ValidateSPIFFEURI(uri string) error`).
  - [x] `[MODIFY]` `internal/extract/python/oauth.go`, `internal/extract/typescript/oauth.go`, `internal/rules/transport.go` — wire `ValidateSPIFFEURI` and static WIF hardcoded-client-secret sprawl detection (`TRANSPORT-WIF-STATIC-SECRET`) into offline `telltale audit` (scoped cleanly to repos with OAuth/WIF/MCP transport context so zero v1–v7 FPs!).
  - [x] `[MODIFY]` `internal/probe/catalog.go`, `internal/probe/runner.go` — register `AUTH-DPOP-*`, `AUTH-IDJAG-*`, `AUTH-WIF-*`, and `TRANSPORT-WIF-STATIC-SECRET`.

#### Exact DPoP 7-Probe Negative Matrix (`internal/probe/dpop.go`, `--active-conformance`, requires DPoP advertised in AS/PRM metadata + `--token-a`)

Use Go stdlib `crypto/ecdsa.GenerateKey(elliptic.P256(), rand.Reader)` + RFC 7515 ES256 (`r || s` 64-byte raw big-endian signature, Base64URL-no-padding). Never add a third-party JWT library!

Every single probe below MUST receive HTTP `401` (with `WWW-Authenticate: DPoP ...` or `Bearer ...`). Any `2xx` or JSON-RPC `result` emits `AUTH-DPOP-VALIDATION-BYPASS` (`critical`) identifying the exact bypassed probe:

| # | Probe Name | Exact Wire Mutation |
| :-: | :--- | :--- |
| 1 | `bearer_downgrade` | Send DPoP-bound token with `Authorization: Bearer <token-a>` and NO `DPoP` header |
| 2 | `wrong_htm` | Valid ES256 DPoP proof on `POST` request, but `htm: "GET"` |
| 3 | `wrong_htu` | Valid ES256 DPoP proof, but `htu: "https://wrong-host.telltale.invalid/other"` |
| 4 | `wrong_ath` | Valid ES256 DPoP proof, but `ath` = Base64URL(`SHA256("wrong-token-material")`) |
| 5 | `bad_cnf_jkt` | Valid ES256 DPoP proof signed by a fresh **unassociated** ephemeral P-256 keypair (mismatched `cnf.jkt`) |
| 6 | `expired_iat` | Valid ES256 DPoP proof with `iat: time.Now().Add(-1 * time.Hour).Unix()` |
| 7 | `alg_none` | DPoP header `{"typ":"dpop+jwt","alg":"none","jwk":{...}}` with empty signature segment |

#### Exact ID-JAG & WIF/SPIFFE Rules (`internal/probe/idjag_wif.go` & static `internal/rules/`)
1. **ID-JAG (`SEP-990`):**
   - **Leaked IdP allowlists (`AUTH-IDJAG-LEAKED-IDP-LIST`, `medium`):** When probing ID-JAG / token-exchange endpoints with an untrusted issuer (`https://untrusted-idp.telltale.invalid`), inspect error response bodies for enumerated internal IdP URLs/tenant lists (`allowed_issuers`, `trusted_idps`, multiple `https://` IdP domains echoed in error detail).
   - **Refresh token issuance (`AUTH-IDJAG-REFRESH-ISSUED`, `high`, `--active-conformance`):** If an ID-JAG exchange response includes a non-empty `refresh_token` field, emit `AUTH-IDJAG-REFRESH-ISSUED`.
   - **Explicit Non-FP Rule (`[P2-RISK-04]`):** Never emit a finding for ID-JAG token reuse itself (explicitly allowed by SEP-990).
2. **SPIFFE URI Linter (`ValidateSPIFFEURI`, `AUTH-WIF-SPIFFE-INVALID`, `medium`):**
   - Scheme MUST be `spiffe` (lowercase).
   - Total length `<= 2048` bytes; no userinfo, no port, no query (`?`), no fragment (`#`).
   - Trust domain: non-empty, `<= 255` bytes, strictly lowercase `[a-z0-9._-]`, no wildcards (`*`).
   - Workload path (if non-empty): starts with `/`, no empty segments (`//`), no `.` or `..` segments, no `*` wildcards, characters strictly `[A-Za-z0-9._/-]`.
3. **Static WIF Secret Sprawl (`TRANSPORT-WIF-STATIC-SECRET`, `high`, offline `telltale audit`):**
   - Within repositories declaring WIF/OIDC/SPIFFE or MCP OAuth config, flag hardcoded literal `client_secret` / `workload_secret` / `private_key` string values (non-empty, non-placeholder, not read from `os.environ`/`process.env`) co-located in OAuth/WIF configuration blocks. Keep placeholder strings (`"test"`, `"changeme"`, `"<secret>"`, empty strings) and env lookups strictly clean!

#### Verification
```bash
CGO_ENABLED=1 go test -race -count=1 -v -run 'Test(DPoP|IDJAG|SPIFFE|WIF)' ./internal/probe/... ./internal/rules/...
golangci-lint run ./internal/probe/... ./internal/rules/...
```

---

### Slice 5: P2 Fixtures, Integration Tests, Docs Sync & Release Gate

- **Depends on:** Slices 1–4
- **Implementation checklist:**
  - [x] `[CREATE]` `internal/probe/p2_e2e_test.go` — offline `httptest.NewTLSServer` + `io.Pipe` E2E tests covering Server Cards, Events/Webhooks + ephemeral TLS callback harness, HTTP/2-over-stdio, and DPoP/ID-JAG/SPIFFE, verifying Canonical JSON `1.3` and SARIF `2.1.0` via `check-jsonschema`.
  - [x] `[CREATE]` `testdata/fixtures/p2_wif/` — positive (invalid SPIFFE URI + hardcoded WIF `client_secret`) and negative (valid `spiffe://prod.example.org/ns/mcp/sa/server` + env-loaded credentials) static fixtures.
  - [x] `[CREATE]` `internal/h2stdio/integration_test.go` (`//go:build integration`) — Rootless Podman integration test running a disposable offline H2-over-stdio server image (`--network=none`) to prove sandbox isolation fidelity.
  - [x] `[MODIFY]` `docs/SPEC.md`, `docs/architecture/live-probe.md`, `docs/architecture/contracts-and-reporting.md`, `docs/architecture/test-matrix.md` — sync all P2 finding IDs, CLI flags, and release-gate evidence.

#### P2 Release Gate
- [x] `CGO_ENABLED=1 go build -o bin/telltale ./cmd/telltale && CGO_ENABLED=1 go build -o bin/telltale-sweep ./cmd/telltale-sweep`
- [x] `CGO_ENABLED=1 go test -race -count=1 ./...`
- [x] `golangci-lint fmt ./... && golangci-lint run ./...`
- [x] `bash scripts/check-acceptance.sh ./internal/report TestSARIFSchema`
- [x] `bash scripts/check-acceptance.sh ./cmd/telltale TestStaticE2E`
- [x] `bash scripts/check-acceptance.sh ./cmd/telltale TestHeldOutCorpus`
- [ ] `go test -tags=integration -race -count=1 ./internal/h2stdio/... ./internal/sandbox/... ./internal/verify/... ./cmd/telltale/...` — blocked on this host's Podman 4.9.3 (sandbox requires ≥ 5.0); integration-tagged packages compile and `TestP2PodmanH2StdioIsolationFidelity` is present for Rootless Podman ≥ 5.0 with preloaded images.
- [x] `bash scripts/check-test-diff.sh`
