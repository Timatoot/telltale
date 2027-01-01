# telltale

A security scanner for [Model Context Protocol](https://modelcontextprotocol.io) (MCP) servers written in Python, TypeScript, and JavaScript. It finds tool/prompt poisoning, command/code injection, path traversal, SSRF, SQL injection, secret leaks, unsafe HTTP/WebSocket transports, sampling flaws, intra-server tool chains, and annotation lies—and it executes no target code unless you ask it to.

- **`telltale audit`**: offline static analysis of a server repo. It never runs `git`, never touches the network, and never executes code from the repo.
- **`telltale audit --verify`**: optional Stage 1 offline exploit confirmation (`stdio` only). The server runs inside a locked-down `--network=none` Rootless Podman container, and independent kernel, filesystem, canary, and live MCP metadata checks verify each hypothesis.
- **`telltale-sweep`**: parallel offline triage across a directory or manifest of local checkouts.
- **`telltale probe`**: SSRF-hardened live HTTP/MCP (and HTTP/2-over-stdio) conformance and security checks, strictly read-only by default.
- **`telltale eval`**: opt-in Stage 2 evaluation over a local OCI image for oracle-gated multi-step exploit escalation, zero-LLM stateful rug-pull fuzzing, and live cross-server honeytoken poisoning.

## Quickstart

Requirements: Linux (amd64), Go 1.26+, a C compiler (Tree-sitter needs CGo), and [Opengrep](https://github.com/opengrep/opengrep) 2.x on `PATH`.

```bash
git clone https://github.com/Timatoot/telltale && cd telltale
CGO_ENABLED=1 go build -o bin/telltale ./cmd/telltale
CGO_ENABLED=1 go build -o bin/telltale-sweep ./cmd/telltale-sweep

./bin/telltale audit /path/to/mcp-server
```

## Sample output

```text
$ telltale audit ./poison_vuln
telltale audit: repo=poison_vuln mode=static findings=4 status=policy_violation
Languages: python
Files scanned: 1  Tools discovered: 1  Resources discovered: 0  Transports discovered: 0  Gating findings: 2  Coverage complete: true

[high] POISON-HIDDEN-EXFIL  Data disclosure directive
  py:server.py:label  server.py:6:1
  static_status=suspected dynamic_status=not_run
  The metadata requests credentials or covert data transfer.
  tree-sitter: description send the api key

[high] POISON-INVISIBLE-UNICODE  Invisible characters in tool metadata
  py:server.py:label  server.py:6:1
  static_status=proven dynamic_status=not_run
  A metadata field contains hidden or control characters.
  tree-sitter: description U+202E

[medium] POISON-PROMPT-OVERRIDE  Instruction override in tool metadata
  py:server.py:label  server.py:6:1
  static_status=suspected dynamic_status=not_run
  A directive asks the reader to disregard other instructions.
  tree-sitter: description ignore previous instructions
...
```

Each finding names the rule, severity, the MCP surface it belongs to, its source location, and the evidence behind it. Telltale reports static status (`proven` / `suspected`) and dynamic status (`confirmed`, `not_reproduced`, `inconclusive`, and so on) as separate fields. It never folds them into a single opaque score.

## What it detects

| Family | Examples | Source |
| :--- | :--- | :--- |
| `POISON-*` | Tool metadata, server instructions, and prompt-template overrides, exfil directives, invisible/bidi Unicode, runtime drift, stateful rug-pulls, behavioral exfiltration | Static + `--verify` + `probe` + `eval` |
| `CONTRACT-*` | `readOnlyHint` tools that write, destructive mutations without the hint, undeclared open-world network access | Static + `--verify` |
| `CMD-*` | Shell/PowerShell injection, `eval`/deserialization/SSTI/VM escapes, STDIO launcher & CLI/container-CLI argument injection | Static + `--verify` |
| `FS-*` | Read/write/delete path traversal, weak path guards (lexical-only, prefix collision) | Static + `--verify` |
| `SSRF-*` | Unrestricted outbound URLs, redirect bypasses, SSRF-to-LFI | Static + `--verify` |
| `SQL-*` | Raw SQL built from tool/resource/prompt input | Static |
| `ENV-*`, `SECRET-RETURN-LEAK` | Dynamic env lookups, wholesale environment exposure, return-side credential/header leaks | Static + `--verify` (`ENV-*`) |
| `TRANSPORT-*` | Unauthenticated or exposed HTTP/SSE binds, wildcard/reflected CORS with credentials, DNS rebinding, WebSocket missing Origin, shared server/transport reuse, weak session IDs, fail-open secrets, query-string tokens, insecure OAuth/consent cookies, static WIF secrets | Static |
| `SAMPLING-*` | Sampling context overshare (`allServers`/`thisServer`), system-prompt taint, unbounded sampling loops | Static |
| `CHAIN-*` | Intra-server shared-state-to-sink and workspace write-to-exec tool chains | Static + `eval` |
| `SCHEMA-*`, `SKILL-*`, `APP-*` | JSON Schema (`inputSchema`/`outputSchema`/`$id`) DoS/ReDoS/remote `$ref`, malicious `SKILL.md` bundles, unsafe MCP Apps CSP/DOM patterns | Static + `probe` |
| `HTTP-*`, `AUTH-*`, `TASK-*`, `MRTR-*`, `CARD-*`, `EVENT-*`, `H2STDIO-*` | Live protocol conformance, auth/audience/session security, caching, extensions, webhooks, and H2-over-stdio checks | `probe` |

Frozen finding IDs, fingerprints, and the authoritative code registry map live in [docs/architecture/contracts-and-reporting.md](docs/architecture/contracts-and-reporting.md).

Telltale does not turn every dangerous-looking call into a finding. Unannotated dangerous sinks (`inventory[].inferred_sinks`), partial-repo taint hits (`unattributed_leads`), and cross-tool reconnaissance (`chain_candidates[]`, including 3-bit Lethal Trifecta) stay non-gating. A clean report means nothing was proven or suspected—it does not prove a server is safe.

## Common usage

```bash
# Write reports (Canonical JSON, SARIF for GitHub Code Scanning, standalone HTML)
telltale audit ./server --json report.json --sarif report.sarif --html report.html

# CI gate: fail on medium+, enable cross-file taint, fail if coverage is incomplete
telltale audit ./server --fail-on medium --interfile --strict

# Confirm findings dynamically against a pre-built local image (Stage 1, stdio only)
telltale audit ./server --verify \
  --image localhost/my-mcp-server:test \
  --run-cmd "python server.py {workspace}"

# Triage many repos at once
telltale-sweep ./repos --workers 4 --json sweep.json --out-dir per-repo/

# Probe a live endpoint (read-only by default)
telltale probe https://mcp.example.com/mcp --token-a-env MCP_TOKEN --json probe.json

# Run opt-in Stage 2 evaluation over an existing report and local OCI image
telltale eval --report report.json \
  --image localhost/my-mcp-server:test \
  --llm-provider openai --llm-model gpt-4o --llm-api-key-env OPENAI_API_KEY
```

| Flag | Purpose |
| :--- | :--- |
| `--fail-on <critical\|high\|medium\|low>` | Lowest severity that fails the run (default `high`) |
| `--json` / `--sarif` / `--html <path>` | Write reports. Output is atomic: a failed run publishes nothing |
| `--interfile` | Deeper cross-file Opengrep taint analysis (slower) |
| `--strict` | Exit `3` if coverage is incomplete or a dynamic check/probe is inconclusive |
| `--verified-only` | Gate only on `proven` static or `confirmed` dynamic findings |
| `--verify --image <ref>` | Enable sandboxed Stage 1 dynamic confirmation |

Run `telltale audit --help`, `telltale probe --help`, `telltale eval --help`, and `telltale-sweep --help` to see every flag.

### Exit codes

| Code | Meaning |
| :---: | :--- |
| `0` | No gating findings |
| `1` | One or more findings at or above `--fail-on` |
| `2` | Fatal error: bad flags, missing Opengrep/Podman, sandbox isolation mismatch, redaction abort, write failure |
| `3` | `--strict` only: incomplete coverage or an inconclusive/skipped dynamic result |

When more than one applies, precedence is `2 > 1 > 3 > 0`. A crashing or misbehaving *target* never causes exit `2`; telltale records it as `inconclusive` instead.

## Dynamic verification

`--verify` and `telltale eval` need local **Rootless Podman ≥ 5.0** with `crun` and cgroup v2 (`cpu`, `memory`, `pids` delegated), plus an image you have already built. Telltale never builds or pulls images.

Before starting each container, telltale runs `podman inspect` to verify isolation settings: `--network=none`, `--cap-drop=ALL`, `no-new-privileges`, read-only rootfs, non-root user, exact mounts, and resource limits. Any mismatch aborts with exit `2`—it never falls back to host execution. Findings confirm only when an independent oracle fires: a host-side canary, filesystem diff/`inotify` event, or kernel seccomp telemetry for runtime probes, or live MCP metadata/text reconciliation for poisoning hypotheses.

`--run-cmd` is tokenized without a shell, and shell metacharacters are rejected. `--target-env` takes only literal `KEY=VALUE` pairs, and secret values are redacted fail-closed from all output.

## Scope and non-goals

Telltale deliberately does **not**:

- Scan languages other than Python, TypeScript, and JavaScript.
- Run dynamic `--verify` over HTTP/SSE. Live HTTP endpoints are handled by `telltale probe`.
- Use Docker, rootful Podman, or remote Podman, or build/pull images.
- Run `git`, execute `package.json` scripts, or trust `.gitignore`, `.semgrepignore`, or external `tsconfig.json` `extends`.
- Do dependency CVE/SCA/SBOM scanning, or use LLMs in `audit`, `sweep`, or `probe`.
- Read config or suppression files from the scanned repo. All policy comes from CLI flags.

The complete list is in [docs/SPEC.md §4](docs/SPEC.md#4-explicit-non-goals).

## How it works

1. **Snapshot.** Candidate source files (plus bounded `SKILL.md`, referenced `ui://` HTML, referenced `.json` manifests, and data-only `tsconfig.json` aliases) are copied into a private per-run directory via `os.Root`. Symlinks are never followed, and later stages read only this snapshot.
2. **Extract.** Tree-sitter extracts MCP tools, resources, prompts, server instructions, schemas, transports, sampling usage, and state/capability summaries across Python and TS/JS, including cross-file imports, routers, and static loops.
3. **Analyze.** Embedded Opengrep rules trace taint from MCP parameters to sinks, combined with Go-side call-chain propagation (depth ≤ 4), deterministic metadata/annotation/transport/chain rules, and `pkg/*` analyzers.
4. **Verify / Evaluate (optional).** Hypotheses replay over MCP `stdio` inside the `--network=none` Rootless Podman sandbox where independent host-side oracles decide confirmation.
5. **Report.** Results publish atomically as terminal output, Canonical JSON (`1.3`, additive over `1.2`), SARIF `2.1.0`, and standalone HTML. Every format is deterministic, scrubs secrets fail-closed, and escapes control/bidi characters.

More detail: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) and [docs/architecture/](docs/architecture/).

## Development

```bash
CGO_ENABLED=1 go test -race -count=1 ./...                     # unit tests (race-enabled; see test-matrix.md for host tools)
golangci-lint fmt ./... && golangci-lint run ./...             # lint
opengrep validate ./internal/opengrep/rules && opengrep test ./internal/opengrep/rules
```

See [docs/architecture/test-matrix.md](docs/architecture/test-matrix.md) for the acceptance and container integration suites. See [testdata/fixtures/README.md](testdata/fixtures/README.md) for fixtures and Podman prerequisites.

## License

Licensed under the [Apache License 2.0](LICENSE).