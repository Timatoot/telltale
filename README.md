# telltale

A security scanner for [Model Context Protocol](https://modelcontextprotocol.io) (MCP) servers written in Python, TypeScript, and JavaScript. It finds tool poisoning, command/code injection, path traversal, SSRF, SQL injection, unsafe HTTP transports, and annotation lies, and it runs no target code unless you ask it to.

- **`telltale audit`**: offline static analysis of a server repo. It never runs `git`, never touches the network, and never executes code from the repo.
- **`telltale audit --verify`**: optional exploit confirmation. The server runs inside a locked-down `--network=none` Rootless Podman container, and canary and filesystem oracles check each hypothesis.
- **`telltale-sweep`**: parallel offline triage across a directory of local checkouts.
- **`telltale probe`**: read-only conformance and auth checks against a live MCP endpoint, with SSRF hardening.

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

Each finding names the rule, severity, the MCP tool it belongs to, its source location, and the evidence behind it. Telltale reports static confidence (`proven` / `suspected`) and dynamic results (`confirmed`, `not_reproduced`, `inconclusive`, and so on) as separate fields. It never folds them into a single score.

## What it detects

| Family | Examples | Source |
| :--- | :--- | :--- |
| `POISON-*` | Prompt overrides, hidden exfiltration directives, invisible/bidi Unicode, cross-tool misdirection, runtime metadata drift | Static + `--verify` |
| `CONTRACT-*` | `readOnlyHint` tools that write, destructive mutations without the hint, undeclared open-world network access | Static + `--verify` |
| `CMD-*` | Shell injection, `eval`/code execution, CLI argument injection | Static + `--verify` |
| `FS-*` | Read/write/delete path traversal, weak path guards | Static + `--verify` |
| `SSRF-*` | Unrestricted outbound URLs, redirect bypasses | Static + `--verify` |
| `SQL-*` | Raw SQL built from tool input | Static |
| `ENV-*` | Dynamic env lookups, wholesale environment exposure | Static + `--verify` |
| `TRANSPORT-*` | Unauthenticated or exposed HTTP/SSE binds, wildcard CORS with credentials, DNS rebinding, insecure OAuth config, token passthrough, static WIF secrets | Static |
| `SCHEMA-*`, `SKILL-*`, `APP-*` | Schema DoS/ReDoS/remote `$ref`, malicious `SKILL.md` bundles, unsafe MCP Apps CSP/DOM patterns | Static |
| `HTTP-*`, `AUTH-*`, `TASK-*`, `MRTR-*`, `H2STDIO-*`, … | Live protocol conformance, authorization, caching, and transport checks | `probe` |

The full catalog, with severities and fingerprints, lives in [docs/architecture/contracts-and-reporting.md](docs/architecture/contracts-and-reporting.md).

Telltale does not turn every dangerous-looking call into a finding. Sinks that it cannot tie to an MCP tool are listed as non-gating reconnaissance (`inventory[].inferred_sinks`, `unattributed_leads`). A clean report means nothing was proven or suspected. It does not mean the server is safe.

## Common usage

```bash
# Write reports (Canonical JSON, SARIF for GitHub Code Scanning, standalone HTML)
telltale audit ./server --json report.json --sarif report.sarif --html report.html

# CI gate: fail on medium+, enable cross-file taint, fail if coverage is incomplete
telltale audit ./server --fail-on medium --interfile --strict

# Confirm findings dynamically against a pre-built local image (stdio only)
telltale audit ./server --verify \
  --image localhost/my-mcp-server:test \
  --run-cmd "python server.py {workspace}"

# Triage many repos at once
telltale-sweep ./repos --workers 4 --json sweep.json --out-dir per-repo/

# Probe a live endpoint (read-only by default)
telltale probe https://mcp.example.com/mcp --token-a-env MCP_TOKEN --json probe.json
```

| Flag | Purpose |
| :--- | :--- |
| `--fail-on <critical\|high\|medium\|low>` | Lowest severity that fails the run (default `high`) |
| `--json` / `--sarif` / `--html <path>` | Write reports. Output is atomic: a failed run publishes nothing |
| `--interfile` | Deeper cross-file Opengrep taint analysis (slower) |
| `--strict` | Exit `3` if coverage is incomplete or a dynamic check is inconclusive |
| `--verified-only` | Gate only on `proven` static or `confirmed` dynamic findings |
| `--verify --image <ref>` | Enable sandboxed dynamic confirmation |

Run `telltale audit --help`, `telltale probe --help`, and `telltale-sweep --help` to see every flag.

### Exit codes

| Code | Meaning |
| :---: | :--- |
| `0` | No gating findings |
| `1` | One or more findings at or above `--fail-on` |
| `2` | Fatal error: bad flags, missing Opengrep/Podman, sandbox isolation mismatch, write failure |
| `3` | `--strict` only: incomplete coverage or an inconclusive/skipped dynamic result |

When more than one applies, precedence is `2 > 1 > 3 > 0`. A crashing or misbehaving *target* never causes exit `2`. Telltale records it as `inconclusive` instead.

## Dynamic verification

`--verify` needs local **Rootless Podman ≥ 5.0** with `crun` and cgroup v2 (`cpu`, `memory`, `pids` delegated), plus an image you have already built. Telltale never builds or pulls images.

Before it starts each container, telltale runs `podman inspect` to confirm the isolation settings: `--network=none`, `--cap-drop=ALL`, `no-new-privileges`, read-only rootfs, non-root user, exact mounts, and resource limits. If any setting is off, the run aborts with exit `2`. It never falls back to running the server on the host. Each finding is confirmed only when an independent host-side oracle (a planted canary, a filesystem diff, or kernel seccomp telemetry) fires. A server that just says it did something doesn't count.

`--run-cmd` is tokenized without a shell, and shell metacharacters are rejected. `--target-env` takes only literal `KEY=VALUE` pairs, and secret-looking values are redacted from all output.

## Scope and non-goals

Telltale deliberately does **not**:

- Scan languages other than Python, TypeScript, and JavaScript.
- Run dynamic `--verify` over HTTP/SSE. Live HTTP endpoints are handled by `telltale probe`.
- Use Docker, rootful Podman, or remote Podman, or build/pull images.
- Run `git`, execute `package.json` scripts, or trust `.gitignore`, `.semgrepignore`, or external `tsconfig.json` `extends`.
- Do dependency CVE/SCA/SBOM scanning, or use LLMs in `audit`, `sweep`, or `probe`.
- Read config or suppression files from the scanned repo. All policy comes from CLI flags.

The complete list is in [docs/SPEC.md §6](docs/SPEC.md#6-explicit-non-goals).

## How it works

1. **Snapshot.** Candidate source files are copied into a private per-run directory through `os.Root`. Symlinks are never followed, and later stages read only this snapshot.
2. **Extract.** Tree-sitter finds MCP tools, resources, prompts, schemas, and transports for the Python `FastMCP`/`Server` APIs and the TS/JS `@modelcontextprotocol/sdk`/`fastmcp` APIs, including across files.
3. **Analyze.** Embedded Opengrep rules trace taint from tool parameters to sinks. Go-side call-chain propagation (depth ≤ 4) and metadata/annotation rules add to the results.
4. **Verify (optional).** Hypotheses are replayed over MCP `stdio` inside the Podman sandbox, and oracles decide the outcome.
5. **Report.** Results go out as terminal output, Canonical JSON (`1.3`, additive over `1.2`), SARIF `2.1.0`, and HTML. Every format is deterministic and escapes control/bidi characters.

More detail: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) and [docs/architecture/](docs/architecture/).

## Development

```bash
go test -race -count=1 ./...                                   # unit tests (hermetic)
golangci-lint fmt ./... && golangci-lint run ./...             # lint
opengrep validate ./internal/opengrep/rules && opengrep test ./internal/opengrep/rules
```

See [docs/architecture/test-matrix.md](docs/architecture/test-matrix.md) for the acceptance and container integration suites. See [testdata/fixtures/README.md](testdata/fixtures/README.md) for fixtures and the Podman prerequisites.

## License

<!-- TODO: add a LICENSE file and name it here (e.g. Apache-2.0 or MIT). -->
No license has been chosen yet.
