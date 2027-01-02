# telltale — Agent Operating Map

## Identity & Hard Boundaries
- **What:** Stateless Go CLI (`github.com/Timatoot/telltale`) for auditing Python, TypeScript, and JavaScript MCP servers: offline static analysis + Stage 1 `--verify` (`stdio` in `--network=none` Rootless Podman), offline batch sweeping (`telltale-sweep`), isolated live probing (`telltale probe`), and opt-in Stage 2 evaluation (`telltale eval`).
- **Package boundaries (enforced by tests & lint):** Offline packages (`internal/{ingest,extract,opengrep,rules,audit,model,report,sandbox,verify}`, `cmd/telltale-sweep`, `pkg/*`) never execute target code on the host, invoke `git`, access the network, or import `internal/{rawprobe,probe,eval}`. Public `pkg/*` packages stay pure Go with zero `internal/` imports, network access, or subprocess execution.
- **Determinism:** All slice sorting, fingerprints, and Canonical JSON output must stay deterministic across runs and checkout roots.

## Authoritative Docs (Read on Demand, Not Upfront)
- `docs/SPEC.md` — Surfaces, security invariants, **explicit non-goals (§4)**, policy gate & exit codes (`0`/`1`/`2`/`3`).
- `docs/ARCHITECTURE.md` — Pipeline stages, tech stack constraints, package layout.
- `docs/architecture/static-pipeline.md` — Snapshot ingest, `tsconfig.json`, single-file extraction, Opengrep boundary, call-chains, rule/sanitizer precision.
- `docs/architecture/opengrep-prefilter.md` — Byte-level prefilter, content-hash dedup, `paths.include`, probes, LPT sharding, shared limiter.
- `docs/architecture/cross-file-discovery.md` — Cross-file linking, schemas/AST fallback, routers, loops, `ui://` assets, `CHAIN-*`, `unattributed_leads`.
- `docs/architecture/transport-and-oauth.md` — HTTP/SSE/WebSocket transport linking, auth/CORS, static OAuth, consent cookies.
- `docs/architecture/dynamic-verify.md` — Rootless Podman isolation, `--target-env`, seccomp/`ADDFD`/`inotify`, `stdio` client, Stage 1 oracles & Stage 2 `eval`.
- `docs/architecture/live-probe.md` — `telltale probe`, `rawprobe` two-tier SSRF dialer, `2026-07-28` codes, eras, `--active-conformance`, webhooks, H2-over-stdio.
- `docs/architecture/contracts-and-reporting.md` — Canonical JSON `1.2`/`1.3`, CLI flags, fingerprints, redaction/atomic publish, frozen `1.2` IDs, `1.3` registry map, SARIF.
- `docs/architecture/test-matrix.md` — Canonical gate commands, edge-case coverage, test hygiene.
- `testdata/fixtures/README.md` — Fixture catalog and local Podman test prerequisites.

## Exact Commands (Use These, Never Guess)
- **Build (CGo required):** `CGO_ENABLED=1 go build -o bin/telltale ./cmd/telltale && CGO_ENABLED=1 go build -o bin/telltale-sweep ./cmd/telltale-sweep`
- **Unit tests (race-enabled):** `go test -race -count=1 ./...` *(some untagged tests use local host tools `go`, `/bin/sh`, `cat`, `sleep`, and `printf`)*
- **Single test:** `go test -race -count=1 -v -run <TestName> ./<pkg>`
- **Lint & format (zero warnings):** `golangci-lint fmt ./... && golangci-lint run ./... && golangci-lint run --build-tags=staticacceptance ./... && golangci-lint run --build-tags=integration ./...`
- **Test integrity linter:** `go run ./scripts/testlint` (assertion-free `Test*`, unauthorized `t.Skip*`, and unauthorized `time.Sleep` across all build tags; prints exact allowlist counts).
- **Mutation gate:** `bash scripts/check-mutation.sh --core` (pure-Go core packages) or `bash scripts/check-mutation.sh --diff [BASE]` (changed non-CLI/config/logging Go packages); enforces locked per-package score floors for the seven core packages (and for core packages included in `--diff`), keeping non-core `--diff` packages informational; requires standalone `gremlins` and never modifies `go.mod`/`go.sum`.
- **Opengrep rules:** `opengrep validate ./internal/opengrep/rules && opengrep test ./internal/opengrep/rules`
- **Static acceptance (offline, real tools):** `bash scripts/check-acceptance.sh ./internal/opengrep TestOpengrepIntegration && bash scripts/check-acceptance.sh ./internal/report TestSARIFSchema && bash scripts/check-acceptance.sh ./cmd/telltale TestStaticE2E && bash scripts/check-acceptance.sh ./cmd/telltale TestHeldOutCorpus` *(requires Opengrep 2.x + `check-jsonschema`; wrapper requires one named test per call)*
- **Probe SARIF acceptance:** `go test -tags=staticacceptance -race -count=1 -run 'Test.*ProbeSARIFSchema' ./internal/probe`
- **Container integration (local Rootless Podman `≥ 5.0`, `crun`, cgroup v2, preloaded alpine images; see `testdata/fixtures/README.md#container-integration`):** `go test -tags=integration -race -count=1 ./internal/h2stdio/... ./internal/sandbox/... ./internal/verify/... ./cmd/telltale/...`
- **Test diff check (`scripts/check-test-diff.sh`):** `exit 0` clean; `exit 1` hard violation (added `t.Skip*`/`//nolint`/non-canonical build tag or untracked violating test file); `exit 2` suspicious test edits—review the test diff and flag it explicitly before finalizing. Any modification, deletion, or addition under `testdata/corpus/` (including `testdata/corpus/expectations.json`) exits `2` with `CORPUS_REVIEW_REQUIRED` and blocks automated completion pending explicit human review.
- **Documentation hygiene:** `bash scripts/check-docs.sh`
- **Canonical agent verification loop (Makefile):**
  - `make verify-fast` *(target `<15s`)*: `go test -count=1 ./...`, `go run ./scripts/testlint`, `bash scripts/check-docs.sh`.
  - `make verify-full` *(target `<60s`)*: `go test -race -count=1 -shuffle=on ./...`, `golangci-lint run ./...`, `golangci-lint run --build-tags=staticacceptance ./...`, `golangci-lint run --build-tags=integration ./...`, `go test -tags=staticacceptance -run='^$' ./...`, `go test -tags=integration -run='^$' ./...`, `go run ./scripts/testlint`, `bash scripts/check-docs.sh`.
  - `make verify-deep`: static acceptance suites, `bash scripts/check-mutation.sh`, `bash scripts/check-test-diff.sh`.

## Non-Inferable Guardrails
- **Scope stop-rule:** Check `docs/SPEC.md §4` (Explicit Non-Goals) before adding scope; stop and ask rather than implementing anything out of scope.
- **Dependency freeze:** Do not add new third-party modules to `go.mod` without explicit approval (only Go stdlib, existing `go-tree-sitter`, `golang.org/x/net`, and `golang.org/x/sys`).
- **Host & filesystem safety:** Apply SELinux `:Z` relabeling **only** to fresh per-run disposable temp dirs (`/workspace`, `/restricted`, `/restricted-mut`, `/workspace-telltale`)—never to user repo or host paths. Read untrusted repos and mounted workspaces strictly via `os.Root` or non-following `Lstat`, and never invoke subprocesses through a shell (`sh -c`/`bash -c`).
- **Docs & fixture sync:** Update `docs/SPEC.md` and the owning `docs/architecture/*.md` spoke for any CLI, schema, exit-code, or invariant change. Ship every new rule/verifier with positive and negative fixtures in `testdata/fixtures/`, keeping container tests behind `//go:build integration`.
- **Held-out corpus protection:** `testdata/corpus/` (including `testdata/corpus/expectations.json`) is pinned held-out evaluation input. Never edit it to make tests pass; `scripts/check-test-diff.sh` blocks any corpus change with exit `2` (`CORPUS_REVIEW_REQUIRED`) for explicit human review.

## Living Documentation Rule
- `AGENTS.md`, `README.md`, `docs/SPEC.md`, `docs/ARCHITECTURE.md`, and `docs/architecture/*` describe the system **in present tense as it exists now**—never how it evolved.
- Edit existing sections in-place; never append milestone/wave/version/slice tags (except `Stage 1` / `Stage 2` for the dual-stage architecture), status banners, point-in-time counts, or links to `PLAN_*` / `plan_archive/`.
- Git history and `CHANGELOG.md` (or `docs/plan_archive/`) own provenance; living docs own current contracts.