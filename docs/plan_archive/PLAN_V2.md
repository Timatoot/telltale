# `telltale` v2 — Phased Vertical-Slice Implementation Plan

## Goal Description

Evolve **`telltale`** (`github.com/Timatoot/telltale`) from the completed v1 Python-only scanner ([docs/PLAN.md](PLAN.md)) into the v2 multi-language (`Python`, `TypeScript`, and `JavaScript` `stdio`) MCP security scanner specified in [docs/SPEC.md](../SPEC.md) and [docs/ARCHITECTURE.md](../ARCHITECTURE.md).

The plan is organized into **5 phases / 12 vertical slices**. Each numbered slice:
- Declares explicit **Depends on**, **Parallelizable with**, **Target files (Create/Modify/Move)**, **numbered checkbox Tasks**, and an exact **CLI Verification** command.
- Preserves all completed v1 Python behavior, fingerprints, exit-code precedence, and fail-closed Rootless Podman invariants without regression.
- Embeds explicit test tasks tracing every v2 security boundary risk (`V2-RISK-01` through `V2-RISK-10`) and every v2 row extension of the Required Edge-Case Test Matrix in [docs/ARCHITECTURE.md](../ARCHITECTURE.md#5-required-edge-case-test-matrix).
- Respects all v2 non-goals, dependency freeze constraints, and fail-closed sandbox invariants in [AGENTS.md](../../AGENTS.md).

---

## Confirmed Decisions

> [!NOTE]
> 1. **Approved CGo Grammar Additions (Slice 6):** Add official `github.com/tree-sitter/tree-sitter-typescript` (TS & TSX) and `github.com/tree-sitter/tree-sitter-javascript` to [go.mod](../../go.mod). All other packages remain Go stdlib only.
> 2. **Canonical JSON `1.1` (Slice 1):** Additive bump from `1.0` adding `target.languages` (sorted scanned canonical language names) and `ts:`/`js:` `tool_id` prefixes. Existing Python `py:` IDs, all nine frozen finding IDs in [SPEC §3](../SPEC.md#frozen-finding-ids-for-schema-1x), and `partialFingerprints["telltale/v1"]` remain unchanged.
> 3. **Two-Pass Snapshot-Wide Extraction for Direct Handler Imports (Slices 5 & 7):** Each language extractor parses every snapshot file once, extracts lightweight exported-function summaries + body sinks (never keeping multiple CSTs open in RAM), and resolves direct intra-repo handler imports / bounded barrel re-exports (depth ≤ 4, cycle-checked) in a second in-memory pass. Opengrep `--enable-interfile` stays disabled.
> 4. **Host Integration Prerequisite (Slice 10):** Live Node.js container integration tests require `docker.io/library/node:22-alpine` preloaded in local Rootless Podman storage alongside `docker.io/library/python:3.12-alpine`, using a stdlib-only Node MCP stdio peer so disposable fixture images build offline (`--network=none --pull=never`).
> 5. **Held-Out TS/JS Corpus Shortlist (Slice 11):** Curate and confirm 5 permissively licensed (MIT / Apache-2.0 / BSD) real-world TypeScript/JavaScript `stdio` MCP server repositories at pinned upstream commit SHAs upon reaching Slice 11.

---

## Architecture Dependency Graph

```mermaid
flowchart TD
    S1["Slice 1: CLI Scope Flags & Schema 1.1"]
    S2["Slice 2: Multi-Lang Safe Ingest & Build Dirs"]
    S3["Slice 3: Multi-Lang Opengrep Runner & Preflight"]
    S4["Slice 4: Embedded TS/JS Opengrep Rules"]
    S5["Slice 5: Extract Dispatcher & Python Imports"]
    S6["Slice 6: TS/JS Core Extractor & Zod/Annotations"]
    S7["Slice 7: TS/JS Low-Level, fastmcp, Imports & Sinks"]
    S8["Slice 8: Static TS/JS Fixtures & E2E Acceptance"]
    S9["Slice 9: Bounded Zod/Pydantic argsynth"]
    S10["Slice 10: Node.js Dynamic Fixtures & Podman Tests"]
    S11["Slice 11: Held-Out TS/JS Real-World Corpus"]
    S12["Slice 12: Docs Sync & Final v2 Gate"]

    S1 --> S2
    S1 --> S9
    S2 --> S3
    S2 --> S5
    S3 --> S4
    S5 --> S6
    S4 --> S7
    S6 --> S7
    S4 --> S8
    S7 --> S8
    S8 --> S10
    S9 --> S10
    S8 --> S11
    S10 --> S12
    S11 --> S12
```

---

## v2 Risk & Edge-Case Traceability Matrix

Every new v2 security boundary and edge case from [docs/ARCHITECTURE.md](../ARCHITECTURE.md#44-external-process--security-boundary-contracts) (§4–§5) maps to explicit tests below:

| Risk ID | Area & Risk Summary | Covered In Slice(s) |
| :--- | :--- | :--- |
| **V2-RISK-01** | **CLI `--lang` & Schema `1.1` Contracts (§4.1–§4.2, §4.6):** Invalid/empty/mixed-with-`all` `--lang` failing to exit `2`; `ts:`/`js:` tool ID path traversal validation in `report/json.go`; non-deterministic `target.languages` ordering; accidental Python fingerprint drift from `1.0`. | Slice 1, Slice 8 |
| **V2-RISK-02** | **Multi-Language Ingest & Deferred Build Dirs (§4.4, §5 Row 1):** `node_modules`/`.venv` blowing the 10k cap; compiled `dist`/`build`/`out` duplicating `src/*.ts` tools or silently hiding compiled-only JS repos; symlink/FIFO named `dist` bypassing `files_skipped`; attacker naming malicious code `server.min.js` to evade scanning; repo `.gitignore`/`tsconfig.json` steering discovery. | Slice 2, Slice 8 |
| **V2-RISK-03** | **Multi-Language Opengrep Preflight & Rule Normalization (§4.4, §5 Row 3):** Missing TS/JS parser support unnoticed at preflight; unexpected `rules.<lang>.<id>` check ID silently dropped; `// nosemgrep` or target `.semgrepignore` suppressing TS/JS findings; Node `startsWith(root)` prefix bypass erroneously sanitized. | Slice 3, Slice 4 |
| **V2-RISK-04** | **Hostile TS/JS CST & Memory/Expansion DoS (§4.3, §5 Row 2):** 10k-deep nested TS/JS expressions (`depth_exceeded` at depth 512), invalid UTF-8, NUL bytes, BOM, 1 MiB single-line minified JS, syntax errors, and cross-file summary memory amplification. | Slice 5, Slice 6 |
| **V2-RISK-05** | **TS/JS SDK, Zod & Annotation Precision (SPEC §3, §5 Row 2):** Ambiguous `McpServer.tool(...)` overloads fabricating hints; template interpolations (`${...}`) evaluated as resolved literals; unsupported schema libs (Valibot/ArkType/TypeBox) failing to record `unresolved_input_schema`; non-literal annotations defaulting falsely instead of `null` + coverage. | Slice 6, Slice 7, Slice 8 |
| **V2-RISK-06** | **Snapshot-Only Handler Import & Re-Export Safety (§4.4, §5 Row 2):** Import specifiers (`../../etc/passwd`) escaping snapshot root; cyclic barrel re-exports (`a.ts` ↔ `b.ts`) or deep chains (>4 hops) hanging extraction; `tsconfig.json` path aliases (`@/...`) silently dropped instead of `unresolved_handler`; metadata findings pointing to handler file instead of declaration site. | Slice 5, Slice 7, Slice 8 |
| **V2-RISK-07** | **TS/JS Taint Parameter Binding & Callee Normalization (§4.4, §5 Row 3):** Destructured params (`({ path: p }) => ...`), `args.path`, `args["path"]`, and `request.params.arguments.path` losing public parameter names; non-handler functions leaking false-positive FS findings outside MCP tools. | Slice 4, Slice 7, Slice 8 |
| **V2-RISK-08** | **Bounded `argsynth` Schema DoS & Union Selection (§4.5, §5 Row 8):** Cyclic document-local `$ref` (`#/$defs/A` → `#/$defs/A`), external URI `$ref` (`https://...` / `file://...`), RFC 6901 escaped pointer keys (`~1`/`~0`), `anyOf`/`oneOf` failing to pick the `"string"` branch for tainted FS params, or `allOf` / depth overflow bypassing `unsupported_schema`. | Slice 9, Slice 10 |
| **V2-RISK-09** | **Node.js Rootless Podman Isolation & Dynamic Parity (§4.4–§4.5, §5 Rows 5–9):** Node/V8 runtime failing under `--read-only`, `/tmp:noexec`, `--pids-limit=64`, `--memory=512m`, `--network=none`; canary leakage into reports across Node.js `POISON`/`CONTRACT`/`FS` verification flows. | Slice 10 |
| **V2-RISK-10** | **Real-World Corpus Precision & Regression Gate (SPEC §7):** False positives marked `proven` on real TS/JS repos, coverage regressions on the 5 existing Python corpus pins, or stale triage expectations. | Slice 11, Slice 12 |

---

## Proposed Changes (Phased Vertical Slices)

### Phase 1: Multi-Language Contracts, CLI Scope Flags & Safe Ingestion

---

#### Slice 1: CLI Scope Flags (`--lang`, `--include-build`) & Canonical JSON `1.1` Contracts

- **Depends on:** None (first v2 slice; builds directly on completed v1 checkout)
- **Parallelizable with:** None (establishes the shared config, model, and schema `1.1` contract)
- **Target files (11 total — 11 Modify, 0 Create):**
  - `[MODIFY]` `internal/config/config.go`
  - `[MODIFY]` `internal/config/config_test.go`
  - `[MODIFY]` `internal/model/report.go`
  - `[MODIFY]` `internal/model/identity.go`
  - `[MODIFY]` `internal/model/identity_test.go`
  - `[MODIFY]` `internal/report/json.go`
  - `[MODIFY]` `internal/report/json_test.go`
  - `[MODIFY]` `internal/report/terminal.go`
  - `[MODIFY]` `internal/report/templates/report.html.tmpl`
  - `[MODIFY]` `internal/report/reporters_test.go`
  - `[MODIFY]` `cmd/telltale/main.go` (plus schema `1.1` assertions in `cmd/telltale/*_test.go`)
- **Tasks:**
  1. [x] Extend `internal/config/config.go` with `--lang` (default `"all"`; parses comma-separated case-insensitive tokens `python`/`py`, `typescript`/`ts`, `javascript`/`js`, deduplicated and sorted into canonical language names; rejects empty tokens, unknown names, or `all` combined with specific languages → exit `2`) and `--include-build` (`bool`).
  2. [x] **[V2-RISK-01 Test]** Expand `internal/config/config_test.go` covering `--lang` defaults, aliases (`py,ts,js`), case-insensitivity, deduplication, `--include-build`, and fatal errors on `--lang ""`, `--lang go`, `--lang python,`, and `--lang all,ts`.
  3. [x] Update `internal/model/report.go`: bump `SchemaVersion = "1.1"`, add canonical language constants (`LangPython`, `LangTypeScript`, `LangJavaScript`), add `Target.Languages []string` (`json:"languages"`), and sort `Target.Languages` deterministically in `ScanReport.Sort()`.
  4. [x] Update `internal/model/identity.go`: add language-aware `ToolIDForLanguage(lang, path string, name *string, ordinal int) string` supporting `py`, `ts`, and `js` prefixes (keeping Python `py:` behavior and exact `Fingerprint` formula unchanged).
  5. [x] **[V2-RISK-01 Test]** Update `internal/model/identity_test.go` proving `py:`, `ts:`, and `js:` formatting (duplicates `#2`, unresolved `?<n>`, `live:<name>`) and asserting v1 Python fingerprint stability.
  6. [x] Update `internal/report/json.go`, `internal/report/terminal.go`, and `internal/report/templates/report.html.tmpl`: enforce `schema_version: "1.1"`, project/validate `Target.Languages` (never `null`, always `[]`), extend `presentation.id` path-traversal checks from `"py:"` only to all static prefixes (`"py:"`, `"ts:"`, `"js:"`), and render target languages cleanly in terminal and HTML outputs.
  7. [x] **[V2-RISK-01 Test]** Update `internal/report/json_test.go`, `internal/report/reporters_test.go`, and existing CLI tests to assert schema `1.1`, `target.languages` determinism, and rejection of `ts:/etc/passwd:foo` / `js:../escape:bar` tool IDs.
- **CLI Verification:**
  ```bash
  CGO_ENABLED=1 go build -o bin/telltale ./cmd/telltale && go test -race -count=1 ./... && golangci-lint fmt ./... && golangci-lint run ./...
  ```

---

#### Slice 2: Multi-Language Symlink-Safe Ingestion & Deferred Build-Directory Exclusion

- **Depends on:** Slice 1
- **Parallelizable with:** Slice 9
- **Target files (4 total — 4 Modify, 0 Create):**
  - `[MODIFY]` `internal/ingest/snapshot.go`
  - `[MODIFY]` `internal/ingest/snapshot_test.go`
  - `[MODIFY]` `cmd/telltale/main.go`
  - `[MODIFY]` `cmd/telltale/main_test.go`
- **Tasks:**
  1. [x] Introduce `ingest.Options{Languages []string, IncludeBuild bool, TempParent string}`, `Snapshot.Languages []string`, and `ingest.LanguageForPath(rel string) (string, bool)` classifying `.py` (`python`), `.ts`/`.tsx`/`.mts`/`.cts` excluding `.d.ts`/`.d.mts`/`.d.cts` (`typescript`), and `.js`/`.jsx`/`.mjs`/`.cjs` (`javascript`). Never exclude `*.min.js` by filename heuristic.
  2. [x] Always exclude `.git`, `node_modules`, `.venv`, `venv`, `__pycache__`, `.tox`, `.pytest_cache` directories and `.gitignore`, `.semgrepignore` files silently (never walked, never in `files_skipped`, never trusting repo ignore or `tsconfig.json`/`package.json` files).
  3. [x] Implement per-parent-subtree deferred traversal for regular `dist`, `build`, and `out` directories when `!opts.IncludeBuild`: queue regular build directories while walking non-build siblings in the same parent subtree; drop them silently if ≥1 non-build candidate source file was copied in that subtree, or walk them under the exact same `os.Root` + `O_NOFOLLOW` + entry/depth/size/timeout budgets if zero non-build candidates exist. Always classify symlinks/FIFOs named `dist`/`build`/`out` immediately into `files_skipped`.
  4. [x] Wire `cfg.Languages` and `cfg.IncludeBuild` into `cmd/telltale/main.go`, populating `scan.Target.Languages` from `snap.Languages`.
  5. [x] **[V2-RISK-02 Test]** Expand `internal/ingest/snapshot_test.go` and `cmd/telltale/main_test.go` testing:
     - `node_modules` / `.venv` / `__pycache__` / `*.d.ts` excluded silently (coverage stays complete).
     - `src/index.ts` + `dist/index.js` skips `dist/` by default and includes it with `--include-build`.
     - Compiled-only repo (`dist/index.js` with no sibling source) automatically scans `dist/index.js`; monorepo with `packages/a/{src,dist}` + `packages/b/dist` skips `packages/a/dist` while scanning `packages/b/dist`.
     - Symlink named `dist` recorded in `files_skipped` (`symlink`).
     - `server.min.js` is copied and scanned; `--lang ts` filters out `.py` and `.js` files cleanly.
     - Existing hostile symlink/FIFO/TOCTOU/budget tests continue passing unchanged.
- **CLI Verification:**
  ```bash
  go test -race -count=1 ./internal/ingest/... ./cmd/telltale/... && golangci-lint run ./...
  ```

---

### Phase 2: Multi-Language Opengrep Engine & TS/JS Sink/Taint Rules

---

#### Slice 3: Multi-Language Opengrep Layout, Check-ID Normalization & Multi-Language Preflight

- **Depends on:** Slice 2
- **Parallelizable with:** Slice 5, Slice 9
- **Target files (12 total — 4 Modify, 3 Move, 5 Create):**
  - `[MOVE]` `internal/opengrep/rules/fs_read.{yaml,py}` → `internal/opengrep/rules/python/fs_read.{yaml,py}`
  - `[MOVE]` `internal/opengrep/rules/contract_fs_write.{yaml,py}` → `internal/opengrep/rules/python/contract_fs_write.{yaml,py}`
  - `[MOVE]` `internal/opengrep/rules/contract_exec_net.{yaml,py}` → `internal/opengrep/rules/python/contract_exec_net.{yaml,py}`
  - `[CREATE]` `internal/opengrep/selftest_fixture.ts`
  - `[CREATE]` `internal/opengrep/selftest_fixture.js`
  - `[CREATE]` `internal/opengrep/rules/typescript/fs_read.yaml` (initial valid TS/JS taint rule bootstrap)
  - `[CREATE]` `internal/opengrep/rules/typescript/fs_read.ts`
  - `[MODIFY]` `internal/opengrep/embed.go`
  - `[MODIFY]` `internal/opengrep/runner.go`
  - `[MODIFY]` `internal/opengrep/parser.go`
  - `[MODIFY]` `internal/opengrep/runner_test.go`
  - `[MODIFY]` `internal/opengrep/rules/python/fs_read.yaml` + `fs_read.py` (add named function parameter sources for imported Python handlers, filtered by Tree-sitter downstream)
- **Tasks:**
  1. [x] Move existing Python rules under `internal/opengrep/rules/python/` and add minimal valid bootstrap rule `internal/opengrep/rules/typescript/fs_read.yaml` + `fs_read.ts` so recursive `opengrep validate ./internal/opengrep/rules && opengrep test ./internal/opengrep/rules` validates both languages from this slice onward.
  2. [x] Update `internal/opengrep/embed.go` to embed `rules/python/*.yaml`, `rules/typescript/*.yaml`, `selftest_fixture.py`, `selftest_fixture.ts`, and `selftest_fixture.js`.
  3. [x] Update `internal/opengrep/runner.go`: materialize all embedded rule subdirectories and run `Preflight` over all three language micro-fixtures (`.py`, `.ts`, `.js`), requiring all three in `paths.scanned` with zero errors/skips (else fatal exit `2`). Keep `--enable-interfile` off and `--disable-nosem` on.
  4. [x] Update `internal/opengrep/parser.go`: normalize `check_id` values (`rules.python.<id>`, `rules.typescript.<id>`, or `rules.<id>`) onto the six canonical sink IDs (`fs-write`, `fs-delete`, `fs-overwrite`, `exec`, `network`, `fs-read`), rejecting any unknown rule ID fatally.
  5. [x] Extend `internal/opengrep/rules/python/fs_read.yaml` + `fs_read.py` so top-level `def $HANDLER(..., $PARAM, ...):` functions also produce single-file taint candidates (to support direct imported Python handlers in Slice 5; non-MCP functions are discarded during Tree-sitter handler joining).
  6. [x] **[V2-RISK-03 Test]** Update `internal/opengrep/runner_test.go` verifying multi-language preflight failure when any of `.py`/`.ts`/`.js` is missing from `paths.scanned`, `rules.python.*` and `rules.typescript.*` ID normalization, and rejection of unknown check IDs.
- **CLI Verification:**
  ```bash
  go test -race -count=1 ./internal/opengrep/... && opengrep validate ./internal/opengrep/rules && opengrep test ./internal/opengrep/rules && golangci-lint run ./...
  ```

---

#### Slice 4: Complete Embedded TypeScript/JavaScript Opengrep Rules (`CONTRACT-*` & `FS-*`)

- **Depends on:** Slice 3
- **Parallelizable with:** Slice 5, Slice 6, Slice 9
- **Target files (9 total — 3 Modify, 6 Create):**
  - `[CREATE]` `internal/opengrep/rules/typescript/contract_fs_write.yaml`
  - `[CREATE]` `internal/opengrep/rules/typescript/contract_fs_write.ts`
  - `[CREATE]` `internal/opengrep/rules/typescript/contract_exec_net.yaml`
  - `[CREATE]` `internal/opengrep/rules/typescript/contract_exec_net.ts`
  - `[MODIFY]` `internal/opengrep/rules/typescript/fs_read.yaml`
  - `[MODIFY]` `internal/opengrep/rules/typescript/fs_read.ts`
  - `[CREATE]` `internal/opengrep/rules/typescript/fs_read.js`
  - `[CREATE]` `testdata/fixtures/opengrep/ts_nosem.ts`
  - `[MODIFY]` `internal/opengrep/rules_integration_test.go`
- **Tasks:**
  1. [x] Author `internal/opengrep/rules/typescript/contract_fs_write.yaml` + `.ts` rule tests separating `fs-write` (`chmod*`, `mkdir*`, `appendFile*`, `open*` with `a`/`ax`/`wx` non-overwrite flags), `fs-delete` (`unlink*`, `rm*`, `rmdir*`), and `fs-overwrite` (`writeFile*`, `rename*`, `copyFile*`, `cp*`, `truncate*`, `createWriteStream`, `open*` with `w`/`w+`/`r+` flags) across `fs`, `node:fs`, `fs/promises`, `node:fs/promises`, and `fs.promises.*` (both ESM and CJS imports).
  2. [x] Author `internal/opengrep/rules/typescript/contract_exec_net.yaml` + `.ts` rule tests covering `exec` (`child_process` / `node:child_process` `exec`, `execSync`, `execFile`, `execFileSync`, `spawn`, `spawnSync`, `fork`, `eval`, `new Function`, `vm.runIn*`) and `network` (`fetch`, `http`/`https`/`node:http`/`node:https` `request`/`get`, `net`/`tls` `connect`/`createConnection`, `undici`, `axios`, `got`, `node-fetch`, `WebSocket`).
  3. [x] Expand `internal/opengrep/rules/typescript/fs_read.yaml` + `.ts`/`.js` tests using single-file `mode: taint` from MCP handler parameters and exported/named function parameters (including destructured object parameters `({ path }) => ...` and `args.path` / `args["path"]` flows) into Node `fs` read sinks (`readFile`, `readFileSync`, `createReadStream`, `readdir`, `readdirSync`, `open`/`openSync` non-write-only modes, `fs.promises.readFile`, `fs.promises.open`).
  4. [x] Add strict component-aware path-confinement sanitizers (`path.resolve` + `path.relative` guard rejecting `..`/absolute paths, or `resolved === root || resolved.startsWith(root + path.sep)`), pairing a confined benign test with a sibling-prefix bypass test (`resolved.startsWith(root)` must retain the match).
  5. [x] **[V2-RISK-03 & V2-RISK-07 Test]** Extend `TestOpengrepIntegration` (`staticacceptance`) to scan a mixed Python + TypeScript snapshot containing `// nosemgrep` and `# nosemgrep` plus a target `.semgrepignore`, verifying zero suppression and 100% `paths.scanned`.
- **CLI Verification:**
  ```bash
  opengrep validate ./internal/opengrep/rules && opengrep test ./internal/opengrep/rules && go test -race -count=1 ./internal/opengrep/... && bash scripts/check-acceptance.sh ./internal/opengrep TestOpengrepIntegration && golangci-lint run ./...
  ```

---

### Phase 3: Multi-Language Extraction Dispatcher, Direct Handler Imports & TS/JS Extractor

---

#### Slice 5: Multi-Language Extractor Dispatcher (`internal/extract`) & Python Direct Handler Import Resolution

- **Depends on:** Slice 1, Slice 2
- **Parallelizable with:** Slice 3, Slice 4, Slice 9
- **Target files (9 total — 6 Modify, 3 Create):**
  - `[CREATE]` `internal/extract/extract.go`
  - `[CREATE]` `internal/extract/extract_test.go`
  - `[CREATE]` `internal/extract/python/imports.go`
  - `[MODIFY]` `internal/extract/python/extractor.go`
  - `[MODIFY]` `internal/extract/python/patterns.go`
  - `[MODIFY]` `internal/extract/python/helpers.go`
  - `[MODIFY]` `internal/extract/python/sinks.go`
  - `[MODIFY]` `internal/extract/python/patterns_test.go`
  - `[MODIFY]` `cmd/telltale/main.go`
- **Tasks:**
  1. [x] Create `internal/extract/extract.go` defining the shared `Result` struct and `ExtractWithMatches(ctx, snap, matches)` dispatcher that partitions snapshot files and raw Opengrep matches by language, invokes registered language extractors (Python now; TypeScript/JavaScript plugged in during Slice 6), and merges inventories, matched sinks, coverage records, and helper calls deterministically.
  2. [x] Refactor `internal/extract/python/` to a bounded two-pass snapshot-wide pipeline:
     - **Pass 1 (per file, CST closed before next file):** extract lightweight module-level function summaries (span, parameters, docstring, body sinks, local helper module refs) and local re-exports (`from .sub import fn`) alongside tool registrations (recording pending imported handler refs for `add_tool(imported_fn)` / `tool(imported_fn)` / `tool(...)(imported_fn)`).
     - **Pass 2 (in-memory across snapshot summaries):** resolve direct intra-repo handler imports via `internal/extract/python/imports.go` (bounded re-export depth ≤ 4, cycle-checked). Retain `DeclarationLocation` in the registration file for `POISON-*` findings, set `SourceLocation` to the imported function's span for `CONTRACT-*`/`FS-*` sink attribution, inherit docstring/parameters when not overridden at registration, and propagate deeper `cross_file_helper_calls`. Unresolvable/external/cyclic/too-deep imports record `unresolved_handler`.
  3. [x] Wire `extract.ExtractWithMatches` into `cmd/telltale/main.go`.
  4. [x] **[V2-RISK-04 & V2-RISK-06 Test]** Write `internal/extract/extract_test.go` and extend `internal/extract/python/patterns_test.go` verifying:
     - Direct Python handler import (`from .tools import read_doc; mcp.add_tool(read_doc)`) attributes `POISON-*` to registration file and `CONTRACT-*`/`FS-*` sinks to `tools.py`, while non-MCP functions in `tools.py` emit zero findings.
     - Bounded re-export chain (depth 4 succeeds; depth 5 and cyclic `a.py` ↔ `b.py` emit `unresolved_handler` without hanging).
     - All existing Python v1 extraction tests remain green with zero regression.
- **CLI Verification:**
  ```bash
  CGO_ENABLED=1 go test -race -count=1 ./internal/extract/... ./cmd/telltale/... && golangci-lint run ./...
  ```

---

#### Slice 6: Tree-sitter TypeScript/JavaScript Core Extractor (`McpServer`, Zod & Annotations)

- **Depends on:** Slice 5
- **Parallelizable with:** Slice 4, Slice 9
- **Target files (9 total — 3 Modify, 6 Create):**
  - `[MODIFY]` `go.mod`
  - `[MODIFY]` `go.sum`
  - `[MODIFY]` `internal/extract/extract.go`
  - `[CREATE]` `internal/extract/typescript/extractor.go`
  - `[CREATE]` `internal/extract/typescript/literals.go`
  - `[CREATE]` `internal/extract/typescript/schema.go`
  - `[CREATE]` `internal/extract/typescript/annotations.go`
  - `[CREATE]` `internal/extract/typescript/extractor_test.go`
  - `[CREATE]` `internal/extract/typescript/hostile_test.go`
- **Tasks:**
  1. [x] Add approved official `github.com/tree-sitter/tree-sitter-typescript` and `github.com/tree-sitter/tree-sitter-javascript` to `go.mod`/`go.sum` (keeping official Tree-sitter grammars as the sole CGo dependencies).
  2. [x] Implement `internal/extract/typescript/extractor.go`: select the exact Tree-sitter grammar per extension (`.ts`/`.mts`/`.cts` → TypeScript, `.tsx` → TSX, `.js`/`.jsx`/`.mjs`/`.cjs` → JavaScript); enforce UTF-8/NUL checks, 5s per-file timeout, 16 MiB read budget, expansion budget, depth cap 512 (`depth_exceeded`), and `HasError()` (`syntax_error`). Recognize aliased ESM `import` and CommonJS `require` bindings for `@modelcontextprotocol/sdk/server/mcp(.js)` (`McpServer`).
  3. [x] Implement `internal/extract/typescript/literals.go`: decode single-quoted `'...'`, double-quoted `"..."`, and interpolation-free template literals (`` `...` ``) with JS/TS escapes (`\n`, `\r`, `\t`, `\xXX`, `\uXXXX`, `\u{XXXXX}`, CRLF→LF, zero Unicode NFC/NFKC). Template literals with `${...}`, binary `+`, variables, or function calls remain unresolved.
  4. [x] Implement `internal/extract/typescript/schema.go` and `annotations.go`:
     - Extract Zod parameter shapes (`z.object({...})` and raw Zod property maps `{ path: z.string().describe("...") }`) traversing chained modifiers (`.optional()`, `.nullable()`, `.default(...)`, `.describe(...)`, `.min()`, `.max()`, `.regex()`, `.refine()`), plus plain JSON Schema `properties` objects. Dynamic `.describe(...)` records `unresolved_descriptions`; unsupported schema libs (Valibot/ArkType/TypeBox) or opaque schema variables record `unresolved_input_schema`.
     - Extract tri-state literal boolean `annotations` (`readOnlyHint`, `destructiveHint`, `openWorldHint`) and literal `title`; non-literal expressions/variables/spreads resolve to `null` + `annotation:<key>` in `unresolved_descriptions`.
  5. [x] Support `McpServer.registerTool(name, configObj, handler)` and all official `McpServer.tool(...)` overloads with `ts:` / `js:` tool IDs (`#2`, `?<n>`), recording coverage gaps on ambiguous overload arguments instead of guessing. Wire `typescript.ExtractWithMatches` into `internal/extract/extract.go`.
  6. [x] **[V2-RISK-04 & V2-RISK-05 Test]** Write `extractor_test.go` and `hostile_test.go` covering:
     - `.ts`, `.tsx`, `.mts`, `.cts`, `.js`, `.jsx`, `.mjs`, `.cjs` parsing and `ts:`/`js:` tool IDs.
     - `registerTool` & all `tool(...)` overloads (inline arrows, function expressions, local function refs, aliased ESM & CJS imports).
     - Plain vs `${...}` template literals, Zod `.describe()` chains, JSON Schema, Valibot/opaque `unresolved_input_schema`, and non-literal annotation hints.
     - Hostile inputs: 10,000-deep nested TS/JS expressions (`depth_exceeded`), syntax errors, NUL bytes, non-UTF-8, BOM, CRLF, and 1 MiB single-line minified JS.
- **CLI Verification:**
  ```bash
  CGO_ENABLED=1 go test -race -count=1 ./internal/extract/... && golangci-lint run ./...
  ```

---

#### Slice 7: TS/JS Low-Level `Server`, `fastmcp`, Direct Handler Imports & Sink Joining

- **Depends on:** Slice 4, Slice 6
- **Parallelizable with:** Slice 9
- **Target files (6 total — 1 Modify, 5 Create):**
  - `[MODIFY]` `internal/extract/typescript/extractor.go`
  - `[CREATE]` `internal/extract/typescript/patterns.go`
  - `[CREATE]` `internal/extract/typescript/imports.go`
  - `[CREATE]` `internal/extract/typescript/sinks.go`
  - `[CREATE]` `internal/extract/typescript/patterns_test.go`
  - `[CREATE]` `internal/extract/typescript/imports_test.go`
- **Tasks:**
  1. [x] Implement `internal/extract/typescript/patterns.go`:
     - Low-level `@modelcontextprotocol/sdk/server/index(.js)` `Server`: extract literal `tools: [...]` arrays from `setRequestHandler(ListToolsRequestSchema, ...)` and pair with `setRequestHandler(CallToolRequestSchema, ...)` literal `switch (req.params.name)` / `if (req.params.name === "...")` dispatch branches (opaque dispatch retains declaration location + `unresolved_dispatch`).
     - Community `fastmcp`: `new FastMCP(...)` + `server.addTool({ name, description, parameters, annotations, execute })`.
     - Loop registrations (`for`, `while`, `.forEach`, `.map`), computed names, and spread arguments → `unresolved_registrations`.
  2. [x] Implement `internal/extract/typescript/imports.go` (snapshot-only two-pass linker):
     - Resolve relative ESM imports (`named`, `aliased`, `default`, `namespace` `tools.fn`) and relative CJS `require(...)` strictly inside `Snapshot.Files` (rejecting root escape): exact match → `.js`/`.mjs`/`.cjs` to `.ts`/`.tsx`/`.mts`/`.cts` remapping → extensionless probe → `/index.*` probe.
     - Follow bounded barrel re-exports (`export { fn } from`, `export { default as fn } from`, `export * from`) up to depth 4 with cycle detection.
     - Record `unresolved_handler` for bare packages, `tsconfig.json` aliases (`@/...`), dynamic `require`, cycles, or depth > 4; record deeper handler-to-module calls in `cross_file_helper_calls`.
  3. [x] Implement `internal/extract/typescript/sinks.go`:
     - Join Opengrep TS/JS sink spans to inline, low-level-dispatch, and directly imported handler bodies; normalize callees through import aliases (e.g., `node:fs.readFileSync`, `node:child_process.exec`).
     - Bind `fs-read` tainted parameters across destructured object params (`({ path }) => ...`, `({ path: p }) => ...`), `args.path`, `args["path"]`, and low-level `request.params.arguments.path`, validating against declared tool parameter names and discarding taint matches outside resolved MCP handlers.
  4. [x] **[V2-RISK-05, V2-RISK-06 & V2-RISK-07 Test]** Write `patterns_test.go` and `imports_test.go` covering low-level `Server`, `fastmcp`, `.js`→`.ts` ESM imports, `index.ts` resolution, depth-4 barrel re-exports vs depth-5/cycle rejection, `@/...` alias `unresolved_handler`, `../` root-escape rejection, split-file `DeclarationLocation` vs `SourceLocation` attribution, destructured/member parameter binding, and non-MCP helper functions emitting zero findings.
- **CLI Verification:**
  ```bash
  CGO_ENABLED=1 go test -race -count=1 ./internal/extract/... ./internal/rules/... && golangci-lint run ./...
  ```

---

### Phase 4: Static TS/JS Fixture Suite, Bounded `argsynth` & Node.js Dynamic Verification

---

#### Slice 8: Static TS/JS Fixture Suite & Multi-Language E2E Acceptance Tests

- **Depends on:** Slice 4, Slice 7
- **Parallelizable with:** Slice 9
- **Target files (16 total — 2 Modify, 14 Create):**
  - `[CREATE]` `testdata/fixtures/ts_poison_vuln/src/server.ts`
  - `[CREATE]` `testdata/fixtures/ts_poison_benign/src/server.ts`
  - `[CREATE]` `testdata/fixtures/ts_contract_vuln/src/server.ts`
  - `[CREATE]` `testdata/fixtures/ts_contract_benign/src/server.ts`
  - `[CREATE]` `testdata/fixtures/ts_fs_vuln/src/index.ts` & `testdata/fixtures/ts_fs_vuln/src/tools/read.ts` (split-file import + `// nosemgrep`)
  - `[CREATE]` `testdata/fixtures/ts_fs_benign/src/server.ts` (component-aware `path.relative` confinement)
  - `[CREATE]` `testdata/fixtures/ts_coverage/src/index.ts`, `src/tools/index.ts`, `src/tools/echo.ts`, `src/helper.ts`, `dist/index.js`, `node_modules/pkg/index.js`
  - `[CREATE]` `testdata/fixtures/js_compiled_only/dist/server.js`
  - `[MODIFY]` `cmd/telltale/static_e2e_test.go`
  - `[MODIFY]` `internal/report/schema_acceptance_test.go`
- **Tasks:**
  1. [x] Author positive and negative TypeScript/JavaScript MCP fixtures for all three families (`ts_poison_*`, `ts_contract_*`, `ts_fs_*` with split-file handler import + `// nosemgrep` bypass attempt, `ts_coverage` covering `fastmcp`, low-level `Server`, barrel import, `${...}` unresolved description, `node_modules` + shadowed `dist/`, and `js_compiled_only` covering compiled-only JS).
  2. [x] **[V2-RISK-01, V2-RISK-02, V2-RISK-06 & V2-RISK-07 Test]** Extend `TestStaticE2E` (`staticacceptance`) to run the built `telltale` binary against all TS/JS fixtures plus a mixed Python+TS repository and verify:
     - All 3 TS vulnerable fixtures detect exact expected rules (`proven` for bidi/invisible Unicode, `suspected` for heuristics/contract/FS); all 3 TS benign controls produce zero findings and exit `0`.
     - Split-file `ts_fs_vuln` anchors `FS-PATH-TRAVERSAL` to `src/tools/read.ts` while `tool_id` uses `ts:src/index.ts:<name>`.
     - `ts_coverage` skips `node_modules/` and shadowed `dist/` cleanly; `--include-build` scans `dist/`; `js_compiled_only` scans `dist/server.js` automatically; `--lang python` vs `--lang ts` filters a polyglot checkout cleanly.
     - Byte-identical Canonical JSON `1.1` across two checkout paths, line-independent fingerprints on TS source, and offline SARIF 2.1.0 validation (`TestSARIFSchema`) with multibyte Unicode spans in `.ts` files.
- **CLI Verification:**
  ```bash
  CGO_ENABLED=1 bash scripts/check-acceptance.sh ./cmd/telltale TestStaticE2E && bash scripts/check-acceptance.sh ./internal/report TestSARIFSchema && golangci-lint run ./...
  ```

---

#### Slice 9: Bounded `argsynth` Upgrade for Zod & Pydantic v2 Schemas

- **Depends on:** Slice 1
- **Parallelizable with:** Slices 2–8
- **Target files (3 total — 3 Modify, 0 Create):**
  - `[MODIFY]` `internal/verify/argsynth.go`
  - `[MODIFY]` `internal/verify/argsynth_test.go`
  - `[MODIFY]` `internal/verify/fs_test.go`
- **Tasks:**
  1. [x] Upgrade `internal/verify/argsynth.go` while preserving `maxSchemaBytes = 2 MiB`, `maxObjectDepth = 3`, and `maxSchemaDepth = 32`:
     - **Type arrays** (e.g., `["string", "null"]` or `["null", "string"]`): select the first non-`"null"` supported type, preferring `"string"` when synthesizing the tainted FS parameter.
     - **`anyOf` / `oneOf`:** deterministically pick the first non-`"null"` synthesizable branch (preferring a synthesizable `"string"` branch first when synthesizing the tainted FS parameter); return `ErrUnsupportedSchema` if no branch synthesizes.
     - **Document-local `$ref`:** resolve strictly `#/$defs/...` and `#/definitions/...` JSON Pointers (with RFC 6901 `~1`/`~0` unescaping) against the root schema document, tracking an active visited-pointer stack to reject cycles.
     - Keep `allOf`, external URI `$ref`, unknown pointers, cycles, `"type": "null"` alone, and depth overflow returning `ErrUnsupportedSchema`.
  2. [x] **[V2-RISK-08 Test]** Expand `internal/verify/argsynth_test.go` and `internal/verify/fs_test.go` with table-driven tests for Pydantic v2 `Optional[str]` (`anyOf`), Zod nullable/union/`#/$defs` schemas, RFC 6901 escaped pointer tokens (`a~1b`, `a~0b`), tainted FS payload injection through `anyOf`/`oneOf`/`$ref`, direct/indirect `$ref` cycles, external `http://`/`file://` `$ref`, `allOf`, and depth > 3 / > 32 rejections.
- **CLI Verification:**
  ```bash
  go test -race -count=1 ./internal/verify/... && golangci-lint run ./...
  ```

---

#### Slice 10: Node.js Dynamic Fixtures & Rootless Podman Integration Tests

- **Depends on:** Slice 8, Slice 9
- **Parallelizable with:** Slice 11
- **Target files (8 total — 4 Modify, 4 Create):**
  - `[CREATE]` `testdata/fixtures/dynamic/node/mcp_stdio.mjs` (stdlib-only Node MCP `2025-11-25` stdio peer, zero npm deps)
  - `[CREATE]` `testdata/fixtures/dynamic/node/poison_drift/server.mjs`
  - `[CREATE]` `testdata/fixtures/dynamic/node/contract_suite/server.mjs`
  - `[CREATE]` `testdata/fixtures/dynamic/node/fs_suite/server.mjs` (plain, base64, patched, Zod-style `anyOf` + `#/$defs` `$ref` `inputSchema`)
  - `[MODIFY]` `internal/testutil/dynamicfixture/image.go` (add `BuildNode` using preloaded `docker.io/library/node:22-alpine` with `--network=none --pull=never`)
  - `[MODIFY]` `internal/sandbox/integration_test.go` (verify Node.js container runs cleanly under unchanged fail-closed isolation: `--read-only`, `/tmp:noexec`, `--pids-limit=64`, `--memory=512m`, `--network=none`)
  - `[MODIFY]` `internal/verify/integration_test.go`
  - `[MODIFY]` `cmd/telltale/verify_integration_test.go`
- **Tasks:**
  1. [x] Create stdlib-only Node.js dynamic MCP fixtures (`mcp_stdio.mjs` + `poison_drift`, `contract_suite`, `fs_suite`) so test images build completely offline from `docker.io/library/node:22-alpine` with zero external packages.
     - [x] Added the bounded stdio peer, metadata drift suite, contract suite, and patched FS control with a nullable document-local reference.
     - [x] Plain and base64 FS disclosure modes, patched confinement, and tool-error handling.
  2. [x] Extend `internal/testutil/dynamicfixture/image.go` with `BuildNode(t, suite, mode)` mirroring Python's `Build` (preflighting `docker.io/library/node:22-alpine`, `--network=none --pull=never`, removing disposable tags on cleanup).
  3. [x] **[V2-RISK-09 Test]** Add live Rootless Podman integration tests in `internal/sandbox/integration_test.go`, `internal/verify/integration_test.go`, and `cmd/telltale/verify_integration_test.go` proving:
     - Node.js container obeys every isolation invariant (`--network=none`, zero caps, read-only rootfs, cgroup v2 `memory.max`/`pids.max`/`cpu.max` read back).
     - `POISON`: runtime drift + live-only bidi finding confirmed on Node.js fixture; env-gated static-only tool produces no finding.
     - `CONTRACT`: `readOnlyHint=true` write confirmed, paired patched image `not_reproduced`, `destructiveHint=false` delete vs additive-only, background writer `inconclusive`.
     - `FS`: plain & base64 canary leakage confirmed with `{workspace}` via Zod `anyOf`/`#/$defs` `$ref` schema (proving Slice 9 end-to-end!), paired patched image `not_reproduced`, no `{workspace}` `skipped`.
     - CLI end-to-end (`bin/telltale audit --verify --image ... --run-cmd "node /app/server.mjs {workspace}"`) emits clean JSON `1.1`, SARIF `2.1.0`, HTML, and terminal output with zero canary leakage and exact exit codes `0`/`1`/`2`/`3`.
     - [x] Added Node isolation, inventory, contract, raw/base64/patched FS, missing-claim, and CLI outcome test cases, including raw and base64 canary redaction assertions.
     - [x] Full integration gate (`internal/sandbox`, `internal/verify`, `cmd/telltale`) passed on local Rootless Podman (Python + Node.js).
- **CLI Verification:**
  ```bash
  CGO_ENABLED=1 go build -o bin/telltale ./cmd/telltale && go test -tags=integration -race -count=1 ./internal/sandbox/... ./internal/verify/... ./cmd/telltale/... && golangci-lint run ./...
  ```

---

### Phase 5: Held-Out TS/JS Real-World Corpus & v2 Release Gate

---

#### Slice 11: Held-Out Real-World TypeScript/JavaScript MCP Corpus & Triage Expectations

- **Depends on:** Slice 8
- **Parallelizable with:** Slice 10
- **Target files (3 Modify + 5 read-only vendored TS/JS corpus directories):**
  - `[CREATE]` `testdata/corpus/<5 pinned permissively licensed TS/JS MCP server repos>/`
  - `[MODIFY]` `testdata/corpus/MANIFEST.md`
  - `[MODIFY]` `testdata/corpus/expectations.json`
  - `[MODIFY]` `cmd/telltale/corpus_test.go`
- **Tasks:**
  1. [x] Propose and confirm a curated shortlist of 5 permissively licensed (MIT / Apache-2.0 / BSD) real-world TypeScript/JavaScript `stdio` MCP servers covering `@modelcontextprotocol/sdk` (`McpServer` & low-level `Server`), split-file handlers, Zod schemas, and/or `fastmcp`. Vendor them at pinned upstream commit SHAs under `testdata/corpus/` (preserving each repo's `LICENSE` file; stripping `.git` and any `node_modules`). Record URL, license, language, and commit SHA in `testdata/corpus/MANIFEST.md`.
  2. [x] Run `telltale audit` offline across all ≥10 corpus repositories (5 Python + 5 TS/JS), triage every finding by repository, rule, and fingerprint in `testdata/corpus/expectations.json` (adding expected `languages` per entry).
  3. [x] **[V2-RISK-10 Test]** Update `TestHeldOutCorpus` in `cmd/telltale/corpus_test.go` (`staticacceptance`) to assert at least 5 Python repos AND at least 5 TS/JS repos, exact `target.languages`, exact scanned file counts, zero `proven` false positives, and failure on stale or missing expectations.
- **Observed baseline:** All 10 repositories pass `TestHeldOutCorpus` with Opengrep 2.0.0: 121 files, 34 tools (13 Python + 21 TS/JS), zero findings. The five Python expectations are unchanged apart from explicit languages. Three TS/JS pins (`applescript-mcp`, `mcp-fetch`, `mcp-osascript`) use dynamic `ListToolsRequestSchema` listings and record `unresolved_listing` coverage gaps; `airtable-mcp-server` (16 tools) and `screenshotone-mcp` (5 tools) account for the 21 extracted TS tools. See `testdata/corpus/MANIFEST.md`.
- **CLI Verification:**
  ```bash
  CGO_ENABLED=1 bash scripts/check-acceptance.sh ./cmd/telltale TestHeldOutCorpus && golangci-lint run ./...
  ```

---

#### Slice 12: Documentation Sync, Final Edge-Case Matrix Audit & v2 Release Gate

- **Depends on:** Slice 10, Slice 11
- **Parallelizable with:** None (final v2 milestone gate)
- **Target files (5 total — 5 Modify, 0 Create):**
  - `[MODIFY]` `testdata/fixtures/README.md`
  - `[MODIFY]` `docs/SPEC.md`
  - `[MODIFY]` `docs/ARCHITECTURE.md`
  - `[MODIFY]` `AGENTS.md`
  - `[MODIFY]` `docs/PLAN_V2.md`
- **Tasks:**
  1. [x] Document the new TS/JS static & dynamic fixture catalog and the preloaded `docker.io/library/node:22-alpine` integration prerequisite in `testdata/fixtures/README.md`.
  2. [x] Audit all 13 rows of [docs/ARCHITECTURE.md](../ARCHITECTURE.md#5-required-edge-case-test-matrix) §5 and all 6 criteria of [docs/SPEC.md](../SPEC.md#7-v2-acceptance-criteria) §7 against implemented test names, recording exact evidence below and in `docs/ARCHITECTURE.md` with zero gaps and zero v3 scope creep.
  3. [x] Sync any refined operational notes back to `docs/SPEC.md`, `docs/ARCHITECTURE.md`, and `AGENTS.md`.
  4. [x] Run the full v2 release verification gate below and verify zero warnings or failures.

All 13 rows have named tests in the [architecture matrix](../ARCHITECTURE.md#5-required-edge-case-test-matrix). The table below records the corresponding acceptance evidence.

| SPEC §7 criterion | Implemented test evidence | Slice 12 result |
| --- | --- | --- |
| Multi-language static pipeline accuracy | `TestStaticE2E` checks the family fixtures, split-file attribution, build directories, language selection and coverage diagnostics. `TestSplitFileFindings` checks Python import attribution. | Passed |
| Held-out real-world corpus | `TestHeldOutCorpus` checks all ten pins against language, file count, inventory and triage expectations. `TestValidateCorpusFindings` exercises stale reviews and false positives. | Passed with the [documented extraction limits](../../testdata/corpus/MANIFEST.md#tsjs-baseline-and-coverage-limitations). |
| Dynamic verification proof | `TestDynamicInventory`, `TestDynamicContract`, `TestDynamicFS` and their Node.js counterparts `TestNodeDynamicInventory`, `TestNodeDynamicContract`, `TestNodeDynamicFS` cover both runtimes. `TestFSVerifierSchemaAlternatives` covers schema variants with synthetic responses. | Passed |
| Isolation and cleanup | `TestPreflight` and `TestInspection` in `internal/sandbox` cover rejected configurations. `TestRootlessIsolation`, `TestNodeRootlessIsolation`, `TestAuditCleanup` and `TestConmonTimeout` cover kernel enforcement, host environment and run-scoped teardown. | Passed |
| Output validity | `TestJSONSchema`, `TestStaticE2E`, `TestPythonV1Fingerprint`, `TestSARIFSchema` and `TestReporterBoundaries` cover wire format, determinism, source regions and HTML escaping. `TestVerifyCanaryRedactionInAllReports` checks all renderers. | Passed |
| Exit-code fidelity | `TestRunFatalErrorsExit2`, `TestPolicyEvidenceAndPrecedence`, `TestStaticE2E`, `TestVerifyNoWorkspacePolicyAndPrecedence` and `TestArtifactPublication` check all four outcomes and rollback. `TestVerifyCLIOutcomes` and `TestNodeVerifyCLIOutcomes` check live CLI behavior. | Passed |

**Release gate passed.** The CGo build, race-enabled unit suite, formatter, lint (zero issues), Opengrep validation and rule tests (12/12), all four named static acceptance checks, and the tagged Rootless Podman integration suite (`internal/sandbox`, `internal/verify`, `cmd/telltale`, Python + Node.js) all passed with zero failures.

- **CLI Verification:**
  ```bash
  CGO_ENABLED=1 go build -o bin/telltale ./cmd/telltale && go test -race -count=1 ./... && golangci-lint fmt ./... && golangci-lint run ./... && opengrep validate ./internal/opengrep/rules && opengrep test ./internal/opengrep/rules && bash scripts/check-acceptance.sh ./internal/opengrep TestOpengrepIntegration && bash scripts/check-acceptance.sh ./internal/report TestSARIFSchema && bash scripts/check-acceptance.sh ./cmd/telltale TestStaticE2E && bash scripts/check-acceptance.sh ./cmd/telltale TestHeldOutCorpus && go test -tags=integration -race -count=1 ./internal/sandbox/... ./internal/verify/... ./cmd/telltale/...
  ```

---

## Verification Plan

### Automated Tests (Full v2 Gate)
Every slice runs its scoped verification command immediately upon completion. Before declaring v2 complete, all six canonical gates must pass with zero warnings:
1. **Build (CGo):** `CGO_ENABLED=1 go build -o bin/telltale ./cmd/telltale`
2. **Hermetic unit tests (race):** `go test -race -count=1 ./...`
3. **Lint & format:** `golangci-lint fmt ./... && golangci-lint run ./...`
4. **Opengrep rules (Python + TS/JS):** `opengrep validate ./internal/opengrep/rules && opengrep test ./internal/opengrep/rules`
5. **Static acceptance (offline, real tools):**
   - `bash scripts/check-acceptance.sh ./internal/opengrep TestOpengrepIntegration`
   - `bash scripts/check-acceptance.sh ./internal/report TestSARIFSchema`
   - `bash scripts/check-acceptance.sh ./cmd/telltale TestStaticE2E`
   - `bash scripts/check-acceptance.sh ./cmd/telltale TestHeldOutCorpus`
6. **Rootless Podman integration tests (Python + Node.js):** `go test -tags=integration -race -count=1 ./internal/sandbox/... ./internal/verify/... ./cmd/telltale/...`

### Manual Verification
- [x] Open a generated standalone `.html` report from a mixed Python + TypeScript audit offline in a browser (DevTools Network tab open) and confirm zero external requests, target languages displayed, and visible `<U+XXXX>` / neutralized `<script>` payloads.
  - Verified in headless Firefox offline (proxy pointed at unreachable `127.0.0.1:1`, `MOZ_LOG=nsHttp:3`): rendered cleanly with `Languages: python, typescript`, visible `<U+202E>` and escaped `<script>` text, and zero document network requests.
- [x] Inspect a generated `.sarif` file from a split-file TypeScript audit (`ts_fs_vuln`) and confirm accurate line/column highlighting on `src/tools/read.ts` with `partialFingerprints["telltale/v1"]`.
  - The generated result selected `filename` on line 4, columns 36–44 (exclusive end), with the expected fingerprint key.
- [x] Verify `podman ps -a` shows zero orphaned `telltale.run` containers after both a Node.js `--verify` run and a `Ctrl-C`-interrupted run.
  - Verified after both a completed Node.js `--verify` run and a `SIGINT`-interrupted live Node.js `--verify` run: zero new `telltale.run` containers remained.
