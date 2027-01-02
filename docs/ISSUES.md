# Telltale Open Review Issues

**2 open issues** (1 ready to work on, 1 blocked upstream) and **1 closed as won't-fix** (kept for reference). All 21 previously completed review items have been verified and removed.

> **How an agent should use this file:**
> - Ready work: `REV-3` (`pkg/appaudit` shorthand destructuring false positive in pure JSON-RPC handler analysis).
> - Resume `REV-1` once upstream grammar releases or the pending source examples become available.
> - After any fix, run:
>   - `go test -race -count=1 ./...`
>   - `golangci-lint fmt ./... && golangci-lint run ./... && golangci-lint run --build-tags=staticacceptance ./...`
>   - `opengrep validate ./internal/opengrep/rules && opengrep test ./internal/opengrep/rules` (for YAML rule changes)
>   - `bash scripts/check-acceptance.sh ./cmd/telltale TestStaticE2E` (and `TestHeldOutCorpus` / `TestSARIFSchema` / `TestP[012]ProbeSARIFSchema` / `-tags=integration` for final gates).
>
> **Locked Maintainer Decisions (Resolved — Do Not Re-Ask):**
> 1. **`REV-1` (`go.mod` dependency freeze override):** Upgrading `github.com/tree-sitter/tree-sitter-typescript` (and `github.com/tree-sitter/go-tree-sitter` if required) in `go.mod` is **pre-approved** for `REV-1`.
> 2. **`REV-2` (minified/vendored JS exclusion):** Closed as won't-fix; keep the anti-evasion contract and 1 MiB minified JS test intact. Timeout short-circuiting caps the practical pain; any future optimization should tighten the byte-level Opengrep prefilter rather than skip minified files at ingest.

---

## Summary

| Priority / Status | Open | IDs |
| :--- | --- | :--- |
| **Ready — High-Priority Gaps & False Positives** | 0 | — |
| **Ready — Medium-Priority Gaps, Precision & Perf** | 1 | `REV-3` |
| **Ready — Low-Priority Gaps** | 0 | — |
| **Blocked — Upstream Grammar & Source Access** | 1 | `REV-1` |
| **Closed — Won't Fix (kept for reference)** | 1 | `REV-2` |

### Quick Index by Subsystem

| Subsystem / Package | Related Items |
| :--- | :--- |
| **TS/JS Extractor** (`internal/extract/typescript/`) | `REV-1` |
| **Ingestion & Snapshot** (`internal/ingest/`) | `REV-2` |
| **MCP App Audit** (`pkg/appaudit/`) | `REV-3` |

---

## Ready

### REV-3 — Medium — JSON-RPC pure-dispatch analysis misses shorthand `const { data } = event;`

- **Location:** `pkg/appaudit/html.go:1453` (`isPureJSONRPCResponseDispatch`, third `usesData` regex).
- **Symptom:** A pure JSON-RPC response handler that obtains its message data via shorthand destructuring is classified as non-pure (`isPureJSONRPCResponseDispatch == false`):

  ```ts
  window.addEventListener("message", (event) => {
    const { data } = event;
    const p = pendingRequests.get(data.id);
    if (p) p.resolve(data.result);
  });
  ```

  `findMessageHandlers` then marks the handler finding `sink=true` instead of a sinkless pure JSON-RPC dispatch, so it can also emit the paired `APP-UNSAFE-INLINE-CSP` finding under the default unsafe-inline CSP.
- **Root cause:** The third `usesData` regex in `pkg/appaudit/html.go:1453` uses `(?:[:,}=]|$)` as the key terminator and then requires another closing `\}` before `= <param>`. For shorthand destructuring (`const { data } = event;`), `(?:[:,}=]|$)` consumes the only `}`, leaving no second `\}` for the rest of the pattern. Colon destructuring (`const { data: payload } = event;`) matches and is classified correctly.
- **Impact:** Precision false positive (no security bypass / missed-finding risk): valid handlers using standard shorthand destructuring trigger spurious `APP-DOM-XSS-OR-POSTMESSAGE` and potentially `APP-UNSAFE-INLINE-CSP` findings. Workaround: use `const { data: payload } = event;` or direct `event.data` access.
- **Reproduction (verified during Stage 5C-2 mutation hardening):** Direct call to `isPureJSONRPCResponseDispatch` with `parsedHandler{ok: true, rawParams: "event", body: "const { data } = event; const p = pendingRequests.get(data.id); if (p) p.resolve(data.result);"}` returns `false`, while the colon-form body `"const { data: payload } = event; const p = pendingRequests.get(payload.id); if (p) p.resolve(payload.result);"` returns `true`. No production code was changed in Stage 5C-2.
- **Fix direction:** Replace or broaden the destructuring `usesData` regex to accept shorthand, renamed, and defaulted `data` bindings (for example by scanning destructuring entries with `hasDestructuredKey` / `parseDestructureEntry` instead of the current `(?:[:,}=]|$)` plus mandatory trailing `\}` combination). Add regression tests for shorthand, renamed, defaulted, and non-`data` destructuring, then rerun `bash scripts/check-mutation.sh --core` to hold the `pkg/appaudit` 88% mutation floor.

---

## Blocked

### REV-1 — Medium (blocked) — Generic import types and other TypeScript syntax errors

- [ ] **Blocked upstream (pinned `v0.23.2` retained; characterization & control tests in `internal/extract/typescript/extractor_test.go:TestGrammarCharacterization`):**
  - Upstream `github.com/tree-sitter/tree-sitter-typescript` has **no release after `v0.23.2`** and **zero grammar commits on `master`** (`75b3874edb2d`, 2025-01-30 — metadata/docs/LICENSE only).
  - **Root-caused & reduced field errors (verified against pinned `v0.23.2`):**
    1. `shinpr__mcp-local-rag` -> `src/utils/scan.ts` (lines 262 & 290):
       - `Promise<{ entries: import('node:fs').Dirent<string>[] } | { code: string }>`
       - `entries: readonly import('node:fs').Dirent<string>[]`
       - **Two separate open/unmerged upstream PRs are required together** because both lines combine type arguments on an `import()` member **and** an array suffix (`[]`):
         - [issue #322](https://github.com/tree-sitter/tree-sitter-typescript/issues/322) / [PR #365](https://github.com/tree-sitter/tree-sitter-typescript/pull/365) (`elecnix/tree-sitter-typescript@92634edfbf75`, open/unmerged) adds `optional($.type_arguments)` to `_type_query_member_expression_in_type_annotation`, but explicitly excludes `import('foo').Foo[]` because the rule remains in `type` rather than `primary_type`.
         - [issue #352](https://github.com/tree-sitter/tree-sitter-typescript/issues/352) / [PR #384](https://github.com/tree-sitter/tree-sitter-typescript/pull/384) (`pradipk1978/tree-sitter-typescript@e5700383ea59`, open/unmerged) moves `_type_query_member_expression_in_type_annotation` into `primary_type` (fixing `import('m').T[]` / `keyof import('m').T`), but does not add `optional($.type_arguments)`.
       - Control confirmed: non-generic, non-array `type DirEntry = import('node:fs').Dirent;` parses cleanly on `v0.23.2`.
    2. `leandro-jm__mcp-gateway` -> `packages/db/src/repositories/auth.ts` (line 70, col 34):
       - Reduced construct: `` sql<unknown>`${col} -> 'oauth'` `` (type arguments on a tagged template literal; non-generic `` sql`${col} -> 'oauth'` `` parses cleanly).
       - **Separate upstream bug**, tracked by open/unmerged [PR #350](https://github.com/tree-sitter/tree-sitter-typescript/pull/350) (`sjbarag/tree-sitter-typescript@6dcaf1439523`) and [PR #382](https://github.com/tree-sitter/tree-sitter-typescript/pull/382) (`3517fdf4b0de`).
    3. Pending source access (`packages/aws-rds/src/tools/tl_db_cost_optimizer/snapshot.ts`, `packages/shared/src/index.ts`, `packages/shared/src/protocol/index.ts`, plus `chrome-devtools-mcp`: `browser.ts`, `devtools.ts`, `zod.ts`):
       - Not present in this workspace and not found via public GitHub code search; inspect and reduce once repo names or local file snippets are provided. Note: fail-closed whole-file skip on `root.HasError()` (`internal/extract/typescript/extractor.go:407-410, 136-140, 180-185, 241-259`, mirrored in `internal/extract/python/extractor.go:328-331`, tested in `internal/extract/typescript/hostile_test.go:10-28`) is intentional and must be preserved.
- Telltale keeps `tree-sitter-typescript v0.23.2` in `go.mod`, preserves fail-closed `root.HasError()` -> `syntax_error` in `internal/extract/typescript/extractor.go`, and does not rewrite target bytes. `TestGrammarCharacterization` covers valid TS/TSX/non-generic controls with exact source spans, malformed `.ts`/`.tsx` fail-closed controls, and all 5 reduced upstream failure shapes above (failing loudly when a future grammar upgrade fixes any of them).

**Next steps (when upstream releases or pending source files are provided)**

1. Upgrade `github.com/tree-sitter/tree-sitter-typescript` once an official release merges **both** PR #365 and PR #384 (and PR #350/#382 for tagged template generics), then promote the fixed subtests in `TestGrammarCharacterization` to `controls_valid_with_exact_spans` and verify exact source spans against original bytes.
2. Reduce the pending files once available and add their reduced cases to `TestGrammarCharacterization`.

**Close when** an adopted upstream grammar parses both generic `import()` array examples with correct source locations, the TS/TSX/malformed controls retain their expected behavior, and each additional error has a recorded outcome or follow-up.

---

## Closed — Won't Fix

### REV-2 — Medium (closed — won't fix) — Minified/vendored JS inside source trees (`src/.../jquery.min.js`)

> **Status: Closed (won't fix)** — Maintainer Decision #4 resolved: keep the anti-evasion contract and 1 MiB minified JS test intact.

- `LanguageForPath` (`internal/ingest/snapshot.go:47-63`) ingests all `.js`/`.jsx`/`.mjs`/`.cjs` files without `.min.` or bytes-per-line filtering. `walk` (`345-371`) unconditionally skips `node_modules`/`vendor`/`public`/`docs` and conditionally defers `dist`/`build`/`out` per parent subtree (dropping them only when non-build source files exist in that subtree), so vendored minified assets like `src/.../jquery.min.js` (up to `1 MiB`) survive into ingestion and Opengrep scanning.
- **Resolution:** No exclusion heuristic. A content-only minification heuristic is trivial to evade with `esbuild --minify`, and legitimate compiled MCP servers (single-file bundles from `tsup`/`esbuild`/`webpack`) are frequently minified. Timeout short-circuiting caps the practical timeout pain; if minified files still regularly consume 15s, tighten the byte-level Opengrep prefilter rather than skip them at ingest.
- **Contract preserved:** `docs/architecture/static-pipeline.md:13` (anti-evasion), `docs/architecture/test-matrix.md:30` (`1 MiB` minified JS test), `internal/ingest/snapshot_test.go:70-110`, `internal/extract/typescript/hostile_test.go:38-46`, and `cmd/telltale/main_test.go:403-459` remain unchanged and require `.min.js` inclusion.
