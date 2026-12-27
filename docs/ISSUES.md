# Telltale Open Review Issues

**4 open issues** (3 ready to work on, 1 blocked upstream).

> **How an agent should use this file:**
> - Work through `REV-1`, `REV-2`, and `REV-3` in order. Resume `REV-4` once upstream grammar releases or the pending source examples become available.
> - After each fix, run:
>   - `go test -race -count=1 ./...`
>   - `golangci-lint fmt ./... && golangci-lint run ./...`
>   - `opengrep validate ./internal/opengrep/rules && opengrep test ./internal/opengrep/rules` (for YAML rule changes)
>   - `bash scripts/check-acceptance.sh ./cmd/telltale TestStaticE2E` (and `TestHeldOutCorpus` / `-tags=integration` for final gates).
>
> **Locked Maintainer Decisions (Pre-Approved — Do Not Re-Ask):**
> 1. **`REV-4` (`go.mod` dependency freeze override):** Upgrading `github.com/tree-sitter/tree-sitter-typescript` (and `github.com/tree-sitter/go-tree-sitter` if required) in `go.mod` is **pre-approved** for `REV-4`.

---

## Summary

| Priority / Status | Open | IDs |
| :--- | --- | :--- |
| **Ready — Low-Priority Gaps** | 3 | `REV-1`, `REV-2`, `REV-3` |
| **Blocked — Upstream Grammar & Source Access** | 1 | `REV-4` |

### Quick Index by Subsystem

| Subsystem / Package | Related Items |
| :--- | :--- |
| **Opengrep Runner & Parser** (`internal/opengrep/`) | `REV-2`, `REV-3` |
| **Sweep runner and reports** (`cmd/telltale-sweep/`) | `REV-1`, `REV-2`, `REV-3` |
| **TS/JS Extractor** (`internal/extract/typescript/`) | `REV-1`, `REV-4` |

---

## Ready

### REV-1 — Low — Clarify where diagnostics originate

- The sweep recorded one `opengrep:unresolved_taint_parameter` in `loglux__whatsapp-mcp-stream/src/tools/media.ts`. Telltale creates this diagnostic in `internal/extract/typescript/extractor.go` (and symmetrically in `internal/extract/python/extractor.go`) while processing engine results.
- Trace the diagnostic through the repository report and sweep summary. Document the distinction between the component generating the diagnostic and the engine named in the report. Preserve existing engine and reason values for consumers.
- **Close when** a synthetic regression case verifies the reported reason, incomplete coverage and summary count, and the reporting documentation explains the attribution.

### REV-2 — Low — Distinguish structured errors from process failures

- The sweep recorded one `opengrep:Stack overflow` in `digline__digline/src/digline/wire/run.py`. The label alone does not establish that the process crashed. Check the recorded exit status and output shape if available. Leave the cause unknown if that evidence is missing.
- Review existing cases in `internal/opengrep/runner_test.go` and `cmd/telltale-sweep/sweep_test.go`. Use synthetic subprocess output to cover gaps in `internal/opengrep/runner.go` and `parser.go`.

| Case | Expected result |
|---|---|
| Exit 0 or accepted partial exit 3 with valid JSON and a structured stack overflow error | Keep the diagnostic in `coverage.parse_errors` and report incomplete coverage. |
| Malformed JSON or missing required arrays | Reject the report even on exit 0 or 3. |
| Deadline, killed process or other fatal exit | Report a timeout or failure and never publish a successful report for that failed pass. |

- **Close when** tests distinguish these outcomes through the sweep summary, preserve warning handling and confirm that one failed repository does not prevent independent repositories from completing.

### REV-3 — Low — Document confirmed upstream parsing limits

- The field notes attribute 11 `PartialParsing` diagnostics in `digline__digline` to Python 3.12 PEP 695 syntax such as `def translated[**P, R](...)` (upstream Opengrep `2.0.x`–`2.1.x` lacked full PEP 695 type-parameter support; Opengrep `2.2.0` added it). The 20 diagnostics in `10xGraph__10xGraph` (`tenxgraph/core/graph/compiled_graph.py`) remain unexplained.
- Record minimal synthetic syntax examples and the engine version for each confirmed limitation. Check the repository report and sweep summary for incomplete coverage. Keep unexplained cases separate from confirmed upstream limitations.
- **Close when** confirmed limitations are documented and covered by reporting tests, and the remaining cases have an explanation or a tracked follow-up. A documented upstream limitation still counts as incomplete coverage.

---

## Blocked

### REV-4 — Medium (blocked) — Generic import types and other TypeScript syntax errors

- [ ] **Blocked upstream (pinned `v0.23.2` retained; characterization & control tests in `internal/extract/typescript/extractor_test.go:TestREV53GrammarCharacterization`):**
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
    3. Pending source access (`packages/aws-rds/src/tools/tl_db_cost_optimizer/snapshot.ts`, `packages/shared/src/index.ts`, `packages/shared/src/protocol/index.ts`):
       - Not present in this workspace and not found via public GitHub code search; inspect and reduce once repo names or local file snippets are provided.
- Telltale keeps `tree-sitter-typescript v0.23.2` in `go.mod`, preserves fail-closed `root.HasError()` -> `syntax_error` in `internal/extract/typescript/extractor.go`, and does not rewrite target bytes. `TestREV53GrammarCharacterization` covers valid TS/TSX/non-generic controls with exact source spans, malformed `.ts`/`.tsx` fail-closed controls, and all 5 reduced upstream failure shapes above (failing loudly when a future grammar upgrade fixes any of them).

**Next steps (when upstream releases or pending source files are provided)**

1. Upgrade `github.com/tree-sitter/tree-sitter-typescript` once an official release merges **both** PR #365 and PR #384 (and PR #350/#382 for tagged template generics), then promote the fixed subtests in `TestREV53GrammarCharacterization` to `controls_valid_with_exact_spans` and verify exact source spans against original bytes.
2. Reduce the 3 pending files once available and add their reduced cases to `TestREV53GrammarCharacterization`.

**Close when** an adopted upstream grammar parses both generic `import()` array examples with correct source locations, the TS/TSX/malformed controls retain their expected behavior, and each additional error has a recorded outcome or follow-up.
