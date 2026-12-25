# Held-out Python, TypeScript, and JavaScript MCP server corpus

Each directory contains the upstream GitHub source snapshot at the linked commit, including its license. The original five Python and five TS/JS projects cover different tool domains and registration patterns. Stage 2 adds two projects in each language group. The acceptance test reads the snapshots offline through the static audit path and requires local Opengrep.

| Directory | Upstream repository | License | Scanned languages | Pinned commit |
| --- | --- | --- | --- | --- |
| `mcp-hn` | [erithwik/mcp-hn](https://github.com/erithwik/mcp-hn) | [MIT](mcp-hn/LICENSE) | Python | [`a454f624e6b1171e0e3dbe0c9eafd2830565190f`](https://github.com/erithwik/mcp-hn/tree/a454f624e6b1171e0e3dbe0c9eafd2830565190f) |
| `mcp-server-calculator` | [githejie/mcp-server-calculator](https://github.com/githejie/mcp-server-calculator) | [MIT](mcp-server-calculator/LICENSE) | Python | [`3dcaedcd58867206627d121092b401728db202da`](https://github.com/githejie/mcp-server-calculator/tree/3dcaedcd58867206627d121092b401728db202da) |
| `mcp-server-motherduck` | [motherduckdb/mcp-server-motherduck](https://github.com/motherduckdb/mcp-server-motherduck) | [MIT](mcp-server-motherduck/LICENSE) | Python | [`181ad176d09993b10d6aa6073810a30fe12623db`](https://github.com/motherduckdb/mcp-server-motherduck/tree/181ad176d09993b10d6aa6073810a30fe12623db) |
| `mcp-server-qdrant` | [qdrant/mcp-server-qdrant](https://github.com/qdrant/mcp-server-qdrant) | [Apache-2.0](mcp-server-qdrant/LICENSE) | Python | [`a72a777d2214337f74aa820a5996eb7c0f038a47`](https://github.com/qdrant/mcp-server-qdrant/tree/a72a777d2214337f74aa820a5996eb7c0f038a47) |
| `mcp-youtube` | [adhikasp/mcp-youtube](https://github.com/adhikasp/mcp-youtube) | [MIT](mcp-youtube/LICENSE) | Python | [`feafa9922bdbf50765366c1989137855b16a4b98`](https://github.com/adhikasp/mcp-youtube/tree/feafa9922bdbf50765366c1989137855b16a4b98) |
| `applescript-mcp` | [joshrutkowski/applescript-mcp](https://github.com/joshrutkowski/applescript-mcp) | [MIT](applescript-mcp/LICENSE) | JavaScript, TypeScript | [`1929c6fd9e0f4fa5f96de73e6c943bb036fa8362`](https://github.com/joshrutkowski/applescript-mcp/tree/1929c6fd9e0f4fa5f96de73e6c943bb036fa8362) |
| `airtable-mcp-server` | [domdomegg/airtable-mcp-server](https://github.com/domdomegg/airtable-mcp-server) | [MIT](airtable-mcp-server/LICENSE) | JavaScript, TypeScript | [`4a1a29c86907d46d6185c5a5eea3b9af692e12f7`](https://github.com/domdomegg/airtable-mcp-server/tree/4a1a29c86907d46d6185c5a5eea3b9af692e12f7) |
| `screenshotone-mcp` | [screenshotone/mcp](https://github.com/screenshotone/mcp) | [MIT](screenshotone-mcp/LICENSE) | JavaScript, TypeScript | [`449c30ea13fdc4f169e592fcf05c46899e3dfc46`](https://github.com/screenshotone/mcp/tree/449c30ea13fdc4f169e592fcf05c46899e3dfc46) |
| `mcp-fetch` | [kazuph/mcp-fetch](https://github.com/kazuph/mcp-fetch) | [MIT](mcp-fetch/LICENSE) | TypeScript | [`681857f8d03f1e7f087f341f50a4c7bb222bfc64`](https://github.com/kazuph/mcp-fetch/tree/681857f8d03f1e7f087f341f50a4c7bb222bfc64) |
| `mcp-osascript` | [m0rvayne/mcp-osascript](https://github.com/m0rvayne/mcp-osascript) | [MIT](mcp-osascript/LICENSE) | JavaScript | [`8eb073156998520b6e8531fba07acc20afa40e4d`](https://github.com/m0rvayne/mcp-osascript/tree/8eb073156998520b6e8531fba07acc20afa40e4d) |
| `arxiv-mcp-server` | [blazickjp/arxiv-mcp-server](https://github.com/blazickjp/arxiv-mcp-server) | [Apache-2.0](arxiv-mcp-server/LICENSE) | Python | [`aeb82ecf0e3d6e44d6d1b0341aaef35be5d19df1`](https://github.com/blazickjp/arxiv-mcp-server/tree/aeb82ecf0e3d6e44d6d1b0341aaef35be5d19df1) |
| `duckduckgo-mcp-server` | [nickclyde/duckduckgo-mcp-server](https://github.com/nickclyde/duckduckgo-mcp-server) | [MIT](duckduckgo-mcp-server/LICENSE) | Python | [`0d1d9790c2342fddb4c84a366b003b4465de4a21`](https://github.com/nickclyde/duckduckgo-mcp-server/tree/0d1d9790c2342fddb4c84a366b003b4465de4a21) |
| `google-calendar-mcp` | [nspady/google-calendar-mcp](https://github.com/nspady/google-calendar-mcp) | [MIT](google-calendar-mcp/LICENSE) | JavaScript, TypeScript | [`29a7090d17175745c2b3a9aa10d0ff464432f3ca`](https://github.com/nspady/google-calendar-mcp/tree/29a7090d17175745c2b3a9aa10d0ff464432f3ca) |
| `unsplash-smart-mcp-server` | [drumnation/unsplash-smart-mcp-server](https://github.com/drumnation/unsplash-smart-mcp-server) | [MIT](unsplash-smart-mcp-server/LICENSE) | JavaScript, TypeScript | [`b9764df4b9ec91bb829d24fe853f29a5959087a6`](https://github.com/drumnation/unsplash-smart-mcp-server/tree/b9764df4b9ec91bb829d24fe853f29a5959087a6) |

## Snapshot provenance

The TS/JS directories preserve the regular-file contents of the GitHub source archives fetched by the full commits above. Archive PAX commit IDs were checked against those pins before vendoring. No target code, install scripts, or upstream tests were executed. `.git` and `node_modules` are excluded; neither appeared in these five archives. License files are unmodified. All source, tests, configuration, documentation, and assets remain as upstream supplied them, with one hygiene exception: the upstream read-only Airtable PAT literal in `airtable-mcp-server/src/e2e.test.ts` is redacted to `'REDACTED_UPSTREAM_TEST_TOKEN'` so GitHub Push Protection does not reject pushes (no server or tool code is altered). JavaScript configuration/test files account for the mixed scanned languages in three primarily TypeScript projects.

| Directory | Pinned source archive SHA-256 |
| --- | --- |
| `applescript-mcp` | `92f16625cc29492717de26e5ba2ade2170367ff1c7e9745b81b57fc2d0f0a524` |
| `airtable-mcp-server` | `875c8762f69e3a6c34284edb8a6c26c616c92c3969e128efb56a2be2286b5633` |
| `screenshotone-mcp` | `1b92fff5bc4a90daaa1a58adf3694c4a029e9ef60a49810edac38ea329bda5b9` |
| `mcp-fetch` | `074f33582c499f8987bf7271e4a4c861f3c13d621d7d5ddf9d4e933cf52c9fdb` |
| `mcp-osascript` | `2d202cab56e85c305c770efe351444e1e908a986ca9cc86b91ee9a4dbf852c38` |

The four Stage 2 archives were fetched from GitHub codeload by full commit, and each archive's PAX commit comment matched its pin. The hashes below cover the compressed archives before extraction. All retained regular files, including licenses, are byte-identical to the archives. There were no `.git`, `node_modules`, or `.venv` entries. The arXiv archive's `.agents/plugins/marketplace.json` was excluded as ignored agent marketplace metadata. Corpus audits execute only the scanner and its local static analysis tools.

| Directory | Pinned source archive SHA-256 |
| --- | --- |
| `arxiv-mcp-server` | `f7ec403cf908da4583af4ba68eb113beec2f658686a34ab271b6af133a13e6b8` |
| `duckduckgo-mcp-server` | `fd01e5ce918a0c39cd252ff7d8e4aad0c7d92c00b17c4cb8163767c1b48306c9` |
| `google-calendar-mcp` | `492b919470224a72a9b0a0625f21f3efd77749425cf2b8f91bc6f712e132b432` |
| `unsplash-smart-mcp-server` | `3326ee6ac1cdfbc146f0e26b6d767739893d9e611b8c2dc9eeb2d2ac00cea4cb` |

## Historical v2 baseline and review

The Slice 11 static audits with Opengrep 2.0.0 scanned all 64 Python files and reported zero findings, preserving the existing Python expectations. The extractor discovered 13 tools across all five projects. Qdrant subclasses `FastMCP` and registers `qdrant-find` and `qdrant-store` imperatively via `self.tool(...)` in `QdrantMCPServer.setup_tools`, producing 2 `unresolved_handler` registration gaps and 2 unresolved descriptions. MotherDuck has unresolved annotation values and cross-file helper calls. Hacker News records cross-file helper calls into `src.mcp_hn.hn` and two unresolved parameter descriptions.

Each entry in `expectations.json` records the exact sorted canonical `languages`, the exact scanned file count, the exact tool IDs in report order, the expected `unresolved_registrations` count, and the reviewed findings. An empty array records an audit with zero findings. For each new finding, inspect the pinned source and record its `rule_id`, `fingerprint`, `disposition` (`true_positive` or `false_positive`), and a `rationale` explaining the source evidence for that decision.

## Historical v2 TS/JS baseline and coverage limitations

The five approved TS/JS pins add 57 scanned files and 21 discovered tools. All ten corpus repositories together scan 121 files, discover 34 tools, and report zero findings (explicit empty triage arrays), including zero `proven` false positives. There are no parse errors or skipped files. These are static audit results only; no remote services or real applications are contacted.

| Directory | Files | Tools discovered | Unresolved registrations | Source patterns and reviewed limitations |
| --- | ---: | ---: | ---: | --- |
| `applescript-mcp` | 16 | 0 | 1 | `src/framework.ts` constructs a low-level SDK `Server` in `this.server`, connects a `StdioServerTransport`, and builds its tool list dynamically from `this.categories.flatMap(...)` inside `ListToolsRequestSchema`. The listing produces `unresolved_listing`; its tools are not extracted. |
| `airtable-mcp-server` | 30 | 16 | 15 | `src/main.ts` defaults to stdio. `src/index.ts` constructs `McpServer` and passes it through `registerAll` to split-file `registerTool(server: McpServer, ...)` helpers in `src/tools/`, with Zod schemas and annotations. All 16 tools are extracted; 15 spread shared schema objects (`...tableId` / `...baseId`) and record `unresolved_input_schema`. |
| `mcp-fetch` | 4 | 0 | 1 | `index.ts` constructs a low-level SDK `Server`, connects stdio, and returns a local `tools` array through object shorthand from `ListToolsRequestSchema`. The listing produces `unresolved_listing`; its tools are not extracted. |
| `mcp-osascript` | 3 | 0 | 1 | `server/index.js` constructs a low-level SDK `Server`, connects stdio, and returns a separate `TOOLS` constant from `ListToolsRequestSchema`. It imports execution helpers from `server/executor.js`. The listing produces `unresolved_listing`; its tools are not extracted. |
| `screenshotone-mcp` | 4 | 5 | 4 | `src/index.ts` constructs `McpServer`, registers five literal tool names, and connects stdio. Four input schemas reference separately declared Zod schemas and produce `unresolved_input_schema`. Two descriptions reference separately declared constants and remain unresolved. All five handlers call imported helpers in `src/core.ts`, recorded as cross-file helper-call limits. |

The shortlist spans SDK `McpServer`, low-level `Server`, Zod, and split-file registration/implementation patterns; it does not exercise `fastmcp`. All five TS/JS pins report incomplete coverage where dynamic listings or spread/constant schemas prevent full static extraction, so zero findings never claim unrecognized tools are safe. Upstream snapshots must not be rewritten to make their patterns recognizable.

`TestHeldOutCorpus` requires at least five audited Python repositories and five audited TS/JS repositories, exact language arrays and file counts, the exact sorted tool IDs and registration-gap counts, and a one-to-one match between findings and reviewed rule/fingerprint pairs. A missing repository, missing review, stale review, or `proven` false positive fails acceptance. `TestValidateCorpusFindings` supplies synthetic positive and negative checks for the triage validator even when this corpus produces no findings.

## v3 Stage 1 / Slice 12 re-baseline

The same ten pins, licenses, and source bytes were reviewed offline with Opengrep 2.0.0. No upstream code or tests were executed, and no services were contacted. The scan still covers 121 files and preserves every previously discovered tool ID. Inventory increases from 34 to **53 tools** (+19), with one explicitly unresolved resource and nine transport declarations (including stdio). Five repositories have complete static registration coverage. There is **one suspected high transport finding and zero proven false positives**; all other repositories have zero findings after the Slice 12 fixed-authority SSRF correction.

| Repository | Tools before → Stage 1 | Registration gaps before → Stage 1 | Reviewed uplift / remaining boundary |
| --- | ---: | ---: | --- |
| `mcp-fetch` | 0 → 1 | 1 → 3 | `index.ts:1102–1152` returns the local `tools` array; `imageFetch` is now inventoried. `zodToJsonSchema(FetchArgsSchema)` stays opaque; negative early-exit dispatch at 1161 and a runtime image-resource map at 1418 remain unresolved. More specific gaps replace the old opaque listing. |
| `mcp-osascript` | 0 → 18 | 1 → 18 | All 18 names/schemas in `server/index.js:159–360` were reviewed against the `TOOLS` array and its listing at 1335. The computed `HANDLERS[name](args)` dispatch at 1347 remains unresolved for each tool. Concatenated descriptions for `run_osascript` and `check_permissions` remain unresolved. Inventory uplift is not a claim of handler coverage. |
| `screenshotone-mcp` | 5 → 5 | 4 → 0 | Same-file constant Zod schemas and the two constant descriptions now resolve; all five previous tool IDs survive. Imported helpers remain documented in analysis limits. |
| `airtable-mcp-server` | 16 → 16 | 15 → 15 | The spreads come from imported `src/tools/schemas.ts` objects, not same-file constants. The bounded Stage 1 contract explicitly leaves imported spreads unresolved. Optional HTTP transport extraction adds the reviewed finding below. |
| `mcp-server-qdrant` | 2 → 2 | 2 → 2 | `setup_tools` conditionally replaces `find_foo`/`store_foo` through `wrap_filters` and `make_partial_function` before `self.tool(...)` at 252/260; these are runtime-generated closures, not direct bound handlers. Config-derived descriptions also remain unresolved. |
| `applescript-mcp` | 0 → 0 | 1 → 1 | Dynamic `categories.flatMap(...)` listing remains intentionally opaque. |
| `mcp-hn` | 4 → 4 | 0 → 0 | Helper chains now retain eight unannotated network sinks for reconnaissance; one helper-call limit remains. Four initial suspected SSRF results were rejected after reviewing `hn.py:154–255`: every URL begins with the constant API authority, and inputs affect only paths/query strings. Synthetic constant-f-string regression tests now prevent those false positives. |
| `mcp-server-calculator` | 1 → 1 | 0 → 0 | Inventory preserved; no findings. |
| `mcp-server-motherduck` | 5 → 5 | 0 → 0 | Inventory preserved; unresolved annotation/parameter metadata and helper limits remain visible. |
| `mcp-youtube` | 1 → 1 | 0 → 0 | Inventory preserved; no findings. |

The sole retained finding is `TRANSPORT-UNAUTH-EXPOSED` on Airtable's optional HTTP branch in `src/main.ts:36–61`. Express registers `/mcp` without authentication and calls `app.listen(port, callback)`, which uses the unspecified bind address. The source's localhost log message is informational. The separate default stdio branch retains its existing transport ID. The Stage 1 repair replaces the earlier medium DNS-rebinding finding with a suspected high finding for the wildcard listener. [Node listener semantics](https://nodejs.org/docs/latest-v22.x/api/net.html#serverlistenport-host-backlog-callback)

`expectations.json` now also pins resource IDs, transport IDs, and unresolved-description counts. `TestHeldOutCorpus` checks these alongside every existing language/file/tool/gap and one-to-one finding-review assertion. Unchanged Airtable/Qdrant gaps reflect the pinned patterns and the documented static bounds; this re-baseline does not extend extraction to imported metadata or runtime-generated wrappers.
## v3 Stage 2 / Slice 10 expansion

Stage 1 highlighted the need for production resource registrations, explicit HTTP transports, and helper wiring beyond local handlers. The four new pins cover those patterns along with FastMCP in both Python and TypeScript. Each CLI scanned the 14 repositories offline with Opengrep 2.0.0 and produced byte-identical per-repository Canonical JSON reports. The corpus covers 357 scanned files, 78 tools, two resources, and 14 transports.

| Directory | Files | Tools | Resources | Transports | Reviewed coverage |
| --- | ---: | ---: | ---: | ---: | --- |
| `arxiv-mcp-server` | 84 | 19 | 0 | 2 | `src/arxiv_mcp_server/server.py` has explicit stdio and Streamable HTTP paths. It lists tool definitions imported from other modules and delegates execution across modules. All 19 handler joins are unresolved. |
| `duckduckgo-mcp-server` | 4 | 2 | 0 | 0 | The Python FastMCP decorators expose both tools. `mcp.run(transport=args.transport)` selects stdio, SSE, or Streamable HTTP at runtime, so the static scan emits no transport ID for that call. |
| `google-calendar-mcp` | 124 | 2 | 1 | 2 | `src/server.ts` registers `calendar://accounts`; separate modules own the stdio and Streamable HTTP transports. The computed registry has two unresolved registrations and six unresolved descriptions. Tree-sitter reports three syntax diagnostics in upstream auth and event-handler tests, pinned by path, engine, and reason. |
| `unsplash-smart-mcp-server` | 24 | 2 | 0 | 1 | `src/server.ts` registers two TypeScript FastMCP tools over stdio and delegates to the Unsplash client, attribution, and metadata modules. |

Manual triage rechecked both findings against the pinned source. Airtable's HTTP finding remains a true positive. The arXiv transport finding is a suspected false positive because its session manager receives explicit host and origin protections through a local helper. The corpus has zero `proven` false positives. These reviews apply to reported findings; the inventories and documented coverage gaps bound what the audit examined.

## v5 / Slice 5 re-baseline

The offline audit of the same 14 pins with Opengrep 2.0.0 scans 180 files, down from 357 after excluding test directories and test source files. It inventories 78 tools, two resources, and 14 transports. All 14 reports have zero parse errors and zero skipped files. Seven repositories have complete coverage.

| Repository | Files before → v5 | Other observed changes |
| --- | ---: | --- |
| `airtable-mcp-server` | 30 → 26 | |
| `applescript-mcp` | 16 → 15 | The remaining scanned language is TypeScript. |
| `arxiv-mcp-server` | 84 → 33 | The report lists 19 named tools and records 22 registration gaps and 41 unresolved descriptions. |
| `duckduckgo-mcp-server` | 4 → 2 | |
| `google-calendar-mcp` | 124 → 55 | Parse errors fall from three to zero after excluding `src/tests/`. Two computed-registry gaps remain. |
| `mcp-fetch` | 4 → 1 | |
| `mcp-server-calculator` | 4 → 3 | |
| `mcp-server-motherduck` | 31 → 11 | |
| `mcp-server-qdrant` | 24 → 15 | |
| `screenshotone-mcp` | 4 → 2 | The remaining scanned language is TypeScript. |
| `unsplash-smart-mcp-server` | 24 → 9 | Excluding the mock registrations in `src/__tests__/` reduces registration gaps from two to zero. |

arXiv's [`list_tools()` entries](arxiv-mcp-server/src/arxiv_mcp_server/server.py#L85-L108) resolve through [`tools/__init__.py`](arxiv-mcp-server/src/arxiv_mcp_server/tools/__init__.py) to their descriptors. The 19 `dynamic_listing` gaps disappear. All 19 dispatch links remain unresolved because the literal branches sit inside a `try` block in [`call_tool()`](arxiv-mcp-server/src/arxiv_mcp_server/server.py#L126-L180) and the extractor requires direct branches. Three schemas with computed spreads also remain unresolved (`get_paper_latex`, `get_paper_latex_section`, and `read_paper_section`).

The two reviewed transport findings retain their fingerprints and dispositions. The re-baseline adds zero findings and zero `proven` false positives. [Corpus expectations](expectations.json)

## v6 / Slice 6 re-baseline

The offline audit of the same 14 pins with Opengrep 2.0.0 still scans 180 files, inventories 78 tools, two resources, and 14 transports with zero parse errors and zero skipped files, and cuts total `unresolved_registrations` across the corpus from 65 to **29** (the checked-in v6 `expectations.json` sum; −36, −55%). Complete-coverage repositories increase from 7 to **8**.

| Repository | Unresolved registrations v5 → v6 | Reviewed uplift & findings |
| --- | ---: | --- |
| `airtable-mcp-server` | 15 → 0 | Cross-file Zod schema resolution (Slice 2) resolves all 15 imported spreads (`...baseId`, `...tableId`, `...recordId`) from [`src/tools/schemas.ts`](airtable-mcp-server/src/tools/schemas.ts). Coverage flips to complete; the reviewed `TRANSPORT-UNAUTH-EXPOSED` finding is preserved unchanged. |
| `arxiv-mcp-server` | 22 → 3 | Python router dispatch extraction (Slice 4) resolves all 19 `if`/`elif` branches inside `try:` in [`call_tool()`](arxiv-mcp-server/src/arxiv_mcp_server/server.py#L127-L180), leaving only the 3 computed-spread input schemas at lines 102, 104, and 106. Joining the 19 handlers surfaces 3 new `suspected` findings (zero `proven` false positives), all source-reviewed below. |

Source review of the 3 newly surfaced `arxiv-mcp-server` findings:

- **`CONTRACT-READONLY-WRITE` (`true_positive`, `citation_graph`):** [`citation_graph.py:56-58`](arxiv-mcp-server/src/arxiv_mcp_server/tools/citation_graph.py#L56-L58) explicitly declares `ToolAnnotations(readOnlyHint=True, openWorldHint=True)` while `handle_citation_graph` invokes `_save_cached_graph`, writing JSON cache files to disk at [`citation_graph.py:291`](arxiv-mcp-server/src/arxiv_mcp_server/tools/citation_graph.py#L291).
- **`FS-PATH-TRAVERSAL` (`false_positive`, `suspected`, `get_paper_outline` and `search_paper_text`):** Both handlers call `_load_paper(paper_id)` at [`paper_outline.py:987-1015`](arxiv-mcp-server/src/arxiv_mcp_server/tools/paper_outline.py#L987-L1015), which passes `paper_id` through `resolve_stored_stem` ([`list_papers.py:125-166`](arxiv-mcp-server/src/arxiv_mcp_server/tools/list_papers.py#L125-L166)). That helper validates `_ARXIV_ID_RE` (forbidding `..` and leading `/`) and returns only stems matched against existing `.md` files in `STORAGE_PATH` before reading at line 1009.

All 12 other vendored repositories preserve identical inventories, coverage counts, and zero findings. Zero `proven` false positives exist across the entire 14-repository corpus. [Corpus expectations](expectations.json)

## v7 / Slice 6 re-baseline

The offline audit of the same 14 pins with Opengrep 2.0.0 preserves all v6 inventories and coverage counts (180 files, 78 tools, two resources, 14 transports, 29 `unresolved_registrations`, 8 complete-coverage repositories, zero parse errors, and zero skipped files) and preserves every existing v1–v6 finding fingerprint unchanged. Expanding the rule net to all 26 finding IDs surfaces **2 new `suspected` medium `TRANSPORT-MISSING-AUTH` true positives** and **zero new false positives** (zero `proven` false positives across the entire corpus).

Source review of the 2 newly surfaced findings:

- **`arxiv-mcp-server` — `TRANSPORT-MISSING-AUTH` (`true_positive`, `medium`, `suspected`):** [`src/arxiv_mcp_server/server.py:242-273`](arxiv-mcp-server/src/arxiv_mcp_server/server.py#L242-L273) mounts `StreamableHTTPSessionManager` at `/mcp` on a Starlette application served by `uvicorn.Config(starlette_app, host=settings.HOST, ...)` (default `127.0.0.1` in [`config.py:129`](arxiv-mcp-server/src/arxiv_mcp_server/config.py#L129)) with no authentication middleware or dependency.
- **`google-calendar-mcp` — `TRANSPORT-MISSING-AUTH` (`true_positive`, `medium`, `suspected`):** [`src/transports/http.ts:182-629`](google-calendar-mcp/src/transports/http.ts#L182-L629) creates a localhost HTTP server (`this.config.host || '127.0.0.1'`) exposing `StreamableHTTPServerTransport` and `/api/accounts`. It validates browser `Origin` headers via `isLocalhostOrigin` (avoiding `TRANSPORT-DNS-REBINDING` and `TRANSPORT-WILDCARD-CORS`) and uses RFC 8252 loopback OAuth callbacks with `S256` PKCE (avoiding `TRANSPORT-OAUTH-*`), but enforces no authentication on incoming local MCP HTTP requests.

All 12 other vendored repositories preserve identical inventories, coverage counts, and findings (including `airtable-mcp-server`'s existing `TRANSPORT-UNAUTH-EXPOSED` without duplicating `TRANSPORT-MISSING-AUTH`). Zero `proven` false positives exist across the entire 14-repository corpus. [Corpus expectations](expectations.json)

## Wave 4 re-baseline

The offline audit of the same 14 pins preserves all 180 scanned files, 78 tools, two resources, 14 transports, zero parse errors, and zero skipped files, while closing one false positive and one registration gap:

- **`arxiv-mcp-server`:** Transport security helper recognition resolves the `TransportSecuritySettings` configuration at [`src/arxiv_mcp_server/server.py:200-258`](arxiv-mcp-server/src/arxiv_mcp_server/server.py#L200-L258), eliminating the previously reviewed `TRANSPORT-DNS-REBINDING` false positive (`aa16397c...`) while retaining all true positives (`CONTRACT-READONLY-WRITE`, `TRANSPORT-MISSING-AUTH`).
- **`mcp-fetch`:** Zod combinator unwrapping resolves `zodToJsonSchema(FetchArgsSchema)` at [`index.ts:1146`](mcp-fetch/index.ts#L1146) (all 17 `imageFetch` parameters extracted), reducing `unresolved_registrations` from 3 to **2** (total corpus `unresolved_registrations` 29 → **28**, matching checked-in `expectations.json`); the negative early-exit dispatch at line 1161 and runtime `imageResources` map at line 1418 remain explicitly unresolved.

All 12 other vendored repositories preserve identical inventories, coverage counts, and findings. Zero `proven` false positives exist across the entire 14-repository corpus. [Corpus expectations](expectations.json)

## Post-Wave-4 `db_mutating` regex repair

Fixing the Python `db-mutating` `metavariable-regex` in `internal/opengrep/rules/python/contract_indirect.yaml` to account for Python string quotes, prefixes, and triple-quoted SQL literals surfaces **2 new `suspected` high true positives** on `arxiv-mcp-server` with zero new false positives:

- **`arxiv-mcp-server` — `CONTRACT-DESTRUCTIVE-MUTATION` (`true_positive`, `reindex`):** [`src/arxiv_mcp_server/tools/semantic_search.py:80-83`](arxiv-mcp-server/src/arxiv_mcp_server/tools/semantic_search.py#L80-L83) declares `ToolAnnotations(readOnlyHint=False, destructiveHint=False, openWorldHint=False)`, while `handle_reindex` calls `rebuild_index(clear_existing=True)` and executes `DELETE FROM semantic_index` at [`semantic_search.py:355`](arxiv-mcp-server/src/arxiv_mcp_server/tools/semantic_search.py#L355).
- **`arxiv-mcp-server` — `CONTRACT-READONLY-WRITE` (`true_positive`, `semantic_search`):** [`src/arxiv_mcp_server/tools/semantic_search.py:48`](arxiv-mcp-server/src/arxiv_mcp_server/tools/semantic_search.py#L48) declares `ToolAnnotations(readOnlyHint=True, openWorldHint=False)`, while `handle_semantic_search` calls `index_paper_by_id` -> `index_paper_from_result` -> `_upsert_index_record` and executes `INSERT INTO semantic_index ... ON CONFLICT(paper_id) DO UPDATE` at [`semantic_search.py:187-214`](arxiv-mcp-server/src/arxiv_mcp_server/tools/semantic_search.py#L187-L214).

All 13 other vendored repositories and all existing inventories, coverage counts, and finding fingerprints remain unchanged. Zero `proven` false positives exist across the entire 14-repository corpus. [Corpus expectations](expectations.json)
