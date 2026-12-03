# Held-out Python, TypeScript, and JavaScript MCP server corpus

Each directory contains the upstream GitHub source archive at the linked commit, including its license. The five Python projects and five TS/JS projects were selected before scanning to cover different tool domains and registration patterns. The TS/JS shortlist was confirmed for Slice 11 before its first audit. The acceptance test reads the snapshots offline. It requires the local Opengrep binary and runs through the static audit path.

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

## Snapshot provenance

The TS/JS directories preserve the regular-file contents of the GitHub source archives fetched by the full commits above. Archive PAX commit IDs were checked against those pins before vendoring. No target code, install scripts, or upstream tests were executed. `.git` and `node_modules` are excluded; neither appeared in these five archives. License files are unmodified. All source, tests, configuration, documentation, and assets remain as upstream supplied them, with one hygiene exception: the upstream read-only Airtable PAT literal in `airtable-mcp-server/src/e2e.test.ts` is redacted to `'REDACTED_UPSTREAM_TEST_TOKEN'` so GitHub Push Protection does not reject pushes (no server or tool code is altered). JavaScript configuration/test files account for the mixed scanned languages in three primarily TypeScript projects.

| Directory | Pinned source archive SHA-256 |
| --- | --- |
| `applescript-mcp` | `92f16625cc29492717de26e5ba2ade2170367ff1c7e9745b81b57fc2d0f0a524` |
| `airtable-mcp-server` | `875c8762f69e3a6c34284edb8a6c26c616c92c3969e128efb56a2be2286b5633` |
| `screenshotone-mcp` | `1b92fff5bc4a90daaa1a58adf3694c4a029e9ef60a49810edac38ea329bda5b9` |
| `mcp-fetch` | `074f33582c499f8987bf7271e4a4c861f3c13d621d7d5ddf9d4e933cf52c9fdb` |
| `mcp-osascript` | `2d202cab56e85c305c770efe351444e1e908a986ca9cc86b91ee9a4dbf852c38` |

## Baseline and review

The Slice 11 static audits with Opengrep 2.0.0 scanned all 64 Python files and reported zero findings, preserving the existing Python expectations. The extractor discovered 13 tools across all five projects. Qdrant subclasses `FastMCP` and registers `qdrant-find` and `qdrant-store` imperatively via `self.tool(...)` in `QdrantMCPServer.setup_tools`, producing 2 `unresolved_handler` registration gaps and 2 unresolved descriptions. MotherDuck has unresolved annotation values and cross-file helper calls. Hacker News records cross-file helper calls into `src.mcp_hn.hn` and two unresolved parameter descriptions.

Each entry in `expectations.json` records the exact sorted canonical `languages`, the exact scanned file count, a lower bound on discovered tools, the expected `unresolved_registrations` count, and the reviewed findings. An empty array records an audit with zero findings. For each new finding, inspect the pinned source and record its `rule_id`, `fingerprint`, `disposition` (`true_positive` or `false_positive`), and a `rationale` explaining the source evidence for that decision.

## TS/JS baseline and coverage limitations

The five approved TS/JS pins add 57 scanned files and 5 discovered tools. All ten corpus repositories together scan 121 files, discover 18 tools, and report zero findings (explicit empty triage arrays), including zero `proven` false positives. There are no parse errors or skipped files. These are static audit results only; no remote services or real applications are contacted.

| Directory | Files | Tools discovered | Unresolved registrations | Source patterns and reviewed limitations |
| --- | ---: | ---: | ---: | --- |
| `applescript-mcp` | 16 | 0 | 0 | `src/framework.ts` constructs a low-level SDK `Server` in `this.server`, connects a `StdioServerTransport`, and builds its tool list from imported category/script definitions. Class-member server tracking is unrecognized, so no tools or registration gaps are emitted. The reported complete coverage does **not** mean those tools were analyzed. |
| `airtable-mcp-server` | 30 | 0 | 0 | `src/main.ts` defaults to stdio. `src/index.ts` constructs `McpServer` and passes it through `registerAll` to split-file `registerTool` helpers in `src/tools/`, with Zod schemas and annotations. Server-instance propagation into registration helper parameters is unrecognized, so no tools or registration gaps are emitted. The reported complete coverage does **not** mean those tools were analyzed. |
| `mcp-fetch` | 4 | 0 | 1 | `index.ts` constructs a low-level SDK `Server`, connects stdio, and returns a local `tools` array through object shorthand from `ListToolsRequestSchema`. The listing produces `unresolved_listing`; its tools are not extracted. |
| `mcp-osascript` | 3 | 0 | 1 | `server/index.js` constructs a low-level SDK `Server`, connects stdio, and returns a separate `TOOLS` constant from `ListToolsRequestSchema`. It imports execution helpers from `server/executor.js`. The listing produces `unresolved_listing`; its tools are not extracted. |
| `screenshotone-mcp` | 4 | 5 | 4 | `src/index.ts` constructs `McpServer`, registers five literal tool names, and connects stdio. Four input schemas reference separately declared Zod schemas and produce `unresolved_input_schema`. Two descriptions reference separately declared constants and remain unresolved. All five handlers call imported helpers in `src/core.ts`, recorded as cross-file helper-call limits. |

The shortlist spans SDK `McpServer`, low-level `Server`, Zod, and split-file registration/implementation patterns; it does not exercise `fastmcp`. The zero-tool baselines above preserve observed behavior without claiming successful handler extraction. Zero findings on these pins therefore provide limited precision evidence, not evidence that their unrecognized tools are safe. Fixing the two silent coverage gaps and expanding constant-list/schema or registration-helper resolution require separate extractor work outside Slice 11. Upstream snapshots must not be rewritten to make their patterns recognizable.

`TestHeldOutCorpus` requires at least five audited Python repositories and five audited TS/JS repositories, exact language arrays and file counts, the existing tool-count floors and registration-gap counts, and a one-to-one match between findings and reviewed rule/fingerprint pairs. A missing repository, missing review, stale review, or `proven` false positive fails acceptance. `TestValidateCorpusFindings` supplies synthetic positive and negative checks for the triage validator even when this corpus produces no findings.
