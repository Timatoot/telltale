# Held-out Python MCP server corpus

Each directory contains the upstream GitHub source archive at the linked commit, including its license. The five projects were selected before scanning to cover different tool domains and registration patterns. The acceptance test reads the snapshots offline. It requires the local Opengrep binary and runs through the static audit path.

| Directory | Upstream repository | License | Pinned commit |
| --- | --- | --- | --- |
| `mcp-hn` | [erithwik/mcp-hn](https://github.com/erithwik/mcp-hn) | [MIT](mcp-hn/LICENSE) | [`a454f624e6b1171e0e3dbe0c9eafd2830565190f`](https://github.com/erithwik/mcp-hn/tree/a454f624e6b1171e0e3dbe0c9eafd2830565190f) |
| `mcp-server-calculator` | [githejie/mcp-server-calculator](https://github.com/githejie/mcp-server-calculator) | [MIT](mcp-server-calculator/LICENSE) | [`3dcaedcd58867206627d121092b401728db202da`](https://github.com/githejie/mcp-server-calculator/tree/3dcaedcd58867206627d121092b401728db202da) |
| `mcp-server-motherduck` | [motherduckdb/mcp-server-motherduck](https://github.com/motherduckdb/mcp-server-motherduck) | [MIT](mcp-server-motherduck/LICENSE) | [`181ad176d09993b10d6aa6073810a30fe12623db`](https://github.com/motherduckdb/mcp-server-motherduck/tree/181ad176d09993b10d6aa6073810a30fe12623db) |
| `mcp-server-qdrant` | [qdrant/mcp-server-qdrant](https://github.com/qdrant/mcp-server-qdrant) | [Apache-2.0](mcp-server-qdrant/LICENSE) | [`a72a777d2214337f74aa820a5996eb7c0f038a47`](https://github.com/qdrant/mcp-server-qdrant/tree/a72a777d2214337f74aa820a5996eb7c0f038a47) |
| `mcp-youtube` | [adhikasp/mcp-youtube](https://github.com/adhikasp/mcp-youtube) | [MIT](mcp-youtube/LICENSE) | [`feafa9922bdbf50765366c1989137855b16a4b98`](https://github.com/adhikasp/mcp-youtube/tree/feafa9922bdbf50765366c1989137855b16a4b98) |

## Baseline and review

The static audits with Opengrep 2.0.0 scanned all 64 Python files and reported zero findings. The extractor discovered 13 tools across all five projects. Qdrant subclasses `FastMCP` and registers `qdrant-find` and `qdrant-store` imperatively via `self.tool(...)` in `QdrantMCPServer.setup_tools`, producing 2 `unresolved_handler` registration gaps and 2 unresolved descriptions. MotherDuck has unresolved annotation values and cross-file helper calls. Hacker News records cross-file helper calls into `src.mcp_hn.hn` and two unresolved parameter descriptions.

Each entry in `expectations.json` records the scanned Python file count, a lower bound on discovered tools, the expected `unresolved_registrations` count, and the reviewed findings. An empty array records an audit with zero findings. For each new finding, inspect the pinned source and record its `rule_id`, `fingerprint`, `disposition` (`true_positive` or `false_positive`), and a `rationale` explaining the source evidence for that decision.
