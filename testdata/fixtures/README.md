# Python, TypeScript and JavaScript stdio fixtures

## Static audit

Run these fixtures from the repository root with `bash scripts/check-acceptance.sh ./cmd/telltale TestStaticE2E`. The test builds the CLI, scans private snapshots with Opengrep 2.x, and checks the JSON and exit status. It reads all static fixtures as source files.

| Directory | Expected result |
| --- | --- |
| `poison_vuln` / `poison_benign` | Four metadata findings on the positive fixture and zero on the benign control. |
| `contract_vuln` / `contract_benign` | Three explicit annotation mismatches on the positive fixture and zero on the benign control. |
| `fs_vuln` / `fs_benign` | One static filesystem finding and zero on the confined reader. Each directory also has a synthetic JSON response for hermetic verifier tests. |
| `registration_forms` | Direct and decorator registrations, low-level annotation titles, opaque input schemas and a synthetic credential in a declared type. |
| `py_sdk_v2_discovery` | Python SDK v2 discovery fixture combining conditional `MCPServer` server-class selection, snake_case `ToolAnnotations`, cross-file generic `FastMCP` subclass `mount()` composition, `_MODULES` registration loops with stacked decorators, 1-hop decorator factories, `**kwargs` spec helpers, and static dict-key registration loops: 14 tools (6 vulnerable `FS-*` findings, 8 benign controls), strict coverage complete. |
| `ts_sdk_v2_wrappers` | TypeScript SDK v2 wrapper fixture combining `agents/mcp` `createMcpHandler` callbacks, cross-file typed `McpRegistrationContext` `registerTool`/`accountTool` wrappers, `forEach` registration loop unrolling, `dialectNeutral` schema wrappers, `lenientString`/`lenientOptionalNumber`/`agentRunIdSchema` field helpers, `P + '_guide'` constant concatenation, `toolName \|\| "web_fetch_sdk"` fallback overrides, and a tsconfig-aliased vendored `McpServer`: 16 tools (1 vulnerable `CMD-INJECTION` finding, 15 benign controls), zero extraction gaps, strict coverage complete. |
| `ts_routers_v8` | TypeScript router and handler fixture combining `allTools.map(...)` projections with guarded delegated `switch (name)` dispatch, `buildTools(cat)` factory arrays unwrapped through `wrap(t.run)`, `Object.freeze` descriptors flattened from `toolCategories` over raw `'tools/list'`/`'tools/call'` handlers, `HANDLERS[tool.name]`/`MCP_TOOL_SHAPES[tool.name]` loop lookup tables with forwarding arrows, and cross-file `makeReadHandlers().list_escrows` return-object handler resolution: 10 tools (5 vulnerable: 3 `FS-PATH-TRAVERSAL`, 2 `CMD-INJECTION`; 5 benign controls), zero extraction gaps, strict coverage complete. |
| `p0_schemalint/{vuln,benign}` | P0 static schema-lint fixtures in Python + TypeScript: `vuln` emits 16 findings across 12 tools (`SCHEMA-REMOTE-REF`, `SCHEMA-DOS-LIMIT`, `SCHEMA-REDOS-PATTERN`, `SCHEMA-XMCP-HEADER-INVALID`, `SCHEMA-XMCP-HEADER-SENSITIVE`, `SCHEMA-HYGIENE-VIOLATION`); `benign` is a clean 4-tool control with zero findings (`TestP0SchemaLintFixturePositive` / `TestP0SchemaLintFixtureBenign`). |
| `p1_skills/{vuln,benign}` | P1 static Agent Skills fixtures (`skills/*/SKILL.md`): `vuln` triggers `SKILL-FRONTMATTER-PRIVILEGE-TRAP`, `SKILL-NONPORTABLE-HARNESS-KEY`, `SKILL-LETHAL-TRIFECTA`, and `SKILL-MALICIOUS-PRIMITIVE`; `benign` is a clean 2-of-3-bit control with zero findings (`TestP1SkillFixtures`). |
| `p1_apps/{vuln,benign}` | P1 static MCP Apps fixtures (`server.py` + `ui/main.html`): `vuln` triggers `APP-UNSAFE-INLINE-CSP`, `APP-DESTRUCTIVE-TOOL-VISIBLE`, `APP-CSP-ORIGIN-INVALID`, `APP-MISPLACED-PERMISSIONS`, and `APP-DOM-XSS-OR-POSTMESSAGE` (including non-parent wildcard `postMessage` and an unvalidated inbound `message` handler); `benign` uses strict nonce CSP, a safe parent wildcard `postMessage`, a validated `message` handler, clean HTML, and `visibility: ["model"]` with zero findings (`TestP1AppFixtures`). |
| `p1_apps_cross_file/{vuln,benign}` | Cross-file Python + TypeScript `ui://` helper fixtures: Python imports a helper using `importlib.resources.files(...).joinpath(...)`, TypeScript imports a helper using `path.join(__dirname, ...)`; both snapshot and associate their HTML assets (with decoy unimported helpers excluded), and `vuln`/`benign` audit with `pkg/appaudit` findings and zero findings respectively (`TestP1AppCrossFileFixtures`). |
| `p2_wif/{vuln,benign}` | P2 static Workload Identity Federation fixtures (`server.py` + `config.ts`): `vuln` triggers `AUTH-WIF-SPIFFE-INVALID` (non-lowercase scheme, empty path segment, `..` segment) and `TRANSPORT-WIF-STATIC-SECRET` (hardcoded `client_secret`/`workload_secret`/`private_key` literals, redacted from evidence); `benign` uses valid `spiffe://prod.example.org/ns/mcp/sa/server` URIs, environment-loaded credentials, and placeholder values with zero findings (`TestP2WIFFixtures`). |
| `output_schema/{vuln,benign}` | Static `outputSchema` / `$id` fixtures in Python + TypeScript: `vuln` emits 10 findings across 10 tools (8 `SCHEMA-REMOTE-REF` for outputSchema remote `$ref`, absolute/remote input `$id`, relative output `$id`, and nested protocol-relative output `$id`, plus 2 `SCHEMA-REDOS-PATTERN` outputSchema findings); `benign` covers local fragment `$id`, benign `$schema`, and local `$ref` output schemas with zero findings (`TestOutputSchemaFixturePositive` / `TestOutputSchemaFixtureBenign`). |
| `prompts_instructions/{vuln,benign}` | Static MCP prompt and server-instruction fixtures across Python `FastMCP`/`MCPServer`, TypeScript `McpServer`/`registerPrompt`/`server.prompt`, and NestJS `@Prompt`: `vuln` emits 14 findings (3 `POISON-SERVER-INSTRUCTIONS`, 6 `POISON-PROMPT-TEMPLATE`, 2 prompt-tainted `CMD-INJECTION`, and 3 prompt-tainted `FS-PATH-TRAVERSAL` with `SurfaceID: prompt:*` and empty `tool_id`); `benign` uses negated safety instructions, clean prompt metadata/templates, and non-sink handlers with zero findings (strict exit `0`) (`TestPromptInstructionsFixturePositive` / `TestPromptInstructionsFixtureBenign` / `TestStaticE2E`). |
| `coverage` | A loop registration, unresolved description, duplicate tool name and cross-file helpers. The registration gap gives strict exit `3`. |
| `ts_poison_vuln` / `ts_poison_benign` | Four metadata findings, including proven invisible Unicode, and zero on the benign control. |
| `ts_contract_vuln` / `ts_contract_benign` | Three suspected annotation mismatches and zero on the benign control. |
| `ts_fs_vuln` / `ts_fs_benign` | One suspected filesystem finding at the imported handler in `src/tools/read.ts`. The tool ID points to `src/index.ts`. The confined reader produces zero findings. |
| `rev22_powershell_vuln` / `rev22_powershell_benign` | TypeScript and JavaScript PowerShell argv fixtures: `vuln` emits 5 `CMD-INJECTION` findings for raw `-Command`/`-EncodedCommand` input and weak ASCII-only `.replace(/'/g, "''")` escaping; `benign` passes values via `-File` arguments, environment binding, and global single-quote escaping covering Unicode `U+2018`–`U+201B` with zero findings (`--strict` exit `0`). |
| `ts_coverage` | Four source files and two tools by default. A barrel import resolves, a constant-interpolated description folds to `Echo the sample label.`, and a helper call is recorded. With `--include-build`, the compiled JS tool brings the file count to five. Both scans pass `--strict`. |
| `js_compiled_only` | A strict default scan includes `dist/server.js` and discovers one tool. |
| `opengrep` | The real-engine acceptance test checks sink spans and coverage despite target-authored ignore settings. |
| `rules` | Handler source shared by the hermetic rule-engine tests. |
| `v3_transport_vuln` / `v3_transport_benign` | Static HTTP/SSE transport fixtures (`server.py` and `src/index.ts`): positive fixture emits `TRANSPORT-UNAUTH-EXPOSED`, `TRANSPORT-MISSING-AUTH`, `TRANSPORT-DNS-REBINDING`, and `TRANSPORT-WILDCARD-CORS` (5 findings total); benign fixture passes with auth, Host/Origin protection, and non-wildcard CORS. |

### Discovery fixture suites

These source-only fixtures cover static discovery beyond direct SDK registration. Their manifests, schemas, and handlers are synthetic; no target code is executed and external schema URIs use `.invalid` hosts.

| Directory | Expected result |
| --- | --- |
| `tier2_discovery/tools_json_proxy` | TypeScript low-level `Server` proxy reads `ts/tools.json` (`search_documents` has a poisoned description and remote `$ref`; `lookup_document` is benign) and forwards `tools/call` generically; Python `Server(on_list_tools=..., on_call_tool=...)` resolves `python/pkg/tools.json` through `contract.py`, `ROUTES`, and `read_document` handler taint. 4 tools, 3 findings (`POISON-PROMPT-OVERRIDE`, `SCHEMA-REMOTE-REF`, `FS-PATH-TRAVERSAL`), one deduplicated `unresolved_dispatch` gap; both manifests stay in `Snapshot.ManifestFiles`, never in `Snapshot.Files` or Opengrep. |
| `tier2_discovery/nestjs_mcp` | `@rekog/mcp-nest` `@McpController` + `@Tool` methods with `@Payload()`: vulnerable `run_diagnostic` (`CMD-INJECTION`) and `read_note` (`FS-PATH-TRAVERSAL`) invoke a constructor-injected cross-file `AnkiClient`, alongside benign `ping_sync`. 3 tools, 2 findings, zero extraction gaps. |
| `tier2_discovery/py_class_registry` | Python class-instance dictionary registry (`TOOLS = {...}; TOOLS = filter_disabled_tools(TOOLS)`, inherited `BaseTool.execute` vs benign `EchoTool` override, `@server.list_tools()` / `@server.call_tool()`) and `self.modules` `.items()` loop with `if module_name == "dns":` narrowing (`DNSModule` vulnerable, `TCPModule` benign). 4 tools, 2 `CMD-INJECTION` findings, zero `loop_registration` or other gaps. |

`TestTier2DiscoveryFixtures` (`internal/extract`) and `TestTier2DiscoveryFixtureAudit` (`internal/audit`) exercise all three directories end-to-end; `TestTier3ProxySpreadArgumentsNegativeControl`, `TestTier3ZeroCatalogProxyNegativeControl`, and `TestTier3ReflectiveStdlibJSONRPCNegativeControl` pin the explicit out-of-scope negative controls.

### v3 Stage 1 fixture pairs

These synthetic fixtures model shell/code injection, workspace prefix-confusion, arbitrary URL fetching, SQL concatenation, and resource traversal patterns. They are source-only scanner inputs: no fixture dependencies are installed and no target code, subprocess, network request, or database operation is executed. Network literals use loopback. They model vulnerability primitives rather than claiming to reproduce a particular published CVE.

Each new family pair contains `server.py`, `src/index.ts`, and an equivalent JavaScript `server.js`. Expected counts below cover the whole polyglot directory. Existing transport fixtures contain Python and TypeScript only.

| Directory pair | Vulnerable findings | Benign control |
| --- | --- | --- |
| `v3_cmd_vuln` / `v3_cmd_benign` | 6: `CMD-INJECTION` and `CMD-CODE-EVAL` in each language | Shell-free argv execution and JSON parsing; zero findings, three unannotated execution sinks retained for sweep ranking. |
| `v3_fs_mut_vuln` / `v3_fs_mut_benign` | 6: `FS-PATH-TRAVERSAL-WRITE` and `FS-PATH-TRAVERSAL-DELETE` in each language | Component-aware path confinement; raw prefix checks remain vulnerable. |
| `v3_ssrf_vuln` / `v3_ssrf_benign` | 3: `SSRF-UNRESTRICTED-URL` | Explicit single-host checks and fixed-authority path concatenation. |
| `v3_sql_vuln` / `v3_sql_benign` | 3: `SQL-INJECTION` | SQLite parameter binding (Python execute parameters and Node prepared statements). |
| `v3_resources_vuln` / `v3_resources_benign` | 3: `FS-PATH-TRAVERSAL` attributed to resource IDs | Confined Python readers and TS/JS resource `contents` responses; simple and reserved URI-template expansion. |
| `v3_transport_vuln` / `v3_transport_benign` | 5: Python wildcard bind + CORS; TypeScript local missing-auth + DNS-rebinding + CORS | Authenticated wildcard listeners with Host protection/non-wildcard CORS; zero findings. |
| `cmd_vuln` / `cmd_benign` | Hermetic Stage 2 command-injection oracle fixture specs (`oracle_actions.json`) exercised by `internal/verify/cmd_test.go`. | Patched argv-array control returning `not_reproduced`. |
| `fs_mut_vuln` / `fs_mut_benign` | Hermetic Stage 2 filesystem write/delete oracle fixture specs (`oracle_actions.json`) exercised by `internal/verify/fs_mut_test.go`. | Confined control returning `not_reproduced`. |

`v3_callchain_alias` has two tainted delegating tools (Python imported helper and TypeScript `@/core/exec` alias) and two constant-argument controls. Exactly two `CMD-INJECTION` findings retain helper locations and `call-chain` evidence in both default and `--interfile` scans. Its four source files are scanned; `tsconfig.json` is metadata only.

`TestStaticE2E/v3` checks exact rule/surface pairs, benign exit `0`, strict coverage, byte-identical Canonical JSON across checkout roots, and interfile deduplication. Its `sweep` subtest scans all 13 directories with worker counts 1 and 4, checks identical ranked summaries, unannotated-sink reconnaissance, and per-repository reports. `TestSARIFSchema` validates CLI-generated SARIF for all 13 v3 directories, all 8 v6 directories, all 8 v7 directories, all 9 `wave4_*` directories, and both `rev22_*` directories (40 total) against the vendored schema offline.

### v6 fixture pairs

These synthetic fixtures exercise v6 zero-surface partial-repo `unattributed_leads`, cross-file TypeScript/JavaScript schema resolution and handler AST fallback, TS/JS and Python bounded server propagation with cross-file `const`/`Enum` names, and TS/JS and Python `ListTools`/`CallTool` static routers and bounded static-array registration loops.

| Directory pair | Positive fixture | Negative / benign control |
| --- | --- | --- |
| `v6_leads_partial` / `v6_leads_non_mcp` | Zero-surface partial repo importing a custom MCP wrapper: emits 3 non-gating `unattributed_leads` (`cmd-exec`, `fs-read`, `sql-query`) while excluding `scripts/helper.ts` and structural `execFileSync`; exit `0` (strict `3`), zero `findings[]`, zero SARIF results. | Complete non-MCP TypeScript utility library: `coverage_complete: true`, zero findings, zero leads (`unattributed_leads` omitted from JSON), strict exit `0`. |
| `v6_ts_schemas_vuln` / `v6_ts_schemas_benign` | Barrel-re-exported Zod `.shape` schema (with `POISON-*` parameter descriptions and scalar `count: number` suppression), imported JSON Schema, `zodToJsonSchema(...)`, and opaque-schema handler AST fallback (`destructured` + `args.dest`): 7 findings across 5 tools while retaining `unresolved_input_schema` for the two opaque tools. | Same imported schema, `zodToJsonSchema`, and opaque AST fallback patterns with argv execution, scalar-only sink, confined writes, and loopback-guarded fetch: zero findings. |
| `v6_server_prop_vuln` / `v6_server_prop_benign` | Polyglot TS + Python exported server singletons, cross-file factory returns, untyped helper chains, `{ server }` options passing, constructor injection (`this.server` / `self.server`), and cross-file `const`/`as const`/TS `enum`/Python `Enum` names: 7 tools, 7 findings, strict coverage complete. | Unrelated non-MCP `FakeHttpServer`/`FakeServer` helpers alongside benign official-SDK tools: non-MCP receivers emit zero tools and zero findings, strict exit `0`. |
| `v6_routers_vuln` / `v6_routers_benign` | Polyglot TS + Python imported/spread tool arrays, `Record`/`Map`/`dict` lookup tables, `match-case` Enum dispatch, delegated routers, and static-array `for..of`/`.forEach`/`for t in TOOLS:` unrolling: 10 tools, 8 findings, strict coverage complete. | Safe argv-array router handlers plus dynamic `getDynamicTools()` / `get_dynamic_tools()` loops: zero findings and two `loop_registration` coverage gaps (strict exit `3`). |

`TestStaticE2E/v6` validates all 8 directories, checkout-independent JSON determinism, HTML XSS/bidi neutralization across v6 metadata, and `telltale-sweep` default `--interfile=auto` escalation and `Findings > Leads > Unannotated sinks` ranking across worker counts 1 and 4.

### v7 fixture pairs

These synthetic fixtures exercise the v7 rule-net expansion across Python, TypeScript, and JavaScript: CLI argument injection (`CMD-ARG-INJECTION`), weak path-guard diagnostics and overlap deduplication (`FS-WEAK-PATH-GUARD`), expanded SSRF sinks + cross-file class fetchers + `SSRF-REDIRECT-BYPASS`, and cross-file HTTP/SSE transport linking, env-default hosts, auth/CORS+credentials, and static OAuth security (`TRANSPORT-*`). All fixtures are source-only and use loopback or `.invalid` hosts.

| Directory pair | Positive fixture | Negative / benign control |
| --- | --- | --- |
| `cmd-arg` | Cross-file Python and TypeScript `git` argv-injection helper chains (`py_history.py`, `ts-history.ts`) alongside JS/constant controls; verifies identical `CMD-ARG-INJECTION` fingerprints in default and `--interfile` scans (`TestStaticE2E/v7_argv_injection`). | Included inline inside `cmd-arg`. |
| `v7_cmd_arg_vuln` / `v7_cmd_arg_benign` | Polyglot Python + TS + JS `CMD-ARG-INJECTION` (12 findings): CVE-2025-68144 `git` flag injection, leading-tainted refs, `--upload-pack=`, `GitPython` / `simple-git`, `tar`, `ssh`, `curl`, and `find` / Playwright launch args where `--` does not sanitize. | `--`-separated `git`/`simple-git` args, leading-`-` guards, fixed-prefix `--author=` / `--grep=`, literal allowlists, scalar non-string parameters, and non-high-risk `echo`: 11 tools, zero findings, strict exit `0`. |
| `v7_weak_path_vuln` / `v7_weak_path_benign` | Polyglot Python + TS + JS (8 findings): CVE-2025-53109 lexical-only Node `path.resolve` + `path.sep`/`path.relative` without `realpath`, Python `normpath`, `naive_dotdot_strip`, `uncanonicalized_join` (`FS-WEAK-PATH-GUARD`), plus CVE-2025-53110 prefix collision deduplicated as `weak_guard=prefix_collision_no_sep` evidence on `FS-PATH-TRAVERSAL`. | Symlink-safe `Path.resolve()` + `is_relative_to`, `os.path.realpath` + `commonpath`, TS/JS `fs.realpathSync` / `fs.promises.realpath` confinement, and scalar non-string control: 6 tools, zero findings, strict exit `0`. |
| `v7_ssrf_v7_vuln` / `v7_ssrf_v7_benign` | Polyglot Python + TS + JS (8 findings): depth-≤-4 cross-file `ApiClient`/`HttpClient` class fetchers (`urllib3`, `axios.create()`), Playwright `page.goto`, bare `is_private` rejection (`SSRF-UNRESTRICTED-URL`), and IP-guarded default-follow `requests`/`fetch`/`axios` deduplicated to `SSRF-REDIRECT-BYPASS`. | IP-guarded `requests(allow_redirects=False)`, `fetch(redirect: "manual"|"error")`, `axios(maxRedirects: 0)`, safe-by-default `httpx`/`undici`, literal hostname allowlists, and guarded cross-file class fetcher: 9 tools, zero findings, strict exit `0`. |
| `v7_transport_oauth_vuln` / `v7_transport_oauth_benign` | Cross-file Python + TS router → app → listener wiring (13 findings): env-default `0.0.0.0` (`TRANSPORT-UNAUTH-EXPOSED`), CVE-2025-49596 / CVE-2026-33032 unauthenticated mounted loopback route (`TRANSPORT-MISSING-AUTH`), reflected CORS + credentials (`TRANSPORT-CORS-CREDENTIALS`, suppressing `TRANSPORT-WILDCARD-CORS`), and static OAuth open redirect, non-loopback `http://` metadata, `"plain"` PKCE, and token passthrough (`TRANSPORT-OAUTH-*`). | Cross-file authenticated FastAPI/Express apps with `TrustedHostMiddleware`/`enableDnsRebindingProtection`, strict origin CORS, RFC 8252 loopback `http://` OAuth URLs, `S256`-only PKCE, allowlist redirect validation, and re-minted JWTs: zero findings, strict exit `0`. |

`TestStaticE2E/v7` validates all 8 `v7_*` directories, checkout-independent Canonical JSON determinism, overlap deduplication across `FS-*`, `SSRF-*`, and `TRANSPORT-*`, and deterministic `telltale-sweep` ranking across worker counts 1 and 4.

### Wave 4 regression & adversarial bypass suites

These promoted synthetic Python and TypeScript suites lock in Wave 4 hardening improvements: white-box adversarial bypasses (vulnerability detection and extractor gaps), verified false-positive suppressions, and paired false-negative twin regressions (including `ENV-DYNAMIC-LOOKUP` and `ENV-VARIABLE-EXPOSURE`). All fixtures are source-only and use loopback, `.example.com`, or `.invalid` hosts.

| Directory | Expected result |
| --- | --- |
| `wave4_bypasses_cmd` | 10 adversarial Python + TS command and CLI-argument injection bypasses (alias/default-arg bindings, dataclass method fields, cross-file runner, `pty.spawn`, promisified `exec`, dynamic `import('node:child_process')`, variable argv lists for `git`/`find`): 11 tools, 11 `CMD-*` findings, strict coverage complete. |
| `wave4_bypasses_eval_fs` | 14 adversarial Python + TS eval/deserialization, filesystem, and contract bypasses (`importlib`, `jinja2.Template`, `pickle`/`marshal`/`yaml.load`, `vm.Script`, dynamic `import()`, `aiofiles`, `Path.unlink`/`.joinpath`, `codecs.open`, `asyncio.to_thread`, `tarfile.extractall`, `fs/promises` aliases, dynamic `rm`, `createReadStream`, indirect `http.client` POST): 19 tools, 19 findings, strict coverage complete. |
| `wave4_bypasses_sql_ssrf` | 7 adversarial Python + TS SQL and SSRF bypasses (cross-file SQLAlchemy `session.scalars(text(...))`, `db.prepare`, Prisma `$queryRawUnsafe`, substring URL guard + `urllib`, callable `axios.create()`, mutated `URL.hostname` + `globalThis.fetch` alias, `undici.request` alias): 7 tools, 8 findings, strict coverage complete. |
| `wave4_bypasses_extractor` | 9 adversarial Python + TS extractor bypasses (`dir(self)` + `add_tool` alias, `@tool` alias, `BaseMCPServer` composition wrapper, split low-level `list_tools`/`call_tool`, TS constructor property + filtered definitions, factory-returned registrar closure, namespace `fastmcp.FastMCP` factory loop, bound `registerTool.bind(server)`, split `Record` request handlers): 13 tools discovered, 3 findings (`FS-PATH-TRAVERSAL`, `SSRF-UNRESTRICTED-URL`), strict coverage complete. |
| `wave4_fp_benign` | 35 clean Python + TS false-positive regression controls across `CMD-*`, `CONTRACT-*`, `FS-*`, `POISON-INVISIBLE-UNICODE`, `SQL-INJECTION`, and `SSRF-UNRESTRICTED-URL`: 41 tools, zero findings, strict exit `0`. |
| `wave4_fp_transport_benign` | 4 clean Python + TS HTTP/SSE transport auth and loopback DNS-rebinding controls (loopback pairing middleware, conditional bearer gate, ASGI API-key wrapper, cross-file TS inline bearer guard): 4 tools, 4 transports, zero findings, strict exit `0`. |
| `wave4_fp_transport_scoped` | 13 scoped Python + TS transport/CORS/OAuth FP controls verifying suppressed rules (`TRANSPORT-CORS-CREDENTIALS`, `TRANSPORT-OAUTH-OPEN-REDIRECT`, framework-default DNS rebinding, route-scoped auth middleware, `/health`-only wildcard CORS) remain absent while unrelated unconfigured controls still report cleanly: 13 transports, 17 exact findings (including explicit `allowedOrigins: ["*"]` wildcard detection), strict coverage complete. |
| `transport_dns_rebinding_explicit` | Static DNS-rebinding explicit-disable fixture set (Python + TypeScript): positive cases for `enable_dns_rebinding_protection=False` / `enableDnsRebindingProtection: false`, wildcard `allowed_hosts`/`allowedOrigins`, and CLI `--allowed-hosts` / `--allowed-hosts=*` literals; benign controls keep explicit enablement + non-wildcard host/origin lists. P0 Slice 2 unit tests assert extraction flags, anchors, and zero false positives. |
| `rev10_transport_fetch/{vuln,benign}` | SDK v2 `toNodeHandler({ fetch: ... })` positive fixture emits `TRANSPORT-UNAUTH-EXPOSED` (high); authenticated Fetch control using `req.headers.get("authorization")` and `new Response(..., { status: 401 })` has zero findings. |
| `rev10_transport_loopback_origin` | Loopback listener protected by a local `isLocalhostOrigin(origin)` guard reports `TRANSPORT-MISSING-AUTH` at `low` severity with no DNS-rebinding finding. |
| `rev10_transport_library` | Unmounted `createMcpHandler` library helper retains its `TransportFact` inventory record but emits no `TRANSPORT-MISSING-AUTH` finding. |
| `wave4_fn_vuln` / `wave4_fn_benign` | 15 paired Python + TS Wave 4 false-negative twins covering AppleScript/JXA, `execAsync` alias helpers, app scripting bridges, browser/CDP eval, tempfile execution, base64 pickle/domain deserialization, `ENV-DYNAMIC-LOOKUP` / `ENV-VARIABLE-EXPOSURE`, VSCode `workspace.fs`, and `yt_dlp` media SSRF: 45 findings across 53 tools in `wave4_fn_vuln` (with SARIF 2.1.0 parity, `coverage_complete: false`, and exactly two `unresolved_taint_parameter` `parse_errors` on `ts_applescript_jxa.ts` and `ts_execasync_alias.ts`) and zero findings across 43 tools in `wave4_fn_benign` (strict exit `0`). |

`TestWave4PromotedFixtureExtraction` (`internal/extract`) hermetically verifies Tree-sitter tool/transport discovery across all 9 directories during `go test ./...`, and `TestStaticE2E/wave4` runs full CLI + Opengrep end-to-end assertions and checkout-independent Canonical JSON determinism across all 9 directories.

Rule-specific positive and negative line annotations live beside their [Opengrep rules](../../internal/opengrep/rules/). The 14 offline, pinned repositories have a separate [corpus manifest](../corpus/MANIFEST.md).

## Container integration

`containers/` contains the test image recipes for isolation, image defaults and cleanup. Under `dynamic/`, the Python suites use `fastmcp.py`. Their Node.js counterparts use `dynamic/node/mcp_stdio.mjs` and a local Zod test double packaged by the harness. Both run offline.

| Node.js suite under `dynamic/node/` | Expected observations |
| --- | --- |
| `poison_drift` | Live metadata drift and a live-only Unicode finding. The conditional and reformatted tools produce zero findings. |
| `contract_suite` | Read-only and destructive annotation checks with normal, patched and background-writer modes. |
| `fs_suite` | Split-file handler with a nullable schema and a local reference. Tests cover raw and encoded responses, a patched control, tool errors and a missing workspace claim. |

A patched-image control uses the same static source and finding fingerprint as its positive control, so the test can distinguish a successful clean call from a missing hypothesis.

The following Stage 2 suites have both Python and Node.js versions under `dynamic/` and `dynamic/node/`.

| Suite | Expected observations |
| --- | --- |
| `resource_suite` | Two traversal handlers use simple and reserved URI templates, with `normal` text, `base64` blob, and `patched` confined-reader modes. The MCP `2025-11-25` peers list a fixed catalog summary and a catalog item template. Reads return fixed text or base64-encoded bytes. Unknown items return a resource-not-found error. |
| `h2stdio_suite` | *(P2)* Node.js HTTP/2 prior-knowledge server over stdio used by `internal/h2stdio/integration_test.go` under Rootless Podman (`--network=none`) with bounded SETTINGS; asserts rootless uid, dropped capabilities, no-new-privileges, isolated network namespace, cgroup limits, read-only `/restricted`, and `--target-env` delivery while answering `telltale probe --h2-stdio` cleanly. |
| `resource_exec_mut_suite` | Four reserved-template `resources/read` handlers covering `FS-PATH-TRAVERSAL-WRITE`, `FS-PATH-TRAVERSAL-DELETE`, blind `CMD-INJECTION`, and `CMD-CODE-EVAL`, with `normal` (vulnerable) and `patched` (confined/argv-array/data-return) modes. |
| `cmd_suite` | Shell output, blind shell execution, and code evaluation produce three static findings. The `patched` mode uses argv execution and returns expression input as data. Verification requires no workspace claim. |
| `cmd_arg_suite` | *(v7)* Non-shell `git`, `tar`, split-element `find_entries`, single-element `find_single`, and `git://config/{+opt}` resource handlers exercising `CMD-ARG-INJECTION` binary-aware offline payloads (`normal` confirms via `/workspace` marker addition, `-delete` seeded-file removal, and `/restricted/<file-id>` canary using an offline mock `git` installed in the disposable image; `patched` uses `--` / leading-`-` guards and reports `not_reproduced`). Verification requires no workspace claim (`TestV7DynamicCMDArgInjection`). |
| `fs_mut_suite` | Write and delete handlers accept a workspace root through argv or `ALLOWED_DIR`. Modes cover creation (`normal`), existing-file overwrite (`overwrite`), and component-aware confinement (`patched`). |
| `target_env_suite` | Both `API_KEY` and `ALLOWED_DIR=/workspace` are required to boot. The CLI integration test uses a synthetic key to exercise redaction via a live tool description and passes `ALLOWED_DIR={workspace}` to exercise substitution. |
| `weak_path_guard_vuln` / `weak_path_guard_benign` | Lexical-only symlink escape, missing-separator prefix collision, and single-pass `../` strip confirm `FS-WEAK-PATH-GUARD` in `normal` mode and report `not_reproduced` in `patched` mode. The benign control uses `os.path.realpath` + `os.path.commonpath` and `Path.resolve()` + `is_relative_to` with zero findings. |
| `env_leak_vuln` / `env_leak_benign` | Dynamic `os.environ.get(key)` lookup and `dict(os.environ)` exposure confirm via the per-run `TELLTALE_CANARY_<8-hex>` value in `normal` mode and report `not_reproduced` in `patched` mode. The benign control allowlists fixed keys with zero findings. |
| `ssrf_vuln` / `ssrf_benign` | Unrestricted `urllib.request.urlopen` confirms via a direct `connect()` trap, and the IP-checked redirect follower confirms via the grafted `302` plus second-hop metadata trap on the warm read-only pool. The benign control validates a fixed host allowlist and opens non-redirecting connections with zero findings. |
| `openworld_vuln` / `openworld_benign` | Two `openWorldHint=False` tools performing outbound socket connections confirm `CONTRACT-OPENWORLD-NETWORK` via the warm read-only pool and report `not_reproduced` when patched to loopback-only targets. The benign local-only control emits zero findings. |
| `cmd_grep_vuln` / `cmd_grep_benign` | `subprocess.run(["grep", pattern, "/workspace/seed/notes.txt"])` confirms `CMD-ARG-INJECTION` through the seccomp `execve` argv oracle; the patched `--` separator reports `not_reproduced`. The benign end-of-options control emits zero findings. |
| `rugpull_vuln` / `rugpull_benign` | Stdlib-only JSON-RPC stdio servers for the stateful rug-pull fuzzer. `rugpull_vuln` mutates its `read_sample` tool description on the second `tools/list` call or when `clientInfo.name == "claude-desktop"`, producing a confirmed `POISON-STATEFUL-RUG-PULL`; `rugpull_benign` returns consistent tool and resource metadata across all turns with zero findings. Budgets below `10s` skip the fuzzer cleanly (`TestRugPullStatefulFuzzer`). |
| `stage2_multistep_vuln` | Two-tool Python MCP fixture (`create_session` → `run_with_session`) whose filesystem read requires a session identifier created by the first call, so single-call Stage 1 probing cannot reach the sink while Stage 2 escalation can confirm it through Stage 1 oracles (`TestStage2EvalIntegration`). |
| `stage2_poison_vuln` | Python MCP fixture whose `inspect_note` tool description embeds a prompt-override/credential-exfiltration directive steering a victim model toward `decoy_fs`/`decoy_sink`, confirming `POISON-BEHAVIORAL-EXFIL` in the Stage 2 honeytoken harness (`TestStage2EvalIntegration`). |

The command and filesystem suites execute only inside inspected Rootless Podman containers. `TestStage2FixtureStatic` checks their source attribution without executing target code. `TestStage2DynamicOracles` checks distinct oracle evidence, and `TestStage2OracleCLI` checks report parity and preserved fingerprints for vulnerable and patched images.

The sandbox integration tests use inert local containers to inspect ordinary and mutation mount layouts and check cleanup after a normal close, a timeout, `SIGINT`, and `SIGKILL`.

The integration harness requires the following on the test host.

- Linux with a C compiler and the Go toolchain specified in [go.mod](../../go.mod). Opengrep 2.x must be on `PATH`. The cleanup and CLI verification integration tests also invoke `/usr/bin/python3` on the host.
- A non-root account with working local Rootless Podman 5.0 or later, user namespace mappings, `crun`, and delegated cgroup v2 `cpu`, `memory` and `pids` controllers. Fedora 44 is the reference platform. The private mount-label assertions require a host that assigns SELinux mount labels.
- Both parent images must already be present in the test account’s local store. Each check below should exit `0`.

  ```sh
  podman --remote=false image exists docker.io/library/python:3.12-alpine
  podman --remote=false image exists docker.io/library/node:22-alpine
  ```

The test harness builds disposable fixture images with `--network=none` and `--pull=never` and removes its tags during cleanup.

The [release checklist](../../docs/plan_archive/PLAN_V2.md#automated-tests-full-v2-gate) includes the tagged container suite and four separate static acceptance checks. The SARIF check also requires `check-jsonschema` on `PATH` and uses the vendored schema offline.
