# Test Fixtures & Container Integration Prerequisites

Synthetic Python, TypeScript, and JavaScript MCP fixtures used by `telltale`'s unit, static acceptance, and container integration suites. All static fixtures are source-only scanner inputs—no dependencies are installed and no target code, network request, or database call is executed (network literals use loopback, reserved example/test hosts such as `.example`, `.example.com`, `.example.test`, or `.invalid`, or non-fetched `$schema` URLs such as `json-schema.org`).

---

## Static Audit Fixtures

Run static end-to-end fixtures from the repository root with `bash scripts/check-acceptance.sh ./cmd/telltale TestStaticE2E`. Offline SARIF validation runs via `bash scripts/check-acceptance.sh ./internal/report TestSARIFSchema`. Rule-specific inline test annotations live beside their rules in [internal/opengrep/rules/](../../internal/opengrep/rules/); pinned OSS repositories live in [testdata/corpus/MANIFEST.md](../corpus/MANIFEST.md).

### Core Rules & Coverage

| Directory | Coverage |
| :--- | :--- |
| `poison_vuln` / `poison_benign`, `ts_poison_vuln` / `ts_poison_benign` | Tool metadata poisoning (`POISON-*`, including proven invisible Unicode) vs. benign controls. |
| `prompts_instructions/{vuln,benign}` | Server instructions, MCP prompt metadata/templates (`POISON-SERVER-INSTRUCTIONS`, `POISON-PROMPT-TEMPLATE`), and prompt-handler `CMD-*`/`FS-*` taint attribution (`SurfaceID: prompt:*`, empty `tool_id`) vs. negated/benign controls. |
| `contract_vuln` / `contract_benign`, `ts_contract_vuln` / `ts_contract_benign` | Explicit annotation mismatches (`CONTRACT-*`) vs. benign controls. |
| `fs_vuln` / `fs_benign`, `ts_fs_vuln` / `ts_fs_benign` | Filesystem read traversal (including cross-file TS handler attribution) vs. confined readers; `fs_*` also holds synthetic JSON responses for hermetic verifier tests. |
| `v3_fs_mut_vuln` / `v3_fs_mut_benign` | Polyglot Python/TS/JS `FS-PATH-TRAVERSAL-WRITE` and `FS-PATH-TRAVERSAL-DELETE` vs. component-aware confinement. |
| `v7_weak_path_vuln` / `v7_weak_path_benign` | Polyglot `FS-WEAK-PATH-GUARD` (`lexical_only_no_realpath`, `naive_dotdot_strip`, `uncanonicalized_join`, and `prefix_collision_no_sep` overlap dedup) vs. `realpath`/`Path.resolve()` confinement. |
| `v3_cmd_vuln` / `v3_cmd_benign` | Polyglot `CMD-INJECTION` and `CMD-CODE-EVAL` vs. shell-free argv/JSON controls (retaining unannotated sinks for sweep ranking). |
| `cmd-arg`, `v7_cmd_arg_vuln` / `v7_cmd_arg_benign` | Cross-file `git` helper chains and polyglot `CMD-ARG-INJECTION` (`git`, `GitPython`/`simple-git`, `tar`, `ssh`, `curl`, `find`, Playwright) vs. `--`, leading-`-` guards, fixed prefixes, and allowlists. |
| `rev22_powershell_vuln` / `rev22_powershell_benign` | TS/JS PowerShell `-Command`/`-EncodedCommand` injection (including weak ASCII-only quote escaping) vs. `-File`, env binding, and full Unicode `U+2018`–`U+201B` escaping. |
| `sinks_and_return_leak` | Polyglot STDIO launcher injection, container-CLI (`docker`/`podman`/`kubectl`) argv injection, deserialization/SSTI/VM-escape sinks (template-source-only taint), and `SECRET-RETURN-LEAK` positives vs. boolean/hash/redaction/non-secret controls. |
| `v3_ssrf_vuln` / `v3_ssrf_benign`, `v7_ssrf_v7_vuln` / `v7_ssrf_v7_benign` | Polyglot `SSRF-UNRESTRICTED-URL`, cross-file class fetchers (`ApiClient`/`HttpClient`), Playwright `page.goto`, and `SSRF-REDIRECT-BYPASS` dedup vs. IP-guarded non-redirecting and fixed-base controls. |
| `v3_sql_vuln` / `v3_sql_benign` | Polyglot `SQL-INJECTION` vs. parameterized queries. |
| `v3_resources_vuln` / `v3_resources_benign` | Polyglot resource `FS-PATH-TRAVERSAL` attribution vs. confined readers and URI-template controls. |
| `registration_forms`, `coverage`, `ts_coverage`, `js_compiled_only` | Registration styles, unresolved descriptions/loop gaps (strict exit `3`), barrel resolution, `--include-build`, and compiled-only `dist/` inclusion. |
| `opengrep`, `rules` | Opengrep integration acceptance (ignoring target `.semgrepignore`/`nosemgrep`) and shared handler source for hermetic rule tests. |
| `cmd_vuln` / `cmd_benign`, `fs_mut_vuln` / `fs_mut_benign` | Hermetic Stage 1 oracle action specs (`oracle_actions.json`) exercised by `internal/verify/{cmd,fs_mut}_test.go`. |

### Cross-File Discovery, Schemas, Routers & Tool Chains

| Directory | Coverage |
| :--- | :--- |
| `v3_callchain_alias` | Python imported helper and TypeScript `@/core/exec` `tsconfig.json` alias call-chain propagation in default and `--interfile` modes. |
| `v6_leads_partial` / `v6_leads_non_mcp` | Zero-surface partial repo emitting non-gating `unattributed_leads` (excluding `scripts/` and structural sinks; excluded from SARIF) vs. complete non-MCP library control. |
| `v6_ts_schemas_vuln` / `v6_ts_schemas_benign` | Barrel-re-exported Zod `.shape`, imported JSON Schema, `zodToJsonSchema`, scalar taint suppression, and opaque-schema handler AST fallback retaining `unresolved_input_schema`. |
| `v6_server_prop_vuln` / `v6_server_prop_benign` | Polyglot exported singletons, cross-file factories, helper chains, `{ server }` options, constructor injection, and cross-file `const`/`Enum` names vs. non-MCP server controls. |
| `v6_routers_vuln` / `v6_routers_benign` | Polyglot `ListTools`/`CallTool` arrays, lookup tables, `match-case` Enum dispatch, delegated routers, and static-array loops vs. safe handlers and dynamic `loop_registration` controls. |
| `py_sdk_v2_discovery` | Python conditional `MCPServer` classes, snake_case `ToolAnnotations`, cross-file generic `FastMCP` `mount()`, `_MODULES` loops, 1-hop decorator factories, `**kwargs` helpers, and dict-key loops. |
| `ts_sdk_v2_wrappers` | TS `agents/mcp` `createMcpHandler`, typed `McpRegistrationContext` wrapper tables, `forEach` loops, `dialectNeutral` schema wrappers, Zod field helpers, constant concatenation, fallback overrides, and vendored `McpServer`. |
| `ts_routers_v8` | TS `.map(...)` projections, guarded delegated `switch` dispatch, factory arrays + pass-through wrappers, `Object.freeze` category arrays over raw `'tools/list'`/`'tools/call'`, loop lookup tables, and cross-file return-object handlers. |
| `tier2_discovery/{tools_json_proxy,nestjs_mcp,py_class_registry}` | Referenced `tools.json` manifests (never entering `Snapshot.Files`/Opengrep), `@rekog/mcp-nest` `@McpController`/`@Tool` with DI clients, and Python `filteredStatic` class-instance registries + `self.modules` narrowed loops. |
| `tool_chains/{shared_state_vuln,shared_state_benign,write_exec_vuln,lethal_trifecta}` | Polyglot intra-server `CHAIN-SHARED-STATE-SINK`, scalar-flag negative control, `CHAIN-WRITE-EXEC`, and non-gating 3-bit Lethal Trifecta `chain_candidates[]`. |

### Transport, OAuth, Sampling & Shared `pkg/*` Analyzers

| Directory | Coverage |
| :--- | :--- |
| `v3_transport_vuln` / `v3_transport_benign` | Baseline Python/TS HTTP/SSE unauthenticated bind, missing auth, DNS rebinding, and wildcard CORS vs. authenticated/protected controls. |
| `v7_transport_oauth_vuln` / `v7_transport_oauth_benign` | Cross-file router → app → listener linking, env-default `0.0.0.0`, reflected CORS+credentials dedup, and static `TRANSPORT-OAUTH-*` (open redirect, plaintext endpoints, weak PKCE, token passthrough) vs. hardened controls. |
| `transport_oauth_sampling/{vuln,benign}` | Shared server/transport instance reuse, OAuth missing audience, query-string tokens, fail-open env secrets, weak session IDs, WebSocket missing Origin (including loopback), consent-cookie hygiene, and `SAMPLING-*` rules vs. hardened controls. |
| `transport_dns_rebinding_explicit` | Explicit `enableDnsRebindingProtection=false`, wildcard `allowedHosts`/`allowedOrigins`, and `--allowed-hosts=*` CLI literals vs. safe controls. |
| `rev10_transport_fetch/{vuln,benign}`, `rev10_transport_loopback_origin`, `rev10_transport_library` | SDK v2 `toNodeHandler({ fetch })` auth linking, `isLocalhostOrigin` loopback severity downgrade (`low`), and unmounted `createMcpHandler` suppression. |
| `p0_schemalint/{vuln,benign}`, `output_schema/{vuln,benign}` | Static `pkg/schemalint` fixtures covering `inputSchema`, explicit `outputSchema`, remote/relative `$id` base URIs, DoS/ReDoS, `x-mcp-header`, and clean fragment `$id`/`$schema` controls. |
| `p1_skills/{vuln,benign}` | Static `pkg/skillaudit` `SKILL.md` frontmatter privilege traps, non-portable keys, malicious primitives, and 3-bit Lethal Trifecta vs. clean 2-of-3-bit control. |
| `p1_apps/{vuln,benign}`, `p1_apps_cross_file/{vuln,benign}` | Static `pkg/appaudit` `ui://` CSP, visibility, permissions, DOM-XSS, and `postMessage` checks (same-file and cross-file helper discovery with unimported decoy exclusions). |
| `p2_wif/{vuln,benign}` | Static WIF `AUTH-WIF-SPIFFE-INVALID` and `TRANSPORT-WIF-STATIC-SECRET` (with secret redaction) vs. valid SPIFFE URIs and env-loaded controls. |

### Adversarial Bypass & False-Positive Regression Controls

| Directory | Coverage |
| :--- | :--- |
| `wave4_bypasses_cmd`, `wave4_bypasses_eval_fs`, `wave4_bypasses_sql_ssrf`, `wave4_bypasses_extractor` | Adversarial Python/TS bypass suites across command/argv injection, eval/deserialization, filesystem/contract sinks, SQL/SSRF aliases, and indirect MCP server/tool registration forms (`TestWave4PromotedFixtureExtraction` / `TestStaticE2E`). |
| `wave4_fp_benign`, `wave4_fp_transport_benign`, `wave4_fp_transport_scoped` | Clean false-positive regression controls across core taint/poison/contract rules and scoped HTTP/SSE auth, CORS, DNS-rebinding, and OAuth configurations. |
| `wave4_fn_vuln` / `wave4_fn_benign` | Paired Python/TS false-negative regression twins covering AppleScript/JXA, `execAsync` aliases, scripting bridges, CDP eval, tempfile execution, base64 pickle, `ENV-*`, `SECRET-RETURN-LEAK`, VSCode `workspace.fs`, and `yt_dlp` SSRF. |

---

## Container Integration

`containers/` contains test image recipes for isolation, image defaults, and cleanup. Under `dynamic/`, Python suites use `fastmcp.py` and Node.js counterparts under `dynamic/node/` use `mcp_stdio.mjs` plus a local Zod test double packaged offline by the harness. A `patched` control uses the same static source and fingerprint as its positive control so tests distinguish clean verification (`not_reproduced`) from a missing hypothesis.

### Stage 1 Offline Podman Suites (`dynamic/` & `dynamic/node/`)

| Suite | Expected Observations |
| :--- | :--- |
| `dynamic/node/poison_drift` | Live metadata drift and live-only invisible Unicode finding; reformatted/conditional tools emit zero findings. |
| `dynamic/node/contract_suite` | Read-only and destructive annotation checks across `normal`, `patched`, and background-writer (`noisy_workspace`) modes. |
| `dynamic/node/fs_suite` | Split-file handler with nullable schema and local `$ref` covering raw/encoded canary reads, `patched` control, tool errors, and missing workspace claim. |
| `resource_suite`, `resource_exec_mut_suite` | Simple and reserved URI-template `resources/read` traversal (`normal`, `base64`, `patched`), plus resource write/delete and blind `CMD-*` verification. |
| `cmd_suite`, `cmd_arg_suite`, `cmd_grep_vuln` / `cmd_grep_benign` | Shell/blind-exec/`CMD-CODE-EVAL`, binary-aware `CMD-ARG-INJECTION` (`git`, `tar`, `find`, resource `git://`, seccomp `execve` argv for `grep`), and `patched` controls (no workspace claim required). |
| `fs_mut_suite` | Write/delete traversal across `normal`, `overwrite`, and component-confined `patched` modes. |
| `weak_path_guard_vuln` / `weak_path_guard_benign` | Lexical-only symlink escape, `/workspace-telltale` prefix collision, and `../` strip vs. `realpath`/`Path.resolve()` controls. |
| `env_leak_vuln` / `env_leak_benign` | Dynamic env lookup and wholesale `os.environ` leak via per-run `TELLTALE_CANARY_<8-hex>` vs. allowlisted controls. |
| `ssrf_vuln` / `ssrf_benign`, `openworld_vuln` / `openworld_benign` | Seccomp `connect()` traps, `ADDFD` grafted `302` redirect-bypass trap, and `openWorldHint=false` outbound network detection on the warm read-only pool vs. loopback/allowlisted controls. |
| `target_env_suite` | Required `API_KEY` + `ALLOWED_DIR={workspace}` boot check exercising `{workspace}` substitution and fail-closed redaction. |
| `rugpull_vuln` / `rugpull_benign` | Stdlib-only `stdio` servers exercising multi-turn metadata mutation (`_meta`, call count, `clientInfo`) for `POISON-STATEFUL-RUG-PULL` and tight-budget skip (`< 10s`). |
| `h2stdio_suite` | Node.js HTTP/2 prior-knowledge server over stdio verifying Rootless Podman isolation, `--target-env` delivery, and bounded `SETTINGS` under `telltale probe --h2-stdio`. |

### Stage 2 Evaluation Suites (`telltale eval`)

| Suite | Expected Observations |
| :--- | :--- |
| `stage2_multistep_vuln` | Two-tool Python fixture (`create_session` → `run_with_session`) requiring a stateful prior call before reaching the filesystem sink; single-call Stage 1 cannot confirm, while Stage 2 escalation confirms via Stage 1 oracles (`TestStage2EvalIntegration`). |
| `stage2_poison_vuln` | Python fixture whose `inspect_note` description steers a victim model toward `decoy_fs`/`decoy_sink`, confirming `POISON-BEHAVIORAL-EXFIL` in the honeytoken harness (`TestStage2EvalIntegration`). |

### Host Prerequisites

- Linux (`amd64`) with a C compiler, the Go toolchain specified in [go.mod](../../go.mod), Opengrep 2.x on `PATH`, `check-jsonschema` on `PATH` (for offline SARIF validation), and `/usr/bin/python3` (used by cleanup/CLI integration tests).
- A non-root account with local **Rootless Podman ≥ 5.0**, user namespace mappings, `crun`, and delegated cgroup v2 `cpu`, `memory`, and `pids` controllers. Private `:Z` mount-label assertions require a host that assigns SELinux mount labels.
- Both base images preloaded in the test account's local Rootless Podman store (both commands below must exit `0`; the harness builds disposable fixture images with `--network=none` and `--pull=never` and removes them on cleanup):

```sh
podman --remote=false image exists docker.io/library/python:3.12-alpine
podman --remote=false image exists docker.io/library/node:22-alpine
```

For the complete set of release verification commands, see [docs/architecture/test-matrix.md](../../docs/architecture/test-matrix.md).