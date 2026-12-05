# Python, TypeScript and JavaScript stdio fixtures

## Static audit

Run these fixtures from the repository root with `bash scripts/check-acceptance.sh ./cmd/telltale TestStaticE2E`. The test builds the CLI, scans private snapshots with Opengrep 2.x, and checks the JSON and exit status. It reads all static fixtures as source files.

| Directory | Expected result |
| --- | --- |
| `poison_vuln` / `poison_benign` | Four metadata findings on the positive fixture and zero on the benign control. |
| `contract_vuln` / `contract_benign` | Three explicit annotation mismatches on the positive fixture and zero on the benign control. |
| `fs_vuln` / `fs_benign` | One static filesystem finding and zero on the confined reader. Each directory also has a synthetic JSON response for hermetic verifier tests. |
| `registration_forms` | Direct and decorator registrations, low-level annotation titles, opaque input schemas and a synthetic credential in a declared type. |
| `coverage` | A loop registration, unresolved description, duplicate tool name and cross-file helpers. The registration gap gives strict exit `3`. |
| `ts_poison_vuln` / `ts_poison_benign` | Four metadata findings, including proven invisible Unicode, and zero on the benign control. |
| `ts_contract_vuln` / `ts_contract_benign` | Three suspected annotation mismatches and zero on the benign control. |
| `ts_fs_vuln` / `ts_fs_benign` | One suspected filesystem finding at the imported handler in `src/tools/read.ts`. The tool ID points to `src/index.ts`. The confined reader produces zero findings. |
| `ts_coverage` | Four source files and two tools by default. A barrel import resolves, an interpolated description stays unresolved, and a helper call is recorded. With `--include-build`, the compiled JS tool brings the file count to five. Both scans pass `--strict`. |
| `js_compiled_only` | A strict default scan includes `dist/server.js` and discovers one tool. |
| `opengrep` | The real-engine acceptance test checks sink spans and coverage despite target-authored ignore settings. |
| `rules` | Handler source shared by the hermetic rule-engine tests. |
| `v3_transport_vuln` / `v3_transport_benign` | Static HTTP/SSE transport fixtures (`server.py` and `src/index.ts`): positive fixture emits `TRANSPORT-UNAUTH-EXPOSED`, `TRANSPORT-DNS-REBINDING`, and `TRANSPORT-WILDCARD-CORS`; benign fixture passes with auth, Host/Origin protection, and non-wildcard CORS. |

Rule-specific positive and negative line annotations live beside their [Opengrep rules](../../internal/opengrep/rules/). The ten offline, pinned repositories have a separate [corpus manifest](../corpus/MANIFEST.md).

## Container integration

`containers/` contains the test image recipes for isolation, image defaults and cleanup. Under `dynamic/`, the Python suites use `fastmcp.py`. Their Node.js counterparts use `dynamic/node/mcp_stdio.mjs` and a local Zod test double packaged by the harness. Both run offline.

| Node.js suite under `dynamic/node/` | Expected observations |
| --- | --- |
| `poison_drift` | Live metadata drift and a live-only Unicode finding. The conditional and reformatted tools produce zero findings. |
| `contract_suite` | Read-only and destructive annotation checks with normal, patched and background-writer modes. |
| `fs_suite` | Split-file handler with a nullable schema and a local reference. Tests cover raw and encoded responses, a patched control, tool errors and a missing workspace claim. |

A patched-image control uses the same static source and finding fingerprint as its positive control, so the test can distinguish a successful clean call from a missing hypothesis.

The integration harness requires the following on the test host.

- Linux with a C compiler and the Go toolchain specified in [go.mod](../../go.mod). Opengrep 2.x must be on `PATH`. The cleanup and CLI verification integration tests also invoke `/usr/bin/python3` on the host.
- A non-root account with working local Rootless Podman 5.0 or later, user namespace mappings, `crun`, and delegated cgroup v2 `cpu`, `memory` and `pids` controllers. Fedora 44 is the reference platform. The private mount-label assertions require a host that assigns SELinux mount labels.
- Both parent images must already be present in the test account’s local store. Each check below should exit `0`.

  ```sh
  podman --remote=false image exists docker.io/library/python:3.12-alpine
  podman --remote=false image exists docker.io/library/node:22-alpine
  ```

The test harness builds disposable fixture images with `--network=none` and `--pull=never` and removes its tags during cleanup.

The [release checklist](../../docs/PLAN_V2.md#automated-tests-full-v2-gate) includes the tagged container suite and four separate static acceptance checks. The SARIF check also requires `check-jsonschema` on `PATH` and uses the vendored schema offline.
