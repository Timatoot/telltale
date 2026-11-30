# Python stdio fixtures

## Static audit

Run these fixtures from the repository root with `bash scripts/check-acceptance.sh ./cmd/telltale TestStaticE2E`. The test builds the CLI, scans private snapshots with Opengrep 2.x, and checks the JSON and exit status. It reads the Python fixtures as source files.

| Directory | Expected result |
| --- | --- |
| `poison_vuln` / `poison_benign` | Four metadata findings on the positive fixture and zero on the benign control. |
| `contract_vuln` / `contract_benign` | Three explicit annotation mismatches on the positive fixture and zero on the benign control. |
| `fs_vuln` / `fs_benign` | One static filesystem finding and zero on the confined reader. Each directory also has a synthetic JSON response for hermetic verifier tests. |
| `registration_forms` | Direct and decorator registrations, low-level annotation titles, opaque input schemas and a synthetic credential in a declared type. |
| `coverage` | A loop registration, unresolved description, duplicate tool name and cross-file helpers. The registration gap gives strict exit `3`. |
| `opengrep` | The real-engine acceptance test checks sink spans and coverage despite target-authored ignore settings. |
| `rules` | Handler source shared by the hermetic rule-engine tests. |

Rule-specific positive and negative line annotations live beside their [Opengrep rules](../../internal/opengrep/rules/). The five offline, pinned repositories have a separate [corpus manifest](../corpus/MANIFEST.md).

## Container integration

`containers/` contains the test image recipes for isolation, image defaults and cleanup. Under `dynamic/`, the inventory, contract and filesystem suites share a standard-library stdio peer, `fastmcp.py`. A patched-image control uses the same static source and finding fingerprint as its positive control, so the test can distinguish a successful clean call from a missing hypothesis.

The integration harness requires the following on the test host.

- Linux with a C compiler and the Go toolchain specified in [go.mod](../../go.mod). Opengrep 2.x must be on `PATH`. The cleanup and CLI verification integration tests also invoke `/usr/bin/python3` on the host.
- A non-root account with working local Rootless Podman 5.0 or later, user namespace mappings, `crun`, and delegated cgroup v2 `cpu`, `memory` and `pids` controllers. Fedora 44 is the reference platform. The private mount-label assertions require a host that assigns SELinux mount labels.
- The exact parent image `docker.io/library/python:3.12-alpine` already present in that account’s local image store. Check it with `podman --remote=false image exists docker.io/library/python:3.12-alpine` (exit `0` means present). The test harness builds disposable fixture images with `--network=none` and `--pull=never` and removes its tags during cleanup.

The [release checklist](../../docs/PLAN.md#automated-tests-full-v1-gate) includes the tagged container suite and four separate static acceptance checks. The SARIF check also requires `check-jsonschema` on `PATH` and uses the vendored schema offline.
