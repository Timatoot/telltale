---
trigger: glob
globs: "*fuzz*, *scan*, *probe*, *parser*, *harness*, tests/**"
description: Safe local testing, deterministic fixtures, and schema invariants for security tool verification.
---
# Security Tool Testing & Fixture Rules

- **Local-only targets:** All integration tests, network probes, and scanner checks must bind to `127.0.0.1` ephemeral ports (`:0`) or read static synthetic files under `tests/fixtures/`. Never contact external domains or real infrastructure.
- **Adversarial corpus coverage:** For every parser, decoder, or matcher change, include negative test cases covering empty input, truncated bytes, malformed UTF-8/encodings, path traversal strings (`../`), and size-limit boundary inputs.
- **Deterministic output contracts:** Security tool outputs (JSON, SARIF, exit codes) must be deterministically sorted (e.g., by file path, line, rule ID) so snapshot diffs and CI gates do not flake.
- **No silent false-negative suppression:** Do not add blanket `catch`/`recover` blocks that swallow scanner or rule-loading errors as "0 findings"; surface partial scan failures explicitly via stderr and non-zero exit code.
