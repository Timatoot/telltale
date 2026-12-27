---
name: fuzz-and-property-testing
description: Designs and runs property-based tests and coverage-guided fuzz harnesses for parsers, decoders, scanners, and security-critical logic. Use when hardening code that parses untrusted input, adding fuzz targets (cargo-fuzz, go test -fuzz, Atheris, libFuzzer), or writing Hypothesis/proptest/fast-check invariants.
---
# Fuzzing & Property-Based Testing for Security Tools

## Step 1: Select the Right Verification Primitive
- **Untrusted byte/string/AST parsers, decompressors, protocol decoders** → Coverage-guided fuzz harness (`cargo-fuzz` for Rust, native `go test -fuzz` for Go, `Atheris` for Python, `libFuzzer` + ASan for C/C++).
- **Serializers, normalizers, rule matchers, state machines, encoders** → Property-based tests (`proptest` in Rust, `rapid` in Go, `Hypothesis` in Python, `fast-check` in TS).

## Step 2: Pick Non-Tautological Properties
Choose at least one concrete invariant—never restate the implementation as a tautology:
- **No-panic / bounded-resource:** `parse(arbitrary_bytes)` returns `Ok` or typed `Err` within memory/time caps, never panics/OOMs.
- **Roundtrip:** `decode(encode(x)) == x` for valid structured inputs.
- **Idempotence:** `normalize(normalize(x)) == normalize(x)`.
- **Differential / Oracle:** `optimized_scanner(x) == reference_scanner(x)`.
- **Monotonicity / Determinism:** Shuffling file traversal order produces identical sorted findings/SARIF output.

Avoid vacuous generators: push input validity constraints into the generator strategy rather than discarding 99% of inputs via `assume()`.

## Step 3: Build, Seed, and Smoke-Test
1. Create a small seed corpus containing valid minimal inputs plus adversarial edge cases (empty, truncated, max-size boundary, malformed encodings).
2. Run a bounded local smoke fuzz (`-max_total_time=15` or `-fuzztime=15s`) inside the sandbox.
3. If a crash or counterexample is found: minimize the crashing input, save it permanently as a deterministic unit regression test under `tests/fixtures/regressions/`, and switch to `/systematic-debugging`.
4. If helper scripts exist under `scripts/` inside this skill or repo, run them with `--help` first instead of reading their full source into context.
