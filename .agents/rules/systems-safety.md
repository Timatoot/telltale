---
trigger: glob
globs: "*.rs, *.go, *.c, *.cpp, *.h, Cargo.toml, go.mod"
description: Memory safety, concurrency, and adversarial-input invariants for systems-language security tools.
---
# Systems Security Tool Invariants

- **Unsafe & FFI boundaries:** Avoid `unsafe` (Rust) and `import "C"` (Go) unless strictly required. Any `unsafe` block must carry a `// SAFETY:` comment stating the exact invariant upheld by callers.
- **No panics on untrusted input:** Never use `.unwrap()` or `.expect()` in Rust library/parser paths or unchecked slice indexing in Go/C on external bytes, files, or network frames. Return typed errors.
- **Resource & DoS bounds:** Every parser, decompressor, regex engine, or walker over untrusted input must enforce explicit maximum input bytes, nesting/recursion depth, and timeout limits.
- **Concurrency & cleanup:** Propagate `context.Context` / cancellation tokens across network and worker goroutines/tasks; run race detection (`go test -race`) or concurrency tests on shared state changes.
- **Sensitive memory:** Zeroize key material or credential buffers after use where language support exists (`zeroize` crate in Rust), and exclude sensitive fields from `Debug`/`String` formatters and structured logs.
