# Synthetic command verifier positives

`oracle_actions.json` drives hermetic `TestCMDVerifier` fake sessions for both CMD rules on tools and resources: blind marker creation, plain/base64/hex canary responses, and canary-bearing RPC errors. The harness substitutes fresh per-run tokens and filenames. No payload is executed on the host. Live Python/Node container suites belong to Stage 1 `--verify` integration under `dynamic/`.
