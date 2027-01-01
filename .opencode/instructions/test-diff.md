# Test Diff Gate (OpenCode)

When `scripts/check-test-diff.sh` exits with code `2` (or prints `TEST_DIFF_REVIEW_REQUIRED`):
- Run `@test-verifier` once to verify the test diff before wrapping up.
- Do not bypass or re-run `@test-verifier` in a loop unless the diff changes again.