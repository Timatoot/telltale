# Test Diff Gate (OpenCode)

When `scripts/check-test-diff.sh` exits with code `2` (or prints `TEST_DIFF_REVIEW_REQUIRED`):
- Run `@test-verifier` once to verify the test diff before wrapping up.
- Do not bypass or re-run `@test-verifier` in a loop unless the diff changes again.
- If it prints `CORPUS_REVIEW_REQUIRED`, stop and obtain explicit human review of the `testdata/corpus/` changes; verifier approval alone is not sufficient.