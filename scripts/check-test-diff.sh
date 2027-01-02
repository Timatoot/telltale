#!/usr/bin/env bash
set -euo pipefail

MODE="worktree"
if [[ "${1:-}" == "--staged" ]]; then
  MODE="staged"
fi

# 0. The held-out OSS corpus is protected input, not a test expectation file
# to edit when results drift. Any tracked or staged change, plus any untracked
# file in worktree mode, blocks automated completion for explicit human review.
if [[ "$MODE" == "staged" ]]; then
  CORPUS_DIFF_CMD=(git diff --cached --name-status -- 'testdata/corpus/')
else
  CORPUS_DIFF_CMD=(git diff HEAD --name-status -- 'testdata/corpus/')
fi
corpus_changes="$("${CORPUS_DIFF_CMD[@]}" || true)"
if [[ "$MODE" == "worktree" ]]; then
  untracked_corpus="$(git ls-files --others --exclude-standard -- 'testdata/corpus/' || true)"
  while IFS= read -r corpus_file; do
    [[ -z "$corpus_file" ]] && continue
    corpus_changes+=$'\n'"??"$'\t'"$corpus_file"
  done <<< "$untracked_corpus"
fi
if [[ -n "$corpus_changes" ]]; then
  echo "BLOCKED: testdata/corpus/ is a protected held-out corpus; modifications require explicit human review."
  echo "CORPUS_REVIEW_REQUIRED: review every changed file under testdata/corpus/ (including testdata/corpus/expectations.json) before proceeding."
  printf '%s\n' "$corpus_changes"
  echo "TEST_DIFF_REVIEW_REQUIRED: held-out corpus edits are never auto-approved."
  exit 2
fi

if [[ "$MODE" == "staged" ]]; then
  DIFF_CMD=(git diff --cached --unified=0 -- '*_test.go' 'internal/testutil/**' 'testdata/corpus/expectations.json')
else
  DIFF_CMD=(git diff HEAD --unified=0 -- '*_test.go' 'internal/testutil/**' 'testdata/corpus/expectations.json')
fi

diff_out="$("${DIFF_CMD[@]}")"
cheat_regex='(\bt\.Skip(f|Now)?\s*\(|//\s*nolint\b|//\s*go:build\s+ignore\b|//\s*\+build\s+ignore\b)'
bad_build_tag_regex='^\+//\s*go:build\s+'

# 1. Check newly created untracked *_test.go files for hard cheats (worktree mode)
if [[ "$MODE" == "worktree" ]]; then
  while IFS= read -r new_file; do
    [[ -z "$new_file" ]] && continue
    if grep -En "$cheat_regex" "$new_file" >/dev/null 2>&1; then
      echo "FAIL: Test skip or suppression found in new file: $new_file"
      grep -En "$cheat_regex" "$new_file"
      exit 1
    fi
    if grep -En '^//\s*go:build\s+' "$new_file" | grep -Ev '^([0-9]+:)?//\s*go:build\s+(staticacceptance|integration)\s*$' >/dev/null 2>&1; then
      echo "FAIL: Non-canonical build tag found in new test file: $new_file"
      grep -En '^//\s*go:build\s+' "$new_file"
      exit 1
    fi
  done < <(git ls-files --others --exclude-standard -- '*_test.go')
fi

if [[ -z "$diff_out" ]]; then
  echo "PASS: No existing test files or corpus expectations modified."
  exit 0
fi

# 2. Hard-fail if added lines introduce skips, non-canonical build-tag exclusions, or //nolint
added_lines="$(printf '%s\n' "$diff_out" | grep -E '^\+([^+]|$)' || true)"
if printf '%s\n' "$added_lines" | grep -E "$cheat_regex" >/dev/null 2>&1; then
  echo "FAIL: Test skip, build-tag exclusion, or //nolint added in test diff:"
  printf '%s\n' "$added_lines" | grep -E "$cheat_regex"
  exit 1
fi
if printf '%s\n' "$added_lines" | grep -E "$bad_build_tag_regex" | grep -Ev '^\+//\s*go:build\s+(staticacceptance|integration)\s*$' >/dev/null 2>&1; then
  echo "FAIL: Non-canonical //go:build tag added in test diff:"
  printf '%s\n' "$added_lines" | grep -E "$bad_build_tag_regex"
  exit 1
fi

# 3. Check if any non-blank, non-comment lines were removed from existing tests
removed_code="$(
  printf '%s\n' "$diff_out" \
    | grep -E '^-([^-]|$)' \
    | sed 's/^-//' \
    | grep -Ev '^[[:space:]]*($|//)' \
    || true
)"

if [[ -z "$removed_code" ]]; then
  echo "PASS: Pure test additions only."
  exit 0
fi

if printf '%s\n' "$removed_code" | grep -E '(t\.(Error|Errorf|Fatal|Fatalf|Fail|FailNow|Run)|require\.|assert\.|func Test)' >/dev/null 2>&1; then
  echo "REVIEW_NEEDED: Existing test assertions or Test* functions were modified/removed."
else
  echo "REVIEW_NEEDED: Existing test helpers or fixtures were modified/removed."
fi
echo "TEST_DIFF_REVIEW_REQUIRED: test files were modified and require verification before finishing."
exit 2
