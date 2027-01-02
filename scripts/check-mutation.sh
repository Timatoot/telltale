#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

usage() {
  cat <<'EOF'
Usage: scripts/check-mutation.sh [--core | --diff [BASE]]

  --core         Run scoped mutation testing over the pure-Go core packages
                 (default: internal/rules internal/extract/facts internal/model
                 internal/canary pkg/schemalint pkg/skillaudit pkg/appaudit).
  --diff [BASE]  Run mutation testing only for changed non-test Go packages
                 versus BASE (default: HEAD), excluding CLI/config/version/
                 testutil/scripts and logging glue.
  -h, --help     Show this help.

Uses the standalone gremlins binary and .gremlins.yml. It never modifies
go.mod or go.sum. Locked per-package mutation-score floors are enforced for
the core packages in --core mode and whenever a core package is included in
--diff mode; non-core --diff packages are informational.
EOF
}

declare -A core_floors=(
  [internal/canary]=95
  [internal/model]=92
  [internal/extract/facts]=88
  [internal/rules]=88
  [pkg/schemalint]=85
  [pkg/skillaudit]=85
  [pkg/appaudit]=88
)

MODE="core"
DIFF_BASE="HEAD"
while [[ $# -gt 0 ]]; do
  case "$1" in
    --core)
      MODE="core"
      shift
      ;;
    --diff)
      MODE="diff"
      shift
      if [[ $# -gt 0 && "$1" != --* ]]; then
        DIFF_BASE="$1"
        shift
      fi
      ;;
    --diff=*)
      MODE="diff"
      DIFF_BASE="${1#--diff=}"
      shift
      ;;
    -h | --help)
      usage
      exit 0
      ;;
    *)
      echo "check-mutation: unknown argument: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

if [[ "$MODE" == "diff" && -z "$DIFF_BASE" ]]; then
  echo "check-mutation: --diff requires a non-empty git base revision" >&2
  exit 2
fi

if ! command -v gremlins >/dev/null 2>&1; then
  cat >&2 <<'EOF'
check-mutation: gremlins is not installed; cannot run mutation baseline.
Install the standalone binary without modifying go.mod/go.sum:
  go install github.com/go-gremlins/gremlins/cmd/gremlins@latest
Then add "$(go env GOPATH)/bin" to PATH and re-run this script.
EOF
  exit 1
fi

if ! command -v python3 >/dev/null 2>&1; then
  echo "check-mutation: python3 is required to summarize the gremlins JSON report" >&2
  exit 1
fi

targets=()
if [[ "$MODE" == "core" ]]; then
  core_packages=(
    ./internal/rules
    ./internal/extract/facts
    ./internal/model
    ./internal/canary
    ./pkg/schemalint
    ./pkg/skillaudit
    ./pkg/appaudit
  )
  for pkg in "${core_packages[@]}"; do
    if [[ ! -d "$pkg" ]]; then
      echo "check-mutation: core package directory missing: $pkg" >&2
      exit 2
    fi
    targets+=("$pkg")
  done
else
  if ! git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
    echo "check-mutation: --diff requires a git worktree" >&2
    exit 2
  fi
  if ! git rev-parse --verify --quiet "${DIFF_BASE}^{commit}" >/dev/null; then
    echo "check-mutation: invalid git diff base: $DIFF_BASE" >&2
    exit 2
  fi
  changed_files=()
  while IFS= read -r changed; do
    [[ -n "$changed" ]] && changed_files+=("$changed")
  done < <(git diff --name-only --diff-filter=ACMR "$DIFF_BASE" -- '*.go')
  while IFS= read -r changed; do
    [[ -n "$changed" ]] && changed_files+=("$changed")
  done < <(git ls-files --others --exclude-standard -- '*.go')

  declare -A seen=()
  for changed in "${changed_files[@]}"; do
    [[ "$changed" == *_test.go ]] && continue
    case "$changed" in
      cmd/* | internal/version/* | internal/config/* | internal/testutil/* | scripts/* | tmp/* | testdata/* | docs/* | bin/*)
        continue
        ;;
    esac
    if [[ "$changed" =~ (^|/)log(ging)?/ ]]; then
      continue
    fi
    dir="$(dirname "$changed")"
    pkg="./$dir"
    [[ -n "${seen[$pkg]:-}" ]] && continue
    if find "$dir" -maxdepth 1 -name '*.go' ! -name '*_test.go' -print -quit | grep -q .; then
      seen[$pkg]=1
      targets+=("$pkg")
    fi
  done
  if [[ "${#targets[@]}" -eq 0 ]]; then
    echo "check-mutation: no changed mutable Go packages versus $DIFF_BASE; nothing to mutate."
    exit 0
  fi
  mapfile -t targets < <(printf '%s\n' "${targets[@]}" | sort)
fi

floor_args=()
for target in "${targets[@]}"; do
  name="${target#./}"
  if [[ -n "${core_floors[$name]:-}" ]]; then
    floor_args+=("$name=${core_floors[$name]}")
  fi
done

report_dir="$(mktemp -d "${TMPDIR:-/tmp}/telltale-mutation.XXXXXX")"
trap 'rm -rf "$report_dir"' EXIT
report="$report_dir/report.json"

echo "check-mutation: mode=$MODE packages=${targets[*]}"
set +e
gremlins unleash --config "$ROOT/.gremlins.yml" --silent --output "$report" "${targets[@]}"
gremlins_status=$?
set -e
if [[ ! -s "$report" ]]; then
  echo "check-mutation: gremlins did not write a report (exit $gremlins_status)" >&2
  if [[ "$gremlins_status" -ne 0 ]]; then
    exit "$gremlins_status"
  fi
  exit 1
fi

python_status=0
python3 - "$report" "$ROOT" "${floor_args[@]}" <<'PY' || python_status=$?
import collections
import json
import os
import sys

report_path, root = sys.argv[1], sys.argv[2]
floors = {}
for spec in sys.argv[3:]:
    name, _, value = spec.partition("=")
    floors[name] = float(value)
with open(report_path, encoding="utf-8") as fh:
    report = json.load(fh)

by_pkg = collections.defaultdict(collections.Counter)
survivors = []
for entry in report.get("files", []):
    file_name = entry.get("file_name", "")
    if os.path.isabs(file_name):
        rel = os.path.relpath(file_name, root)
    else:
        rel = file_name
    rel = rel.replace(os.sep, "/")
    if rel.startswith("./"):
        rel = rel[2:]
    pkg = os.path.dirname(rel) or "."
    for mutant in entry.get("mutations", []):
        status = str(mutant.get("status", "UNKNOWN")).upper()
        key = status.replace(" ", "_")
        counts = by_pkg[pkg]
        counts[key] += 1
        counts["TOTAL"] += 1
        if status == "LIVED":
            survivors.append({
                "file": rel,
                "line": mutant.get("line", 0),
                "column": mutant.get("column", 0),
                "function": mutant.get("function", ""),
                "original": mutant.get("original", ""),
                "mutated": mutant.get("mutated", ""),
            })

schema = report.get("schema_version", "?")
print(f"Mutation report (gremlins schema_version={schema})")
print("Score = killed / (killed + lived); core packages must meet locked floors, non-core diff packages are informational.")
header = f"{'Package':<38} {'Killed':>7} {'Lived':>7} {'TimedOut':>9} {'NotCovered':>11} {'NotViable':>9} {'Skipped':>8} {'Score%':>8}"
print(header)
print("-" * len(header))

totals = collections.Counter()
failures = []
for pkg in sorted(set(by_pkg) | set(floors)):
    counts = by_pkg.get(pkg, collections.Counter())
    killed = counts["KILLED"]
    lived = counts["LIVED"]
    timed_out = counts["TIMED_OUT"] + counts["RUN_TIMED_OUT"]
    not_covered = counts["NOT_COVERED"]
    not_viable = counts["NOT_VIABLE"]
    skipped = counts["SKIPPED"]
    scored = killed + lived
    score = (100.0 * killed / scored) if scored else 0.0
    print(f"{pkg:<38} {killed:>7} {lived:>7} {timed_out:>9} {not_covered:>11} {not_viable:>9} {skipped:>8} {score:>8.1f}")
    floor = floors.get(pkg)
    if floor is not None and score < floor:
        failures.append((pkg, score, floor))
    totals["KILLED"] += killed
    totals["LIVED"] += lived
    totals["TIMED_OUT"] += timed_out
    totals["NOT_COVERED"] += not_covered
    totals["NOT_VIABLE"] += not_viable
    totals["SKIPPED"] += skipped

scored = totals["KILLED"] + totals["LIVED"]
score = (100.0 * totals["KILLED"] / scored) if scored else 0.0
print("-" * len(header))
print(
    f"{'TOTAL':<38} {totals['KILLED']:>7} {totals['LIVED']:>7} {totals['TIMED_OUT']:>9} "
    f"{totals['NOT_COVERED']:>11} {totals['NOT_VIABLE']:>9} {totals['SKIPPED']:>8} {score:>8.1f}"
)

top_level = {
    "test_efficacy": report.get("test_efficacy"),
    "mutations_coverage": report.get("mutations_coverage"),
    "mutants_total": report.get("mutants_total"),
    "mutants_killed": report.get("mutants_killed"),
    "mutants_lived": report.get("mutants_lived"),
    "mutants_not_covered": report.get("mutants_not_covered"),
}
if any(value is not None for value in top_level.values()):
    printable = ", ".join(f"{key}={value}" for key, value in top_level.items() if value is not None)
    print(f"Report summary: {printable}")

if not survivors:
    print("Surviving-mutant hotspots: none")
else:
    by_file = collections.Counter(item["file"] for item in survivors)
    print("Top surviving-mutant hotspots (LIVED by file):")
    for file_name, count in sorted(by_file.items(), key=lambda kv: (-kv[1], kv[0]))[:10]:
        print(f"  {count:>4}  {file_name}")
    print("Top surviving mutants:")
    ordered = sorted(survivors, key=lambda s: (s["file"], s["line"], s["column"], s["function"]))
    for item in ordered[:10]:
        target = item["function"] or "<unknown>"
        print(f"  {item['file']}:{item['line']}:{item['column']} {target}")
        if item["original"] or item["mutated"]:
            print(f"    - {item['original']}")
            print(f"    + {item['mutated']}")

if failures:
    for pkg, score, floor in failures:
        print(f"FAIL: {pkg} score {score:.1f}% < floor {floor:g}%")
    sys.exit(1)
PY

if [[ "$python_status" -ne 0 ]]; then
  exit "$python_status"
fi
exit "$gremlins_status"
