#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

python3 - <<'PY'
import glob
import os
import re
import sys

DOCS = [
    "AGENTS.md",
    "README.md",
    "docs/SPEC.md",
    "docs/ARCHITECTURE.md",
    *sorted(glob.glob("docs/architecture/*.md")),
    "testdata/fixtures/README.md",
]

errors = []


def check_plan_refs(path, lines):
    for lineno, line in enumerate(lines, 1):
        if "plan_archive/" not in line and "PLAN_" not in line:
            continue
        if path == "AGENTS.md" and (
            ("never append" in line and "PLAN_" in line)
            or ("Git history and" in line and "plan_archive/" in line)
        ):
            continue
        errors.append(
            f"{path}:{lineno}: forbidden archive/plan reference "
            f"(plan_archive/ or PLAN_): {line.strip()}"
        )


def strip_inline_code(line):
    out = []
    i = 0
    while i < len(line):
        if line[i] != "`":
            out.append(line[i])
            i += 1
            continue
        ticks = 1
        while i + ticks < len(line) and line[i + ticks] == "`":
            ticks += 1
        end = line.find("`" * ticks, i + ticks)
        if end == -1:
            out.append(line[i:])
            break
        i = end + ticks
    return "".join(out)


LINK_RE = re.compile(r"\[[^\]]*\]\(([^)]+)\)")


def check_links(path, lines):
    in_fence = False
    fence_marker = ""
    for lineno, raw in enumerate(lines, 1):
        stripped = raw.lstrip()
        match = re.match(r"(`{3,}|~{3,})", stripped)
        if match:
            marker = match.group(1)
            if not in_fence:
                in_fence = True
                fence_marker = marker[0] * len(marker)
            elif marker[0] == fence_marker[0] and len(marker) >= len(fence_marker):
                in_fence = False
                fence_marker = ""
            continue
        if in_fence:
            continue
        line = strip_inline_code(raw)
        for m in LINK_RE.finditer(line):
            target = m.group(1).strip()
            if not target:
                continue
            if target.startswith("<") and target.endswith(">"):
                target = target[1:-1].strip()
            # Drop optional Markdown link titles: (path "title").
            if " " in target and not os.path.exists(target):
                target = target.split(None, 1)[0]
            lower = target.lower()
            if (
                lower.startswith("http://")
                or lower.startswith("https://")
                or lower.startswith("mailto:")
                or target.startswith("#")
            ):
                continue
            target_path = target.split("#", 1)[0]
            if not target_path:
                continue
            if os.path.isabs(target_path):
                resolved = os.path.normpath(target_path.lstrip("/"))
            else:
                resolved = os.path.normpath(
                    os.path.join(os.path.dirname(path), target_path)
                )
            if not os.path.exists(resolved):
                errors.append(
                    f"{path}:{lineno}: broken relative Markdown link "
                    f"{target!r} -> {resolved!r}"
                )


for path in DOCS:
    if not os.path.isfile(path):
        errors.append(f"{path}: required documentation file is missing")
        continue
    with open(path, encoding="utf-8") as fh:
        lines = fh.read().splitlines()
    check_plan_refs(path, lines)
    check_links(path, lines)

if errors:
    for err in errors:
        print(f"FAIL: {err}", file=sys.stderr)
    sys.exit(1)

print("PASS: Documentation links and living-doc hygiene checks passed.")
PY
