package opengrep

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestPrefilterRecallOnAllRuleFixtures(t *testing.T) {
	t.Parallel()
	paths, _, err := loadEmbeddedRules()
	if err != nil {
		t.Fatal(err)
	}
	rulesRoot, err := os.OpenRoot("rules")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rulesRoot.Close() }()
	for _, ruleRel := range paths {
		stem := strings.TrimSuffix(ruleRel, ".yaml")
		var exts []string
		if strings.HasPrefix(ruleRel, "python/") {
			exts = []string{".py"}
		} else {
			exts = []string{".ts", ".js"}
		}
		for _, ext := range exts {
			fixtureRel := filepath.FromSlash(stem + ext)
			src, err := rulesRoot.ReadFile(fixtureRel)
			if err != nil {
				if os.IsNotExist(err) {
					continue
				}
				t.Fatal(err)
			}
			if !bytes.Contains(src, []byte("ruleid:")) {
				continue
			}
			if !ruleMatchesBytes(ruleRel, src) {
				t.Errorf("prefilter false negative: ruleMatchesBytes(%q, %s) = false, want true", ruleRel, fixtureRel)
			}
		}
	}
	// Regression: regex-escaped dot-dot stripping (`/\.\./g` and `re.sub(r"\.\.", ...)`)
	// has no literal ".." substring and must still trigger fs_weak_guard_dotdot rules.
	if !ruleMatchesBytes("typescript/fs_weak_guard_dotdot.yaml", []byte(`export const f = (n: string) => n.replace(/\.\./g, "");`)) {
		t.Error("expected typescript/fs_weak_guard_dotdot.yaml to match regex /\\.\\./g")
	}
	if !ruleMatchesBytes("python/fs_weak_guard_dotdot.yaml", []byte(`import re
def f(n): return re.sub(r"\.\.", "", n)
`)) {
		t.Error("expected python/fs_weak_guard_dotdot.yaml to match re.sub(r'\\.\\.')")
	}

	// Per-case minimal snippet recall checks covering rare sinks that could be masked by multi-case fixtures.
	minimalCases := []struct {
		rule string
		src  string
	}{
		{"python/ssrf_sinks_media.yaml", "import yt_dlp\nwith yt_dlp.YoutubeDL() as ydl: ydl.extract_info(u)\n"},
		{"python/ssrf_sinks_media.yaml", "from crawl4ai import AsyncWebCrawler\nawait crawler.arun(u)\n"},
		{"typescript/fs_weak_guard_join.yaml", `import path from "node:path"; import fs from "node:fs"; fs.readFileSync(path.join(r, p));`},
		{"python/fs_weak_guard_join.yaml", `import os
open(os.path.join(r, p))
`},
		{"python/fs_weak_guard_prefix.yaml", `from pathlib import Path
def f(p):
    cand = Path(ROOT) / p
    if str(cand).startswith(ROOT): return open(cand)
`},
		{"python/cmd_sinks_extra.yaml", "await loop.subprocess_shell(proto, cmd)\n"},
		{"typescript/ssrf_sinks_extra.yaml", `import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js"; new StreamableHTTPClientTransport(new URL(u));`},
		{"typescript/fs_write_taint.yaml", `import fse from "fs-extra"; fse.outputFileSync(p, "x");`},
		{"typescript/fs_delete_taint.yaml", `import fse from "fs-extra"; fse.removeSync(p);`},
		{"typescript/fs_read_sinks_extra.yaml", `import fs from "node:fs"; fs.lstatSync(p);`},
		{"typescript/fs_read_sinks_extra.yaml", `vscode.workspace.openTextDocument(p);`},
		{"typescript/fs_write_sinks_extra.yaml", `const edit = new vscode.WorkspaceEdit(); edit.createFile(u);`},
		{"python/fs_read_sinks_extra.yaml", "import h5py\nh5py.File(p)\n"},
		{"python/sql_taint.yaml", `def f(x): return db.scalars(f"SELECT * FROM t WHERE a={x}")`},
		{"typescript/contract_exec_net.yaml", `import tls from "node:tls"; tls.connect(443);`},
		{"typescript/cmd_powershell_taint.yaml", `import { spawnSync } from "node:child_process"; spawnSync("pwsh", ["-EncodedCommand", input]);`},
		{"typescript/cmd_powershell_taint.yaml", `const run = require("child_process").execFile; run("/usr/bin/powershell.exe", ["-Command", input]);`},
		{"python/code_eval_bridge.yaml", "def f(code): return runner.run_python(code)\n"},
	}
	for _, tc := range minimalCases {
		if !ruleMatchesBytes(tc.rule, []byte(tc.src)) {
			t.Errorf("minimal snippet recall miss: ruleMatchesBytes(%q, %q) = false", tc.rule, tc.src)
		}
	}

	// Cross-file SQLi: sink file has only pool.query(sql) while another file holds SELECT.
	if !ruleMatchesInterfileFile("typescript/sql_taint.yaml", []byte(`export function run(q: string) { return pool.query(q); }`), true) {
		t.Error("expected typescript/sql_taint.yaml interfile match when langHasSQLKeyword=true")
	}
	if !ruleMatchesInterfileFile("python/sql_taint.yaml", []byte(`def run(q): return cur.execute(q)`), true) {
		t.Error("expected python/sql_taint.yaml interfile match when langHasSQLKeyword=true")
	}
}

func TestPruneRuleYAMLPreservesStructure(t *testing.T) {
	t.Parallel()
	paths, dataMap, err := loadEmbeddedRules()
	if err != nil {
		t.Fatal(err)
	}
	for _, ruleRel := range paths {
		raw := dataMap[ruleRel]
		pruned := pruneRuleYAML(ruleRel, raw, scopeFlags{})
		if len(pruned) == 0 {
			t.Fatalf("%s: pruned to empty", ruleRel)
		}
		if len(pruned) > len(raw)+32 {
			t.Errorf("%s: pruned size %d unexpectedly larger than raw %d", ruleRel, len(pruned), len(raw))
		}
		injected := injectPathsInclude(pruned, []string{"src/a.ts", "src/b.ts"})
		if !bytes.Contains(injected, []byte("paths:\n")) || !bytes.Contains(injected, []byte(`- "src/a.ts"`)) {
			t.Errorf("%s: injectPathsInclude missing paths block", ruleRel)
		}
	}
}

func TestSinkProbeYAMLBuildsAllTaintRules(t *testing.T) {
	t.Parallel()
	paths, dataMap, err := loadEmbeddedRules()
	if err != nil {
		t.Fatal(err)
	}
	count := 0
	for _, rel := range paths {
		pruned := pruneRuleYAML(rel, dataMap[rel], scopeFlags{})
		probe, ids, ok := buildSinkProbeYAML(rel, pruned, []string{"src/a.ts"})
		if !ok {
			continue
		}
		if len(ids) == 0 || len(probe) == 0 {
			t.Errorf("%s: empty probe output (ids=%v, bytes=%d)", rel, ids, len(probe))
		}
		count++
	}
	if count < 35 {
		t.Fatalf("expected at least 35 sink probe rules, got %d", count)
	}
}

func TestHasPyLiteralCollectionReassign(t *testing.T) {
	t.Parallel()
	if hasPyLiteralCollectionReassign([]byte("ALLOWED = {'a', 'b'}\ndef f(x):\n    return x in ALLOWED\n")) {
		t.Error("expected false when literal collection is assigned once")
	}
	if !hasPyLiteralCollectionReassign([]byte("ALLOWED = {'a', 'b'}\nALLOWED = other\n")) {
		t.Error("expected true when literal collection variable is reassigned")
	}
	if !hasPyLiteralCollectionReassign([]byte("MAP: dict[str, str] = {\n  'a': 'b'\n}\nMAP = {}\n")) {
		t.Error("expected true when annotated literal collection variable is reassigned")
	}
	if !hasPyLiteralCollectionReassign([]byte("ALLOWED = {'a', 'b'}; ALLOWED = other\n")) {
		t.Error("expected true for semicolon-separated reassignment on one line")
	}
	if !hasPyLiteralCollectionReassign([]byte("A = B = {'a', 'b'}\nB = other\n")) {
		t.Error("expected true for chained assignment followed by reassignment")
	}
	if !hasPyLiteralCollectionReassign([]byte("ALLOWED: \"set[str]\" = {'a', 'b'}\nALLOWED = other\n")) {
		t.Error("expected true for PEP 484 stringified annotation followed by reassignment")
	}
}

func TestPrunePreservesWeakGuardJoinResolveExemption(t *testing.T) {
	t.Parallel()
	_, dataMap, err := loadEmbeddedRules()
	if err != nil {
		t.Fatal(err)
	}
	pruned := pruneRuleYAML("typescript/fs_weak_guard_join.yaml", dataMap["typescript/fs_weak_guard_join.yaml"], scopeFlags{})
	if !bytes.Contains(pruned, []byte("resolve)$")) {
		t.Fatal("pruneRuleYAML erroneously deleted path.resolve exemption from typescript/fs_weak_guard_join.yaml")
	}
}

func TestPrunePreservesPowerShellUnicodeSanitizer(t *testing.T) {
	t.Parallel()
	_, dataMap, err := loadEmbeddedRules()
	if err != nil {
		t.Fatal(err)
	}
	for _, src := range []string{
		`const safe = input.replace(/['\u2018-\u201b]/g, "''");`,
		`const safe = input.replaceAll(/[‘’‚‛']/g, "''");`,
	} {
		flags := scanScopeFlags([]byte(src), false)
		pruned := pruneRuleYAML("typescript/cmd_powershell_taint.yaml", dataMap["typescript/cmd_powershell_taint.yaml"], flags)
		if !bytes.Contains(pruned, []byte("sanitizers:")) || !bytes.Contains(pruned, []byte("$STR.replace($RE, $REPL)")) {
			t.Fatalf("pruneRuleYAML removed full-Unicode quote sanitizer for %q", src)
		}
		if bytes.Contains(pruned, []byte("sanitizers: []")) {
			t.Fatalf("pruneRuleYAML emptied sanitizers for %q", src)
		}
	}
}

func TestPrunePreservesRelativeToConfinementSanitizer(t *testing.T) {
	t.Parallel()
	_, dataMap, err := loadEmbeddedRules()
	if err != nil {
		t.Fatal(err)
	}
	src := []byte("from pathlib import Path\n\ndef f(name):\n    root = Path(\"/srv\").resolve()\n    return (root / name).resolve().relative_to(root)\n")
	flags := scanScopeFlags(src, true)
	for _, rule := range []string{
		"python/fs_read.yaml",
		"python/fs_read_sinks_extra.yaml",
		"python/fs_write_taint.yaml",
		"python/fs_write_sinks_extra.yaml",
		"python/fs_delete_taint.yaml",
		"python/fs_delete_sinks_extra.yaml",
	} {
		pruned := pruneRuleYAML(rule, dataMap[rule], flags)
		if !bytes.Contains(pruned, []byte("$RESOLVED.resolve().relative_to($BOUND)")) {
			t.Errorf("%s: pruneRuleYAML removed relative_to confinement sanitizer", rule)
		}
	}
}

func TestDirectedImportGraphAndClosure(t *testing.T) {
	t.Parallel()
	files := []string{
		"src/index.ts",
		"src/tools/read.ts",
		"src/utils/fs.ts",
		"src/di/sibling.ts",
		"scripts/standalone.ts",
	}
	data := map[string][]byte{
		"src/index.ts":          []byte("import { handleRead } from \"./tools/read.js\";\nimport { sib } from \"./di/sibling.js\";\n"),
		"src/tools/read.ts":     []byte(`import { readSafe } from "../utils/fs.js";`),
		"src/utils/fs.ts":       []byte(`import * as fs from "node:fs"; export const readSafe = (p: string) => fs.readFileSync(p);`),
		"src/di/sibling.ts":     []byte(`export const sib = (x: string) => x;`),
		"scripts/standalone.ts": []byte(`import * as fs from "node:fs"; fs.readFileSync("a.txt");`),
	}
	g := buildDirectedImportGraph(files, data, false)

	if hasAnyDirectedEdge([]string{"scripts/standalone.ts"}, g) {
		t.Fatalf("expected scripts/standalone.ts to have no edges, got fwd=%v rev=%v", g.fwd["scripts/standalone.ts"], g.rev["scripts/standalone.ts"])
	}
	if got := directedClosure([]string{"scripts/standalone.ts"}, g); !slices.Equal(got, []string{"scripts/standalone.ts"}) {
		t.Fatalf("isolated closure = %v, want [scripts/standalone.ts]", got)
	}

	// Weakly-connected closure includes DI sibling src/di/sibling.ts via src/index.ts, not scripts/standalone.ts.
	got := directedClosure([]string{"src/utils/fs.ts"}, g)
	want := []string{"src/di/sibling.ts", "src/index.ts", "src/tools/read.ts", "src/utils/fs.ts"}
	if !slices.Equal(got, want) {
		t.Fatalf("directedClosure(src/utils/fs.ts) = %v, want %v", got, want)
	}

	// Multi-line Python `from . import (\n ... \n)` must resolve edges cleanly.
	pyFiles := []string{"pkg/__init__.py", "pkg/entry.py", "pkg/fs_helper.py", "scripts/other.py"}
	pyData := map[string][]byte{
		"pkg/__init__.py":  []byte(""),
		"pkg/entry.py":     []byte("from . import (\n    fs_helper,\n)\n"),
		"pkg/fs_helper.py": []byte("def r(p): return open(p).read()\n"),
		"scripts/other.py": []byte("x = 1\n"),
	}
	pg := buildDirectedImportGraph(pyFiles, pyData, true)
	pyGot := directedClosure([]string{"pkg/fs_helper.py"}, pg)
	pyWant := []string{"pkg/__init__.py", "pkg/entry.py", "pkg/fs_helper.py"}
	if !slices.Equal(pyGot, pyWant) {
		t.Fatalf("python directedClosure = %v, want %v", pyGot, pyWant)
	}
}

func TestEffectiveJobsForSmallSnapshots(t *testing.T) {
	t.Parallel()
	a := SinkAnalyzer{Jobs: 4}
	if got := a.effectiveJobsFor(1); got != 1 {
		t.Errorf("effectiveJobsFor(1) = %d, want 1", got)
	}
	if got := a.effectiveJobsFor(4); got != 1 {
		t.Errorf("effectiveJobsFor(4) = %d, want 1", got)
	}
	if got := a.effectiveJobsFor(10); got != a.effectiveJobs() {
		t.Errorf("effectiveJobsFor(10) = %d, want %d", got, a.effectiveJobs())
	}
}
