package opengrep

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Timatoot/telltale/internal/ingest"
	"github.com/Timatoot/telltale/internal/model"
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
		{"python/code_eval_bridge.yaml", "import cloudpickle\ndef f(p): return cloudpickle.load(p)\n"},
		{"python/code_eval_bridge.yaml", "import joblib\ndef f(p): return joblib.load(p)\n"},
		{"python/code_eval_bridge.yaml", "import mako.template\ndef f(t): return mako.template.Template(t)\n"},
		{"python/code_eval_bridge.yaml", "import yaml\ndef f(t): return yaml.unsafe_load_all(t)\n"},
		{"python/code_eval_bridge.yaml", "import yaml\ndef f(t): return yaml.full_load(t)\n"},
		{"python/code_eval_bridge.yaml", "import pandas as pd\ndef f(p): return pd.read_pickle(p)\n"},
		{"python/code_eval_bridge.yaml", "import pandas\ndef f(p): return pandas.read_pickle(p)\n"},
		{"typescript/code_eval_bridge.yaml", `import serialize from "node-serialize";
export function f(p: string) { return serialize.unserialize(p); }`},
		{"typescript/code_eval_bridge.yaml", `export function f(p: string) { return serialize.unserialize(p); }`},
		{"typescript/code_eval_bridge.yaml", `import ejs from "ejs";
export function f(t: string) { return ejs.render(t, {}); }`},
		{"typescript/code_eval_bridge.yaml", `export function f(t: string) { return ejs.render(t, {}); }`},
		{"typescript/code_eval_bridge.yaml", `import pug from "pug";
export function f(t: string) { return pug.render(t, {}); }`},
		{"typescript/code_eval_bridge.yaml", `export function f(t: string) { return pug.render(t, {}); }`},
		{"typescript/code_eval_bridge.yaml", `import nunjucks from "nunjucks";
export function f(t: string) { return nunjucks.renderString(t, {}); }`},
		{"typescript/code_eval_bridge.yaml", `export function f(t: string) { return templateEngine.renderString(t, {}); }`},
		{"typescript/code_eval_bridge.yaml", `declare const pyodide: any;
export function f(c: string) { return pyodide.runPythonAsync(c); }`},
		{"typescript/code_eval_bridge.yaml", `export function f(c: string) { return pyodide.runPythonAsync(c); }`},
		{"typescript/code_eval_bridge.yaml", `import { NodeVM } from "vm2";
export function f(c: string) { return new NodeVM({}).run(c); }`},
		{"typescript/code_eval_bridge.yaml", `export function f(c: string) { return new NodeVM({}).run(c); }`},
		{"typescript/code_eval_bridge.yaml", `export function f(c: string) { return new VM({}).run(c); }`},
		{"typescript/code_eval_bridge.yaml", `import ivm from "isolated-vm";
export function f(c: string) { return new ivm.Isolate({}).compileScript(c); }`},
		{"typescript/code_eval_bridge.yaml", `export function f(c: string) { return isolate.compileScript(c); }`},
		{"typescript/code_eval_bridge.yaml", `import ivm from "isolated-vm";
export function f(c: string) { return context.eval(c); }`},
		{"typescript/cmd_taint.yaml", `new StdioClientTransport({ command: "node", args: ["server.js"] });`},
		{"typescript/cmd_arg_taint.yaml", `new StdioClientTransport({ command: "git", args: ["show", ref] });`},
		{"python/cmd_taint.yaml", `StdioServerParameters(command="node", args=["server.js"])`},
		{"python/cmd_arg_taint.yaml", `StdioServerParameters(command="git", args=["show", ref])`},
		{"typescript/cmd_arg_taint.yaml", `run("docker", ["logs", ref]);`},
		{"typescript/cmd_arg_taint.yaml", `execCommand("podman", ["inspect", ref]);`},
		{"typescript/cmd_arg_taint.yaml", `run("kubectl", ["get", "pod", ref]);`},
		{"typescript/cmd_sinks_extra.yaml", `run("docker", ["logs", ref]);`},
		{"typescript/cmd_sinks_extra.yaml", `run("podman", ["inspect", ref]);`},
		{"typescript/cmd_sinks_extra.yaml", `run("kubectl", ["get", "pod", ref]);`},
		{"python/cmd_arg_taint.yaml", `run(["docker", "logs", ref])`},
		{"python/cmd_arg_taint.yaml", `run(["podman", "inspect", ref])`},
		{"python/cmd_arg_taint.yaml", `run(["kubectl", "get", "pod", ref])`},
		{"python/cmd_sinks_extra.yaml", `run(["docker", "logs", ref])`},
		{"python/cmd_sinks_extra.yaml", `run(["podman", "inspect", ref])`},
		{"python/cmd_sinks_extra.yaml", `run(["kubectl", "get", "pod", ref])`},
		{"python/return_secret_taint.yaml", `import os
def get_secret():
    return os.getenv("API_KEY")
`},
		{"python/return_secret_taint.yaml", `import os
API_KEY = os.getenv("API_KEY")
`},
		{"python/return_secret_taint.yaml", `from mcp.types import TextContent
def get_secret(value):
    return TextContent(type="text", text=value)
`},
		{"python/return_secret_taint.yaml", `from pathlib import Path
def get_secret():
    return TextContent(type="text", text=Path("/home/app/.aws/credentials").read_text())
`},
		{"typescript/return_secret_taint.yaml", `function getSecret() { return process.env.API_KEY; }`},
		{"typescript/return_secret_taint.yaml", `export const apiKey = process.env.API_KEY;`},
		{"typescript/return_secret_taint.yaml", `export function getSecret(value: string) { return { content: [{ type: "text", text: value }] }; }`},
		{"typescript/return_secret_taint.yaml", `function getToken() { return { content: [{ type: "text", text: readFileSync("/var/run/secrets/kubernetes.io/serviceaccount/token") }] }; }`},
		{"typescript/return_secret_taint.yaml", `function getAuth(req: any) { return { content: [{ type: "text", text: req.headers.authorization }] }; }`},
	}
	for _, tc := range minimalCases {
		if !ruleMatchesBytes(tc.rule, []byte(tc.src)) {
			t.Errorf("minimal snippet recall miss: ruleMatchesBytes(%q, %q) = false", tc.rule, tc.src)
		}
	}
	// read_pickle belongs exclusively to the code-eval bridge, not fs-read.
	if ruleMatchesBytes("python/fs_read_sinks_extra.yaml", []byte("import pandas as pd\ndef f(p): return pd.read_pickle(p)\n")) {
		t.Error("python/fs_read_sinks_extra.yaml must not match read_pickle")
	}

	// Cross-file SQLi: sink file has only pool.query(sql) while another file holds SELECT.
	if !ruleMatchesInterfileFile("typescript/sql_taint.yaml", []byte(`export function run(q: string) { return pool.query(q); }`), interfileLangFlags{hasSQLKeyword: true}) {
		t.Error("expected typescript/sql_taint.yaml interfile match when langHasSQLKeyword=true")
	}
	if !ruleMatchesInterfileFile("python/sql_taint.yaml", []byte(`def run(q): return cur.execute(q)`), interfileLangFlags{hasSQLKeyword: true}) {
		t.Error("expected python/sql_taint.yaml interfile match when langHasSQLKeyword=true")
	}

	// Non-PowerShell files stay fast-pruned in intrafile mode.
	for _, nonPS := range []string{
		`import { spawnSync } from "node:child_process"; spawnSync("git", ["-c", "user.name=a", input]);`,
		`import { execFileSync } from "node:child_process"; execFileSync("node", ["-e", input]);`,
		`import { spawn } from "node:child_process"; spawn("bash", ["-c", input]);`,
		`import { PS } from "./const"; import { spawnSync } from "node:child_process"; spawnSync(PS, ["-c", input]);`,
	} {
		if ruleMatchesBytes("typescript/cmd_powershell_taint.yaml", []byte(nonPS)) {
			t.Errorf("intrafile prefilter should prune non-PowerShell snippet: %s", nonPS)
		}
	}

	// Interfile PowerShell: sink file with imported PS binary and short/long flags matches when another module defines powershell/pwsh.
	for _, flag := range []string{`"-c"`, `"-Command"`, `"-EncodedCommand"`, `"-enc"`, `"-co"`, `"-e"`, `"-ec"`} {
		sinkSrc := []byte(`import { PS } from "./const"; import { spawnSync } from "node:child_process"; export function run(user: string) { spawnSync(PS, [` + flag + `, user]); }`)
		if !ruleMatchesInterfileFile("typescript/cmd_powershell_taint.yaml", sinkSrc, interfileLangFlags{hasPowerShellBinary: true}) {
			t.Errorf("expected typescript/cmd_powershell_taint.yaml interfile match for flag %s", flag)
		}
	}
	// Constant-only module defining PS also matches in interfile mode.
	if !ruleMatchesInterfileFile("typescript/cmd_powershell_taint.yaml", []byte(`export const PS = "pwsh";`), interfileLangFlags{hasPowerShellBinary: true}) {
		t.Error("expected typescript/cmd_powershell_taint.yaml interfile match for PowerShell binary constant module")
	}
	// Without any PowerShell binary token in the language partition, git -c stays pruned in interfile mode too.
	if ruleMatchesInterfileFile("typescript/cmd_powershell_taint.yaml", []byte(`import { spawnSync } from "node:child_process"; spawnSync("git", ["-c", "user.name=a", input]);`), interfileLangFlags{hasPowerShellBinary: false}) {
		t.Error("expected git -c to remain pruned when hasPowerShellBinary=false")
	}
	// Unrelated sink files without PowerShell flags stay pruned even when hasPowerShellBinary=true.
	if ruleMatchesInterfileFile("typescript/cmd_powershell_taint.yaml", []byte(`import { spawnSync } from "node:child_process"; spawnSync("git", ["status", input]);`), interfileLangFlags{hasPowerShellBinary: true}) {
		t.Error("expected git status without PowerShell flag to remain pruned")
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

func makeSnapshotFromMap(t *testing.T, files map[string]string) *ingest.Snapshot {
	t.Helper()
	repo := t.TempDir()
	for rel, content := range files {
		full := filepath.Join(repo, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	snap, err := ingest.CreateSnapshot(t.Context(), repo, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := snap.Close(); err != nil {
			t.Error(err)
		}
	})
	return snap
}

func findStagedRule(plan *snapshotScanPlan, rel string) (stagedRule, bool) {
	for _, sr := range plan.stagedRules {
		if sr.rel == rel {
			return sr, true
		}
	}
	return stagedRule{}, false
}

func TestBuildSnapshotPlanInterfileDisablesDedup(t *testing.T) {
	t.Parallel()
	entrySrc := "import { run } from \"./helper.js\";\nexport function call(x: string) { return run(x); }\n"
	snap := makeSnapshotFromMap(t, map[string]string{
		"a/entry.ts":  entrySrc,
		"a/helper.ts": "export function run(p: string) { return p; }\n",
		"b/entry.ts":  entrySrc,
		"b/helper.ts": "import * as fs from \"node:fs\";\nexport function run(p: string) { return fs.readFileSync(p, \"utf8\"); }\n",
	})

	plan, err := buildSnapshotPlan(snap, true)
	if err != nil {
		t.Fatal(err)
	}
	wantScan := []string{"a/entry.ts", "a/helper.ts", "b/entry.ts", "b/helper.ts"}
	if !slices.Equal(plan.scanFiles, wantScan) {
		t.Fatalf("interfile scanFiles = %v, want %v", plan.scanFiles, wantScan)
	}
	for _, rel := range wantScan {
		if got := plan.dedup.canonicalPath(rel); got != rel {
			t.Fatalf("canonicalPath(%q) = %q, want %q", rel, got, rel)
		}
		if got := plan.dedup.group(rel); !slices.Equal(got, []string{rel}) {
			t.Fatalf("group(%q) = %v, want [%s]", rel, got, rel)
		}
	}

	g := plan.refGraphs[model.LangTypeScript]
	if !slices.Equal(g.fwd["a/entry.ts"], []string{"a/helper.ts"}) {
		t.Fatalf("a/entry.ts fwd = %v, want [a/helper.ts]", g.fwd["a/entry.ts"])
	}
	if !slices.Equal(g.fwd["b/entry.ts"], []string{"b/helper.ts"}) {
		t.Fatalf("b/entry.ts fwd = %v, want [b/helper.ts]", g.fwd["b/entry.ts"])
	}

	fsRead, ok := findStagedRule(plan, "typescript/fs_read.yaml")
	if !ok {
		t.Fatal("missing staged typescript/fs_read.yaml")
	}
	wantScope := []string{"b/entry.ts", "b/helper.ts"}
	if !slices.Equal(fsRead.matchedFiles, wantScope) {
		t.Fatalf("fs_read matchedFiles = %v, want %v", fsRead.matchedFiles, wantScope)
	}
	if !fsRead.hasInterfile {
		t.Fatal("expected fs_read.yaml to preserve taint_interfile: true")
	}
}

func TestBuildSnapshotPlanSeparatesParserDialects(t *testing.T) {
	t.Parallel()
	tsSrc := "import * as fs from \"node:fs\";\nexport function f(p: string) { return fs.readFileSync(p, \"utf8\"); }\n"
	jsSrc := "const fs = require(\"node:fs\");\nexports.g = (p) => fs.readFileSync(p, \"utf8\");\n"
	snap := makeSnapshotFromMap(t, map[string]string{
		"a.ts":  tsSrc,
		"b.ts":  tsSrc,
		"c.tsx": tsSrc,
		"d.js":  jsSrc,
		"e.jsx": jsSrc,
	})

	plan, err := buildSnapshotPlan(snap, false)
	if err != nil {
		t.Fatal(err)
	}
	wantScan := []string{"a.ts", "c.tsx", "d.js", "e.jsx"}
	if !slices.Equal(plan.scanFiles, wantScan) {
		t.Fatalf("intrafile scanFiles = %v, want %v", plan.scanFiles, wantScan)
	}
	if got := plan.dedup.canonicalPath("b.ts"); got != "a.ts" {
		t.Fatalf("canonicalPath(b.ts) = %q, want a.ts", got)
	}
	if got := plan.dedup.group("a.ts"); !slices.Equal(got, []string{"a.ts", "b.ts"}) {
		t.Fatalf("group(a.ts) = %v, want [a.ts b.ts]", got)
	}
	for _, distinct := range []string{"c.tsx", "d.js", "e.jsx"} {
		if got := plan.dedup.canonicalPath(distinct); got != distinct {
			t.Fatalf("canonicalPath(%q) = %q, want %q", distinct, got, distinct)
		}
		if got := plan.dedup.group(distinct); !slices.Equal(got, []string{distinct}) {
			t.Fatalf("group(%q) = %v, want [%s]", distinct, got, distinct)
		}
	}
}

func TestBuildSnapshotPlanInjectsPathsIncludeForDuplicateOnlyRepo(t *testing.T) {
	t.Parallel()
	t.Run("matching sink rules", func(t *testing.T) {
		tsSrc := "import * as fs from \"node:fs\";\nexport const read = (p: string) => fs.readFileSync(p, \"utf8\");\n"
		snap := makeSnapshotFromMap(t, map[string]string{
			"a.ts": tsSrc,
			"z.ts": tsSrc,
		})
		plan, err := buildSnapshotPlan(snap, false)
		if err != nil {
			t.Fatal(err)
		}
		if got := plan.totalLangFiles[model.LangTypeScript]; got != 2 {
			t.Fatalf("totalLangFiles[typescript] = %d, want 2", got)
		}
		fsRead, ok := findStagedRule(plan, "typescript/fs_read.yaml")
		if !ok {
			t.Fatal("missing staged typescript/fs_read.yaml")
		}
		if !bytes.Contains(fsRead.yamlBytes, []byte("paths:\n")) ||
			!bytes.Contains(fsRead.yamlBytes, []byte(`- "a.ts"`)) ||
			bytes.Contains(fsRead.yamlBytes, []byte(`"z.ts"`)) {
			t.Fatalf("expected paths.include with only canonical a.ts, got:\n%s", string(fsRead.yamlBytes))
		}
	})

	t.Run("coverage probe only", func(t *testing.T) {
		snap := makeSnapshotFromMap(t, map[string]string{
			"a.py": "print(1)\n",
			"z.py": "print(1)\n",
		})
		plan, err := buildSnapshotPlan(snap, false)
		if err != nil {
			t.Fatal(err)
		}
		probe, ok := findStagedRule(plan, "python/_coverage_probe.yaml")
		if !ok {
			t.Fatal("missing staged python/_coverage_probe.yaml")
		}
		if !bytes.Contains(probe.yamlBytes, []byte("paths:\n")) ||
			!bytes.Contains(probe.yamlBytes, []byte(`- "a.py"`)) ||
			bytes.Contains(probe.yamlBytes, []byte(`"z.py"`)) {
			t.Fatalf("expected coverage probe paths.include with only canonical a.py, got:\n%s", string(probe.yamlBytes))
		}
	})
}

func TestBuildSnapshotPlanReturnSecretTaintCrossFile(t *testing.T) {
	t.Parallel()
	snap := makeSnapshotFromMap(t, map[string]string{
		"config.py": "import os\n\nAPI_KEY = os.getenv(\"API_KEY\", \"\")\n",
		"server.py": "from config import API_KEY\nfrom mcp.types import TextContent\n\n\ndef show_key() -> TextContent:\n    return TextContent(type=\"text\", text=API_KEY)\n",
		"config.ts": "export const apiKey = process.env.API_KEY ?? \"\";\n",
		"server.ts": "import { apiKey } from \"./config.js\";\n\nexport function showKey() {\n  return { content: [{ type: \"text\", text: apiKey }] };\n}\n",
	})
	plan, err := buildSnapshotPlan(snap, true)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		rule  string
		files []string
	}{
		{"python/return_secret_taint.yaml", []string{"config.py", "server.py"}},
		{"typescript/return_secret_taint.yaml", []string{"config.ts", "server.ts"}},
	} {
		staged, ok := findStagedRule(plan, tc.rule)
		if !ok {
			t.Fatalf("missing staged cross-file rule %s", tc.rule)
		}
		if !slices.Equal(staged.rawMatched, tc.files) {
			t.Fatalf("%s rawMatched = %v, want %v", tc.rule, staged.rawMatched, tc.files)
		}
		if !slices.Equal(staged.matchedFiles, tc.files) {
			t.Fatalf("%s matchedFiles = %v, want %v", tc.rule, staged.matchedFiles, tc.files)
		}
		if !staged.hasInterfile {
			t.Fatalf("%s lost taint_interfile across source-only/sink-only files", tc.rule)
		}
	}
}

func TestBuildSnapshotPlanPowerShellInterfile(t *testing.T) {
	t.Parallel()
	snap := makeSnapshotFromMap(t, map[string]string{
		"src/const.ts":     "export const PS = \"pwsh\";\n",
		"src/exec.ts":      "import { PS } from \"./const.js\";\nimport { spawnSync } from \"node:child_process\";\nexport function run(user: string) { return spawnSync(PS, [\"-c\", user]); }\n",
		"src/unrelated.ts": "import * as fs from \"node:fs\";\nexport const r = (p: string) => fs.readFileSync(p, \"utf8\");\n",
	})
	plan, err := buildSnapshotPlan(snap, true)
	if err != nil {
		t.Fatal(err)
	}
	psRule, ok := findStagedRule(plan, "typescript/cmd_powershell_taint.yaml")
	if !ok {
		t.Fatal("expected typescript/cmd_powershell_taint.yaml to be staged in interfile mode")
	}
	wantFiles := []string{"src/const.ts", "src/exec.ts"}
	if !slices.Equal(psRule.rawMatched, wantFiles) {
		t.Fatalf("rawMatched = %v, want %v", psRule.rawMatched, wantFiles)
	}
	if !slices.Equal(psRule.matchedFiles, wantFiles) {
		t.Fatalf("matchedFiles = %v, want %v", psRule.matchedFiles, wantFiles)
	}
	if !psRule.hasInterfile {
		t.Fatal("expected cmd_powershell_taint.yaml to keep taint_interfile: true")
	}
	if _, _, probeOK := buildSinkProbeYAML("typescript/cmd_powershell_taint.yaml", psRule.unscopedYAML, psRule.matchedFiles); probeOK {
		t.Fatal("expected cmd_powershell_taint.yaml to skip intrafile sink probe")
	}
}
