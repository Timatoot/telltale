package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/Timatoot/telltale/internal/ingest"
	"github.com/Timatoot/telltale/internal/model"
	"github.com/Timatoot/telltale/internal/opengrep"
	"github.com/Timatoot/telltale/internal/version"
)

func TestRunVersion(t *testing.T) {
	t.Parallel()
	for _, arg := range []string{"--version", "-version"} {
		t.Run(arg, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			analyzer := &fakeAnalyzer{failPreflight: true}
			if code := run(t.Context(), []string{arg}, &stdout, &stderr, analyzer); code != 0 ||
				stdout.String() != "telltale-sweep "+version.Version+"\n" || stderr.Len() != 0 {
				t.Fatalf("version: exit=%d stdout=%q stderr=%q", code, &stdout, &stderr)
			}
			stdout.Reset()
			if code := run(t.Context(), []string{arg, "extra"}, &stdout, &stderr, analyzer); code != 2 ||
				stdout.Len() != 0 || !strings.Contains(stderr.String(), "sole argument") {
				t.Fatalf("extra argument: exit=%d stdout=%q stderr=%q", code, &stdout, &stderr)
			}
			if analyzer.starts.Load() != 0 {
				t.Fatal("version query ran audit preflight")
			}
		})
	}
	cfg, err := parse([]string{"version"})
	if err != nil || cfg.audit.VersionOnly || cfg.targets != "version" {
		t.Errorf("version target path parsed as %+v, %v", cfg, err)
	}
}

func TestRunHelp(t *testing.T) {
	t.Parallel()
	for _, arg := range []string{"--help", "-h", "-help"} {
		var stdout, stderr bytes.Buffer
		if code := run(t.Context(), []string{arg}, &stdout, &stderr, nil); code != 0 || stderr.Len() != 0 ||
			!strings.Contains(stdout.String(), "Usage: telltale-sweep <targets-dir-or-manifest> [flags]") ||
			!strings.Contains(stdout.String(), "-per-repo-timeout") || !strings.Contains(stdout.String(), "(default 2m0s)") {
			t.Errorf("run(%q): exit=%d stdout=%q stderr=%q", arg, code, &stdout, &stderr)
		}
	}
}

func TestRunInvalidArgs(t *testing.T) {
	t.Parallel()
	for _, args := range [][]string{nil, {"--bogus"}, {"targets", "--workers=0"}} {
		var stdout, stderr bytes.Buffer
		if code := run(t.Context(), args, &stdout, &stderr, nil); code != 2 || stdout.Len() != 0 || stderr.Len() == 0 {
			t.Errorf("run(%q): exit=%d stdout=%q stderr=%q", args, code, &stdout, &stderr)
		}
	}
}

type fakeAnalyzer struct {
	starts, calls atomic.Int32
	// Optional barrier proves four audits overlap with four independent snapshots.
	barrier       chan struct{}
	once          sync.Once
	failPreflight bool
}

func (a *fakeAnalyzer) Preflight(context.Context) (string, error) {
	a.starts.Add(1)
	if a.failPreflight {
		return "", errors.New("preflight failed")
	}
	return "2.0.0", nil
}
func (a *fakeAnalyzer) Analyze(ctx context.Context, s *ingest.Snapshot) (opengrep.Result, error) {
	calls := a.calls.Add(1)
	if a.barrier != nil {
		if calls == 4 {
			a.once.Do(func() { close(a.barrier) })
		}
		select {
		case <-a.barrier:
		case <-ctx.Done():
			return opengrep.Result{}, ctx.Err()
		}
	}
	if slices.Contains(s.Files, "timeout.py") {
		<-ctx.Done()
		return opengrep.Result{}, ctx.Err()
	}
	if slices.Contains(s.Files, "failure.py") {
		return opengrep.Result{}, errors.New("fixture engine failure")
	}
	if slices.Contains(s.Files, "panic.py") {
		panic("synthetic parser panic")
	}
	return opengrep.Result{}, nil
}

func writeFile(t *testing.T, path, data string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
}
func readFile(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path) //nolint:gosec // Private test fixture or generated report.
	if err != nil {
		t.Fatal(err)
	}
	return b
}
func readRows(t *testing.T, path string) []repoSummary {
	t.Helper()
	var result struct{ Repositories []repoSummary }
	if err := json.Unmarshal(readFile(t, path), &result); err != nil {
		t.Fatal(err)
	}
	return result.Repositories
}

const hello = "from mcp.server.fastmcp import FastMCP\napp=FastMCP()\n@app.tool()\ndef hello():\n    \"\"\"Say hello.\"\"\"\n    pass\n"

func TestSweepDeterminismAndManifestFormats(t *testing.T) {
	root := t.TempDir()
	repos := filepath.Join(root, "repos")
	for _, name := range []string{"a-empty", "b-tool", "c-tool", "z-gating"} {
		data := hello
		if name == "a-empty" {
			data = "# no tools"
		}
		if name == "z-gating" {
			data = strings.Replace(data, "Say hello.", "Say\u202ehello.", 1)
		}
		writeFile(t, filepath.Join(repos, name, "server.py"), data)
	}
	textPath, jsonPath := filepath.Join(root, "list.txt"), filepath.Join(root, "list.json")
	names := []string{"repos/z-gating", "repos/b-tool", "repos/a-empty", "repos/c-tool", "repos/z-gating"}
	writeFile(t, textPath, strings.Join(names, "\n"))
	b, err := json.Marshal(names)
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, jsonPath, string(b))
	var firstTable, firstJSON []byte
	for i, input := range []string{repos, textPath, jsonPath} {
		out := t.TempDir()
		a := &fakeAnalyzer{}
		workers := 1
		if i > 0 {
			workers = 4
			a.barrier = make(chan struct{})
		}
		dest := filepath.Join(out, "summary.json")
		var stdout, stderr bytes.Buffer
		args := []string{"--workers", strconv.Itoa(workers), input, "--json", dest, "--out-dir", filepath.Join(out, "reports"), "--per-repo-timeout", "3s", "--no-color"}
		if code := run(t.Context(), args, &stdout, &stderr, a); code != 1 || a.starts.Load() != 1 || a.calls.Load() != 4 {
			t.Fatalf("exit %d, %d preflights, %d scans: %s", code, a.starts.Load(), a.calls.Load(), &stderr)
		}
		rows := readRows(t, dest)
		if len(rows) != 4 || rows[0].Repository != "z-gating" || rows[0].BySeverity[model.High] != 1 || rows[1].Repository != "b-tool" || rows[3].Repository != "a-empty" {
			t.Fatalf("rows: %+v", rows)
		}
		raw := readFile(t, dest)
		if bytes.Contains(raw, []byte(root)) {
			t.Fatal("absolute path in summary")
		}
		if i == 0 {
			firstJSON = raw
			firstTable = stdout.Bytes()
		} else if !bytes.Equal(raw, firstJSON) || !bytes.Equal(stdout.Bytes(), firstTable) {
			t.Fatal("worker count or input format changed output")
		}
		for _, row := range rows {
			var scan model.ScanReport
			if err := json.Unmarshal(readFile(t, filepath.Join(out, "reports", row.ReportFile)), &scan); err != nil || scan.Target.RepoName != row.Repository || scan.SchemaVersion != model.SchemaVersion {
				t.Fatalf("canonical report for %+v: %v", row, err)
			}
		}
	}
}

func TestSweepIsolatesRepositoryFailures(t *testing.T) {
	dir := t.TempDir()
	scratch := t.TempDir()
	t.Setenv("TMPDIR", scratch)
	for _, f := range []string{"timeout", "failure", "panic", "ok"} {
		writeFile(t, filepath.Join(dir, f, f+".py"), hello)
	}
	writeFile(t, filepath.Join(dir, "gating", "server.py"), strings.Replace(hello, "Say hello.", "Say\u202ehello.", 1))
	if err := os.Symlink(filepath.Join(dir, "ok"), filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	out := t.TempDir()
	dest := filepath.Join(out, "summary.json")
	code := run(t.Context(), []string{dir, "--workers", "2", "--per-repo-timeout", "350ms", "--json", dest, "--out-dir", filepath.Join(out, "reports")}, io.Discard, io.Discard, &fakeAnalyzer{})
	if code != 2 {
		t.Fatalf("exit %d", code)
	}
	rows := readRows(t, dest)
	want := map[string]string{"timeout": "timeout", "failure": "static audit failed", "panic": "internal audit failure", "ok": "", "gating": "", "link": "cannot open local repository directory"}
	for _, r := range rows {
		expected, ok := want[r.Repository]
		if !ok || r.Error != expected || (expected == "") != (r.ReportFile != "") {
			t.Fatalf("row %+v", r)
		}
		delete(want, r.Repository)
	}
	if len(want) > 0 {
		t.Fatalf("missing rows: %v", want)
	}
	for _, check := range []struct {
		dir   string
		count int
	}{{scratch, 0}, {filepath.Join(out, "reports"), 2}} {
		entries, err := os.ReadDir(check.dir)
		if err != nil || len(entries) != check.count {
			t.Fatalf("entries %v, %v", entries, err)
		}
	}
}

type brokenConsole struct{}

func (brokenConsole) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }

func TestSweepAtomicPublication(t *testing.T) {
	root := t.TempDir()
	for _, p := range []string{"a/same", "b/same"} {
		writeFile(t, filepath.Join(root, p, "server.py"), hello)
	}
	manifest := filepath.Join(root, "list")
	writeFile(t, manifest, "b/same\na/same")
	dest := filepath.Join(root, "aggregate")
	out := filepath.Join(root, "reports")
	previous := filepath.Join(out, reportName("same", 0))
	writeFile(t, dest, "existing aggregate")
	writeFile(t, previous, "existing canonical")
	args := []string{manifest, "--json", dest, "--out-dir", out}
	if code := run(t.Context(), args, brokenConsole{}, io.Discard, &fakeAnalyzer{}); code != 2 {
		t.Fatalf("write failure exit %d", code)
	}
	entries, err := os.ReadDir(out)
	if err != nil || len(entries) != 1 || string(readFile(t, dest)) != "existing aggregate" || string(readFile(t, previous)) != "existing canonical" {
		t.Fatalf("rollback failed: %v, %v", entries, err)
	}
	if code := run(t.Context(), args, io.Discard, io.Discard, &fakeAnalyzer{}); code != 0 {
		t.Fatalf("exit %d", code)
	}
	rows := readRows(t, dest)
	if len(rows) != 2 || rows[0].ReportFile == rows[1].ReportFile {
		t.Fatalf("filename collision: %+v", rows)
	}
}

func TestSweepInputBoundary(t *testing.T) {
	root := t.TempDir()
	good := filepath.Join(root, "real", "repo")
	writeFile(t, filepath.Join(good, "server.py"), hello)
	if err := os.Symlink(filepath.Dir(good), filepath.Join(root, "alias")); err != nil {
		t.Fatal(err)
	}
	list := filepath.Join(root, "list")
	writeFile(t, list, "alias/repo\nreal/repo\nmissing\nlist\n")
	dest := filepath.Join(root, "summary")
	a := &fakeAnalyzer{}
	if code := run(t.Context(), []string{list, "--json", dest}, io.Discard, io.Discard, a); code != 2 || a.calls.Load() != 1 || len(readRows(t, dest)) != 4 {
		t.Fatalf("code=%d scans=%d", code, a.calls.Load())
	}
	fifo := filepath.Join(root, "fifo")
	if err := syscall.Mkfifo(fifo, 0600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "symlink")
	if err := os.Symlink(list, link); err != nil {
		t.Fatal(err)
	}
	big := filepath.Join(root, "large")
	writeFile(t, big, strings.Repeat("x", maxManifestBytes+1))
	bad := filepath.Join(root, "bad.json")
	writeFile(t, bad, `[["oops"]]`)
	for _, input := range []string{fifo, link, big, bad} {
		a := &fakeAnalyzer{}
		if code := run(t.Context(), []string{input}, io.Discard, io.Discard, a); code != 2 || a.starts.Load() != 0 {
			t.Fatalf("unsafe input %q, exit %d", input, code)
		}
	}
	a = &fakeAnalyzer{failPreflight: true}
	if code := run(t.Context(), []string{list}, io.Discard, io.Discard, a); code != 2 || a.starts.Load() != 1 || a.calls.Load() != 0 {
		t.Fatalf("preflight failure exit %d", code)
	}
}

func TestSweepFlags(t *testing.T) {
	cfg, err := parse([]string{"paths"})
	if err != nil || cfg.workers != min(runtime.NumCPU(), 4) || cfg.timeout != 2*time.Minute || cfg.audit.FailOn != "high" {
		t.Fatalf("defaults %+v %v", cfg, err)
	}
	cfg, err = parse([]string{"--lang", "py,ts", "paths", "--include-build", "--interfile", "--no-color", "--fail-on", "low"})
	if err != nil || !cfg.audit.IncludeBuild || !cfg.audit.Interfile || !cfg.audit.NoColor || cfg.audit.FailOn != "low" || !slices.Equal(cfg.audit.Languages, []string{"python", "typescript"}) {
		t.Fatalf("flags %+v %v", cfg, err)
	}
	for _, flag := range []string{"--verify", "--workers=0", "--workers=33", "--json=", "--out-dir=", "--per-repo-timeout=0", "--lang=unknown", "--fail-on=info"} {
		if _, err := parse([]string{"paths", flag}); err == nil {
			t.Errorf("accepted %s", flag)
		}
	}
}

func TestUnannotatedSinkSummary(t *testing.T) {
	sinks := []model.Sink{{Category: "exec"}, {Category: "fs_write"}, {Category: "fs_delete"}, {Category: "network"}, {Category: "fs_read"}, {Category: "fs_overwrite"}, {Category: "sql_query"}}
	for _, tc := range []struct {
		name        string
		annotations model.Annotations
		findings    []model.Finding
		want        int
	}{
		{name: "absent hints", want: 4},
		{name: "title only", annotations: model.Annotations{Title: new("title")}, want: 4},
		{name: "explicit false", annotations: model.Annotations{ReadOnlyHint: new(false)}},
		{name: "explicit destructive", annotations: model.Annotations{DestructiveHint: new(true)}},
		{name: "explicit open world", annotations: model.Annotations{OpenWorldHint: new(true)}},
		{name: "non-gating finding", findings: []model.Finding{{Severity: model.Low}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			scan := model.ScanReport{Inventory: []model.ToolFact{{Annotations: tc.annotations, InferredSinks: sinks}}, Findings: tc.findings}
			scan.ApplyPolicy(model.Policy{})
			row := newSummary("fixture", 0)
			row.summarize(&scan)
			if row.UnannotatedSinks != tc.want || row.Gating != 0 {
				t.Fatalf("summary %+v, want %d sinks without gating", row, tc.want)
			}
		})
	}
	scan := model.ScanReport{Resources: []model.ResourceFact{{InferredSinks: sinks}}}
	scan.ApplyPolicy(model.Policy{})
	row := newSummary("resource", 0)
	row.summarize(&scan)
	if row.UnannotatedSinks != 4 {
		t.Fatalf("resource sinks = %d", row.UnannotatedSinks)
	}
}

// The synthetic engine supplies a structural exec match at the fixed call site.
// Extraction and evaluation still run through the normal CLI entry point.
type reconAnalyzer struct{ fakeAnalyzer }

func (a *reconAnalyzer) Analyze(ctx context.Context, s *ingest.Snapshot) (opengrep.Result, error) {
	result, err := a.fakeAnalyzer.Analyze(ctx, s)
	if err != nil {
		return result, err
	}
	for _, file := range s.Files {
		if strings.HasPrefix(file, "exec") {
			result.Matches = append(result.Matches, opengrep.SinkMatch{RuleID: "exec", Span: model.Location{
				Path: file, StartLine: 6, EndLine: 6, StartColumn: 5, EndColumn: 35,
			}})
		}
	}
	return result, nil
}

func TestSweepUnannotatedSinkRanking(t *testing.T) {
	root := t.TempDir()
	source := "from mcp.server.fastmcp import FastMCP\nimport subprocess\napp=FastMCP()\n@app.tool()\ndef execute():\n    subprocess.run(['echo', 'hi'])\n"
	// Two reachable calls should outrank one, even when the latter has more tools.
	writeFile(t, filepath.Join(root, "z-two", "exec1.py"), source)
	writeFile(t, filepath.Join(root, "z-two", "exec2.py"), source)
	writeFile(t, filepath.Join(root, "y-one", "exec.py"), source)
	for i := range 3 {
		writeFile(t, filepath.Join(root, "y-one", strconv.Itoa(i)+".py"), hello)
	}
	writeFile(t, filepath.Join(root, "a-annotated", "exec.py"), strings.Replace(source, "@app.tool()", "@app.tool(readOnlyHint=False)", 1))
	writeFile(t, filepath.Join(root, "b-resource", "exec.py"), strings.Replace(source, "@app.tool()", "@app.resource(\"fixture://status\")", 1))
	writeFile(t, filepath.Join(root, "c-finding", "exec.py"), source)
	writeFile(t, filepath.Join(root, "c-finding", "metadata.py"), strings.Replace(hello, "Say hello.", "Say\u202ehello.", 1))
	var baselineJSON, baselineTable []byte
	for _, workers := range []string{"1", "4"} {
		out := t.TempDir()
		dest := filepath.Join(out, "summary.json")
		var stdout, stderr bytes.Buffer
		a := &reconAnalyzer{}
		code := run(t.Context(), []string{root, "--workers", workers, "--json", dest, "--out-dir", filepath.Join(out, "reports")}, &stdout, &stderr, a)
		if code != 1 || a.starts.Load() != 1 {
			t.Fatalf("exit %d: %s", code, &stderr)
		}
		rows := readRows(t, dest)
		wantNames := []string{"c-finding", "z-two", "y-one", "b-resource", "a-annotated"}
		wantCounts := []int{0, 2, 1, 1, 0}
		if len(rows) != len(wantNames) {
			t.Fatalf("rows %+v", rows)
		}
		for i, row := range rows {
			if row.Repository != wantNames[i] || row.UnannotatedSinks != wantCounts[i] {
				t.Fatalf("row %d = %+v", i, row)
			}
			var canonical model.ScanReport
			if err := json.Unmarshal(readFile(t, filepath.Join(out, "reports", row.ReportFile)), &canonical); err != nil {
				t.Fatal(err)
			}
			if i > 0 && (len(canonical.Findings) != 0 || canonical.Summary.AnalysisExitCode != 0) {
				t.Fatalf("sink count changed policy: %+v", canonical.Summary)
			}
		}
		raw := readFile(t, dest)
		if !strings.Contains(stdout.String(), "Unannotated sinks") {
			t.Fatal("missing terminal sink count")
		}
		if workers == "1" {
			baselineJSON = raw
			baselineTable = stdout.Bytes()
		} else if !bytes.Equal(raw, baselineJSON) || !bytes.Equal(stdout.Bytes(), baselineTable) {
			t.Fatal("ranking depends on worker count")
		}
	}
}

func TestSweepRepositoryNamePreservationAndSanitization(t *testing.T) {
	root := t.TempDir()
	sha := "a454f624e6b1171e0e3dbe0c9eafd2830565190f"
	bidi := "repo\u202ename"
	writeFile(t, filepath.Join(root, sha, "server.py"), hello)
	writeFile(t, filepath.Join(root, bidi, "server.py"), hello)
	out := t.TempDir()
	dest := filepath.Join(out, "summary.json")
	reports := filepath.Join(out, "reports")
	var stdout, stderr bytes.Buffer
	if code := run(t.Context(), []string{root, "--json", dest, "--out-dir", reports}, &stdout, &stderr, &fakeAnalyzer{}); code != 0 {
		t.Fatalf("exit %d: %s", code, &stderr)
	}
	rows := readRows(t, dest)
	if len(rows) != 2 {
		t.Fatalf("rows: %+v", rows)
	}
	byName := make(map[string]repoSummary, len(rows))
	for _, r := range rows {
		byName[r.Repository] = r
	}
	shaRow, ok := byName[sha]
	if !ok || !strings.Contains(shaRow.ReportFile, sha) || !strings.Contains(stdout.String(), sha) {
		t.Fatalf("commit-SHA repo name was altered: %+v\n%s", rows, &stdout)
	}
	if _, ok := byName["repo<U+202E>name"]; !ok || strings.Contains(stdout.String(), "\u202e") {
		t.Fatalf("bidi repo name was not escaped: %+v", rows)
	}
}

func TestSweepSymlinkedHostParentAndOutDirRollback(t *testing.T) {
	base := t.TempDir()
	realHost := filepath.Join(base, "real-host")
	repos := filepath.Join(realHost, "repos")
	writeFile(t, filepath.Join(repos, "good", "server.py"), hello)
	if err := os.Symlink(realHost, filepath.Join(base, "host-link")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(repos, "good"), filepath.Join(realHost, "repo-link")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(repos, filepath.Join(realHost, "alias")); err != nil {
		t.Fatal(err)
	}

	// Directory mode under a symlinked host ancestor succeeds, and a new nested --out-dir
	// is removed if publication rolls back on a broken stdout pipe.
	symRepos := filepath.Join(base, "host-link", "repos")
	rollbackParent := filepath.Join(base, "new-parent")
	rollbackOut := filepath.Join(rollbackParent, "reports")
	dest := filepath.Join(base, "summary.json")
	if code := run(t.Context(), []string{symRepos, "--json", dest, "--out-dir", rollbackOut}, brokenConsole{}, io.Discard, &fakeAnalyzer{}); code != 2 {
		t.Fatalf("rollback exit %d", code)
	}
	if _, err := os.Lstat(rollbackParent); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("newly created --out-dir parent was not removed on rollback: %v", err)
	}
	if _, err := os.Lstat(dest); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("summary was not rolled back: %v", err)
	}

	// Directory mode under a symlinked host ancestor succeeds normally.
	a := &fakeAnalyzer{}
	if code := run(t.Context(), []string{symRepos, "--json", dest, "--out-dir", rollbackOut}, io.Discard, io.Discard, a); code != 0 || a.calls.Load() != 1 {
		t.Fatalf("symlinked host parent directory sweep failed: code=%d calls=%d", code, a.calls.Load())
	}

	// Manifest under a symlinked host ancestor allows real relative/absolute entries while
	// still rejecting relative intermediate symlinks and absolute symlinked targets.
	manifest := filepath.Join(realHost, "list.txt")
	absGood := filepath.Join(base, "host-link", "repos", "good")
	absSymlink := filepath.Join(base, "host-link", "repo-link")
	writeFile(t, manifest, strings.Join([]string{"repos/good", "alias/good", absGood, absSymlink}, "\n"))
	symManifest := filepath.Join(base, "host-link", "list.txt")
	mDest := filepath.Join(base, "manifest-summary.json")
	a = &fakeAnalyzer{}
	if code := run(t.Context(), []string{symManifest, "--json", mDest}, io.Discard, io.Discard, a); code != 2 || a.calls.Load() != 2 {
		t.Fatalf("manifest sweep: code=%d calls=%d", code, a.calls.Load())
	}
	rows := readRows(t, mDest)
	var okCount, errCount int
	for _, r := range rows {
		switch r.Error {
		case "":
			okCount++
		case "cannot open local repository directory":
			errCount++
		}
	}
	if len(rows) != 4 || okCount != 2 || errCount != 2 {
		t.Fatalf("unexpected manifest rows: %+v", rows)
	}
}

func TestSweepEmptyResourceURI(t *testing.T) {
	root := t.TempDir()
	targets := filepath.Join(root, "targets")
	writeFile(t, filepath.Join(targets, "sample", "server.py"), `from mcp.server.fastmcp import FastMCP
app = FastMCP()
@app.resource("")
def sample():
    return "sample"
`)
	dest := filepath.Join(root, "summary.json")
	reports := filepath.Join(root, "reports")
	for _, publish := range []bool{false, true} {
		var stdout, stderr bytes.Buffer
		args := []string{targets, "--json", dest}
		if publish {
			args = append(args, "--out-dir", reports)
		}
		if exit := run(t.Context(), args, &stdout, &stderr, &fakeAnalyzer{}); exit != 0 {
			t.Fatalf("publish %t exit %d: %s", publish, exit, &stderr)
		}
		rows := readRows(t, dest)
		if len(rows) != 1 || rows[0].CoverageComplete || rows[0].Unresolved != 1 ||
			rows[0].Resources != 1 || rows[0].Error != "" || rows[0].Gating != 0 {
			t.Fatal(rows)
		}
		if publish {
			var scan model.ScanReport
			if err := json.Unmarshal(readFile(t, filepath.Join(reports, rows[0].ReportFile)), &scan); err != nil {
				t.Fatal(err)
			}
			if scan.Summary.CoverageComplete || scan.Summary.AnalysisExitCode != 0 ||
				len(scan.Resources) != 1 || len(scan.Coverage.UnresolvedRegistrations) != 1 {
				t.Fatal(scan)
			}
		}
	}
}

type leadsAnalyzer struct{ fakeAnalyzer }

func (a *leadsAnalyzer) Analyze(ctx context.Context, s *ingest.Snapshot) (opengrep.Result, error) {
	result, err := a.fakeAnalyzer.Analyze(ctx, s)
	if err != nil {
		return result, err
	}
	for _, file := range s.Files {
		switch file {
		case "exec.py":
			result.Matches = append(result.Matches, opengrep.SinkMatch{RuleID: "exec", Span: model.Location{
				Path: file, StartLine: 6, EndLine: 6, StartColumn: 5, EndColumn: 35,
			}})
		case "partial.ts":
			result.Matches = append(result.Matches,
				opengrep.SinkMatch{RuleID: "cmd-exec", Span: model.Location{
					Path: file, StartLine: 4, EndLine: 4, StartColumn: 12, EndColumn: 15,
				}, TaintedParameter: "cmd"},
				opengrep.SinkMatch{RuleID: "ssrf-url", Span: model.Location{
					Path: file, StartLine: 5, EndLine: 5, StartColumn: 9, EndColumn: 12,
				}, TaintedParameter: "url"},
			)
		case "one_lead.ts":
			result.Matches = append(result.Matches, opengrep.SinkMatch{RuleID: "fs-read", Span: model.Location{
				Path: file, StartLine: 4, EndLine: 4, StartColumn: 19, EndColumn: 23,
			}, TaintedParameter: "path"})
		}
	}
	return result, nil
}

func TestSweepUnattributedLeadsRanking(t *testing.T) {
	root := t.TempDir()
	// 1. Repo with a low-severity finding (ranks #1, ahead of all lead-only repos).
	writeFile(t, filepath.Join(root, "d-finding", "server.py"), strings.Replace(hello, "Say hello.", "Say\u202ehello.", 1))
	// 2. Partial repo with 2 unattributed leads (ranks #2).
	writeFile(t, filepath.Join(root, "z-two-leads", "partial.ts"), "import 'mcp-framework';\nimport { execSync } from 'node:child_process';\nfunction run(cmd: string, url: string) {\n  execSync(cmd);\n  fetch(url);\n}\n")
	// 3. Partial repo with 1 unattributed lead (ranks #3).
	writeFile(t, filepath.Join(root, "a-one-lead", "one_lead.ts"), "import 'mcp-framework';\nimport * as fs from 'node:fs';\nfunction read(path: string) {\n  fs.readFileSync(path);\n}\n")
	// 4. Repo with unannotated structural sinks and 0 leads (ranks #4).
	writeFile(t, filepath.Join(root, "b-unannotated", "exec.py"), "from mcp.server.fastmcp import FastMCP\nimport subprocess\napp=FastMCP()\n@app.tool()\ndef execute():\n    subprocess.run(['echo', 'hi'])\n")
	// 5. Clean complete repo (ranks #5).
	writeFile(t, filepath.Join(root, "c-clean", "server.py"), hello)

	var baselineJSON, baselineTable []byte
	for _, workers := range []string{"1", "4"} {
		out := t.TempDir()
		dest := filepath.Join(out, "summary.json")
		var stdout, stderr bytes.Buffer
		a := &leadsAnalyzer{}
		// Use --fail-on=critical so the High finding on d-finding does not exit 1,
		// confirming leads alone leave sweep exit code at 0 too.
		code := run(t.Context(), []string{root, "--workers", workers, "--fail-on", "critical", "--json", dest}, &stdout, &stderr, a)
		if code != 0 {
			t.Fatalf("exit %d: %s", code, &stderr)
		}
		rows := readRows(t, dest)
		wantOrder := []string{"d-finding", "z-two-leads", "a-one-lead", "b-unannotated", "c-clean"}
		wantLeads := []int{0, 2, 1, 0, 0}
		if len(rows) != len(wantOrder) {
			t.Fatalf("rows: %+v", rows)
		}
		for i, row := range rows {
			if row.Repository != wantOrder[i] || row.UnattributedLeads != wantLeads[i] {
				t.Fatalf("row[%d] = %+v, want repo=%s leads=%d", i, row, wantOrder[i], wantLeads[i])
			}
		}
		if !strings.Contains(stdout.String(), "Leads") {
			t.Fatalf("table missing Leads column:\n%s", &stdout)
		}
		raw := readFile(t, dest)
		if workers == "1" {
			baselineJSON = raw
			baselineTable = stdout.Bytes()
		} else if !bytes.Equal(raw, baselineJSON) || !bytes.Equal(stdout.Bytes(), baselineTable) {
			t.Fatal("ranking depends on worker count")
		}
	}
}
