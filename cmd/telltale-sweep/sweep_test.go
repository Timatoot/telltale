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
	if err != nil || len(entries) != 2 || string(readFile(t, dest)) != "existing aggregate" {
		t.Fatalf("aggregate rollback or completed reports failed: %v, %v", entries, err)
	}
	var completed model.ScanReport
	if err := json.Unmarshal(readFile(t, previous), &completed); err != nil || completed.SchemaVersion != model.SchemaVersion {
		t.Fatalf("completed canonical report was not preserved: %v", err)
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

func TestHelperCallSummaryDeduplicates(t *testing.T) {
	t.Parallel()
	scan := model.ScanReport{Coverage: model.Coverage{AnalysisLimits: model.AnalysisLimits{
		CrossFileHelperCalls: []model.HelperCall{
			{ToolID: "py:a.py:t", CalleeModule: "b.py"},
			{ToolID: "py:a.py:t", CalleeModule: "a.py"},
			{ToolID: "py:a.py:t", CalleeModule: "b.py"},
		},
	}}}
	row := newSummary("fixture", 0)
	row.summarize(&scan)
	if row.HelperCalls != 2 {
		t.Fatalf("HelperCalls = %d, want 2", row.HelperCalls)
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
	// retains completed reports if final publication encounters a broken stdout pipe.
	symRepos := filepath.Join(base, "host-link", "repos")
	rollbackParent := filepath.Join(base, "new-parent")
	rollbackOut := filepath.Join(rollbackParent, "reports")
	dest := filepath.Join(base, "summary.json")
	if code := run(t.Context(), []string{symRepos, "--json", dest, "--out-dir", rollbackOut}, brokenConsole{}, io.Discard, &fakeAnalyzer{}); code != 2 {
		t.Fatalf("rollback exit %d", code)
	}
	if entries, err := os.ReadDir(rollbackOut); err != nil || len(entries) != 1 {
		t.Fatalf("completed report was not preserved: %v, %v", entries, err)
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

func TestSweepInterfileFlag(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name      string
		args      []string
		wantMode  interfileMode
		wantAudit bool
	}{
		{name: "omitted defaults to auto", args: []string{"paths"}, wantMode: interfileAuto, wantAudit: false},
		{name: "bare flag after path", args: []string{"paths", "--interfile"}, wantMode: interfileOn, wantAudit: true},
		{name: "bare flag before path", args: []string{"--interfile", "paths"}, wantMode: interfileOn, wantAudit: true},
		{name: "true", args: []string{"paths", "--interfile=true"}, wantMode: interfileOn, wantAudit: true},
		{name: "on", args: []string{"paths", "--interfile=on"}, wantMode: interfileOn, wantAudit: true},
		{name: "false", args: []string{"paths", "--interfile=false"}, wantMode: interfileOff, wantAudit: false},
		{name: "off", args: []string{"paths", "--interfile=off"}, wantMode: interfileOff, wantAudit: false},
		{name: "auto", args: []string{"paths", "--interfile=auto"}, wantMode: interfileAuto, wantAudit: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := parse(tc.args)
			if err != nil {
				t.Fatalf("parse(%v) unexpected error: %v", tc.args, err)
			}
			if cfg.interfile != tc.wantMode || cfg.audit.Interfile != tc.wantAudit || cfg.targets != "paths" {
				t.Fatalf("parse(%v) = mode=%q audit.Interfile=%v targets=%q", tc.args, cfg.interfile, cfg.audit.Interfile, cfg.targets)
			}
		})
	}
	for _, bad := range [][]string{{"paths", "--interfile=bogus"}, {"paths", "--interfile="}} {
		var stdout, stderr bytes.Buffer
		if code := run(t.Context(), bad, &stdout, &stderr, nil); code != 2 || stdout.Len() != 0 || stderr.Len() == 0 {
			t.Fatalf("run(%v): exit=%d stdout=%q stderr=%q", bad, code, &stdout, &stderr)
		}
	}
	var stdout, stderr bytes.Buffer
	if code := run(t.Context(), []string{"--help"}, &stdout, &stderr, nil); code != 0 ||
		!strings.Contains(stdout.String(), "--interfile=auto|on|off") ||
		!strings.Contains(stdout.String(), "(default auto)") {
		t.Fatalf("help output missing tri-state interfile docs: exit=%d stdout=%q stderr=%q", code, &stdout, &stderr)
	}
}

type callbackAnalyzer struct {
	starts        atomic.Int32
	calls         atomic.Int32
	failPreflight bool
	analyze       func(ctx context.Context, snap *ingest.Snapshot) (opengrep.Result, error)
}

func (a *callbackAnalyzer) Preflight(context.Context) (string, error) {
	a.starts.Add(1)
	if a.failPreflight {
		return "", errors.New("interfile preflight unsupported")
	}
	return "2.0.0", nil
}

func (a *callbackAnalyzer) Analyze(ctx context.Context, snap *ingest.Snapshot) (opengrep.Result, error) {
	a.calls.Add(1)
	if a.analyze != nil {
		return a.analyze(ctx, snap)
	}
	return opengrep.Result{}, nil
}

type snapStamp struct {
	dir string
	ino uint64
}

func snapshotStamp(t *testing.T, snap *ingest.Snapshot) snapStamp {
	t.Helper()
	info, err := os.Stat(snap.Dir())
	if err != nil {
		t.Fatalf("stat snapshot dir %q: %v", snap.Dir(), err)
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		t.Fatalf("expected *syscall.Stat_t for %q", snap.Dir())
	}
	return snapStamp{dir: snap.Dir(), ino: st.Ino}
}

const helperServer = "from mcp.server.fastmcp import FastMCP\napp = FastMCP()\n@app.tool()\ndef run(cmd: str, dispatch):\n    \"\"\"Run command.\"\"\"\n    return dispatch[cmd](cmd)\n"

func TestSweepAutoInterfileEscalationAndSnapshotReuse(t *testing.T) {
	root := t.TempDir()
	repos := filepath.Join(root, "repos")
	scratch := t.TempDir()
	t.Setenv("TMPDIR", scratch)

	writeFile(t, filepath.Join(repos, "a-no-helper", "server.py"), hello)
	writeFile(t, filepath.Join(repos, "b-with-helper", "helper_server.py"), helperServer)

	var mu sync.Mutex
	intraStamps := map[string]snapStamp{}
	interStamps := map[string]snapStamp{}

	intra := &callbackAnalyzer{
		analyze: func(_ context.Context, snap *ingest.Snapshot) (opengrep.Result, error) {
			stamp := snapshotStamp(t, snap)
			mu.Lock()
			if slices.Contains(snap.Files, "helper_server.py") {
				intraStamps["b-with-helper"] = stamp
			} else {
				intraStamps["a-no-helper"] = stamp
			}
			mu.Unlock()
			return opengrep.Result{}, nil
		},
	}
	inter := &callbackAnalyzer{
		analyze: func(_ context.Context, snap *ingest.Snapshot) (opengrep.Result, error) {
			stamp := snapshotStamp(t, snap)
			mu.Lock()
			if slices.Contains(snap.Files, "helper_server.py") {
				interStamps["b-with-helper"] = stamp
			} else {
				interStamps["a-no-helper"] = stamp
			}
			mu.Unlock()
			if slices.Contains(snap.Files, "helper_server.py") {
				return opengrep.Result{Matches: []opengrep.SinkMatch{{
					RuleID:           "cmd-exec",
					Span:             model.Location{Path: "helper_server.py", StartLine: 6, EndLine: 6, StartColumn: 26, EndColumn: 29},
					TaintedParameter: "cmd",
				}}}, nil
			}
			return opengrep.Result{}, nil
		},
	}

	out := t.TempDir()
	dest := filepath.Join(out, "summary.json")
	reports := filepath.Join(out, "reports")
	var stdout, stderr bytes.Buffer
	code := runWithAnalyzers(t.Context(), []string{repos, "--workers", "2", "--json", dest, "--out-dir", reports}, &stdout, &stderr, sweepAnalyzers{intra: intra, inter: inter})
	if code != 1 {
		t.Fatalf("auto escalation exit=%d want 1, stderr=%s", code, &stderr)
	}
	if intra.starts.Load() != 1 || inter.starts.Load() != 1 {
		t.Fatalf("preflights: intra=%d inter=%d", intra.starts.Load(), inter.starts.Load())
	}
	if intra.calls.Load() != 2 || inter.calls.Load() != 1 {
		t.Fatalf("calls: intra=%d (want 2) inter=%d (want 1)", intra.calls.Load(), inter.calls.Load())
	}
	if _, escalatedNoHelper := interStamps["a-no-helper"]; escalatedNoHelper {
		t.Fatal("repo with HelperCalls == 0 unexpectedly invoked Pass 2")
	}
	if intraStamps["b-with-helper"] != interStamps["b-with-helper"] || intraStamps["b-with-helper"].dir == "" {
		t.Fatalf("Pass 2 did not reuse Pass-1 snapshot: pass1=%+v pass2=%+v", intraStamps["b-with-helper"], interStamps["b-with-helper"])
	}

	rows := readRows(t, dest)
	if len(rows) != 2 {
		t.Fatalf("rows: %+v", rows)
	}
	// b-with-helper has 1 High CMD-INJECTION finding from Pass 2 so it ranks first.
	if rows[0].Repository != "b-with-helper" || !rows[0].InterfileEnabled || rows[0].InterfileFallback != "" ||
		rows[0].BySeverity[model.High] != 1 || rows[0].Gating != 1 || rows[0].Error != "" {
		t.Fatalf("unexpected escalated row: %+v", rows[0])
	}
	if rows[1].Repository != "a-no-helper" || rows[1].InterfileEnabled || rows[1].InterfileFallback != "" ||
		rows[1].Gating != 0 || rows[1].Error != "" {
		t.Fatalf("unexpected intrafile-only row: %+v", rows[1])
	}
	var escalatedReport, intraReport model.ScanReport
	if err := json.Unmarshal(readFile(t, filepath.Join(reports, rows[0].ReportFile)), &escalatedReport); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(readFile(t, filepath.Join(reports, rows[1].ReportFile)), &intraReport); err != nil {
		t.Fatal(err)
	}
	if !escalatedReport.Tool.InterfileEnabled || len(escalatedReport.Findings) != 1 || escalatedReport.Findings[0].ID != "CMD-INJECTION" {
		t.Fatalf("unexpected escalated per-repo report: %+v", escalatedReport)
	}
	if intraReport.Tool.InterfileEnabled || len(intraReport.Findings) != 0 {
		t.Fatalf("unexpected intrafile per-repo report: %+v", intraReport)
	}
	table := stdout.String()
	if !strings.Contains(table, "Interfile") || !strings.Contains(table, "yes") || !strings.Contains(table, "no") {
		t.Fatalf("table missing Interfile column/values:\n%s", table)
	}
	if entries, err := os.ReadDir(scratch); err != nil || len(entries) != 0 {
		t.Fatalf("leaked temp snapshots: %v, %v", entries, err)
	}

	// Explicit --interfile=off skips interfile preflight and Pass 2 even when HelperCalls > 0.
	intraOff := &callbackAnalyzer{}
	interOff := &callbackAnalyzer{failPreflight: true}
	outOff := t.TempDir()
	destOff := filepath.Join(outOff, "summary.json")
	if code := runWithAnalyzers(t.Context(), []string{repos, "--interfile=off", "--json", destOff}, io.Discard, io.Discard, sweepAnalyzers{intra: intraOff, inter: interOff}); code != 0 {
		t.Fatalf("--interfile=off exit=%d", code)
	}
	if intraOff.starts.Load() != 1 || intraOff.calls.Load() != 2 || interOff.starts.Load() != 0 || interOff.calls.Load() != 0 {
		t.Fatalf("--interfile=off counts: intra=(%d,%d) inter=(%d,%d)", intraOff.starts.Load(), intraOff.calls.Load(), interOff.starts.Load(), interOff.calls.Load())
	}

	// Explicit --interfile=on runs interfile directly without calling intra.
	intraOn := &callbackAnalyzer{failPreflight: true}
	interOn := &callbackAnalyzer{analyze: inter.analyze}
	outOn := t.TempDir()
	destOn := filepath.Join(outOn, "summary.json")
	if code := runWithAnalyzers(t.Context(), []string{repos, "--interfile=on", "--json", destOn}, io.Discard, io.Discard, sweepAnalyzers{intra: intraOn, inter: interOn}); code != 1 {
		t.Fatalf("--interfile=on exit=%d", code)
	}
	if intraOn.starts.Load() != 0 || intraOn.calls.Load() != 0 || interOn.starts.Load() != 1 || interOn.calls.Load() != 2 {
		t.Fatalf("--interfile=on counts: intra=(%d,%d) inter=(%d,%d)", intraOn.starts.Load(), intraOn.calls.Load(), interOn.starts.Load(), interOn.calls.Load())
	}
	for _, r := range readRows(t, destOn) {
		if !r.InterfileEnabled || r.InterfileFallback != "" {
			t.Fatalf("--interfile=on row: %+v", r)
		}
	}
}

func TestSweepAutoInterfileFallbackAndCancel(t *testing.T) {
	t.Run("pass2 timeout falls back to clean pass1 with exit 0", func(t *testing.T) {
		root := t.TempDir()
		scratch := t.TempDir()
		t.Setenv("TMPDIR", scratch)
		writeFile(t, filepath.Join(root, "repos", "slow-inter", "server.py"), helperServer)

		intra := &callbackAnalyzer{}
		inter := &callbackAnalyzer{
			analyze: func(ctx context.Context, _ *ingest.Snapshot) (opengrep.Result, error) {
				<-ctx.Done()
				return opengrep.Result{}, ctx.Err()
			},
		}
		out := t.TempDir()
		dest := filepath.Join(out, "summary.json")
		reports := filepath.Join(out, "reports")
		var stdout, stderr bytes.Buffer
		code := runWithAnalyzers(t.Context(), []string{
			filepath.Join(root, "repos"), "--per-repo-timeout", "200ms", "--json", dest, "--out-dir", reports,
		}, &stdout, &stderr, sweepAnalyzers{intra: intra, inter: inter})
		if code != 0 {
			t.Fatalf("timeout fallback exit=%d want 0, stderr=%s", code, &stderr)
		}
		rows := readRows(t, dest)
		if len(rows) != 1 || rows[0].Error != "" || rows[0].InterfileEnabled || rows[0].InterfileFallback != "timeout" || rows[0].HelperCalls != 1 {
			t.Fatalf("unexpected timeout fallback row: %+v", rows)
		}
		if !strings.Contains(stdout.String(), "fallback:timeout") {
			t.Fatalf("table missing fallback:timeout:\n%s", &stdout)
		}
		var reportCopy model.ScanReport
		if err := json.Unmarshal(readFile(t, filepath.Join(reports, rows[0].ReportFile)), &reportCopy); err != nil {
			t.Fatal(err)
		}
		if reportCopy.Tool.InterfileEnabled || reportCopy.Coverage.ToolsDiscovered != 1 {
			t.Fatalf("unexpected fallback per-repo report: %+v", reportCopy)
		}
		if entries, err := os.ReadDir(scratch); err != nil || len(entries) != 0 {
			t.Fatalf("leaked temp snapshots: %v, %v", entries, err)
		}
	})

	t.Run("pass2 timeout preserves pass1 gating findings with exit 1", func(t *testing.T) {
		root := t.TempDir()
		gatingHelper := strings.Replace(helperServer, "Run command.", "Run\u202ecommand.", 1)
		writeFile(t, filepath.Join(root, "repos", "gating-inter", "server.py"), gatingHelper)

		intra := &callbackAnalyzer{}
		inter := &callbackAnalyzer{
			analyze: func(ctx context.Context, _ *ingest.Snapshot) (opengrep.Result, error) {
				<-ctx.Done()
				return opengrep.Result{}, ctx.Err()
			},
		}
		out := t.TempDir()
		dest := filepath.Join(out, "summary.json")
		code := runWithAnalyzers(t.Context(), []string{
			filepath.Join(root, "repos"), "--per-repo-timeout", "200ms", "--json", dest,
		}, io.Discard, io.Discard, sweepAnalyzers{intra: intra, inter: inter})
		if code != 1 {
			t.Fatalf("gating timeout fallback exit=%d want 1", code)
		}
		rows := readRows(t, dest)
		if len(rows) != 1 || rows[0].Error != "" || rows[0].InterfileEnabled || rows[0].InterfileFallback != "timeout" || rows[0].Gating != 1 {
			t.Fatalf("unexpected gating fallback row: %+v", rows)
		}
	})

	t.Run("pass2 engine-reported timeout diagnostic falls back to pass1 and preserves gating finding", func(t *testing.T) {
		root := t.TempDir()
		scratch := t.TempDir()
		t.Setenv("TMPDIR", scratch)
		const serverSrc = "from mcp.server.fastmcp import FastMCP\nimport subprocess\napp = FastMCP()\n@app.tool()\ndef run(cmd: str, dispatch):\n    \"\"\"Run command.\"\"\"\n    subprocess.run(cmd, shell=True)\n    return dispatch[cmd](cmd)\n"
		writeFile(t, filepath.Join(root, "repos", "engine-timeout", "server.py"), serverSrc)

		intra := &callbackAnalyzer{
			analyze: func(_ context.Context, _ *ingest.Snapshot) (opengrep.Result, error) {
				return opengrep.Result{Matches: []opengrep.SinkMatch{{
					RuleID:           "cmd-exec",
					Span:             model.Location{Path: "server.py", StartLine: 7, EndLine: 7, StartColumn: 20, EndColumn: 23},
					TaintedParameter: "cmd",
				}}}, nil
			},
		}
		inter := &callbackAnalyzer{
			analyze: func(_ context.Context, _ *ingest.Snapshot) (opengrep.Result, error) {
				return opengrep.Result{
					ParseErrors: []model.ParseError{{
						Path:   "server.py",
						Engine: string(model.SourceOpengrep),
						Reason: "Timeout",
					}},
				}, nil
			},
		}
		out := t.TempDir()
		dest := filepath.Join(out, "summary.json")
		reports := filepath.Join(out, "reports")
		var stdout, stderr bytes.Buffer
		code := runWithAnalyzers(t.Context(), []string{
			filepath.Join(root, "repos"), "--json", dest, "--out-dir", reports,
		}, &stdout, &stderr, sweepAnalyzers{intra: intra, inter: inter})
		if code != 1 {
			t.Fatalf("engine timeout fallback exit=%d want 1, stderr=%s", code, &stderr)
		}
		rows := readRows(t, dest)
		if len(rows) != 1 || rows[0].Error != "" || rows[0].InterfileEnabled || rows[0].InterfileFallback != "timeout" ||
			rows[0].Gating != 1 || rows[0].ParseErrors != 0 {
			t.Fatalf("unexpected engine timeout fallback row: %+v", rows)
		}
		if !strings.Contains(stdout.String(), "fallback:timeout") {
			t.Fatalf("table missing fallback:timeout:\n%s", &stdout)
		}
		var saved model.ScanReport
		if err := json.Unmarshal(readFile(t, filepath.Join(reports, rows[0].ReportFile)), &saved); err != nil {
			t.Fatal(err)
		}
		if saved.Tool.InterfileEnabled || !saved.Summary.CoverageComplete ||
			len(saved.Findings) != 1 || saved.Findings[0].ID != "CMD-INJECTION" {
			t.Fatalf("saved fallback report lost original pass-1 finding: %+v", saved)
		}
		if entries, err := os.ReadDir(scratch); err != nil || len(entries) != 0 {
			t.Fatalf("leaked temp snapshots: %v, %v", entries, err)
		}
	})

	t.Run("pass2 error and panic fall back cleanly to pass1", func(t *testing.T) {
		for _, tc := range []struct {
			name    string
			analyze func(context.Context, *ingest.Snapshot) (opengrep.Result, error)
		}{
			{
				name: "engine error",
				analyze: func(context.Context, *ingest.Snapshot) (opengrep.Result, error) {
					return opengrep.Result{}, errors.New("synthetic interfile OOM")
				},
			},
			{
				name: "engine panic",
				analyze: func(context.Context, *ingest.Snapshot) (opengrep.Result, error) {
					panic("synthetic interfile panic")
				},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				root := t.TempDir()
				scratch := t.TempDir()
				t.Setenv("TMPDIR", scratch)
				writeFile(t, filepath.Join(root, "repos", "err-inter", "server.py"), helperServer)

				out := t.TempDir()
				dest := filepath.Join(out, "summary.json")
				reports := filepath.Join(out, "reports")
				var stdout, stderr bytes.Buffer
				code := runWithAnalyzers(t.Context(), []string{
					filepath.Join(root, "repos"), "--json", dest, "--out-dir", reports,
				}, &stdout, &stderr, sweepAnalyzers{
					intra: &callbackAnalyzer{},
					inter: &callbackAnalyzer{analyze: tc.analyze},
				})
				if code != 0 {
					t.Fatalf("error fallback exit=%d want 0, stderr=%s", code, &stderr)
				}
				rows := readRows(t, dest)
				if len(rows) != 1 || rows[0].Error != "" || rows[0].InterfileEnabled || rows[0].InterfileFallback != "error" {
					t.Fatalf("unexpected error fallback row: %+v", rows)
				}
				if !strings.Contains(stdout.String(), "fallback:error") {
					t.Fatalf("table missing fallback:error:\n%s", &stdout)
				}
				if strings.Contains(stdout.String(), "synthetic interfile") || strings.Contains(stderr.String(), "synthetic interfile") {
					t.Fatalf("leaked panic/error detail into console output")
				}
				if entries, err := os.ReadDir(scratch); err != nil || len(entries) != 0 {
					t.Fatalf("leaked temp snapshots: %v, %v", entries, err)
				}
			})
		}
	})

	t.Run("parent context cancellation during pass2 aborts with exit 2", func(t *testing.T) {
		root := t.TempDir()
		scratch := t.TempDir()
		t.Setenv("TMPDIR", scratch)
		writeFile(t, filepath.Join(root, "repos", "cancel-inter", "server.py"), helperServer)

		parentCtx, cancel := context.WithCancel(t.Context())
		defer cancel()
		started := make(chan struct{})
		inter := &callbackAnalyzer{
			analyze: func(ctx context.Context, _ *ingest.Snapshot) (opengrep.Result, error) {
				close(started)
				<-ctx.Done()
				return opengrep.Result{}, ctx.Err()
			},
		}
		go func() {
			<-started
			cancel()
		}()

		out := t.TempDir()
		dest := filepath.Join(out, "summary.json")
		reports := filepath.Join(out, "reports")
		var stdout, stderr bytes.Buffer
		code := runWithAnalyzers(parentCtx, []string{
			filepath.Join(root, "repos"), "--per-repo-timeout", "5s", "--json", dest, "--out-dir", reports,
		}, &stdout, &stderr, sweepAnalyzers{intra: &callbackAnalyzer{}, inter: inter})
		if code != 2 || stdout.Len() != 0 || stderr.Len() == 0 {
			t.Fatalf("parent cancel: exit=%d stdout=%q stderr=%q", code, &stdout, &stderr)
		}
		if _, err := os.Lstat(dest); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("summary unexpectedly published after parent cancel: %v", err)
		}
		if _, err := os.Lstat(reports); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("reports dir unexpectedly published after parent cancel: %v", err)
		}
		if entries, err := os.ReadDir(scratch); err != nil || len(entries) != 0 {
			t.Fatalf("leaked temp snapshots after parent cancel: %v, %v", entries, err)
		}
	})
}

func TestSweepInterfilePreflightModes(t *testing.T) {
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "repos", "sample", "server.py"), hello)
	repos := filepath.Join(root, "repos")

	for _, tc := range []struct {
		name            string
		args            []string
		wantCode        int
		wantIntraStarts int32
		wantInterStarts int32
		wantIntraCalls  int32
	}{
		{name: "auto fails closed when interfile preflight fails", args: []string{repos}, wantCode: 2, wantIntraStarts: 1, wantInterStarts: 1, wantIntraCalls: 0},
		{name: "on fails closed when interfile preflight fails", args: []string{repos, "--interfile=on"}, wantCode: 2, wantIntraStarts: 0, wantInterStarts: 1, wantIntraCalls: 0},
		{name: "bare --interfile fails closed", args: []string{repos, "--interfile"}, wantCode: 2, wantIntraStarts: 0, wantInterStarts: 1, wantIntraCalls: 0},
		{name: "off succeeds without interfile preflight", args: []string{repos, "--interfile=off"}, wantCode: 0, wantIntraStarts: 1, wantInterStarts: 0, wantIntraCalls: 1},
		{name: "false succeeds without interfile preflight", args: []string{repos, "--interfile=false"}, wantCode: 0, wantIntraStarts: 1, wantInterStarts: 0, wantIntraCalls: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			intra := &callbackAnalyzer{}
			inter := &callbackAnalyzer{failPreflight: true}
			var stdout, stderr bytes.Buffer
			code := runWithAnalyzers(t.Context(), tc.args, &stdout, &stderr, sweepAnalyzers{intra: intra, inter: inter})
			if code != tc.wantCode {
				t.Fatalf("exit=%d want %d, stderr=%s", code, tc.wantCode, &stderr)
			}
			if intra.starts.Load() != tc.wantIntraStarts || inter.starts.Load() != tc.wantInterStarts ||
				intra.calls.Load() != tc.wantIntraCalls || inter.calls.Load() != 0 {
				t.Fatalf("counts: intra=(%d,%d) inter=(%d,%d)", intra.starts.Load(), intra.calls.Load(), inter.starts.Load(), inter.calls.Load())
			}
		})
	}
}

type failingSweepWriter struct{}

func (failingSweepWriter) Write([]byte) (int, error) { return 0, errors.New("broken pipe") }

func TestDistinctAggregateAndOutputBoundaries(t *testing.T) {
	t.Parallel()
	base := t.TempDir()
	realDir := filepath.Join(base, "out")
	if err := os.Mkdir(realDir, 0o700); err != nil {
		t.Fatal(err)
	}
	aliasDir := filepath.Join(base, "alias")
	if err := os.Symlink(realDir, aliasDir); err != nil {
		t.Fatal(err)
	}

	if err := distinctAggregate(filepath.Join(realDir, "a.json"), ""); err != nil {
		t.Fatalf("empty aggregate rejected: %v", err)
	}
	if err := distinctAggregate(filepath.Join(realDir, "a.json"), filepath.Join(realDir, "b.json")); err != nil {
		t.Fatalf("distinct files rejected: %v", err)
	}
	if err := distinctAggregate(filepath.Join(realDir, "same.json"), filepath.Join(realDir, "same.json")); err == nil || !strings.Contains(err.Error(), "must be distinct") {
		t.Fatalf("direct collision err = %v, want distinct error", err)
	}
	if err := distinctAggregate(filepath.Join(realDir, "same.json"), filepath.Join(aliasDir, "same.json")); err == nil || !strings.Contains(err.Error(), "must be distinct") {
		t.Fatalf("symlink-aliased parent collision err = %v, want distinct error", err)
	}

	// mkdirAllTracked must fail cleanly when an ancestor component is an existing regular file.
	regularFile := filepath.Join(base, "notadir")
	if err := os.WriteFile(regularFile, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := mkdirAllTracked(filepath.Join(regularFile, "child"), 0o700); err == nil {
		t.Fatal("mkdirAllTracked succeeded beneath a regular file")
	}

	// Broken stdout on --help and --version must exit 2 (fatal error).
	for _, args := range [][]string{{"--help"}, {"--version"}} {
		var stderr bytes.Buffer
		if code := run(t.Context(), args, failingSweepWriter{}, &stderr, nil); code != 2 {
			t.Fatalf("run(%v) with broken stdout = %d, want 2 (stderr=%s)", args, code, &stderr)
		}
	}
}

func TestSweepInterfileOnOpengrepTimeoutAndOOM(t *testing.T) {
	const serverSrc = "from mcp.server.fastmcp import FastMCP\napp = FastMCP()\n@app.tool()\ndef ping(name: str):\n    \"\"\"Ping.\"\"\"\n    return name\n"
	for _, tc := range []struct {
		name      string
		reason    string
		wantError string
	}{
		{"timeout diagnostic", "Timeout", "timeout"},
		{"oom diagnostic", "OutOfMemory", "static audit failed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			writeFile(t, filepath.Join(root, "repos", "target", "server.py"), serverSrc)
			inter := &callbackAnalyzer{
				analyze: func(_ context.Context, _ *ingest.Snapshot) (opengrep.Result, error) {
					return opengrep.Result{
						ParseErrors: []model.ParseError{{
							Path:   "server.py",
							Engine: string(model.SourceOpengrep),
							Reason: tc.reason,
						}},
					}, nil
				},
			}
			dest := filepath.Join(t.TempDir(), "summary.json")
			var stdout, stderr bytes.Buffer
			code := runWithAnalyzers(t.Context(), []string{
				filepath.Join(root, "repos"), "--interfile=on", "--json", dest,
			}, &stdout, &stderr, sweepAnalyzers{intra: &callbackAnalyzer{}, inter: inter})
			if code != 2 {
				t.Fatalf("--interfile=on %s exit = %d, want 2 (stderr=%s)", tc.name, code, &stderr)
			}
			rows := readRows(t, dest)
			if len(rows) != 1 || rows[0].Error != tc.wantError {
				t.Fatalf("unexpected row for %s: %+v", tc.name, rows)
			}
		})
	}

	t.Run("auto pass2 OOM diagnostic falls back to pass1", func(t *testing.T) {
		root := t.TempDir()
		const helperSrc = "from mcp.server.fastmcp import FastMCP\nimport subprocess\napp = FastMCP()\n@app.tool()\ndef run(cmd: str, dispatch):\n    \"\"\"Run command.\"\"\"\n    subprocess.run(cmd, shell=True)\n    return dispatch[cmd](cmd)\n"
		writeFile(t, filepath.Join(root, "repos", "oom-fallback", "server.py"), helperSrc)
		intra := &callbackAnalyzer{
			analyze: func(_ context.Context, _ *ingest.Snapshot) (opengrep.Result, error) {
				return opengrep.Result{Matches: []opengrep.SinkMatch{{
					RuleID:           "cmd-exec",
					Span:             model.Location{Path: "server.py", StartLine: 7, EndLine: 7, StartColumn: 20, EndColumn: 23},
					TaintedParameter: "cmd",
				}}}, nil
			},
		}
		inter := &callbackAnalyzer{
			analyze: func(_ context.Context, _ *ingest.Snapshot) (opengrep.Result, error) {
				return opengrep.Result{
					ParseErrors: []model.ParseError{{
						Path:   "server.py",
						Engine: string(model.SourceOpengrep),
						Reason: "OutOfMemory",
					}},
				}, nil
			},
		}
		dest := filepath.Join(t.TempDir(), "summary.json")
		var stdout, stderr bytes.Buffer
		code := runWithAnalyzers(t.Context(), []string{
			filepath.Join(root, "repos"), "--json", dest,
		}, &stdout, &stderr, sweepAnalyzers{intra: intra, inter: inter})
		if code != 1 {
			t.Fatalf("auto pass2 OOM fallback exit = %d, want 1 (stderr=%s)", code, &stderr)
		}
		rows := readRows(t, dest)
		if len(rows) != 1 || rows[0].Error != "" || rows[0].InterfileFallback != "error" || rows[0].Gating != 1 {
			t.Fatalf("unexpected auto pass2 OOM fallback row: %+v", rows)
		}
	})
}

func TestSweepDistinguishesStructuredDiagnosticsFromProcessFailures(t *testing.T) {
	root := t.TempDir()
	targets := filepath.Join(root, "targets")
	for repo, file := range map[string]string{
		"a-overflow-exit0": "overflow_exit0.py",
		"b-overflow-exit3": "overflow_exit3.py",
		"c-clean":          "clean.py",
		"d-malformed":      "malformed.py",
		"e-missing-arrays": "missing.py",
		"f-fatal-exit":     "fatal.py",
		"g-killed":         "killed.py",
		"h-timeout":        "timeout.py",
	} {
		writeFile(t, filepath.Join(targets, repo, file), "print('fixture')\n")
	}

	dir := t.TempDir()
	script := `#!/bin/sh
set -eu
if [ "$1" = "--version" ]; then
    echo 2.0.0
    exit 0
fi
[ "$1" = scan ]
target=""
for arg in "$@"; do
    target="$arg"
done
if [ -f "$target/selftest_fixture.py" ]; then
    printf '{"results":[{"check_id":"rules.python.fs-read","path":"selftest_fixture.py","start":{"line":2,"col":15},"end":{"line":2,"col":19}},{"check_id":"rules.typescript.fs-read","path":"selftest_fixture.ts","start":{"line":4,"col":28},"end":{"line":4,"col":32}},{"check_id":"rules.typescript.fs-read","path":"selftest_fixture.js","start":{"line":4,"col":28},"end":{"line":4,"col":32}}],"errors":[],"paths":{"scanned":["%s/selftest_fixture.js","selftest_fixture.py","%s/selftest_fixture.ts"]}}' "$target" "$target"
    exit 0
fi
if [ -f "$target/overflow_exit0.py" ]; then
    printf '{"results":[],"paths":{"scanned":["%s/overflow_exit0.py"]},"errors":[{"path":"%s/overflow_exit0.py","type":"Stack overflow","message":"synthetic recursion"}]}' "$target" "$target"
    exit 0
fi
if [ -f "$target/overflow_exit3.py" ]; then
    printf '{"results":[],"paths":{"scanned":["%s/overflow_exit3.py"]},"errors":[{"path":"%s/overflow_exit3.py","type":"Stack overflow","message":"synthetic recursion"},{"type":"SemgrepWarning","level":"warn","message":"SemgrepWarning: interfile preprocess: 2 scan target(s) absent from the interfile graph for Python under /tmp/snapshot"}]}' "$target" "$target"
    exit 3
fi
if [ -f "$target/clean.py" ]; then
    printf '{"results":[],"paths":{"scanned":["%s/clean.py"]},"errors":[]}' "$target"
    exit 0
fi
if [ -f "$target/malformed.py" ]; then
    printf '{'
    exit 3
fi
if [ -f "$target/missing.py" ]; then
    printf '{"results":[],"errors":[]}'
    exit 0
fi
if [ -f "$target/fatal.py" ]; then
    printf '{"results":[],"paths":{"scanned":["%s/fatal.py"]},"errors":[{"path":"%s/fatal.py","type":"Stack overflow"}]}' "$target" "$target"
    exit 5
fi
if [ -f "$target/killed.py" ]; then
    printf '{"results":[],"paths":{"scanned":["%s/killed.py"]},"errors":[{"path":"%s/killed.py","type":"Stack overflow"}]}' "$target" "$target"
    kill -9 $$
fi
if [ -f "$target/timeout.py" ]; then
    exec sleep 30
fi
exit 9
`
	writeFile(t, filepath.Join(dir, "opengrep"), script)
	if err := syscall.Chmod(filepath.Join(dir, "opengrep"), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))

	out := t.TempDir()
	dest := filepath.Join(out, "summary.json")
	reports := filepath.Join(out, "reports")
	var stdout, stderr bytes.Buffer
	code := runWithAnalyzers(t.Context(), []string{
		targets, "--interfile=off", "--workers", "2", "--per-repo-timeout", "700ms",
		"--json", dest, "--out-dir", reports, "--no-color",
	}, &stdout, &stderr, sweepAnalyzers{})
	if code != 2 {
		t.Fatalf("exit=%d stderr=%q", code, &stderr)
	}

	rows := readRows(t, dest)
	if len(rows) != 8 {
		t.Fatalf("rows: %+v", rows)
	}
	byName := make(map[string]repoSummary, len(rows))
	for _, row := range rows {
		byName[row.Repository] = row
	}
	for _, tc := range []struct {
		name       string
		wantError  string
		status     string
		complete   bool
		parseErrs  int
		haveReport bool
	}{
		{"a-overflow-exit0", "", "partial", false, 1, true},
		{"b-overflow-exit3", "", "partial", false, 1, true},
		{"c-clean", "", "complete", true, 0, true},
		{"d-malformed", "static audit failed", "static audit failed", false, 0, false},
		{"e-missing-arrays", "static audit failed", "static audit failed", false, 0, false},
		{"f-fatal-exit", "static audit failed", "static audit failed", false, 0, false},
		{"g-killed", "static audit failed", "static audit failed", false, 0, false},
		{"h-timeout", "timeout", "timeout", false, 0, false},
	} {
		row, ok := byName[tc.name]
		if !ok {
			t.Fatalf("missing row for %s", tc.name)
		}
		if row.Error != tc.wantError || row.CoverageComplete != tc.complete || row.ParseErrors != tc.parseErrs ||
			(row.ReportFile != "") != tc.haveReport {
			t.Fatalf("unexpected row for %s: %+v", tc.name, row)
		}
		var line string
		for _, candidate := range strings.Split(stdout.String(), "\n") {
			if strings.Contains(candidate, tc.name) {
				line = candidate
				break
			}
		}
		if !strings.HasSuffix(strings.TrimSpace(line), tc.status) {
			t.Fatalf("table row for %s missing status %q: %q", tc.name, tc.status, line)
		}
	}
	if entries, err := os.ReadDir(reports); err != nil || len(entries) != 3 {
		t.Fatalf("published reports = %v, %v; want 3", entries, err)
	}
	for _, want := range []string{"[partial]", "[complete]", "[timeout]", "[static audit failed]"} {
		if !strings.Contains(stderr.String(), want) {
			t.Fatalf("progress missing %s: %q", want, &stderr)
		}
	}

	for _, tc := range []struct {
		repo         string
		file         string
		reason       string
		complete     bool
		wantWarnings []model.EngineWarning
	}{
		{"a-overflow-exit0", "overflow_exit0.py", "Stack overflow", false, nil},
		{"b-overflow-exit3", "overflow_exit3.py", "Stack overflow", false, []model.EngineWarning{{
			Engine: "opengrep", Kind: "interfile_graph_excluded", Detail: "2 Python target(s) absent from interfile graph",
		}}},
		{"c-clean", "clean.py", "", true, nil},
	} {
		var saved model.ScanReport
		if err := json.Unmarshal(readFile(t, filepath.Join(reports, byName[tc.repo].ReportFile)), &saved); err != nil {
			t.Fatal(err)
		}
		var wantErrors []model.ParseError
		if tc.reason != "" {
			wantErrors = []model.ParseError{{Path: tc.file, Engine: "opengrep", Reason: tc.reason}}
		}
		if saved.Summary.CoverageComplete != tc.complete || !slices.Equal(saved.Coverage.ParseErrors, wantErrors) ||
			!slices.Equal(saved.Coverage.AnalysisLimits.EngineWarnings, tc.wantWarnings) {
			t.Fatalf("unexpected saved report for %s: %+v", tc.repo, saved)
		}
	}
}
