package audit

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Timatoot/telltale/internal/config"
	"github.com/Timatoot/telltale/internal/ingest"
	"github.com/Timatoot/telltale/internal/model"
	"github.com/Timatoot/telltale/internal/opengrep"
)

type stubAnalyzer struct {
	starts  int
	fail    bool
	analyze func(*ingest.Snapshot) opengrep.Result
}

func (s *stubAnalyzer) Preflight(context.Context) (string, error) { s.starts++; return "2.0.0", nil }
func (s *stubAnalyzer) Analyze(_ context.Context, snap *ingest.Snapshot) (opengrep.Result, error) {
	if s.fail {
		return opengrep.Result{}, errors.New("synthetic analysis failure")
	}
	if s.analyze != nil {
		return s.analyze(snap), nil
	}
	return opengrep.Result{}, nil
}

func TestSharedStaticPipeline(t *testing.T) {
	analyzer := &stubAnalyzer{}
	p, err := Preflight(t.Context(), analyzer)
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Config{RepoPath: t.TempDir(), Languages: []string{model.LangPython}, Interfile: true}
	scratch := t.TempDir()
	server := "from mcp.server.fastmcp import FastMCP\napp=FastMCP()\n@app.tool()\ndef hello():\n    \"\"\"hello\u202eworld\"\"\"\n    pass\n"
	if err := os.WriteFile(filepath.Join(cfg.RepoPath, "server.py"), []byte(server), 0600); err != nil {
		t.Fatal(err)
	}
	for _, threshold := range []string{"high", "critical"} {
		cfg.FailOn = threshold
		result, err := p.Scan(t.Context(), cfg, scratch)
		if err != nil {
			t.Fatal(err)
		}
		r := result.Report
		if r.SchemaVersion != model.SchemaVersion || r.Target.RepoName == "" ||
			r.Tool.OpengrepVersion != "2.0.0" || !r.Tool.InterfileEnabled ||
			r.Coverage.ToolsDiscovered != 1 || !slices.Equal(result.Snapshot.Files, []string{"server.py"}) ||
			len(r.Findings) != 1 || r.Findings[0].ID != "POISON-INVISIBLE-UNICODE" ||
			(r.Summary.AnalysisExitCode == 1) != (threshold == "high") {
			t.Fatalf("unexpected report: %+v", r)
		}
		if err := result.Snapshot.Close(); err != nil {
			t.Fatal(err)
		}
	}
	analyzer.fail = true
	if _, err := p.Scan(t.Context(), cfg, scratch); err == nil {
		t.Fatal("expected analyzer failure")
	}
	dirs, err := os.ReadDir(scratch)
	if err != nil || len(dirs) != 0 || analyzer.starts != 1 {
		t.Fatalf("remaining snapshots %v, err %v, preflight calls %d", dirs, err, analyzer.starts)
	}
}

func TestZeroSurfaceCoverageContract(t *testing.T) {
	p, err := Preflight(t.Context(), &stubAnalyzer{})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name     string
		files    map[string]string
		gaps     []model.UnresolvedRegistration
		surfaces int
	}{
		{name: "empty"},
		{name: "non-MCP", files: map[string]string{"app.py": "def hello(): return 'hello'\n"}},
		{
			name: "transport takes precedence over an SDK import",
			files: map[string]string{"app.py": "from mcp.server.fastmcp import FastMCP\n" +
				"app = FastMCP('local')\napp.run(transport='stdio')\n"},
			gaps: []model.UnresolvedRegistration{{Path: "app.py", Line: 3, Reason: "transport_without_surfaces"}},
		},
		{
			name: "promote file indicators across languages",
			files: map[string]string{
				"z.py": "import mcp.types\nimport fastmcp\n",
				"a.ts": "import '@cyanheads/mcp-ts-core';\nimport 'mcp-framework';\n" +
					"const methods = ['tools/list', 'tools/call'];\n",
			},
			gaps: []model.UnresolvedRegistration{
				{Path: "a.ts", Line: 1, Reason: "unsupported_mcp_framework"},
				{Path: "a.ts", Line: 2, Reason: "unsupported_mcp_framework"},
				{Path: "a.ts", Line: 3, Reason: "manual_jsonrpc_mcp_dispatch"},
				{Path: "z.py", Line: 1, Reason: "mcp_sdk_no_tools_extracted"},
			},
		},
		{
			name: "tool suppresses indicators from helper files",
			files: map[string]string{
				"app.py":    "from mcp.server.fastmcp import FastMCP\napp = FastMCP('local')\n@app.tool()\ndef hello(): return 'hello'\n",
				"helper.py": "from mcp.types import Tool\n",
			},
			surfaces: 1,
		},
		{
			name: "resource suppresses indicators",
			files: map[string]string{
				"app.py": "from mcp.server.fastmcp import FastMCP\napp = FastMCP('local')\n@app.resource('note://hello')\ndef hello(): return 'hello'\n",
			},
			surfaces: 1,
		},
		{
			name: "explicit gap takes precedence over indicators",
			files: map[string]string{
				"app.js":    "import '@modelcontextprotocol/sdk/types.js';\nunknownServer.registerTool('hello', {}, () => 1);",
				"manual.py": "'tools/list'\n'tools/call'\n",
			},
			gaps: []model.UnresolvedRegistration{{Path: "app.js", Line: 2, Reason: "unresolved_server_receiver"}},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := scanStaticFixture(t, p, tc.files)
			wantExit := 0
			if len(tc.gaps) > 0 {
				wantExit = 3
			}
			if r.Summary.CoverageComplete != (wantExit == 0) || r.Summary.AnalysisExitCode != wantExit ||
				r.Coverage.ToolsDiscovered+r.Coverage.ResourcesDiscovered != tc.surfaces ||
				!slices.Equal(r.Coverage.UnresolvedRegistrations, tc.gaps) || len(r.Coverage.ParseErrors) != 0 {
				t.Fatalf("coverage: %+v; summary: %+v", r.Coverage, r.Summary)
			}
		})
	}
}

func scanStaticFixture(t *testing.T, p Pipeline, files map[string]string) model.ScanReport {
	t.Helper()
	dir := t.TempDir()
	for path, source := range files {
		dest := filepath.Join(dir, path)
		if err := os.MkdirAll(filepath.Dir(dest), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(dest, []byte(source), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	cfg := config.Config{RepoPath: dir, Strict: true, FailOn: "critical"}
	result, err := p.Scan(t.Context(), cfg, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := result.Snapshot.Close(); err != nil {
		t.Fatal(err)
	}
	return result.Report
}

func TestScriptCoverageFiltering(t *testing.T) {
	p, err := Preflight(t.Context(), &stubAnalyzer{})
	if err != nil {
		t.Fatal(err)
	}
	files := map[string]string{
		"scripts/lint-mcp.ts":   "import '@modelcontextprotocol/sdk/types.js';\nunknown.registerTool('lint', {}, () => 1);",
		"pkg/scripts/check.ts":  "import 'mcp-framework';",
		"pkg/tests/broken.py":   "def broken(:\n",
		"scripts/check.spec.ts": "const = ;",
	}
	r := scanStaticFixture(t, p, files)
	if !r.Summary.CoverageComplete || r.Summary.AnalysisExitCode != 0 || r.Coverage.FilesScanned != 2 ||
		len(r.Coverage.UnresolvedRegistrations)+len(r.Coverage.ParseErrors)+len(r.Coverage.FilesSkipped) != 0 {
		t.Fatalf("coverage: %+v; summary: %+v", r.Coverage, r.Summary)
	}

	files["scripts/mcp_server.py"] = `from mcp.server.fastmcp import FastMCP
app = FastMCP('local')
@app.tool(description='Hello\u202eworld')
def hello(): return 'hello'
@app.tool(description='Ordinary text')
def plain(): return 'hello'
@app.resource('note://hello')
def note(): return 'hello'
app.run(transport='stdio')
`
	r = scanStaticFixture(t, p, files)
	const toolID = "py:scripts/mcp_server.py:hello"
	if !r.Summary.CoverageComplete || len(r.Inventory) != 2 || r.Inventory[0].ToolID != toolID ||
		len(r.Resources) != 1 || r.Resources[0].SourceLocation.Path != "scripts/mcp_server.py" ||
		len(r.Transports) != 1 || r.Transports[0].Location.Path != "scripts/mcp_server.py" ||
		len(r.Findings) != 1 || r.Findings[0].ID != "POISON-INVISIBLE-UNICODE" || r.Findings[0].ToolID != toolID {
		t.Fatalf("script surfaces and findings: %+v", r)
	}

	files["scripts.ts"] = files["scripts/lint-mcp.ts"]
	files["pkg/scripts-backup/check.ts"] = files["scripts/lint-mcp.ts"]
	files["scripts/broken.py"] = "def broken(:\n"
	r = scanStaticFixture(t, p, files)
	wantGaps := []model.UnresolvedRegistration{
		{Path: "pkg/scripts-backup/check.ts", Line: 2, Reason: "unresolved_server_receiver"},
		{Path: "scripts.ts", Line: 2, Reason: "unresolved_server_receiver"},
	}
	wantErrors := []model.ParseError{{Path: "scripts/broken.py", Engine: "tree-sitter", Reason: "syntax_error"}}
	if r.Summary.CoverageComplete || r.Summary.AnalysisExitCode != 3 ||
		!slices.Equal(r.Coverage.UnresolvedRegistrations, wantGaps) || !slices.Equal(r.Coverage.ParseErrors, wantErrors) {
		t.Fatalf("coverage: %+v; summary: %+v", r.Coverage, r.Summary)
	}
}

func TestZeroSurfaceIndicatorDeduplication(t *testing.T) {
	p, err := Preflight(t.Context(), &stubAnalyzer{})
	if err != nil {
		t.Fatal(err)
	}
	files := map[string]string{
		"a/scripts/lint-mcp.ts": "import '@cyanheads/mcp-ts-core';",
		"app.js":                "\nimport '@cyanheads/mcp-ts-core/helpers';\nimport '@cyanheads/mcp-ts-core';",
	}
	for i := range 49 {
		files[fmt.Sprintf("wrapper-%02d.ts", i)] = "import '@cyanheads/mcp-ts-core';"
	}
	r := scanStaticFixture(t, p, files)
	want := []model.UnresolvedRegistration{{Path: "app.js", Line: 2, Reason: "unsupported_mcp_framework"}}
	if r.Coverage.FilesScanned != 51 || !slices.Equal(r.Coverage.UnresolvedRegistrations, want) || r.Summary.AnalysisExitCode != 3 {
		t.Fatalf("coverage: %+v; summary: %+v", r.Coverage, r.Summary)
	}

	files["app.js"] += "\nimport 'mcp-framework/tools';\nimport 'mcp-framework';"
	r = scanStaticFixture(t, p, files)
	want = append(want, model.UnresolvedRegistration{Path: "app.js", Line: 4, Reason: "unsupported_mcp_framework"})
	if !slices.Equal(r.Coverage.UnresolvedRegistrations, want) {
		t.Fatalf("framework gaps: %+v, want %+v", r.Coverage.UnresolvedRegistrations, want)
	}

	files = map[string]string{
		"a.py": "\nimport mcp.types\nfrom mcp.types import Tool\n",
		"z.ts": "import '@modelcontextprotocol/sdk/types.js';",
	}
	for i := range 9 {
		files[fmt.Sprintf("sdk-%02d.py", i)] = "import mcp.types\n"
	}
	r = scanStaticFixture(t, p, files)
	want = []model.UnresolvedRegistration{{Path: "a.py", Line: 2, Reason: "mcp_sdk_no_tools_extracted"}}
	if r.Coverage.FilesScanned != 11 || !slices.Equal(r.Coverage.UnresolvedRegistrations, want) || r.Summary.AnalysisExitCode != 3 {
		t.Fatalf("coverage: %+v; summary: %+v", r.Coverage, r.Summary)
	}
}

func TestUnattributedLeadsPartialRepos(t *testing.T) {
	wantRules := []string{"cmd-arg-exec", "cmd-eval", "cmd-exec", "cmd-powershell-exec", "fs-delete-taint", "fs-read", "fs-write-taint", "sql-query", "ssrf-redirect-bypass"}
	// The generic SSRF match shares the redirect-bypass span and parameter.
	taintRules := append(slices.Clone(wantRules), "ssrf-url")
	structuralRules := []string{"exec", "fs-write", "fs-delete", "fs-overwrite", "network"}

	pySource := "import subprocess\ndef run(arg):\n    subprocess.check_output(arg)\n"
	tsSource := "import { execSync } from 'node:child_process';\nfunction run(arg: string) {\n  execSync(arg);\n}\n"

	makeMatches := func(path string, startCol, endCol int) []opengrep.SinkMatch {
		var matches []opengrep.SinkMatch
		for _, rule := range taintRules {
			matches = append(matches, opengrep.SinkMatch{
				RuleID:           rule,
				Span:             model.Location{Path: path, StartLine: 3, StartColumn: startCol, EndLine: 3, EndColumn: endCol},
				TaintedParameter: "arg",
			})
		}
		// Duplicate match on cmd-exec must deduplicate.
		matches = append(matches, opengrep.SinkMatch{
			RuleID:           "cmd-exec",
			Span:             model.Location{Path: path, StartLine: 3, StartColumn: startCol, EndLine: 3, EndColumn: endCol},
			TaintedParameter: "arg",
		})
		// Medium-severity fs-weak-guard must be excluded from high-confidence unattributed_leads.
		matches = append(matches, opengrep.SinkMatch{
			RuleID:           "fs-weak-guard",
			GuardReason:      "lexical_only_no_realpath",
			Span:             model.Location{Path: path, StartLine: 3, StartColumn: startCol, EndLine: 3, EndColumn: endCol},
			TaintedParameter: "arg",
		})
		// Structural non-taint rules must be excluded.
		for _, rule := range structuralRules {
			matches = append(matches, opengrep.SinkMatch{
				RuleID: rule,
				Span:   model.Location{Path: path, StartLine: 3, StartColumn: 1, EndLine: 3, EndColumn: 10},
			})
		}
		// Matches under scripts/ must be excluded.
		matches = append(matches, opengrep.SinkMatch{
			RuleID:           "cmd-exec",
			Span:             model.Location{Path: "scripts/helper.py", StartLine: 1, StartColumn: 1, EndLine: 1, EndColumn: 10},
			TaintedParameter: "arg",
		})
		matches = append(matches, opengrep.SinkMatch{
			RuleID:           "ssrf-url",
			Span:             model.Location{Path: "pkg/scripts/helper.ts", StartLine: 1, StartColumn: 1, EndLine: 1, EndColumn: 10},
			TaintedParameter: "arg",
		})
		return matches
	}

	for _, tc := range []struct {
		name       string
		files      map[string]string
		targetPath string
		startCol   int
		endCol     int
		wantCallee string
	}{
		{
			name: "unsupported_mcp_framework python",
			files: map[string]string{
				"app.py":            pySource + "import custom_mcp_wrapper\n",
				"scripts/helper.py": "x = 1\n",
			},
			targetPath: "app.py",
			startCol:   29,
			endCol:     32,
			wantCallee: "subprocess.check_output",
		},
		{
			name: "manual_jsonrpc_mcp_dispatch typescript",
			files: map[string]string{
				"app.ts":                tsSource + "const methods = ['tools/list', 'tools/call'];\n",
				"pkg/scripts/helper.ts": "const x = 1;\n",
			},
			targetPath: "app.ts",
			startCol:   12,
			endCol:     15,
			wantCallee: "node:child_process.execSync",
		},
		{
			name: "mcp_sdk_no_tools_extracted python",
			files: map[string]string{
				"app.py": pySource + "import mcp.types\n",
			},
			targetPath: "app.py",
			startCol:   29,
			endCol:     32,
			wantCallee: "subprocess.check_output",
		},
		{
			name: "parse_errors fallback to rule id",
			files: map[string]string{
				"app.py": "def broken(:\n    pass\n    subprocess.check_output(arg)\n",
			},
			targetPath: "app.py",
			startCol:   29,
			endCol:     32,
			wantCallee: "",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			analyzer := &stubAnalyzer{analyze: func(*ingest.Snapshot) opengrep.Result {
				return opengrep.Result{Matches: makeMatches(tc.targetPath, tc.startCol, tc.endCol)}
			}}
			p, err := Preflight(t.Context(), analyzer)
			if err != nil {
				t.Fatal(err)
			}
			dir := t.TempDir()
			for path, source := range tc.files {
				dest := filepath.Join(dir, path)
				if err := os.MkdirAll(filepath.Dir(dest), 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(dest, []byte(source), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			for _, strict := range []bool{false, true} {
				cfg := config.Config{RepoPath: dir, Strict: strict, FailOn: "low"}
				result, err := p.Scan(t.Context(), cfg, t.TempDir())
				if err != nil {
					t.Fatal(err)
				}
				if err := result.Snapshot.Close(); err != nil {
					t.Fatal(err)
				}
				r := result.Report
				wantExit := 0
				if strict {
					wantExit = 3
				}
				if len(r.Findings) != 0 || r.Summary.GatingCount != 0 || !r.Summary.PolicyPassed ||
					r.Summary.CoverageComplete || r.Summary.AnalysisExitCode != wantExit {
					t.Fatalf("strict=%v unexpected policy/findings: summary=%+v findings=%+v", strict, r.Summary, r.Findings)
				}
				if len(r.UnattributedLeads) != len(wantRules) {
					t.Fatalf("got %d leads, want %d: %+v", len(r.UnattributedLeads), len(wantRules), r.UnattributedLeads)
				}
				for i, lead := range r.UnattributedLeads {
					wantCallee := tc.wantCallee
					if wantCallee == "" {
						wantCallee = wantRules[i]
					}
					if lead.RuleID != wantRules[i] || lead.Category != strings.ReplaceAll(wantRules[i], "-", "_") ||
						lead.Span.Path != tc.targetPath || lead.NormalizedCallee != wantCallee || lead.TaintedParameter != "arg" {
						t.Fatalf("lead[%d] = %+v, want rule=%s callee=%s", i, lead, wantRules[i], wantCallee)
					}
				}
			}
		})
	}
}

func TestUnattributedLeadsSuppressionAndCap(t *testing.T) {
	t.Run("complete non-MCP repo emits zero leads", func(t *testing.T) {
		analyzer := &stubAnalyzer{analyze: func(*ingest.Snapshot) opengrep.Result {
			return opengrep.Result{Matches: []opengrep.SinkMatch{{
				RuleID:           "cmd-exec",
				Span:             model.Location{Path: "app.py", StartLine: 3, StartColumn: 29, EndLine: 3, EndColumn: 32},
				TaintedParameter: "arg",
			}}}
		}}
		p, err := Preflight(t.Context(), analyzer)
		if err != nil {
			t.Fatal(err)
		}
		r := scanStaticFixture(t, p, map[string]string{
			"app.py": "import subprocess\ndef run(arg):\n    subprocess.check_output(arg)\n",
		})
		if !r.Summary.CoverageComplete || r.UnattributedLeads != nil {
			t.Fatalf("expected complete coverage with nil leads, got complete=%v leads=%+v", r.Summary.CoverageComplete, r.UnattributedLeads)
		}
	})

	t.Run("partial repo with extracted tool or resource emits zero leads", func(t *testing.T) {
		analyzer := &stubAnalyzer{analyze: func(*ingest.Snapshot) opengrep.Result {
			return opengrep.Result{Matches: []opengrep.SinkMatch{{
				RuleID:           "cmd-exec",
				Span:             model.Location{Path: "helper.py", StartLine: 3, StartColumn: 29, EndLine: 3, EndColumn: 32},
				TaintedParameter: "arg",
			}}}
		}}
		p, err := Preflight(t.Context(), analyzer)
		if err != nil {
			t.Fatal(err)
		}
		for _, surface := range []string{
			"@app.tool()\ndef ping(): return 'ok'\n",
			"@app.resource('note://ok')\ndef ping(): return 'ok'\n",
		} {
			r := scanStaticFixture(t, p, map[string]string{
				"app.py":    "from mcp.server.fastmcp import FastMCP\napp = FastMCP('local')\n" + surface,
				"helper.py": "import subprocess\ndef run(arg):\n    subprocess.check_output(arg)\n",
				"broken.py": "def broken(:\n",
			})
			if r.Summary.CoverageComplete || r.UnattributedLeads != nil {
				t.Fatalf("expected zero leads when surfaces exist, got leads=%+v", r.UnattributedLeads)
			}
		}
	})

	t.Run("cap at 256 leads is deterministic and priority-ordered", func(t *testing.T) {
		var forward []opengrep.SinkMatch
		for i := 1; i <= 200; i++ {
			forward = append(forward, opengrep.SinkMatch{
				RuleID:           "ssrf-url",
				Span:             model.Location{Path: "app.py", StartLine: i, StartColumn: 1, EndLine: i, EndColumn: 5},
				TaintedParameter: "url",
			})
		}
		for i := 1; i <= 100; i++ {
			forward = append(forward, opengrep.SinkMatch{
				RuleID:           "cmd-exec",
				Span:             model.Location{Path: "app.py", StartLine: i, StartColumn: 10, EndLine: i, EndColumn: 14},
				TaintedParameter: "cmd",
			})
		}
		// Add duplicates that must collapse before capping.
		forward = append(forward, forward[0], forward[250])
		reversed := slices.Clone(forward)
		slices.Reverse(reversed)

		var outputs [][]model.UnattributedLead
		for _, matches := range [][]opengrep.SinkMatch{forward, reversed} {
			analyzer := &stubAnalyzer{analyze: func(*ingest.Snapshot) opengrep.Result {
				return opengrep.Result{Matches: matches}
			}}
			p, err := Preflight(t.Context(), analyzer)
			if err != nil {
				t.Fatal(err)
			}
			r := scanStaticFixture(t, p, map[string]string{
				"app.py": "import mcp.types\n",
			})
			if len(r.UnattributedLeads) != maxUnattributedLeads {
				t.Fatalf("got %d leads, want %d", len(r.UnattributedLeads), maxUnattributedLeads)
			}
			outputs = append(outputs, r.UnattributedLeads)
		}
		if !slices.Equal(outputs[0], outputs[1]) {
			t.Fatal("capped lead ordering depended on input match order")
		}
		var cmdCount, ssrfCount int
		for _, lead := range outputs[0] {
			switch lead.RuleID {
			case "cmd-exec":
				cmdCount++
			case "ssrf-url":
				ssrfCount++
			}
		}
		if cmdCount != 100 || ssrfCount != 156 {
			t.Fatalf("priority cap counts: cmd-exec=%d ssrf-url=%d", cmdCount, ssrfCount)
		}
	})
}

func TestArgumentInjectionHelperHypotheses(t *testing.T) {
	const repo = "../../testdata/fixtures/cmd-arg"
	var matches []opengrep.SinkMatch
	for _, file := range []struct {
		path string
		line int
	}{{"py_history.py", 5}, {"ts-history.ts", 4}} {
		data, err := os.ReadFile(filepath.Join(repo, file.path))
		if err != nil {
			t.Fatal(err)
		}
		line := strings.Split(string(data), "\n")[file.line-1]
		first, last := strings.Index(line, "ref"), strings.LastIndex(line, "ref")
		if first == -1 || first == last {
			t.Fatalf("expected repeated operand in %s: %s", file.path, line)
		}
		for _, offset := range []int{first, last} {
			col := offset + 1
			matches = append(matches, opengrep.SinkMatch{
				RuleID: "cmd-arg-exec", TaintedParameter: "ref",
				Span: model.Location{Path: file.path, StartLine: file.line, EndLine: file.line, StartColumn: col, EndColumn: col + 3},
			})
		}
	}
	p, err := Preflight(t.Context(), &stubAnalyzer{analyze: func(*ingest.Snapshot) opengrep.Result {
		return opengrep.Result{Matches: matches}
	}})
	if err != nil {
		t.Fatal(err)
	}
	result, err := p.Scan(t.Context(), config.Config{RepoPath: repo}, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := result.Snapshot.Close(); err != nil {
		t.Fatal(err)
	}
	if len(result.Hypotheses) != 2 || len(result.Report.Findings) != 2 {
		t.Fatalf("unexpected findings %v or hypotheses %v", result.Report.Findings, result.Hypotheses)
	}
	for _, h := range result.Hypotheses {
		if h.RuleID != "CMD-ARG-INJECTION" || h.BinaryHint != "git" || h.TaintedParameter != "revision" {
			t.Errorf("unexpected argv hypothesis: %+v", h)
		}
	}
}

func TestScanSnapshotReuse(t *testing.T) {
	dir := t.TempDir()
	src := "from mcp.server.fastmcp import FastMCP\napp=FastMCP()\n@app.tool()\ndef run(cmd: str, dispatch):\n    return dispatch[cmd](cmd)\n"
	if err := os.WriteFile(filepath.Join(dir, "server.py"), []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	scratch := t.TempDir()
	snap, err := ingest.CreateSnapshotWithOptions(t.Context(), dir, ingest.Options{
		Languages: []string{model.LangPython}, TempParent: scratch,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := snap.Close(); err != nil {
			t.Fatal(err)
		}
		entries, err := os.ReadDir(scratch)
		if err != nil || len(entries) != 0 {
			t.Fatalf("leaked snapshot dirs: %v, %v", entries, err)
		}
	}()

	var seenDirs []string
	intraAnalyzer := &stubAnalyzer{analyze: func(s *ingest.Snapshot) opengrep.Result {
		seenDirs = append(seenDirs, s.Dir())
		return opengrep.Result{}
	}}
	interAnalyzer := &stubAnalyzer{analyze: func(s *ingest.Snapshot) opengrep.Result {
		seenDirs = append(seenDirs, s.Dir())
		return opengrep.Result{Matches: []opengrep.SinkMatch{{
			RuleID:           "cmd-exec",
			Span:             model.Location{Path: "server.py", StartLine: 5, EndLine: 5, StartColumn: 26, EndColumn: 29},
			TaintedParameter: "cmd",
		}}}
	}}
	interPipeline, err := Preflight(t.Context(), interAnalyzer)
	if err != nil {
		t.Fatal(err)
	}
	intraPipeline := interPipeline.WithAnalyzer(intraAnalyzer)

	if _, err := intraPipeline.ScanSnapshot(t.Context(), nil, "demo", config.Config{}); err == nil {
		t.Fatal("expected error for nil snapshot")
	}

	pass1, err := intraPipeline.ScanSnapshot(t.Context(), snap, "demo", config.Config{FailOn: "high", Interfile: false})
	if err != nil {
		t.Fatal(err)
	}
	pass2, err := interPipeline.ScanSnapshot(t.Context(), snap, "demo", config.Config{FailOn: "high", Interfile: true})
	if err != nil {
		t.Fatal(err)
	}

	if len(seenDirs) != 2 || seenDirs[0] != snap.Dir() || seenDirs[1] != snap.Dir() {
		t.Fatalf("expected both passes to reuse %q, got %v", snap.Dir(), seenDirs)
	}
	if pass1.Report.Tool.InterfileEnabled || pass1.Report.Tool.OpengrepVersion != "2.0.0" ||
		len(pass1.Report.Findings) != 0 || len(pass1.Report.Coverage.AnalysisLimits.CrossFileHelperCalls) != 1 {
		t.Fatalf("unexpected pass1 report: %+v", pass1.Report)
	}
	if !pass2.Report.Tool.InterfileEnabled || pass2.Report.Tool.OpengrepVersion != "2.0.0" ||
		len(pass2.Report.Findings) != 1 || pass2.Report.Findings[0].ID != "CMD-INJECTION" {
		t.Fatalf("unexpected pass2 report: %+v", pass2.Report)
	}
	// Snapshot must remain open and readable after ScanSnapshot returns.
	if _, err := os.Stat(snap.Dir()); err != nil {
		t.Fatalf("snapshot dir closed prematurely: %v", err)
	}
}

func TestWeakPathGuardCalleeEnrichmentAndDedup(t *testing.T) {
	const tsSrc = `import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import * as fs from "node:fs";
import * as path from "node:path";
import { z } from "zod";
const ROOT = "/workspace";
const server = new McpServer({ name: "demo", version: "1.0" });
server.registerTool("lexical", { description: "Read file.", inputSchema: { name: z.string() } }, ({ name }) => {
  const resolved = path.resolve(ROOT, name);
  if (resolved !== ROOT && !resolved.startsWith(ROOT + path.sep)) throw new Error("denied");
  return { content: [{ type: "text", text: fs.readFileSync(resolved, "utf8") }] };
});
server.registerTool("prefix", { description: "Read file.", inputSchema: { name: z.string() } }, ({ name }) => {
  const resolved = path.resolve(ROOT, name);
  if (!resolved.startsWith(ROOT)) throw new Error("denied");
  return { content: [{ type: "text", text: fs.readFileSync(resolved, "utf8") }] };
});
`
	const pySrc = `from pathlib import Path
from mcp.server.fastmcp import FastMCP
ROOT = Path("/workspace").resolve()
app = FastMCP("demo")
@app.tool()
def check(name: str):
    """Check path."""
    target = (ROOT / name).resolve()
    if str(target).startswith(str(ROOT)):
        return target.read_text()
    raise ValueError("denied")
`
	spanFor := func(src, path string, line int, needle string) model.Location {
		t.Helper()
		lines := strings.Split(src, "\n")
		col := strings.Index(lines[line-1], needle)
		if col < 0 {
			t.Fatalf("needle %q not found on %s:%d (%q)", needle, path, line, lines[line-1])
		}
		return model.Location{Path: path, StartLine: line, StartColumn: col + 1, EndLine: line, EndColumn: col + 1 + len(needle)}
	}
	tsLexicalStart := strings.Index(strings.Split(tsSrc, "\n")[8], "!resolved.startsWith") + 1
	tsLexicalSpan := model.Location{Path: "server.ts", StartLine: 9, StartColumn: tsLexicalStart + 1, EndLine: 9, EndColumn: tsLexicalStart + 1 + len("resolved")}
	tsPrefixSpan := spanFor(tsSrc, "server.ts", 14, "resolved")
	tsReadSpan := spanFor(tsSrc, "server.ts", 15, "resolved")
	pyPrefixSpan := spanFor(pySrc, "server.py", 9, "str(target)")
	pyReadSpan := spanFor(pySrc, "server.py", 10, "target")

	analyzer := &stubAnalyzer{analyze: func(*ingest.Snapshot) opengrep.Result {
		return opengrep.Result{Matches: []opengrep.SinkMatch{
			{RuleID: "fs-weak-guard", GuardReason: "lexical_only_no_realpath", Span: tsLexicalSpan, TaintedParameter: "{ name }",
				TaintTrace: []model.Location{spanFor(tsSrc, "server.ts", 7, "{ name }"), spanFor(tsSrc, "server.ts", 8, "name")}},
			{RuleID: "fs-weak-guard", GuardReason: "prefix_collision_no_sep", Span: tsPrefixSpan, TaintedParameter: "{ name }",
				TaintTrace: []model.Location{spanFor(tsSrc, "server.ts", 12, "{ name }"), spanFor(tsSrc, "server.ts", 13, "name")}},
			{RuleID: "fs-read", Span: tsReadSpan, TaintedParameter: "{ name }",
				TaintTrace: []model.Location{spanFor(tsSrc, "server.ts", 12, "{ name }"), spanFor(tsSrc, "server.ts", 13, "name")}},
			{RuleID: "fs-weak-guard", GuardReason: "prefix_collision_no_sep", Span: pyPrefixSpan, TaintedParameter: "name",
				TaintTrace: []model.Location{spanFor(pySrc, "server.py", 6, "name")}},
			{RuleID: "fs-read", Span: pyReadSpan, TaintedParameter: "name",
				TaintTrace: []model.Location{spanFor(pySrc, "server.py", 6, "name")}},
		}}
	}}
	p, err := Preflight(t.Context(), analyzer)
	if err != nil {
		t.Fatal(err)
	}
	r := scanStaticFixture(t, p, map[string]string{"server.ts": tsSrc, "server.py": pySrc})
	if !r.Summary.CoverageComplete || len(r.Coverage.ParseErrors) != 0 {
		t.Fatalf("unexpected parse errors or incomplete coverage: %+v", r.Coverage)
	}
	if len(r.Findings) != 3 {
		t.Fatalf("expected 3 findings (1 standalone weak guard + 2 deduped traversals), got %+v", r.Findings)
	}
	bySurface := make(map[string]model.Finding, len(r.Findings))
	for _, f := range r.Findings {
		bySurface[f.SurfaceID] = f
	}
	lex := bySurface["ts:server.ts:lexical"]
	if lex.ID != "FS-WEAK-PATH-GUARD" || lex.Severity != model.Medium ||
		!slices.Contains(lex.Evidence, model.EvidenceItem{Kind: model.EvidenceInferred, Source: model.SourceOpengrep, Detail: "weak_guard=lexical_only_no_realpath", RedactedExcerpt: "string.startsWith"}) {
		t.Errorf("unexpected lexical finding: %+v", lex)
	}
	tsPref := bySurface["ts:server.ts:prefix"]
	if tsPref.ID != "FS-PATH-TRAVERSAL" ||
		!slices.Contains(tsPref.Evidence, model.EvidenceItem{Kind: model.EvidenceInferred, Source: model.SourceOpengrep, Detail: "weak_guard=prefix_collision_no_sep", RedactedExcerpt: "string.startsWith"}) {
		t.Errorf("unexpected ts prefix finding: %+v", tsPref)
	}
	pyPref := bySurface["py:server.py:check"]
	if pyPref.ID != "FS-PATH-TRAVERSAL" ||
		!slices.Contains(pyPref.Evidence, model.EvidenceItem{Kind: model.EvidenceInferred, Source: model.SourceOpengrep, Detail: "weak_guard=prefix_collision_no_sep", RedactedExcerpt: "str.startswith"}) {
		t.Errorf("unexpected py prefix finding: %+v", pyPref)
	}
}

func TestOAuthScopeGuardAndLeadsExclusion(t *testing.T) {
	oauthMatches := []opengrep.SinkMatch{
		{RuleID: "oauth-open-redirect", Span: model.Location{Path: "server.ts", StartLine: 5, StartColumn: 10, EndLine: 5, EndColumn: 20}},
		{RuleID: "oauth-token-passthrough", Span: model.Location{Path: "server.ts", StartLine: 9, StartColumn: 10, EndLine: 9, EndColumn: 20}},
	}

	t.Run("non-MCP repo suppresses OAuth findings and excludes from unattributed_leads", func(t *testing.T) {
		p := Pipeline{
			version: "2.0.0",
			analyzer: &stubAnalyzer{analyze: func(*ingest.Snapshot) opengrep.Result {
				return opengrep.Result{
					Matches: oauthMatches,
					ParseErrors: []model.ParseError{
						{Path: "server.ts", Engine: "opengrep", Reason: "partial"},
					},
				}
			}},
		}
		src := `
export function handler(req: any, res: any) {
  return res.redirect(req.query.redirect_uri);
}
`
		r := scanStaticFixture(t, p, map[string]string{"server.ts": src})
		if len(r.Findings) != 0 {
			t.Fatalf("expected 0 OAuth findings outside MCP scope, got %+v", r.Findings)
		}
		if len(r.UnattributedLeads) != 0 {
			t.Fatalf("OAuth rules must never enter unattributed_leads, got %+v", r.UnattributedLeads)
		}
	})

	t.Run("well-known OAuth discovery route enables static OAuth findings", func(t *testing.T) {
		p := Pipeline{
			version: "2.0.0",
			analyzer: &stubAnalyzer{analyze: func(*ingest.Snapshot) opengrep.Result {
				return opengrep.Result{Matches: oauthMatches}
			}},
		}
		src := `
import express from "express";
const app = express();
app.get("/.well-known/oauth-protected-resource", (req, res) => {
  res.json({
    resource: "http://api.example.com",
    authorization_servers: ["http://auth.example.com"],
  });
});
`
		r := scanStaticFixture(t, p, map[string]string{"server.ts": src})
		if len(r.Coverage.ParseErrors) != 0 {
			t.Fatalf("unexpected parse errors: %+v", r.Coverage.ParseErrors)
		}
		ids := make(map[string]int)
		for _, f := range r.Findings {
			ids[f.ID]++
		}
		if ids["TRANSPORT-OAUTH-OPEN-REDIRECT"] != 1 ||
			ids["TRANSPORT-OAUTH-TOKEN-PASSTHROUGH"] != 1 ||
			ids["TRANSPORT-OAUTH-INSECURE-CONFIG"] != 2 {
			t.Fatalf("unexpected OAuth findings: %+v", r.Findings)
		}
	})
}
