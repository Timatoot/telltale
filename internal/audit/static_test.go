package audit

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/Timatoot/telltale/internal/config"
	"github.com/Timatoot/telltale/internal/ingest"
	"github.com/Timatoot/telltale/internal/model"
	"github.com/Timatoot/telltale/internal/opengrep"
)

type stubAnalyzer struct {
	starts int
	fail   bool
}

func (s *stubAnalyzer) Preflight(context.Context) (string, error) { s.starts++; return "2.0.0", nil }
func (s *stubAnalyzer) Analyze(_ context.Context, _ *ingest.Snapshot) (opengrep.Result, error) {
	if s.fail {
		return opengrep.Result{}, errors.New("synthetic analysis failure")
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
		if r.Tool.OpengrepVersion != "2.0.0" || !r.Tool.InterfileEnabled || r.Coverage.ToolsDiscovered != 1 || !slices.Equal(result.Snapshot.Files, []string{"server.py"}) || (r.Summary.AnalysisExitCode == 1) != (threshold == "high") {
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

func TestV4ZeroSurfaceCoverage(t *testing.T) {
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
