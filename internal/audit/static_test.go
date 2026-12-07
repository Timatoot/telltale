package audit

import (
	"context"
	"errors"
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
				{Path: "a.ts", Line: 3, Reason: "manual_jsonrpc_mcp_dispatch"},
				{Path: "a.ts", Line: 1, Reason: "unsupported_mcp_framework"},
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
			dir := t.TempDir()
			for path, source := range tc.files {
				if err := os.WriteFile(filepath.Join(dir, path), []byte(source), 0o600); err != nil {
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
			r := result.Report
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
