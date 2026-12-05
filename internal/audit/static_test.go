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
