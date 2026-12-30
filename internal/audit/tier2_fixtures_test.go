package audit

import (
	"maps"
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

func tier2FixtureSpan(t *testing.T, root, path, lineNeedle, expr string) model.Location {
	t.Helper()
	fsRoot, err := os.OpenRoot(root)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = fsRoot.Close() }()
	data, err := fsRoot.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for i, line := range strings.Split(string(data), "\n") {
		if !strings.Contains(line, lineNeedle) {
			continue
		}
		col := strings.Index(line, expr) + 1
		if col > 0 {
			return model.Location{Path: path, StartLine: i + 1, EndLine: i + 1, StartColumn: col, EndColumn: col + len(expr)}
		}
	}
	t.Fatalf("missing %q / %q in %s", lineNeedle, expr, path)
	return model.Location{}
}

func scanTier2Fixture(t *testing.T, root, name string, matches []opengrep.SinkMatch) Result {
	t.Helper()
	analyzer := &stubAnalyzer{analyze: func(*ingest.Snapshot) opengrep.Result {
		return opengrep.Result{Matches: matches}
	}}
	p, err := Preflight(t.Context(), analyzer)
	if err != nil {
		t.Fatal(err)
	}
	result, err := p.Scan(t.Context(), config.Config{
		RepoPath: filepath.Join(root, name),
		FailOn:   "critical",
	}, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := result.Snapshot.Close(); err != nil {
			t.Error(err)
		}
	})
	return result
}

func TestTier2DiscoveryFixtureAudit(t *testing.T) {
	const fixturesRoot = "../../testdata/fixtures/tier2_discovery"

	t.Run("tools_json_proxy", func(t *testing.T) {
		root := filepath.Join(fixturesRoot, "tools_json_proxy")
		matches := []opengrep.SinkMatch{{
			RuleID:           "fs-read",
			TaintedParameter: "arguments",
			Span:             tier2FixtureSpan(t, root, "python/pkg/server.py", `open(arguments["path"])`, `arguments["path"]`),
		}}
		result := scanTier2Fixture(t, fixturesRoot, "tools_json_proxy", matches)
		report := result.Report
		if !slices.Equal(result.Snapshot.ManifestFiles, []string{"python/pkg/tools.json", "ts/tools.json"}) {
			t.Fatalf("manifest files = %v", result.Snapshot.ManifestFiles)
		}
		for _, file := range result.Snapshot.Files {
			if strings.HasSuffix(file, ".json") {
				t.Fatalf("manifest leaked into snapshot source files: %v", result.Snapshot.Files)
			}
		}
		if report.Coverage.ToolsDiscovered != 4 || len(report.Inventory) != 4 || report.Summary.CoverageComplete ||
			!slices.Equal(report.Coverage.UnresolvedRegistrations, []model.UnresolvedRegistration{{
				Path: "ts/tools.json", Line: 1, Reason: "unresolved_dispatch",
			}}) || len(report.UnattributedLeads) != 0 {
			t.Fatalf("unexpected tools_json_proxy coverage: %+v", report.Coverage)
		}
		wantFindings := map[string]string{
			"POISON-PROMPT-OVERRIDE": "ts:ts/src/server.ts:search_documents",
			"SCHEMA-REMOTE-REF":      "ts:ts/src/server.ts:search_documents",
			"FS-PATH-TRAVERSAL":      "py:python/pkg/server.py:read_document",
		}
		gotFindings := make(map[string]string, len(report.Findings))
		for _, finding := range report.Findings {
			if finding.Origin != model.OriginStatic || finding.Location == nil || len(finding.Evidence) == 0 {
				t.Fatalf("unexpected tools_json_proxy finding: %+v", finding)
			}
			gotFindings[finding.ID] = finding.ToolID
		}
		if len(report.Findings) != len(wantFindings) {
			t.Fatalf("findings = %+v, want %v", report.Findings, wantFindings)
		}
		for id, toolID := range wantFindings {
			if gotFindings[id] != toolID {
				t.Fatalf("finding %s tool = %q, want %q (all=%v)", id, gotFindings[id], toolID, gotFindings)
			}
		}
	})

	t.Run("nestjs_mcp", func(t *testing.T) {
		root := filepath.Join(fixturesRoot, "nestjs_mcp")
		matches := []opengrep.SinkMatch{
			{RuleID: "cmd-exec", TaintedParameter: "cmd", Span: tier2FixtureSpan(t, root, "src/anki.client.ts", "execSync(cmd)", "cmd")},
			{RuleID: "fs-read", TaintedParameter: "path", Span: tier2FixtureSpan(t, root, "src/anki.client.ts", "readFileSync(path)", "path")},
		}
		result := scanTier2Fixture(t, fixturesRoot, "nestjs_mcp", matches)
		report := result.Report
		if report.Coverage.ToolsDiscovered != 3 || !report.Summary.CoverageComplete ||
			len(report.Coverage.UnresolvedRegistrations) != 0 || len(report.Coverage.ParseErrors) != 0 {
			t.Fatalf("unexpected nestjs_mcp coverage: %+v summary=%+v", report.Coverage, report.Summary)
		}
		wantFindings := map[string]string{
			"CMD-INJECTION":     "ts:src/sync.controller.ts:run_diagnostic",
			"FS-PATH-TRAVERSAL": "ts:src/sync.controller.ts:read_note",
		}
		gotFindings := make(map[string]string, len(report.Findings))
		for _, finding := range report.Findings {
			if finding.Origin != model.OriginStatic || finding.Location == nil || len(finding.Evidence) == 0 {
				t.Fatalf("unexpected nestjs_mcp finding: %+v", finding)
			}
			gotFindings[finding.ID] = finding.ToolID
		}
		if len(report.Findings) != len(wantFindings) {
			t.Fatalf("findings = %+v, want %v", report.Findings, wantFindings)
		}
		for id, toolID := range wantFindings {
			if gotFindings[id] != toolID {
				t.Fatalf("finding %s tool = %q, want %q (all=%v)", id, gotFindings[id], toolID, gotFindings)
			}
		}
	})

	t.Run("py_class_registry", func(t *testing.T) {
		root := filepath.Join(fixturesRoot, "py_class_registry")
		matches := []opengrep.SinkMatch{
			{RuleID: "cmd-exec", TaintedParameter: "arguments", Span: tier2FixtureSpan(t, root, "pal/base_tool.py", "subprocess.run(", `arguments["cmd"]`)},
			{RuleID: "cmd-exec", TaintedParameter: "target", Span: tier2FixtureSpan(t, root, "mcpcap/modules.py", "subprocess.run(target", "target")},
		}
		result := scanTier2Fixture(t, fixturesRoot, "py_class_registry", matches)
		report := result.Report
		if report.Coverage.ToolsDiscovered != 4 || !report.Summary.CoverageComplete ||
			len(report.Coverage.UnresolvedRegistrations) != 0 || len(report.Coverage.ParseErrors) != 0 {
			t.Fatalf("unexpected py_class_registry coverage: %+v summary=%+v", report.Coverage, report.Summary)
		}
		wantTools := map[string]bool{
			"py:pal/server.py:chat":                   true,
			"py:mcpcap/server.py:analyze_dns_packets": true,
		}
		gotTools := make(map[string]bool, len(report.Findings))
		for _, finding := range report.Findings {
			if finding.ID != "CMD-INJECTION" || finding.Origin != model.OriginStatic || finding.Location == nil || len(finding.Evidence) == 0 {
				t.Fatalf("unexpected py_class_registry finding: %+v", finding)
			}
			gotTools[finding.ToolID] = true
		}
		if len(report.Findings) != len(wantTools) || !maps.Equal(gotTools, wantTools) {
			t.Fatalf("findings = %+v, want tools %v", report.Findings, wantTools)
		}
	})
}
