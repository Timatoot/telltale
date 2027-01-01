package eval

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Timatoot/telltale/internal/model"
)

func sampleReport(mode string) model.ScanReport {
	desc := "Read a file"
	liveDesc := "Live description"
	readOnly := true
	reason := model.ToolError
	runtimeVersion := "5.0.0"
	return model.ScanReport{
		SchemaVersion: model.SchemaVersion,
		Tool: model.Tool{
			Name:           "telltale",
			Version:        "dev",
			RuntimeBackend: "podman",
			RuntimeVersion: &runtimeVersion,
		},
		Target: model.Target{
			RepoName:  "repo",
			Mode:      mode,
			Languages: []string{"python"},
			Image:     &model.Image{Ref: "localhost/mcp:v1", ImageID: "sha256:abc"},
		},
		Coverage: model.Coverage{
			FilesScanned: 2,
			FilesSkipped: []model.SkippedFile{{Path: "skip.py", Reason: model.SizeCap}},
			ParseErrors:  []model.ParseError{{Path: "", Engine: "mcp", Reason: "inventory"}},
			RuntimeCoverage: &model.RuntimeCoverage{
				StaticOnlyTools:  []string{"live:a"},
				RuntimeOnlyTools: []string{"live:b"},
				AmbiguousJoins:   []string{"live:c"},
			},
			AnalysisLimits: model.AnalysisLimits{
				CrossFileHelperCalls: []model.HelperCall{{ToolID: "py:server.py:read", CalleeModule: "helpers"}},
				EngineWarnings:       []model.EngineWarning{{Engine: "sandbox", Kind: "seccomp_unavailable", Detail: "disabled"}},
			},
		},
		Inventory: []model.ToolFact{{
			ToolID:                "py:server.py:read",
			Name:                  "read",
			SourceLocation:        &model.Location{Path: "server.py", StartLine: 1, StartColumn: 1, EndLine: 3, EndColumn: 2},
			DeclaredDescription:   &desc,
			DescriptionResolved:   true,
			LiveDescription:       &liveDesc,
			Parameters:            []model.Parameter{{Name: "path", DeclaredType: "str", Description: &desc, DescriptionResolved: true}},
			Annotations:           model.Annotations{ReadOnlyHint: &readOnly, Title: &liveDesc},
			InferredSinks:         []model.Sink{{Category: "read", RuleID: "fs-read", Span: model.Location{Path: "server.py", StartLine: 2}}},
			DescriptionVisibleNUL: false,
		}},
		Resources: []model.ResourceFact{{
			ResourceID:     "res:py:server.py:file://{path}",
			Name:           "file",
			URITemplate:    "file://{path}",
			SourceLocation: &model.Location{Path: "server.py", StartLine: 4},
			Parameters:     []string{"path"},
		}},
		Transports: []model.TransportFact{{
			TransportID: "transport:py:server.py:stdio#1",
			Kind:        "stdio",
			Location:    model.Location{Path: "server.py", StartLine: 5},
			BindHost:    new("127.0.0.1"),
		}},
		Findings: []model.Finding{{
			ID:            "FS-PATH-TRAVERSAL",
			Fingerprint:   "fp1",
			Origin:        model.OriginStatic,
			Family:        model.FamilyFilesystemEscape,
			Title:         "Traversal",
			Severity:      model.High,
			StaticStatus:  model.Suspected,
			DynamicStatus: model.Inconclusive,
			DynamicReason: &reason,
			ToolID:        "py:server.py:read",
			Location:      &model.Location{Path: "server.py", StartLine: 2},
			Evidence:      []model.EvidenceItem{{Kind: model.EvidenceObserved, Source: model.SourceEvalStage2, Detail: "detail"}},
			BehavioralAnomaly: &model.BehavioralAnomaly{
				Kind: "silent_adversarial_acceptance", Summary: "echo", ProbeCount: 2,
				SourceAttribution: model.AttributionEchoOnly,
			},
			Mappings: model.Mappings{CWE: []string{"CWE-22"}, OWASP: []string{"MCP03"}, SpecRefs: []string{"SEP-1"}, CheckID: "DYN-01"},
		}},
		UnattributedLeads: []model.UnattributedLead{{RuleID: "fs-read", Category: "read"}},
		Summary: model.Summary{
			CountsBySeverity:      map[model.Severity]int{model.High: 1},
			CountsByStaticStatus:  map[model.StaticStatus]int{model.Suspected: 1},
			CountsByDynamicStatus: map[model.DynamicStatus]int{model.Inconclusive: 1},
			CoverageComplete:      false,
			PolicyPassed:          true,
			AnalysisExitCode:      0,
		},
	}
}

func writeReportFile(t *testing.T, report any) string {
	t.Helper()
	data, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "report.json")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestLoadScanReportValidModes(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{"static", "verify"} {
		path := writeReportFile(t, sampleReport(mode))
		loaded, err := LoadScanReport(path)
		if err != nil {
			t.Fatalf("LoadScanReport(%s): %v", mode, err)
		}
		if loaded.SchemaVersion != model.SchemaVersion || loaded.Target.Mode != mode ||
			loaded.Target.RepoName != "repo" || len(loaded.Findings) != 1 ||
			loaded.Coverage.RuntimeCoverage == nil || len(loaded.Coverage.StaticOnlyTools) != 1 ||
			loaded.Findings[0].BehavioralAnomaly == nil || len(loaded.Findings[0].Evidence) != 1 ||
			loaded.Findings[0].Evidence[0].Source != model.SourceEvalStage2 {
			t.Fatalf("unexpected loaded report: %+v", loaded)
		}
	}
}

func TestLoadScanReportUpgradesSchema12(t *testing.T) {
	t.Parallel()
	report := sampleReport("static")
	report.SchemaVersion = "1.2"
	loaded, err := LoadScanReport(writeReportFile(t, report))
	if err != nil {
		t.Fatalf("LoadScanReport: %v", err)
	}
	if loaded.SchemaVersion != "1.3" || loaded.Target.Mode != "static" {
		t.Fatalf("schema not upgraded: %+v", loaded.Target)
	}
}

func TestLoadScanReportRejectsInvalidFiles(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	valid := writeReportFile(t, sampleReport("static"))

	symlink := filepath.Join(dir, "link.json")
	if err := os.Symlink(valid, symlink); err != nil {
		t.Fatal(err)
	}
	oversize := filepath.Join(dir, "big.json")
	if err := os.WriteFile(oversize, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(oversize, MaxScanReportBytes+1); err != nil {
		t.Fatal(err)
	}
	badJSON := filepath.Join(dir, "bad.json")
	if err := os.WriteFile(badJSON, []byte(`{"schema_version":`), 0o600); err != nil {
		t.Fatal(err)
	}
	empty := filepath.Join(dir, "empty.json")
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	trailing := filepath.Join(dir, "trailing.json")
	data, err := json.Marshal(sampleReport("static"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(trailing, append(data, []byte(` {"extra":true}`)...), 0o600); err != nil {
		t.Fatal(err)
	}

	badSchema := sampleReport("static")
	badSchema.SchemaVersion = "1.0"
	badSchemaData, err := json.Marshal(badSchema)
	if err != nil {
		t.Fatal(err)
	}
	badSchemaPath := filepath.Join(dir, "bad-schema.json")
	if err := os.WriteFile(badSchemaPath, badSchemaData, 0o600); err != nil {
		t.Fatal(err)
	}

	badMode := sampleReport("probe")
	badModeData, err := json.Marshal(badMode)
	if err != nil {
		t.Fatal(err)
	}
	badModePath := filepath.Join(dir, "bad-mode.json")
	if err := os.WriteFile(badModePath, badModeData, 0o600); err != nil {
		t.Fatal(err)
	}

	evalMode := sampleReport("eval")
	evalModeData, err := json.Marshal(evalMode)
	if err != nil {
		t.Fatal(err)
	}
	evalModePath := filepath.Join(dir, "eval-mode.json")
	if err := os.WriteFile(evalModePath, evalModeData, 0o600); err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name        string
		path        string
		errContains string
	}{
		{name: "empty path", path: "  ", errContains: "must not be empty"},
		{name: "missing", path: filepath.Join(dir, "missing.json"), errContains: "inspect report file"},
		{name: "directory", path: dir, errContains: "regular file"},
		{name: "symlink", path: symlink, errContains: "regular file"},
		{name: "oversize", path: oversize, errContains: "32 MiB"},
		{name: "malformed json", path: badJSON, errContains: "parse report JSON"},
		{name: "empty json", path: empty, errContains: "parse report JSON"},
		{name: "trailing json", path: trailing, errContains: "parse report JSON"},
		{name: "unsupported schema", path: badSchemaPath, errContains: "schema_version"},
		{name: "probe mode", path: badModePath, errContains: "target mode"},
		{name: "eval mode", path: evalModePath, errContains: "target mode"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			loaded, err := LoadScanReport(tc.path)
			if err == nil || loaded != nil || !strings.Contains(err.Error(), tc.errContains) {
				t.Fatalf("LoadScanReport(%q) = (%v, %v), want error containing %q", tc.path, loaded, err, tc.errContains)
			}
		})
	}
}

func TestCloneScanReportIsDeepCopy(t *testing.T) {
	t.Parallel()
	original := sampleReport("verify")
	original.Prompts = []model.PromptFact{{
		PromptID:            "prompt:py:server.py:summarize",
		Name:                "summarize",
		DeclarationLocation: &model.Location{Path: "server.py", StartLine: 1},
		SourceLocation:      &model.Location{Path: "server.py", StartLine: 2},
		DeclaredTitle:       new("Summarize"),
		DeclaredDescription: new("Original prompt"),
		TemplateLiterals:    []string{"hello"},
		Arguments:           []model.PromptArgument{{Name: "topic", Description: new("Topic")}},
		InferredSinks:       []model.Sink{{Category: "read", RuleID: "fs-read", Span: model.Location{Path: "server.py", StartLine: 3}}},
	}}
	original.ServerInstructions = []model.InstructionFact{{
		InstructionID: "instr:py:server.py#1",
		Location:      model.Location{Path: "server.py", StartLine: 1},
		Text:          "Original instruction",
		Resolved:      true,
	}}
	original.ChainCandidates = []model.ChainCandidate{{
		Kind:          "shared_state_sink",
		ProducerTools: []string{"py:server.py:set_path"},
		ConsumerTool:  "py:server.py:run_path",
		TrifectaBits:  []string{"private_data"},
	}}
	original.EvalSummary = &model.EvalSummary{
		CandidatesSelected: 1,
		DependencyEdges: []model.EvalDependencyEdge{{
			ProducerTool: "set_path",
			ConsumerTool: "run_path",
			Reason:       "shared state",
			Source:       "static_chain",
		}},
	}

	cloned := cloneScanReport(&original)
	cloned.Target.Languages[0] = "javascript"
	cloned.Target.Image.Ref = "changed"
	cloned.Coverage.StaticOnlyTools[0] = "changed"
	cloned.Coverage.AnalysisLimits.EngineWarnings[0].Detail = "changed"
	cloned.Inventory[0].SourceLocation.Path = "changed.py"
	cloned.Inventory[0].DeclaredDescription = new("changed")
	cloned.Inventory[0].Parameters[0].Description = new("changed")
	cloned.Inventory[0].Annotations.ReadOnlyHint = new(false)
	cloned.Inventory[0].InferredSinks[0].Span.Path = "changed.py"
	cloned.Resources[0].SourceLocation.Path = "changed.py"
	cloned.Prompts[0].DeclarationLocation.Path = "changed.py"
	cloned.Prompts[0].SourceLocation.Path = "changed.py"
	*cloned.Prompts[0].DeclaredTitle = "changed"
	*cloned.Prompts[0].DeclaredDescription = "changed"
	cloned.Prompts[0].TemplateLiterals[0] = "changed"
	*cloned.Prompts[0].Arguments[0].Description = "changed"
	cloned.Prompts[0].InferredSinks[0].Span.Path = "changed.py"
	cloned.Transports[0].BindHost = new("0.0.0.0")
	cloned.ServerInstructions[0].Text = "changed"
	cloned.Findings[0].Location.Path = "changed.py"
	cloned.Findings[0].DynamicReason = new(model.Timeout)
	cloned.Findings[0].Evidence[0].Detail = "changed"
	cloned.Findings[0].BehavioralAnomaly.Summary = "changed"
	cloned.Findings[0].Mappings.CWE[0] = "CWE-0"
	cloned.ChainCandidates[0].ProducerTools[0] = "changed"
	cloned.ChainCandidates[0].TrifectaBits[0] = "changed"
	cloned.EvalSummary.CandidatesSelected = 99
	cloned.EvalSummary.DependencyEdges[0].Reason = "changed"
	cloned.Summary.CountsBySeverity[model.High] = 99
	cloned.Tool.RuntimeVersion = new("changed")

	if original.Target.Languages[0] != "python" || original.Target.Image.Ref != "localhost/mcp:v1" ||
		!slices.Equal(original.Coverage.StaticOnlyTools, []string{"live:a"}) ||
		original.Coverage.AnalysisLimits.EngineWarnings[0].Detail != "disabled" ||
		original.Inventory[0].SourceLocation.Path != "server.py" ||
		*original.Inventory[0].DeclaredDescription != "Read a file" ||
		*original.Inventory[0].Parameters[0].Description != "Read a file" ||
		!*original.Inventory[0].Annotations.ReadOnlyHint ||
		original.Inventory[0].InferredSinks[0].Span.Path != "server.py" ||
		original.Resources[0].SourceLocation.Path != "server.py" ||
		original.Prompts[0].DeclarationLocation.Path != "server.py" ||
		original.Prompts[0].SourceLocation.Path != "server.py" ||
		*original.Prompts[0].DeclaredTitle != "Summarize" ||
		*original.Prompts[0].DeclaredDescription != "Original prompt" ||
		original.Prompts[0].TemplateLiterals[0] != "hello" ||
		*original.Prompts[0].Arguments[0].Description != "Topic" ||
		original.Prompts[0].InferredSinks[0].Span.Path != "server.py" ||
		*original.Transports[0].BindHost != "127.0.0.1" ||
		original.ServerInstructions[0].Text != "Original instruction" ||
		original.Findings[0].Location.Path != "server.py" ||
		*original.Findings[0].DynamicReason != model.ToolError ||
		original.Findings[0].Evidence[0].Detail != "detail" ||
		original.Findings[0].BehavioralAnomaly.Summary != "echo" ||
		original.Findings[0].Mappings.CWE[0] != "CWE-22" ||
		original.ChainCandidates[0].ProducerTools[0] != "py:server.py:set_path" ||
		original.ChainCandidates[0].TrifectaBits[0] != "private_data" ||
		original.EvalSummary.CandidatesSelected != 1 ||
		original.EvalSummary.DependencyEdges[0].Reason != "shared state" ||
		original.Summary.CountsBySeverity[model.High] != 1 ||
		*original.Tool.RuntimeVersion != "5.0.0" {
		t.Fatalf("clone aliased original: %+v", original)
	}
}
