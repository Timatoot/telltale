package report

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Timatoot/telltale/internal/model"
)

func emptyReport() model.ScanReport {
	return model.ScanReport{SchemaVersion: model.SchemaVersion, Tool: model.Tool{Name: "telltale", Version: "dev", RuntimeBackend: "none"}, Target: model.Target{RepoName: "repo", Mode: "static"}, Summary: model.Summary{PolicyPassed: true, CoverageComplete: true}}
}

func TestJSONSchema(t *testing.T) {
	r := emptyReport()
	const want = `{
	"schema_version":"1.3","tool":{"name":"telltale","version":"dev","opengrep_version":"","runtime_backend":"none","runtime_version":null,"interfile_enabled":false},
	"target":{"repo_name":"repo","mode":"static","languages":[],"image":null},
	"coverage":{"files_scanned":0,"files_skipped":[],"parse_errors":[],"tools_discovered":0,"resources_discovered":0,"transports_discovered":0,"unresolved_registrations":[],"unresolved_descriptions":[],"analysis_limits":{"cross_file_helper_calls":[]}},
	"inventory":[],"resources":[],"transports":[],"findings":[],
	"summary":{"counts_by_severity":{},"counts_by_static_status":{},"counts_by_dynamic_status":{},"gating_count":0,"coverage_complete":true,"policy_passed":true,"analysis_exit_code":0}
	}`
	var baseline bytes.Buffer
	if err := json.Indent(&baseline, []byte(want), "", "  "); err != nil {
		t.Fatal(err)
	}
	baseline.WriteByte('\n')
	for _, warnings := range [][]model.EngineWarning{nil, {}} {
		r.Coverage.AnalysisLimits.EngineWarnings = warnings
		data, err := RenderJSON(&r, "")
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(data, baseline.Bytes()) {
			t.Fatalf("unexpected schema: %s", data)
		}
	}
	r.Target.Mode = "verify"
	r.Inventory = []model.ToolFact{{ToolID: "live:reader", Name: "reader"}}
	r.Resources = []model.ResourceFact{{ResourceID: "live-res:file://{p}"}}
	r.Findings = []model.Finding{{ID: "POISON-RUNTIME-DRIFT", Origin: "runtime", StaticStatus: model.None, DynamicStatus: model.Confirmed}}
	data, err := RenderJSON(&r, "")
	if err != nil {
		t.Fatal(err)
	}
	var verify model.ScanReport
	if err = json.Unmarshal(data, &verify); err != nil {
		t.Fatal(err)
	}
	tool, finding := verify.Inventory[0], verify.Findings[0]
	if verify.Coverage.RuntimeCoverage == nil || verify.Coverage.StaticOnlyTools == nil || verify.Coverage.RuntimeOnlyTools == nil || verify.Coverage.AmbiguousJoins == nil ||
		tool.Parameters == nil || tool.InferredSinks == nil || verify.Resources[0].Parameters == nil || verify.Resources[0].InferredSinks == nil ||
		finding.Evidence == nil || finding.Mappings.CWE == nil || bytes.Contains(data, []byte(`"surface_id"`)) {
		t.Fatalf("missing nested arrays: %s", data)
	}
	for _, field := range []string{"source_location", "read_only_hint", "destructive_hint", "open_world_hint", "declared_description", "live_description", "dynamic_reason", "location"} {
		if !bytes.Contains(data, []byte(`"`+field+`": null`)) {
			t.Errorf("missing explicit null for %s", field)
		}
	}
}

func TestJSONEngineWarnings(t *testing.T) {
	const hostile = "\x1b\u202e fixture-warning-secret"
	const clean = "<U+001B><U+202E> [REDACTED]"
	depth := model.EngineWarning{Engine: "opengrep", Kind: "interfile_depth_limit", RuleID: "fs-read", Detail: "interfile search stopped at depth 3"}
	graph := model.EngineWarning{Engine: "opengrep", Kind: "interfile_graph_excluded", Detail: "2 TypeScript target(s) absent from interfile graph"}
	unsanitized := model.EngineWarning{Engine: hostile, Kind: hostile, RuleID: hostile, Detail: hostile}
	r := emptyReport()
	r.Tool.InterfileEnabled = true
	r.Coverage.AnalysisLimits.EngineWarnings = []model.EngineWarning{graph, depth, graph, unsanitized}
	raw, err := RenderJSON(&r, "fixture-warning-secret")
	if err != nil {
		t.Fatal(err)
	}
	var got model.ScanReport
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	want := []model.EngineWarning{{Engine: clean, Kind: clean, RuleID: clean, Detail: clean}, depth, graph}
	if !slices.Equal(got.Coverage.AnalysisLimits.EngineWarnings, want) || bytes.Count(raw, []byte(`"rule_id":`)) != 2 {
		t.Fatalf("unexpected warnings: %s", raw)
	}
}

func TestJSONCheckoutAndOrderIndependence(t *testing.T) {
	build := func(root string, reverse bool) []byte {
		t.Helper()
		r := emptyReport()
		r.Target.RepoName = filepath.Base(root)
		r.Target.Languages = []string{"typescript", "javascript", "python"}
		path, err := filepath.Rel(root, filepath.Join(root, "pkg", "server.py"))
		if err != nil {
			t.Fatal(err)
		}
		loc := model.Location{Path: filepath.ToSlash(path), StartLine: 3, StartColumn: 1, EndLine: 4, EndColumn: 10}
		r.Inventory = []model.ToolFact{{ToolID: "py:pkg/server.py:z", SourceLocation: &loc, Parameters: []model.Parameter{{Name: "b"}, {Name: "a"}}}, {ToolID: "py:pkg/server.py:a"}}
		r.Resources = []model.ResourceFact{
			{ResourceID: "res:py:pkg/server.py:z", SourceLocation: &loc, Parameters: []string{"z", "a"},
				InferredSinks: []model.Sink{{Span: loc, Category: "write"}, {Span: loc, Category: "read"}}},
			{ResourceID: "res:py:pkg/server.py:a"},
		}
		r.Coverage.PromptsDiscovered = 1
		r.Prompts = []model.PromptFact{
			{PromptID: "prompt:py:pkg/server.py:z", Name: "z", SourceLocation: &loc,
				Arguments:     []model.PromptArgument{{Name: "b", Description: new("b-desc")}, {Name: "a"}},
				InferredSinks: []model.Sink{{Span: loc, Category: "write"}, {Span: loc, Category: "read"}}},
			{PromptID: "prompt:py:pkg/server.py:a", Name: "a", SourceLocation: &loc},
		}
		r.ServerInstructions = []model.InstructionFact{
			{InstructionID: "instr:ts:pkg/a.ts#2", Location: loc, Text: "two", Resolved: true},
			{InstructionID: "instr:py:pkg/server.py#1", Location: loc, Text: "one"},
		}
		r.Transports = []model.TransportFact{
			{TransportID: "transport:py:pkg/server.py:stdio#1", Location: loc},
			{TransportID: "transport:py:pkg/server.py:sse#1", Location: loc},
		}
		r.Findings = []model.Finding{
			{Severity: model.Medium, ID: "R", Fingerprint: "c", Location: &loc},
			{Severity: model.High, ID: "R", Fingerprint: "b", Evidence: []model.EvidenceItem{
				{Detail: "b"}, {Detail: "a"},
				{Source: model.SourceCallChain, Detail: "call_chain", RedactedExcerpt: "z -> sink"},
				{Source: model.SourceCallChain, Detail: "call_chain", RedactedExcerpt: "a -> sink"},
			}, Mappings: model.Mappings{CWE: []string{"CWE-3", "CWE-2"}}},
			{Severity: model.High, ID: "R", Fingerprint: "a"},
			{Severity: model.High, ID: "A", Fingerprint: "z"},
		}
		r.Coverage.UnresolvedRegistrations = []model.UnresolvedRegistration{{Path: "z.py", Line: 2, Reason: "unknown"}, {Path: path, Line: 8}, {Path: path, Line: 4}}
		if reverse {
			slices.Reverse(r.Target.Languages)
			slices.Reverse(r.Inventory[0].Parameters)
			slices.Reverse(r.Resources[0].Parameters)
			slices.Reverse(r.Resources[0].InferredSinks)
			slices.Reverse(r.Resources)
			for i := range r.Prompts {
				slices.Reverse(r.Prompts[i].Arguments)
				slices.Reverse(r.Prompts[i].InferredSinks)
			}
			slices.Reverse(r.Prompts)
			slices.Reverse(r.ServerInstructions)
			slices.Reverse(r.Transports)
			slices.Reverse(r.Findings[1].Evidence)
			slices.Reverse(r.Findings[1].Mappings.CWE)
			slices.Reverse(r.Inventory)
			slices.Reverse(r.Findings)
			slices.Reverse(r.Coverage.UnresolvedRegistrations)
		}
		original, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		data, err := RenderJSON(&r, "")
		if err != nil {
			t.Fatal(err)
		}
		after, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(original, after) {
			t.Fatal("renderer mutated the caller's report")
		}
		if bytes.Contains(data, []byte(root)) {
			t.Fatal("checkout path leaked")
		}
		var got model.ScanReport
		if err := json.Unmarshal(data, &got); err != nil {
			t.Fatal(err)
		}
		var fps []string
		if !slices.Equal(got.Target.Languages, []string{"javascript", "python", "typescript"}) {
			t.Fatalf("unexpected target languages: %q", got.Target.Languages)
		}
		for _, f := range got.Findings {
			fps = append(fps, f.Fingerprint)
		}
		if !slices.Equal(fps, []string{"z", "a", "b", "c"}) || got.Inventory[0].ToolID != "py:pkg/server.py:a" ||
			got.Resources[0].ResourceID != "res:py:pkg/server.py:a" || !slices.Equal(got.Resources[1].Parameters, []string{"a", "z"}) ||
			got.Resources[1].InferredSinks[0].Category != "read" || got.Transports[0].TransportID != "transport:py:pkg/server.py:sse#1" ||
			got.Findings[2].Evidence[0].Detail != "a" || got.Findings[2].Evidence[2].RedactedExcerpt != "a -> sink" ||
			got.Coverage.UnresolvedRegistrations[0].Line != 4 || got.Coverage.UnresolvedRegistrations[2].Path != "z.py" ||
			got.Coverage.PromptsDiscovered != 1 || got.Prompts[0].PromptID != "prompt:py:pkg/server.py:a" ||
			got.Prompts[1].PromptID != "prompt:py:pkg/server.py:z" || got.Prompts[1].Arguments[0].Name != "a" ||
			got.Prompts[1].InferredSinks[0].Category != "read" ||
			got.ServerInstructions[0].InstructionID != "instr:py:pkg/server.py#1" ||
			got.ServerInstructions[1].InstructionID != "instr:ts:pkg/a.ts#2" {
			t.Fatalf("wrong ordering: %s", data)
		}
		return data
	}
	left := build(filepath.Join(t.TempDir(), "repo"), false)
	right := build(filepath.Join(t.TempDir(), "repo"), true)
	if !bytes.Equal(left, right) {
		t.Fatal("canonical bytes differ across checkout paths or input permutations")
	}
}

func TestJSONSanitizedAfterDecoding(t *testing.T) {
	const canary = "synthetic-canary"
	hostile := "\x1b[31m\u202e Bearer lightweight " + canary
	fingerprint := model.Fingerprint("rule", "server.py", "reader", "anchor")
	r := emptyReport()
	r.Inventory = []model.ToolFact{{DeclaredDescription: &hostile, Parameters: []model.Parameter{{Description: &hostile}}}}
	r.Findings = []model.Finding{{Fingerprint: fingerprint, Evidence: []model.EvidenceItem{{Detail: hostile, RedactedExcerpt: hostile + strings.Repeat("!", 1000)}}}}
	raw, err := RenderJSON(&r, canary)
	if err != nil {
		t.Fatal(err)
	}
	var got model.ScanReport
	if err = json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	e := got.Findings[0].Evidence[0]
	for _, s := range []string{*got.Inventory[0].DeclaredDescription, *got.Inventory[0].Parameters[0].Description, e.Detail, e.RedactedExcerpt} {
		if !strings.Contains(s, "<U+001B>[31m<U+202E> Bearer [REDACTED] [REDACTED]") || strings.ContainsAny(s, "\x1b\u202e") {
			t.Errorf("unsafe decoded text %q", s)
		}
	}
	if bytes.Contains(raw, []byte(canary)) || len(e.RedactedExcerpt) > excerptBytes || got.Findings[0].Fingerprint != fingerprint {
		t.Fatal("credential, excerpt or digest contract violated")
	}
	// Inject the canary into the digest, which bypasses prose redaction.
	for _, needle := range []string{canary, "<synthetic>&"} {
		r.Findings[0].Fingerprint = needle
		if raw, err := RenderJSON(&r, needle); err == nil || raw != nil || strings.Contains(err.Error(), needle) {
			t.Fatal("guard did not fail closed")
		}
	}
}

func TestJSONPreservesFixturePathEvidence(t *testing.T) {
	const id = "0123456789abcdef0123456789abcdef"
	const canary = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"
	const detail = "boundary_claim=run_cmd_workspace_placeholder payload=../restricted-mut/" + id + " mut_diff=added"
	const excerpt = "payload=/restricted-mut/" + id
	r := emptyReport()
	r.Findings = []model.Finding{{Evidence: []model.EvidenceItem{{
		Kind: model.EvidenceObserved, Source: model.SourceSandboxFS,
		Detail: detail, RedactedExcerpt: excerpt + " " + canary,
	}}}}
	raw, err := RenderJSON(&r, canary)
	if err != nil {
		t.Fatal(err)
	}
	var got model.ScanReport
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	e := got.Findings[0].Evidence[0]
	if e.Detail != detail || e.RedactedExcerpt != excerpt+" "+redacted || bytes.Contains(raw, []byte(canary)) {
		t.Fatalf("unexpected fixture evidence: %s", raw)
	}
}

func TestJSONRejectsInvalidPathsAndFatalExit(t *testing.T) {
	for _, path := range []string{"/tmp/scan/server.py", "../server.py", "pkg/../server.py", `C:\checkout\server.py`, `\\host\repo\server.py`} {
		r := emptyReport()
		r.Findings = []model.Finding{{Location: &model.Location{Path: path}}}
		if data, err := RenderJSON(&r, ""); err == nil || data != nil {
			t.Errorf("accepted path %q", path)
		}
	}
	r := emptyReport()
	r.Summary.AnalysisExitCode = 2
	if data, err := RenderJSON(&r, ""); err == nil || data != nil {
		t.Fatal("rendered fatal exit code")
	}
	r = emptyReport()
	r.Target.Mode = "other"
	if data, err := RenderJSON(&r, ""); err == nil || data != nil {
		t.Fatal("rendered invalid target mode")
	}
}

func TestJSONRejectsInvalidSchemaAndLanguages(t *testing.T) {
	r := emptyReport()
	r.SchemaVersion = "1.0"
	if data, err := RenderJSON(&r, ""); err == nil || data != nil {
		t.Fatal("rendered a schema 1.0 report")
	}
	r.SchemaVersion = model.SchemaVersion
	for _, lang := range []string{"", "all", "js", "go"} {
		r.Target.Languages = []string{lang}
		if data, err := RenderJSON(&r, ""); err == nil || data != nil {
			t.Errorf("rendered noncanonical language %q", lang)
		}
	}
}

func TestJSONStaticToolIDPaths(t *testing.T) {
	for _, id := range []string{
		"py:/etc/passwd:foo", "ts:/etc/passwd:foo", "js:../escape:bar",
		`js:..\escape:bar`, `ts:\etc\passwd:foo`, "ts:..:foo", "ts:..",
		`ts:C:\checkout\server.ts:foo`,
	} {
		r := emptyReport()
		r.Inventory = []model.ToolFact{{ToolID: id}}
		if data, err := RenderJSON(&r, ""); err == nil || data != nil {
			t.Errorf("rendered unsafe tool ID %q", id)
		}
	}
	for _, id := range []string{"ts:src/a:b.ts:foo:bar", "js:dist/app.js:?2", "ts:..valid.ts:foo", "live:../name"} {
		r := emptyReport()
		r.Inventory = []model.ToolFact{{ToolID: id}}
		data, err := RenderJSON(&r, "")
		if err != nil || !bytes.Contains(data, []byte(id)) {
			t.Errorf("expected tool ID %q in report: %v", id, err)
		}
	}
}

func TestJSONStaticSurfaceIDPaths(t *testing.T) {
	for _, id := range []string{
		"res:ts:../escape:file://{p}", "transport:py:/etc/passwd:sse#1",
		"res:js:src/../escape.mjs:?1", `res:py:C:\outside\x.py:name`,
		`transport:ts:src\..\index.ts:stdio#1`, "transport:js:src/a%3Ab/../c.js:sse#1",
		"res:ts:src/a%3Ab/../c.ts:file://{p}", "res:ts:src/%2e%2e/c.ts:name", "res:js:bad%.js:name",
		"transport:py:C%3A/outside.py:sse#1", "res:ts:src/server.ts:", "transport:ts:src/server.ts:",
	} {
		r := emptyReport()
		r.Findings = []model.Finding{{SurfaceID: id}}
		if data, err := RenderJSON(&r, ""); err == nil || data != nil {
			t.Errorf("rendered unsafe finding surface %q", id)
		}
		r.Findings = nil
		if strings.HasPrefix(id, "res:") {
			r.Resources = []model.ResourceFact{{ResourceID: id}}
		} else {
			r.Transports = []model.TransportFact{{TransportID: id, Location: model.Location{Path: "index.ts"}}}
		}
		if data, err := RenderJSON(&r, ""); err == nil || data != nil {
			t.Errorf("rendered unsafe inventory ID %q", id)
		}
	}
	for _, id := range []string{"res:ts:src/a%3Ab.ts:file://data/../{p}", "transport:js:src/a%253Ab.js:sse#1", "live-res:file:///data/{p}"} {
		r := emptyReport()
		r.Findings = []model.Finding{{SurfaceID: id}}
		if data, err := RenderJSON(&r, ""); err != nil || !bytes.Contains(data, []byte(id)) {
			t.Errorf("expected surface %q in report: %v", id, err)
		}
	}
}

func TestJSONPreservesStructuredIdentifiersAndMultilineProse(t *testing.T) {
	const (
		canary    = "synthetic-canary"
		digestRef = "localhost/mcp@sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
		hexPath   = "pkg/65fbc132d649a07e7b492a3c20df81e5/server.py"
		toolID    = "py:pkg/65fbc132d649a07e7b492a3c20df81e5/server.py:reader"
		multiline = "line1\n\tindented\r\n\x1b[31m\u202E Bearer tok123 " + canary
	)
	r := emptyReport()
	r.Target.Mode = "verify"
	r.Target.Image = &model.Image{Ref: digestRef, ImageID: "sha256:abc"}
	r.Inventory = []model.ToolFact{{
		ToolID:              toolID,
		Name:                "reader",
		SourceLocation:      &model.Location{Path: hexPath, StartLine: 1, StartColumn: 1, EndLine: 2, EndColumn: 1},
		DeclaredDescription: new(multiline),
		LiveDescription:     new(multiline),
		Parameters:          []model.Parameter{{Name: "path", DeclaredType: "str", Description: new(multiline)}},
	}}
	r.Findings = []model.Finding{{
		ID:          "POISON-PROMPT-OVERRIDE",
		Fingerprint: "fp1",
		Origin:      model.OriginStatic,
		Family:      model.FamilyPoisoning,
		Summary:     multiline,
		Remediation: multiline,
		ToolID:      toolID,
		Location:    &model.Location{Path: hexPath, StartLine: 1, StartColumn: 1, EndLine: 2, EndColumn: 1},
		Evidence: []model.EvidenceItem{{
			Kind:            model.EvidenceDeclared,
			Source:          model.SourceTreeSitter,
			Detail:          "single\nline",
			RedactedExcerpt: multiline,
		}},
	}}

	raw, err := RenderJSON(&r, canary)
	if err != nil {
		t.Fatalf("RenderJSON error: %v", err)
	}
	var got model.ScanReport
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if got.Target.Image == nil || got.Target.Image.Ref != digestRef {
		t.Fatalf("Target.Image.Ref = %+v, want %q", got.Target.Image, digestRef)
	}
	if got.Inventory[0].ToolID != toolID || got.Inventory[0].SourceLocation.Path != hexPath {
		t.Fatalf("identifier corrupted: %+v", got.Inventory[0])
	}
	if got.Findings[0].ToolID != toolID || got.Findings[0].Location.Path != hexPath {
		t.Fatalf("finding identifier corrupted: %+v", got.Findings[0])
	}
	const wantMultiline = "line1\n\tindented<U+000D>\n<U+001B>[31m<U+202E> Bearer [REDACTED] [REDACTED]"
	for _, s := range []string{
		*got.Inventory[0].DeclaredDescription,
		*got.Inventory[0].LiveDescription,
		*got.Inventory[0].Parameters[0].Description,
		got.Findings[0].Summary,
		got.Findings[0].Remediation,
		got.Findings[0].Evidence[0].RedactedExcerpt,
	} {
		if s != wantMultiline {
			t.Errorf("multiline field = %q, want %q", s, wantMultiline)
		}
	}
	if got.Findings[0].Evidence[0].Detail != "single<U+000A>line" {
		t.Errorf("single-line detail = %q", got.Findings[0].Evidence[0].Detail)
	}
}

func TestJSONPromptsAndInstructionsOmitEmpty(t *testing.T) {
	base := emptyReport()
	baseline, err := RenderJSON(&base, "")
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"prompts", "server_instructions", "prompts_discovered"} {
		if bytes.Contains(baseline, []byte(`"`+key+`"`)) {
			t.Fatalf("empty report emitted %q: %s", key, baseline)
		}
	}
	withEmpty := emptyReport()
	withEmpty.Prompts = []model.PromptFact{}
	withEmpty.ServerInstructions = []model.InstructionFact{}
	if emptyJSON, err := RenderJSON(&withEmpty, ""); err != nil || !bytes.Equal(baseline, emptyJSON) {
		t.Fatalf("empty prompt surfaces changed schema JSON: %v\n%s", err, emptyJSON)
	}
}

func TestJSONPromptAndInstructionProjection(t *testing.T) {
	loc := model.Location{Path: "src/server.py", StartLine: 3, StartColumn: 1, EndLine: 5, EndColumn: 20}
	decl := model.Location{Path: "ignored.py", StartLine: 1, StartColumn: 1, EndLine: 1, EndColumn: 5}
	title := "ignored-title"
	desc := "Summarize an item"
	argDesc := "Item identifier"
	r := emptyReport()
	r.Coverage.PromptsDiscovered = 2
	r.Prompts = []model.PromptFact{
		{
			PromptID: "prompt:py:server.py:minimal",
			Name:     "minimal",
		},
		{
			DeclarationLocation: &decl,
			DeclaredTitle:       &title,
			TemplateLiterals:    []string{"template-secret"},
			PromptID:            "prompt:ts:src/server.ts:summary",
			Name:                "summary",
			SourceLocation:      &loc,
			DeclaredDescription: &desc,
			DescriptionResolved: true,
			Arguments: []model.PromptArgument{
				{Name: "style", Description: nil, DescriptionResolved: false},
				{Name: "item", Required: true, Description: &argDesc, DescriptionResolved: true},
			},
			InferredSinks: []model.Sink{{Category: "fs_read", RuleID: "fs-read", Span: loc, NormalizedCallee: "readFile"}},
		},
	}
	r.ServerInstructions = []model.InstructionFact{
		{InstructionID: "instr:py:server.py#2", Location: loc, Text: "dynamic", Resolved: false},
		{InstructionID: "instr:py:server.py#1", Location: loc, Text: "Use tools carefully.", Resolved: true},
	}
	before, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := RenderJSON(&r, "")
	if err != nil {
		t.Fatal(err)
	}
	after, err := json.Marshal(r)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatalf("renderer mutated report: %v", err)
	}
	for _, hidden := range []string{"declaration_location", "declared_title", "template_literals", "ignored.py", "ignored-title", "template-secret"} {
		if bytes.Contains(raw, []byte(hidden)) {
			t.Fatalf("report emitted hidden prompt field %q: %s", hidden, raw)
		}
	}
	var decoded struct {
		Prompts            []map[string]any `json:"prompts"`
		ServerInstructions []map[string]any `json:"server_instructions"`
		Coverage           map[string]any   `json:"coverage"`
	}
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	if len(decoded.Prompts) != 2 || decoded.Prompts[0]["prompt_id"] != "prompt:py:server.py:minimal" {
		t.Fatalf("unexpected prompts: %s", raw)
	}
	minimal := decoded.Prompts[0]
	if minimal["source_location"] != nil {
		t.Errorf("minimal source_location = %#v, want nil", minimal["source_location"])
	}
	if desc, ok := minimal["declared_description"]; !ok || desc != nil {
		t.Errorf("minimal declared_description = %#v (present=%v), want explicit null", desc, ok)
	}
	if args, ok := minimal["arguments"].([]any); !ok || len(args) != 0 {
		t.Errorf("minimal arguments = %#v, want []", minimal["arguments"])
	}
	if sinks, ok := minimal["inferred_sinks"].([]any); !ok || len(sinks) != 0 {
		t.Errorf("minimal inferred_sinks = %#v, want []", minimal["inferred_sinks"])
	}
	full := decoded.Prompts[1]
	if full["prompt_id"] != "prompt:ts:src/server.ts:summary" || full["name"] != "summary" ||
		full["declared_description"] != "Summarize an item" || full["description_resolved"] != true {
		t.Errorf("unexpected full prompt: %#v", full)
	}
	sourceLocation, ok := full["source_location"].(map[string]any)
	if !ok || sourceLocation["path"] != "src/server.py" || sourceLocation["start_line"] != float64(3) {
		t.Errorf("full source_location = %#v", full["source_location"])
	}
	args, ok := full["arguments"].([]any)
	if !ok || len(args) != 2 {
		t.Fatalf("full arguments = %#v", full["arguments"])
	}
	arg0, ok := args[0].(map[string]any)
	if !ok || arg0["name"] != "item" || arg0["required"] != true || arg0["description"] != "Item identifier" || arg0["description_resolved"] != true {
		t.Errorf("first argument = %#v", args[0])
	}
	arg1, ok := args[1].(map[string]any)
	if !ok || arg1["name"] != "style" || arg1["description_resolved"] != false {
		t.Errorf("second argument = %#v", args[1])
	}
	if _, exists := arg1["required"]; exists {
		t.Errorf("false required was not omitted: %#v", arg1)
	}
	if desc, exists := arg1["description"]; !exists || desc != nil {
		t.Errorf("missing argument description = %#v (present=%v), want explicit null", desc, exists)
	}
	sinks, ok := full["inferred_sinks"].([]any)
	if !ok || len(sinks) != 1 {
		t.Fatalf("full inferred_sinks = %#v", full["inferred_sinks"])
	}
	sink0, ok := sinks[0].(map[string]any)
	if !ok || sink0["category"] != "fs_read" || sink0["rule_id"] != "fs-read" || sink0["normalized_callee"] != "readFile" {
		t.Errorf("inferred sink = %#v", sinks[0])
	}
	if decoded.Coverage["prompts_discovered"] != float64(2) {
		t.Errorf("prompts_discovered = %#v", decoded.Coverage["prompts_discovered"])
	}
	if len(decoded.ServerInstructions) != 2 {
		t.Fatalf("server_instructions = %#v", decoded.ServerInstructions)
	}
	firstInstruction := decoded.ServerInstructions[0]
	if firstInstruction["instruction_id"] != "instr:py:server.py#1" || firstInstruction["text"] != "Use tools carefully." || firstInstruction["resolved"] != true {
		t.Errorf("first instruction = %#v", firstInstruction)
	}
	instructionLoc, ok := firstInstruction["location"].(map[string]any)
	if !ok || instructionLoc["path"] != "src/server.py" || instructionLoc["start_line"] != float64(3) {
		t.Errorf("instruction location = %#v", firstInstruction["location"])
	}
	if decoded.ServerInstructions[1]["instruction_id"] != "instr:py:server.py#2" || decoded.ServerInstructions[1]["resolved"] != false {
		t.Errorf("second instruction = %#v", decoded.ServerInstructions[1])
	}
	var typed model.ScanReport
	if err := json.Unmarshal(raw, &typed); err != nil {
		t.Fatal(err)
	}
	if typed.Coverage.PromptsDiscovered != 2 || len(typed.Prompts) != 2 || len(typed.ServerInstructions) != 2 {
		t.Fatalf("typed decode = %+v", typed)
	}
}

func TestJSONPromptsAndInstructionsSanitization(t *testing.T) {
	const canary = "synthetic-prompt-canary"
	hostile := "line1\n\x1b[31m\u202e Bearer tok123 " + canary
	desc, argDesc := hostile, hostile
	r := emptyReport()
	r.Coverage.PromptsDiscovered = 1
	r.Prompts = []model.PromptFact{{
		PromptID:            "prompt:py:src/server.py:summary",
		Name:                "summary\u202e",
		SourceLocation:      &model.Location{Path: "src/server.py", StartLine: 1, StartColumn: 1, EndLine: 2, EndColumn: 1},
		DeclaredDescription: &desc,
		DescriptionResolved: true,
		Arguments:           []model.PromptArgument{{Name: "item\u202e", Description: &argDesc, DescriptionResolved: true}},
	}}
	r.ServerInstructions = []model.InstructionFact{{
		InstructionID: "instr:py:src/server.py#1",
		Location:      model.Location{Path: "src/server.py", StartLine: 3, StartColumn: 1, EndLine: 4, EndColumn: 1},
		Text:          hostile,
		Resolved:      true,
	}}
	before, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := RenderJSON(&r, canary)
	if err != nil {
		t.Fatal(err)
	}
	after, err := json.Marshal(r)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatalf("renderer mutated report: %v", err)
	}
	if bytes.Contains(raw, []byte(canary)) || bytes.ContainsAny(raw, "\x1b\u202e") {
		t.Fatalf("prompt or instruction leaked hostile text: %s", raw)
	}
	var got model.ScanReport
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	const wantMultiline = "line1\n<U+001B>[31m<U+202E> Bearer [REDACTED] [REDACTED]"
	if got.Prompts[0].Name != "summary<U+202E>" || got.Prompts[0].Arguments[0].Name != "item<U+202E>" {
		t.Errorf("prompt names not escaped: %+v", got.Prompts[0])
	}
	if got.Prompts[0].DeclaredDescription == nil || *got.Prompts[0].DeclaredDescription != wantMultiline {
		t.Errorf("prompt description = %v, want %q", got.Prompts[0].DeclaredDescription, wantMultiline)
	}
	if got.Prompts[0].Arguments[0].Description == nil || *got.Prompts[0].Arguments[0].Description != wantMultiline {
		t.Errorf("argument description = %v, want %q", got.Prompts[0].Arguments[0].Description, wantMultiline)
	}
	if got.ServerInstructions[0].Text != wantMultiline {
		t.Errorf("instruction text = %q, want %q", got.ServerInstructions[0].Text, wantMultiline)
	}
	terminal, err := RenderTerminal(&r, canary, true)
	if err != nil {
		t.Fatal(err)
	}
	page, err := RenderHTML(&r, canary)
	if err != nil {
		t.Fatal(err)
	}
	for _, data := range [][]byte{terminal, page} {
		if bytes.Contains(data, []byte(canary)) || bytes.ContainsAny(data, "\x1b\u202e") {
			t.Fatalf("terminal or HTML leaked hostile prompt or instruction text: %s", data)
		}
	}
}

func TestJSONPromptInstructionIDValidation(t *testing.T) {
	for _, id := range []string{
		"prompt:ts:../escape:name", "prompt:py:/etc/passwd:name",
		"prompt:js:src/%2e%2e/c.js:name", "prompt:js:bad%.js:name",
		"prompt:ts:src/a%3Ab.ts:", "prompt:go:a.go:name",
	} {
		r := emptyReport()
		r.Prompts = []model.PromptFact{{PromptID: id}}
		if data, err := RenderJSON(&r, ""); err == nil || data != nil {
			t.Errorf("rendered unsafe prompt ID %q", id)
		}
		r = emptyReport()
		r.Findings = []model.Finding{{SurfaceID: id}}
		if data, err := RenderJSON(&r, ""); err == nil || data != nil {
			t.Errorf("rendered unsafe prompt finding surface %q", id)
		}
	}
	for _, id := range []string{
		"instr:ts:../escape#1", "instr:py:/etc/passwd#1", "instr:js:src/../c.js#1",
		"instr:ts:src/%2e%2e/c.ts#1", "instr:ts:bad%.ts#1", "instr:go:a.go#1",
		"instr:ts:a.ts", "instr:ts:a.ts#", "instr:ts:a.ts#x", `instr:ts:C:\a.ts#1`,
	} {
		r := emptyReport()
		r.ServerInstructions = []model.InstructionFact{{InstructionID: id}}
		if data, err := RenderJSON(&r, ""); err == nil || data != nil {
			t.Errorf("rendered unsafe instruction ID %q", id)
		}
	}
	for _, valid := range []string{
		"prompt:ts:src/a%253Ab.ts:file://data/../{p}",
		"prompt:py:server.py:?1",
		"prompt:ts:src/a%253Ab.ts:name#2",
		"live-prompt:summary",
	} {
		r := emptyReport()
		r.Prompts = []model.PromptFact{{PromptID: valid}}
		if data, err := RenderJSON(&r, ""); err != nil || !bytes.Contains(data, []byte(valid)) {
			t.Errorf("expected prompt ID %q in report: %v", valid, err)
		}
	}
	for _, valid := range []string{"instr:ts:src/a%253Ab.ts#2", "instr:js:app.js#1", "live-instr:server#1"} {
		r := emptyReport()
		r.ServerInstructions = []model.InstructionFact{{InstructionID: valid, Location: model.Location{Path: "a.py"}}}
		if data, err := RenderJSON(&r, ""); err != nil || !bytes.Contains(data, []byte(valid)) {
			t.Errorf("expected instruction ID %q in report: %v", valid, err)
		}
	}
	r := emptyReport()
	r.Prompts = []model.PromptFact{{PromptID: "prompt:py:a.py:p", SourceLocation: &model.Location{Path: "../escape.py"}}}
	if data, err := RenderJSON(&r, ""); err == nil || data != nil {
		t.Fatal("rendered prompt with unsafe source location")
	}
	r = emptyReport()
	r.ServerInstructions = []model.InstructionFact{{InstructionID: "instr:py:a.py#1", Location: model.Location{Path: "../escape.py"}}}
	if data, err := RenderJSON(&r, ""); err == nil || data != nil {
		t.Fatal("rendered instruction with unsafe location")
	}
}

func TestJSONSamplingIDValidation(t *testing.T) {
	for _, id := range []string{
		"sampling:ts:../escape#1", "sampling:py:/etc/passwd#1", "sampling:js:src/%2e%2e/c.js#1",
		"sampling:js:bad%.js#1", "sampling:ts:src/a%3Ab.ts:", "sampling:go:a.go#1",
		"sampling:ts:src/a.ts", "sampling:ts:src/a.ts#", "sampling:ts:src/a.ts#x",
		`sampling:ts:C:\a.ts#1`, "sampling:ts:src/../c.ts#1",
	} {
		r := emptyReport()
		r.Findings = []model.Finding{{SurfaceID: id}}
		if data, err := RenderJSON(&r, ""); err == nil || data != nil {
			t.Errorf("rendered unsafe sampling surface %q", id)
		}
	}
	for _, valid := range []string{
		"sampling:ts:src/a%253Ab.ts#2",
		"sampling:py:server.py#1",
		"sampling:js:app.js#10",
	} {
		r := emptyReport()
		r.Findings = []model.Finding{{SurfaceID: valid}}
		if data, err := RenderJSON(&r, ""); err != nil || !bytes.Contains(data, []byte(valid)) {
			t.Errorf("expected sampling surface %q in report: %v", valid, err)
		}
	}
}

func TestJSONTransportBindHostAndCORSFieldsOmitEmpty(t *testing.T) {
	r := emptyReport()
	r.Transports = []model.TransportFact{
		{
			TransportID:     "transport:ts:a.ts:streamable_http#1",
			Kind:            "streamable_http",
			Location:        model.Location{Path: "a.ts", StartLine: 1, StartColumn: 1, EndLine: 1, EndColumn: 10},
			BindHost:        new("0.0.0.0"),
			BindHostSource:  "env_default",
			ReflectedCORS:   true,
			CredentialsCORS: true,
		},
		{
			TransportID: "transport:ts:b.ts:sse#1",
			Kind:        "sse",
			Location:    model.Location{Path: "b.ts", StartLine: 2, StartColumn: 1, EndLine: 2, EndColumn: 10},
			BindHost:    new("127.0.0.1"),
		},
	}
	raw, err := RenderJSON(&r, "")
	if err != nil {
		t.Fatalf("RenderJSON error: %v", err)
	}
	var decoded struct {
		Transports []map[string]any `json:"transports"`
	}
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(decoded.Transports) != 2 {
		t.Fatalf("got %d transports, want 2", len(decoded.Transports))
	}
	first, second := decoded.Transports[0], decoded.Transports[1]
	if first["bind_host_source"] != "env_default" || first["reflected_cors"] != true || first["credentials_cors"] != true {
		t.Fatalf("expected v7 transport fields on first transport: %+v", first)
	}
	for _, key := range []string{"bind_host_source", "reflected_cors", "credentials_cors"} {
		if _, exists := second[key]; exists {
			t.Fatalf("expected %q to be omitted on second transport: %+v", key, second)
		}
	}
}
