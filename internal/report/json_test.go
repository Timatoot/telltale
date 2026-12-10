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
	"schema_version":"1.2","tool":{"name":"telltale","version":"dev","opengrep_version":"","runtime_backend":"none","runtime_version":null,"interfile_enabled":false},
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
			got.Coverage.UnresolvedRegistrations[0].Line != 4 || got.Coverage.UnresolvedRegistrations[2].Path != "z.py" {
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

func TestJSONTransportV7FieldsAndOmitEmpty(t *testing.T) {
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
