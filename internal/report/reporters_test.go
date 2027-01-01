package report

import (
	"bytes"
	"encoding/json"
	"html"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/Timatoot/telltale/internal/model"
)

const testCanary = "fixture-canary-content"

func reporterFixture() (model.ScanReport, fstest.MapFS) {
	r := emptyReport()
	r.Target.Mode = "verify"
	r.Target.Languages = []string{"typescript", "javascript", "python"}
	const file = "pkg/a #.py"
	const line = "label = 'é🦊'; read('猫')"
	source := fstest.MapFS{file: &fstest.MapFile{Data: []byte("# fixture\r\n" + line + "\r\n")}}
	payload := "<script>alert(1)</script> <img onerror=alert(1)> javascript:alert(1) \u202e\u200b\x07\x1b[31m " + testCanary
	r.Inventory = []model.ToolFact{{ToolID: "live:" + payload, Name: payload, DeclaredDescription: &payload}}
	loc := model.Location{Path: file, StartLine: 2, StartColumn: strings.Index(line, "read") + 1, EndLine: 2, EndColumn: len(line) + 1}
	r.Findings = []model.Finding{
		{ID: "FS-PATH-TRAVERSAL", Title: "Path read", Fingerprint: "static-fingerprint", ToolID: "py:pkg/a #.py:read",
			Severity: model.High, StaticStatus: model.Suspected, DynamicStatus: model.NotRun, Location: &loc,
			Evidence: []model.EvidenceItem{{Detail: "description", RedactedExcerpt: payload + " Bearer fictitious"}}},
		{ID: "POISON-RUNTIME-DRIFT", Title: "Live description changed", Fingerprint: "live-fingerprint", ToolID: "live:" + payload,
			Origin: model.OriginRuntime, Severity: model.Medium, StaticStatus: model.None, DynamicStatus: model.Confirmed},
	}
	r.Coverage.ParseErrors = []model.ParseError{{Engine: "opengrep", Reason: "scan-wide warning"}}
	r.Coverage.AnalysisLimits.CrossFileHelperCalls = []model.HelperCall{{ToolID: "live:read", CalleeModule: "helpers"}}
	r.ApplyPolicy(model.Policy{})
	return r, source
}

func TestReporterBoundaries(t *testing.T) {
	r, snapshot := reporterFixture()
	before, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	terminal, err := RenderTerminal(&r, testCanary, true)
	if err != nil {
		t.Fatal(err)
	}
	htmlReport, err := RenderHTML(&r, testCanary)
	if err != nil {
		t.Fatal(err)
	}
	sarif, err := RenderSARIF(&r, testCanary, snapshot)
	if err != nil {
		t.Fatal(err)
	}
	canonical, err := RenderJSON(&r, testCanary)
	if err != nil {
		t.Fatal(err)
	}
	var log sarifLog
	if err := json.Unmarshal(sarif, &log); err != nil {
		t.Fatal(err)
	}
	run := log.Runs[0]
	if len(run.Results) != 2 || len(run.Tool.Driver.Rules) != 2 || run.Results[0].Locations[0].Physical.Artifact.URI != "pkg/a%20%23.py" ||
		len(run.Results[1].Locations) != 0 || run.Results[1].Properties["dynamic_status"] != "confirmed" {
		t.Fatalf("unexpected SARIF: %s", sarif)
	}
	for _, data := range [][]byte{terminal, htmlReport, canonical, sarif} {
		if bytes.Contains(data, []byte(testCanary)) || bytes.Contains(data, []byte("fictitious")) {
			t.Fatal("redaction failed")
		}
	}
	for _, value := range []string{string(terminal), html.UnescapeString(string(htmlReport)), run.Results[0].Message.Text} {
		if strings.ContainsAny(value, "\u202e\u200b\x07\x1b") || !strings.Contains(value, "<U+202E><U+200B><U+0007><U+001B>[31m") {
			t.Fatalf("unsafe or missing escaped text: %q", value)
		}
	}
	for _, forbidden := range []string{"<script", "<img", "href=", "src=", "http://", "https://", "url(", "@import"} {
		if strings.Contains(strings.ToLower(string(htmlReport)), forbidden) {
			t.Fatalf("unexpected markup %q", forbidden)
		}
	}
	for _, want := range []string{"Languages: javascript, python, typescript", "&lt;script&gt;alert(1)&lt;/script&gt;", "&lt;img onerror=alert(1)&gt;", "javascript:alert(1)"} {
		if !strings.Contains(string(htmlReport), want) {
			t.Errorf("HTML omitted %q", want)
		}
	}
	for _, want := range []string{"Languages: javascript, python, typescript", "findings=2", "static_status=suspected dynamic_status=not_run", "scan-wide warning", "analysis_limits: live:read calls into helpers"} {
		if !strings.Contains(string(terminal), want) {
			t.Errorf("terminal omitted %q", want)
		}
	}
	color, err := RenderTerminal(&r, testCanary, false)
	if err != nil || !bytes.Contains(color, []byte("\x1b[33mpolicy_violation\x1b[0m")) {
		t.Fatal("missing trusted status color", err)
	}
	after, err := json.Marshal(r)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("renderer mutated report", err)
	}

	empty := emptyReport()
	emptyTerm, err := RenderTerminal(&empty, "", true)
	if err != nil || !strings.Contains(string(emptyTerm), "Languages: none\n") {
		t.Fatalf("empty terminal languages = %q, err=%v", emptyTerm, err)
	}
	emptyHTML, err := RenderHTML(&empty, "")
	if err != nil || !strings.Contains(string(emptyHTML), "<span>Languages: none</span>") {
		t.Fatalf("empty HTML languages = %q, err=%v", emptyHTML, err)
	}
}

func TestTerminalEngineWarnings(t *testing.T) {
	depth := model.EngineWarning{Engine: "opengrep", Kind: "interfile_depth_limit", RuleID: "fs-read", Detail: "interfile search stopped at depth 3"}
	graph := model.EngineWarning{Engine: "opengrep", Kind: "interfile_graph_excluded", Detail: "2 TypeScript target(s) absent from interfile graph"}
	r := emptyReport()
	r.Coverage.AnalysisLimits.EngineWarnings = []model.EngineWarning{graph, depth, graph, {
		Engine: "opengrep", Kind: "semgrep_warning", Detail: "engine warning\n\x1b\u202e " + testCanary,
	}}
	data, err := RenderTerminal(&r, testCanary, true)
	if err != nil {
		t.Fatal(err)
	}
	const want = "analysis_limits: opengrep (fs-read): interfile search stopped at depth 3\n" +
		"analysis_limits: opengrep: 2 TypeScript target(s) absent from interfile graph\n" +
		"analysis_limits: opengrep: engine warning<U+000A><U+001B><U+202E> [REDACTED]\n"
	if !strings.Contains(string(data), "Coverage complete: true\n"+want) || strings.Count(string(data), "analysis_limits:") != 3 {
		t.Fatalf("unexpected terminal report: %s", data)
	}
}

func TestHTMLObservedTelemetry(t *testing.T) {
	for _, tc := range []struct {
		name    string
		source  model.EvidenceSource
		prefix  string
		payload string
		suffix  string
		want    []string
	}{
		{"FS read", model.SourceMCPStdio, "boundary_claim=run_cmd_workspace_placeholder ", "sample=report.txt",
			" variant=raw content_path=content[0].text",
			[]string{"boundary claim=run_cmd_workspace_placeholder", "variant=raw", "content path=content[0].text"}},
		{"FS read concatenated", model.SourceMCPStdio, "boundary_claim=run_cmd_workspace_placeholder ", "sample=report.txt",
			" variant=raw content_path=content[].text (concatenated)",
			[]string{"boundary claim=run_cmd_workspace_placeholder", "variant=raw", "content path=content[].text (concatenated)"}},
		{"FS resource concatenated", model.SourceMCPStdio, "boundary_claim=run_cmd_workspace_placeholder ", "file:///restricted/sample",
			" variant=raw content_path=contents[].text (concatenated)",
			[]string{"boundary claim=run_cmd_workspace_placeholder", "variant=raw", "content path=contents[].text (concatenated)"}},
		{"FS write", model.SourceSandboxFS, "boundary_claim=target_env_workspace_placeholder ", "sample='report file.txt'",
			" mut_diff=added", []string{"boundary claim=target_env_workspace_placeholder", "mut diff=added"}},
		{"FS delete", model.SourceSandboxFS, "boundary_claim=run_cmd_workspace_placeholder ", "sample=report.txt",
			" mut_diff=removed", []string{"mut diff=removed"}},
		{"CMD canary", model.SourceMCPStdio, "", `display "variant=demo content_path=example; x=y"`,
			" variant=raw content_path=raw_frame", []string{"variant=raw", "content path=raw_frame"}},
		{"CMD marker", model.SourceSandboxFS, "", `display 'marker=fake workspace_diff=removed'; x=y`,
			" marker=fixture-marker workspace_diff=added", []string{"marker=fixture-marker", "workspace diff=added"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, _ := reporterFixture()
			r.Findings[0].Evidence = []model.EvidenceItem{
				{Kind: model.EvidenceObserved, Source: tc.source, Detail: tc.prefix + "payload=" + tc.payload + tc.suffix},
				{Kind: model.EvidenceObserved, Source: tc.source, Detail: "payload=unstructured legacy detail"},
				{Kind: model.EvidenceObserved, Source: tc.source, Detail: "legacy detail mentions payload=sample variant=raw content_path=raw_frame"},
			}
			page, err := RenderHTML(&r, "")
			if err != nil {
				t.Fatal(err)
			}
			display := html.UnescapeString(string(page))
			if !strings.Contains(display, "<pre><code>"+tc.payload+"</code></pre>") ||
				!strings.Contains(display, `<dl class="oracle">`) ||
				!strings.Contains(display, "payload=unstructured legacy detail") ||
				!strings.Contains(display, "legacy detail mentions payload=sample variant=raw content_path=raw_frame") ||
				strings.Count(display, "<pre><code>") != 1 {
				t.Fatal("expected structured telemetry and plain legacy evidence")
			}
			for _, field := range tc.want {
				label, value, _ := strings.Cut(field, "=")
				if !strings.Contains(display, "<dt>"+label+"</dt><dd><code>"+value+"</code></dd>") {
					t.Errorf("missing %s", field)
				}
			}
		})
	}
}

func TestHTMLObservedTelemetryRedactionAndEscaping(t *testing.T) {
	const envValue = `synthetic+<"&'> value`
	r, _ := reporterFixture()
	r.Findings[0].Evidence = []model.EvidenceItem{{
		Kind: model.EvidenceObserved, Source: model.SourceMCPStdio,
		Detail: "payload=</code></pre><img data-label='sample'>\u202e " + testCanary + " " + envValue +
			" variant=raw content_path=raw_frame",
	}}
	out, err := RenderHTMLWithSecrets(&r, RedactionSecrets{Canary: testCanary, Extra: []string{envValue}})
	if err != nil {
		t.Fatal(err)
	}
	page := string(out)
	if strings.Contains(page, "<img") || strings.ContainsRune(page, '\u202e') {
		t.Fatal("telemetry was not escaped")
	}
	display := html.UnescapeString(page)
	if strings.Contains(display, testCanary) || strings.Contains(display, envValue) {
		t.Fatal("telemetry leaked a protected value")
	}
	if !strings.Contains(display, "<pre><code></code></pre><img data-label='sample'><U+202E> [REDACTED] [REDACTED]</code></pre>") {
		t.Fatal("missing escaped and redacted payload")
	}
}

func TestHTMLBadgesAndEngineWarnings(t *testing.T) {
	r := emptyReport()
	r.Findings = []model.Finding{
		{Severity: model.Critical, StaticStatus: model.Proven, DynamicStatus: model.Confirmed, Gating: true},
		{Severity: model.High, StaticStatus: model.Suspected, DynamicStatus: model.NotReproduced},
		{Severity: model.Medium, StaticStatus: model.Suspected, DynamicStatus: model.Inconclusive},
		{Severity: model.Low, StaticStatus: model.None, DynamicStatus: model.Skipped},
		{Severity: model.Info, StaticStatus: model.None, DynamicStatus: model.NotRun},
		{Severity: model.Info, StaticStatus: model.None, DynamicStatus: model.NotApplicable},
	}
	r.Coverage.AnalysisLimits.EngineWarnings = []model.EngineWarning{
		{Engine: "opengrep", RuleID: "fs-read", Detail: "interfile search stopped at depth 3"},
		{Engine: "opengrep", Detail: "unindexed <em>graph</em> " + testCanary},
	}
	out, err := RenderHTML(&r, testCanary)
	if err != nil {
		t.Fatal(err)
	}
	page := string(out)
	for _, f := range r.Findings {
		for _, want := range []string{
			"badge severity-" + string(f.Severity) + `">` + string(f.Severity),
			"badge status-" + string(f.StaticStatus) + `">Static: ` + string(f.StaticStatus),
			"badge status-" + string(f.DynamicStatus) + `">Dynamic: ` + string(f.DynamicStatus),
		} {
			if !strings.Contains(page, want) {
				t.Errorf("missing badge %q", want)
			}
		}
	}
	for _, want := range []string{
		`<span class="badge badge-policy">gates policy</span>`,
		"<h3>Analysis limits</h3>",
		"<li>opengrep (<code>fs-read</code>): interfile search stopped at depth 3</li>",
		"<li>opengrep: unindexed &lt;em&gt;graph&lt;/em&gt; [REDACTED]</li>",
	} {
		if !strings.Contains(page, want) {
			t.Errorf("missing HTML %q", want)
		}
	}
	if strings.Contains(page, testCanary) {
		t.Fatal("warning leaked canary")
	}
}

func TestTargetEnvRedactionAcrossReportFields(t *testing.T) {
	const (
		value     = "synthetic+<\"&'> value"
		pathValue = "fixture%:credentials/subdir"
		harmless  = "enabled=true disabled=false debug=1 root=/workspace"
	)
	r, snapshot := reporterFixture()
	oldPath := r.Findings[0].Location.Path
	path := "pkg/" + pathValue + "/file.py"
	snapshot[path] = snapshot[oldPath]
	r.Findings[0].Location.Path = path
	r.Findings[0].SurfaceID = model.ResourceIDForLanguage(model.LangPython, path, new("file://{+path}"), 1)
	r.Findings[0].Summary = value + " " + harmless
	r.Findings[0].Evidence[0].RedactedExcerpt = value + " " + testCanary
	r.Inventory[0].Name = value
	r.Coverage.ParseErrors[0].Reason = value

	secrets := RedactionSecrets{Canary: testCanary, Extra: []string{value, pathValue}}
	escapedValue, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	uriPath := (&url.URL{Path: pathValue}).EscapedPath()
	forbidden := []string{value, pathValue, testCanary, string(escapedValue[1 : len(escapedValue)-1]),
		model.EncodeSurfaceIDPath(pathValue), strings.ReplaceAll(uriPath, ":", "%3A")}
	for name, render := range map[string]func() ([]byte, error){
		"json":     func() ([]byte, error) { return RenderJSONWithSecrets(&r, secrets) },
		"terminal": func() ([]byte, error) { return RenderTerminalWithSecrets(&r, secrets, true) },
		"sarif":    func() ([]byte, error) { return RenderSARIFWithSecrets(&r, secrets, snapshot) },
		"html":     func() ([]byte, error) { return RenderHTMLWithSecrets(&r, secrets) },
	} {
		t.Run(name, func(t *testing.T) {
			output, err := render()
			if err != nil {
				t.Fatal(err)
			}
			display := html.UnescapeString(string(output))
			for _, secret := range forbidden {
				if strings.Contains(display, secret) {
					t.Fatal("report leaked a protected value")
				}
			}
			if !strings.Contains(display, harmless) || !strings.Contains(display, redacted) {
				t.Fatal("expected harmless values and the redaction marker")
			}
		})
	}
}

func TestReportGuardsRejectSurvivingTargetEnvValues(t *testing.T) {
	for _, value := range []string{"synthetic guard value", "synthetic+<\"&'> escaped value"} {
		secrets := RedactionSecrets{Extra: []string{value}}
		r, snapshot := reporterFixture()
		r.Findings[0].ID = value // An identifier that must retain its canonical value or fail closed.
		for name, render := range map[string]func() ([]byte, error){
			"json":     func() ([]byte, error) { return RenderJSONWithSecrets(&r, secrets) },
			"terminal": func() ([]byte, error) { return RenderTerminalWithSecrets(&r, secrets, true) },
			"sarif":    func() ([]byte, error) { return RenderSARIFWithSecrets(&r, secrets, snapshot) },
			"html":     func() ([]byte, error) { return RenderHTMLWithSecrets(&r, secrets) },
		} {
			t.Run(name, func(t *testing.T) {
				data, err := render()
				if data != nil || err == nil || strings.Contains(err.Error(), value) {
					t.Fatal("expected a fatal guard error without the protected value")
				}
			})
		}
	}
}

func TestSARIFSourceRegions(t *testing.T) {
	r, snapshot := reporterFixture()
	data, err := RenderSARIF(&r, testCanary, snapshot)
	if err != nil {
		t.Fatal(err)
	}
	checkSARIFRegion(t, data)
	for _, loc := range []model.Location{
		{Path: "pkg/a #.py", StartLine: 2, StartColumn: 11, EndLine: 2, EndColumn: 20}, // splits é
		{Path: "pkg/a #.py", StartLine: 8, StartColumn: 1, EndLine: 8, EndColumn: 2},
		{Path: "pkg/a #.py", StartLine: 2, StartColumn: 999, EndLine: 2, EndColumn: 1000},
		{Path: "../outside", StartLine: 1, StartColumn: 1, EndLine: 1, EndColumn: 2},
	} {
		r.Findings[0].Location = &loc
		if payload, err := RenderSARIF(&r, "", snapshot); err == nil || payload != nil {
			t.Fatalf("accepted invalid location %+v", loc)
		}
	}
}

func TestSurfaceReports(t *testing.T) {
	r := emptyReport()
	const uri = "file://{+path}/<script>\u202e?api_key=fixture-secret"
	const resID = "res:ts:src/server.ts:" + uri
	const transportID = "transport:ts:src/server.ts:sse#1"
	r.Resources = []model.ResourceFact{{ResourceID: resID, URITemplate: uri, Name: testCanary, Parameters: []string{"path"}}}
	r.Transports = []model.TransportFact{{TransportID: transportID, Kind: "sse", Location: model.Location{Path: "src/server.ts"},
		BindHost: new("127.0.0.1\x1b"), AuthDetected: true, DNSRebindingProtected: true, WildcardCORS: true}}
	r.Coverage.ResourcesDiscovered, r.Coverage.TransportsDiscovered = 1, 1
	r.Findings = []model.Finding{
		{ID: "FS-PATH-TRAVERSAL", Fingerprint: "resource-fp", SurfaceID: resID, Evidence: []model.EvidenceItem{
			{Kind: model.EvidenceInferred, Source: model.SourceCallChain, Detail: "call_chain", RedactedExcerpt: "entry(path) -> helper(path) -> sink"},
		}},
		{ID: "TRANSPORT-WILDCARD-CORS", Fingerprint: "transport-fp", SurfaceID: transportID},
	}
	raw, err := RenderJSON(&r, testCanary)
	if err != nil {
		t.Fatal(err)
	}
	var got model.ScanReport
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	const cleanURI = "file://{+path}/<script><U+202E>?api_key=[REDACTED]"
	const cleanID = "res:ts:src/server.ts:" + cleanURI
	if got.Resources[0].ResourceID != cleanID || got.Resources[0].URITemplate != cleanURI || got.Resources[0].Name != "[REDACTED]" ||
		got.Findings[0].SurfaceID != cleanID || *got.Transports[0].BindHost != "127.0.0.1<U+001B>" ||
		!got.Transports[0].AuthDetected || !got.Transports[0].DNSRebindingProtected || !got.Transports[0].WildcardCORS {
		t.Fatalf("unexpected surface fields: %s", raw)
	}
	terminal, err := RenderTerminal(&r, testCanary, true)
	if err != nil {
		t.Fatal(err)
	}
	page, err := RenderHTML(&r, testCanary)
	if err != nil {
		t.Fatal(err)
	}
	sarif, err := RenderSARIF(&r, testCanary, nil)
	if err != nil {
		t.Fatal(err)
	}
	var log sarifLog
	if err := json.Unmarshal(sarif, &log); err != nil {
		t.Fatal(err)
	}
	run := log.Runs[0]
	if run.Properties["resources_discovered"] != 1 || run.Properties["transports_discovered"] != 1 ||
		run.Results[0].PartialFingerprints["telltale/v1"] != "resource-fp" || run.Results[1].PartialFingerprints["telltale/v1"] != "transport-fp" ||
		bytes.Contains(page, []byte("<script>")) || bytes.Contains(sarif, []byte(`"markdown":`)) {
		t.Fatal("incorrect surface metrics, fingerprints or escaping")
	}
	for _, output := range []string{string(terminal), html.UnescapeString(string(page))} {
		if !strings.Contains(output, "Resources discovered: 1") || !strings.Contains(output, "Transports discovered: 1") {
			t.Fatal("missing discovery counts")
		}
	}
	for _, output := range []string{string(terminal), html.UnescapeString(string(page)), run.Results[0].Message.Text + run.Results[1].Message.Text} {
		for _, want := range []string{cleanID, transportID, "call-chain", "entry(path) -> helper(path) -> sink"} {
			if !strings.Contains(output, want) {
				t.Errorf("surface report omitted %q", want)
			}
		}
	}
}

func checkSARIFRegion(t *testing.T, data []byte) {
	t.Helper()
	var log sarifLog
	if err := json.Unmarshal(data, &log); err != nil {
		t.Fatal(err)
	}
	run := log.Runs[0]
	f := run.Results[0]
	if log.Version != "2.1.0" || run.ColumnKind != "unicodeCodePoints" || f.Locations[0].Physical.Region != (sarifRegion{2, 15, 2, 24}) ||
		!reflect.DeepEqual(f.PartialFingerprints, map[string]string{"telltale/v1": "static-fingerprint"}) ||
		bytes.Contains(data, []byte(`"markdown":`)) {
		t.Fatalf("invalid result: %s", data)
	}
}

func TestSARIFURIIdentifiesOriginalFile(t *testing.T) {
	r, sources := reporterFixture()
	const path = "odd:name\u202e #.py"
	sources[path] = sources[r.Findings[0].Location.Path]
	r.Findings[0].Location.Path = path
	data, err := RenderSARIF(&r, testCanary, sources)
	if err != nil {
		t.Fatal(err)
	}
	var log sarifLog
	if err := json.Unmarshal(data, &log); err != nil {
		t.Fatal(err)
	}
	if got := log.Runs[0].Results[0].Locations[0].Physical.Artifact.URI; got != "odd%3Aname%E2%80%AE%20%23.py" {
		t.Fatalf("artifact URI %q", got)
	}
}

func TestReporterFormattingDynamicReasonAndCanaryGuard(t *testing.T) {
	r, snapshot := reporterFixture()
	reason := model.ToolError
	r.Findings[0].DynamicStatus = model.Inconclusive
	r.Findings[0].DynamicReason = &reason
	r.Findings[0].Evidence = append(r.Findings[0].Evidence, model.EvidenceItem{
		Kind:   model.EvidenceDeclared,
		Source: model.SourceTreeSitter,
		Detail: "readOnlyHint=true",
	})

	terminal, err := RenderTerminal(&r, testCanary, true)
	if err != nil {
		t.Fatal(err)
	}
	htmlOut, err := RenderHTML(&r, testCanary)
	if err != nil {
		t.Fatal(err)
	}
	sarifOut, err := RenderSARIF(&r, testCanary, snapshot)
	if err != nil {
		t.Fatal(err)
	}

	if !strings.Contains(string(terminal), "Coverage: opengrep: scan-wide warning") || strings.Contains(string(terminal), "opengrep :") {
		t.Fatalf("unexpected terminal scan-wide warning formatting: %s", terminal)
	}
	if !strings.Contains(string(htmlOut), "<li>opengrep: scan-wide warning</li>") || strings.Contains(string(htmlOut), "opengrep :") {
		t.Fatalf("unexpected HTML scan-wide warning formatting: %s", htmlOut)
	}

	if !strings.Contains(string(terminal), "  tree-sitter: readOnlyHint=true\n") || strings.Contains(string(terminal), "  tree-sitter: readOnlyHint=true \n") {
		t.Fatalf("unexpected terminal empty-excerpt formatting: %q", string(terminal))
	}
	if !strings.Contains(string(terminal), "dynamic_status=inconclusive (tool_error)") {
		t.Fatalf("terminal missing dynamic_reason: %s", terminal)
	}
	if !strings.Contains(string(htmlOut), "Dynamic: inconclusive (tool_error)") {
		t.Fatalf("HTML missing dynamic_reason: %s", htmlOut)
	}

	var log sarifLog
	if err := json.Unmarshal(sarifOut, &log); err != nil {
		t.Fatal(err)
	}
	var checkedEmptyExcerpt bool
	for _, res := range log.Runs[0].Results {
		if res.RuleID != "FS-PATH-TRAVERSAL" {
			continue
		}
		if res.Properties["dynamic_reason"] != "tool_error" {
			t.Fatalf("SARIF missing dynamic_reason property: %+v", res.Properties)
		}
		if !strings.Contains(res.Message.Text, "\ntree-sitter: readOnlyHint=true") || strings.Contains(res.Message.Text, "readOnlyHint=true ") {
			t.Fatalf("unexpected SARIF empty-excerpt formatting: %q", res.Message.Text)
		}
		checkedEmptyExcerpt = true
	}
	if !checkedEmptyExcerpt {
		t.Fatal("missing FS-PATH-TRAVERSAL result in SARIF")
	}

	for _, needle := range []string{testCanary, "<synthetic>&"} {
		bad, snap := reporterFixture()
		bad.Findings[0].ID = needle
		if out, err := RenderTerminal(&bad, needle, true); err == nil || out != nil || strings.Contains(err.Error(), needle) {
			t.Fatalf("RenderTerminal did not fail closed for needle %q: %v", needle, err)
		}
		if out, err := RenderHTML(&bad, needle); err == nil || out != nil || strings.Contains(err.Error(), needle) {
			t.Fatalf("RenderHTML did not fail closed for needle %q: %v", needle, err)
		}
		if out, err := RenderSARIF(&bad, needle, snap); err == nil || out != nil || strings.Contains(err.Error(), needle) {
			t.Fatalf("RenderSARIF did not fail closed for needle %q: %v", needle, err)
		}
	}
}

func TestUnattributedLeadsReportingAndSanitization(t *testing.T) {
	t.Run("empty leads stay omitted and byte-identical", func(t *testing.T) {
		base := emptyReport()
		baseJSON, err := RenderJSON(&base, "")
		if err != nil {
			t.Fatal(err)
		}
		withEmpty := emptyReport()
		withEmpty.UnattributedLeads = []model.UnattributedLead{}
		emptyJSON, err := RenderJSON(&withEmpty, "")
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(baseJSON, emptyJSON) || bytes.Contains(emptyJSON, []byte("unattributed_leads")) {
			t.Fatalf("empty unattributed_leads changed JSON: %s", emptyJSON)
		}
		term, err := RenderTerminal(&withEmpty, "", true)
		if err != nil || strings.Contains(string(term), "Leads:") || strings.Contains(string(term), "Unattributed leads") {
			t.Fatalf("empty leads appeared in terminal: %q, err=%v", term, err)
		}
		htmlOut, err := RenderHTML(&withEmpty, "")
		if err != nil || strings.Contains(string(htmlOut), "Unattributed Leads") || strings.Contains(string(htmlOut), "Unattributed leads") {
			t.Fatalf("empty leads appeared in HTML: %q, err=%v", htmlOut, err)
		}
		sarifOut, err := RenderSARIF(&withEmpty, "", nil)
		if err != nil {
			t.Fatal(err)
		}
		var log sarifLog
		if err := json.Unmarshal(sarifOut, &log); err != nil {
			t.Fatal(err)
		}
		if len(log.Runs[0].Results) != 0 || len(log.Runs[0].Tool.Driver.Rules) != 0 {
			t.Fatalf("unexpected SARIF results: %s", sarifOut)
		}
	})

	t.Run("non-empty leads sanitize across JSON, terminal, HTML, and are excluded from SARIF", func(t *testing.T) {
		r := emptyReport()
		r.Coverage.UnresolvedRegistrations = []model.UnresolvedRegistration{{Path: "src/run.py", Line: 10, Reason: "mcp_sdk_no_tools_extracted"}}
		r.ApplyPolicy(model.Policy{})
		hostile := "<script>alert(1)</script> <img onerror=alert(1)> \u202e\x1b[31m " + testCanary + " Bearer fictitious api_key=fixture-secret"
		r.UnattributedLeads = []model.UnattributedLead{
			{
				RuleID:           "ssrf-url",
				Category:         "ssrf_url",
				Span:             model.Location{Path: "src/net.ts", StartLine: 12, StartColumn: 5, EndLine: 12, EndColumn: 10},
				NormalizedCallee: "fetch",
			},
			{
				RuleID:           "cmd-exec",
				Category:         "cmd_exec",
				Span:             model.Location{Path: "src/run.py", StartLine: 10, StartColumn: 20, EndLine: 10, EndColumn: 24},
				NormalizedCallee: "subprocess.run " + hostile,
				TaintedParameter: hostile,
			},
		}
		before, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		jsonOut, err := RenderJSON(&r, testCanary)
		if err != nil {
			t.Fatal(err)
		}
		termOut, err := RenderTerminal(&r, testCanary, true)
		if err != nil {
			t.Fatal(err)
		}
		htmlOut, err := RenderHTML(&r, testCanary)
		if err != nil {
			t.Fatal(err)
		}
		sarifOut, err := RenderSARIF(&r, testCanary, nil)
		if err != nil {
			t.Fatal(err)
		}

		after, err := json.Marshal(r)
		if err != nil || !bytes.Equal(before, after) {
			t.Fatal("renderer mutated input report")
		}
		for _, data := range [][]byte{jsonOut, termOut, htmlOut, sarifOut} {
			if bytes.Contains(data, []byte(testCanary)) || bytes.Contains(data, []byte("fictitious")) || bytes.Contains(data, []byte("fixture-secret")) {
				t.Fatalf("lead output leaked protected secret: %s", data)
			}
		}

		var got model.ScanReport
		if err := json.Unmarshal(jsonOut, &got); err != nil {
			t.Fatal(err)
		}
		if len(got.UnattributedLeads) != 2 || got.UnattributedLeads[0].RuleID != "cmd-exec" || got.UnattributedLeads[1].RuleID != "ssrf-url" {
			t.Fatalf("unexpected sorted JSON leads: %+v", got.UnattributedLeads)
		}
		if strings.Contains(got.UnattributedLeads[0].TaintedParameter, "\u202e") ||
			!strings.Contains(got.UnattributedLeads[0].TaintedParameter, "<U+202E><U+001B>[31m") {
			t.Fatalf("JSON lead was not escaped: %+v", got.UnattributedLeads[0])
		}
		if bytes.Contains(jsonOut, []byte(`"tainted_parameter": ""`)) {
			t.Fatalf("empty tainted_parameter was not omitted: %s", jsonOut)
		}

		termStr := string(termOut)
		for _, want := range []string{
			"Leads: 2",
			"Unattributed leads (partial coverage, non-gating):",
			"[cmd-exec] src/run.py:10:20 subprocess.run",
			"(param=",
			"[ssrf-url] src/net.ts:12:5 fetch\n",
		} {
			if !strings.Contains(termStr, want) {
				t.Errorf("terminal output missing %q:\n%s", want, termStr)
			}
		}
		if strings.ContainsAny(termStr, "\u202e\x1b") {
			t.Fatalf("terminal output contained raw control/bidi runes: %q", termStr)
		}

		htmlStr := string(htmlOut)
		for _, forbidden := range []string{"<script", "<img", "href=", "src=", "\u202e", "\x1b"} {
			if strings.Contains(strings.ToLower(htmlStr), forbidden) {
				t.Fatalf("HTML contained unsafe markup/control %q", forbidden)
			}
		}
		for _, want := range []string{
			"<span>Unattributed leads: 2</span>",
			"<h2>Unattributed Leads (2)</h2>",
			"non-gating",
			"&lt;script&gt;alert(1)&lt;/script&gt;",
			"&lt;img onerror=alert(1)&gt;",
		} {
			if !strings.Contains(htmlStr, want) {
				t.Errorf("HTML missing %q", want)
			}
		}

		var log sarifLog
		if err := json.Unmarshal(sarifOut, &log); err != nil {
			t.Fatal(err)
		}
		if len(log.Runs[0].Results) != 0 || len(log.Runs[0].Tool.Driver.Rules) != 0 {
			t.Fatalf("unattributed leads leaked into SARIF results: %s", sarifOut)
		}
	})
}

func TestReportPromptAndInstructionCountsOnlyWhenNonZero(t *testing.T) {
	empty := emptyReport()
	term, err := RenderTerminal(&empty, "", true)
	if err != nil {
		t.Fatal(err)
	}
	page, err := RenderHTML(&empty, "")
	if err != nil {
		t.Fatal(err)
	}
	for _, output := range []string{string(term), string(page)} {
		if strings.Contains(output, "Prompts discovered") || strings.Contains(output, "Server instructions") {
			t.Fatalf("empty report rendered prompt/instruction counts: %s", output)
		}
	}

	r := emptyReport()
	r.Coverage.PromptsDiscovered = 1
	r.Prompts = []model.PromptFact{{PromptID: "prompt:py:a.py:summary", Name: "summary"}}
	r.ServerInstructions = []model.InstructionFact{{
		InstructionID: "instr:py:a.py#1",
		Location:      model.Location{Path: "a.py", StartLine: 1, StartColumn: 1, EndLine: 1, EndColumn: 10},
		Text:          "Use tools carefully.",
		Resolved:      true,
	}}
	term, err = RenderTerminal(&r, "", true)
	if err != nil {
		t.Fatal(err)
	}
	page, err = RenderHTML(&r, "")
	if err != nil {
		t.Fatal(err)
	}
	for _, output := range []string{string(term), string(page)} {
		for _, want := range []string{"Prompts discovered: 1", "Server instructions: 1"} {
			if !strings.Contains(output, want) {
				t.Errorf("output missing %q: %s", want, output)
			}
		}
	}

	// Nonempty prompts are counted even if the coverage counter is unset.
	r = emptyReport()
	r.Prompts = []model.PromptFact{{PromptID: "prompt:py:a.py:summary", Name: "summary"}}
	term, err = RenderTerminal(&r, "", true)
	if err != nil {
		t.Fatal(err)
	}
	page, err = RenderHTML(&r, "")
	if err != nil {
		t.Fatal(err)
	}
	for _, output := range []string{string(term), string(page)} {
		if !strings.Contains(output, "Prompts discovered: 1") || strings.Contains(output, "Server instructions") {
			t.Fatalf("fallback prompt count incorrect: %s", output)
		}
	}
}

func TestScanWideTreeSitterParseErrorRenders(t *testing.T) {
	r, snapshot := reporterFixture()
	r.Coverage.ParseErrors = append(r.Coverage.ParseErrors, model.ParseError{
		Engine: string(model.SourceTreeSitter),
		Reason: "resource_limit",
	})
	r.ApplyPolicy(model.Policy{})

	canonical, err := RenderJSON(&r, testCanary)
	if err != nil {
		t.Fatalf("RenderJSON rejected scan-wide tree-sitter parse error: %v", err)
	}
	var decoded model.ScanReport
	if err := json.Unmarshal(canonical, &decoded); err != nil {
		t.Fatalf("unmarshal canonical JSON: %v", err)
	}
	want := model.ParseError{Engine: string(model.SourceTreeSitter), Reason: "resource_limit"}
	if !slices.Contains(decoded.Coverage.ParseErrors, want) {
		t.Fatalf("canonical JSON missing scan-wide tree-sitter parse error %+v: %+v", want, decoded.Coverage.ParseErrors)
	}
	term, err := RenderTerminal(&r, testCanary, true)
	if err != nil {
		t.Fatalf("RenderTerminal rejected scan-wide tree-sitter parse error: %v", err)
	}
	if !strings.Contains(string(term), "tree-sitter: resource_limit") {
		t.Fatalf("terminal output missing scan-wide tree-sitter warning:\n%s", term)
	}
	if _, err := RenderHTML(&r, testCanary); err != nil {
		t.Fatalf("RenderHTML rejected scan-wide tree-sitter parse error: %v", err)
	}
	if _, err := RenderSARIF(&r, testCanary, snapshot); err != nil {
		t.Fatalf("RenderSARIF rejected scan-wide tree-sitter parse error: %v", err)
	}
}
