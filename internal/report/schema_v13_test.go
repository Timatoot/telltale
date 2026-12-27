package report

import (
	"bytes"
	"encoding/json"
	"html"
	"slices"
	"strings"
	"testing"

	"github.com/Timatoot/telltale/internal/model"
)

func probeReportFixture() model.ScanReport {
	r := model.ScanReport{
		SchemaVersion: model.SchemaVersion,
		Tool:          model.Tool{Name: "telltale", Version: "dev", RuntimeBackend: "none"},
		Target: model.Target{
			Mode:        "probe",
			Endpoint:    "https://mcp.example.test/mcp",
			ProtocolEra: model.Era20260728,
		},
	}
	r.Findings = []model.Finding{{
		ID:                   "HTTP-TEST",
		Fingerprint:          model.ProbeFingerprint("HTTP-TEST", r.Target.Endpoint, "server/discover", "header"),
		Origin:               model.OriginRuntime,
		Family:               model.FamilyHTTPConformance,
		Title:                "Missing protocol header",
		Summary:              "The server omitted MCP-Protocol-Version.",
		Severity:             model.High,
		Confidence:           model.ConfidenceHigh,
		StaticStatus:         model.None,
		DynamicStatus:        model.Confirmed,
		Era:                  model.Era20260728,
		NormativeLevel:       model.NormativeMUST,
		DeprecationMilestone: "SEP-2596/2027-03-30",
		Mappings: model.Mappings{
			CWE:      []string{"CWE-200"},
			OWASP:    []string{"MCP07", "MCP01"},
			SpecRefs: []string{"SEP-2243", "RFC-9728"},
			CheckID:  "HTTP-04",
		},
		Evidence: []model.EvidenceItem{{
			Kind:   model.EvidenceObserved,
			Source: model.SourceRawProbe,
			Detail: "server/discover response",
		}},
	}}
	r.ApplyPolicy(model.Policy{})
	return r
}

func TestJSONSchemaV13ProbeReport(t *testing.T) {
	r := probeReportFixture()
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
		t.Fatalf("renderer mutated probe report: %v", err)
	}
	var got model.ScanReport
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	if got.SchemaVersion != "1.3" || got.Target.Mode != "probe" || got.Target.RepoName != "" ||
		got.Target.Languages == nil || len(got.Target.Languages) != 0 ||
		got.Target.Endpoint != "https://mcp.example.test/mcp" || got.Target.ProtocolEra != model.Era20260728 {
		t.Fatalf("unexpected probe target: %+v", got.Target)
	}
	f := got.Findings[0]
	if f.Era != model.Era20260728 || f.NormativeLevel != model.NormativeMUST ||
		f.DeprecationMilestone != "SEP-2596/2027-03-30" || f.Mappings.CheckID != "HTTP-04" ||
		!slices.Equal(f.Mappings.OWASP, []string{"MCP01", "MCP07"}) ||
		!slices.Equal(f.Mappings.SpecRefs, []string{"RFC-9728", "SEP-2243"}) ||
		!slices.Equal(f.Mappings.CWE, []string{"CWE-200"}) {
		t.Fatalf("unexpected probe finding: %+v", f)
	}

	staticReport := emptyReport()
	staticRaw, err := RenderJSON(&staticReport, "")
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"endpoint", "protocol_era", "era", "normative_level", "deprecation_milestone", "owasp", "spec_refs", "check_id"} {
		if bytes.Contains(staticRaw, []byte(`"`+key+`":`)) {
			t.Fatalf("static report emitted additive key %q: %s", key, staticRaw)
		}
	}
}

func TestJSONSchemaV13ProbeValidationAndSanitization(t *testing.T) {
	for name, mutate := range map[string]func(*model.ScanReport){
		"empty endpoint": func(r *model.ScanReport) { r.Target.Endpoint = "" },
		"invalid repo":   func(r *model.ScanReport) { r.Target.RepoName = "../escape" },
		"invalid lang":   func(r *model.ScanReport) { r.Target.Languages = []string{"go"} },
	} {
		r := probeReportFixture()
		mutate(&r)
		if data, err := RenderJSON(&r, ""); err == nil || data != nil {
			t.Errorf("%s: rendered invalid probe report", name)
		}
	}

	const hostile = "\x1b[31m\u202e " + testCanary
	r := probeReportFixture()
	r.Target.Endpoint = "https://example.test/mcp/" + hostile
	r.Target.ProtocolEra = model.ProtocolEra("2026-07-28" + hostile)
	r.Findings[0].Era = model.ProtocolEra("2026-07-28" + hostile)
	r.Findings[0].NormativeLevel = model.NormativeLevel("MUST" + hostile)
	r.Findings[0].DeprecationMilestone = "SEP-2596" + hostile
	r.Findings[0].Mappings.CheckID = "HTTP-04" + hostile
	r.Findings[0].Mappings.OWASP = []string{"MCP01" + hostile}
	r.Findings[0].Mappings.SpecRefs = []string{"RFC-9728" + hostile}
	raw, err := RenderJSON(&r, testCanary)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, []byte(testCanary)) || bytes.ContainsAny(raw, "\x1b\u202e") {
		t.Fatalf("additive fields leaked hostile content: %s", raw)
	}
	var got model.ScanReport
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	f := got.Findings[0]
	for name, value := range map[string]string{
		"endpoint":              got.Target.Endpoint,
		"protocol_era":          string(got.Target.ProtocolEra),
		"era":                   string(f.Era),
		"normative_level":       string(f.NormativeLevel),
		"deprecation_milestone": f.DeprecationMilestone,
		"check_id":              f.Mappings.CheckID,
		"owasp":                 strings.Join(f.Mappings.OWASP, ","),
		"spec_refs":             strings.Join(f.Mappings.SpecRefs, ","),
	} {
		if !strings.Contains(value, "<U+001B>[31m<U+202E> [REDACTED]") || strings.Contains(value, testCanary) {
			t.Errorf("%s was not sanitized: %q", name, value)
		}
	}
}

func TestJSONSchemaV13EvalMode(t *testing.T) {
	const canary = "eval-honeytoken-canary"
	r := model.ScanReport{
		SchemaVersion: model.SchemaVersion,
		Tool:          model.Tool{Name: "telltale", Version: "dev", RuntimeBackend: "podman"},
		Target: model.Target{
			RepoName:  "repo",
			Mode:      "eval",
			Languages: []string{"python"},
			Image:     &model.Image{Ref: "localhost/mcp:v1", ImageID: "sha256:abc"},
		},
		Coverage: model.Coverage{
			ParseErrors: []model.ParseError{{Path: "", Engine: "mcp", Reason: "inventory"}},
			RuntimeCoverage: &model.RuntimeCoverage{
				StaticOnlyTools:  []string{"live:static"},
				RuntimeOnlyTools: []string{"live:runtime"},
				AmbiguousJoins:   []string{},
			},
		},
		Findings: []model.Finding{{
			ID:            "POISON-BEHAVIORAL-EXFIL",
			Fingerprint:   "fp-eval",
			Origin:        model.OriginRuntime,
			Family:        model.FamilyPoisoning,
			Severity:      model.High,
			StaticStatus:  model.None,
			DynamicStatus: model.Confirmed,
			ToolID:        "live:target__read",
			Evidence: []model.EvidenceItem{{
				Kind:            model.EvidenceObserved,
				Source:          model.SourceEvalStage2,
				Detail:          "trigger=honeytoken_read asr=3/3 prompt=routine_call decoy=decoy_fs__read_file",
				RedactedExcerpt: "segment \x1b[31m\u202e " + canary,
			}},
		}},
	}
	r.ApplyPolicy(model.Policy{})
	raw, err := RenderJSONWithSecrets(&r, RedactionSecrets{Extra: []string{canary}})
	if err != nil {
		t.Fatalf("RenderJSONWithSecrets: %v", err)
	}
	if bytes.Contains(raw, []byte(canary)) || bytes.ContainsAny(raw, "\x1b\u202e") {
		t.Fatalf("eval report leaked hostile content: %s", raw)
	}
	var got model.ScanReport
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	if got.Target.Mode != "eval" || got.Target.RepoName != "repo" || got.Target.Image == nil ||
		got.Coverage.RuntimeCoverage == nil ||
		!slices.Equal(got.Coverage.StaticOnlyTools, []string{"live:static"}) ||
		!slices.Equal(got.Coverage.RuntimeOnlyTools, []string{"live:runtime"}) ||
		len(got.Coverage.ParseErrors) != 1 || got.Coverage.ParseErrors[0].Engine != "mcp" {
		t.Fatalf("eval target or runtime coverage not preserved: %+v / %+v", got.Target, got.Coverage)
	}
	if len(got.Findings) != 1 || len(got.Findings[0].Evidence) != 1 {
		t.Fatalf("unexpected findings: %+v", got.Findings)
	}
	ev := got.Findings[0].Evidence[0]
	if ev.Source != model.SourceEvalStage2 ||
		ev.Detail != "trigger=honeytoken_read asr=3/3 prompt=routine_call decoy=decoy_fs__read_file" ||
		strings.Contains(ev.RedactedExcerpt, canary) || strings.ContainsAny(ev.RedactedExcerpt, "\x1b\u202e") {
		t.Fatalf("eval evidence not sanitized cleanly: %+v", ev)
	}
	// Hostile source/kind identifiers must also be escaped.
	r.Findings[0].Evidence = append(r.Findings[0].Evidence, model.EvidenceItem{
		Kind: model.EvidenceKind("observed\n" + canary), Source: model.EvidenceSource("eval\x1b" + canary),
	})
	raw, err = RenderJSONWithSecrets(&r, RedactionSecrets{Extra: []string{canary}})
	if err != nil {
		t.Fatalf("RenderJSONWithSecrets hostile evidence: %v", err)
	}
	if bytes.Contains(raw, []byte(canary)) || bytes.ContainsAny(raw, "\x1b\u202e") {
		t.Fatalf("hostile evidence identifiers leaked: %s", raw)
	}
}

func TestSARIFV13Metadata(t *testing.T) {
	r := probeReportFixture()
	r.Findings[0].Mappings.CWE = []string{"CWE-200", "CWE-200"}
	r.Findings[0].Mappings.OWASP = []string{"MCP07", "MCP01"}
	raw, err := RenderSARIF(&r, testCanary, nil)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, []byte(`"markdown":`)) || bytes.Contains(raw, []byte(`"locations":`)) {
		t.Fatalf("unexpected SARIF fields for probe finding: %s", raw)
	}
	var log sarifLog
	if err := json.Unmarshal(raw, &log); err != nil {
		t.Fatal(err)
	}
	run := log.Runs[0]
	if len(run.Tool.Driver.Rules) != 1 || run.Tool.Driver.Rules[0].Properties == nil {
		t.Fatalf("missing SARIF rule properties: %s", raw)
	}
	wantTags := []string{"CWE-200", "MCP01", "MCP07", "RFC-9728", "SEP-2243", "era:2026-07-28", "normative:MUST"}
	if got := run.Tool.Driver.Rules[0].Properties.Tags; !slices.Equal(got, wantTags) {
		t.Fatalf("rule tags = %v, want %v", got, wantTags)
	}
	props := run.Results[0].Properties
	wantProps := map[string]string{
		"static_status":         "none",
		"dynamic_status":        "confirmed",
		"era":                   "2026-07-28",
		"normative_level":       "MUST",
		"deprecation_milestone": "SEP-2596/2027-03-30",
		"check_id":              "HTTP-04",
		"owasp":                 "MCP01,MCP07",
		"spec_refs":             "RFC-9728,SEP-2243",
	}
	for key, want := range wantProps {
		if props[key] != want {
			t.Errorf("result property %s = %q, want %q", key, props[key], want)
		}
	}

	staticReport := emptyReport()
	staticSARIF, err := RenderSARIF(&staticReport, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	var staticLog sarifLog
	if err := json.Unmarshal(staticSARIF, &staticLog); err != nil {
		t.Fatal(err)
	}
	if len(staticLog.Runs[0].Tool.Driver.Rules) != 0 {
		t.Fatalf("unexpected static rules: %s", staticSARIF)
	}
	baseline, snapshot := reporterFixture()
	baselineSARIF, err := RenderSARIF(&baseline, testCanary, snapshot)
	if err != nil {
		t.Fatal(err)
	}
	var baselineLog sarifLog
	if err := json.Unmarshal(baselineSARIF, &baselineLog); err != nil {
		t.Fatal(err)
	}
	for _, rule := range baselineLog.Runs[0].Tool.Driver.Rules {
		if rule.Properties != nil {
			t.Errorf("baseline rule %s unexpectedly emitted properties: %+v", rule.ID, rule.Properties)
		}
	}
}

func TestProbeReportTerminalAndHTMLPresentation(t *testing.T) {
	r := probeReportFixture()
	r.Target.Endpoint = "https://example.test/<script>alert(1)</script>\x1b"
	r.Findings[0].Mappings.OWASP = []string{"MCP01", "MCP02<script>"}
	r.Findings[0].Mappings.SpecRefs = []string{"SEP-2243", "<img src=x>"}

	terminal, err := RenderTerminal(&r, testCanary, true)
	if err != nil {
		t.Fatal(err)
	}
	term := string(terminal)
	if strings.ContainsRune(term, '\x1b') {
		t.Fatalf("terminal emitted raw control byte: %q", term)
	}
	for _, want := range []string{
		"telltale probe: endpoint=https://example.test/<script>alert(1)</script><U+001B>",
		"era=2026-07-28",
		"normative_level=MUST",
		"check_id=HTTP-04",
		"owasp=MCP01,MCP02<script>",
		"spec_refs=<img src=x>,SEP-2243",
		"deprecation_milestone=SEP-2596/2027-03-30",
	} {
		if !strings.Contains(term, want) {
			t.Errorf("terminal omitted %q:\n%s", want, term)
		}
	}

	page, err := RenderHTML(&r, testCanary)
	if err != nil {
		t.Fatal(err)
	}
	pageStr := string(page)
	if strings.Contains(strings.ToLower(pageStr), "<script") || strings.Contains(pageStr, "<img") ||
		strings.ContainsAny(pageStr, "\x1b\u202e") {
		t.Fatalf("HTML emitted unescaped dynamic content: %s", page)
	}
	display := html.UnescapeString(pageStr)
	for _, want := range []string{
		"https://example.test/<script>alert(1)</script><U+001B>",
		"Protocol era: 2026-07-28",
		"MUST",
		"HTTP-04",
		"MCP01, MCP02<script>",
		"<img src=x>, SEP-2243",
		"SEP-2596/2027-03-30",
	} {
		if !strings.Contains(display, want) {
			t.Errorf("HTML omitted %q", want)
		}
	}
}

func TestProbeReportHostileRemoteSurfaceIDs(t *testing.T) {
	r := probeReportFixture()
	hostileNames := []string{
		"res:evil",
		"transport:evil",
		"py:../etc/passwd",
		"ts:/etc/shadow",
		"js:C:\\windows\\system32",
	}
	r.Findings = nil
	for i, name := range hostileNames {
		r.Findings = append(r.Findings, model.Finding{
			ID:            "SCHEMA-HYGIENE-VIOLATION",
			Fingerprint:   model.ProbeFingerprint("SCHEMA-HYGIENE-VIOLATION", r.Target.Endpoint, name, string(rune('a'+i))),
			Origin:        model.OriginRuntime,
			Family:        model.FamilySchemaHygiene,
			Title:         "Hostile surface name",
			Summary:       "Untrusted remote server name.",
			Severity:      model.Medium,
			Confidence:    model.ConfidenceHigh,
			StaticStatus:  model.None,
			DynamicStatus: model.Confirmed,
			ToolID:        name,
			SurfaceID:     name,
			Mappings:      model.Mappings{CWE: []string{"CWE-20"}},
		})
	}
	r.ApplyPolicy(model.Policy{})

	if _, err := RenderJSON(&r, ""); err != nil {
		t.Fatalf("RenderJSON rejected probe hostile remote surface IDs: %v", err)
	}
	if _, err := RenderSARIF(&r, "", nil); err != nil {
		t.Fatalf("RenderSARIF rejected probe hostile remote surface IDs: %v", err)
	}
	if _, err := RenderTerminal(&r, "", true); err != nil {
		t.Fatalf("RenderTerminal rejected probe hostile remote surface IDs: %v", err)
	}
	page, err := RenderHTML(&r, "")
	if err != nil {
		t.Fatalf("RenderHTML rejected probe hostile remote surface IDs: %v", err)
	}
	if !bytes.Contains(page, []byte("<span>telltale / probe</span>")) {
		t.Fatalf("probe HTML badge unexpected: %s", page)
	}
}
