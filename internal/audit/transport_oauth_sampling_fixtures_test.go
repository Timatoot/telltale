package audit

import (
	"maps"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/Timatoot/telltale/internal/config"
	"github.com/Timatoot/telltale/internal/model"
)

func scanTransportOAuthSamplingFixture(t *testing.T, name string) Result {
	t.Helper()
	p, err := Preflight(t.Context(), &stubAnalyzer{})
	if err != nil {
		t.Fatal(err)
	}
	result, err := p.Scan(t.Context(), config.Config{
		RepoPath: filepath.Join("..", "..", "testdata", "fixtures", "transport_oauth_sampling", name),
		FailOn:   "high",
		Strict:   true,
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

func TestTransportOAuthSamplingFixtures(t *testing.T) {
	vuln := scanTransportOAuthSamplingFixture(t, "vuln")
	report := vuln.Report
	if !report.Summary.CoverageComplete ||
		len(report.Coverage.FilesSkipped) != 0 ||
		len(report.Coverage.ParseErrors) != 0 ||
		len(report.Coverage.UnresolvedRegistrations) != 0 ||
		report.Coverage.FilesScanned != 26 ||
		report.Coverage.ToolsDiscovered != 5 ||
		report.Coverage.TransportsDiscovered != 9 {
		t.Fatalf("unexpected vuln coverage: summary=%+v coverage=%+v", report.Summary, report.Coverage)
	}
	// Sampling system-prompt taint requires the real Opengrep engine and is
	// pinned by TestStaticE2E; this hermetic scan verifies every Tree-sitter and
	// rule-evaluation finding.
	want := map[string]int{
		"TRANSPORT-OAUTH-CONSENT-COOKIE-WEAK": 8,
		"TRANSPORT-WS-MISSING-ORIGIN":         4,
		"SAMPLING-UNBOUNDED-TOOL-LOOP":        3,
		"TRANSPORT-SESSION-ID-WEAK":           3,
		"SAMPLING-CONTEXT-OVERSHARE":          2,
		"TRANSPORT-AUTH-FAIL-OPEN-SECRET":     2,
		"TRANSPORT-OAUTH-MISSING-AUDIENCE":    2,
		"TRANSPORT-SHARED-SERVER-INSTANCE":    2,
		"TRANSPORT-OAUTH-QUERY-TOKEN":         2,
		"SAMPLING-CONTEXT-THISSERVER":         2,
	}
	type ruleExpectation struct {
		severity  model.Severity
		family    model.Family
		cwe       []string
		normative model.NormativeLevel
	}
	wantMeta := map[string]ruleExpectation{
		"TRANSPORT-SHARED-SERVER-INSTANCE":    {model.High, model.FamilyTransportSecurity, []string{"CWE-362", "CWE-200"}, model.NormativeMUST},
		"TRANSPORT-OAUTH-MISSING-AUDIENCE":    {model.High, model.FamilyTransportSecurity, []string{"CWE-346", "CWE-287"}, model.NormativeMUST},
		"TRANSPORT-OAUTH-QUERY-TOKEN":         {model.Medium, model.FamilyTransportSecurity, []string{"CWE-598"}, model.NormativeMUST},
		"TRANSPORT-AUTH-FAIL-OPEN-SECRET":     {model.High, model.FamilyTransportSecurity, []string{"CWE-306", "CWE-636"}, model.NormativeMUST},
		"TRANSPORT-SESSION-ID-WEAK":           {model.Medium, model.FamilyTransportSecurity, []string{"CWE-330"}, model.NormativeMUST},
		"TRANSPORT-WS-MISSING-ORIGIN":         {model.High, model.FamilyTransportSecurity, []string{"CWE-346"}, model.NormativeMUST},
		"TRANSPORT-OAUTH-CONSENT-COOKIE-WEAK": {model.Medium, model.FamilyTransportSecurity, []string{"CWE-614", "CWE-1004"}, model.NormativeSHOULD},
		"SAMPLING-CONTEXT-OVERSHARE":          {model.High, model.FamilySamplingSecurity, []string{"CWE-200"}, model.NormativeSHOULD},
		"SAMPLING-CONTEXT-THISSERVER":         {model.Low, model.FamilySamplingSecurity, []string{"CWE-200"}, model.NormativeSHOULD},
		"SAMPLING-UNBOUNDED-TOOL-LOOP":        {model.Medium, model.FamilySamplingSecurity, []string{"CWE-835", "CWE-400"}, model.NormativeSHOULD},
	}
	got := make(map[string]int, len(want))
	for _, finding := range report.Findings {
		got[finding.ID]++
		meta, ok := wantMeta[finding.ID]
		if !ok {
			t.Fatalf("unexpected vuln fixture finding: %+v", finding)
		}
		if finding.Severity != meta.severity || finding.Family != meta.family ||
			!reflect.DeepEqual(finding.Mappings.CWE, meta.cwe) ||
			finding.NormativeLevel != meta.normative ||
			finding.Origin != model.OriginStatic || finding.StaticStatus != model.Suspected ||
			finding.DynamicStatus != model.NotRun || finding.ToolID != "" ||
			finding.SurfaceID == "" || finding.Location == nil || len(finding.Fingerprint) != 64 ||
			len(finding.Evidence) == 0 || finding.Gating != (meta.severity == model.High) {
			t.Fatalf("unexpected vuln fixture finding metadata: %+v", finding)
		}
		if strings.HasPrefix(finding.ID, "TRANSPORT-") &&
			!strings.HasPrefix(finding.SurfaceID, "transport:") {
			t.Fatalf("transport finding has wrong surface: %+v", finding)
		}
		if strings.HasPrefix(finding.ID, "SAMPLING-") &&
			!strings.HasPrefix(finding.SurfaceID, "sampling:") {
			t.Fatalf("sampling finding has wrong surface: %+v", finding)
		}
	}
	if !maps.Equal(got, want) || len(report.Findings) != 30 {
		t.Fatalf("vuln fixture findings = %v (%d), want %v (30)", got, len(report.Findings), want)
	}
	if report.Summary.AnalysisExitCode != 1 || report.Summary.GatingCount != 12 || report.Summary.PolicyPassed {
		t.Fatalf("unexpected vuln summary: %+v", report.Summary)
	}
	again := scanTransportOAuthSamplingFixture(t, "vuln").Report
	if !reflect.DeepEqual(report.Findings, again.Findings) {
		t.Fatal("vuln fixture findings changed across scans")
	}

	benign := scanTransportOAuthSamplingFixture(t, "benign")
	benignReport := benign.Report
	if !benignReport.Summary.CoverageComplete ||
		len(benignReport.Coverage.FilesSkipped) != 0 ||
		len(benignReport.Coverage.ParseErrors) != 0 ||
		len(benignReport.Coverage.UnresolvedRegistrations) != 0 ||
		benignReport.Coverage.FilesScanned != 25 ||
		benignReport.Coverage.ToolsDiscovered != 3 ||
		benignReport.Coverage.TransportsDiscovered != 9 ||
		len(benignReport.Findings) != 0 ||
		benignReport.Summary.GatingCount != 0 ||
		!benignReport.Summary.PolicyPassed ||
		benignReport.Summary.AnalysisExitCode != 0 {
		t.Fatalf("unexpected benign fixture report: summary=%+v coverage=%+v findings=%+v",
			benignReport.Summary, benignReport.Coverage, benignReport.Findings)
	}
	for _, tr := range benignReport.Transports {
		if tr.SharedServerInstance || tr.SharedTransportInstance {
			t.Fatalf("benign fixture shared transport: %+v", tr)
		}
	}
}
