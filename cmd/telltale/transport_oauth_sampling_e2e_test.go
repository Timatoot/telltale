//go:build staticacceptance

package main

import (
	"bytes"
	"maps"
	"slices"
	"testing"

	"github.com/Timatoot/telltale/internal/model"
)

func testTransportOAuthSamplingE2E(t *testing.T, audit func(*testing.T, string, int, ...string) (model.ScanReport, []byte)) {
	t.Run("vuln", func(t *testing.T) {
		report, first := audit(t, copyStaticFixture(t, "transport_oauth_sampling/vuln"), 1, "--strict")
		_, second := audit(t, copyStaticFixture(t, "transport_oauth_sampling/vuln"), 1, "--strict")
		if !bytes.Equal(first, second) {
			t.Fatal("transport_oauth_sampling/vuln canonical JSON changed across checkout paths")
		}
		if !report.Summary.CoverageComplete ||
			report.Coverage.FilesScanned != 26 ||
			report.Coverage.ToolsDiscovered != 5 ||
			report.Coverage.TransportsDiscovered != 9 ||
			!slices.Equal(report.Target.Languages, []string{model.LangPython, model.LangTypeScript}) {
			t.Fatalf("unexpected vuln fixture coverage: langs=%v coverage=%+v",
				report.Target.Languages, report.Coverage)
		}
		want := map[string]int{
			"TRANSPORT-SHARED-SERVER-INSTANCE":    2,
			"TRANSPORT-OAUTH-MISSING-AUDIENCE":    2,
			"TRANSPORT-OAUTH-QUERY-TOKEN":         2,
			"TRANSPORT-AUTH-FAIL-OPEN-SECRET":     2,
			"TRANSPORT-SESSION-ID-WEAK":           3,
			"TRANSPORT-WS-MISSING-ORIGIN":         4,
			"TRANSPORT-OAUTH-CONSENT-COOKIE-WEAK": 8,
			"SAMPLING-CONTEXT-OVERSHARE":          2,
			"SAMPLING-CONTEXT-THISSERVER":         2,
			"SAMPLING-SYSTEM-PROMPT-TAINT":        2,
			"SAMPLING-UNBOUNDED-TOOL-LOOP":        3,
		}
		got := make(map[string]int, len(want))
		for _, finding := range report.Findings {
			got[finding.ID]++
			if finding.Origin != model.OriginStatic || finding.DynamicStatus != model.NotRun ||
				finding.ToolID != "" || finding.SurfaceID == "" || finding.Location == nil ||
				len(finding.Fingerprint) != 64 || len(finding.Evidence) == 0 ||
				finding.Location.Path == "" || finding.Location.StartLine <= 0 {
				t.Fatalf("unexpected vuln fixture finding: %+v", finding)
			}
			if finding.ID == "SAMPLING-SYSTEM-PROMPT-TAINT" &&
				finding.Evidence[0].Source != model.SourceOpengrep {
				t.Fatalf("sampling taint finding missing opengrep evidence: %+v", finding)
			}
		}
		if !maps.Equal(got, want) {
			t.Fatalf("vuln fixture findings = %v, want %v", got, want)
		}
		if len(report.Findings) != 32 || report.Summary.GatingCount != 14 ||
			report.Summary.AnalysisExitCode != 1 || report.Summary.PolicyPassed {
			t.Fatalf("unexpected vuln fixture summary: findings=%d summary=%+v",
				len(report.Findings), report.Summary)
		}
	})

	t.Run("benign", func(t *testing.T) {
		report, first := audit(t, copyStaticFixture(t, "transport_oauth_sampling/benign"), 0, "--strict")
		_, second := audit(t, copyStaticFixture(t, "transport_oauth_sampling/benign"), 0, "--strict")
		if !bytes.Equal(first, second) {
			t.Fatal("transport_oauth_sampling/benign canonical JSON changed across checkout paths")
		}
		if !report.Summary.CoverageComplete ||
			report.Coverage.FilesScanned != 25 ||
			report.Coverage.ToolsDiscovered != 3 ||
			report.Coverage.TransportsDiscovered != 9 ||
			len(report.Findings) != 0 ||
			report.Summary.GatingCount != 0 ||
			!report.Summary.PolicyPassed ||
			report.Summary.AnalysisExitCode != 0 {
			t.Fatalf("unexpected benign fixture report: coverage=%+v findings=%+v summary=%+v",
				report.Coverage, report.Findings, report.Summary)
		}
	})
}
