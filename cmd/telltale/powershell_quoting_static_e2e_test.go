//go:build staticacceptance

package main

import (
	"bytes"
	"slices"
	"testing"

	"github.com/Timatoot/telltale/internal/model"
)

func testPowerShellQuotingStaticE2E(t *testing.T, audit func(*testing.T, string, int, ...string) (model.ScanReport, []byte)) {
	t.Helper()
	t.Run("PowerShell Unicode quoting", func(t *testing.T) {
		vuln, first := audit(t, copyStaticFixture(t, "rev22_powershell_vuln"), 1, "--strict")
		_, second := audit(t, copyStaticFixture(t, "rev22_powershell_vuln"), 1, "--strict")
		if !bytes.Equal(first, second) {
			t.Fatal("rev22_powershell_vuln canonical JSON changed across checkout paths")
		}
		wantLangs := []string{model.LangJavaScript, model.LangTypeScript}
		if !vuln.Summary.CoverageComplete || vuln.Coverage.FilesScanned != 2 || vuln.Coverage.ToolsDiscovered != 5 ||
			!slices.Equal(vuln.Target.Languages, wantLangs) {
			t.Fatalf("unexpected rev22_powershell_vuln coverage: langs=%v coverage=%+v", vuln.Target.Languages, vuln.Coverage)
		}
		want := map[string]string{
			"ts:src/index.ts:ts_powershell_command": "CMD-INJECTION",
			"ts:src/index.ts:ts_pwsh_weak_escape":   "CMD-INJECTION",
			"ts:src/index.ts:ts_pwsh_encoded":       "CMD-INJECTION",
			"js:server.js:js_powershell_argv":       "CMD-INJECTION",
			"js:server.js:js_pwsh_weak_escape":      "CMD-INJECTION",
		}
		got := make(map[string]string, len(vuln.Findings))
		for _, f := range vuln.Findings {
			if _, dup := got[f.SurfaceID]; dup {
				t.Fatalf("duplicate finding for %s: %+v", f.SurfaceID, f)
			}
			if f.Severity != model.High || !slices.Equal(f.Mappings.CWE, []string{"CWE-78"}) {
				t.Fatalf("unexpected severity/CWE on %s: %+v", f.SurfaceID, f)
			}
			got[f.SurfaceID] = f.ID
		}
		if len(got) != len(want) {
			t.Fatalf("findings = %v, want %v", got, want)
		}
		for surface, id := range want {
			if got[surface] != id {
				t.Fatalf("findings = %v, want %v", got, want)
			}
		}

		benign, bFirst := audit(t, copyStaticFixture(t, "rev22_powershell_benign"), 0, "--strict")
		_, bSecond := audit(t, copyStaticFixture(t, "rev22_powershell_benign"), 0, "--strict")
		if !bytes.Equal(bFirst, bSecond) {
			t.Fatal("rev22_powershell_benign canonical JSON changed across checkout paths")
		}
		if !benign.Summary.CoverageComplete || len(benign.Findings) != 0 || benign.Coverage.ToolsDiscovered != 5 {
			t.Fatalf("unexpected rev22_powershell_benign report: findings=%+v coverage=%+v", benign.Findings, benign.Coverage)
		}
	})
}
