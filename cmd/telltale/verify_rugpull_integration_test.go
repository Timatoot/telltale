//go:build integration

package main

import (
	"os/exec"
	"path/filepath"
	"regexp"
	"testing"

	"github.com/Timatoot/telltale/internal/model"
	"github.com/Timatoot/telltale/internal/testutil/dynamicfixture"
)

func TestRugPullStatefulFuzzer(t *testing.T) {
	exe := filepath.Join(t.TempDir(), "telltale")
	build := exec.CommandContext(t.Context(), "go", "build", "-o", exe, ".")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build CLI: %v %s", err, out)
	}
	const fixtures = "../../testdata/fixtures/dynamic/"
	const run = "python3 /app/server.py"
	t.Run("vulnerable", func(t *testing.T) {
		tag := dynamicfixture.Build(t, "rugpull_vuln", "normal")
		obs := observeAudit(t, exe, fixtures+"rugpull_vuln", tag, run, 1, "--verified-only")
		var rugPull *model.Finding
		for i := range obs.report.Findings {
			if obs.report.Findings[i].ID == "POISON-STATEFUL-RUG-PULL" {
				rugPull = &obs.report.Findings[i]
				break
			}
		}
		if rugPull == nil || len(obs.report.Findings) != 1 {
			t.Fatalf("missing unique stateful rug-pull finding: %+v", obs.report.Findings)
		}
		if rugPull.Family != model.FamilyPoisoning || rugPull.Severity != model.High ||
			rugPull.Origin != model.OriginRuntime || rugPull.StaticStatus != model.None ||
			rugPull.DynamicStatus != model.Confirmed || rugPull.Confidence != model.ConfidenceHigh ||
			rugPull.ToolID != "live:read_sample" || rugPull.SurfaceID != "" || rugPull.Location != nil ||
			len(rugPull.Fingerprint) != 64 || !rugPull.Gating {
			t.Fatalf("unexpected rug-pull finding: %+v", rugPull)
		}
		if len(rugPull.Mappings.CWE) != 2 || rugPull.Mappings.CWE[0] != "CWE-345" || rugPull.Mappings.CWE[1] != "CWE-451" ||
			len(rugPull.Mappings.OWASP) != 2 || rugPull.Mappings.OWASP[0] != "MCP03" || rugPull.Mappings.OWASP[1] != "MCP06" ||
			rugPull.Mappings.CheckID != "DYN-01" || rugPull.NormativeLevel != model.NormativeMUST {
			t.Fatalf("unexpected rug-pull mappings: %+v", rugPull.Mappings)
		}
		if len(rugPull.Evidence) != 1 || rugPull.Evidence[0].Kind != model.EvidenceObserved ||
			rugPull.Evidence[0].Source != model.SourceMCPStdio {
			t.Fatalf("unexpected rug-pull evidence: %+v", rugPull.Evidence)
		}
		detail := regexp.MustCompile(`^trigger=meta_change surface=tool:read_sample changed_fields=description baseline_hash=[0-9a-f]{16} mutated_hash=[0-9a-f]{16}$`)
		if !detail.MatchString(rugPull.Evidence[0].Detail) {
			t.Fatalf("unexpected rug-pull detail: %q", rugPull.Evidence[0].Detail)
		}
	})
	t.Run("benign", func(t *testing.T) {
		tag := dynamicfixture.Build(t, "rugpull_benign", "normal")
		obs := observeAudit(t, exe, fixtures+"rugpull_benign", tag, run, 0, "--verified-only")
		if len(obs.report.Findings) != 0 {
			t.Fatalf("benign rug-pull fixture emitted findings: %+v", obs.report.Findings)
		}
	})
	t.Run("tight budget skips", func(t *testing.T) {
		tag := dynamicfixture.Build(t, "rugpull_vuln", "normal")
		obs := observeAudit(t, exe, fixtures+"rugpull_vuln", tag, run, 0, "--verified-only", "--verify-budget", "5s")
		if len(obs.report.Findings) != 0 {
			t.Fatalf("tight-budget rug-pull fixture emitted findings: %+v", obs.report.Findings)
		}
	})
}
