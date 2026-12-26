//go:build integration

package h2stdio_test

import (
	"testing"
	"time"

	"github.com/Timatoot/telltale/internal/config"
	"github.com/Timatoot/telltale/internal/model"
	"github.com/Timatoot/telltale/internal/probe"
	"github.com/Timatoot/telltale/internal/testutil/dynamicfixture"
)

func TestP2PodmanH2StdioIsolationFidelity(t *testing.T) {
	tag := dynamicfixture.BuildNode(t, "h2stdio_suite", "clean")
	result, err := probe.RunH2Stdio(t.Context(), probe.Config{
		H2Stdio:        true,
		Image:          tag,
		RunCmd:         "node /app/server.mjs",
		Era:            "2027-draft",
		TargetEnv:      []config.EnvVar{{Key: "H2_ISOLATION_MARKER", Value: "p2-h2-marker-ok"}},
		RequestTimeout: 10 * time.Second,
		ProbeBudget:    45 * time.Second,
		Policy:         model.Policy{FailOn: "high", Strict: true},
	})
	if err != nil {
		t.Fatalf("RunH2Stdio: %v", err)
	}
	if result == nil || result.Report == nil {
		t.Fatal("RunH2Stdio returned no report")
	}
	scan := result.Report
	if scan.SchemaVersion != "1.3" || scan.Target.Mode != "probe" ||
		scan.Target.Endpoint != config.H2StdioEndpoint ||
		scan.Target.ProtocolEra != model.Era2027Draft ||
		scan.Summary.AnalysisExitCode != 0 || !scan.Summary.CoverageComplete ||
		len(scan.Findings) != 0 {
		t.Fatalf("unexpected Podman H2-over-stdio report: target=%+v summary=%+v findings=%+v",
			scan.Target, scan.Summary, scan.Findings)
	}
	if len(result.Checks) != 5 {
		t.Fatalf("checks = %+v, want 5", result.Checks)
	}
	for _, check := range result.Checks {
		if check.Status != probe.StatusCompleted {
			t.Fatalf("check %s status = %s detail=%q", check.Name, check.Status, check.Detail)
		}
	}
}
