//go:build staticacceptance

package audit

import (
	"maps"
	"slices"
	"testing"

	"github.com/Timatoot/telltale/internal/config"
	"github.com/Timatoot/telltale/internal/model"
	"github.com/Timatoot/telltale/internal/opengrep"
)

func TestSinksAndReturnLeakFixture(t *testing.T) {
	analyzer := &opengrep.SinkAnalyzer{RunDir: t.TempDir(), Jobs: 1}
	pipeline, err := Preflight(t.Context(), analyzer)
	if err != nil {
		t.Fatal(err)
	}
	result, err := pipeline.Scan(t.Context(), config.Config{
		RepoPath: "../../testdata/fixtures/sinks_and_return_leak",
		FailOn:   "critical",
	}, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := result.Snapshot.Close(); err != nil {
			t.Error(err)
		}
	})
	report := result.Report
	if len(report.Inventory) != 47 {
		t.Fatalf("tools = %d, want 47", len(report.Inventory))
	}
	if len(report.Coverage.ParseErrors) != 0 || len(report.Coverage.FilesSkipped) != 0 ||
		len(report.Coverage.UnresolvedRegistrations) != 0 || !report.Summary.CoverageComplete {
		t.Fatalf("unexpected fixture coverage: %+v", report.Coverage)
	}

	wantCounts := map[string]int{
		"CMD-INJECTION":      2,
		"CMD-ARG-INJECTION":  8,
		"CMD-CODE-EVAL":      12,
		"SECRET-RETURN-LEAK": 8,
	}
	gotCounts := make(map[string]int)
	gotPairs := make(map[string]int)
	secretSurfaces := make(map[string]bool)
	for _, finding := range report.Findings {
		gotCounts[finding.ID]++
		gotPairs[finding.SurfaceID+"|"+finding.ID]++
		switch finding.ID {
		case "SECRET-RETURN-LEAK":
			secretSurfaces[finding.SurfaceID] = true
			if finding.Severity != model.High || finding.Family != model.FamilyEnvLeak ||
				finding.StaticStatus != model.Suspected || finding.DynamicStatus != model.NotRun ||
				finding.Confidence != model.ConfidenceMedium || finding.Origin != model.OriginStatic ||
				!slices.Equal(finding.Mappings.CWE, []string{"CWE-200", "CWE-532"}) ||
				!slices.Equal(finding.Mappings.OWASP, []string{"MCP01"}) ||
				finding.NormativeLevel != model.NormativeMUST {
				t.Fatalf("unexpected SECRET-RETURN-LEAK finding: %+v", finding)
			}
		case "CMD-INJECTION", "CMD-ARG-INJECTION", "CMD-CODE-EVAL":
			if finding.Severity != model.High || finding.StaticStatus != model.Suspected ||
				finding.DynamicStatus != model.NotRun || finding.Location == nil {
				t.Fatalf("unexpected sink finding: %+v", finding)
			}
		default:
			t.Fatalf("unexpected fixture finding: %+v", finding)
		}
	}
	if !maps.Equal(gotCounts, wantCounts) {
		t.Fatalf("finding counts = %v, want %v", gotCounts, wantCounts)
	}
	wantSecretSurfaces := []string{
		"py:server.py:return_authorization_header",
		"py:server.py:return_aws_credentials",
		"py:server.py:return_env_secret",
		"py:server.py:return_k8s_serviceaccount_token",
		"ts:src/index.ts:return-authorization-header",
		"ts:src/index.ts:return-aws-credentials",
		"ts:src/index.ts:return-env-secret",
		"ts:src/index.ts:return-k8s-token",
	}
	var gotSecretSurfaces []string
	for surface := range secretSurfaces {
		gotSecretSurfaces = append(gotSecretSurfaces, surface)
	}
	slices.Sort(gotSecretSurfaces)
	if !slices.Equal(gotSecretSurfaces, wantSecretSurfaces) {
		t.Fatalf("SECRET-RETURN-LEAK surfaces = %v, want %v", gotSecretSurfaces, wantSecretSurfaces)
	}

	for _, pair := range []string{
		"py:server.py:stdio_tainted_command|CMD-INJECTION",
		"ts:src/index.ts:stdio-tainted-command|CMD-INJECTION",
		"py:server.py:stdio_tainted_args|CMD-ARG-INJECTION",
		"ts:src/index.ts:stdio-tainted-args|CMD-ARG-INJECTION",
		"py:server.py:docker_tainted_args|CMD-ARG-INJECTION",
		"py:server.py:podman_tainted_args|CMD-ARG-INJECTION",
		"py:server.py:kubectl_tainted_args|CMD-ARG-INJECTION",
		"ts:src/index.ts:docker-tainted-args|CMD-ARG-INJECTION",
		"ts:src/index.ts:podman-tainted-args|CMD-ARG-INJECTION",
		"ts:src/index.ts:kubectl-tainted-args|CMD-ARG-INJECTION",
		"py:server.py:cloudpickle_load|CMD-CODE-EVAL",
		"py:server.py:joblib_load|CMD-CODE-EVAL",
		"py:server.py:mako_template|CMD-CODE-EVAL",
		"py:server.py:yaml_full_load|CMD-CODE-EVAL",
		"py:server.py:pandas_read_pickle|CMD-CODE-EVAL",
		"ts:src/index.ts:node-serialize-unserialize|CMD-CODE-EVAL",
		"ts:src/index.ts:ejs-tainted-template|CMD-CODE-EVAL",
		"ts:src/index.ts:pug-tainted-template|CMD-CODE-EVAL",
		"ts:src/index.ts:nunjucks-tainted-template|CMD-CODE-EVAL",
		"ts:src/index.ts:pyodide-run-python|CMD-CODE-EVAL",
		"ts:src/index.ts:vm2-nodevm-run|CMD-CODE-EVAL",
		"ts:src/index.ts:isolated-vm-compile|CMD-CODE-EVAL",
	} {
		if gotPairs[pair] == 0 {
			t.Errorf("missing expected fixture pair %q (all pairs=%v)", pair, gotPairs)
		}
	}
	for _, clean := range []string{
		"py:server.py:stdio_constant_control",
		"ts:src/index.ts:stdio-constant-control",
		"py:server.py:podman_separator_sanitized",
		"ts:src/index.ts:podman-separator-sanitized",
		"py:server.py:kubectl_hex_sanitized",
		"ts:src/index.ts:kubectl-hex-sanitized",
		"ts:src/index.ts:ejs-static-template",
		"ts:src/index.ts:pug-static-template",
		"ts:src/index.ts:nunjucks-static-template",
		"py:server.py:safe_presence_bool",
		"py:server.py:safe_sha256",
		"py:server.py:safe_redact",
		"py:server.py:safe_non_secret_env",
		"ts:src/index.ts:safe-presence-boolean",
		"ts:src/index.ts:safe-sha256",
		"ts:src/index.ts:safe-redact",
		"ts:src/index.ts:safe-non-secret-env",
	} {
		for pair := range gotPairs {
			if len(pair) > len(clean) && pair[:len(clean)+1] == clean+"|" {
				t.Errorf("clean control %s unexpectedly produced finding %s", clean, pair)
			}
		}
	}
}
