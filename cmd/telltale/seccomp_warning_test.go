package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/Timatoot/telltale/internal/model"
	"github.com/Timatoot/telltale/internal/sandbox"
	"github.com/Timatoot/telltale/internal/verify"
)

func TestVerifyEngineWarningsReported(t *testing.T) {
	repo := t.TempDir()
	out := filepath.Join(t.TempDir(), "report.json")
	warning := model.EngineWarning{
		Engine: "sandbox",
		Kind:   "seccomp_unavailable",
		Detail: "ptrace_scope=1 blocks process_vm_readv",
	}
	runtime := fixtureRuntime{
		preflight: func(context.Context) (sandbox.RuntimeInfo, error) {
			return sandbox.RuntimeInfo{Version: "5.0.0", EngineWarnings: []model.EngineWarning{warning}}, nil
		},
		start: func(ctx context.Context, _ sandbox.SessionSpec) (verify.Session, error) {
			return inventoryFixtureSession{ctx: ctx}, nil
		},
	}
	var stdout, stderr bytes.Buffer
	code := runAudit([]string{"audit", repo, "--verify", "--image", "fixture", "--json", out}, &stdout, &stderr, fixtureAnalyzer{}, runtime)
	if code != 0 {
		t.Fatalf("exit %d: %s", code, &stderr)
	}
	root, err := os.OpenRoot(filepath.Dir(out))
	if err != nil {
		t.Fatal(err)
	}
	data, err := root.ReadFile(filepath.Base(out))
	_ = root.Close()
	if err != nil {
		t.Fatal(err)
	}
	var scan model.ScanReport
	if err := json.Unmarshal(data, &scan); err != nil {
		t.Fatal(err)
	}
	if got := scan.Coverage.AnalysisLimits.EngineWarnings; len(got) != 1 || got[0] != warning {
		t.Fatalf("engine warnings = %+v, want %+v", got, []model.EngineWarning{warning})
	}
}
