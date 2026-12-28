package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Timatoot/telltale/internal/config"
	evalpkg "github.com/Timatoot/telltale/internal/eval"
	"github.com/Timatoot/telltale/internal/model"
	"github.com/Timatoot/telltale/internal/rules"
	"github.com/Timatoot/telltale/internal/verify"
)

func TestEvalCLIHelpAndValidation(t *testing.T) {
	t.Run("help via eval command", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := run([]string{"eval", "--help"}, &stdout, &stderr)
		if code != exitPass || !strings.Contains(stdout.String(), "Usage: telltale eval [flags]") || stderr.Len() != 0 {
			t.Fatalf("code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
		}
	})
	t.Run("help via help eval", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := runEval([]string{"help", "eval"}, &stdout, &stderr)
		if code != exitPass || !strings.Contains(stdout.String(), "-eval-mode") || stderr.Len() != 0 {
			t.Fatalf("code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
		}
	})
	t.Run("invalid flag", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := runEval([]string{"eval", "--image", "localhost/mcp:v1", "--bogus"}, &stdout, &stderr)
		if code != exitFatalError || !strings.Contains(stderr.String(), "parse eval flags") {
			t.Fatalf("code=%d stderr=%q", code, stderr.String())
		}
	})
	t.Run("missing report for escalate", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := runEval([]string{"eval", "--image", "localhost/mcp:v1", "--eval-mode", "escalate", "--llm-model", "mock", "--allow-local-llm"}, &stdout, &stderr)
		if code != exitFatalError || !strings.Contains(stderr.String(), "--report is required") {
			t.Fatalf("code=%d stderr=%q", code, stderr.String())
		}
	})
	t.Run("literal secret flag rejected", func(t *testing.T) {
		const secret = "sample-literal-secret-value"
		var stdout, stderr bytes.Buffer
		code := runEval([]string{"eval", "--image", "localhost/mcp:v1", "--eval-mode", "poison", "--llm-model", "mock", "--llm-api-key", secret}, &stdout, &stderr)
		if code != exitFatalError || !strings.Contains(stderr.String(), "--llm-api-key is not supported") {
			t.Fatalf("code=%d stderr=%q", code, stderr.String())
		}
		if strings.Contains(stderr.String(), secret) {
			t.Fatal("literal secret value leaked into stderr")
		}
	})
	t.Run("allow-local gating", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			args []string
			want string
		}{
			{
				name: "loopback http requires flag",
				args: []string{"--llm-base-url", "http://127.0.0.1:11434"},
				want: "allow-local-llm",
			},
			{
				name: "remote http rejected with flag",
				args: []string{"--allow-local-llm", "--llm-base-url", "http://llm.example.test/v1"},
				want: "https://",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				var stdout, stderr bytes.Buffer
				args := append([]string{"eval", "--image", "localhost/mcp:v1", "--eval-mode", "poison", "--llm-model", "mock"}, tc.args...)
				code := runEval(args, &stdout, &stderr)
				if code != exitFatalError || !strings.Contains(stderr.String(), tc.want) {
					t.Fatalf("code=%d stderr=%q", code, stderr.String())
				}
			})
		}
	})
}

func TestEvalStubPublicationAndSARIFSchema(t *testing.T) {
	dir := t.TempDir()
	jsonPath := filepath.Join(dir, "report.json")
	sarifPath := filepath.Join(dir, "report.sarif")
	htmlPath := filepath.Join(dir, "report.html")
	cfgArgs := []string{
		"eval", "--image", "localhost/mcp:v1", "--eval-mode", "rug-pull",
		"--json", jsonPath, "--sarif", sarifPath, "--html", htmlPath, "--no-color",
	}
	execute := func(context.Context, config.Config, *cleanupGuard, verify.Runtime) (evalpkg.Result, error) {
		return evalpkg.Result{Report: evalStubReport()}, nil
	}
	var stdout, stderr bytes.Buffer
	code := runEvalWith(cfgArgs, &stdout, &stderr, nil, execute)
	if code != 1 {
		t.Fatalf("code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
	}
	if stdout.Len() == 0 || stderr.Len() != 0 {
		t.Fatalf("unexpected console output: stdout=%q stderr=%q", stdout.String(), stderr.String())
	}
	jsonData := readEvalTestFile(t, dir, "report.json")
	var report model.ScanReport
	if err := json.Unmarshal(jsonData, &report); err != nil {
		t.Fatal(err)
	}
	if report.SchemaVersion != model.SchemaVersion || report.Target.Mode != "eval" ||
		report.Target.Image == nil || report.Target.Image.Ref != "localhost/mcp:v1" ||
		len(report.Findings) == 0 || report.Summary.AnalysisExitCode != 1 {
		t.Fatalf("unexpected eval JSON report: %+v", report)
	}
	sarifData := readEvalTestFile(t, dir, "report.sarif")
	var sarif struct {
		Version string `json:"version"`
		Runs    []struct {
			Results []struct {
				RuleID              string            `json:"ruleId"`
				PartialFingerprints map[string]string `json:"partialFingerprints"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(sarifData, &sarif); err != nil || sarif.Version != "2.1.0" || len(sarif.Runs) != 1 || len(sarif.Runs[0].Results) != 2 {
		t.Fatalf("unexpected SARIF output: %v %s", err, sarifData)
	}
	htmlData := readEvalTestFile(t, dir, "report.html")
	if !bytes.Contains(bytes.ToLower(htmlData), []byte("<!doctype html>")) {
		t.Fatalf("unexpected HTML output: %s", htmlData)
	}
}

func TestEvalSARIFSnapshotRejectsExcessiveCoordinates(t *testing.T) {
	scan := evalStubReport()
	scan.Findings[1].Location = &model.Location{
		Path:        "huge.py",
		StartLine:   1,
		StartColumn: 1,
		EndLine:     maxEvalSARIFLines + 1,
		EndColumn:   100,
	}
	if _, err := evalSARIFSnapshot(scan); err == nil {
		t.Fatal("evalSARIFSnapshot accepted out-of-bounds line coordinate")
	}

	scan.Findings[1].Location = &model.Location{
		Path:        "wide.py",
		StartLine:   1,
		StartColumn: 1,
		EndLine:     1,
		EndColumn:   maxEvalSARIFLineCols + 1,
	}
	if _, err := evalSARIFSnapshot(scan); err == nil {
		t.Fatal("evalSARIFSnapshot accepted out-of-bounds column coordinate")
	}
}

func TestEvalStrictAndPublicationErrorExitPrecedence(t *testing.T) {
	t.Run("strict exit 3", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		execute := func(context.Context, config.Config, *cleanupGuard, verify.Runtime) (evalpkg.Result, error) {
			scan := evalStubReport()
			scan.Findings = nil
			scan.Coverage.ParseErrors = []model.ParseError{{Engine: "mcp", Reason: "inventory"}}
			scan.ApplyPolicy(model.Policy{FailOn: model.High, Strict: true, Verify: true})
			return evalpkg.Result{Report: scan}, nil
		}
		code := runEvalWith([]string{"eval", "--image", "localhost/mcp:v1", "--eval-mode", "rug-pull", "--strict", "--no-color"}, &stdout, &stderr, nil, execute)
		if code != 3 {
			t.Fatalf("code=%d stderr=%q", code, stderr.String())
		}
	})
	t.Run("publication failure exits 2 over policy exit 1", func(t *testing.T) {
		dir := t.TempDir()
		missing := filepath.Join(dir, "missing", "report.json")
		var stdout, stderr bytes.Buffer
		execute := func(context.Context, config.Config, *cleanupGuard, verify.Runtime) (evalpkg.Result, error) {
			return evalpkg.Result{Report: evalStubReport()}, nil
		}
		code := runEvalWith([]string{"eval", "--image", "localhost/mcp:v1", "--eval-mode", "rug-pull", "--json", missing, "--no-color"}, &stdout, &stderr, nil, execute)
		if code != exitFatalError || !strings.Contains(stderr.String(), "telltale:") {
			t.Fatalf("code=%d stderr=%q", code, stderr.String())
		}
	})
}

func TestEvalFailClosedRedactionAbort(t *testing.T) {
	const apiKey = "schema_version"
	t.Setenv("TT_EVAL_CLI_KEY", apiKey)
	dir := t.TempDir()
	jsonPath := filepath.Join(dir, "report.json")
	args := []string{
		"eval", "--image", "localhost/mcp:v1", "--eval-mode", "poison", "--llm-model", "mock",
		"--llm-api-key-env", "TT_EVAL_CLI_KEY", "--allow-local-llm", "--json", jsonPath, "--no-color",
	}

	t.Run("report leak aborts before publication", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		execute := func(context.Context, config.Config, *cleanupGuard, verify.Runtime) (evalpkg.Result, error) {
			scan := evalStubReport()
			scan.Findings[0].Evidence = append(scan.Findings[0].Evidence, model.EvidenceItem{
				Kind: model.EvidenceObserved, Source: model.SourceEvalStage2, Detail: "leaked " + apiKey,
			})
			return evalpkg.Result{Report: scan}, nil
		}
		code := runEvalWith(args, &stdout, &stderr, nil, execute)
		if code != exitFatalError || !strings.Contains(stderr.String(), "telltale:") {
			t.Fatalf("code=%d stderr=%q", code, stderr.String())
		}
		if strings.Contains(stderr.String(), apiKey) || strings.Contains(stdout.String(), apiKey) {
			t.Fatal("API key leaked into console output")
		}
		if _, err := os.Stat(jsonPath); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("failed run published JSON artifact: %v", err)
		}
	})

	t.Run("executor error is sanitized on stderr", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		execute := func(context.Context, config.Config, *cleanupGuard, verify.Runtime) (evalpkg.Result, error) {
			return evalpkg.Result{}, errors.New("provider request failed for key " + apiKey)
		}
		code := runEvalWith(args, &stdout, &stderr, nil, execute)
		if code != exitFatalError {
			t.Fatalf("code=%d", code)
		}
		if strings.Contains(stderr.String(), apiKey) || strings.Contains(stdout.String(), apiKey) {
			t.Fatalf("API key leaked into diagnostics: stderr=%q stdout=%q", stderr.String(), stdout.String())
		}
		if !strings.Contains(stderr.String(), "telltale:") {
			t.Fatalf("missing diagnostic: %q", stderr.String())
		}
	})
}

func evalStubReport() *model.ScanReport {
	finding, _ := rules.FindingMetadata(rules.StatefulRugPull)
	finding.Origin, finding.StaticStatus, finding.DynamicStatus = model.OriginRuntime, model.None, model.Confirmed
	finding.Confidence = model.ConfidenceHigh
	finding.ToolID = "live:read_sample"
	finding.Fingerprint = strings.Repeat("a", 64)
	finding.Evidence = []model.EvidenceItem{{
		Kind:   model.EvidenceObserved,
		Source: model.SourceMCPStdio,
		Detail: "trigger=meta_change surface=tool:read_sample changed_fields=description baseline_hash=0123456789abcdef mutated_hash=fedcba9876543210",
	}}

	staticFinding, _ := rules.FindingMetadata("FS-PATH-TRAVERSAL")
	staticFinding.Origin, staticFinding.StaticStatus, staticFinding.DynamicStatus = model.OriginStatic, model.Suspected, model.NotRun
	staticFinding.Confidence = model.ConfidenceMedium
	staticFinding.ToolID = "py:server.py:read"
	staticFinding.SurfaceID = "py:server.py:read"
	staticFinding.Fingerprint = strings.Repeat("b", 64)
	staticFinding.Location = &model.Location{Path: "server.py", StartLine: 1, StartColumn: 1, EndLine: 2, EndColumn: 2}

	scan := &model.ScanReport{
		SchemaVersion: model.SchemaVersion,
		Tool:          model.Tool{Name: "telltale", Version: "dev", RuntimeBackend: "podman"},
		Target: model.Target{
			RepoName:  "repo",
			Mode:      "eval",
			Languages: []string{model.LangPython},
			Image:     &model.Image{Ref: "localhost/mcp:v1", ImageID: strings.Repeat("c", 64)},
		},
		Coverage: model.Coverage{
			FilesScanned: 1,
			RuntimeCoverage: &model.RuntimeCoverage{
				StaticOnlyTools:  []string{"py:server.py:read"},
				RuntimeOnlyTools: []string{},
				AmbiguousJoins:   []string{},
			},
		},
		Inventory:  []model.ToolFact{},
		Resources:  []model.ResourceFact{},
		Transports: []model.TransportFact{},
		Findings:   []model.Finding{finding, staticFinding},
	}
	scan.ApplyPolicy(model.Policy{FailOn: model.High, Verify: true})
	return scan
}

func readEvalTestFile(t *testing.T, dir, name string) []byte {
	t.Helper()
	data, err := fs.ReadFile(os.DirFS(dir), name)
	if err != nil {
		t.Fatal(err)
	}
	return data
}
