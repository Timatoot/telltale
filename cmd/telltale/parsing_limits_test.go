package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Timatoot/telltale/internal/ingest"
	"github.com/Timatoot/telltale/internal/model"
	"github.com/Timatoot/telltale/internal/opengrep"
)

type pep695LimitAnalyzer struct {
	version string
	path    string
}

func (a pep695LimitAnalyzer) Preflight(context.Context) (string, error) {
	return a.version, nil
}

func (a pep695LimitAnalyzer) Analyze(context.Context, *ingest.Snapshot) (opengrep.Result, error) {
	return opengrep.Result{
		ParseErrors: []model.ParseError{{
			Path:   a.path,
			Engine: string(model.SourceOpengrep),
			Reason: "PartialParsing",
		}},
	}, nil
}

func TestDocumentedPEP695LimitReportsIncompleteCoverage(t *testing.T) {
	root := t.TempDir()
	repo := filepath.Join(root, "digline__digline")
	const rel = "src/digline/wire/run.py"
	if err := os.MkdirAll(filepath.Dir(filepath.Join(repo, rel)), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, rel), []byte("def translated[**P, R](func, /, *args, **kwargs):\n    return func\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	out := t.TempDir()
	var stdout, stderr bytes.Buffer
	code := runAudit([]string{
		"audit", repo, "--strict", "--no-color",
		"--json", filepath.Join(out, "report.json"),
		"--html", filepath.Join(out, "report.html"),
		"--sarif", filepath.Join(out, "report.sarif"),
	}, &stdout, &stderr, pep695LimitAnalyzer{version: "2.1.0", path: rel}, fixtureRuntime{})
	if code != 3 || stderr.Len() != 0 {
		t.Fatalf("exit=%d stderr=%q", code, &stderr)
	}

	outRoot, err := os.OpenRoot(out)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = outRoot.Close() }()
	rawJSON, err := outRoot.ReadFile("report.json")
	if err != nil {
		t.Fatal(err)
	}
	var scan model.ScanReport
	if err := json.Unmarshal(rawJSON, &scan); err != nil {
		t.Fatal(err)
	}
	wantErrors := []model.ParseError{{Path: rel, Engine: "opengrep", Reason: "PartialParsing"}}
	if scan.Target.RepoName != "digline__digline" || scan.Tool.OpengrepVersion != "2.1.0" ||
		scan.Summary.CoverageComplete || scan.Summary.AnalysisExitCode != 3 ||
		!slices.Equal(scan.Coverage.ParseErrors, wantErrors) ||
		len(scan.Coverage.AnalysisLimits.EngineWarnings) != 0 {
		t.Fatalf("unexpected report: %s", rawJSON)
	}
	for _, want := range []string{"status=incomplete", "Coverage complete: false", "opengrep " + rel + ": PartialParsing"} {
		if !strings.Contains(stdout.String(), want) {
			t.Fatalf("terminal output missing %q:\n%s", want, &stdout)
		}
	}
	rawHTML, err := outRoot.ReadFile("report.html")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"<p>Incomplete</p>", "opengrep " + rel + ": PartialParsing"} {
		if !strings.Contains(string(rawHTML), want) {
			t.Fatalf("HTML output missing %q", want)
		}
	}
	if data, err := outRoot.ReadFile("report.sarif"); err != nil || len(data) == 0 {
		t.Fatalf("SARIF artifact: %d bytes, %v", len(data), err)
	}
}
