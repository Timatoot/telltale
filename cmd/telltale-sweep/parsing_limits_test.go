package main

import (
	"bytes"
	"context"
	"encoding/json"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Timatoot/telltale/internal/ingest"
	"github.com/Timatoot/telltale/internal/model"
	"github.com/Timatoot/telltale/internal/opengrep"
)

type sweepPEP695Analyzer struct{}

func (sweepPEP695Analyzer) Preflight(context.Context) (string, error) {
	return "2.1.0", nil
}

func (sweepPEP695Analyzer) Analyze(_ context.Context, s *ingest.Snapshot) (opengrep.Result, error) {
	if slices.Contains(s.Files, "python312_pep695.py") {
		return opengrep.Result{
			ParseErrors: []model.ParseError{{
				Path:   "python312_pep695.py",
				Engine: string(model.SourceOpengrep),
				Reason: "PartialParsing",
			}},
		}, nil
	}
	return opengrep.Result{}, nil
}

func TestSweepSummaryMarksDocumentedParsingLimitPartial(t *testing.T) {
	root := t.TempDir()
	targets := filepath.Join(root, "targets")
	writeFile(t, filepath.Join(targets, "a-pep695", "server.py"), hello)
	writeFile(t, filepath.Join(targets, "a-pep695", "python312_pep695.py"), `def identity[T](value: T) -> T:
    return value

def translated[**P, R](func, /, *args, **kwargs):
    return func
`)
	writeFile(t, filepath.Join(targets, "b-clean", "server.py"), hello)

	out := t.TempDir()
	dest := filepath.Join(out, "summary.json")
	reports := filepath.Join(out, "reports")
	var stdout, stderr bytes.Buffer
	code := runWithAnalyzers(t.Context(), []string{
		targets, "--json", dest, "--out-dir", reports, "--no-color",
	}, &stdout, &stderr, sweepAnalyzers{intra: sweepPEP695Analyzer{}})
	if code != 0 {
		t.Fatalf("exit=%d stderr=%q", code, &stderr)
	}

	rows := readRows(t, dest)
	if len(rows) != 2 {
		t.Fatalf("rows: %+v", rows)
	}
	byName := make(map[string]repoSummary, len(rows))
	for _, row := range rows {
		byName[row.Repository] = row
	}
	partial, clean := byName["a-pep695"], byName["b-clean"]
	if partial.Error != "" || partial.CoverageComplete || partial.ParseErrors != 1 || partial.Tools != 1 || partial.Gating != 0 {
		t.Fatalf("unexpected partial row: %+v", partial)
	}
	if clean.Error != "" || !clean.CoverageComplete || clean.ParseErrors != 0 || clean.Tools != 1 || clean.Gating != 0 {
		t.Fatalf("unexpected clean row: %+v", clean)
	}
	raw := readFile(t, dest)
	for _, want := range []string{`"parse_errors": 1`, `"coverage_complete": false`} {
		if !bytes.Contains(raw, []byte(want)) {
			t.Fatalf("aggregate summary missing %s:\n%s", want, raw)
		}
	}
	var partialLine, cleanLine string
	for _, line := range strings.Split(stdout.String(), "\n") {
		if strings.Contains(line, "a-pep695") {
			partialLine = line
		}
		if strings.Contains(line, "b-clean") {
			cleanLine = line
		}
	}
	if fields := strings.Fields(partialLine); len(fields) == 0 || fields[len(fields)-1] != "partial" {
		t.Fatalf("partial table row missing partial status: %q", partialLine)
	}
	if fields := strings.Fields(cleanLine); len(fields) == 0 || fields[len(fields)-1] != "complete" {
		t.Fatalf("clean table row missing complete status: %q", cleanLine)
	}
	if !strings.Contains(stderr.String(), "[partial]") || !strings.Contains(stderr.String(), "[complete]") {
		t.Fatalf("progress missing coverage statuses: %q", &stderr)
	}

	var partialReport, cleanReport model.ScanReport
	if err := json.Unmarshal(readFile(t, filepath.Join(reports, partial.ReportFile)), &partialReport); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(readFile(t, filepath.Join(reports, clean.ReportFile)), &cleanReport); err != nil {
		t.Fatal(err)
	}
	wantErrors := []model.ParseError{{Path: "python312_pep695.py", Engine: "opengrep", Reason: "PartialParsing"}}
	if partialReport.Tool.OpengrepVersion != "2.1.0" || partialReport.Summary.CoverageComplete ||
		partialReport.Summary.AnalysisExitCode != 0 || !slices.Equal(partialReport.Coverage.ParseErrors, wantErrors) ||
		len(partialReport.Coverage.AnalysisLimits.EngineWarnings) != 0 || partialReport.Coverage.FilesScanned != 2 {
		t.Fatalf("unexpected partial report: %+v", partialReport)
	}
	if cleanReport.Tool.OpengrepVersion != "2.1.0" || !cleanReport.Summary.CoverageComplete ||
		cleanReport.Summary.AnalysisExitCode != 0 || len(cleanReport.Coverage.ParseErrors) != 0 {
		t.Fatalf("unexpected clean report: %+v", cleanReport)
	}
}
