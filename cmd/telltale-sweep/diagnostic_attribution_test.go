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

const attributionGapSource = `import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import { readFileSync } from "node:fs";
const server = new McpServer({});
server.registerTool("read_media", { inputSchema: { other: z.string() } }, (args) => readFileSync(args.path));
`

// The extractor emits unresolved_taint_parameter while processing an Opengrep
// match whose attributed parameter is absent from the tool schema.
func TestSweepReportsExtractorAttributionGap(t *testing.T) {
	const path = "src/tools/media.ts"
	root := t.TempDir()
	targets := filepath.Join(root, "targets")
	writeFile(t, filepath.Join(targets, "a-attribution-gap", path), attributionGapSource)

	line := strings.Split(attributionGapSource, "\n")[4]
	column := strings.Index(line, "args.path") + 1
	if column <= 0 {
		t.Fatal("missing synthetic taint operand")
	}
	analyzer := &callbackAnalyzer{analyze: func(_ context.Context, s *ingest.Snapshot) (opengrep.Result, error) {
		if !slices.Contains(s.Files, path) {
			return opengrep.Result{}, nil
		}
		return opengrep.Result{Matches: []opengrep.SinkMatch{{
			RuleID:           "fs-read",
			Span:             model.Location{Path: path, StartLine: 5, EndLine: 5, StartColumn: column, EndColumn: column + len("args.path")},
			TaintedParameter: "args",
		}}}, nil
	}}

	out := t.TempDir()
	dest := filepath.Join(out, "summary.json")
	reports := filepath.Join(out, "reports")
	var stdout, stderr bytes.Buffer
	code := runWithAnalyzers(t.Context(), []string{
		targets, "--json", dest, "--out-dir", reports, "--no-color",
	}, &stdout, &stderr, sweepAnalyzers{intra: analyzer})
	if code != 0 {
		t.Fatalf("exit=%d stderr=%q", code, &stderr)
	}

	rows := readRows(t, dest)
	if len(rows) != 1 {
		t.Fatalf("rows: %+v", rows)
	}
	row := rows[0]
	if row.Error != "" || row.CoverageComplete || row.ParseErrors != 1 || row.Tools != 1 || row.Gating != 0 {
		t.Fatalf("unexpected attribution-gap row: %+v", row)
	}
	raw := readFile(t, dest)
	for _, want := range []string{`"parse_errors": 1`, `"coverage_complete": false`} {
		if !bytes.Contains(raw, []byte(want)) {
			t.Fatalf("aggregate summary missing %s:\n%s", want, raw)
		}
	}
	var partialLine string
	for _, text := range strings.Split(stdout.String(), "\n") {
		if strings.Contains(text, "a-attribution-gap") {
			partialLine = text
		}
	}
	if fields := strings.Fields(partialLine); len(fields) == 0 || fields[len(fields)-1] != "partial" {
		t.Fatalf("partial table row missing partial status: %q", partialLine)
	}
	if !strings.Contains(stderr.String(), "[partial]") {
		t.Fatalf("progress missing partial status: %q", &stderr)
	}

	var saved model.ScanReport
	if err := json.Unmarshal(readFile(t, filepath.Join(reports, row.ReportFile)), &saved); err != nil {
		t.Fatal(err)
	}
	wantErrors := []model.ParseError{{
		Path:   path,
		Engine: "opengrep",
		Reason: "unresolved_taint_parameter",
	}}
	if saved.Tool.OpengrepVersion != "2.0.0" || saved.Summary.CoverageComplete ||
		saved.Summary.AnalysisExitCode != 0 || !slices.Equal(saved.Coverage.ParseErrors, wantErrors) {
		t.Fatalf("unexpected attribution-gap report: %+v", saved)
	}
}
