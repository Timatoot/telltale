package rules

import (
	"testing"

	"github.com/Timatoot/telltale/internal/extract"
	"github.com/Timatoot/telltale/internal/ingest"
	"github.com/Timatoot/telltale/internal/model"
)

func evaluateSchemaFixture(t *testing.T, dir string) Result {
	t.Helper()
	snap, err := ingest.CreateSnapshot(t.Context(), dir, t.TempDir())
	if err != nil {
		t.Fatalf("snapshot %s: %v", dir, err)
	}
	defer func() {
		if err := snap.Close(); err != nil {
			t.Errorf("close snapshot: %v", err)
		}
	}()
	extracted, err := extract.ExtractWithMatches(t.Context(), snap, nil)
	if err != nil {
		t.Fatalf("extract %s: %v", dir, err)
	}
	if len(extracted.ParseErrors) != 0 {
		t.Fatalf("parse errors in %s: %+v", dir, extracted.ParseErrors)
	}
	return Evaluate(extracted.Tools, extracted.Matches, false)
}

func TestP0SchemaLintFixturePositive(t *testing.T) {
	result := evaluateSchemaFixture(t, "../../testdata/fixtures/p0_schemalint/vuln")
	if len(result.Inventory) != 12 {
		t.Fatalf("tools = %d, want 12 (6 Python + 6 TypeScript)", len(result.Inventory))
	}
	want := map[string]int{
		"SCHEMA-REMOTE-REF":            2,
		"SCHEMA-DOS-LIMIT":             2,
		"SCHEMA-REDOS-PATTERN":         2,
		"SCHEMA-XMCP-HEADER-INVALID":   4,
		"SCHEMA-XMCP-HEADER-SENSITIVE": 2,
		"SCHEMA-HYGIENE-VIOLATION":     4,
	}
	got := make(map[string]int)
	for _, finding := range result.Findings {
		got[finding.ID]++
		if finding.Origin != model.OriginStatic || finding.DynamicStatus != model.NotRun ||
			finding.Mappings.CheckID == "" || len(finding.Evidence) == 0 ||
			finding.Evidence[0].Source != model.SourceSchemaLint {
			t.Fatalf("unexpected fixture finding: %+v", finding)
		}
		if finding.ID == "SCHEMA-REMOTE-REF" || finding.ID == "SCHEMA-DOS-LIMIT" ||
			finding.ID == "SCHEMA-REDOS-PATTERN" || finding.ID == "SCHEMA-HYGIENE-VIOLATION" {
			if finding.StaticStatus != model.Proven {
				t.Fatalf("deterministic schema finding not proven: %+v", finding)
			}
		}
	}
	if len(got) != len(want) {
		t.Fatalf("finding IDs = %v, want %v", got, want)
	}
	for id, count := range want {
		if got[id] != count {
			t.Fatalf("finding %s count = %d, want %d (all=%v)", id, got[id], count, got)
		}
	}
}

func TestP0SchemaLintFixtureBenign(t *testing.T) {
	result := evaluateSchemaFixture(t, "../../testdata/fixtures/p0_schemalint/benign")
	if len(result.Inventory) != 4 {
		t.Fatalf("tools = %d, want 4 (2 Python + 2 TypeScript)", len(result.Inventory))
	}
	if len(result.Findings) != 0 {
		t.Fatalf("benign fixture findings = %+v", result.Findings)
	}
}
