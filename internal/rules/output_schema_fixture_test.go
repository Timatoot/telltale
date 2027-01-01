package rules

import (
	"strings"
	"testing"

	"github.com/Timatoot/telltale/internal/model"
)

func TestOutputSchemaFixturePositive(t *testing.T) {
	result := evaluateSchemaFixture(t, "../../testdata/fixtures/output_schema/vuln")
	if len(result.Inventory) != 10 {
		t.Fatalf("tools = %d, want 10 (5 Python + 5 TypeScript)", len(result.Inventory))
	}
	got := make(map[string]int)
	baseURIDetails := 0
	remoteRefDetails := 0
	for _, finding := range result.Findings {
		got[finding.ID]++
		if finding.Origin != model.OriginStatic || finding.DynamicStatus != model.NotRun ||
			finding.StaticStatus != model.Proven || len(finding.Evidence) == 0 ||
			finding.Evidence[0].Source != model.SourceSchemaLint {
			t.Fatalf("unexpected output_schema fixture finding: %+v", finding)
		}
		switch finding.ID {
		case "SCHEMA-REMOTE-REF":
			if finding.Severity != model.High || finding.Mappings.CheckID != "SCH-01" {
				t.Fatalf("unexpected SCHEMA-REMOTE-REF metadata: %+v", finding)
			}
			detail := finding.Evidence[0].Detail
			switch {
			case strings.Contains(detail, "base-URI"):
				baseURIDetails++
			case strings.Contains(detail, "remote reference"):
				remoteRefDetails++
			default:
				t.Fatalf("unexpected SCHEMA-REMOTE-REF detail: %q", detail)
			}
		case "SCHEMA-REDOS-PATTERN":
			if finding.Severity != model.High || finding.Mappings.CheckID != "SCH-02" {
				t.Fatalf("unexpected SCHEMA-REDOS-PATTERN metadata: %+v", finding)
			}
		default:
			t.Fatalf("unexpected output_schema fixture finding ID %s: %+v", finding.ID, finding)
		}
	}
	want := map[string]int{
		"SCHEMA-REMOTE-REF":    8,
		"SCHEMA-REDOS-PATTERN": 2,
	}
	if len(got) != len(want) {
		t.Fatalf("finding IDs = %v, want %v", got, want)
	}
	for id, count := range want {
		if got[id] != count {
			t.Fatalf("finding %s count = %d, want %d (all=%v)", id, got[id], count, got)
		}
	}
	if baseURIDetails != 6 || remoteRefDetails != 2 {
		t.Fatalf("SCHEMA-REMOTE-REF detail split = %d base-URI / %d remote reference, want 6 / 2", baseURIDetails, remoteRefDetails)
	}
}

func TestOutputSchemaFixtureBenign(t *testing.T) {
	result := evaluateSchemaFixture(t, "../../testdata/fixtures/output_schema/benign")
	if len(result.Inventory) != 6 {
		t.Fatalf("tools = %d, want 6 (3 Python + 3 TypeScript)", len(result.Inventory))
	}
	if len(result.Findings) != 0 {
		t.Fatalf("benign output_schema fixture findings = %+v", result.Findings)
	}
}
