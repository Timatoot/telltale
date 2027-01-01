package rules

import (
	"testing"

	"github.com/Timatoot/telltale/internal/extract"
	"github.com/Timatoot/telltale/internal/ingest"
	"github.com/Timatoot/telltale/internal/model"
)

func evaluatePromptsFixture(t *testing.T, dir string) ([]model.PromptFact, []model.InstructionFact, []model.Finding) {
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
	if len(extracted.ParseErrors)+len(extracted.UnresolvedRegistrations) != 0 {
		t.Fatalf("extraction gaps in %s: errors=%+v registrations=%+v", dir, extracted.ParseErrors, extracted.UnresolvedRegistrations)
	}
	prompts, findings, _ := EvaluatePromptsAndInstructions(extracted.Prompts, extracted.ServerInstructions, extracted.Matches, false)
	return prompts, extracted.ServerInstructions, findings
}

func TestPromptInstructionsFixturePositive(t *testing.T) {
	prompts, instructions, findings := evaluatePromptsFixture(t, "../../testdata/fixtures/prompts_instructions/vuln")
	if len(prompts) != 7 || len(instructions) != 3 {
		t.Fatalf("prompts=%d instructions=%d, want 7/3", len(prompts), len(instructions))
	}
	want := map[string]int{
		"POISON-PROMPT-TEMPLATE":     6,
		"POISON-SERVER-INSTRUCTIONS": 3,
	}
	got := make(map[string]int)
	for _, finding := range findings {
		got[finding.ID]++
		if finding.Origin != model.OriginStatic || finding.DynamicStatus != model.NotRun ||
			finding.ToolID != "" || finding.Mappings.CheckID != "POI-01" ||
			finding.Severity != model.High || len(finding.Evidence) == 0 {
			t.Fatalf("unexpected prompt poison fixture finding: %+v", finding)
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

func TestPromptInstructionsFixtureBenign(t *testing.T) {
	prompts, instructions, findings := evaluatePromptsFixture(t, "../../testdata/fixtures/prompts_instructions/benign")
	if len(prompts) != 5 || len(instructions) != 3 {
		t.Fatalf("prompts=%d instructions=%d, want 5/3", len(prompts), len(instructions))
	}
	for _, instruction := range instructions {
		if !instruction.Resolved {
			t.Fatalf("benign instruction unresolved: %+v", instruction)
		}
	}
	if len(findings) != 0 {
		t.Fatalf("benign prompts_instructions fixture findings = %+v", findings)
	}
}
