package facts

import (
	"testing"

	"github.com/Timatoot/telltale/internal/model"
)

func TestResultMergePromptsAndInstructions(t *testing.T) {
	t.Parallel()
	var combined Result
	combined.Merge(Result{
		Prompts:            []model.PromptFact{{PromptID: "prompt:py:a.py:p1"}},
		ServerInstructions: []model.InstructionFact{{InstructionID: "instr:py:a.py#1", Text: "one", Resolved: true}},
	})
	combined.Merge(Result{
		Prompts:            []model.PromptFact{{PromptID: "prompt:ts:b.ts:p2"}},
		ServerInstructions: []model.InstructionFact{{InstructionID: "instr:ts:b.ts#1", Text: "two"}},
	})
	if len(combined.Prompts) != 2 || combined.Prompts[0].PromptID != "prompt:py:a.py:p1" || combined.Prompts[1].PromptID != "prompt:ts:b.ts:p2" {
		t.Fatalf("Prompts = %+v", combined.Prompts)
	}
	if len(combined.ServerInstructions) != 2 ||
		combined.ServerInstructions[0].InstructionID != "instr:py:a.py#1" || combined.ServerInstructions[0].Text != "one" || !combined.ServerInstructions[0].Resolved ||
		combined.ServerInstructions[1].InstructionID != "instr:ts:b.ts#1" || combined.ServerInstructions[1].Text != "two" || combined.ServerInstructions[1].Resolved {
		t.Fatalf("ServerInstructions = %+v", combined.ServerInstructions)
	}
}
