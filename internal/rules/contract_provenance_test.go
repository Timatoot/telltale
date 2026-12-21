package rules

import (
	"testing"

	"github.com/Timatoot/telltale/internal/model"
	"github.com/Timatoot/telltale/internal/opengrep"
)

func contractTool(name string) (model.ToolFact, model.Location) {
	loc := model.Location{Path: "server.ts", StartLine: 1, StartColumn: 1, EndLine: 5, EndColumn: 2}
	return model.ToolFact{
		ToolID: "ts:server.ts:" + name, Name: name, SourceLocation: &loc,
		Annotations: model.Annotations{ReadOnlyHint: new(true), DestructiveHint: new(false), OpenWorldHint: new(false)},
	}, loc
}

func contractSinkMatch(tool model.ToolFact, loc model.Location, rule, category string, line int, flags opengrep.SinkMatch) opengrep.SinkMatch {
	span := model.Location{Path: loc.Path, StartLine: line, StartColumn: 3, EndLine: line, EndColumn: 20}
	m := opengrep.SinkMatch{
		RuleID: rule, ToolID: tool.ToolID, SurfaceID: tool.ToolID, HandlerSpan: loc,
		CallSpan: span, Span: span,
		ContractReadOnlySafe: flags.ContractReadOnlySafe, ContractNonDestructive: flags.ContractNonDestructive,
		ContractIdempotentInit: flags.ContractIdempotentInit, ContractUnreachableNetwork: flags.ContractUnreachableNetwork,
	}
	_ = category
	return m
}

func findingCounts(result Result) map[string]int {
	out := map[string]int{}
	for _, f := range result.Findings {
		out[f.ID]++
	}
	return out
}

func TestContractProvenanceFlags(t *testing.T) {
	for _, tc := range []struct {
		name                  string
		rule                  string
		flags                 opengrep.SinkMatch
		readOnly, destructive bool
		network               bool
	}{
		{"plain overwrite", "fs-overwrite", opengrep.SinkMatch{}, true, true, false},
		{"readonly safe", "fs-overwrite", opengrep.SinkMatch{ContractReadOnlySafe: true}, false, true, false},
		{"non destructive", "fs-overwrite", opengrep.SinkMatch{ContractNonDestructive: true}, true, false, false},
		{"both safe", "fs-delete", opengrep.SinkMatch{ContractReadOnlySafe: true, ContractNonDestructive: true}, false, false, false},
		{"idempotent", "fs-write", opengrep.SinkMatch{ContractIdempotentInit: true, ContractNonDestructive: true}, false, false, false},
		{"plain write", "fs-write", opengrep.SinkMatch{}, true, false, false},
		{"plain network", "network", opengrep.SinkMatch{}, false, false, true},
		{"unreachable network", "network", opengrep.SinkMatch{ContractUnreachableNetwork: true}, false, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tool, loc := contractTool(tc.name)
			match := contractSinkMatch(tool, loc, tc.rule, "", 3, tc.flags)
			got := Evaluate([]model.ToolFact{tool}, []opengrep.SinkMatch{match}, false)
			counts := findingCounts(got)
			if (counts[readOnly] > 0) != tc.readOnly || (counts[destructive] > 0) != tc.destructive || (counts[openWorld] > 0) != tc.network {
				t.Fatalf("counts = %v, want readOnly=%v destructive=%v network=%v", counts, tc.readOnly, tc.destructive, tc.network)
			}
		})
	}
}

func TestContractIdempotentInitDoesNotHideRealWrites(t *testing.T) {
	// Only idempotent initialization and read-only-safe scratch sinks: no
	// CONTRACT-READONLY-WRITE or CONTRACT-DESTRUCTIVE-MUTATION.
	tool, loc := contractTool("only_init")
	initMatch := contractSinkMatch(tool, loc, "fs-write", "", 3, opengrep.SinkMatch{ContractIdempotentInit: true, ContractReadOnlySafe: true, ContractNonDestructive: true})
	got := Evaluate([]model.ToolFact{tool}, []opengrep.SinkMatch{initMatch}, false)
	if counts := findingCounts(got); counts[readOnly] != 0 || counts[destructive] != 0 {
		t.Fatalf("only idempotent sink findings = %v", counts)
	}

	// A real write alongside idempotent mkdir must still emit
	// CONTRACT-READONLY-WRITE on the real write span.
	tool, loc = contractTool("mixed")
	initMatch = contractSinkMatch(tool, loc, "fs-write", "", 3, opengrep.SinkMatch{ContractIdempotentInit: true, ContractNonDestructive: true})
	writeMatch := contractSinkMatch(tool, loc, "fs-overwrite", "", 4, opengrep.SinkMatch{})
	got = Evaluate([]model.ToolFact{tool}, []opengrep.SinkMatch{initMatch, writeMatch}, false)
	counts := findingCounts(got)
	if counts[readOnly] != 1 || counts[destructive] != 1 {
		t.Fatalf("mixed findings = %v, want one readOnly on real write", counts)
	}
	for _, f := range got.Findings {
		if f.ID == readOnly && (f.Location == nil || f.Location.StartLine != 4) {
			t.Fatalf("readOnly finding not on real write: %+v", f)
		}
	}
}

func TestContractPlainSinkKeepsLegacyHints(t *testing.T) {
	tool, loc := contractTool("legacy")
	match := contractSinkMatch(tool, loc, "fs-delete", "", 3, opengrep.SinkMatch{})
	got := Evaluate([]model.ToolFact{tool}, []opengrep.SinkMatch{match}, false)
	counts := findingCounts(got)
	if counts[readOnly] != 1 || counts[destructive] != 1 {
		t.Fatalf("plain sink findings = %v, want both contract findings", counts)
	}
}
