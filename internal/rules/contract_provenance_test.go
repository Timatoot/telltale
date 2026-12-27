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

func contractSinkMatch(tool model.ToolFact, loc model.Location, rule string, line int, flags opengrep.SinkMatch) opengrep.SinkMatch {
	span := model.Location{Path: loc.Path, StartLine: line, StartColumn: 3, EndLine: line, EndColumn: 20}
	return opengrep.SinkMatch{
		RuleID: rule, ToolID: tool.ToolID, SurfaceID: tool.ToolID, HandlerSpan: loc,
		CallSpan: span, Span: span,
		ContractReadOnlySafe: flags.ContractReadOnlySafe, ContractNonDestructive: flags.ContractNonDestructive,
		ContractIdempotentInit: flags.ContractIdempotentInit, ContractUnreachableNetwork: flags.ContractUnreachableNetwork,
	}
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
		name                             string
		rule                             string
		flags                            opengrep.SinkMatch
		readOnly, destructive, openWorld int
		wantHypotheses                   int
	}{
		{"plain overwrite", "fs-overwrite", opengrep.SinkMatch{}, 1, 1, 0, 2},
		{"readonly safe", "fs-overwrite", opengrep.SinkMatch{ContractReadOnlySafe: true}, 0, 1, 0, 1},
		{"non destructive", "fs-overwrite", opengrep.SinkMatch{ContractNonDestructive: true}, 1, 0, 0, 1},
		{"both safe", "fs-delete", opengrep.SinkMatch{ContractReadOnlySafe: true, ContractNonDestructive: true}, 0, 0, 0, 0},
		{"idempotent", "fs-write", opengrep.SinkMatch{ContractIdempotentInit: true, ContractNonDestructive: true}, 0, 0, 0, 0},
		{"plain write", "fs-write", opengrep.SinkMatch{}, 1, 0, 0, 1},
		{"plain delete", "fs-delete", opengrep.SinkMatch{}, 1, 1, 0, 2},
		{"plain network", "network", opengrep.SinkMatch{}, 0, 0, 1, 0},
		{"unreachable network", "network", opengrep.SinkMatch{ContractUnreachableNetwork: true}, 0, 0, 0, 0},
		{"network mutating", "network-mutating", opengrep.SinkMatch{}, 1, 0, 0, 1},
		{"db mutating", "db-mutating", opengrep.SinkMatch{}, 1, 1, 0, 2},
		{"db mutating readonly safe", "db-mutating", opengrep.SinkMatch{ContractReadOnlySafe: true}, 0, 1, 0, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tool, loc := contractTool(tc.name)
			match := contractSinkMatch(tool, loc, tc.rule, 3, tc.flags)
			for _, verify := range []bool{false, true} {
				got := Evaluate([]model.ToolFact{tool}, []opengrep.SinkMatch{match}, verify)
				counts := findingCounts(got)
				if counts[readOnly] != tc.readOnly || counts[destructive] != tc.destructive || counts[openWorld] != tc.openWorld {
					t.Fatalf("verify=%v counts=%v, want readOnly=%d destructive=%d openWorld=%d",
						verify, counts, tc.readOnly, tc.destructive, tc.openWorld)
				}
				wantHypotheses := tc.wantHypotheses
				if verify && tc.openWorld > 0 {
					wantHypotheses++
				}
				if len(got.Hypotheses) != wantHypotheses {
					t.Fatalf("verify=%v hypotheses=%d, want %d (%+v)", verify, len(got.Hypotheses), wantHypotheses, got.Hypotheses)
				}
				for _, f := range got.Findings {
					if f.Fingerprint == "" || len(f.Evidence) == 0 {
						t.Fatalf("missing fingerprint or evidence: %+v", f)
					}
					if f.ID == openWorld && f.DynamicStatus != model.NotRun {
						t.Fatalf("openWorld must remain not_run for verifier execution: %+v", f)
					}
				}
			}
		})
	}
}

func TestContractMissingAnnotationsEmitZeroFindings(t *testing.T) {
	loc := model.Location{Path: "server.ts", StartLine: 1, StartColumn: 1, EndLine: 5, EndColumn: 2}
	tool := model.ToolFact{ToolID: "ts:server.ts:unannotated", Name: "unannotated", SourceLocation: &loc}
	var matches []opengrep.SinkMatch
	for i, rule := range []string{"fs-write", "fs-overwrite", "fs-delete", "exec", "network", "network-mutating", "db-mutating"} {
		matches = append(matches, contractSinkMatch(tool, loc, rule, 2+i, opengrep.SinkMatch{}))
	}
	got := Evaluate([]model.ToolFact{tool}, matches, false)
	if len(got.Findings) != 0 || len(got.Hypotheses) != 0 {
		t.Fatalf("missing annotations must never be assumed restrictive: findings=%+v", got.Findings)
	}
}

func TestContractIdempotentInitDoesNotHideRealWrites(t *testing.T) {
	tool, loc := contractTool("only_init")
	initMatch := contractSinkMatch(tool, loc, "fs-write", 3, opengrep.SinkMatch{ContractIdempotentInit: true, ContractReadOnlySafe: true, ContractNonDestructive: true})
	got := Evaluate([]model.ToolFact{tool}, []opengrep.SinkMatch{initMatch}, false)
	if counts := findingCounts(got); counts[readOnly] != 0 || counts[destructive] != 0 {
		t.Fatalf("only idempotent sink findings = %v", counts)
	}

	tool, loc = contractTool("mixed")
	initMatch = contractSinkMatch(tool, loc, "fs-write", 3, opengrep.SinkMatch{ContractIdempotentInit: true, ContractNonDestructive: true})
	writeMatch := contractSinkMatch(tool, loc, "fs-overwrite", 4, opengrep.SinkMatch{})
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
