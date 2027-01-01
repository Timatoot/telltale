package facts

import (
	"testing"

	"github.com/Timatoot/telltale/internal/model"
)

func TestResultMergeChainFactsAndSort(t *testing.T) {
	t.Parallel()
	var combined Result
	combined.Merge(Result{
		StateWrites:      []StateWrite{{ToolID: "py:b.py:z", SymbolID: "b.py:STATE", Location: model.Location{Path: "b.py", StartLine: 5, StartColumn: 1}}},
		StateReadsToSink: []StateReadToSink{{ToolID: "py:b.py:z", SymbolID: "b.py:STATE", SinkRuleID: "cmd-exec", Location: model.Location{Path: "b.py", StartLine: 7, StartColumn: 1}}},
		ToolCapabilities: []ToolCapabilitySummary{{ToolID: "py:b.py:z", ReadsPrivateData: true}},
	})
	combined.Merge(Result{
		StateWrites:      []StateWrite{{ToolID: "ts:a.ts:a", SymbolID: "a.ts:STATE", LiteralKey: "k", SourceParam: "x", Location: model.Location{Path: "a.ts", StartLine: 3, StartColumn: 1}}},
		StateReadsToSink: []StateReadToSink{{ToolID: "ts:a.ts:a", SymbolID: "a.ts:STATE", LiteralKey: "k", SinkRuleID: "fs-read", Location: model.Location{Path: "a.ts", StartLine: 4, StartColumn: 1}}},
		ToolCapabilities: []ToolCapabilitySummary{{ToolID: "ts:a.ts:a", WritesWorkspaceFile: true}},
	})
	if len(combined.StateWrites) != 2 || len(combined.StateReadsToSink) != 2 || len(combined.ToolCapabilities) != 2 {
		t.Fatalf("merged chain facts = %+v %+v %+v", combined.StateWrites, combined.StateReadsToSink, combined.ToolCapabilities)
	}
	SortChainFacts(&combined.StateWrites, &combined.StateReadsToSink, &combined.ToolCapabilities)
	if combined.StateWrites[0].ToolID != "py:b.py:z" || combined.StateWrites[1].ToolID != "ts:a.ts:a" {
		t.Fatalf("sorted writes = %+v", combined.StateWrites)
	}
	if combined.StateReadsToSink[0].ToolID != "py:b.py:z" || combined.StateReadsToSink[1].ToolID != "ts:a.ts:a" {
		t.Fatalf("sorted reads = %+v", combined.StateReadsToSink)
	}
	if combined.ToolCapabilities[0].ToolID != "py:b.py:z" || combined.ToolCapabilities[1].ToolID != "ts:a.ts:a" {
		t.Fatalf("sorted caps = %+v", combined.ToolCapabilities)
	}
}
