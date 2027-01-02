package rules

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/Timatoot/telltale/internal/extract/facts"
	"github.com/Timatoot/telltale/internal/model"
)

func TestEvaluateToolChainsServerKeyFallback(t *testing.T) {
	producer := "py:a.py:producer"
	consumer := "py:a.py:consumer"
	locA := model.Location{Path: "a.py", StartLine: 5}
	write := facts.StateWrite{
		ToolID: producer, SymbolID: "a.py:STATE", LiteralKey: "target", SourceParam: "target",
		Location: model.Location{Path: "a.py", StartLine: 4},
	}
	read := facts.StateReadToSink{
		ToolID: consumer, SymbolID: "a.py:STATE", LiteralKey: "target",
		SinkRuleID: "cmd-exec", SinkCallee: "subprocess.run",
		Location: model.Location{Path: "a.py", StartLine: 9},
	}

	// One tool has a source path, the other has no metadata location: they do
	// not share a server identity and must not form a chain.
	withLoc := []model.ToolFact{
		{ToolID: producer, SourceLocation: &locA},
		{ToolID: consumer},
	}
	if findings, candidates := EvaluateToolChains(withLoc, []facts.StateWrite{write}, []facts.StateReadToSink{read}, nil, false); len(findings) != 0 || len(candidates) != 0 {
		t.Fatalf("mixed source/no-source tools joined: findings=%+v candidates=%+v", findings, candidates)
	}
	// Two tools whose metadata locations lack a path share the empty server key.
	emptyLoc := model.Location{}
	sameEmpty := []model.ToolFact{
		{ToolID: producer, SourceLocation: &emptyLoc},
		{ToolID: consumer, SourceLocation: &emptyLoc},
	}
	if findings, _ := EvaluateToolChains(sameEmpty, []facts.StateWrite{write}, []facts.StateReadToSink{read}, nil, false); len(findings) != 1 {
		t.Fatalf("empty-path tools did not share server key: %+v", findings)
	}
}

func TestEvaluateToolChainsCapabilityMergeAndKinds(t *testing.T) {
	writer := "srv:writer"
	executor := "srv:executor"
	tools := []model.ToolFact{
		{ToolID: writer, ServerID: "srv", SourceLocation: &model.Location{Path: "server.ts", StartLine: 1}},
		{ToolID: executor, ServerID: "srv", SourceLocation: &model.Location{Path: "server.ts", StartLine: 5}},
	}

	// Boolean capabilities split across duplicate capability rows merge with OR.
	splitCases := []struct {
		name string
		caps []facts.ToolCapabilitySummary
	}{
		{"writes split false then true", []facts.ToolCapabilitySummary{
			{ToolID: writer},
			{ToolID: writer, WritesWorkspaceFile: true},
			{ToolID: executor, ExecutesWorkspaceArtifact: true, WorkspaceExecKind: "script"},
		}},
		{"executes split false then true", []facts.ToolCapabilitySummary{
			{ToolID: writer, WritesWorkspaceFile: true},
			{ToolID: executor},
			{ToolID: executor, ExecutesWorkspaceArtifact: true, WorkspaceExecKind: "script"},
		}},
	}
	for _, tc := range splitCases {
		t.Run(tc.name, func(t *testing.T) {
			findings, candidates := EvaluateToolChains(tools, nil, nil, tc.caps, false)
			if len(findings) != 1 || len(candidates) != 1 || findings[0].ID != chainWriteExec {
				t.Fatalf("split capability merge = findings=%+v candidates=%+v", findings, candidates)
			}
		})
	}

	// Trifecta capability bits split across duplicates merge with OR.
	trifectaTools := []model.ToolFact{
		{ToolID: "srv:read", ServerID: "srv"},
		{ToolID: "srv:fetch", ServerID: "srv"},
		{ToolID: "srv:send", ServerID: "srv"},
	}
	trifectaCaps := []facts.ToolCapabilitySummary{
		{ToolID: "srv:read"},
		{ToolID: "srv:read", ReadsPrivateData: true},
		{ToolID: "srv:fetch"},
		{ToolID: "srv:fetch", IngestsUntrustedInput: true},
		{ToolID: "srv:send"},
		{ToolID: "srv:send", ExternalEgress: true},
	}
	if findings, candidates := EvaluateToolChains(trifectaTools, nil, nil, trifectaCaps, false); len(findings) != 0 || len(candidates) != 1 {
		t.Fatalf("split trifecta merge = findings=%+v candidates=%+v", findings, candidates)
	}

	// Missing untrusted input with private data and egress still must not form
	// a lethal trifecta.
	partialCaps := []facts.ToolCapabilitySummary{
		{ToolID: "srv:read", ReadsPrivateData: true},
		{ToolID: "srv:send", ExternalEgress: true},
	}
	if findings, candidates := EvaluateToolChains(trifectaTools, nil, nil, partialCaps, false); len(findings) != 0 || len(candidates) != 0 {
		t.Fatalf("partial trifecta emitted: findings=%+v candidates=%+v", findings, candidates)
	}

	// WorkspaceExecKind merge keeps the lexically smallest non-empty kind and
	// ignores empty values.
	kindCases := []struct {
		name  string
		kinds []string
		want  string
	}{
		{"script then git", []string{"script", "git"}, "git"},
		{"git then script", []string{"git", "script"}, "git"},
		{"empty then git", []string{"", "git"}, "git"},
		{"git then empty", []string{"git", ""}, "git"},
	}
	for _, tc := range kindCases {
		t.Run(tc.name, func(t *testing.T) {
			caps := []facts.ToolCapabilitySummary{{ToolID: writer, WritesWorkspaceFile: true}}
			for _, kind := range tc.kinds {
				caps = append(caps, facts.ToolCapabilitySummary{ToolID: executor, ExecutesWorkspaceArtifact: true, WorkspaceExecKind: kind})
			}
			findings, candidates := EvaluateToolChains(tools, nil, nil, caps, false)
			if len(findings) != 1 || len(candidates) != 1 {
				t.Fatalf("kind merge findings=%+v candidates=%+v", findings, candidates)
			}
			wantRule := chainWriteExecSinkRule(tc.want)
			if candidates[0].SinkRuleID != wantRule || !strings.Contains(chainEvidenceText(findings[0]), "workspace_exec_kind="+tc.want) {
				t.Fatalf("merged kind = candidate %+v evidence %q, want kind %q", candidates[0], chainEvidenceText(findings[0]), tc.want)
			}
		})
	}
}

func TestEvaluateToolChainsWriteCompactionPreventsEdgeStarvation(t *testing.T) {
	producer := "srv:producer"
	consumer := "srv:consumer"
	tools := []model.ToolFact{{ToolID: producer, ServerID: "srv"}, {ToolID: consumer, ServerID: "srv"}}
	duplicateLoc := model.Location{Path: "server.py", StartLine: 5}
	var writes []facts.StateWrite
	for range 600 {
		writes = append(writes, facts.StateWrite{
			ToolID: producer, SymbolID: "server.py:STATE", LiteralKey: "first", SourceParam: "payload",
			Location: duplicateLoc,
		})
	}
	writes = append(writes, facts.StateWrite{
		ToolID: producer, SymbolID: "server.py:STATE", LiteralKey: "second", SourceParam: "payload",
		Location: model.Location{Path: "server.py", StartLine: 8},
	})
	reads := []facts.StateReadToSink{
		{ToolID: consumer, SymbolID: "server.py:STATE", LiteralKey: "first", SinkRuleID: "cmd-exec", SinkCallee: "run", Location: model.Location{Path: "server.py", StartLine: 10}},
		{ToolID: consumer, SymbolID: "server.py:STATE", LiteralKey: "second", SinkRuleID: "cmd-exec", SinkCallee: "run", Location: model.Location{Path: "server.py", StartLine: 12}},
	}
	findings, _ := EvaluateToolChains(tools, writes, reads, nil, false)
	if len(findings) != 2 {
		t.Fatalf("duplicate writes starved distinct literal key: %+v", findings)
	}
}

func TestEvaluateToolChainsReadCompactionDistinctness(t *testing.T) {
	producer := "srv:producer"
	baseWrite := facts.StateWrite{
		ToolID: producer, SymbolID: "server.py:STATE", LiteralKey: "target", SourceParam: "payload",
		Location: model.Location{Path: "server.py", StartLine: 4},
	}
	baseRead := facts.StateReadToSink{
		ToolID: "srv:consumer", SymbolID: "server.py:STATE", LiteralKey: "target",
		SinkRuleID: "cmd-exec", SinkCallee: "run",
		Location: model.Location{Path: "server.py", StartLine: 9},
	}
	cases := []struct {
		name     string
		tools    []model.ToolFact
		second   facts.StateReadToSink
		wantHits int
	}{
		{
			name: "distinct tool",
			tools: []model.ToolFact{
				{ToolID: producer, ServerID: "srv"},
				{ToolID: "srv:consumer", ServerID: "srv"},
				{ToolID: "srv:consumer2", ServerID: "srv"},
			},
			second: func() facts.StateReadToSink {
				r := baseRead
				r.ToolID = "srv:consumer2"
				return r
			}(),
			wantHits: 2,
		},
		{
			name: "distinct sink rule",
			tools: []model.ToolFact{
				{ToolID: producer, ServerID: "srv"},
				{ToolID: "srv:consumer", ServerID: "srv"},
			},
			second: func() facts.StateReadToSink {
				r := baseRead
				r.SinkRuleID = "fs-read"
				return r
			}(),
			wantHits: 2,
		},
		{
			name: "distinct sink callee",
			tools: []model.ToolFact{
				{ToolID: producer, ServerID: "srv"},
				{ToolID: "srv:consumer", ServerID: "srv"},
			},
			second: func() facts.StateReadToSink {
				r := baseRead
				r.SinkCallee = "exec"
				return r
			}(),
			wantHits: 2,
		},
		{
			name: "distinct location path",
			tools: []model.ToolFact{
				{ToolID: producer, ServerID: "srv"},
				{ToolID: "srv:consumer", ServerID: "srv"},
			},
			second: func() facts.StateReadToSink {
				r := baseRead
				r.Location.Path = "other.py"
				return r
			}(),
			wantHits: 2,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			findings, _ := EvaluateToolChains(tc.tools, []facts.StateWrite{baseWrite}, []facts.StateReadToSink{baseRead, tc.second}, nil, false)
			if len(findings) != tc.wantHits {
				t.Fatalf("distinct reads compacted: %+v", findings)
			}
		})
	}
}

func TestEvaluateToolChainsTrifectaCapAndEdgeLimitSplit(t *testing.T) {
	producer := "srv:producer"
	consumer := "srv:consumer"
	tools := []model.ToolFact{
		{ToolID: producer, ServerID: "srv"},
		{ToolID: consumer, ServerID: "srv"},
		{ToolID: "srv:private", ServerID: "srv"},
		{ToolID: "srv:untrusted", ServerID: "srv"},
		{ToolID: "srv:egress", ServerID: "srv"},
	}
	caps := []facts.ToolCapabilitySummary{
		{ToolID: "srv:private", ReadsPrivateData: true},
		{ToolID: "srv:untrusted", IngestsUntrustedInput: true},
		{ToolID: "srv:egress", ExternalEgress: true},
	}
	write := facts.StateWrite{
		ToolID: producer, SymbolID: "server.py:STATE", LiteralKey: "target", SourceParam: "payload",
		Location: model.Location{Path: "server.py", StartLine: 4},
	}
	reads := make([]facts.StateReadToSink, 0, maxChainEdges+8)
	for i := range maxChainEdges + 8 {
		reads = append(reads, facts.StateReadToSink{
			ToolID: consumer, SymbolID: "server.py:STATE", LiteralKey: "target",
			SinkRuleID: "cmd-exec", SinkCallee: fmt.Sprintf("sink-%03d", i),
			Location: model.Location{Path: "server.py", StartLine: 10 + i},
		})
	}
	findings, candidates := EvaluateToolChains(tools, []facts.StateWrite{write}, reads, caps, false)
	if len(findings) != maxChainEdges-1 || len(candidates) != maxChainEdges {
		t.Fatalf("trifecta/edge cap split findings=%d candidates=%d, want %d/%d", len(findings), len(candidates), maxChainEdges-1, maxChainEdges)
	}
}

func TestEvaluateToolChainsSharedStateCapOnly(t *testing.T) {
	producer := "srv:producer"
	consumer := "srv:consumer"
	tools := []model.ToolFact{{ToolID: producer, ServerID: "srv"}, {ToolID: consumer, ServerID: "srv"}}
	writes := make([]facts.StateWrite, 0, 600)
	reads := make([]facts.StateReadToSink, 0, 600)
	for i := range 600 {
		key := fmt.Sprintf("key-%03d", i)
		writes = append(writes, facts.StateWrite{
			ToolID: producer, SymbolID: "server.py:STATE", LiteralKey: key, SourceParam: "payload",
			Location: model.Location{Path: "server.py", StartLine: 2 + i},
		})
		reads = append(reads, facts.StateReadToSink{
			ToolID: consumer, SymbolID: "server.py:STATE", LiteralKey: key,
			SinkRuleID: "cmd-exec", SinkCallee: "run",
			Location: model.Location{Path: "server.py", StartLine: 2 + i},
		})
	}
	findings, candidates := EvaluateToolChains(tools, writes, reads, nil, false)
	if len(findings) != maxChainEdges || len(candidates) != maxChainEdges {
		t.Fatalf("shared-state cap findings=%d candidates=%d, want %d", len(findings), len(candidates), maxChainEdges)
	}
}

func TestSortChainFindingsAndLocationComparison(t *testing.T) {
	f := model.Finding{ID: "CHAIN-A", Fingerprint: "fp", Severity: model.High}
	deduped := sortChainFindings([]model.Finding{f, f})
	if len(deduped) != 1 || deduped[0].ID != "CHAIN-A" {
		t.Fatalf("identical findings not compacted: %+v", deduped)
	}
	ordered := sortChainFindings([]model.Finding{
		{ID: "LOW", Fingerprint: "b", Severity: model.Low},
		{ID: "CRIT", Fingerprint: "c", Severity: model.Critical},
		{ID: "HIGH-A", Fingerprint: "a", Severity: model.High},
		{ID: "HIGH-B", Fingerprint: "b", Severity: model.High},
	})
	if !slices.Equal([]string{ordered[0].ID, ordered[1].ID, ordered[2].ID, ordered[3].ID}, []string{"CRIT", "HIGH-A", "HIGH-B", "LOW"}) {
		t.Fatalf("finding order = %+v", ordered)
	}

	locA := &model.Location{Path: "a.py", StartLine: 1}
	locB := &model.Location{Path: "b.py", StartLine: 1}
	for _, tc := range []struct {
		name string
		a, b *model.Location
		want int
	}{
		{"both nil", nil, nil, 0},
		{"a nil", nil, locA, -1},
		{"b nil", locA, nil, 1},
		{"ordered", locA, locB, -1},
		{"equal", locA, &model.Location{Path: "a.py", StartLine: 1}, 0},
	} {
		got := compareChainLocationPtr(tc.a, tc.b)
		if tc.want == 0 && got != 0 || tc.want < 0 && got >= 0 || tc.want > 0 && got <= 0 {
			t.Errorf("%s: compareChainLocationPtr = %d, want sign %d", tc.name, got, tc.want)
		}
	}
}
