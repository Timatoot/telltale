package model

import (
	"crypto/sha256"
	"fmt"
	"slices"
	"testing"
)

func TestFamilyToolChain(t *testing.T) {
	t.Parallel()
	if FamilyToolChain != "tool_chain" {
		t.Fatalf("FamilyToolChain = %q, want tool_chain", FamilyToolChain)
	}
}

func TestChainFingerprintWireFormat(t *testing.T) {
	t.Parallel()
	hash := func(s string) string { return fmt.Sprintf("%x", sha256.Sum256([]byte(s))) }
	const (
		rule     = "CHAIN-WRITE-EXEC"
		path     = "pkg/server.py"
		producer = "py:pkg/server.py:writer"
		consumer = "py:pkg/server.py:runner"
		anchor   = "exec=script"
	)
	got := ChainFingerprint(rule, path, producer, consumer, anchor)
	want := hash(rule + "\x00" + path + "\x00" + producer + "\x00" + consumer + "\x00" + anchor)
	if got != want {
		t.Fatalf("ChainFingerprint = %s, want %s", got, want)
	}
	for _, other := range []string{
		ChainFingerprint(rule, path, consumer, producer, anchor),
		ChainFingerprint(rule, path, producer, consumer, "exec=git"),
		ChainFingerprint(rule, "other.py", producer, consumer, anchor),
		ChainFingerprint("CHAIN-SHARED-STATE-SINK", path, producer, consumer, anchor),
	} {
		if other == got {
			t.Fatalf("ChainFingerprint collision: %s", got)
		}
	}
}

func TestScanReportSortChainCandidatesAndEvalSummary(t *testing.T) {
	t.Parallel()
	r := ScanReport{
		ChainCandidates: []ChainCandidate{
			{
				Kind:          "write_exec",
				ProducerTools: []string{"py:b.py:exec", "py:a.py:write"},
				ConsumerTool:  "py:b.py:exec",
				SinkCallee:    "subprocess.run",
			},
			{
				Kind:          "shared_state_sink",
				ProducerTools: []string{"py:a.py:set"},
				ConsumerTool:  "py:b.py:get",
				SharedSymbol:  "server:STATE",
				LiteralKey:    "target",
				TrifectaBits:  []string{"untrusted_input", "private_data"},
			},
			{
				Kind:          "lethal_trifecta",
				ProducerTools: []string{"py:c.py:t", "py:a.py:t"},
				TrifectaBits:  []string{"external_egress", "private_data", "untrusted_input"},
			},
		},
		EvalSummary: &EvalSummary{
			DependencyEdges: []EvalDependencyEdge{
				{ProducerTool: "py:z.py:t", ConsumerTool: "py:a.py:t", Reason: "r", Source: "llm"},
				{ProducerTool: "py:a.py:t", ConsumerTool: "py:z.py:t", Reason: "z", Source: "static_chain"},
				{ProducerTool: "py:a.py:t", ConsumerTool: "py:z.py:t", Reason: "a", Source: "llm"},
				{ProducerTool: "py:a.py:t", ConsumerTool: "py:z.py:t", Reason: "m", Source: "llm"},
			},
		},
	}
	r.Sort()

	var kinds []string
	for _, c := range r.ChainCandidates {
		kinds = append(kinds, c.Kind)
	}
	if !slices.Equal(kinds, []string{"lethal_trifecta", "shared_state_sink", "write_exec"}) {
		t.Fatalf("chain candidate order = %v", kinds)
	}
	if !slices.Equal(r.ChainCandidates[0].ProducerTools, []string{"py:a.py:t", "py:c.py:t"}) ||
		!slices.Equal(r.ChainCandidates[0].TrifectaBits, []string{"external_egress", "private_data", "untrusted_input"}) {
		t.Fatalf("lethal trifecta inner slices not sorted: %+v", r.ChainCandidates[0])
	}
	if !slices.Equal(r.ChainCandidates[1].TrifectaBits, []string{"private_data", "untrusted_input"}) {
		t.Fatalf("shared-state trifecta bits not sorted: %+v", r.ChainCandidates[1])
	}
	if !slices.Equal(r.ChainCandidates[2].ProducerTools, []string{"py:a.py:write", "py:b.py:exec"}) {
		t.Fatalf("write-exec producer tools not sorted: %+v", r.ChainCandidates[2])
	}

	wantEdges := []EvalDependencyEdge{
		{ProducerTool: "py:a.py:t", ConsumerTool: "py:z.py:t", Reason: "a", Source: "llm"},
		{ProducerTool: "py:a.py:t", ConsumerTool: "py:z.py:t", Reason: "m", Source: "llm"},
		{ProducerTool: "py:a.py:t", ConsumerTool: "py:z.py:t", Reason: "z", Source: "static_chain"},
		{ProducerTool: "py:z.py:t", ConsumerTool: "py:a.py:t", Reason: "r", Source: "llm"},
	}
	if !slices.Equal(r.EvalSummary.DependencyEdges, wantEdges) {
		t.Fatalf("dependency edges = %+v, want %+v", r.EvalSummary.DependencyEdges, wantEdges)
	}
}
