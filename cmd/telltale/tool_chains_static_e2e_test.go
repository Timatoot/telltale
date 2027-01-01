//go:build staticacceptance

package main

import (
	"bytes"
	"maps"
	"slices"
	"testing"

	"github.com/Timatoot/telltale/internal/model"
)

func toolChainFindingCounts(report model.ScanReport) map[string]int {
	counts := make(map[string]int)
	for _, finding := range report.Findings {
		counts[finding.ID]++
	}
	return counts
}

func testToolChainsStaticE2E(t *testing.T, audit func(*testing.T, string, int, ...string) (model.ScanReport, []byte)) {
	t.Helper()
	t.Run("shared state", func(t *testing.T) {
		vuln, first := audit(t, copyStaticFixture(t, "tool_chains/shared_state_vuln"), 1, "--strict")
		_, second := audit(t, copyStaticFixture(t, "tool_chains/shared_state_vuln"), 1, "--strict")
		if !bytes.Equal(first, second) {
			t.Fatal("tool_chains/shared_state_vuln canonical JSON changed across checkout paths")
		}
		if !vuln.Summary.CoverageComplete || vuln.Coverage.FilesScanned != 2 ||
			vuln.Coverage.ToolsDiscovered != 6 ||
			!slices.Equal(vuln.Target.Languages, []string{model.LangPython, model.LangTypeScript}) {
			t.Fatalf("unexpected shared_state_vuln coverage: langs=%v coverage=%+v",
				vuln.Target.Languages, vuln.Coverage)
		}
		if counts := toolChainFindingCounts(vuln); !maps.Equal(counts, map[string]int{"CHAIN-SHARED-STATE-SINK": 3}) {
			t.Fatalf("shared_state_vuln findings = %v: %+v", counts, vuln.Findings)
		}
		if len(vuln.ChainCandidates) != 3 {
			t.Fatalf("shared_state_vuln chain candidates = %+v", vuln.ChainCandidates)
		}
		for _, candidate := range vuln.ChainCandidates {
			if candidate.Kind != "shared_state_sink" || candidate.ConsumerTool == "" ||
				len(candidate.ProducerTools) != 1 || candidate.SinkRuleID == "" || candidate.TaintContext == "" {
				t.Fatalf("unexpected shared_state_vuln candidate: %+v", candidate)
			}
		}

		benign, bFirst := audit(t, copyStaticFixture(t, "tool_chains/shared_state_benign"), 0, "--strict")
		_, bSecond := audit(t, copyStaticFixture(t, "tool_chains/shared_state_benign"), 0, "--strict")
		if !bytes.Equal(bFirst, bSecond) {
			t.Fatal("tool_chains/shared_state_benign canonical JSON changed across checkout paths")
		}
		if !benign.Summary.CoverageComplete || benign.Coverage.ToolsDiscovered != 4 ||
			len(benign.Findings) != 0 || len(benign.ChainCandidates) != 0 ||
			benign.Summary.GatingCount != 0 {
			t.Fatalf("unexpected shared_state_benign report: summary=%+v candidates=%+v findings=%+v",
				benign.Summary, benign.ChainCandidates, benign.Findings)
		}
	})

	t.Run("write exec", func(t *testing.T) {
		vuln, first := audit(t, copyStaticFixture(t, "tool_chains/write_exec_vuln"), 1, "--strict")
		_, second := audit(t, copyStaticFixture(t, "tool_chains/write_exec_vuln"), 1, "--strict")
		if !bytes.Equal(first, second) {
			t.Fatal("tool_chains/write_exec_vuln canonical JSON changed across checkout paths")
		}
		if !vuln.Summary.CoverageComplete || vuln.Coverage.FilesScanned != 2 ||
			vuln.Coverage.ToolsDiscovered != 8 ||
			!slices.Equal(vuln.Target.Languages, []string{model.LangPython, model.LangTypeScript}) {
			t.Fatalf("unexpected write_exec_vuln coverage: langs=%v coverage=%+v",
				vuln.Target.Languages, vuln.Coverage)
		}
		wantCounts := map[string]int{
			"CHAIN-WRITE-EXEC":        6,
			"CMD-CODE-EVAL":           2,
			"FS-PATH-TRAVERSAL-WRITE": 2,
		}
		if counts := toolChainFindingCounts(vuln); !maps.Equal(counts, wantCounts) {
			t.Fatalf("write_exec_vuln findings = %v, want %v: %+v", counts, wantCounts, vuln.Findings)
		}
		if len(vuln.ChainCandidates) != 6 || vuln.Summary.GatingCount != 10 {
			t.Fatalf("unexpected write_exec_vuln candidates/gating: candidates=%+v summary=%+v",
				vuln.ChainCandidates, vuln.Summary)
		}
		for _, candidate := range vuln.ChainCandidates {
			if candidate.Kind != "write_exec" || candidate.ConsumerTool == "" ||
				len(candidate.ProducerTools) != 1 || candidate.SinkRuleID == "" || candidate.TaintContext == "" {
				t.Fatalf("unexpected write_exec_vuln candidate: %+v", candidate)
			}
		}
	})

	t.Run("lethal trifecta", func(t *testing.T) {
		report, first := audit(t, copyStaticFixture(t, "tool_chains/lethal_trifecta"), 1, "--strict")
		_, second := audit(t, copyStaticFixture(t, "tool_chains/lethal_trifecta"), 1, "--strict")
		if !bytes.Equal(first, second) {
			t.Fatal("tool_chains/lethal_trifecta canonical JSON changed across checkout paths")
		}
		if !report.Summary.CoverageComplete || report.Coverage.ToolsDiscovered != 3 ||
			len(report.Findings) != 1 || report.Findings[0].ID != "SECRET-RETURN-LEAK" ||
			report.Findings[0].SurfaceID != "py:server.py:read_private_config" ||
			len(report.ChainCandidates) != 1 || report.Summary.GatingCount != 1 {
			t.Fatalf("unexpected lethal_trifecta report: summary=%+v candidates=%+v findings=%+v",
				report.Summary, report.ChainCandidates, report.Findings)
		}
		candidate := report.ChainCandidates[0]
		if candidate.Kind != "lethal_trifecta" ||
			!slices.Equal(candidate.ProducerTools, []string{
				"py:server.py:fetch_untrusted_feed",
				"py:server.py:publish_summary",
				"py:server.py:read_private_config",
			}) ||
			!slices.Equal(candidate.TrifectaBits, []string{"external_egress", "private_data", "untrusted_input"}) {
			t.Fatalf("unexpected lethal_trifecta candidate: %+v", candidate)
		}
	})
}
