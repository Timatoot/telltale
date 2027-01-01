package audit

import (
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/Timatoot/telltale/internal/config"
	"github.com/Timatoot/telltale/internal/model"
)

func scanToolChainFixture(t *testing.T, name string) Result {
	t.Helper()
	p, err := Preflight(t.Context(), &stubAnalyzer{})
	if err != nil {
		t.Fatal(err)
	}
	result, err := p.Scan(t.Context(), config.Config{
		RepoPath: filepath.Join("..", "..", "testdata", "fixtures", "tool_chains", name),
		FailOn:   "high",
		Strict:   true,
	}, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := result.Snapshot.Close(); err != nil {
			t.Error(err)
		}
	})
	return result
}

func TestToolChainSharedStateFixtures(t *testing.T) {
	vuln := scanToolChainFixture(t, "shared_state_vuln")
	report := vuln.Report
	if !report.Summary.CoverageComplete || len(report.Inventory) != 6 || len(report.Findings) != 3 ||
		len(report.ChainCandidates) != 3 {
		t.Fatalf("shared_state_vuln coverage=%+v inventory=%d findings=%+v candidates=%+v",
			report.Coverage, len(report.Inventory), report.Findings, report.ChainCandidates)
	}
	wantPairs := map[string]struct {
		producer   string
		consumer   string
		symbol     string
		key        string
		param      string
		sinkRule   string
		sinkCallee string
	}{
		"py:server.py:store_target->py:server.py:run_target": {
			producer: "py:server.py:store_target", consumer: "py:server.py:run_target",
			symbol: "server.py:STATE", key: "target", param: "target",
			sinkRule: "CMD-INJECTION", sinkCallee: "subprocess.run",
		},
		"py:server.py:store_command->py:server.py:run_command": {
			producer: "py:server.py:store_command", consumer: "py:server.py:run_command",
			symbol: "class:server.py:Handler.cmd", key: "", param: "payload",
			sinkRule: "CMD-INJECTION", sinkCallee: "subprocess.run",
		},
		"ts:server.ts:store_command->ts:server.ts:run_command": {
			producer: "ts:server.ts:store_command", consumer: "ts:server.ts:run_command",
			symbol: "class:server.ts:Handler.cmd", key: "", param: "payload",
			sinkRule: "FS-PATH-TRAVERSAL", sinkCallee: "readFileSync",
		},
	}
	seenPairs := make(map[string]bool)
	for _, finding := range report.Findings {
		if finding.ID != "CHAIN-SHARED-STATE-SINK" || finding.Severity != model.High ||
			finding.Family != model.FamilyToolChain || finding.Origin != model.OriginStatic ||
			finding.StaticStatus != model.Suspected || finding.DynamicStatus != model.NotRun ||
			!finding.Gating || finding.Location == nil || len(finding.Fingerprint) != 64 ||
			finding.ToolID == "" || finding.SurfaceID != finding.ToolID || len(finding.Evidence) == 0 ||
			finding.Evidence[0].Kind != model.EvidenceInferred || finding.Evidence[0].Source != model.SourceTreeSitter ||
			finding.Evidence[0].Detail != "shared_state_sink" ||
			!slices.Equal(finding.Mappings.CWE, []string{"CWE-20", "CWE-284"}) ||
			!slices.Equal(finding.Mappings.OWASP, []string{"MCP02", "MCP06"}) ||
			finding.NormativeLevel != model.NormativeSHOULD {
			t.Fatalf("unexpected shared-state finding: %+v", finding)
		}
		for key, want := range wantPairs {
			if finding.SurfaceID == want.consumer && strings.Contains(finding.Evidence[0].RedactedExcerpt, "producer="+want.producer) {
				seenPairs[key] = true
			}
		}
	}
	if len(seenPairs) != len(wantPairs) {
		t.Fatalf("shared-state finding pairs = %v, want %v; findings=%+v", seenPairs, wantPairs, report.Findings)
	}
	seenCandidates := make(map[string]bool)
	for _, candidate := range report.ChainCandidates {
		if candidate.Kind != "shared_state_sink" || candidate.ConsumerTool == "" || len(candidate.ProducerTools) != 1 ||
			candidate.TaintContext == "" {
			t.Fatalf("unexpected shared-state candidate: %+v", candidate)
		}
		key := candidate.ProducerTools[0] + "->" + candidate.ConsumerTool
		want, ok := wantPairs[key]
		if !ok {
			t.Fatalf("unexpected candidate pair %q in %+v", key, report.ChainCandidates)
		}
		if candidate.SharedSymbol != want.symbol || candidate.LiteralKey != want.key ||
			candidate.SourceParam != want.param || candidate.SinkRuleID != want.sinkRule ||
			!strings.Contains(candidate.SinkCallee, want.sinkCallee) {
			t.Fatalf("candidate %s = %+v, want %+v", key, candidate, want)
		}
		seenCandidates[key] = true
	}
	if len(seenCandidates) != len(wantPairs) {
		t.Fatalf("shared-state candidates = %v, want %v", seenCandidates, wantPairs)
	}
	if report.Summary.GatingCount != 3 || report.Summary.PolicyPassed || report.Summary.AnalysisExitCode != 1 {
		t.Fatalf("shared_state_vuln summary = %+v", report.Summary)
	}

	again := scanToolChainFixture(t, "shared_state_vuln").Report
	if !reflect.DeepEqual(report.Findings, again.Findings) || !reflect.DeepEqual(report.ChainCandidates, again.ChainCandidates) {
		t.Fatalf("shared_state_vuln output changed across scans")
	}

	benign := scanToolChainFixture(t, "shared_state_benign").Report
	if !benign.Summary.CoverageComplete || len(benign.Inventory) != 4 || len(benign.Findings) != 0 ||
		benign.ChainCandidates != nil || benign.Summary.GatingCount != 0 || !benign.Summary.PolicyPassed ||
		benign.Summary.AnalysisExitCode != 0 {
		t.Fatalf("shared_state_benign report=%+v", benign)
	}
}

func TestToolChainWriteExecFixture(t *testing.T) {
	report := scanToolChainFixture(t, "write_exec_vuln").Report
	if !report.Summary.CoverageComplete || len(report.Inventory) != 8 || len(report.Findings) != 6 ||
		len(report.ChainCandidates) != 6 {
		t.Fatalf("write_exec_vuln coverage=%+v inventory=%d findings=%+v candidates=%+v",
			report.Coverage, len(report.Inventory), report.Findings, report.ChainCandidates)
	}
	writers := []string{"py:server.py:save_artifact", "ts:server.ts:save_artifact"}
	wantExecutors := map[string]string{
		"py:server.py:run_script":  "script",
		"py:server.py:run_git":     "git",
		"py:server.py:load_plugin": "dynamic_import",
		"ts:server.ts:run_script":  "script",
		"ts:server.ts:run_git":     "git",
		"ts:server.ts:load_plugin": "dynamic_import",
	}
	wantPairs := map[string]bool{
		"py:server.py:save_artifact->py:server.py:run_script":  true,
		"py:server.py:save_artifact->py:server.py:run_git":     true,
		"py:server.py:save_artifact->py:server.py:load_plugin": true,
		"ts:server.ts:save_artifact->ts:server.ts:run_script":  true,
		"ts:server.ts:save_artifact->ts:server.ts:run_git":     true,
		"ts:server.ts:save_artifact->ts:server.ts:load_plugin": true,
	}
	seenFindings := make(map[string]bool)
	for _, finding := range report.Findings {
		if finding.ID != "CHAIN-WRITE-EXEC" || finding.Severity != model.High ||
			finding.Family != model.FamilyToolChain || finding.Origin != model.OriginStatic ||
			finding.StaticStatus != model.Suspected || finding.DynamicStatus != model.NotRun ||
			!finding.Gating || finding.Location == nil || len(finding.Fingerprint) != 64 ||
			finding.ToolID == "" || finding.SurfaceID != finding.ToolID || len(finding.Evidence) == 0 ||
			finding.Evidence[0].Kind != model.EvidenceInferred || finding.Evidence[0].Source != model.SourceTreeSitter ||
			finding.Evidence[0].Detail != "write_exec" ||
			!slices.Equal(finding.Mappings.CWE, []string{"CWE-94", "CWE-434"}) ||
			!slices.Equal(finding.Mappings.OWASP, []string{"MCP02", "MCP05"}) ||
			finding.NormativeLevel != model.NormativeMUST {
			t.Fatalf("unexpected write-exec finding: %+v", finding)
		}
		kind, ok := wantExecutors[finding.SurfaceID]
		excerpt := finding.Evidence[0].RedactedExcerpt
		if !ok || !strings.Contains(excerpt, "workspace_exec_kind="+kind) {
			t.Fatalf("unexpected write-exec surface or evidence: %+v", finding)
		}
		matched := false
		for _, writer := range writers {
			if strings.Contains(excerpt, "writer="+writer+" ") {
				key := writer + "->" + finding.SurfaceID
				if !wantPairs[key] {
					t.Fatalf("unexpected write-exec pair %q: %+v", key, finding)
				}
				seenFindings[key] = true
				matched = true
			}
		}
		if !matched {
			t.Fatalf("write-exec finding missing writer: %+v", finding)
		}
	}
	if len(seenFindings) != len(wantPairs) {
		t.Fatalf("write-exec finding pairs = %v, want %v", seenFindings, wantPairs)
	}
	seenCandidates := make(map[string]bool)
	for _, candidate := range report.ChainCandidates {
		if candidate.Kind != "write_exec" || candidate.ConsumerTool == "" || len(candidate.ProducerTools) != 1 {
			t.Fatalf("unexpected write-exec candidate: %+v", candidate)
		}
		key := candidate.ProducerTools[0] + "->" + candidate.ConsumerTool
		kind, ok := wantExecutors[candidate.ConsumerTool]
		wantRule := map[string]string{"script": "CMD-INJECTION", "git": "CMD-INJECTION", "dynamic_import": "CMD-CODE-EVAL"}[kind]
		if !wantPairs[key] || !ok || candidate.SinkRuleID != wantRule ||
			!strings.Contains(candidate.TaintContext, "workspace_exec_kind="+kind) {
			t.Fatalf("unexpected write-exec candidate: %+v", candidate)
		}
		seenCandidates[key] = true
	}
	if len(seenCandidates) != len(wantPairs) {
		t.Fatalf("write-exec candidate pairs = %v, want %v", seenCandidates, wantPairs)
	}
	if report.Summary.GatingCount != 6 || report.Summary.PolicyPassed || report.Summary.AnalysisExitCode != 1 {
		t.Fatalf("write_exec_vuln summary = %+v", report.Summary)
	}
}

func TestToolChainLethalTrifectaFixtureNonGating(t *testing.T) {
	report := scanToolChainFixture(t, "lethal_trifecta").Report
	if !report.Summary.CoverageComplete || len(report.Inventory) != 3 || len(report.Findings) != 0 ||
		len(report.ChainCandidates) != 1 {
		t.Fatalf("lethal_trifecta coverage=%+v inventory=%d findings=%+v candidates=%+v",
			report.Coverage, len(report.Inventory), report.Findings, report.ChainCandidates)
	}
	candidate := report.ChainCandidates[0]
	wantProducers := []string{
		"py:server.py:fetch_untrusted_feed",
		"py:server.py:publish_summary",
		"py:server.py:read_private_config",
	}
	if candidate.Kind != "lethal_trifecta" || candidate.ConsumerTool != "" ||
		!slices.Equal(candidate.ProducerTools, wantProducers) ||
		!slices.Equal(candidate.TrifectaBits, []string{"external_egress", "private_data", "untrusted_input"}) {
		t.Fatalf("trifecta candidate = %+v", candidate)
	}
	if report.Summary.GatingCount != 0 || !report.Summary.PolicyPassed || report.Summary.AnalysisExitCode != 0 {
		t.Fatalf("trifecta affected policy summary: %+v", report.Summary)
	}
}
