package escalate

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Timatoot/telltale/internal/audit"
	"github.com/Timatoot/telltale/internal/config"
	"github.com/Timatoot/telltale/internal/eval/llm"
	"github.com/Timatoot/telltale/internal/ingest"
	"github.com/Timatoot/telltale/internal/model"
	"github.com/Timatoot/telltale/internal/opengrep"
	"github.com/Timatoot/telltale/internal/sandbox"
)

type emptyStaticAnalyzer struct{}

func (emptyStaticAnalyzer) Preflight(context.Context) (string, error) { return "test", nil }

func (emptyStaticAnalyzer) Analyze(context.Context, *ingest.Snapshot) (opengrep.Result, error) {
	return opengrep.Result{}, nil
}

func TestRealStaticWriteExecReportSelectsOracles(t *testing.T) {
	pipeline, err := audit.Preflight(t.Context(), emptyStaticAnalyzer{})
	if err != nil {
		t.Fatal(err)
	}
	result, err := pipeline.Scan(t.Context(), config.Config{
		RepoPath: filepath.Join("..", "..", "..", "testdata", "fixtures", "tool_chains", "write_exec_vuln"),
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
	scan := &result.Report
	if len(scan.ChainCandidates) != 6 || len(scan.Findings) != 6 {
		t.Fatalf("write_exec static report findings=%+v candidates=%+v", scan.Findings, scan.ChainCandidates)
	}
	wantOracle := map[string]string{
		"py:server.py:run_script":  "CMD-INJECTION",
		"py:server.py:run_git":     "CMD-INJECTION",
		"py:server.py:load_plugin": "CMD-CODE-EVAL",
		"ts:server.ts:run_script":  "CMD-INJECTION",
		"ts:server.ts:run_git":     "CMD-INJECTION",
		"ts:server.ts:load_plugin": "CMD-CODE-EVAL",
	}
	selected := SelectCandidates(scan, 10)
	if len(selected) != len(wantOracle) {
		t.Fatalf("write_exec selected candidates = %+v, want %d", selected, len(wantOracle))
	}
	for _, candidate := range selected {
		want, ok := wantOracle[candidate.Finding.SurfaceID]
		if !ok || candidate.Finding.ID != "CHAIN-WRITE-EXEC" || candidate.OracleRuleID != want {
			t.Fatalf("write_exec selected candidate = %+v, want oracle=%q", candidate, want)
		}
	}
}

func TestRealStaticReportChainCandidatesSelectAndEscalate(t *testing.T) {
	pipeline, err := audit.Preflight(t.Context(), emptyStaticAnalyzer{})
	if err != nil {
		t.Fatal(err)
	}
	result, err := pipeline.Scan(t.Context(), config.Config{
		RepoPath: filepath.Join("..", "..", "..", "testdata", "fixtures", "tool_chains", "shared_state_vuln"),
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
	scan := &result.Report
	if len(scan.Findings) != 3 || len(scan.ChainCandidates) != 3 {
		t.Fatalf("real static report findings=%+v candidates=%+v", scan.Findings, scan.ChainCandidates)
	}
	for _, candidate := range scan.ChainCandidates {
		if candidate.Kind != "shared_state_sink" || candidate.SinkRuleID == "" ||
			strings.HasPrefix(candidate.SinkRuleID, "cmd-") || strings.HasPrefix(candidate.SinkRuleID, "fs-") {
			t.Fatalf("candidate sink rule was not normalized to a Schema 1.3 finding ID: %+v", candidate)
		}
	}
	byConsumer := make(map[string]model.Finding)
	for _, finding := range scan.Findings {
		byConsumer[finding.SurfaceID] = finding
	}
	wantOracle := map[string]struct {
		rule  string
		param string
	}{
		"py:server.py:run_target":  {rule: "CMD-INJECTION", param: "target"},
		"py:server.py:run_command": {rule: "CMD-INJECTION", param: "payload"},
		"ts:server.ts:run_command": {rule: "FS-PATH-TRAVERSAL", param: "payload"},
	}
	selected := SelectCandidates(scan, 10)
	if len(selected) != len(wantOracle) {
		t.Fatalf("selected candidates = %+v, want %d", selected, len(wantOracle))
	}
	for _, candidate := range selected {
		want, ok := wantOracle[candidate.Finding.SurfaceID]
		if !ok || candidate.OracleRuleID != want.rule || candidate.TaintedParameter != want.param ||
			candidate.ToolName == "" {
			t.Fatalf("selected real chain candidate = %+v, want oracle=%s param=%s", candidate, want.rule, want.param)
		}
	}

	const marker = ".telltale-real-chain"
	fileID := strings.Repeat("c3", 16)
	before := sandbox.WorkspaceSnapshot{"seed": {Mode: 0o755}}
	after := sandbox.WorkspaceSnapshot{"seed": {Mode: 0o755}, marker: {Mode: 0o600}}
	runner := &scriptedRunner{prepare: func(ctx context.Context, candidate Candidate) (SandboxAttempt, error) {
		return &fakeAttempt{
			targets:  TargetInfo{RestrictedFileID: fileID, CMDMarker: marker},
			canaries: CanaryTokens{FS: strings.Repeat("a", 64), Env: strings.Repeat("b", 64)},
			runFn: func(ctx context.Context, steps []Step) (OracleResult, error) {
				calls := 0
				session := &scriptedSession{ctx: ctx}
				snapshot := func(context.Context) (sandbox.WorkspaceSnapshot, error) {
					calls++
					if calls <= 2 {
						return before, nil
					}
					return after, nil
				}
				return executeSequence(ctx, oracleContext{
					candidate:         candidate,
					targets:           TargetInfo{RestrictedFileID: fileID, CMDMarker: marker},
					fsToken:           strings.Repeat("a", 64),
					envToken:          strings.Repeat("b", 64),
					session:           session,
					snapshotWorkspace: snapshot,
				}, steps)
			},
		}, nil
	}}
	provider := &scriptedProvider{fn: func(_ context.Context, req llm.CompletionRequest) (llm.CompletionResponse, error) {
		if strings.Contains(req.System, "producer-to-consumer") {
			return llm.CompletionResponse{Content: `{"edges":[]}`}, nil
		}
		return llm.CompletionResponse{Content: `{"steps":[{"tool_name":"run_target","arguments":{"target":"touch"}}]}`}, nil
	}}
	summary, err := RunEscalation(t.Context(), provider, llm.NewTokenBudget(100000), runner, scan, nil, nil, EscalationConfig{MaxTurns: 1, MaxCandidates: 10})
	if err != nil {
		t.Fatalf("RunEscalation: %v", err)
	}
	if summary.ConfirmedCount != 2 || len(summary.Confirmed) != 2 || len(summary.Unconfirmed) != 1 ||
		summary.Unconfirmed[0].Finding.SurfaceID != "ts:server.ts:run_command" {
		t.Fatalf("real static chain escalation summary = %+v", summary)
	}
	var confirmed Candidate
	for _, candidate := range summary.Confirmed {
		if candidate.Finding.Family != model.FamilyToolChain || candidate.OracleRuleID == "" ||
			candidate.TaintedParameter == "" {
			t.Fatalf("confirmed candidate = %+v", candidate)
		}
		if candidate.Finding.SurfaceID == "py:server.py:run_target" {
			confirmed = candidate
		}
	}
	if confirmed.Finding.SurfaceID != "py:server.py:run_target" ||
		confirmed.OracleRuleID != "CMD-INJECTION" || confirmed.TaintedParameter != "target" {
		t.Fatalf("run_target candidate was not confirmed via CMD-INJECTION: %+v", summary.Confirmed)
	}
	finding := scan.Findings[confirmed.FindingIndex]
	if finding.DynamicStatus != model.Confirmed || finding.Fingerprint != confirmed.Finding.Fingerprint {
		t.Fatalf("confirmed finding = %+v", finding)
	}
	hasStage2 := false
	for _, item := range finding.Evidence {
		if item.Source == model.SourceEvalStage2 {
			hasStage2 = true
		}
	}
	if !hasStage2 {
		t.Fatalf("confirmed finding missing Stage 2 evidence: %+v", finding.Evidence)
	}
}
