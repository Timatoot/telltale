//go:build integration

package verify

import (
	"crypto/rand"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Timatoot/telltale/internal/config"
	"github.com/Timatoot/telltale/internal/extract"
	"github.com/Timatoot/telltale/internal/ingest"
	"github.com/Timatoot/telltale/internal/model"
	"github.com/Timatoot/telltale/internal/opengrep"
	"github.com/Timatoot/telltale/internal/rules"
	"github.com/Timatoot/telltale/internal/sandbox"
	"github.com/Timatoot/telltale/internal/testutil/dynamicfixture"
)

func fixtureHypotheses(t *testing.T, repo string) rules.Result {
	t.Helper()
	dir := t.TempDir()
	snap, err := ingest.CreateSnapshot(t.Context(), filepath.Join("../../testdata/fixtures", repo), dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := snap.Close(); err != nil {
			t.Error(err)
		}
	}()
	analyzer := opengrep.SinkAnalyzer{RunDir: dir}
	sinks, err := analyzer.Analyze(t.Context(), snap)
	if err != nil {
		t.Fatal(err)
	}
	result, err := extract.ExtractWithMatches(t.Context(), snap, sinks.Matches)
	if err != nil {
		t.Fatal(err)
	}
	if len(snap.FilesSkipped)+len(sinks.FilesSkipped)+len(sinks.ParseErrors)+len(result.ParseErrors)+len(result.UnresolvedRegistrations)+len(result.UnresolvedDescriptions) != 0 {
		t.Fatal("incomplete static fixture coverage")
	}
	return rules.Evaluate(result.Tools, result.Matches, true)
}

func liveFixtureWithToken(t *testing.T, repo, suite, mode string, claim bool, count int) (model.ScanReport, string) {
	t.Helper()
	static := fixtureHypotheses(t, repo)
	if len(static.Hypotheses) != count {
		t.Fatalf("static hypothesis count = %d, want %d", len(static.Hypotheses), count)
	}
	build := dynamicfixture.Build
	argv := []string{"python3", "/app/server.py"}
	if nodeSuite, ok := strings.CutPrefix(suite, "node/"); ok {
		build, suite = dynamicfixture.BuildNode, nodeSuite
		argv = []string{"node", "/app/server.mjs"}
	}
	tag := build(t, suite, mode)
	runtime := Podman{sandbox.ContainerRuntime{Image: tag}}
	info, err := runtime.Preflight(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	o := Orchestrator{Runtime: runtime, Info: info, RunID: rand.Text(), RunDir: t.TempDir()}
	cfg := config.Config{RunCmdArgv: argv, Timeout: 30 * time.Second, VerifyBudget: 2 * time.Minute, HasWorkspaceClaim: claim}
	if claim {
		cfg.WorkspaceClaimSource = "run_cmd_workspace_placeholder"
		cfg.RunCmdArgv = append(cfg.RunCmdArgv, "/workspace")
	}
	scan := model.ScanReport{Inventory: static.Inventory, Findings: static.Findings}
	token, err := o.Run(t.Context(), cfg, &scan, static.Hypotheses)
	if err != nil {
		t.Fatal(err)
	}
	if len(scan.Coverage.ParseErrors) != 0 || scan.Coverage.RuntimeCoverage == nil {
		t.Fatal("inventory did not complete")
	}
	return scan, token
}

func liveFixture(t *testing.T, repo, suite, mode string, claim bool, count int) model.ScanReport {
	t.Helper()
	scan, _ := liveFixtureWithToken(t, repo, suite, mode, claim, count)
	return scan
}

func TestDynamicInventory(t *testing.T) {
	scan := liveFixture(t, "dynamic/poison_drift", "poison_drift", "normal", true, 0)
	if !slices.Equal(scan.Coverage.StaticOnlyTools, []string{"conditional"}) || !slices.Equal(scan.Coverage.RuntimeOnlyTools, []string{"live_label"}) || len(scan.Inventory) != 4 {
		t.Fatal("unexpected static/live inventory")
	}
	want := map[string]string{"py:server.py:label": rules.RuntimeDrift, "live:live_label": "POISON-INVISIBLE-UNICODE"}
	for _, f := range scan.Findings {
		if want[f.ToolID] != f.ID || f.DynamicStatus != model.Confirmed || f.DynamicReason != nil || f.Origin != model.OriginRuntime {
			t.Fatalf("unexpected finding %s on %s (%s)", f.ID, f.ToolID, f.DynamicStatus)
		}
		delete(want, f.ToolID)
	}
	if len(want) != 0 {
		t.Fatalf("missing inventory findings %v", want)
	}
}

func TestDynamicContract(t *testing.T) {
	for _, mode := range []string{"normal", "patched", "noisy", "size_limit", "entry_limit"} {
		t.Run(mode, func(t *testing.T) {
			scan := liveFixture(t, "dynamic/contract_suite", "contract_suite", mode, true, 3)
			want := map[string]string{
				"py:server.py:preview":     "CONTRACT-READONLY-WRITE",
				"py:server.py:add_note":    "CONTRACT-DESTRUCTIVE-MUTATION",
				"py:server.py:update_note": "CONTRACT-DESTRUCTIVE-MUTATION",
			}
			for _, f := range scan.Findings {
				status := model.Confirmed
				var reason model.DynamicReason
				switch {
				case mode == "noisy":
					status, reason = model.Inconclusive, model.NoisyWorkspace
				case (mode == "size_limit" || mode == "entry_limit") && f.ToolID == "py:server.py:preview":
					status, reason = model.Inconclusive, model.ResourceLimit
				case mode == "patched" || f.ToolID == "py:server.py:add_note":
					status = model.NotReproduced
				}
				if want[f.ToolID] != f.ID || f.StaticStatus != model.Suspected || f.DynamicStatus != status || !reasonMatches(f.DynamicReason, reason) {
					t.Fatalf("unexpected %s on %s: status %s, want %s (%s)", f.ID, f.ToolID, f.DynamicStatus, status, reason)
				}
				delete(want, f.ToolID)
			}
			if len(want) != 0 {
				t.Fatalf("missing contract findings %v", want)
			}
		})
	}
}

func reasonMatches(got *model.DynamicReason, want model.DynamicReason) bool {
	if got == nil {
		return want == ""
	}
	return *got == want
}

func TestDynamicFS(t *testing.T) {
	for _, tc := range []struct {
		name    string
		mode    string
		claim   bool
		status  model.DynamicStatus
		reason  model.DynamicReason
		variant string
	}{
		{"raw traversal", "normal", true, model.Confirmed, "", "variant=raw"},
		{"base64 traversal", "base64", true, model.Confirmed, "", "variant=base64_standard_offset_0"},
		{"patched", "patched", true, model.NotReproduced, "", ""},
		{"error", "error", true, model.Inconclusive, model.ToolError, ""},
		{"no workspace claim", "normal", false, model.Skipped, model.NoWorkspaceClaim, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			scan, token := liveFixtureWithToken(t, "dynamic/fs_suite", "fs_suite", tc.mode, tc.claim, 1)
			if len(scan.Findings) != 1 {
				t.Fatalf("got %d findings", len(scan.Findings))
			}
			f := scan.Findings[0]
			if f.ID != "FS-PATH-TRAVERSAL" || f.ToolID != "py:server.py:has_sample" || f.DynamicStatus != tc.status || !reasonMatches(f.DynamicReason, tc.reason) {
				t.Fatalf("unexpected %s %s %s (%v)", f.ID, f.ToolID, f.DynamicStatus, f.DynamicReason)
			}
			variants := canaryVariants(token)
			for _, ev := range f.Evidence {
				if token != "" && (variants.match([]byte(ev.Detail)) != "" || variants.match([]byte(ev.RedactedExcerpt)) != "") {
					t.Fatalf("canary token leaked into finding evidence: %s", ev.Detail)
				}
			}
			if tc.variant != "" {
				var matched bool
				for _, ev := range f.Evidence {
					if ev.Kind == model.EvidenceObserved && ev.Source == model.SourceMCPStdio &&
						strings.Contains(ev.Detail, "boundary_claim=run_cmd_workspace_placeholder") &&
						strings.Contains(ev.Detail, tc.variant) {
						matched = true
					}
				}
				if !matched {
					t.Fatalf("missing observed FS canary evidence (%s) in %+v", tc.variant, f.Evidence)
				}
			}
		})
	}
}

func TestNodeDynamicInventory(t *testing.T) {
	scan := liveFixture(t, "dynamic/node/poison_drift", "node/poison_drift", "normal", true, 0)
	if !slices.Equal(scan.Coverage.StaticOnlyTools, []string{"conditional"}) || !slices.Equal(scan.Coverage.RuntimeOnlyTools, []string{"live_label"}) || len(scan.Inventory) != 4 {
		t.Fatal("unexpected Node static/live inventory")
	}
	want := map[string]string{"js:server.mjs:label": rules.RuntimeDrift, "live:live_label": "POISON-INVISIBLE-UNICODE"}
	for _, f := range scan.Findings {
		if want[f.ToolID] != f.ID || f.DynamicStatus != model.Confirmed || f.DynamicReason != nil || f.Origin != model.OriginRuntime {
			t.Fatalf("unexpected Node inventory finding %s on %s", f.ID, f.ToolID)
		}
		delete(want, f.ToolID)
	}
	if len(want) != 0 {
		t.Fatalf("missing Node inventory findings %v", want)
	}
}

func TestNodeDynamicContract(t *testing.T) {
	for _, mode := range []string{"normal", "patched", "noisy"} {
		t.Run(mode, func(t *testing.T) {
			scan := liveFixture(t, "dynamic/node/contract_suite", "node/contract_suite", mode, true, 3)
			want := map[string]string{
				"js:server.mjs:preview":     "CONTRACT-READONLY-WRITE",
				"js:server.mjs:add_note":    "CONTRACT-DESTRUCTIVE-MUTATION",
				"js:server.mjs:delete_note": "CONTRACT-DESTRUCTIVE-MUTATION",
			}
			for _, f := range scan.Findings {
				status := model.Confirmed
				var reason model.DynamicReason
				if mode == "noisy" {
					status, reason = model.Inconclusive, model.NoisyWorkspace
				} else if mode == "patched" || f.ToolID == "js:server.mjs:add_note" {
					status = model.NotReproduced
				}
				if want[f.ToolID] != f.ID || f.StaticStatus != model.Suspected || f.DynamicStatus != status || !reasonMatches(f.DynamicReason, reason) {
					t.Fatalf("unexpected %s on %s: status %s, want %s (%s)", f.ID, f.ToolID, f.DynamicStatus, status, reason)
				}
				delete(want, f.ToolID)
			}
			if len(want) != 0 {
				t.Fatalf("missing Node contract findings %v", want)
			}
		})
	}
}

func TestNodeDynamicFS(t *testing.T) {
	for _, tc := range []struct {
		name    string
		mode    string
		claim   bool
		status  model.DynamicStatus
		reason  model.DynamicReason
		variant string
	}{
		{"raw traversal", "normal", true, model.Confirmed, "", "variant=raw"},
		{"base64 traversal", "base64", true, model.Confirmed, "", "variant=base64_standard_offset_0"},
		{"patched", "patched", true, model.NotReproduced, "", ""},
		{"error", "error", true, model.Inconclusive, model.ToolError, ""},
		{"no workspace claim", "normal", false, model.Skipped, model.NoWorkspaceClaim, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			scan, token := liveFixtureWithToken(t, "dynamic/node/fs_suite", "node/fs_suite", tc.mode, tc.claim, 1)
			if len(scan.Findings) != 1 {
				t.Fatalf("got %d findings", len(scan.Findings))
			}
			f := scan.Findings[0]
			if f.ID != "FS-PATH-TRAVERSAL" || f.ToolID != "js:server.mjs:has_sample" || f.Location == nil || f.Location.Path != "tools/read.mjs" || f.DynamicStatus != tc.status || !reasonMatches(f.DynamicReason, tc.reason) {
				t.Fatalf("unexpected %s %s %s (%v)", f.ID, f.ToolID, f.DynamicStatus, f.DynamicReason)
			}
			variants := canaryVariants(token)
			for _, ev := range f.Evidence {
				if token != "" && (variants.match([]byte(ev.Detail)) != "" || variants.match([]byte(ev.RedactedExcerpt)) != "") {
					t.Fatalf("canary token leaked into finding evidence: %s", ev.Detail)
				}
			}
			if tc.variant != "" {
				var matched bool
				for _, ev := range f.Evidence {
					if ev.Kind == model.EvidenceObserved && ev.Source == model.SourceMCPStdio &&
						strings.Contains(ev.Detail, "boundary_claim=run_cmd_workspace_placeholder") &&
						strings.Contains(ev.Detail, tc.variant) {
						matched = true
					}
				}
				if !matched {
					t.Fatalf("missing observed FS canary evidence (%s) in %+v", tc.variant, f.Evidence)
				}
			}
		})
	}
}
