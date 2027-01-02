//go:build integration

package verify

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Timatoot/telltale/internal/config"
	"github.com/Timatoot/telltale/internal/extract"
	"github.com/Timatoot/telltale/internal/ingest"
	"github.com/Timatoot/telltale/internal/mcpclient"
	"github.com/Timatoot/telltale/internal/model"
	"github.com/Timatoot/telltale/internal/opengrep"
	"github.com/Timatoot/telltale/internal/rules"
	"github.com/Timatoot/telltale/internal/sandbox"
	"github.com/Timatoot/telltale/internal/testutil/dynamicfixture"
)

func TestDynamicResourceProtocol(t *testing.T) {
	for _, tc := range []struct {
		name  string
		repo  string
		build func(*testing.T, string, string) string
		argv  []string
	}{
		{"python", "dynamic/resource_suite", dynamicfixture.Build, []string{"python3", "/app/server.py"}},
		{"node", "dynamic/node/resource_suite", dynamicfixture.BuildNode, []string{"node", "/app/server.mjs"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := fixtureHypotheses(t, tc.repo); len(got.Resources) != 4 || len(got.Findings) != 2 {
				t.Fatalf("expected four static resources and two traversal findings, got %d resources and %d findings", len(got.Resources), len(got.Findings))
			}
			tag := tc.build(t, "resource_suite", "normal")
			runtime := Podman{sandbox.ContainerRuntime{Image: tag}}
			info, err := runtime.Preflight(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			fixtures, err := sandbox.NewFixtureManager(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := fixtures.Cleanup(); err != nil {
					t.Error(err)
				}
			})
			workspace, err := fixtures.NewWorkspace()
			if err != nil {
				t.Fatal(err)
			}
			runID := rand.Text()
			t.Cleanup(func() {
				if err := runtime.ForceCleanup(t.Context(), runID); err != nil {
					t.Error(err)
				}
			})
			session, err := runtime.StartSession(t.Context(), workspace.SessionSpec(info, runID, 30*time.Second, tc.argv))
			if err != nil {
				t.Fatal(err)
			}
			defer func() {
				if err := session.Close(); err != nil {
					t.Error(err)
				}
			}()
			checkResourceProtocol(t, session)
		})
	}
}

func checkResourceProtocol(t *testing.T, session Session) {
	t.Helper()
	ctx := session.Context()
	if err := session.Initialize(ctx); err != nil {
		t.Fatal(err)
	}
	const summary = "fixture://catalog/summary"
	const template = "fixture://catalog/items/{+name}"
	resources, err := session.ListResources(ctx)
	if err != nil || len(resources) != 1 || resources[0].URI != summary || resources[0].Name != "summary" {
		t.Fatalf("expected one fixed resource, got %+v (%v)", resources, err)
	}
	templates, err := session.ListResourceTemplates(ctx)
	if err != nil || len(templates) != 3 || !slices.ContainsFunc(templates, func(r mcpclient.LiveResourceTemplate) bool { return r.URITemplate == template && r.Name == "item" }) {
		t.Fatalf("expected three resource templates including the catalog item, got %+v (%v)", templates, err)
	}
	result, err := session.ReadResource(ctx, summary)
	if err != nil || len(result.Contents) != 1 || result.Contents[0].URI != summary ||
		result.Contents[0].Text == nil || *result.Contents[0].Text != "Sample catalog" {
		t.Fatalf("unexpected fixed resource response: %v", err)
	}
	const item = "fixture://catalog/items/sample/notes"
	result, err = session.ReadResource(ctx, item)
	if err != nil || len(result.Contents) != 1 || result.Contents[0].URI != item ||
		result.Contents[0].Blob == nil || *result.Contents[0].Blob != base64.StdEncoding.EncodeToString([]byte("Sample notes")) {
		t.Fatalf("unexpected binary resource response: %v", err)
	}
	_, err = session.ReadResource(ctx, "fixture://catalog/items/missing")
	var rpc *mcpclient.RPCError
	if !errors.As(err, &rpc) || rpc.Code != -32002 {
		t.Fatalf("expected a resource-not-found error, got %v", err)
	}
}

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
	return rules.EvaluateSurfaces(result.Tools, result.Resources, result.Matches, true)
}

func liveFixtureWithToken(t *testing.T, repo, suite, mode string, claim bool, count int) (model.ScanReport, string) {
	t.Helper()
	source := ""
	if claim {
		source = "run_cmd_workspace_placeholder"
	}
	return liveFixtureConfigured(t, repo, suite, mode, source, count)
}

func liveFixtureConfigured(t *testing.T, repo, suite, mode, source string, count int) (model.ScanReport, string) {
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
	cfg := config.Config{RunCmdArgv: argv, Timeout: 30 * time.Second, VerifyBudget: 2 * time.Minute, HasWorkspaceClaim: source != "", WorkspaceClaimSource: source}
	if source == "run_cmd_workspace_placeholder" {
		cfg.RunCmdArgv = append(cfg.RunCmdArgv, "/workspace")
	}
	if source == "target_env_workspace_placeholder" {
		cfg.TargetEnv = []config.EnvVar{{Key: "ALLOWED_DIR", Value: "/workspace"}}
	}
	scan := model.ScanReport{Inventory: static.Inventory, Resources: static.Resources, Findings: static.Findings}
	verifySecrets, err := o.Run(t.Context(), cfg, &scan, static.Hypotheses)
	if err != nil {
		t.Fatal(err)
	}
	if len(scan.Coverage.ParseErrors) != 0 || scan.Coverage.RuntimeCoverage == nil {
		t.Fatal("inventory did not complete")
	}
	return scan, verifySecrets.FSCanary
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
			scan := liveFixture(t, "dynamic/contract_suite", "contract_suite", mode, true, 5)
			want := map[string]string{
				"py:server.py:preview":     "CONTRACT-READONLY-WRITE",
				"py:server.py:add_note":    "CONTRACT-DESTRUCTIVE-MUTATION",
				"py:server.py:update_note": "CONTRACT-DESTRUCTIVE-MUTATION",
			}
			remaining := map[string]int{
				"py:server.py:preview":     3,
				"py:server.py:add_note":    1,
				"py:server.py:update_note": 1,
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
				if remaining[f.ToolID] == 0 || want[f.ToolID] != f.ID || f.StaticStatus != model.Suspected || f.DynamicStatus != status || !reasonMatches(f.DynamicReason, reason) {
					t.Fatalf("unexpected %s on %s: status %s, want %s (%s)", f.ID, f.ToolID, f.DynamicStatus, status, reason)
				}
				remaining[f.ToolID]--
			}
			for tool, count := range remaining {
				if count != 0 {
					t.Fatalf("missing %d contract findings for %s", count, tool)
				}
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

// Each case starts real inspected containers and retains the static hypotheses
// in patched mode, so a missing registration cannot pass as a benign result.
func TestDynamicFixtureOracles(t *testing.T) {
	for _, language := range []string{"", "node/"} {
		for _, tc := range []struct {
			suite, mode, claim string
			count              int
		}{
			{"cmd_suite", "normal", "", 3},
			{"cmd_suite", "patched", "", 3},
			{"fs_mut_suite", "normal", "run_cmd_workspace_placeholder", 2},
			{"fs_mut_suite", "normal", "target_env_workspace_placeholder", 2},
			{"fs_mut_suite", "overwrite", "target_env_workspace_placeholder", 2},
			{"fs_mut_suite", "patched", "run_cmd_workspace_placeholder", 2},
			{"fs_mut_suite", "patched", "target_env_workspace_placeholder", 2},
			{"fs_mut_suite", "normal", "", 2},
			{"resource_suite", "normal", "run_cmd_workspace_placeholder", 2},
			{"resource_suite", "base64", "run_cmd_workspace_placeholder", 2},
			{"resource_suite", "patched", "run_cmd_workspace_placeholder", 2},
			{"resource_exec_mut_suite", "normal", "target_env_workspace_placeholder", 4},
			{"resource_exec_mut_suite", "patched", "target_env_workspace_placeholder", 4},
			{"resource_exec_mut_suite", "normal", "", 4},
		} {
			t.Run(language+tc.suite+"/"+tc.mode+"/"+tc.claim, func(t *testing.T) {
				scan, token := liveFixtureConfigured(t, "dynamic/"+language+tc.suite, language+tc.suite, tc.mode, tc.claim, tc.count)
				if len(scan.Findings) != tc.count {
					t.Fatalf("findings=%d, want %d", len(scan.Findings), tc.count)
				}
				for _, f := range scan.Findings {
					want := model.Confirmed
					var reason model.DynamicReason
					if tc.mode == "patched" {
						want = model.NotReproduced
					}
					if tc.claim == "" && (f.ID == fsWrite || f.ID == fsDelete) {
						want, reason = model.Skipped, model.NoWorkspaceClaim
					}
					if f.DynamicStatus != want || !reasonMatches(f.DynamicReason, reason) {
						t.Fatalf("%s on %s: got %s (%v), want %s", f.ID, f.SurfaceID, f.DynamicStatus, f.DynamicReason, want)
					}
					for _, e := range f.Evidence {
						if canaryVariants(token).match([]byte(e.Detail+e.RedactedExcerpt)) != "" {
							t.Fatal("canary leaked into evidence")
						}
					}
					if want != model.Confirmed {
						continue
					}
					source, detail := model.SourceSandboxFS, "mut_diff=added"
					switch tc.suite {
					case "cmd_suite":
						source, detail = model.SourceMCPStdio, "variant=raw"
						if strings.HasSuffix(f.ToolID, ":blind") {
							source, detail = model.SourceSandboxFS, "workspace_diff=added"
						}
					case "resource_suite":
						source, detail = model.SourceMCPStdio, "variant=raw"
						if tc.mode == "base64" {
							detail = "variant=base64_standard_offset_0"
						}
					case "fs_mut_suite":
						if f.ID == fsDelete {
							detail = "mut_diff=removed"
						} else if tc.mode == "overwrite" {
							detail = "mut_diff=changed"
						}
					case "resource_exec_mut_suite":
						switch f.ID {
						case fsWrite:
							source, detail = model.SourceSandboxFS, "mut_diff=added"
						case fsDelete:
							source, detail = model.SourceSandboxFS, "mut_diff=removed"
						case cmdInjection:
							source, detail = model.SourceSandboxFS, "workspace_diff=added"
						case cmdCodeEval:
							source, detail = model.SourceMCPStdio, "variant=raw"
						}
					}
					if !slices.ContainsFunc(f.Evidence, func(e model.EvidenceItem) bool {
						return e.Kind == model.EvidenceObserved && e.Source == source && strings.Contains(e.Detail, detail)
					}) {
						t.Fatalf("missing %s evidence on %s: %+v", detail, f.SurfaceID, f.Evidence)
					}
				}
			})
		}
	}
}

func TestDynamicFixtureStaticHypotheses(t *testing.T) {
	for _, language := range []string{"", "node/"} {
		for _, tc := range []struct {
			suite string
			ids   []string
		}{
			{"cmd_suite", []string{cmdCodeEval, cmdInjection, cmdInjection}},
			{"fs_mut_suite", []string{fsDelete, fsWrite}},
			{"resource_suite", []string{"FS-PATH-TRAVERSAL", "FS-PATH-TRAVERSAL"}},
			{"resource_exec_mut_suite", []string{cmdCodeEval, cmdInjection, fsDelete, fsWrite}},
			{"target_env_suite", nil},
		} {
			t.Run(language+tc.suite, func(t *testing.T) {
				result := fixtureHypotheses(t, "dynamic/"+language+tc.suite)
				var ids []string
				for _, f := range result.Findings {
					ids = append(ids, f.ID)
					if f.SurfaceID == "" || f.Fingerprint == "" {
						t.Fatal("missing static attribution")
					}
				}
				slices.Sort(ids)
				if !slices.Equal(ids, tc.ids) || len(result.Hypotheses) != len(tc.ids) {
					t.Fatalf("findings=%v hypotheses=%d, want %v", ids, len(result.Hypotheses), tc.ids)
				}
			})
		}
	}
}

func TestDynamicCMDArgInjection(t *testing.T) {
	for _, lang := range []struct {
		name    string
		repo    string
		prefix  string
		resID   string
		build   func(*testing.T, string, string) string
		runArgv []string
	}{
		{
			name:    "python",
			repo:    "dynamic/cmd_arg_suite",
			prefix:  "py:server.py:",
			resID:   "res:py:server.py:git://config/{+opt}",
			build:   dynamicfixture.BuildWithMockGit,
			runArgv: []string{"python3", "/app/server.py"},
		},
		{
			name:    "node",
			repo:    "dynamic/node/cmd_arg_suite",
			prefix:  "js:server.mjs:",
			resID:   "res:js:server.mjs:git://config/{+opt}",
			build:   dynamicfixture.BuildNodeWithMockGit,
			runArgv: []string{"node", "/app/server.mjs"},
		},
	} {
		wantHints := map[string]string{
			lang.prefix + "git_diff":     "git",
			lang.prefix + "tar_pack":     "tar",
			lang.prefix + "find_entries": "find",
			lang.prefix + "find_single":  "find",
			lang.resID:                   "git",
		}
		for _, mode := range []string{"normal", "patched"} {
			t.Run(lang.name+"/"+mode, func(t *testing.T) {
				static := fixtureHypotheses(t, lang.repo)
				if len(static.Findings) != len(wantHints) || len(static.Hypotheses) != len(wantHints) {
					t.Fatalf("static findings=%d hypotheses=%d, want %d (%+v)", len(static.Findings), len(static.Hypotheses), len(wantHints), static.Hypotheses)
				}
				for _, h := range static.Hypotheses {
					if h.RuleID != cmdArgInjection || h.BinaryHint != wantHints[h.SurfaceID] {
						t.Fatalf("unexpected static hypothesis: %+v (want hint %q)", h, wantHints[h.SurfaceID])
					}
				}
				tag := lang.build(t, "cmd_arg_suite", mode)
				runtime := Podman{sandbox.ContainerRuntime{Image: tag}}
				info, err := runtime.Preflight(t.Context())
				if err != nil {
					t.Fatal(err)
				}
				o := Orchestrator{Runtime: runtime, Info: info, RunID: rand.Text(), RunDir: t.TempDir()}
				// CMD-ARG-INJECTION verification must run without any {workspace} claim.
				cfg := config.Config{RunCmdArgv: lang.runArgv, Timeout: 30 * time.Second, VerifyBudget: 2 * time.Minute}
				scan := model.ScanReport{Inventory: static.Inventory, Resources: static.Resources, Findings: static.Findings}
				verifySecrets, err := o.Run(t.Context(), cfg, &scan, static.Hypotheses)
				if err != nil {
					t.Fatal(err)
				}
				token := verifySecrets.FSCanary
				if len(scan.Coverage.ParseErrors) != 0 || scan.Coverage.RuntimeCoverage == nil {
					t.Fatalf("inventory did not complete: %+v", scan.Coverage)
				}
				if len(scan.Findings) != len(wantHints) {
					t.Fatalf("findings=%d, want %d", len(scan.Findings), len(wantHints))
				}
				for _, f := range scan.Findings {
					wantStatus := model.Confirmed
					if mode == "patched" {
						wantStatus = model.NotReproduced
					}
					if f.ID != cmdArgInjection || f.DynamicStatus != wantStatus || f.DynamicReason != nil {
						t.Fatalf("%s on %s: got %s (%v), want %s", f.ID, f.SurfaceID, f.DynamicStatus, f.DynamicReason, wantStatus)
					}
					for _, e := range f.Evidence {
						if canaryVariants(token).match([]byte(e.Detail+e.RedactedExcerpt)) != "" {
							t.Fatal("canary leaked into evidence")
						}
					}
					if mode != "normal" {
						continue
					}
					wantSource, wantDetail := model.SourceSandboxFS, "workspace_diff=added"
					switch f.SurfaceID {
					case lang.prefix + "tar_pack":
						if info.Seccomp.Available {
							wantSource, wantDetail = model.SourceSeccomp, "syscall=execve"
						} else {
							wantSource, wantDetail = model.SourceMCPStdio, "variant=raw"
						}
					case lang.resID:
						if info.Seccomp.Available {
							wantSource, wantDetail = model.SourceSeccomp, "syscall=execve"
						} else {
							wantSource, wantDetail = model.SourceMCPStdio, "variant=raw"
						}
					case lang.prefix + "find_entries", lang.prefix + "find_single":
						wantDetail = "workspace_diff=removed"
					}
					if !slices.ContainsFunc(f.Evidence, func(e model.EvidenceItem) bool {
						return e.Kind == model.EvidenceObserved && e.Source == wantSource && strings.Contains(e.Detail, wantDetail)
					}) {
						t.Fatalf("missing %s evidence on %s: %+v", wantDetail, f.SurfaceID, f.Evidence)
					}
				}
			})
		}
	}
}
