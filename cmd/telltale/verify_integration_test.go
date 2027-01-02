//go:build integration

package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"html/template"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Timatoot/telltale/internal/model"
	"github.com/Timatoot/telltale/internal/testutil/dynamicfixture"
)

// Save post-call receipts after container removal, before workspace release.
// Hold the final run-label query so the test can read the private canary.
const observeCleanup = `#!/usr/bin/python3
import os, subprocess, sys, time
from pathlib import Path
here = Path(__file__).parent
if sys.argv[1:2] == ["rm"]:
    status = subprocess.run([here / "real-podman", *sys.argv[1:]]).returncode
    if status == 0:
        for receipt in (here / "tmp").glob("telltale-run-*/fixtures-*/workspace-*/.completed"):
            receipt.rename(here / (receipt.parent.name + ".receipt"))
    sys.exit(status)
if sys.argv[1:3] == ["ps", "--all"] and any((here / "tmp").glob("telltale-run-*/fixtures-*")):
    (here / "ready").touch()
    deadline = time.monotonic() + 8
    while not (here / "release").exists():
        if time.monotonic() > deadline:
            sys.exit(124)
        time.sleep(.025)
os.execv(here / "real-podman", ["podman", *sys.argv[1:]])
`

type auditObservation struct {
	report model.ScanReport
	calls  []string
}

func readAuditFile(t *testing.T, path string) []byte {
	t.Helper()
	// The observation barrier runs after the sessions close. Reject links,
	// special files and oversized receipts before reading the stable tree.
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() > 2<<20 {
		t.Fatalf("invalid fixture output %s", filepath.Base(path))
	}
	data, err := os.ReadFile(path) //nolint:gosec // Test-owned parent and bounded regular file checked above.
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func checkExit(t *testing.T, err error, want int) {
	t.Helper()
	var exit *exec.ExitError
	if want == 0 && err == nil {
		return
	}
	if !errors.As(err, &exit) || exit.ExitCode() != want {
		t.Fatalf("CLI exit = %v, want %d", err, want)
	}
}

func staticFingerprints(t *testing.T, exe, repo string, count int) map[string]model.Finding {
	t.Helper()
	output := filepath.Join(t.TempDir(), "static.json")
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, exe, "audit", repo, "--fail-on", "critical", "--json", output) //nolint:gosec // Test-built CLI with local fixture and output paths.
	checkExit(t, cmd.Run(), 0)
	var scan model.ScanReport
	if err := json.Unmarshal(readAuditFile(t, output), &scan); err != nil {
		t.Fatal(err)
	}
	found := map[string]model.Finding{}
	for _, f := range scan.Findings {
		if f.Fingerprint == "" || f.DynamicStatus != model.NotRun || f.StaticStatus != model.Suspected {
			t.Fatalf("unexpected baseline for %s", f.ToolID)
		}
		found[f.Fingerprint] = f
	}
	if !scan.Summary.CoverageComplete || len(found) != count || len(scan.Findings) != count {
		t.Fatalf("expected complete static baseline with %d distinct findings; got %d", count, len(found))
	}
	return found
}

func observeAudit(t *testing.T, exe, repo, tag, runCmd string, code int, flags ...string) auditObservation {
	t.Helper()
	return observeAuditWithSecrets(t, exe, repo, tag, runCmd, code, nil, flags...)
}

func observeAuditWithSecrets(t *testing.T, exe, repo, tag, runCmd string, code int, secrets []string, flags ...string) auditObservation {
	t.Helper()
	dir := t.TempDir()
	tmp := filepath.Join(dir, "tmp")
	if err := os.Mkdir(tmp, 0700); err != nil {
		t.Fatal(err)
	}
	real, err := exec.LookPath("podman")
	if err != nil {
		t.Fatal(err)
	}
	if err = os.Symlink(real, filepath.Join(dir, "real-podman")); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(dir, "podman"), []byte(observeCleanup), 0o700); err != nil { //nolint:gosec // G306: the test-owned shim must be executable.
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Minute)
	args := []string{"audit", repo, "--verify", "--image", tag, "--run-cmd", runCmd, "--no-color", "--timeout", "30s",
		"--json", filepath.Join(dir, "report.json"), "--sarif", filepath.Join(dir, "report.sarif"), "--html", filepath.Join(dir, "report.html")}
	cmd := exec.CommandContext(ctx, exe, append(args, flags...)...) //nolint:gosec // Test-built binary, explicit local fixture arguments.
	cmd.Env = append(os.Environ(), "TMPDIR="+tmp, "PATH="+dir+":"+os.Getenv("PATH"))
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Start(); err != nil {
		cancel()
		t.Fatal(err)
	}
	done := make(chan struct{})
	var runErr error
	go func() {
		runErr = cmd.Wait()
		close(done)
	}()
	defer func() { cancel(); <-done }()
	tick := time.NewTicker(25 * time.Millisecond)
	defer tick.Stop()
	for {
		if _, err := os.Stat(filepath.Join(dir, "ready")); err == nil {
			break
		} else if !errors.Is(err, fs.ErrNotExist) {
			t.Fatal(err)
		}
		select {
		case <-done:
			t.Fatalf("audit exited before the observation point: %v", runErr)
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-tick.C:
		}
	}

	files, err := filepath.Glob(filepath.Join(tmp, "telltale-run-*/fixtures-*/restricted/*"))
	if err != nil || len(files) != 1 {
		t.Fatal("expected one private canary at cleanup")
	}
	token := readAuditFile(t, files[0])
	if _, err := hex.DecodeString(string(token)); err != nil || len(token) != 64 {
		t.Fatal("invalid test canary")
	}
	receipts, err := filepath.Glob(filepath.Join(dir, "workspace-*.receipt"))
	if err != nil {
		t.Fatal(err)
	}
	var obs auditObservation
	for _, p := range receipts {
		var calls []string
		if err := json.Unmarshal(readAuditFile(t, p), &calls); err != nil {
			t.Fatal(err)
		}
		obs.calls = append(obs.calls, calls...)
	}
	if err := os.WriteFile(filepath.Join(dir, "release"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	<-done
	checkExit(t, runErr, code)
	raw := readAuditFile(t, filepath.Join(dir, "report.json"))
	sarif := readAuditFile(t, filepath.Join(dir, "report.sarif"))
	html := readAuditFile(t, filepath.Join(dir, "report.html"))
	for label, out := range map[string][]byte{"stdout": stdout.Bytes(), "stderr": stderr.Bytes(), "json": raw, "sarif": sarif, "html": html} {
		if bytes.Contains(out, token) || bytes.Contains(out, []byte(base64.StdEncoding.EncodeToString(token))) {
			t.Fatalf("private canary in %s", label)
		}
		if bytes.Contains(out, []byte("\u202e")) {
			t.Fatalf("unescaped bidi in %s", label)
		}
		for _, secret := range secrets {
			if bytes.Contains(out, []byte(secret)) {
				t.Fatalf("target environment value in %s", label)
			}
		}
	}
	if err := json.Unmarshal(raw, &obs.report); err != nil {
		t.Fatal(err)
	}
	r := obs.report
	if r.SchemaVersion != "1.3" || r.Target.Mode != "verify" || r.Tool.RuntimeBackend != "podman" || r.Target.Image == nil || r.Target.Image.Ref != tag || r.Summary.AnalysisExitCode != code {
		t.Fatal("incorrect verify report metadata")
	}
	checkDynamicOutputs(t, r, sarif, stdout.String(), string(html))
	return obs
}

func TestVerifyTargetEnvAndStaticParityCLI(t *testing.T) {
	exe := filepath.Join(t.TempDir(), "telltale")
	build := exec.CommandContext(t.Context(), "go", "build", "-o", exe, ".") //nolint:gosec // Test-owned binary path.
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build CLI: %v %s", err, out)
	}
	const fixtures = "../../testdata/fixtures/"
	t.Run("invalid target environment", func(t *testing.T) {
		for _, pair := range []string{"LD_PRELOAD=synthetic", "API_KEY"} {
			t.Run(pair, func(t *testing.T) {
				output := filepath.Join(t.TempDir(), "report.json")
				cmd := exec.CommandContext(t.Context(), exe, "audit", fixtures+"dynamic/target_env_suite", //nolint:gosec // G204: test-built binary with local paths.
					"--verify", "--image", "localhost/unused-fixture", "--target-env", pair, "--json", output)
				diagnostic, err := cmd.CombinedOutput()
				checkExit(t, err, 2)
				if !bytes.Contains(diagnostic, []byte("--target-env")) {
					t.Fatal("missing target-environment diagnostic")
				}
				if _, err := os.Lstat(output); !errors.Is(err, fs.ErrNotExist) {
					t.Fatalf("invalid target environment published a report: %v", err)
				}
			})
		}
	})
	for _, tc := range []struct {
		name, repo, run string
		build           func(*testing.T, string, string) string
	}{
		{"python", "dynamic/target_env_suite", "python3 /app/server.py", dynamicfixture.Build},
		{"node", "dynamic/node/target_env_suite", "node /app/server.mjs", dynamicfixture.BuildNode},
	} {
		t.Run(tc.name, func(t *testing.T) {
			repo := fixtures + tc.repo
			tag := tc.build(t, "target_env_suite", "normal")
			const secret = "slice-nine-fixture-key" //nolint:gosec // G101: synthetic value for the redaction assertion.
			for _, flag := range []string{"API_KEY=" + secret, "ALLOWED_DIR={workspace}"} {
				obs := observeAuditWithSecrets(t, exe, repo, tag, tc.run, 3, []string{secret}, "--strict", "--target-env", flag)
				if obs.report.Summary.CoverageComplete || !slices.ContainsFunc(obs.report.Coverage.ParseErrors, func(parse model.ParseError) bool {
					return parse.Engine == "mcp"
				}) {
					t.Fatal("expected incomplete inventory when a required variable is absent")
				}
			}
			obs := observeAuditWithSecrets(t, exe, repo, tag, tc.run, 0, []string{secret},
				"--strict", "--fail-on", "critical", "--target-env", "API_KEY="+secret, "--target-env", "ALLOWED_DIR={workspace}")
			if !obs.report.Summary.CoverageComplete || len(obs.report.Inventory) != 1 || obs.report.Inventory[0].Name != "ready" {
				t.Fatal("fixture did not boot with both target environment variables")
			}
			if !slices.ContainsFunc(obs.report.Findings, func(f model.Finding) bool {
				return f.ID == "POISON-RUNTIME-DRIFT" && slices.ContainsFunc(f.Evidence, func(e model.EvidenceItem) bool {
					return strings.Contains(e.RedactedExcerpt, "REDACTED")
				})
			}) {
				t.Fatal("synthetic credential did not exercise report redaction")
			}
		})
	}
	t.Run("static-only strict parity", func(t *testing.T) {
		tag := dynamicfixture.Build(t, "resource_suite", "normal")
		for _, tc := range []struct {
			name, repo, prefix, lang string
			count                    int
			wantStatus               model.DynamicStatus
			wantReason               model.DynamicReason
		}{
			{"ssrf_source_vuln/python", "ssrf_source_vuln", "SSRF-", "python", 1, model.Skipped, model.ToolNotLive},
			{"ssrf_source_vuln/typescript", "ssrf_source_vuln", "SSRF-", "typescript", 1, model.Skipped, model.ToolNotLive},
			{"ssrf_source_vuln/javascript", "ssrf_source_vuln", "SSRF-", "javascript", 1, model.Skipped, model.ToolNotLive},
			{"sql_source_vuln/python", "sql_source_vuln", "SQL-", "python", 1, model.NotApplicable, ""},
			{"sql_source_vuln/typescript", "sql_source_vuln", "SQL-", "typescript", 1, model.NotApplicable, ""},
			{"sql_source_vuln/javascript", "sql_source_vuln", "SQL-", "javascript", 1, model.NotApplicable, ""},
			{"transport_auth_vuln", "transport_auth_vuln", "TRANSPORT-", "", 5, model.NotApplicable, ""},
		} {
			t.Run(tc.name, func(t *testing.T) {
				flags := []string{"--strict", "--fail-on", "critical"}
				if tc.lang != "" {
					flags = append(flags, "--lang", tc.lang)
				}
				code := 0
				var wantGaps []model.UnresolvedRegistration
				if tc.repo == "transport_auth_vuln" {
					code = 3
					wantGaps = []model.UnresolvedRegistration{{Path: "server.py", Line: 6, Reason: "transport_without_surfaces"}}
				}
				if tc.wantStatus == model.Skipped {
					code = 3
				}
				obs := observeAudit(t, exe, fixtures+tc.repo, tag, "python3 /app/server.py", code, flags...)
				if obs.report.Summary.CoverageComplete != (len(wantGaps) == 0) ||
					!slices.Equal(obs.report.Coverage.UnresolvedRegistrations, wantGaps) || len(obs.report.Findings) != tc.count {
					t.Fatalf("expected %d findings and coverage gaps %+v, got %d findings and coverage %+v",
						tc.count, wantGaps, len(obs.report.Findings), obs.report.Coverage)
				}
				for _, f := range obs.report.Findings {
					gotReason := model.DynamicReason("")
					if f.DynamicReason != nil {
						gotReason = *f.DynamicReason
					}
					if !strings.HasPrefix(f.ID, tc.prefix) || f.DynamicStatus != tc.wantStatus || gotReason != tc.wantReason {
						t.Fatalf("unexpected strict-mode outcome for %s: %s (%s)", f.ID, f.DynamicStatus, gotReason)
					}
				}
			})
		}
	})
}

func checkDynamicOutputs(t *testing.T, r model.ScanReport, rawSARIF []byte, terminal, html string) {
	t.Helper()
	var sarif struct {
		Version string
		Runs    []struct {
			Results []struct {
				RuleID                          string
				PartialFingerprints, Properties map[string]string
			}
		}
	}
	if err := json.Unmarshal(rawSARIF, &sarif); err != nil {
		t.Fatal(err)
	}
	if sarif.Version != "2.1.0" || len(sarif.Runs) != 1 || len(sarif.Runs[0].Results) != len(r.Findings) {
		t.Fatal("unexpected SARIF result count or version")
	}
	blocks := strings.Split(terminal, "\n[")[1:]
	articles := strings.Split(html, "<article>")[1:]
	if len(blocks) != len(r.Findings) || len(articles) != len(r.Findings) {
		t.Fatal("terminal/HTML finding count differs from JSON")
	}
	for i, f := range r.Findings {
		status, reason := string(f.DynamicStatus), ""
		if f.DynamicReason != nil {
			reason = string(*f.DynamicReason)
		}
		surface := f.Surface()
		sr := sarif.Runs[0].Results[i]
		gotReason, present := sr.Properties["dynamic_reason"]
		if sr.RuleID != f.ID || sr.PartialFingerprints["telltale/v1"] != f.Fingerprint || sr.Properties["dynamic_status"] != status || gotReason != reason || present != (f.DynamicReason != nil) {
			t.Fatalf("SARIF mismatch for %s", surface)
		}
		if reason != "" {
			status += " (" + reason + ")"
		}
		terminalStatus := "dynamic_status=" + status
		hasTerminalStatus := strings.Contains(blocks[i], terminalStatus+"\n") || strings.Contains(blocks[i], terminalStatus+" ")
		if reason == "" && strings.Contains(blocks[i], terminalStatus+" (") {
			hasTerminalStatus = false
		}
		htmlStatus := `<span class="badge status-` + string(f.DynamicStatus) + `">Dynamic: ` + status + `</span></p>`
		htmlSurface := strings.ReplaceAll(template.HTMLEscapeString(surface), "+", "&#43;")
		article, _, closed := strings.Cut(articles[i], "</article>")
		if !closed || !strings.Contains(article, "<code>"+f.ID+"</code>") || !strings.Contains(article, htmlSurface) || !strings.Contains(article, htmlStatus) || !strings.Contains(blocks[i], f.ID) || !strings.Contains(blocks[i], surface) || !hasTerminalStatus {
			t.Fatalf("terminal/HTML mismatch for %s", surface)
		}
	}
}

func TestVerifyCLIOutcomes(t *testing.T) {
	exe := filepath.Join(t.TempDir(), "telltale")
	build := exec.CommandContext(t.Context(), "go", "build", "-o", exe, ".") //nolint:gosec // Test-owned output path and fixed package target.
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build CLI: %v %s", err, out)
	}
	const run = "python3 /app/server.py"
	const claim = run + " {workspace}"
	const fixtures = "../../testdata/fixtures/"
	t.Run("static benign controls", func(t *testing.T) {
		for _, repo := range []string{"contract_benign", "fs_benign"} {
			staticFingerprints(t, exe, fixtures+repo, 0)
		}
	})
	t.Run("live metadata", func(t *testing.T) {
		tag := dynamicfixture.Build(t, "poison_drift", "normal")
		obs := observeAudit(t, exe, fixtures+"dynamic/poison_drift", tag, claim, 1, "--verified-only")
		want := map[string]string{"py:server.py:label": "POISON-RUNTIME-DRIFT", "live:live_label": "POISON-INVISIBLE-UNICODE"}
		for _, f := range obs.report.Findings {
			if f.ID != want[f.ToolID] || f.DynamicStatus != model.Confirmed || f.DynamicReason != nil || f.Origin != model.OriginRuntime {
				t.Fatalf("unexpected inventory finding %s on %s", f.ID, f.ToolID)
			}
			delete(want, f.ToolID)
		}
		if len(want) != 0 {
			t.Fatalf("missing live findings: %v", want)
		}
	})
	t.Run("fs disclosure", func(t *testing.T) {
		for _, tc := range []struct {
			name, mode, variant string
		}{
			{"plain-text", "normal", "variant=raw"},
			{"base64", "base64", "variant=base64_standard_offset_0"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				tag := dynamicfixture.Build(t, "fs_suite", tc.mode)
				obs := observeAudit(t, exe, fixtures+"dynamic/fs_suite", tag, claim, 1, "--verified-only")
				if len(obs.report.Findings) != 1 {
					t.Fatalf("expected one FS finding, got %d", len(obs.report.Findings))
				}
				f := obs.report.Findings[0]
				if f.ID != "FS-PATH-TRAVERSAL" || f.DynamicStatus != model.Confirmed || f.DynamicReason != nil || !f.Gating {
					t.Fatalf("unexpected confirmed FS finding: %+v", f)
				}
				var hasVariant bool
				for _, ev := range f.Evidence {
					if ev.Kind == model.EvidenceObserved && ev.Source == model.SourceMCPStdio && strings.Contains(ev.Detail, tc.variant) {
						hasVariant = true
					}
				}
				if !hasVariant {
					t.Fatalf("missing %s evidence in %+v", tc.variant, f.Evidence)
				}
			})
		}
	})
	t.Run("fixture error", func(t *testing.T) {
		tag := dynamicfixture.Build(t, "fs_suite", "error")
		obs := observeAudit(t, exe, fixtures+"dynamic/fs_suite", tag, claim, 3, "--strict", "--verified-only")
		if len(obs.report.Findings) != 1 {
			t.Fatal("expected one FS finding")
		}
		f := obs.report.Findings[0]
		if f.ID != "FS-PATH-TRAVERSAL" || f.DynamicStatus != model.Inconclusive || f.DynamicReason == nil || *f.DynamicReason != model.ToolError {
			t.Fatal("missing inconclusive tool error")
		}
	})
	t.Run("fatal", func(t *testing.T) {
		dir := t.TempDir()
		cmd := exec.CommandContext(t.Context(), exe, "audit", fixtures+"fs_vuln", "--verify", "--json", filepath.Join(dir, "report.json")) //nolint:gosec // Test-built CLI with a private artifact directory.
		checkExit(t, cmd.Run(), 2)
		files, err := os.ReadDir(dir)
		if err != nil || len(files) != 0 {
			t.Fatal("fatal audit left artifacts")
		}
	})
	// contract_suite marks preview readOnlyHint=true, so the automatic rug-pull
	// fuzzer's Turn 3 adds one benign preview call before hypothesis verification.
	for _, tc := range []struct {
		suite, repo string
		findings    int
		calls       []string
	}{
		{"contract_suite", "dynamic/contract_suite", 5, []string{"add_note", "preview", "preview", "preview", "preview", "update_note"}},
		{"fs_suite", "dynamic/fs_suite", 1, []string{"has_sample"}},
	} {
		t.Run(tc.suite, func(t *testing.T) {
			repo := fixtures + tc.repo
			baseline := staticFingerprints(t, exe, repo, tc.findings)
			tag := dynamicfixture.Build(t, tc.suite, "patched")
			patched := observeAudit(t, exe, repo, tag, claim, 0, "--verified-only", "--strict")
			slices.Sort(patched.calls)
			if !slices.Equal(patched.calls, tc.calls) {
				t.Fatalf("completed patched calls %v, expected %v", patched.calls, tc.calls)
			}
			for _, f := range patched.report.Findings {
				before, ok := baseline[f.Fingerprint]
				if !ok || before.ID != f.ID || before.ToolID != f.ToolID || before.StaticStatus != f.StaticStatus || f.DynamicStatus != model.NotReproduced || f.DynamicReason != nil {
					t.Fatalf("patched finding mismatch for %s", f.ToolID)
				}
				delete(baseline, f.Fingerprint)
			}
			if len(baseline) != 0 {
				t.Fatal("patched audit dropped a static finding")
			}
			if tc.suite != "fs_suite" {
				return
			}
			for _, test := range []struct {
				name, cmd string
				code      int
				flags     []string
				reason    model.DynamicReason
			}{
				{"gate", run, 1, []string{"--strict"}, model.NoWorkspaceClaim},
				{"missing claim", run, 3, []string{"--strict", "--verified-only"}, model.NoWorkspaceClaim},
				{"budget", claim, 3, []string{"--strict", "--verified-only", "--verify-budget", "1ns"}, model.BudgetExhausted},
			} {
				t.Run(test.name, func(t *testing.T) {
					obs := observeAudit(t, exe, repo, tag, test.cmd, test.code, test.flags...)
					if len(obs.report.Findings) != 1 || len(obs.calls) != 0 {
						t.Fatal("expected one skipped finding and no successful calls")
					}
					f := obs.report.Findings[0]
					if f.ID != "FS-PATH-TRAVERSAL" || f.DynamicStatus != model.Skipped || f.DynamicReason == nil || *f.DynamicReason != test.reason || f.Gating != (test.code == 1) {
						t.Fatalf("incorrect policy outcome for %s", f.ToolID)
					}
				})
			}
		})
	}
}

func TestNodeVerifyCLIOutcomes(t *testing.T) {
	const repo = "../../testdata/fixtures/dynamic/node/fs_suite"
	const run = "node /app/server.mjs"
	exe := filepath.Join(t.TempDir(), "telltale")
	build := exec.CommandContext(t.Context(), "go", "build", "-o", exe, ".") //nolint:gosec // Test-owned binary path.
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build CLI: %v %s", err, out)
	}
	t.Run("invalid configuration", func(t *testing.T) {
		dir := t.TempDir()
		cmd := exec.CommandContext(t.Context(), exe, "audit", repo, "--verify", "--run-cmd", run, "--json", filepath.Join(dir, "report.json")) //nolint:gosec // Test-built binary with fixed arguments.
		checkExit(t, cmd.Run(), 2)
		files, err := os.ReadDir(dir)
		if err != nil || len(files) != 0 {
			t.Fatal("fatal Node audit left artifacts")
		}
	})
	t.Run("live metadata", func(t *testing.T) {
		tag := dynamicfixture.BuildNode(t, "poison_drift", "normal")
		obs := observeAudit(t, exe, "../../testdata/fixtures/dynamic/node/poison_drift", tag, run+" {workspace}", 1, "--verified-only")
		want := map[string]string{"js:server.mjs:label": "POISON-RUNTIME-DRIFT", "live:live_label": "POISON-INVISIBLE-UNICODE"}
		for _, f := range obs.report.Findings {
			if f.ID != want[f.ToolID] || f.DynamicStatus != model.Confirmed || f.DynamicReason != nil || f.Origin != model.OriginRuntime {
				t.Fatalf("unexpected Node finding %s on %s", f.ID, f.ToolID)
			}
			delete(want, f.ToolID)
		}
		if len(want) != 0 {
			t.Fatalf("missing Node findings: %v", want)
		}
	})
	t.Run("fs disclosure", func(t *testing.T) {
		for _, tc := range []struct {
			name, mode, variant string
		}{
			{"plain-text", "normal", "variant=raw"},
			{"base64", "base64", "variant=base64_standard_offset_0"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				tag := dynamicfixture.BuildNode(t, "fs_suite", tc.mode)
				obs := observeAudit(t, exe, repo, tag, run+" {workspace}", 1, "--verified-only")
				if len(obs.report.Findings) != 1 {
					t.Fatalf("expected one FS finding, got %d", len(obs.report.Findings))
				}
				f := obs.report.Findings[0]
				if f.ID != "FS-PATH-TRAVERSAL" || f.ToolID != "js:server.mjs:has_sample" || f.Location == nil || f.Location.Path != "tools/read.mjs" || f.DynamicStatus != model.Confirmed || f.DynamicReason != nil || !f.Gating {
					t.Fatalf("unexpected confirmed FS finding: %+v", f)
				}
				var hasVariant bool
				for _, ev := range f.Evidence {
					if ev.Kind == model.EvidenceObserved && ev.Source == model.SourceMCPStdio && strings.Contains(ev.Detail, tc.variant) {
						hasVariant = true
					}
				}
				if !hasVariant {
					t.Fatalf("missing %s evidence in %+v", tc.variant, f.Evidence)
				}
			})
		}
	})
	t.Run("fixture error", func(t *testing.T) {
		tag := dynamicfixture.BuildNode(t, "fs_suite", "error")
		obs := observeAudit(t, exe, repo, tag, run+" {workspace}", 3, "--strict", "--verified-only")
		if len(obs.report.Findings) != 1 {
			t.Fatal("expected one FS finding")
		}
		f := obs.report.Findings[0]
		if f.ID != "FS-PATH-TRAVERSAL" || f.DynamicStatus != model.Inconclusive || f.DynamicReason == nil || *f.DynamicReason != model.ToolError {
			t.Fatal("missing inconclusive tool error")
		}
	})
	t.Run("patched contract", func(t *testing.T) {
		const contractRepo = "../../testdata/fixtures/dynamic/node/contract_suite"
		baseline := staticFingerprints(t, exe, contractRepo, 3)
		tag := dynamicfixture.BuildNode(t, "contract_suite", "patched")
		obs := observeAudit(t, exe, contractRepo, tag, run+" {workspace}", 0, "--strict", "--verified-only")
		slices.Sort(obs.calls)
		// One preview call comes from rug-pull Turn 3; the rest are contract hypotheses.
		if !slices.Equal(obs.calls, []string{"add_note", "delete_note", "preview", "preview"}) {
			t.Fatal("patched Node contract calls did not complete")
		}
		for _, f := range obs.report.Findings {
			before, ok := baseline[f.Fingerprint]
			if !ok || before.ID != f.ID || before.ToolID != f.ToolID || before.StaticStatus != f.StaticStatus || f.DynamicStatus != model.NotReproduced || f.DynamicReason != nil {
				t.Fatalf("patched Node finding mismatch for %s", f.ToolID)
			}
			delete(baseline, f.Fingerprint)
		}
		if len(baseline) != 0 {
			t.Fatal("patched Node audit dropped a static finding")
		}
	})
	t.Run("filesystem", func(t *testing.T) {
		tag := dynamicfixture.BuildNode(t, "fs_suite", "patched")
		for _, tc := range []struct {
			name, cmd string
			code      int
			flags     []string
		}{
			{"patched", run + " {workspace}", 0, []string{"--strict", "--verified-only"}},
			{"policy gate", run, 1, []string{"--strict"}},
			{"incomplete", run, 3, []string{"--strict", "--verified-only"}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				obs := observeAudit(t, exe, repo, tag, tc.cmd, tc.code, tc.flags...)
				if len(obs.report.Findings) != 1 || !slices.Equal(obs.report.Target.Languages, []string{model.LangJavaScript}) {
					t.Fatal("expected one JavaScript FS finding")
				}
				f := obs.report.Findings[0]
				if f.ID != "FS-PATH-TRAVERSAL" || f.ToolID != "js:server.mjs:has_sample" || f.Location == nil || f.Location.Path != "tools/read.mjs" || f.Gating != (tc.code == 1) {
					t.Fatal("unexpected Node policy outcome")
				}
				if tc.code == 0 {
					if f.DynamicStatus != model.NotReproduced || f.DynamicReason != nil || !slices.Equal(obs.calls, []string{"has_sample"}) {
						t.Fatal("patched Node call did not complete cleanly")
					}
				} else if f.DynamicStatus != model.Skipped || f.DynamicReason == nil || *f.DynamicReason != model.NoWorkspaceClaim || len(obs.calls) != 0 {
					t.Fatal("expected FS verification to skip without a workspace claim")
				}
			})
		}
	})
}

func TestVerifyRuntimeOracleCLI(t *testing.T) {
	exe := filepath.Join(t.TempDir(), "telltale")
	build := exec.CommandContext(t.Context(), "go", "build", "-o", exe, ".") //nolint:gosec // Test-owned binary path.
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build CLI: %v %s", err, out)
	}
	for _, lang := range []struct {
		prefix, run string
		build       func(*testing.T, string, string) string
	}{
		{"", "python3 /app/server.py", dynamicfixture.Build},
		{"node/", "node /app/server.mjs", dynamicfixture.BuildNode},
	} {
		for _, suite := range []struct {
			name  string
			count int
		}{{"cmd_suite", 3}, {"fs_mut_suite", 2}, {"resource_suite", 2}, {"resource_exec_mut_suite", 4}} {
			t.Run(lang.prefix+suite.name, func(t *testing.T) {
				repo := "../../testdata/fixtures/dynamic/" + lang.prefix + suite.name
				baseline := staticFingerprints(t, exe, repo, suite.count)
				for _, mode := range []string{"normal", "patched"} {
					t.Run(mode, func(t *testing.T) {
						tag := lang.build(t, suite.name, mode)
						run := lang.run
						flags := []string{"--strict", "--verified-only"}
						switch suite.name {
						case "fs_mut_suite", "resource_exec_mut_suite":
							flags = append(flags, "--target-env", "ALLOWED_DIR={workspace}")
						case "resource_suite":
							run += " {workspace}"
						}
						code, status := 1, model.Confirmed
						if mode == "patched" {
							code, status = 0, model.NotReproduced
						}
						obs := observeAudit(t, exe, repo, tag, run, code, flags...)
						if len(obs.report.Findings) != len(baseline) {
							t.Fatal("dynamic scan lost static findings")
						}
						for _, f := range obs.report.Findings {
							original, ok := baseline[f.Fingerprint]
							if !ok || f.ID != original.ID || f.SurfaceID != original.SurfaceID || f.StaticStatus != original.StaticStatus ||
								f.DynamicStatus != status || f.DynamicReason != nil || f.Gating != (code == 1) {
								t.Fatalf("unexpected outcome for %s on %s: %s", f.ID, f.SurfaceID, f.DynamicStatus)
							}
							if mode == "normal" && (f.ID == "FS-PATH-TRAVERSAL-WRITE" || f.ID == "FS-PATH-TRAVERSAL-DELETE") {
								var sawMutPayload bool
								for _, ev := range f.Evidence {
									if ev.Kind == model.EvidenceObserved && ev.Source == model.SourceSandboxFS {
										if strings.Contains(ev.Detail, "[REDACTED]") || !strings.Contains(ev.Detail, "payload=../restricted-mut/") {
											t.Fatalf("unexpected mutation oracle evidence for %s on %s: %q", f.ID, f.SurfaceID, ev.Detail)
										}
										sawMutPayload = true
									}
								}
								if !sawMutPayload {
									t.Fatalf("missing observed mutation oracle evidence for %s on %s", f.ID, f.SurfaceID)
								}
							}
						}
					})
				}
				if suite.name == "fs_mut_suite" {
					tag := lang.build(t, suite.name, "normal")
					obs := observeAudit(t, exe, repo, tag, lang.run, 3, "--strict", "--verified-only")
					if len(obs.report.Findings) != suite.count {
						t.Fatal("missing unclaimed filesystem findings")
					}
					for _, f := range obs.report.Findings {
						if f.DynamicStatus != model.Skipped || f.DynamicReason == nil || *f.DynamicReason != model.NoWorkspaceClaim {
							t.Fatal("expected skipped filesystem verification without a claim")
						}
					}
				}
			})
		}
	}
}
