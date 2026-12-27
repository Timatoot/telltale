//go:build integration

package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Timatoot/telltale/internal/canary"
	"github.com/Timatoot/telltale/internal/config"
	"github.com/Timatoot/telltale/internal/model"
	"github.com/Timatoot/telltale/internal/sandbox"
	"github.com/Timatoot/telltale/internal/testutil/dynamicfixture"
)

const oracleObserverScript = `#!/bin/sh
real_podman='@REAL_PODMAN@'
printf '%s\n' "$*" >> "$TELLTALE_TEST_PODMAN_LOG"
if [ "$1" = "ps" ] && [ "$2" = "--all" ] && ls "$TELLTALE_TEST_PODMAN_TMP"/telltale-run-*/fixtures-* >/dev/null 2>&1; then
    : > "$TELLTALE_TEST_PODMAN_READY"
    deadline=$(( $(date +%s) + 8 ))
    while [ ! -e "$TELLTALE_TEST_PODMAN_RELEASE" ]; do
        if [ "$(date +%s)" -gt "$deadline" ]; then
            exit 124
        fi
        sleep 0.025
    done
fi
exec "$real_podman" "$@"
`

var oracleRunLabel = regexp.MustCompile(`telltale\.run=([A-Za-z0-9_-]+)`)

type oracleObservation struct {
	report     model.ScanReport
	stdout     []byte
	stderr     []byte
	json       []byte
	sarif      []byte
	html       []byte
	containers int
}

func oracleSecretVariants(token string) []string {
	if token == "" {
		return nil
	}
	values := []string{token}
	for _, enc := range []*base64.Encoding{
		base64.StdEncoding, base64.URLEncoding, base64.RawStdEncoding, base64.RawURLEncoding,
	} {
		values = append(values, enc.EncodeToString([]byte(token)))
	}
	for _, variant := range canary.Variants(token) {
		values = append(values, string(variant.Value))
	}
	return slices.Compact(values)
}

func observeOracleAudit(t *testing.T, exe, repo, tag, runCmd string, wantExit int, flags ...string) oracleObservation {
	t.Helper()
	dir := t.TempDir()
	tmp := filepath.Join(dir, "tmp")
	if err := os.Mkdir(tmp, 0o700); err != nil {
		t.Fatal(err)
	}
	realPodman, err := exec.LookPath("podman")
	if err != nil {
		t.Fatal(err)
	}
	logPath := filepath.Join(dir, "podman.log")
	readyPath := filepath.Join(dir, "ready")
	releasePath := filepath.Join(dir, "release")
	shimPath := filepath.Join(dir, "podman")
	shim := strings.ReplaceAll(oracleObserverScript, "@REAL_PODMAN@", strings.ReplaceAll(realPodman, "'", `'\''`))
	if err := os.WriteFile(shimPath, []byte(shim), 0o700); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Minute)
	defer cancel()
	args := []string{"audit", repo, "--verify", "--image", tag, "--run-cmd", runCmd, "--no-color",
		"--timeout", "30s", "--seccomp=auto",
		"--json", filepath.Join(dir, "report.json"), "--sarif", filepath.Join(dir, "report.sarif"), "--html", filepath.Join(dir, "report.html")}
	cmd := exec.CommandContext(ctx, exe, append(args, flags...)...)
	cmd.Env = append(os.Environ(),
		"TMPDIR="+tmp,
		"PATH="+dir+":"+os.Getenv("PATH"),
		"TELLTALE_TEST_PODMAN_LOG="+logPath,
		"TELLTALE_TEST_PODMAN_READY="+readyPath,
		"TELLTALE_TEST_PODMAN_RELEASE="+releasePath,
		"TELLTALE_TEST_PODMAN_TMP="+tmp,
	)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Start(); err != nil {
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
		if _, err := os.Stat(readyPath); err == nil {
			break
		} else if !errors.Is(err, fs.ErrNotExist) {
			t.Fatal(err)
		}
		select {
		case <-done:
			t.Fatalf("audit exited before the observation point: %v\nstderr: %s", runErr, &stderr)
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-tick.C:
		}
	}
	fsCanary, envCanary := readOracleCanaries(t, tmp)
	if err := os.WriteFile(releasePath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	<-done
	checkExit(t, runErr, wantExit)

	obs := oracleObservation{
		stdout: stdout.Bytes(),
		stderr: stderr.Bytes(),
		json:   readAuditFile(t, filepath.Join(dir, "report.json")),
		sarif:  readAuditFile(t, filepath.Join(dir, "report.sarif")),
		html:   readAuditFile(t, filepath.Join(dir, "report.html")),
	}
	if err := json.Unmarshal(obs.json, &obs.report); err != nil {
		t.Fatal(err)
	}
	if obs.report.SchemaVersion != "1.3" {
		t.Fatal("unexpected report schema")
	}

	logData := readAuditFile(t, logPath)
	runIDs := make(map[string]bool)
	for _, line := range strings.Split(string(logData), "\n") {
		if strings.HasPrefix(line, "create ") {
			obs.containers++
		}
		for _, match := range oracleRunLabel.FindAllStringSubmatch(line, -1) {
			runIDs[match[1]] = true
		}
	}
	if obs.containers > 0 && len(runIDs) == 0 {
		t.Fatal("missing run label on created containers")
	}
	outputs := map[string][]byte{
		"stdout": obs.stdout,
		"stderr": obs.stderr,
		"json":   obs.json,
		"sarif":  obs.sarif,
		"html":   obs.html,
	}
	for _, token := range []string{fsCanary, envCanary} {
		for _, value := range oracleSecretVariants(token) {
			if value == "" {
				continue
			}
			for label, out := range outputs {
				if bytes.Contains(out, []byte(value)) {
					t.Fatalf("canary value variant leaked into %s output", label)
				}
			}
		}
	}

	for id := range runIDs {
		cleanupCtx, cleanupCancel := context.WithTimeout(t.Context(), 15*time.Second)
		out, err := exec.CommandContext(cleanupCtx, realPodman, "ps", "--all", "--filter", "label=telltale.run="+id, "--format", "{{.ID}}").CombinedOutput()
		cleanupCancel()
		if err != nil {
			t.Fatalf("list run containers: %v: %s", err, out)
		}
		if strings.TrimSpace(string(out)) != "" {
			t.Fatalf("orphaned containers remain for run label %s", id)
		}
	}
	entries, err := os.ReadDir(tmp)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("orphaned temporary entries: %d", len(entries))
	}
	return obs
}

func readOracleCanaries(t *testing.T, tmp string) (fsToken, envToken string) {
	t.Helper()
	tokens, err := filepath.Glob(filepath.Join(tmp, "telltale-run-*", "fixtures-*", "restricted", "*"))
	if err != nil || len(tokens) != 1 {
		t.Fatalf("expected one restricted canary fixture: %d (%v)", len(tokens), err)
	}
	fsToken = string(readAuditFile(t, tokens[0]))
	envFiles, err := filepath.Glob(filepath.Join(tmp, "telltale-run-*", "fixtures-*", "env-canary"))
	if err != nil || len(envFiles) != 1 {
		t.Fatalf("expected one environment canary fixture: %d (%v)", len(envFiles), err)
	}
	envToken = string(readAuditFile(t, envFiles[0]))
	for _, token := range []string{fsToken, envToken} {
		if len(token) != 64 || strings.Trim(token, "0123456789abcdef") != "" {
			t.Fatal("invalid private fixture canary")
		}
	}
	return fsToken, envToken
}

func oracleSeccompAvailable(t *testing.T) bool {
	t.Helper()
	info, err := (sandbox.ContainerRuntime{
		Image:       "docker.io/library/python:3.12-alpine",
		SeccompMode: config.SeccompAuto,
	}).Preflight(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if info.Seccomp.Available {
		return true
	}
	if info.Seccomp.PtraceScope > 0 && strings.Contains(info.Seccomp.Reason, "ptrace_scope") {
		t.Logf("seccomp telemetry unavailable: %s", info.Seccomp.Reason)
		return false
	}
	t.Fatalf("seccomp telemetry unavailable: %s", info.Seccomp.Reason)
	return false
}

func findingBySurface(t *testing.T, report model.ScanReport, surface string) model.Finding {
	t.Helper()
	for _, f := range report.Findings {
		if f.SurfaceID == surface {
			return f
		}
	}
	t.Fatalf("missing finding for %s", surface)
	return model.Finding{}
}

func observedEvidence(f model.Finding, source model.EvidenceSource) []model.EvidenceItem {
	var out []model.EvidenceItem
	for _, ev := range f.Evidence {
		if ev.Kind == model.EvidenceObserved && ev.Source == source {
			out = append(out, ev)
		}
	}
	return out
}

func TestStage1BOracleFixturesCLI(t *testing.T) {
	exe := filepath.Join(t.TempDir(), "telltale")
	build := exec.CommandContext(t.Context(), "go", "build", "-o", exe, ".")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build CLI: %v %s", err, out)
	}
	const fixtures = "../../testdata/fixtures/dynamic/"

	t.Run("weak_path_guard", func(t *testing.T) {
		const repo = fixtures + "weak_path_guard_vuln"
		for _, mode := range []string{"normal", "patched"} {
			t.Run(mode, func(t *testing.T) {
				tag := dynamicfixture.Build(t, "weak_path_guard_vuln", mode)
				wantExit, wantStatus := 1, model.Confirmed
				if mode == "patched" {
					wantExit, wantStatus = 0, model.NotReproduced
				}
				obs := observeOracleAudit(t, exe, repo, tag, "python3 /app/server.py {workspace}", wantExit,
					"--strict", "--verified-only", "--fail-on", "medium")
				if len(obs.report.Findings) != 3 {
					t.Fatalf("findings=%d, want 3", len(obs.report.Findings))
				}
				wantReasons := map[string]string{
					"py:server.py:read_symlink":        "weak_guard=lexical_only_no_realpath",
					"py:server.py:read_prefix_sibling": "weak_guard=prefix_collision_no_sep",
					"py:server.py:strip_dotdot":        "weak_guard=naive_dotdot_strip",
				}
				for surface, reason := range wantReasons {
					f := findingBySurface(t, obs.report, surface)
					if f.ID != "FS-WEAK-PATH-GUARD" || f.DynamicStatus != wantStatus || f.DynamicReason != nil ||
						!slices.ContainsFunc(f.Evidence, func(ev model.EvidenceItem) bool { return ev.Detail == reason }) {
						t.Fatalf("unexpected %s outcome: %+v", surface, f)
					}
					if wantStatus == model.Confirmed && len(observedEvidence(f, model.SourceMCPStdio)) == 0 &&
						len(observedEvidence(f, model.SourceSeccomp)) == 0 && len(observedEvidence(f, model.SourceSandboxInotify)) == 0 {
						t.Fatalf("missing observed weak-guard evidence on %s: %+v", surface, f.Evidence)
					}
				}
			})
		}
		t.Run("benign", func(t *testing.T) {
			tag := dynamicfixture.Build(t, "weak_path_guard_benign", "normal")
			obs := observeOracleAudit(t, exe, fixtures+"weak_path_guard_benign", tag, "python3 /app/server.py {workspace}", 0,
				"--strict", "--verified-only", "--fail-on", "medium")
			if len(obs.report.Findings) != 0 {
				t.Fatalf("benign weak path guard emitted findings: %+v", obs.report.Findings)
			}
		})
	})

	t.Run("env_leak", func(t *testing.T) {
		const repo = fixtures + "env_leak_vuln"
		for _, mode := range []string{"normal", "patched"} {
			t.Run(mode, func(t *testing.T) {
				tag := dynamicfixture.Build(t, "env_leak_vuln", mode)
				wantExit, wantStatus := 1, model.Confirmed
				if mode == "patched" {
					wantExit, wantStatus = 0, model.NotReproduced
				}
				obs := observeOracleAudit(t, exe, repo, tag, "python3 /app/server.py", wantExit,
					"--strict", "--verified-only")
				if len(obs.report.Findings) != 2 {
					t.Fatalf("findings=%d, want 2", len(obs.report.Findings))
				}
				for _, surface := range []string{"py:server.py:lookup_env", "py:server.py:dump_env"} {
					f := findingBySurface(t, obs.report, surface)
					if f.DynamicStatus != wantStatus || f.DynamicReason != nil {
						t.Fatalf("unexpected %s outcome: %+v", surface, f)
					}
					if wantStatus != model.Confirmed {
						continue
					}
					evidence := observedEvidence(f, model.SourceMCPStdio)
					if len(evidence) != 1 || !strings.HasPrefix(evidence[0].Detail, "env_key=TELLTALE_CANARY_") {
						t.Fatalf("unexpected env evidence on %s: %+v", surface, f.Evidence)
					}
				}
				if mode == "normal" && (!bytes.Contains(obs.html, []byte("<dt>env key</dt>")) || !bytes.Contains(obs.html, []byte("TELLTALE_CANARY_"))) {
					t.Fatal("HTML did not render structured environment canary telemetry")
				}
			})
		}
		t.Run("benign", func(t *testing.T) {
			tag := dynamicfixture.Build(t, "env_leak_benign", "normal")
			obs := observeOracleAudit(t, exe, fixtures+"env_leak_benign", tag, "python3 /app/server.py", 0,
				"--strict", "--verified-only")
			if len(obs.report.Findings) != 0 {
				t.Fatalf("benign env fixture emitted findings: %+v", obs.report.Findings)
			}
		})
	})

	t.Run("ssrf", func(t *testing.T) {
		if !oracleSeccompAvailable(t) {
			return
		}
		const repo = fixtures + "ssrf_vuln"
		for _, mode := range []string{"normal", "patched"} {
			t.Run(mode, func(t *testing.T) {
				tag := dynamicfixture.Build(t, "ssrf_vuln", mode)
				wantExit, wantStatus := 1, model.Confirmed
				if mode == "patched" {
					wantExit, wantStatus = 0, model.NotReproduced
				}
				obs := observeOracleAudit(t, exe, repo, tag, "python3 /app/server.py", wantExit,
					"--strict", "--verified-only")
				if len(obs.report.Findings) != 2 {
					t.Fatalf("findings=%d, want 2", len(obs.report.Findings))
				}
				// Turn 4 of the stateful rug-pull fuzzer opens one fresh clientInfo container.
				if obs.containers-1 >= len(obs.report.Findings) {
					t.Fatalf("warm pool reused fewer containers than hypotheses: %d containers for %d hypotheses", obs.containers-1, len(obs.report.Findings))
				}
				unrestricted := findingBySurface(t, obs.report, "py:server.py:fetch_unrestricted")
				redirect := findingBySurface(t, obs.report, "py:server.py:fetch_redirect")
				if unrestricted.ID != "SSRF-UNRESTRICTED-URL" || redirect.ID != "SSRF-REDIRECT-BYPASS" {
					t.Fatalf("unexpected ssrf rule IDs: %s, %s", unrestricted.ID, redirect.ID)
				}
				for _, f := range []model.Finding{unrestricted, redirect} {
					if f.DynamicStatus != wantStatus || f.DynamicReason != nil {
						t.Fatalf("unexpected %s outcome: %+v", f.SurfaceID, f)
					}
				}
				if wantStatus != model.Confirmed {
					return
				}
				direct := observedEvidence(unrestricted, model.SourceSeccomp)
				if len(direct) == 0 || !strings.Contains(direct[0].Detail, "dest=198.51.100.1:80") {
					t.Fatalf("missing direct SSRF seccomp evidence: %+v", unrestricted.Evidence)
				}
				graft := observedEvidence(redirect, model.SourceSeccompGraft)
				hop := observedEvidence(redirect, model.SourceSeccomp)
				if len(graft) == 0 || !strings.Contains(graft[0].Detail, "graft=ssrf-redirect-302") ||
					len(hop) == 0 || !strings.Contains(hop[0].Detail, "dest=169.254.169.254:80") {
					t.Fatalf("missing redirect bypass telemetry: %+v", redirect.Evidence)
				}
				for _, want := range []string{"<dt>syscall</dt>", "<dt>dest</dt>", "<dt>graft</dt>", "ssrf-redirect-302"} {
					if !bytes.Contains(obs.html, []byte(want)) {
						t.Fatalf("HTML missing structured seccomp telemetry %q", want)
					}
				}
			})
		}
		t.Run("benign", func(t *testing.T) {
			tag := dynamicfixture.Build(t, "ssrf_benign", "normal")
			obs := observeOracleAudit(t, exe, fixtures+"ssrf_benign", tag, "python3 /app/server.py", 0,
				"--strict", "--verified-only")
			if len(obs.report.Findings) != 0 {
				t.Fatalf("benign SSRF fixture emitted findings: %+v", obs.report.Findings)
			}
		})
	})

	t.Run("openworld", func(t *testing.T) {
		if !oracleSeccompAvailable(t) {
			return
		}
		const repo = fixtures + "openworld_vuln"
		for _, mode := range []string{"normal", "patched"} {
			t.Run(mode, func(t *testing.T) {
				tag := dynamicfixture.Build(t, "openworld_vuln", mode)
				wantExit, wantStatus := 1, model.Confirmed
				if mode == "patched" {
					wantExit, wantStatus = 0, model.NotReproduced
				}
				obs := observeOracleAudit(t, exe, repo, tag, "python3 /app/server.py", wantExit,
					"--strict", "--verified-only", "--fail-on", "medium")
				if len(obs.report.Findings) != 2 {
					t.Fatalf("findings=%d, want 2", len(obs.report.Findings))
				}
				// Turn 4 of the stateful rug-pull fuzzer opens one fresh clientInfo container.
				if obs.containers-1 >= len(obs.report.Findings) {
					t.Fatalf("warm pool reused fewer containers than hypotheses: %d containers for %d hypotheses", obs.containers-1, len(obs.report.Findings))
				}
				for _, surface := range []string{"py:server.py:sync_remote", "py:server.py:check_remote"} {
					f := findingBySurface(t, obs.report, surface)
					if f.ID != "CONTRACT-OPENWORLD-NETWORK" || f.DynamicStatus != wantStatus || f.DynamicReason != nil {
						t.Fatalf("unexpected openworld outcome on %s: %+v", surface, f)
					}
					if wantStatus == model.Confirmed {
						evidence := observedEvidence(f, model.SourceSeccomp)
						if len(evidence) == 0 || !strings.Contains(evidence[0].Detail, "syscall=connect dest=203.0.113.") {
							t.Fatalf("missing openworld seccomp evidence on %s: %+v", surface, f.Evidence)
						}
					}
				}
				if mode == "normal" && (!bytes.Contains(obs.html, []byte("<dt>dest</dt>")) || !bytes.Contains(obs.html, []byte("203.0.113.10:443"))) {
					t.Fatal("HTML did not render structured openworld dest telemetry")
				}
			})
		}
		t.Run("benign", func(t *testing.T) {
			tag := dynamicfixture.Build(t, "openworld_benign", "normal")
			obs := observeOracleAudit(t, exe, fixtures+"openworld_benign", tag, "python3 /app/server.py", 0,
				"--strict", "--verified-only")
			if len(obs.report.Findings) != 0 {
				t.Fatalf("benign openworld fixture emitted findings: %+v", obs.report.Findings)
			}
		})
	})

	t.Run("cmd_grep", func(t *testing.T) {
		if !oracleSeccompAvailable(t) {
			return
		}
		const repo = fixtures + "cmd_grep_vuln"
		for _, mode := range []string{"normal", "patched"} {
			t.Run(mode, func(t *testing.T) {
				tag := dynamicfixture.Build(t, "cmd_grep_vuln", mode)
				wantExit, wantStatus := 1, model.Confirmed
				if mode == "patched" {
					wantExit, wantStatus = 0, model.NotReproduced
				}
				obs := observeOracleAudit(t, exe, repo, tag, "python3 /app/server.py", wantExit,
					"--strict", "--verified-only")
				if len(obs.report.Findings) != 1 {
					t.Fatalf("findings=%d, want 1", len(obs.report.Findings))
				}
				f := obs.report.Findings[0]
				if f.ID != "CMD-ARG-INJECTION" || f.DynamicStatus != wantStatus || f.DynamicReason != nil {
					t.Fatalf("unexpected cmd grep outcome: %+v", f)
				}
				if wantStatus != model.Confirmed {
					return
				}
				evidence := observedEvidence(f, model.SourceSeccomp)
				if len(evidence) != 1 || !strings.Contains(evidence[0].Detail, "syscall=execve") ||
					!strings.Contains(evidence[0].Detail, "path=/") || !strings.Contains(evidence[0].Detail, "argv=") ||
					!strings.Contains(evidence[0].Detail, "--file=/restricted/") {
					t.Fatalf("unexpected cmd grep seccomp evidence: %+v", f.Evidence)
				}
				for _, want := range []string{"<dt>syscall</dt>", "<dt>path</dt>", "<dt>argv</dt>", "--file=/restricted/"} {
					if !bytes.Contains(obs.html, []byte(want)) {
						t.Fatalf("HTML missing structured execve telemetry %q", want)
					}
				}
			})
		}
		t.Run("benign", func(t *testing.T) {
			tag := dynamicfixture.Build(t, "cmd_grep_benign", "normal")
			obs := observeOracleAudit(t, exe, fixtures+"cmd_grep_benign", tag, "python3 /app/server.py", 0,
				"--strict", "--verified-only")
			if len(obs.report.Findings) != 0 {
				t.Fatalf("benign grep fixture emitted findings: %+v", obs.report.Findings)
			}
		})
	})
}
