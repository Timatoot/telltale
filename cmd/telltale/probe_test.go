package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Timatoot/telltale/internal/config"
	"github.com/Timatoot/telltale/internal/model"
	"github.com/Timatoot/telltale/internal/probe"
)

func newProbeServer(t *testing.T, primaryPath string, handler func(w http.ResponseWriter, r *http.Request, method string, auth string)) *httptest.Server {
	t.Helper()
	if primaryPath == "" {
		primaryPath = "/"
	}
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != primaryPath {
			http.NotFound(w, r)
			return
		}
		expectedHost := strings.TrimPrefix(srv.URL, "http://")
		if r.Host != expectedHost {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusMisdirectedRequest)
			_, _ = io.WriteString(w, `{"error":"misdirected host"}`)
			return
		}
		if origin := r.Header.Get("Origin"); origin != "" && origin != "http://"+expectedHost {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			_, _ = io.WriteString(w, `{"error":"forbidden origin"}`)
			return
		}
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, "read", http.StatusBadRequest)
			return
		}
		var envelope struct {
			Method string `json:"method"`
		}
		if err := json.Unmarshal(body, &envelope); err != nil {
			http.Error(w, "bad json", http.StatusBadRequest)
			return
		}
		handler(w, r, envelope.Method, r.Header.Get("Authorization"))
	}))
	t.Cleanup(srv.Close)
	return srv
}

func writeProbeRPC(w http.ResponseWriter, body string) {
	w.Header().Set("Content-Type", "application/json")
	_, _ = io.WriteString(w, body)
}

func readTestFile(t *testing.T, path string) []byte {
	t.Helper()
	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		t.Fatalf("open output dir: %v", err)
	}
	defer func() { _ = root.Close() }()
	data, err := root.ReadFile(filepath.Base(path))
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return data
}

func TestProbeCLIHelp(t *testing.T) {
	t.Parallel()
	for _, args := range [][]string{{"help", "probe"}, {"probe", "--help"}, {"probe", "-h"}} {
		var stdout, stderr bytes.Buffer
		code := run(args, &stdout, &stderr)
		if code != exitPass || stderr.Len() != 0 {
			t.Fatalf("run(%v) exit=%d stderr=%q", args, code, stderr.String())
		}
		for _, want := range []string{"Usage: telltale probe <url> [flags]", "-token-a", "-token-b", "-active-conformance", "-probe-budget", "-task-tool", "-task-sample-count", "-elicitation-tool"} {
			if !strings.Contains(stdout.String(), want) {
				t.Fatalf("run(%v) help missing %q:\n%s", args, want, stdout.String())
			}
		}
	}

	var stdout, stderr bytes.Buffer
	if code := run([]string{"--help"}, &stdout, &stderr); code != exitPass || !strings.Contains(stdout.String(), "telltale probe <url> [flags]") {
		t.Fatalf("top-level help exit=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
	}
}

func TestProbeCLITaskFlagsWiredAndValidated(t *testing.T) {
	t.Parallel()
	var captured probe.Config
	runner := func(_ context.Context, cfg probe.Config) (*probe.Result, error) {
		captured = cfg
		builder := &probe.ProbeReportBuilder{Endpoint: cfg.Endpoint, ProtocolEra: model.Era20260728}
		return &probe.Result{Report: builder.Build(model.Policy{FailOn: cfg.Policy.FailOn})}, nil
	}
	var stdout, stderr bytes.Buffer
	code := runProbeWith([]string{
		"probe", "https://example.test/mcp",
		"--task-tool", "safe_read", "--task-sample-count", "12", "--elicitation-tool", "safe_elicit", "--active-conformance",
	}, &stdout, &stderr, runner)
	if code != exitPass || stderr.Len() != 0 {
		t.Fatalf("exit=%d stderr=%q", code, stderr.String())
	}
	if captured.TaskTool != "safe_read" || captured.TaskSampleCount != 12 || captured.ElicitationTool != "safe_elicit" || !captured.ActiveConformance {
		t.Fatalf("captured probe config task fields = tool %q count %d elicit %q active %t",
			captured.TaskTool, captured.TaskSampleCount, captured.ElicitationTool, captured.ActiveConformance)
	}

	var badOut, badErr bytes.Buffer
	if code := run([]string{"probe", "https://example.test/mcp", "--task-sample-count", "9"}, &badOut, &badErr); code != exitFatalError ||
		!strings.Contains(badErr.String(), "between 10 and 30") {
		t.Fatalf("invalid task sample count exit=%d stderr=%q", code, badErr.String())
	}
}

func TestProbeCLIInvalidArgumentsExit2WithoutLeakingTokens(t *testing.T) {
	t.Parallel()
	const secret = "synthetic-token-secret"
	tests := []struct {
		name string
		args []string
	}{
		{name: "missing URL", args: []string{"probe"}},
		{name: "bad scheme", args: []string{"probe", "ftp://example.test"}},
		{name: "invalid era", args: []string{"probe", "https://example.test", "--era", "bad"}},
		{name: "empty token", args: []string{"probe", "https://example.test", "--token-a", ""}},
		{name: "token B without A", args: []string{"probe", "https://example.test", "--token-b", secret}},
		{name: "mutually exclusive token", args: []string{"probe", "https://example.test", "--token-a", secret, "--token-a-env", "HOME"}},
		{name: "unknown flag", args: []string{"probe", "https://example.test", "--unknown"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := run(tc.args, &stdout, &stderr)
			if code != exitFatalError || stdout.Len() != 0 || stderr.Len() == 0 {
				t.Fatalf("run(%v) exit=%d stdout=%q stderr=%q", tc.args, code, stdout.String(), stderr.String())
			}
			if strings.Contains(stderr.String(), secret) {
				t.Fatalf("stderr leaked token: %q", stderr.String())
			}
		})
	}
}

func TestProbeCLIDiscoveryPublishesReports(t *testing.T) {
	t.Parallel()
	const tokenA = "token-alpha-123"
	var sawAuth atomic.Value
	srv := newProbeServer(t, "/mcp", func(w http.ResponseWriter, r *http.Request, method, auth string) {
		if auth == "Bearer "+tokenA {
			sawAuth.Store(auth)
		}
		if method != "server/discover" && method != "tools/list" &&
			method != "prompts/list" && method != "resources/list" && method != "resources/templates/list" &&
			method != "resources/read" &&
			method != "skills/list" && method != "tasks/list" && method != "tasks/result" {
			writeInvalid := func() {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusBadRequest)
				_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"error":{"code":-32020,"message":"header mismatch"}}`)
			}
			if method == "tools/call" {
				writeInvalid()
				return
			}
			t.Errorf("method = %q", method)
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if r.Header.Get("MCP-Protocol-Version") != "2026-07-28" || r.Header.Get("Mcp-Method") != method {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"error":{"code":-32020,"message":"header mismatch"}}`)
			return
		}
		for key, values := range r.Header {
			if strings.HasPrefix(strings.ToLower(key), "mcp-param-") {
				valid := len(values) == 1 && strings.HasPrefix(values[0], "=?base64?") && strings.HasSuffix(values[0], "?=")
				if valid {
					_, err := base64.StdEncoding.DecodeString(strings.TrimSuffix(strings.TrimPrefix(values[0], "=?base64?"), "?="))
					valid = err == nil
				}
				if !valid {
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(http.StatusBadRequest)
					_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"error":{"code":-32020,"message":"header mismatch"}}`)
					return
				}
			}
		}
		switch method {
		case "tools/list":
			writeProbeRPC(w, `{"jsonrpc":"2.0","id":1,"result":{"tools":[]}}`)
		case "prompts/list":
			writeProbeRPC(w, `{"jsonrpc":"2.0","id":1,"result":{"prompts":[]}}`)
		case "resources/list":
			writeProbeRPC(w, `{"jsonrpc":"2.0","id":1,"result":{"resources":[]}}`)
		case "resources/templates/list":
			writeProbeRPC(w, `{"jsonrpc":"2.0","id":1,"result":{"resourceTemplates":[]}}`)
		case "resources/read":
			writeProbeRPC(w, `{"jsonrpc":"2.0","id":1,"error":{"code":-32602,"message":"resource not found"}}`)
		case "skills/list":
			writeProbeRPC(w, `{"jsonrpc":"2.0","id":1,"result":{"skills":[]}}`)
		case "tasks/list", "tasks/result":
			writeProbeRPC(w, `{"jsonrpc":"2.0","id":1,"error":{"code":-32601,"message":"method not found"}}`)
		default:
			writeProbeRPC(w, `{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2026-07-28","capabilities":{}}}`)
		}
	})
	outDir := t.TempDir()
	jsonPath := filepath.Join(outDir, "report.json")
	sarifPath := filepath.Join(outDir, "report.sarif")
	htmlPath := filepath.Join(outDir, "report.html")
	var stdout, stderr bytes.Buffer
	code := run([]string{
		"probe", srv.URL + "/mcp?token=drop-from-display",
		"--allow-private-target", "--no-color", "--token-a", tokenA,
		"--json", jsonPath, "--sarif", sarifPath, "--html", htmlPath,
	}, &stdout, &stderr)
	if code != exitPass || stderr.Len() != 0 {
		t.Fatalf("exit=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
	}
	if auth, _ := sawAuth.Load().(string); auth != "Bearer "+tokenA {
		t.Fatalf("server auth = %q", auth)
	}
	raw := readTestFile(t, jsonPath)
	var scan model.ScanReport
	if err := json.Unmarshal(raw, &scan); err != nil {
		t.Fatal(err)
	}
	wantEndpoint := strings.TrimSuffix(srv.URL, "/") + "/mcp"
	if scan.SchemaVersion != "1.3" || scan.Target.Mode != "probe" || scan.Target.Endpoint != wantEndpoint ||
		scan.Target.ProtocolEra != model.Era20260728 || scan.Target.RepoName != "" ||
		scan.Summary.AnalysisExitCode != 0 || len(scan.Findings) != 0 || !scan.Summary.CoverageComplete {
		t.Fatalf("unexpected probe report: %s", raw)
	}
	if bytes.Contains(raw, []byte("drop-from-display")) || bytes.Contains(raw, []byte(tokenA)) {
		t.Fatalf("report leaked query or token: %s", raw)
	}
	if !strings.Contains(stdout.String(), "telltale probe: endpoint="+wantEndpoint) ||
		!strings.Contains(stdout.String(), "era=2026-07-28") ||
		!strings.Contains(stdout.String(), "findings=0 status=pass") {
		t.Fatalf("unexpected terminal output: %q", stdout.String())
	}
	for _, path := range []string{sarifPath, htmlPath} {
		data := readTestFile(t, path)
		if len(data) == 0 {
			t.Fatalf("empty artifact %s", path)
		}
		if bytes.Contains(data, []byte(tokenA)) {
			t.Fatalf("artifact %s leaked token", path)
		}
	}
}

func TestProbeCLILegacyFallbackAndStrictInconclusive(t *testing.T) {
	t.Parallel()
	t.Run("legacy fallback", func(t *testing.T) {
		t.Parallel()
		srv := newProbeServer(t, "/", func(w http.ResponseWriter, r *http.Request, method, auth string) {
			switch method {
			case "server/discover":
				w.WriteHeader(http.StatusNotFound)
			case "initialize":
				w.Header().Set("Mcp-Session-Id", "legacy-session")
				writeProbeRPC(w, `{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-11-25"}}`)
			case "tools/list":
				writeProbeRPC(w, `{"jsonrpc":"2.0","id":1,"result":{"tools":[]}}`)
			case "prompts/list":
				writeProbeRPC(w, `{"jsonrpc":"2.0","id":1,"result":{"prompts":[]}}`)
			case "resources/templates/list":
				writeProbeRPC(w, `{"jsonrpc":"2.0","id":1,"result":{"resourceTemplates":[]}}`)
			case "skills/list":
				writeProbeRPC(w, `{"jsonrpc":"2.0","id":1,"error":{"code":-32601,"message":"method not found"}}`)
			default:
				t.Errorf("unexpected method %q", method)
			}
		})
		dir := t.TempDir()
		out := filepath.Join(dir, "report.json")
		var stdout, stderr bytes.Buffer
		code := run([]string{"probe", srv.URL, "--allow-private-target", "--strict", "--json", out}, &stdout, &stderr)
		if code != exitPass || stderr.Len() != 0 {
			t.Fatalf("exit=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
		}
		data := readTestFile(t, out)
		var scan model.ScanReport
		if err := json.Unmarshal(data, &scan); err != nil {
			t.Fatal(err)
		}
		if scan.Target.ProtocolEra != model.Era20251125 || scan.Summary.AnalysisExitCode != 0 ||
			!scan.Summary.CoverageComplete {
			t.Fatalf("unexpected fallback report: %s", data)
		}
	})

	t.Run("strict exits 3 on malformed response", func(t *testing.T) {
		t.Parallel()
		srv := newProbeServer(t, "/", func(w http.ResponseWriter, r *http.Request, method, auth string) {
			writeProbeRPC(w, `not-json`)
		})
		for _, strict := range []bool{false, true} {
			dir := t.TempDir()
			out := filepath.Join(dir, "report.json")
			args := []string{"probe", srv.URL, "--allow-private-target", "--json", out}
			want := exitPass
			if strict {
				args = append(args, "--strict")
				want = 3
			}
			var stdout, stderr bytes.Buffer
			if code := run(args, &stdout, &stderr); code != want || stderr.Len() != 0 {
				t.Fatalf("strict=%t exit=%d want=%d stdout=%q stderr=%q", strict, code, want, stdout.String(), stderr.String())
			}
			data := readTestFile(t, out)
			var scan model.ScanReport
			if err := json.Unmarshal(data, &scan); err != nil {
				t.Fatal(err)
			}
			if scan.Summary.AnalysisExitCode != want || scan.Summary.CoverageComplete || len(scan.Findings) != 0 {
				t.Fatalf("strict=%t report summary=%+v", strict, scan.Summary)
			}
		}
	})
}

func TestProbeCLIPolicyPrecedenceAndTokenRedaction(t *testing.T) {
	const tokenA = "tok-alpha-secret"
	var tokenB = strings.Join([]string{"headerPart", "payloadPart", "signaturePart12345"}, ".")
	buildResult := func(tokens ...string) *probe.Result {
		var details strings.Builder
		for _, token := range tokens {
			details.WriteString(token)
			details.WriteByte(' ')
		}
		builder := &probe.ProbeReportBuilder{
			Endpoint: "https://probe.example.test/mcp", ProtocolEra: model.Era20260728,
			Results: []probe.CheckResult{{
				Name: "fixture", CheckID: "HTTP-99", Status: probe.StatusCompleted,
				Findings: []model.Finding{{
					ID: "HTTP-FIXTURE", Severity: model.High, Title: "token " + tokenA,
					Summary: "summary " + tokenB, Remediation: "rotate " + tokenA,
					Mappings: model.Mappings{CWE: []string{"CWE-200"}, OWASP: []string{"MCP07"}, CheckID: "HTTP-99"},
					Evidence: []model.EvidenceItem{{
						Kind: model.EvidenceObserved, Source: model.SourceRawProbe,
						Detail: "observed " + details.String(), RedactedExcerpt: details.String(),
					}},
				}},
			}},
		}
		return &probe.Result{Report: builder.Build(model.Policy{FailOn: "high"})}
	}
	fakeRunner := func(ctx context.Context, cfg probe.Config) (*probe.Result, error) {
		return buildResult(cfg.TokenA, cfg.TokenB), nil
	}

	outDir := t.TempDir()
	jsonPath := filepath.Join(outDir, "report.json")
	sarifPath := filepath.Join(outDir, "report.sarif")
	htmlPath := filepath.Join(outDir, "report.html")
	var stdout, stderr bytes.Buffer
	code := runProbeWith([]string{
		"probe", "https://probe.example.test/mcp", "--no-color",
		"--token-a", tokenA, "--token-b", tokenB,
		"--json", jsonPath, "--sarif", sarifPath, "--html", htmlPath,
	}, &stdout, &stderr, fakeRunner)
	if code != 1 || stderr.Len() != 0 {
		t.Fatalf("exit=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
	}
	secretsCfg, err := config.Parse([]string{
		"probe", "https://probe.example.test/mcp",
		"--token-a", tokenA, "--token-b", tokenB,
	})
	if err != nil {
		t.Fatal(err)
	}
	outputs := [][]byte{stdout.Bytes()}
	for _, path := range []string{jsonPath, sarifPath, htmlPath} {
		outputs = append(outputs, readTestFile(t, path))
	}
	for i, data := range outputs {
		for _, secret := range secretsCfg.RedactedProbeSecrets() {
			if bytes.Contains(data, []byte(secret)) {
				t.Fatalf("output %d leaked secret variant %q", i, secret)
			}
		}
		if !bytes.Contains(data, []byte("REDACTED")) {
			t.Fatalf("output %d did not apply token redaction", i)
		}
	}

	t.Run("fail-closed abort exits 2 without artifacts", func(t *testing.T) {
		dir := t.TempDir()
		dest := filepath.Join(dir, "report.json")
		var stdout, stderr bytes.Buffer
		code := runProbeWith([]string{
			"probe", "https://probe.example.test/mcp", "--token-a", "schema_version", "--json", dest,
		}, &stdout, &stderr, func(context.Context, probe.Config) (*probe.Result, error) {
			builder := &probe.ProbeReportBuilder{Endpoint: "https://probe.example.test/mcp", ProtocolEra: model.Era20260728}
			return &probe.Result{Report: builder.Build(model.Policy{})}, nil
		})
		if code != exitFatalError || stdout.Len() != 0 ||
			!strings.Contains(stderr.String(), "sensitive value present in report") {
			t.Fatalf("exit=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
		}
		if strings.Contains(stderr.String(), "schema_version") {
			t.Fatalf("stderr leaked colliding token: %q", stderr.String())
		}
		entries, err := os.ReadDir(dir)
		if err != nil || len(entries) != 0 {
			t.Fatalf("artifacts published on fail-closed abort: %v %v", entries, err)
		}
	})

	t.Run("stderr fatal diagnostic is redacted", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		encoded := "dG9rLWFscGhhLXNlY3JldA==" // base64.StdEncoding(tokenA)
		code := runProbeWith([]string{
			"probe", "https://probe.example.test/mcp", "--token-a", tokenA,
		}, &stdout, &stderr, func(context.Context, probe.Config) (*probe.Result, error) {
			return nil, errors.New("runner failed for " + tokenA + " and " + encoded)
		})
		if code != exitFatalError || stdout.Len() != 0 || !strings.Contains(stderr.String(), "REDACTED") ||
			strings.Contains(stderr.String(), tokenA) || strings.Contains(stderr.String(), encoded) {
			t.Fatalf("exit=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
		}
	})

	t.Run("publication failure rolls back partial artifacts", func(t *testing.T) {
		dir := t.TempDir()
		jsonPath := filepath.Join(dir, "report.json")
		var stdout, stderr bytes.Buffer
		code := runProbeWith([]string{
			"probe", "https://probe.example.test/mcp", "--json", jsonPath,
			"--sarif", filepath.Join(dir, "missing", "report.sarif"),
		}, &stdout, &stderr, fakeRunner)
		if code != exitFatalError || stdout.Len() != 0 || !strings.Contains(stderr.String(), "write sarif report") {
			t.Fatalf("exit=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
		}
		entries, err := os.ReadDir(dir)
		if err != nil || len(entries) != 0 {
			t.Fatalf("partial artifacts left behind: %v %v", entries, err)
		}
	})
}

func TestProbeCLIH2StdioWiring(t *testing.T) {
	t.Parallel()
	var captured probe.Config
	runner := func(_ context.Context, cfg probe.Config) (*probe.Result, error) {
		captured = cfg
		builder := &probe.ProbeReportBuilder{Endpoint: cfg.Endpoint, ProtocolEra: "2027-draft"}
		return &probe.Result{Report: builder.Build(model.Policy{FailOn: cfg.Policy.FailOn, Strict: cfg.Policy.Strict})}, nil
	}
	var stdout, stderr bytes.Buffer
	code := runProbeWith([]string{
		"probe", "--h2-stdio", "--image", "localhost/mcp-h2:v1",
		"--run-cmd", "python -u server.py --bind {workspace}",
		"--target-env", "API_KEY=super-secret-h2-value",
		"--target-env", "MODE=prod-mode",
		"--timeout", "3s", "--probe-budget", "20s", "--strict",
	}, &stdout, &stderr, runner)
	if code != exitPass || stderr.Len() != 0 {
		t.Fatalf("exit=%d stderr=%q", code, stderr.String())
	}
	if !captured.H2Stdio || captured.UnsafeHostStdio || captured.Image != "localhost/mcp-h2:v1" ||
		captured.Endpoint != "h2-stdio://stdio" || captured.TargetURL != "http://h2-stdio.local/mcp" ||
		captured.RequestTimeout != 3*time.Second || captured.ProbeBudget != 20*time.Second ||
		!captured.Policy.Strict {
		t.Fatalf("captured podman h2 config = %+v", captured)
	}
	if len(captured.RunCmdArgv) != 5 || captured.RunCmdArgv[0] != "python" || captured.RunCmdArgv[4] != "/workspace" {
		t.Fatalf("captured RunCmdArgv = %q", captured.RunCmdArgv)
	}
	if len(captured.TargetEnv) != 2 || captured.TargetEnv[0].Key != "API_KEY" ||
		captured.TargetEnv[0].Value != "super-secret-h2-value" || captured.TargetEnv[1].Key != "MODE" {
		t.Fatalf("captured TargetEnv = %+v", captured.TargetEnv)
	}

	var unsafeOut, unsafeErr bytes.Buffer
	code = runProbeWith([]string{
		"probe", "--unsafe-host-stdio", "--stdio-cmd", "python -u server.py",
	}, &unsafeOut, &unsafeErr, runner)
	if code != exitPass || unsafeErr.Len() != 0 {
		t.Fatalf("unsafe host exit=%d stderr=%q", code, unsafeErr.String())
	}
	if !captured.H2Stdio || !captured.UnsafeHostStdio ||
		len(captured.StdioCmdArgv) != 3 || captured.StdioCmdArgv[0] != "python" ||
		captured.StdioCmdArgv[2] != "server.py" {
		t.Fatalf("captured host h2 config = %+v", captured)
	}
}

func TestProbeCLIH2StdioInvalidArgumentsAndTargetEnvRedaction(t *testing.T) {
	t.Parallel()
	var stdout, stderr bytes.Buffer
	if code := run([]string{"probe", "--h2-stdio"}, &stdout, &stderr); code != exitFatalError ||
		!strings.Contains(stderr.String(), "--image") {
		t.Fatalf("missing h2 image exit=%d stderr=%q", code, stderr.String())
	}

	const secret = "super-secret-env-value"
	var redactOut, redactErr bytes.Buffer
	code := runProbeWith([]string{
		"probe", "--h2-stdio", "--image", "localhost/mcp-h2:v1",
		"--target-env", "API_KEY=" + secret, "--target-env", "MODE=prod-mode",
	}, &redactOut, &redactErr, func(context.Context, probe.Config) (*probe.Result, error) {
		return nil, errors.New("runner failed for " + secret + " and prod-mode")
	})
	if code != exitFatalError || redactOut.Len() != 0 || !strings.Contains(redactErr.String(), "REDACTED") ||
		strings.Contains(redactErr.String(), secret) || strings.Contains(redactErr.String(), "prod-mode") {
		t.Fatalf("exit=%d stdout=%q stderr=%q", code, redactOut.String(), redactErr.String())
	}
}

func TestProbeCLIWrongAudTokenWiringAndRedaction(t *testing.T) {
	t.Parallel()
	const wrongAud = "wrong-aud-token-secret-123"

	var captured probe.Config
	runner := func(_ context.Context, cfg probe.Config) (*probe.Result, error) {
		captured = cfg
		builder := &probe.ProbeReportBuilder{Endpoint: cfg.Endpoint, ProtocolEra: model.Era20260728}
		return &probe.Result{Report: builder.Build(model.Policy{FailOn: cfg.Policy.FailOn})}, nil
	}
	var stdout, stderr bytes.Buffer
	code := runProbeWith([]string{
		"probe", "https://example.test/mcp",
		"--wrong-aud-token", wrongAud,
	}, &stdout, &stderr, runner)
	if code != exitPass || stderr.Len() != 0 {
		t.Fatalf("wrong-aud wiring exit=%d stderr=%q", code, stderr.String())
	}
	if captured.WrongAudToken != wrongAud {
		t.Fatalf("captured WrongAudToken = %q, want %q", captured.WrongAudToken, wrongAud)
	}

	encoded := base64.StdEncoding.EncodeToString([]byte(wrongAud))
	var fatalOut, fatalErr bytes.Buffer
	code = runProbeWith([]string{
		"probe", "https://example.test/mcp",
		"--wrong-aud-token", wrongAud,
	}, &fatalOut, &fatalErr, func(context.Context, probe.Config) (*probe.Result, error) {
		return nil, errors.New("runner failed for " + wrongAud + " and " + encoded)
	})
	if code != exitFatalError || fatalOut.Len() != 0 || !strings.Contains(fatalErr.String(), "REDACTED") ||
		strings.Contains(fatalErr.String(), wrongAud) || strings.Contains(fatalErr.String(), encoded) {
		t.Fatalf("wrong-aud stderr redaction exit=%d stdout=%q stderr=%q", code, fatalOut.String(), fatalErr.String())
	}

	t.Run("fail-closed abort on wrong-aud collision exits 2 without artifacts", func(t *testing.T) {
		dir := t.TempDir()
		dest := filepath.Join(dir, "report.json")
		var out, errBuf bytes.Buffer
		code := runProbeWith([]string{
			"probe", "https://example.test/mcp", "--wrong-aud-token", "schema_version", "--json", dest,
		}, &out, &errBuf, func(context.Context, probe.Config) (*probe.Result, error) {
			builder := &probe.ProbeReportBuilder{Endpoint: "https://example.test/mcp", ProtocolEra: model.Era20260728}
			return &probe.Result{Report: builder.Build(model.Policy{})}, nil
		})
		if code != exitFatalError || out.Len() != 0 ||
			!strings.Contains(errBuf.String(), "sensitive value present in report") ||
			strings.Contains(errBuf.String(), "schema_version") {
			t.Fatalf("wrong-aud fail-closed exit=%d stdout=%q stderr=%q", code, out.String(), errBuf.String())
		}
		entries, err := os.ReadDir(dir)
		if err != nil || len(entries) != 0 {
			t.Fatalf("artifacts published on wrong-aud fail-closed abort: %v %v", entries, err)
		}
	})

	t.Run("mutually exclusive flags exit 2 without leaking token", func(t *testing.T) {
		var out, errBuf bytes.Buffer
		code := run([]string{
			"probe", "https://example.test/mcp",
			"--wrong-aud-token", wrongAud,
			"--wrong-aud-token-env", "HOME",
		}, &out, &errBuf)
		if code != exitFatalError || out.Len() != 0 ||
			!strings.Contains(errBuf.String(), "mutually exclusive") ||
			strings.Contains(errBuf.String(), wrongAud) {
			t.Fatalf("wrong-aud mutual exclusion exit=%d stdout=%q stderr=%q", code, out.String(), errBuf.String())
		}
	})
}

func TestProbeCLIWebhookWiringAndValidation(t *testing.T) {
	t.Parallel()
	var stdout, stderr bytes.Buffer
	code := run([]string{
		"probe", "https://probe.example.test/mcp",
		"--webhook-listen", "127.0.0.1:0",
		"--webhook-callback-url", "https://127.0.0.1:0",
	}, &stdout, &stderr)
	if code != exitFatalError || !strings.Contains(stderr.String(), "--active-conformance") {
		t.Fatalf("webhook without active exit=%d stderr=%q", code, stderr.String())
	}

	var captured probe.Config
	runner := func(_ context.Context, cfg probe.Config) (*probe.Result, error) {
		captured = cfg
		builder := &probe.ProbeReportBuilder{Endpoint: cfg.Endpoint, ProtocolEra: model.Era20260728}
		return &probe.Result{Report: builder.Build(model.Policy{FailOn: cfg.Policy.FailOn})}, nil
	}
	var out, errBuf bytes.Buffer
	code = runProbeWith([]string{
		"probe", "https://probe.example.test/mcp", "--active-conformance",
		"--webhook-listen", "127.0.0.1:0",
		"--webhook-callback-url", "https://callback.example.test/hook",
		"--webhook-tls-cert", "cert.pem",
		"--webhook-tls-key", "key.pem",
	}, &out, &errBuf, runner)
	if code != exitPass || errBuf.Len() != 0 {
		t.Fatalf("webhook wiring exit=%d stderr=%q", code, errBuf.String())
	}
	if !captured.ActiveConformance || captured.WebhookListen != "127.0.0.1:0" ||
		captured.WebhookCallbackURL != "https://callback.example.test/hook" ||
		captured.WebhookTLSCert != "cert.pem" || captured.WebhookTLSKey != "key.pem" {
		t.Fatalf("captured webhook config = %+v", captured)
	}
}
