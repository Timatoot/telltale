package config

import (
	"encoding/base64"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestParseEvalDefaults(t *testing.T) {
	cfg, err := Parse([]string{"eval", "--image", "localhost/mcp:v1", "--eval-mode", "rug-pull"})
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	e := cfg.Eval
	if e == nil {
		t.Fatal("eval config missing")
	}
	if e.EvalMode != EvalModeRugPull || e.LLMProvider != LLMProviderOpenAI ||
		e.LLMBaseURL != "https://api.openai.com" || e.AllowLocalLLM || e.LLMModel != "" || e.LLMAPIKey != "" ||
		e.MaxTurns != 4 || e.MaxTokens != 50000 || e.MaxCandidates != 10 || e.Trials != 3 ||
		e.EvalBudget != 15*time.Minute || e.ReportPath != "" {
		t.Fatalf("unexpected eval defaults: %+v", e)
	}
	if cfg.Image != "localhost/mcp:v1" || cfg.Timeout != DefaultTimeout || cfg.SeccompMode != SeccompAuto ||
		cfg.FailOn != DefaultFailOn || cfg.Strict || cfg.VerifiedOnly || cfg.NoColor || cfg.JSONPath != "" ||
		cfg.SARIFPath != "" || cfg.HTMLPath != "" || cfg.RepoPath != "" || cfg.Probe != nil {
		t.Fatalf("unexpected shared defaults: %+v", cfg)
	}

	t.Setenv("TT_EVAL_DEFAULT_KEY", "sk-eval-default-key")
	cfg, err = Parse([]string{
		"eval", "--image", "localhost/mcp:v1", "--report", "scan.json",
		"--llm-model", "gpt-test", "--llm-api-key-env", "TT_EVAL_DEFAULT_KEY",
	})
	if err != nil {
		t.Fatalf("Parse default mode: %v", err)
	}
	if cfg.Eval == nil || cfg.Eval.EvalMode != EvalModeAll || cfg.Eval.LLMAPIKey != "sk-eval-default-key" {
		t.Fatalf("unexpected default-mode eval config: %+v", cfg.Eval)
	}
}

func TestParseEvalProviderDefaultsAndBaseURL(t *testing.T) {
	t.Parallel()
	keyFile := filepath.Join(t.TempDir(), "key.txt")
	if err := os.WriteFile(keyFile, []byte("sk-eval-base-url-test\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for provider, want := range map[string]string{
		LLMProviderOpenAI:    "https://api.openai.com",
		LLMProviderAnthropic: "https://api.anthropic.com",
		LLMProviderGemini:    "https://generativelanguage.googleapis.com",
	} {
		cfg, err := Parse([]string{
			"eval", "--image", "localhost/mcp:v1", "--eval-mode", "poison",
			"--llm-api-key-file", keyFile, "--llm-provider", provider, "--llm-model", "model-1",
		})
		if err != nil {
			t.Fatalf("provider %s: %v", provider, err)
		}
		if cfg.Eval.LLMProvider != provider || cfg.Eval.LLMBaseURL != want {
			t.Fatalf("provider %s: got %+v, want base %q", provider, cfg.Eval, want)
		}
	}
	cfg, err := Parse([]string{
		"eval", "--image", "localhost/mcp:v1", "--eval-mode", "poison",
		"--llm-api-key-file", keyFile, "--llm-model", "model-1",
		"--llm-base-url", "https://llm.example.test/v1/",
	})
	if err != nil {
		t.Fatalf("Parse explicit base URL: %v", err)
	}
	if cfg.Eval.LLMBaseURL != "https://llm.example.test/v1" {
		t.Fatalf("LLMBaseURL = %q", cfg.Eval.LLMBaseURL)
	}
}

func TestParseEvalHelp(t *testing.T) {
	t.Parallel()
	for _, args := range [][]string{
		{"help", "eval"}, {"eval", "--help"}, {"eval", "-h"}, {"eval", "--image", "localhost/mcp:v1", "--help"},
	} {
		cfg, err := Parse(args)
		if err != nil {
			t.Fatalf("Parse(%v): %v", args, err)
		}
		if cfg.Eval != nil || cfg.HelpText == "" {
			t.Fatalf("Parse(%v) help config = %+v", args, cfg)
		}
		for _, want := range []string{
			"Usage: telltale eval [flags]",
			"-report", "-image", "-eval-mode", "-llm-provider", "-llm-base-url", "-allow-local-llm",
			"-llm-model", "-llm-api-key-env", "-llm-api-key-file",
			"-max-turns", "(default 4)", "-max-tokens", "(default 50000)",
			"-max-candidates", "(default 10)", "-trials", "(default 3)",
			"-eval-budget", "(default 15m0s)", "-run-cmd", "-target-env", "-seccomp", "-timeout", "(default 30s)",
			"-json", "-sarif", "-html", "-no-color", "-fail-on", "-verified-only", "-strict",
		} {
			if !strings.Contains(cfg.HelpText, want) {
				t.Errorf("Parse(%v) help missing %q:\n%s", args, want, cfg.HelpText)
			}
		}
		if strings.Contains(cfg.HelpText, " -llm-api-key ") || strings.Contains(cfg.HelpText, "\n  -llm-api-key\n") {
			t.Errorf("help advertised forbidden literal --llm-api-key:\n%s", cfg.HelpText)
		}
	}
}

func TestParseEvalFlagsAndSharedOptions(t *testing.T) {
	t.Parallel()
	cfg, err := Parse([]string{
		"eval", "--eval-mode=rug-pull", "--image", "localhost/mcp:v1",
		"--llm-provider", "gemini", "--llm-base-url", "https://llm.example.test/v1/",
		"--max-turns", "8", "--max-tokens", "1000000", "--max-candidates", "50", "--trials", "10",
		"--eval-budget", "20m", "--timeout", "45s", "--seccomp", "require",
		"--run-cmd", `python3 server.py --root={workspace}`,
		"--json", "r.json", "--sarif", "r.sarif", "--html", "r.html",
		"--no-color", "--fail-on", "medium", "--verified-only", "--strict",
	})
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	e := cfg.Eval
	if e == nil || e.EvalMode != "rug-pull" || e.LLMProvider != "gemini" ||
		e.LLMBaseURL != "https://llm.example.test/v1" ||
		e.MaxTurns != 8 || e.MaxTokens != 1000000 || e.MaxCandidates != 50 || e.Trials != 10 ||
		e.EvalBudget != 20*time.Minute || e.LLMModel != "" || e.LLMAPIKey != "" {
		t.Fatalf("unexpected eval flags: %+v", e)
	}
	if cfg.Image != "localhost/mcp:v1" || cfg.Timeout != 45*time.Second || cfg.SeccompMode != SeccompRequire ||
		cfg.FailOn != "medium" || !cfg.NoColor || !cfg.VerifiedOnly || !cfg.Strict ||
		cfg.JSONPath != "r.json" || cfg.SARIFPath != "r.sarif" || cfg.HTMLPath != "r.html" {
		t.Fatalf("unexpected shared flags: %+v", cfg)
	}
	if !cfg.HasWorkspaceClaim || !slices.Equal(cfg.RunCmdArgv, []string{"python3", "server.py", "--root=/workspace"}) {
		t.Fatalf("run-cmd workspace handling failed: %+v", cfg)
	}
}

func TestParseEvalTargetEnvWorkspaceAndStubURL(t *testing.T) {
	t.Parallel()
	cfg, err := Parse([]string{
		"eval", "--eval-mode", "rug-pull", "--image", "localhost/mcp:v1",
		"--target-env", "BOUND={workspace}",
		"--target-env", "URL={stub_url}/api",
	})
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if !cfg.HasWorkspaceClaim || cfg.WorkspaceClaimSource != "target_env_workspace_placeholder" {
		t.Fatalf("workspace claim missing: %+v", cfg)
	}
	want := []EnvVar{{Key: "BOUND", Value: "/workspace"}, {Key: "URL", Value: StubLoopbackURL + "/api"}}
	if !slices.Equal(cfg.TargetEnv, want) {
		t.Fatalf("TargetEnv = %+v, want %+v", cfg.TargetEnv, want)
	}
	if err := ValidateTargetEnv(cfg.TargetEnv); err != nil {
		t.Fatalf("ValidateTargetEnv: %v", err)
	}
	if _, err := Parse([]string{
		"eval", "--eval-mode", "rug-pull", "--image", "localhost/mcp:v1", "--target-env", "LD_PRELOAD=/evil",
	}); err == nil || !strings.Contains(err.Error(), "forbidden environment key") {
		t.Fatalf("forbidden target-env error = %v", err)
	}
}

func TestParseEvalAPIKeySources(t *testing.T) {
	dir := t.TempDir()
	keyFile := filepath.Join(dir, "key.txt")
	if err := os.WriteFile(keyFile, []byte("sk-file-secret-123\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	emptyFile := filepath.Join(dir, "empty.txt")
	if err := os.WriteFile(emptyFile, []byte("\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	oversize := filepath.Join(dir, "big.txt")
	if err := os.WriteFile(oversize, []byte(strings.Repeat("k", maxLLMAPIKeyBytes+1)), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TT_EVAL_API_KEY", "sk-env-secret-456\r\n")
	t.Setenv("TT_EVAL_EMPTY_KEY", "")

	base := []string{"eval", "--image", "localhost/mcp:v1", "--eval-mode", "poison", "--llm-model", "model-1"}

	for _, tc := range []struct {
		name string
		args []string
		want string
	}{
		{name: "env", args: []string{"--llm-api-key-env", "TT_EVAL_API_KEY"}, want: "sk-env-secret-456"},
		{name: "file", args: []string{"--llm-api-key-file", keyFile}, want: "sk-file-secret-123"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := Parse(append(append([]string(nil), base...), tc.args...))
			if err != nil {
				t.Fatalf("Parse: %v", err)
			}
			if cfg.Eval.LLMAPIKey != tc.want {
				t.Fatalf("LLMAPIKey = %q, want %q", cfg.Eval.LLMAPIKey, tc.want)
			}
		})
	}

	localBase := append(append([]string(nil), base...), "--allow-local-llm", "--llm-base-url", "http://127.0.0.1:11434")
	if _, err := Parse(localBase); err != nil {
		t.Fatalf("allow-local loopback empty key rejected: %v", err)
	}
	if _, err := Parse(append(append([]string(nil), localBase...), "--llm-api-key-file", emptyFile)); err != nil {
		t.Fatalf("allow-local loopback empty key file rejected: %v", err)
	}
	if _, err := Parse(append(append([]string(nil), localBase...), "--llm-api-key-env", "TT_EVAL_EMPTY_KEY")); err != nil {
		t.Fatalf("allow-local loopback empty env key rejected: %v", err)
	}

	const literalValue = "example-literal-value-123"
	invalid := []struct {
		name        string
		args        []string
		errContains string
		notContains string
	}{
		{name: "literal flag", args: []string{"--llm-api-key", literalValue}, errContains: "--llm-api-key is not supported", notContains: literalValue},
		{name: "literal flag equals", args: []string{"--llm-api-key=" + literalValue}, errContains: "--llm-api-key is not supported", notContains: literalValue},
		{name: "mutually exclusive", args: []string{"--llm-api-key-env", "TT_EVAL_API_KEY", "--llm-api-key-file", keyFile}, errContains: "mutually exclusive", notContains: "sk-env-secret-456"},
		{name: "empty env name", args: []string{"--llm-api-key-env", ""}, errContains: "non-empty environment variable name"},
		{name: "unset env", args: []string{"--llm-api-key-env", "TT_EVAL_UNSET_KEY"}, errContains: "not set"},
		{name: "empty env without local", args: []string{"--llm-api-key-env", "TT_EVAL_EMPTY_KEY"}, errContains: "must not be empty"},
		{name: "empty file without local", args: []string{"--llm-api-key-file", emptyFile}, errContains: "must not be empty"},
		{name: "allow-local with remote default url missing key", args: []string{"--allow-local-llm"}, errContains: "LLM API key is required"},
		{name: "allow-local with remote default url empty env", args: []string{"--allow-local-llm", "--llm-api-key-env", "TT_EVAL_EMPTY_KEY"}, errContains: "must not be empty"},
		{name: "allow-local with explicit remote url empty file", args: []string{"--allow-local-llm", "--llm-base-url", "https://llm.example.com", "--llm-api-key-file", emptyFile}, errContains: "must not be empty"},
		{name: "empty file path", args: []string{"--llm-api-key-file", "  "}, errContains: "non-empty path"},
		{name: "missing file", args: []string{"--llm-api-key-file", filepath.Join(dir, "missing.txt")}, errContains: "cannot read API key file", notContains: filepath.Join(dir, "missing.txt")},
		{name: "oversize file", args: []string{"--llm-api-key-file", oversize}, errContains: "16 KiB"},
		{name: "missing key", args: nil, errContains: "LLM API key is required"},
	}
	for _, tc := range invalid {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Parse(append(append([]string(nil), base...), tc.args...))
			if err == nil || !strings.Contains(err.Error(), tc.errContains) {
				t.Fatalf("Parse error = %v, want substring %q", err, tc.errContains)
			}
			if tc.notContains != "" && strings.Contains(err.Error(), tc.notContains) {
				t.Fatalf("error leaked secret: %v", err)
			}
		})
	}
}

func TestRedactedEvalSecrets(t *testing.T) {
	dir := t.TempDir()
	key := "sk-eval/secret+123="
	keyFile := filepath.Join(dir, "key.txt")
	if err := os.WriteFile(keyFile, []byte(key+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Parse([]string{
		"eval", "--image", "localhost/mcp:v1", "--eval-mode", "poison",
		"--llm-model", "model-1", "--llm-api-key-file", keyFile,
	})
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	got := cfg.RedactedEvalSecrets()
	want := []string{
		key,
		base64.StdEncoding.EncodeToString([]byte(key)),
		base64.RawURLEncoding.EncodeToString([]byte(key)),
		url.QueryEscape(key),
	}
	if !slices.Equal(got, want) {
		t.Fatalf("RedactedEvalSecrets() = %q, want %q", got, want)
	}
	if len((Config{}).RedactedEvalSecrets()) != 0 {
		t.Fatal("audit config returned eval redaction secrets")
	}
	if _, err := Parse([]string{
		"eval", "--image", "localhost/mcp:v1", "--eval-mode", "poison",
		"--llm-model", "model-1", "--llm-api-key-env", "TT_EVAL_SHORT",
	}); err == nil {
		t.Fatal("expected short-key setup to fail without env")
	}
	t.Setenv("TT_EVAL_SHORT", "short")
	short, err := Parse([]string{
		"eval", "--image", "localhost/mcp:v1", "--eval-mode", "poison",
		"--llm-model", "model-1", "--llm-api-key-env", "TT_EVAL_SHORT",
	})
	if err != nil {
		t.Fatalf("Parse short key: %v", err)
	}
	if len(short.RedactedEvalSecrets()) != 0 {
		t.Fatalf("short key returned redaction variants: %q", short.RedactedEvalSecrets())
	}
}

func TestParseEvalBaseURLValidation(t *testing.T) {
	t.Parallel()
	keyFile := filepath.Join(t.TempDir(), "key.txt")
	if err := os.WriteFile(keyFile, []byte("sk-eval-url-test\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	valid := []struct {
		name       string
		baseURL    string
		allowLocal bool
		needKey    bool
		want       string
	}{
		{name: "remote https", baseURL: "https://llm.example.test/v1", allowLocal: false, needKey: true, want: "https://llm.example.test/v1"},
		{name: "loopback http allowed", baseURL: "http://127.0.0.1:11434", allowLocal: true, want: "http://127.0.0.1:11434"},
		{name: "localhost http allowed", baseURL: "http://localhost:8080/", allowLocal: true, want: "http://localhost:8080"},
		{name: "ipv6 loopback http allowed", baseURL: "http://[::1]:8080", allowLocal: true, want: "http://[::1]:8080"},
		{name: "loopback https allowed", baseURL: "https://localhost:8443", allowLocal: true, want: "https://localhost:8443"},
	}
	for _, tc := range valid {
		t.Run(tc.name, func(t *testing.T) {
			args := []string{
				"eval", "--image", "localhost/mcp:v1", "--eval-mode", "poison",
				"--allow-local-llm=" + boolString(tc.allowLocal), "--llm-model", "model-1",
				"--llm-base-url", tc.baseURL,
			}
			if tc.needKey {
				args = append(args, "--llm-api-key-file", keyFile)
			}
			cfg, err := Parse(args)
			if err != nil {
				t.Fatalf("Parse: %v", err)
			}
			if cfg.Eval.LLMBaseURL != tc.want {
				t.Fatalf("LLMBaseURL = %q, want %q", cfg.Eval.LLMBaseURL, tc.want)
			}
		})
	}

	invalid := []struct {
		name        string
		baseURL     string
		allowLocal  bool
		errContains string
	}{
		{name: "remote http", baseURL: "http://llm.example.test/v1", errContains: "https://"},
		{name: "loopback http without flag", baseURL: "http://127.0.0.1:11434", allowLocal: false, errContains: "allow-local-llm"},
		{name: "localhost http without flag", baseURL: "http://localhost:8080", allowLocal: false, errContains: "allow-local-llm"},
		{name: "127.0.0.2 http", baseURL: "http://127.0.0.2:8080", allowLocal: true, errContains: "https://"},
		{name: "127.0.0.2 https without flag", baseURL: "https://127.0.0.2:8443", allowLocal: false, errContains: "allow-local-llm"},
		{name: "mapped loopback https without flag", baseURL: "https://[::ffff:127.0.0.1]:8443", allowLocal: false, errContains: "allow-local-llm"},
		{name: "ftp scheme", baseURL: "ftp://llm.example.test", allowLocal: true, errContains: "https://"},
		{name: "userinfo", baseURL: "https://user@llm.example.test", allowLocal: true, errContains: "userinfo"},
		{name: "query", baseURL: "https://llm.example.test/v1?key=secret", allowLocal: true, errContains: "query"},
		{name: "fragment", baseURL: "https://llm.example.test/v1#frag", allowLocal: true, errContains: "fragment"},
		{name: "space", baseURL: "https://llm.example.test/ v1", allowLocal: true, errContains: "valid URL"},
		{name: "missing host", baseURL: "https:///v1", allowLocal: true, errContains: "valid URL"},
		{name: "empty", baseURL: "", allowLocal: true, errContains: "valid URL"},
	}
	for _, tc := range invalid {
		t.Run(tc.name, func(t *testing.T) {
			args := []string{
				"eval", "--image", "localhost/mcp:v1", "--eval-mode", "rug-pull",
				"--allow-local-llm=" + boolString(tc.allowLocal), "--llm-base-url", tc.baseURL,
			}
			_, err := Parse(args)
			if err == nil || !strings.Contains(err.Error(), tc.errContains) {
				t.Fatalf("Parse error = %v, want substring %q", err, tc.errContains)
			}
			if strings.Contains(err.Error(), "pass") || strings.Contains(err.Error(), "secret") {
				t.Fatalf("base URL error leaked components: %v", err)
			}
		})
	}
}

func TestParseEvalValidationErrors(t *testing.T) {
	t.Setenv("TT_EVAL_TEST_KEY", "sk-eval-validation-key")
	validBase := []string{"eval", "--image", "localhost/mcp:v1", "--eval-mode", "all", "--report", "scan.json", "--llm-model", "model-1", "--llm-api-key-env", "TT_EVAL_TEST_KEY"}

	tests := []struct {
		name        string
		args        []string
		errContains string
	}{
		{name: "missing image", args: []string{"eval", "--eval-mode", "rug-pull"}, errContains: "--image is required"},
		{name: "blank image", args: []string{"eval", "--eval-mode", "rug-pull", "--image", "  "}, errContains: "--image must not be empty"},
		{name: "dash image", args: []string{"eval", "--eval-mode", "rug-pull", "--image", "-local/image"}, errContains: "must not start with '-'"},
		{name: "invalid eval mode", args: []string{"eval", "--image", "img", "--eval-mode", "dance"}, errContains: "invalid --eval-mode"},
		{name: "missing report all", args: []string{"eval", "--image", "img", "--eval-mode", "all", "--llm-model", "m", "--llm-api-key-env", "TT_EVAL_TEST_KEY"}, errContains: "--report is required"},
		{name: "missing report escalate", args: []string{"eval", "--image", "img", "--eval-mode", "escalate", "--llm-model", "m", "--llm-api-key-env", "TT_EVAL_TEST_KEY"}, errContains: "--report is required"},
		{name: "empty report", args: append(slices.Clone(validBase), "--report", ""), errContains: "--report path must not be empty"},
		{name: "invalid provider", args: append(slices.Clone(validBase), "--llm-provider", "mistral"), errContains: "invalid --llm-provider"},
		{name: "empty provider", args: append(slices.Clone(validBase), "--llm-provider", ""), errContains: "invalid --llm-provider"},
		{name: "missing model all", args: []string{"eval", "--image", "img", "--eval-mode", "all", "--report", "scan.json", "--llm-api-key-env", "TT_EVAL_TEST_KEY"}, errContains: "--llm-model is required"},
		{name: "missing model poison", args: []string{"eval", "--image", "img", "--eval-mode", "poison", "--llm-api-key-env", "TT_EVAL_TEST_KEY"}, errContains: "--llm-model is required"},
		{name: "long model", args: append(slices.Clone(validBase), "--llm-model", strings.Repeat("a", 129)), errContains: "invalid --llm-model"},
		{name: "bad model char", args: append(slices.Clone(validBase), "--llm-model", "bad model"), errContains: "invalid --llm-model"},
		{name: "max-turns low", args: append(slices.Clone(validBase), "--max-turns", "0"), errContains: "--max-turns"},
		{name: "max-turns high", args: append(slices.Clone(validBase), "--max-turns", "9"), errContains: "--max-turns"},
		{name: "max-tokens low", args: append(slices.Clone(validBase), "--max-tokens", "999"), errContains: "--max-tokens"},
		{name: "max-tokens high", args: append(slices.Clone(validBase), "--max-tokens", "1000001"), errContains: "--max-tokens"},
		{name: "max-candidates low", args: append(slices.Clone(validBase), "--max-candidates", "0"), errContains: "--max-candidates"},
		{name: "max-candidates high", args: append(slices.Clone(validBase), "--max-candidates", "51"), errContains: "--max-candidates"},
		{name: "trials low", args: append(slices.Clone(validBase), "--trials", "0"), errContains: "--trials"},
		{name: "trials high", args: append(slices.Clone(validBase), "--trials", "11"), errContains: "--trials"},
		{name: "zero eval budget", args: append(slices.Clone(validBase), "--eval-budget", "0s"), errContains: "--eval-budget must be positive"},
		{name: "negative eval budget", args: append(slices.Clone(validBase), "--eval-budget", "-1s"), errContains: "--eval-budget must be positive"},
		{name: "zero timeout", args: append(slices.Clone(validBase), "--timeout", "0s"), errContains: "--timeout must be positive"},
		{name: "invalid seccomp", args: append(slices.Clone(validBase), "--seccomp", "maybe"), errContains: "invalid --seccomp"},
		{name: "invalid fail-on", args: append(slices.Clone(validBase), "--fail-on", "info"), errContains: "invalid --fail-on"},
		{name: "empty json path", args: append(slices.Clone(validBase), "--json", ""), errContains: "--json path must not be empty"},
		{name: "empty sarif path", args: append(slices.Clone(validBase), "--sarif", ""), errContains: "--sarif path must not be empty"},
		{name: "empty html path", args: append(slices.Clone(validBase), "--html", ""), errContains: "--html path must not be empty"},
		{name: "unexpected positional", args: append(slices.Clone(validBase), "extra"), errContains: "unexpected positional arguments"},
		{name: "invalid run-cmd", args: append(slices.Clone(validBase), "--run-cmd", "python3 server.py; id"), errContains: "invalid --run-cmd"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Parse(tc.args)
			if err == nil || !strings.Contains(err.Error(), tc.errContains) {
				t.Fatalf("Parse error = %v, want substring %q", err, tc.errContains)
			}
		})
	}
}

func boolString(value bool) string {
	if value {
		return "true"
	}
	return "false"
}
