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

	"github.com/Timatoot/telltale/internal/model"
)

func TestParseProbeDefaultsAndSanitizedEndpoint(t *testing.T) {
	t.Parallel()
	cfg, err := Parse([]string{"probe", "https://example.test/mcp/path?access_token=drop-me#ignored"})
	if err == nil {
		t.Fatal("fragment URL unexpectedly accepted")
	}
	if strings.Contains(err.Error(), "drop-me") || strings.Contains(err.Error(), "ignored") {
		t.Fatalf("error echoed raw URL components: %v", err)
	}

	cfg, err = Parse([]string{"probe", "https://example.test/mcp/path?access_token=drop-me"})
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if cfg.Probe == nil {
		t.Fatal("probe config missing")
	}
	if cfg.Probe.TargetURL != "https://example.test/mcp/path?access_token=drop-me" {
		t.Fatalf("TargetURL = %q", cfg.Probe.TargetURL)
	}
	if cfg.Probe.Endpoint != "https://example.test/mcp/path" {
		t.Fatalf("Endpoint = %q, want query stripped", cfg.Probe.Endpoint)
	}
	if cfg.Probe.Era != "auto" || cfg.Probe.ActiveConformance || cfg.Probe.AllowPrivateTarget ||
		cfg.Probe.TokenA != "" || cfg.Probe.TokenB != "" || cfg.Probe.ProbeBudget != DefaultProbeBudget {
		t.Fatalf("unexpected probe defaults: %+v", cfg.Probe)
	}
	if cfg.Timeout != DefaultProbeTimeout || cfg.FailOn != DefaultFailOn ||
		cfg.Strict || cfg.VerifiedOnly || cfg.NoColor || cfg.RepoPath != "" || cfg.Languages != nil {
		t.Fatalf("unexpected shared defaults: %+v", cfg)
	}
}

func TestParseProbeFlagsBeforeAndAfterURL(t *testing.T) {
	t.Parallel()
	cfg, err := Parse([]string{
		"probe", "--active-conformance", "--allow-private-target", "--no-color",
		"--strict", "--verified-only", "--fail-on=medium",
		"https://example.test/mcp",
		"--era", "2027-draft", "--timeout", "3s", "--probe-budget", "15s",
		"--json", "r.json", "--sarif", "r.sarif", "--html", "r.html",
	})
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	p := cfg.Probe
	if p == nil || p.Era != string(model.Era2027Draft) || !p.ActiveConformance || !p.AllowPrivateTarget {
		t.Fatalf("unexpected probe config: %+v", p)
	}
	if p.ProbeBudget != 15*time.Second || cfg.Timeout != 3*time.Second || cfg.FailOn != "medium" {
		t.Fatalf("unexpected durations/policy: %+v", cfg)
	}
	if !cfg.Strict || !cfg.VerifiedOnly || !cfg.NoColor || cfg.JSONPath != "r.json" || cfg.SARIFPath != "r.sarif" || cfg.HTMLPath != "r.html" {
		t.Fatalf("unexpected report flags: %+v", cfg)
	}
}

func TestParseProbeHelp(t *testing.T) {
	t.Parallel()
	for _, args := range [][]string{{"help", "probe"}, {"probe", "--help"}, {"probe", "-h"}, {"probe", "https://example.test", "--help"}} {
		cfg, err := Parse(args)
		if err != nil {
			t.Fatalf("Parse(%v): %v", args, err)
		}
		if cfg.Probe != nil || cfg.HelpText == "" {
			t.Fatalf("Parse(%v) help config = %+v", args, cfg)
		}
		for _, want := range []string{
			"Usage: telltale probe <url> [flags]",
			"-era", "-active-conformance", "-allow-private-target",
			"-token-a", "-token-a-env", "-token-a-file",
			"-token-b", "-token-b-env", "-token-b-file",
			"-probe-budget", "(default 2m0s)", "-timeout", "(default 10s)",
			"-task-tool", "-task-sample-count", "(default 16)",
			"-json", "-sarif", "-html", "-fail-on", "-verified-only", "-strict",
		} {
			if !strings.Contains(cfg.HelpText, want) {
				t.Errorf("Parse(%v) help missing %q:\n%s", args, want, cfg.HelpText)
			}
		}
	}
}

func TestParseProbeTokens(t *testing.T) {
	dir := t.TempDir()
	fileToken := filepath.Join(dir, "a.token")
	if err := os.WriteFile(fileToken, []byte("file-token-a\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TELLTALE_PROBE_TOKEN_A", "env-token-a")

	for _, tc := range []struct {
		name  string
		args  []string
		wantA string
		wantB string
	}{
		{name: "literal A", args: []string{"--token-a", "literal-a"}, wantA: "literal-a"},
		{name: "env A", args: []string{"--token-a-env", "TELLTALE_PROBE_TOKEN_A"}, wantA: "env-token-a"},
		{name: "file A trims CRLF", args: []string{"--token-a-file", fileToken}, wantA: "file-token-a"},
		{name: "literal A and B", args: []string{"--token-a=literal-a", "--token-b=literal-b"}, wantA: "literal-a", wantB: "literal-b"},
		{name: "env A and file B", args: []string{"--token-a-env", "TELLTALE_PROBE_TOKEN_A", "--token-b-file", fileToken}, wantA: "env-token-a", wantB: "file-token-a"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			args := append([]string{"probe", "https://example.test/mcp"}, tc.args...)
			cfg, err := Parse(args)
			if err != nil {
				t.Fatalf("Parse: %v", err)
			}
			if cfg.Probe.TokenA != tc.wantA || cfg.Probe.TokenB != tc.wantB {
				t.Fatalf("tokens = (%q, %q), want (%q, %q)", cfg.Probe.TokenA, cfg.Probe.TokenB, tc.wantA, tc.wantB)
			}
		})
	}
}

func TestParseProbeTokenValidation(t *testing.T) {
	dir := t.TempDir()
	oversize := filepath.Join(dir, "oversize.token")
	if err := os.WriteFile(oversize, []byte(strings.Repeat("s", maxProbeTokenBytes+1)), 0o600); err != nil {
		t.Fatal(err)
	}
	empty := filepath.Join(dir, "empty.token")
	if err := os.WriteFile(empty, []byte("\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TELLTALE_EMPTY_TOKEN", "")
	t.Setenv("TELLTALE_SECRET_TOKEN", "synthetic-secret-value")

	const secret = "synthetic-secret-value"
	tests := []struct {
		name string
		args []string
		want string
	}{
		{name: "literal empty", args: []string{"--token-a", ""}, want: "must not be empty"},
		{name: "literal whitespace", args: []string{"--token-a", "   "}, want: "must not be empty"},
		{name: "literal oversize", args: []string{"--token-a", strings.Repeat("s", maxProbeTokenBytes+1)}, want: "16 KiB"},
		{name: "literal newline", args: []string{"--token-a", "abc\ndef"}, want: "control character"},
		{name: "mutually exclusive literal/env", args: []string{"--token-a", "x", "--token-a-env", "TELLTALE_SECRET_TOKEN"}, want: "mutually exclusive"},
		{name: "mutually exclusive all", args: []string{"--token-a=one", "--token-a-env=TELLTALE_SECRET_TOKEN", "--token-a-file=" + oversize}, want: "mutually exclusive"},
		{name: "empty env name", args: []string{"--token-a-env", ""}, want: "non-empty environment variable name"},
		{name: "unset env", args: []string{"--token-a-env", "TELLTALE_UNSET_TOKEN"}, want: "not set or empty"},
		{name: "empty env", args: []string{"--token-a-env", "TELLTALE_EMPTY_TOKEN"}, want: "not set or empty"},
		{name: "empty file path", args: []string{"--token-a-file", "   "}, want: "non-empty path"},
		{name: "missing file", args: []string{"--token-a-file", filepath.Join(dir, "missing.token")}, want: "cannot read token file"},
		{name: "empty file", args: []string{"--token-a-file", empty}, want: "must not be empty"},
		{name: "oversize file", args: []string{"--token-a-file", oversize}, want: "16 KiB"},
		{name: "B requires A", args: []string{"--token-b", secret}, want: "requires Principal A"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			args := append([]string{"probe", "https://example.test/mcp"}, tc.args...)
			_, err := Parse(args)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Parse(%v) error = %v, want %q", tc.args, err, tc.want)
			}
			if strings.Contains(err.Error(), secret) {
				t.Fatalf("error leaked token value: %v", err)
			}
		})
	}
}

func TestParseProbeTaskFlags(t *testing.T) {
	t.Parallel()
	cfg, err := Parse([]string{"probe", "https://example.test/mcp"})
	if err != nil {
		t.Fatalf("Parse defaults: %v", err)
	}
	if cfg.Probe.TaskTool != "" || cfg.Probe.TaskSampleCount != DefaultTaskSampleCount {
		t.Fatalf("task defaults = (%q, %d), want (\"\", %d)",
			cfg.Probe.TaskTool, cfg.Probe.TaskSampleCount, DefaultTaskSampleCount)
	}

	for _, count := range []string{"10", "30"} {
		cfg, err := Parse([]string{
			"probe", "https://example.test/mcp",
			"--task-tool", "safe_read", "--task-sample-count", count,
		})
		if err != nil {
			t.Fatalf("Parse count %s: %v", count, err)
		}
		if cfg.Probe.TaskTool != "safe_read" || cfg.Probe.TaskSampleCount != mustAtoi(t, count) {
			t.Fatalf("task config = (%q, %d)", cfg.Probe.TaskTool, cfg.Probe.TaskSampleCount)
		}
	}

	tests := []struct {
		name string
		args []string
		want string
	}{
		{name: "count below min", args: []string{"--task-sample-count", "9"}, want: "between 10 and 30"},
		{name: "count above max", args: []string{"--task-sample-count", "31"}, want: "between 10 and 30"},
		{name: "count zero", args: []string{"--task-sample-count", "0"}, want: "between 10 and 30"},
		{name: "empty task-tool", args: []string{"--task-tool", "   "}, want: "--task-tool must not be empty"},
		{name: "newline task-tool", args: []string{"--task-tool", "safe\nread"}, want: "forbidden control character"},
		{name: "oversize task-tool", args: []string{"--task-tool", strings.Repeat("a", maxTaskToolName+1)}, want: "exceeds"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			args := append([]string{"probe", "https://example.test/mcp"}, tc.args...)
			_, err := Parse(args)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Parse(%v) error = %v, want %q", tc.args, err, tc.want)
			}
		})
	}
}

func mustAtoi(t *testing.T, raw string) int {
	t.Helper()
	value := 0
	for _, ch := range raw {
		if ch < '0' || ch > '9' {
			t.Fatalf("invalid integer %q", raw)
		}
		value = value*10 + int(ch-'0')
	}
	return value
}

func TestParseProbeRejectsInvalidArguments(t *testing.T) {
	t.Parallel()
	const querySecret = "query-secret-value"
	tests := []struct {
		name string
		args []string
		want string
	}{
		{name: "missing URL", args: []string{"probe"}, want: "missing required <url>"},
		{name: "extra positional", args: []string{"probe", "https://example.test/a", "https://example.test/b"}, want: "extra positional"},
		{name: "empty URL", args: []string{"probe", ""}, want: "invalid target URL"},
		{name: "leading whitespace", args: []string{"probe", " https://example.test"}, want: "invalid target URL"},
		{name: "unsupported scheme", args: []string{"probe", "ftp://example.test/mcp"}, want: "scheme must be http or https"},
		{name: "missing scheme", args: []string{"probe", "example.test/mcp"}, want: "invalid target URL"},
		{name: "empty host", args: []string{"probe", "https:///mcp"}, want: "host must not be empty"},
		{name: "port only host", args: []string{"probe", "http://:8080/mcp"}, want: "host must not be empty"},
		{name: "userinfo", args: []string{"probe", "https://user:pass@example.test/mcp?" + querySecret}, want: "userinfo"},
		{name: "fragment", args: []string{"probe", "https://example.test/mcp?" + querySecret + "#frag"}, want: "fragment"},
		{name: "trailing fragment", args: []string{"probe", "https://example.test/mcp?" + querySecret + "#"}, want: "fragment"},
		{name: "invalid era", args: []string{"probe", "https://example.test", "--era", "2024-11-05"}, want: "invalid --era"},
		{name: "zero timeout", args: []string{"probe", "https://example.test", "--timeout", "0s"}, want: "--timeout must be positive"},
		{name: "negative budget", args: []string{"probe", "https://example.test", "--probe-budget", "-1s"}, want: "--probe-budget must be positive"},
		{name: "invalid fail-on", args: []string{"probe", "https://example.test", "--fail-on", "info"}, want: "invalid --fail-on"},
		{name: "empty json", args: []string{"probe", "https://example.test", "--json", ""}, want: "--json path must not be empty"},
		{name: "empty sarif", args: []string{"probe", "https://example.test", "--sarif", ""}, want: "--sarif path must not be empty"},
		{name: "empty html", args: []string{"probe", "https://example.test", "--html", ""}, want: "--html path must not be empty"},
		{name: "unknown flag", args: []string{"probe", "https://example.test", "--does-not-exist"}, want: "flag provided but not defined"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Parse(tc.args)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Parse(%v) error = %v, want %q", tc.args, err, tc.want)
			}
			if strings.Contains(err.Error(), querySecret) {
				t.Fatalf("error leaked URL query: %v", err)
			}
		})
	}
}

func TestRedactedProbeSecrets(t *testing.T) {
	t.Parallel()
	tokenA := "tok alpha/123+"
	jwtToken := strings.Join([]string{"headerPart", "payloadPart", "signaturePart12345"}, ".")
	cfg, err := Parse([]string{
		"probe", "https://example.test/mcp",
		"--token-a", tokenA,
		"--token-b", jwtToken,
	})
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	got := cfg.RedactedProbeSecrets()
	var want []string
	add := func(value string) {
		if value != "" && !slices.Contains(want, value) {
			want = append(want, value)
		}
	}
	for _, token := range []string{tokenA, jwtToken} {
		add(token)
		add(base64.StdEncoding.EncodeToString([]byte(token)))
		add(base64.RawURLEncoding.EncodeToString([]byte(token)))
		add(url.QueryEscape(token))
		parts := strings.Split(token, ".")
		if len(parts) == 3 && len(parts[2]) >= 8 {
			add(parts[2])
			add(parts[1])
		}
	}
	if !slices.Equal(got, want) {
		t.Fatalf("RedactedProbeSecrets() = %q, want %q", got, want)
	}
	if !slices.Contains(got, "signaturePart12345") || !slices.Contains(got, "payloadPart") {
		t.Fatalf("JWT segments missing from redaction secrets: %q", got)
	}

	short, err := Parse([]string{"probe", "https://example.test", "--token-a", "short"})
	if err != nil {
		t.Fatalf("Parse short token: %v", err)
	}
	if len(short.RedactedProbeSecrets()) != 0 {
		t.Fatalf("short token returned redaction variants: %q", short.RedactedProbeSecrets())
	}
	if len((Config{}).RedactedProbeSecrets()) != 0 {
		t.Fatal("audit config returned probe redaction variants")
	}
}

func TestParseProbeElicitationTool(t *testing.T) {
	t.Parallel()
	cfg, err := Parse([]string{"probe", "https://example.test/mcp", "--elicitation-tool", "ask_user"})
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if cfg.Probe == nil || cfg.Probe.ElicitationTool != "ask_user" {
		t.Fatalf("ElicitationTool = %+v", cfg.Probe)
	}
	help, err := Parse([]string{"probe", "--help"})
	if err != nil {
		t.Fatalf("Parse help: %v", err)
	}
	if !strings.Contains(help.HelpText, "-elicitation-tool") {
		t.Fatalf("probe help missing --elicitation-tool:\n%s", help.HelpText)
	}
	if _, err := Parse([]string{"probe", "https://example.test/mcp", "--elicitation-tool", "  "}); err == nil ||
		!strings.Contains(err.Error(), "--elicitation-tool must not be empty") {
		t.Fatalf("empty --elicitation-tool error = %v", err)
	}
	if _, err := Parse([]string{"probe", "https://example.test/mcp", "--elicitation-tool", strings.Repeat("a", 257)}); err == nil ||
		!strings.Contains(err.Error(), "exceeds 256 bytes") {
		t.Fatalf("oversized --elicitation-tool error = %v", err)
	}
	if _, err := Parse([]string{"probe", "https://example.test/mcp", "--elicitation-tool", "bad\r\nname"}); err == nil ||
		!strings.Contains(err.Error(), "forbidden control character") {
		t.Fatalf("control-char --elicitation-tool error = %v", err)
	}
}

func TestParseProbeWrongAudTokenFlags(t *testing.T) {
	dir := t.TempDir()
	fileToken := filepath.Join(dir, "wrong-aud.token")
	if err := os.WriteFile(fileToken, []byte("file-wrong-aud\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TELLTALE_PROBE_WRONG_AUD_TOKEN", "env-wrong-aud")

	tests := []struct {
		name     string
		args     []string
		want     string
		wantEnv  string
		wantFile string
	}{
		{name: "literal", args: []string{"--wrong-aud-token", "literal-wrong-aud"}, want: "literal-wrong-aud"},
		{name: "env", args: []string{"--wrong-aud-token-env", "TELLTALE_PROBE_WRONG_AUD_TOKEN"}, want: "env-wrong-aud", wantEnv: "TELLTALE_PROBE_WRONG_AUD_TOKEN"},
		{name: "file trims CRLF", args: []string{"--wrong-aud-token-file", fileToken}, want: "file-wrong-aud", wantFile: fileToken},
		{
			name: "with principal tokens",
			args: []string{"--token-a", "principal-a", "--token-b", "principal-b", "--wrong-aud-token=wrong-aud-with-principals"},
			want: "wrong-aud-with-principals",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			args := append([]string{"probe", "https://example.test/mcp"}, tc.args...)
			cfg, err := Parse(args)
			if err != nil {
				t.Fatalf("Parse(%v): %v", args, err)
			}
			if cfg.Probe == nil || cfg.Probe.WrongAudToken != tc.want ||
				cfg.Probe.WrongAudTokenEnv != tc.wantEnv || cfg.Probe.WrongAudTokenFile != tc.wantFile {
				t.Fatalf("wrong-aud config = %+v, want token=%q env=%q file=%q", cfg.Probe, tc.want, tc.wantEnv, tc.wantFile)
			}
		})
	}

	help, err := Parse([]string{"probe", "--help"})
	if err != nil {
		t.Fatalf("Parse help: %v", err)
	}
	for _, want := range []string{"-wrong-aud-token", "-wrong-aud-token-env", "-wrong-aud-token-file"} {
		if !strings.Contains(help.HelpText, want) {
			t.Fatalf("probe help missing %s:\n%s", want, help.HelpText)
		}
	}
}

func TestParseProbeWrongAudTokenValidation(t *testing.T) {
	dir := t.TempDir()
	oversize := filepath.Join(dir, "wrong-aud-oversize.token")
	if err := os.WriteFile(oversize, []byte(strings.Repeat("w", maxProbeTokenBytes+1)), 0o600); err != nil {
		t.Fatal(err)
	}
	empty := filepath.Join(dir, "wrong-aud-empty.token")
	if err := os.WriteFile(empty, []byte("\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TELLTALE_EMPTY_WRONG_AUD_TOKEN", "")
	t.Setenv("TELLTALE_SECRET_WRONG_AUD_TOKEN", "synthetic-wrong-aud-secret")

	const secret = "synthetic-wrong-aud-secret"
	tests := []struct {
		name string
		args []string
		want string
	}{
		{name: "literal empty", args: []string{"--wrong-aud-token", ""}, want: "must not be empty"},
		{name: "literal whitespace", args: []string{"--wrong-aud-token", "   "}, want: "must not be empty"},
		{name: "literal oversize", args: []string{"--wrong-aud-token", strings.Repeat("w", maxProbeTokenBytes+1)}, want: "16 KiB"},
		{name: "literal newline", args: []string{"--wrong-aud-token", "abc\ndef"}, want: "control character"},
		{name: "mutually exclusive literal/env", args: []string{"--wrong-aud-token", "one", "--wrong-aud-token-env", "TELLTALE_SECRET_WRONG_AUD_TOKEN"}, want: "mutually exclusive"},
		{name: "mutually exclusive all", args: []string{"--wrong-aud-token=one", "--wrong-aud-token-env=TELLTALE_SECRET_WRONG_AUD_TOKEN", "--wrong-aud-token-file=" + oversize}, want: "mutually exclusive"},
		{name: "empty env name", args: []string{"--wrong-aud-token-env", ""}, want: "non-empty environment variable name"},
		{name: "unset env", args: []string{"--wrong-aud-token-env", "TELLTALE_UNSET_WRONG_AUD_TOKEN"}, want: "not set or empty"},
		{name: "empty env", args: []string{"--wrong-aud-token-env", "TELLTALE_EMPTY_WRONG_AUD_TOKEN"}, want: "not set or empty"},
		{name: "empty file path", args: []string{"--wrong-aud-token-file", "   "}, want: "non-empty path"},
		{name: "missing file", args: []string{"--wrong-aud-token-file", filepath.Join(dir, "missing.token")}, want: "cannot read token file"},
		{name: "directory file", args: []string{"--wrong-aud-token-file", dir}, want: "regular file"},
		{name: "token-a directory file", args: []string{"--token-a-file", dir}, want: "regular file"},
		{name: "empty file", args: []string{"--wrong-aud-token-file", empty}, want: "must not be empty"},
		{name: "oversize file", args: []string{"--wrong-aud-token-file", oversize}, want: "16 KiB"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			args := append([]string{"probe", "https://example.test/mcp"}, tc.args...)
			_, err := Parse(args)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Parse(%v) error = %v, want %q", tc.args, err, tc.want)
			}
			if strings.Contains(err.Error(), secret) {
				t.Fatalf("error leaked wrong-aud token value: %v", err)
			}
		})
	}
}

func TestRedactedProbeSecretsIncludesWrongAudToken(t *testing.T) {
	t.Parallel()
	wrongAud := strings.Join([]string{"wrongAudHeader", "wrongAudPayload", "wrongAudSignature12345"}, ".")
	cfg, err := Parse([]string{
		"probe", "https://example.test/mcp",
		"--wrong-aud-token", wrongAud,
	})
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	got := cfg.RedactedProbeSecrets()
	wantVariants := []string{
		wrongAud,
		base64.StdEncoding.EncodeToString([]byte(wrongAud)),
		base64.RawURLEncoding.EncodeToString([]byte(wrongAud)),
		url.QueryEscape(wrongAud),
		"wrongAudPayload",
		"wrongAudSignature12345",
	}
	for _, want := range wantVariants {
		if !slices.Contains(got, want) {
			t.Fatalf("RedactedProbeSecrets() missing %q: %q", want, got)
		}
	}

	short, err := Parse([]string{"probe", "https://example.test", "--wrong-aud-token", "short"})
	if err != nil {
		t.Fatalf("Parse short wrong-aud token: %v", err)
	}
	if len(short.RedactedProbeSecrets()) != 0 {
		t.Fatalf("short wrong-aud token returned redaction variants: %q", short.RedactedProbeSecrets())
	}
}

func TestRedactedProbeSecretsSkipsShortJWTPayload(t *testing.T) {
	t.Parallel()
	token := strings.Join([]string{"eyJhbGciOiJub25lIn0", "e30", "signaturePart12345"}, ".")
	cfg, err := Parse([]string{"probe", "https://example.test/mcp", "--token-a", token})
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	got := cfg.RedactedProbeSecrets()
	if !slices.Contains(got, "signaturePart12345") {
		t.Fatalf("JWT signature missing from redaction secrets: %q", got)
	}
	if slices.Contains(got, "e30") {
		t.Fatalf("short JWT payload should not be added to fail-closed redaction list: %q", got)
	}
}

func TestParseProbeWebhookFlags(t *testing.T) {
	t.Parallel()
	defaults, err := Parse([]string{"probe", "https://example.test/mcp"})
	if err != nil {
		t.Fatalf("Parse defaults: %v", err)
	}
	if defaults.Probe.WebhookListen != "" || defaults.Probe.WebhookCallbackURL != "" ||
		defaults.Probe.WebhookTLSCert != "" || defaults.Probe.WebhookTLSKey != "" {
		t.Fatalf("unexpected webhook defaults: %+v", defaults.Probe)
	}

	cfg, err := Parse([]string{
		"probe", "https://example.test/mcp", "--active-conformance",
		"--webhook-listen", "127.0.0.1:0",
		"--webhook-callback-url", "https://callback.example.test/base",
		"--webhook-tls-cert", "cert.pem",
		"--webhook-tls-key", "key.pem",
	})
	if err != nil {
		t.Fatalf("Parse valid webhook flags: %v", err)
	}
	p := cfg.Probe
	if p == nil || p.WebhookListen != "127.0.0.1:0" ||
		p.WebhookCallbackURL != "https://callback.example.test/base" ||
		p.WebhookTLSCert != "cert.pem" || p.WebhookTLSKey != "key.pem" {
		t.Fatalf("unexpected webhook config: %+v", p)
	}

	for _, args := range [][]string{
		{"probe", "https://example.test/mcp", "--active-conformance", "--webhook-listen", "0.0.0.0:8443"},
		{"probe", "https://example.test/mcp", "--active-conformance", "--webhook-callback-url", "https://example.test"},
		{"probe", "https://example.test/mcp", "--active-conformance", "--webhook-tls-cert", "cert.pem", "--webhook-tls-key", "key.pem"},
		{"probe", "--active-conformance", "--webhook-listen", "[::1]:8443", "https://example.test/mcp"},
	} {
		if _, err := Parse(args); err != nil {
			t.Fatalf("Parse(%v): %v", args, err)
		}
	}

	help, err := Parse([]string{"probe", "--help"})
	if err != nil {
		t.Fatalf("Parse help: %v", err)
	}
	for _, want := range []string{"-webhook-listen", "-webhook-callback-url", "-webhook-tls-cert", "-webhook-tls-key"} {
		if !strings.Contains(help.HelpText, want) {
			t.Fatalf("probe help missing %s:\n%s", want, help.HelpText)
		}
	}
}

func TestParseProbeWebhookValidation(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		args []string
		want string
	}{
		{name: "listen without active", args: []string{"--webhook-listen", "127.0.0.1:0"}, want: "--active-conformance"},
		{name: "callback without active", args: []string{"--webhook-callback-url", "https://example.test"}, want: "--active-conformance"},
		{name: "cert without active", args: []string{"--webhook-tls-cert", "cert.pem"}, want: "--active-conformance"},
		{name: "key without active", args: []string{"--webhook-tls-key", "key.pem"}, want: "--active-conformance"},
		{name: "empty listen", args: []string{"--active-conformance", "--webhook-listen", "  "}, want: "--webhook-listen must not be empty"},
		{name: "bad listen", args: []string{"--active-conformance", "--webhook-listen", "not-an-address"}, want: "host:port"},
		{name: "bad listen port", args: []string{"--active-conformance", "--webhook-listen", "127.0.0.1:abc"}, want: "port"},
		{name: "listen port overflow", args: []string{"--active-conformance", "--webhook-listen", "127.0.0.1:70000"}, want: "port"},
		{name: "listen control char", args: []string{"--active-conformance", "--webhook-listen", "127.0.0.1:80\n"}, want: "control character"},
		{name: "empty callback", args: []string{"--active-conformance", "--webhook-callback-url", "  "}, want: "--webhook-callback-url must not be empty"},
		{name: "http callback", args: []string{"--active-conformance", "--webhook-callback-url", "http://example.test/hook"}, want: "https://"},
		{name: "ftp callback", args: []string{"--active-conformance", "--webhook-callback-url", "ftp://example.test/hook"}, want: "https://"},
		{name: "callback missing host", args: []string{"--active-conformance", "--webhook-callback-url", "https:///hook"}, want: "valid https:// URL"},
		{name: "callback userinfo", args: []string{"--active-conformance", "--webhook-callback-url", "https://user:pass@example.test/hook"}, want: "userinfo"},
		{name: "callback query", args: []string{"--active-conformance", "--webhook-callback-url", "https://example.test/hook?x=1"}, want: "query or fragment"},
		{name: "callback bare question mark", args: []string{"--active-conformance", "--webhook-callback-url", "https://example.test/hook?"}, want: "query or fragment"},
		{name: "callback fragment", args: []string{"--active-conformance", "--webhook-callback-url", "https://example.test/hook#frag"}, want: "query or fragment"},
		{name: "cert without key", args: []string{"--active-conformance", "--webhook-listen", "127.0.0.1:0", "--webhook-tls-cert", "cert.pem"}, want: "together"},
		{name: "key without cert", args: []string{"--active-conformance", "--webhook-listen", "127.0.0.1:0", "--webhook-tls-key", "key.pem"}, want: "together"},
		{name: "cert control char", args: []string{"--active-conformance", "--webhook-listen", "127.0.0.1:0", "--webhook-tls-cert", "cert.pem\n", "--webhook-tls-key", "key.pem"}, want: "control character"},
		{name: "key control char", args: []string{"--active-conformance", "--webhook-listen", "127.0.0.1:0", "--webhook-tls-cert", "cert.pem", "--webhook-tls-key", "key.pem\r"}, want: "control character"},
		{name: "empty cert", args: []string{"--active-conformance", "--webhook-listen", "127.0.0.1:0", "--webhook-tls-cert", "  ", "--webhook-tls-key", "key.pem"}, want: "--webhook-tls-cert must not be empty"},
		{name: "empty key", args: []string{"--active-conformance", "--webhook-listen", "127.0.0.1:0", "--webhook-tls-cert", "cert.pem", "--webhook-tls-key", "  "}, want: "--webhook-tls-key must not be empty"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			args := append([]string{"probe", "https://example.test/mcp"}, tc.args...)
			_, err := Parse(args)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Parse(%v) error = %v, want %q", tc.args, err, tc.want)
			}
		})
	}
}

func TestParseProbeH2StdioPodmanFlags(t *testing.T) {
	t.Parallel()
	cfg, err := Parse([]string{
		"probe", "--h2-stdio", "--image", "localhost/mcp-h2:v1",
		"--run-cmd", "python -u server.py --bind {workspace}",
		"--target-env", "API_KEY=super-secret-h2-value",
		"--target-env", "MODE=prod-mode",
	})
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	p := cfg.Probe
	if p == nil || !p.H2Stdio || p.UnsafeHostStdio {
		t.Fatalf("probe h2 config = %+v", p)
	}
	if p.TargetURL != H2StdioTargetURL || p.Endpoint != H2StdioEndpoint {
		t.Fatalf("h2 target = (%q, %q), want (%q, %q)", p.TargetURL, p.Endpoint, H2StdioTargetURL, H2StdioEndpoint)
	}
	if p.Era != "auto" {
		t.Fatalf("default h2 era = %q, want auto", p.Era)
	}
	if cfg.Image != "localhost/mcp-h2:v1" {
		t.Fatalf("image = %q", cfg.Image)
	}
	if !slices.Equal(cfg.RunCmdArgv, []string{"python", "-u", "server.py", "--bind", "/workspace"}) {
		t.Fatalf("RunCmdArgv = %q", cfg.RunCmdArgv)
	}
	if !cfg.HasWorkspaceClaim || cfg.WorkspaceClaimSource != "run_cmd_workspace_placeholder" {
		t.Fatalf("workspace claim = %t/%q", cfg.HasWorkspaceClaim, cfg.WorkspaceClaimSource)
	}
	wantEnv := []EnvVar{{Key: "API_KEY", Value: "super-secret-h2-value"}, {Key: "MODE", Value: "prod-mode"}}
	if !slices.Equal(cfg.TargetEnv, wantEnv) {
		t.Fatalf("TargetEnv = %+v, want %+v", cfg.TargetEnv, wantEnv)
	}
	if got := cfg.RedactedTargetEnvValues(); !slices.Equal(got, []string{"super-secret-h2-value", "prod-mode"}) {
		t.Fatalf("RedactedTargetEnvValues() = %q", got)
	}
	if p.StdioCmd != "" || len(p.StdioCmdArgv) != 0 {
		t.Fatalf("unexpected host stdio config: %+v", p)
	}
}

func TestParseProbeH2StdioUnsafeHostFlags(t *testing.T) {
	t.Parallel()
	for _, args := range [][]string{
		{"probe", "--unsafe-host-stdio", "--stdio-cmd", "python -u server.py --flag 'a b'"},
		{"probe", "--h2-stdio", "--unsafe-host-stdio", "--stdio-cmd", `python -u "server file.py"`},
	} {
		cfg, err := Parse(args)
		if err != nil {
			t.Fatalf("Parse(%v): %v", args, err)
		}
		p := cfg.Probe
		if p == nil || !p.H2Stdio || !p.UnsafeHostStdio {
			t.Fatalf("Parse(%v) config = %+v", args, p)
		}
		if p.TargetURL != H2StdioTargetURL || p.Endpoint != H2StdioEndpoint {
			t.Fatalf("Parse(%v) target = (%q, %q)", args, p.TargetURL, p.Endpoint)
		}
		wantArgv := []string{"python", "-u", "server.py", "--flag", "a b"}
		if strings.Contains(strings.Join(args, " "), "server file.py") {
			wantArgv = []string{"python", "-u", "server file.py"}
		}
		if !slices.Equal(p.StdioCmdArgv, wantArgv) {
			t.Fatalf("Parse(%v) StdioCmdArgv = %q, want %q", args, p.StdioCmdArgv, wantArgv)
		}
	}
}

func TestParseProbeH2HelpFlags(t *testing.T) {
	t.Parallel()
	help, err := Parse([]string{"probe", "--help"})
	if err != nil {
		t.Fatalf("Parse help: %v", err)
	}
	for _, flag := range []string{"-h2-stdio", "-image", "-run-cmd", "-target-env", "-unsafe-host-stdio", "-stdio-cmd"} {
		if !strings.Contains(help.HelpText, flag) {
			t.Fatalf("probe help missing %s:\n%s", flag, help.HelpText)
		}
	}
}

func TestParseProbeH2InvalidCombinations(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		args []string
		want string
	}{
		{name: "h2 missing image", args: []string{"probe", "--h2-stdio"}, want: "requires --image or --unsafe-host-stdio"},
		{name: "h2 empty image", args: []string{"probe", "--h2-stdio", "--image", "  "}, want: "--image must not be empty"},
		{name: "h2 dash image", args: []string{"probe", "--h2-stdio", "--image", "-bad"}, want: "must not start with '-'"},
		{name: "safe with stdio-cmd", args: []string{"probe", "--h2-stdio", "--image", "ref", "--stdio-cmd", "cat"}, want: "--stdio-cmd requires --unsafe-host-stdio"},
		{name: "unsafe missing stdio-cmd", args: []string{"probe", "--unsafe-host-stdio"}, want: "--unsafe-host-stdio requires --stdio-cmd"},
		{name: "unsafe empty stdio-cmd", args: []string{"probe", "--unsafe-host-stdio", "--stdio-cmd", "  "}, want: "--unsafe-host-stdio requires --stdio-cmd"},
		{name: "unsafe with image", args: []string{"probe", "--unsafe-host-stdio", "--stdio-cmd", "cat", "--image", "ref"}, want: "cannot be combined with --unsafe-host-stdio"},
		{name: "unsafe with run-cmd", args: []string{"probe", "--unsafe-host-stdio", "--stdio-cmd", "cat", "--run-cmd", "cat"}, want: "cannot be combined with --unsafe-host-stdio"},
		{name: "unsafe with target-env", args: []string{"probe", "--unsafe-host-stdio", "--stdio-cmd", "cat", "--target-env", "A=B"}, want: "cannot be combined with --unsafe-host-stdio"},
		{name: "invalid run-cmd", args: []string{"probe", "--h2-stdio", "--image", "ref", "--run-cmd", "echo hi; id"}, want: "invalid --run-cmd"},
		{name: "empty run-cmd", args: []string{"probe", "--h2-stdio", "--image", "ref", "--run-cmd", "  "}, want: "invalid --run-cmd"},
		{name: "invalid stdio-cmd", args: []string{"probe", "--unsafe-host-stdio", "--stdio-cmd", "echo hi && id"}, want: "invalid --stdio-cmd"},
		{name: "run-cmd without h2", args: []string{"probe", "https://example.test", "--run-cmd", "cat"}, want: "--run-cmd requires --h2-stdio"},
		{name: "image without h2", args: []string{"probe", "https://example.test", "--image", "ref"}, want: "--image requires --h2-stdio"},
		{name: "target-env without h2", args: []string{"probe", "https://example.test", "--target-env", "A=B"}, want: "--target-env requires --h2-stdio"},
		{name: "stdio-cmd without unsafe", args: []string{"probe", "https://example.test", "--stdio-cmd", "cat"}, want: "--stdio-cmd requires --unsafe-host-stdio"},
		{name: "positional with h2", args: []string{"probe", "--h2-stdio", "--image", "ref", "https://example.test"}, want: "unexpected positional arguments"},
		{name: "forbidden target-env", args: []string{"probe", "--h2-stdio", "--image", "ref", "--target-env", "PATH=/bin"}, want: "forbidden environment key"},
		{name: "duplicate target-env", args: []string{"probe", "--h2-stdio", "--image", "ref", "--target-env", "A=1", "--target-env", "A=2"}, want: "duplicate key"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Parse(tc.args)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Parse(%v) error = %v, want substring %q", tc.args, err, tc.want)
			}
		})
	}
}
