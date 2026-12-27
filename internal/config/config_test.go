package config

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestParseVersionQuery(t *testing.T) {
	t.Parallel()
	for _, arg := range []string{"--version", "-version", "version"} {
		cfg, err := Parse([]string{arg})
		if err != nil || !cfg.VersionOnly {
			t.Errorf("Parse(%q) = %+v, %v", arg, cfg, err)
		}
		if _, err := Parse([]string{arg, "extra"}); err == nil {
			t.Errorf("Parse accepted extra argument after %q", arg)
		}
	}
	cfg, err := Parse([]string{"audit", "version"})
	if err != nil || cfg.VersionOnly || cfg.RepoPath != "version" {
		t.Errorf("version repository path parsed as %+v, %v", cfg, err)
	}
}

func TestParseHelpQuery(t *testing.T) {
	t.Parallel()
	for _, args := range [][]string{
		{"--help"}, {"-h"}, {"-help"}, {"help"},
		{"help", "audit"}, {"audit", "--help"}, {"audit", "-h"}, {"audit", "repo", "-help"},
	} {
		cfg, err := Parse(args)
		if err != nil || !strings.Contains(cfg.HelpText, "telltale audit <repo-path> [flags]") || cfg.VersionOnly || cfg.RepoPath != "" {
			t.Errorf("Parse(%q) = %+v, %v", args, cfg, err)
		}
		if len(args) > 1 && (!strings.Contains(cfg.HelpText, "-target-env") || !strings.Contains(cfg.HelpText, "(default 30s)")) {
			t.Errorf("Parse(%q) did not include audit flags and defaults: %q", args, cfg.HelpText)
		}
	}

	cfg, err := Parse([]string{"audit", "--json", "--help", "--", "-h"})
	if err != nil || cfg.HelpText != "" || cfg.JSONPath != "--help" || cfg.RepoPath != "-h" {
		t.Errorf("flag value and positional after -- parsed as %+v, %v", cfg, err)
	}
}

func TestParseValidCombinations(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name  string
		args  []string
		check func(t *testing.T, cfg Config)
	}{
		{
			name: "minimal static audit",
			args: []string{"audit", "./repo"},
			check: func(t *testing.T, cfg Config) {
				t.Helper()
				if cfg.RepoPath != "./repo" {
					t.Fatalf("RepoPath = %q, want %q", cfg.RepoPath, "./repo")
				}
				if cfg.FailOn != DefaultFailOn {
					t.Fatalf("FailOn = %q, want %q", cfg.FailOn, DefaultFailOn)
				}
				if cfg.Timeout != DefaultTimeout {
					t.Fatalf("Timeout = %s, want %s", cfg.Timeout, DefaultTimeout)
				}
				if cfg.VerifyBudget != DefaultVerifyBudget {
					t.Fatalf("VerifyBudget = %s, want %s", cfg.VerifyBudget, DefaultVerifyBudget)
				}
				if !slices.Equal(cfg.Languages, []string{"javascript", "python", "typescript"}) {
					t.Fatalf("unexpected default languages: %q", cfg.Languages)
				}
				if cfg.Verify || cfg.Strict || cfg.VerifiedOnly || cfg.NoColor || cfg.HasWorkspaceClaim || cfg.IncludeBuild || cfg.Interfile {
					t.Fatalf("unexpected boolean defaults: %+v", cfg)
				}
			},
		},
		{
			name: "flags after repo path",
			args: []string{
				"audit", "/tmp/my-mcp",
				"--json", "out.json",
				"--sarif", "out.sarif",
				"--html", "out.html",
				"--no-color",
				"--fail-on", "medium",
				"--verified-only",
				"--strict",
				"--include-build",
				"--interfile",
			},
			check: func(t *testing.T, cfg Config) {
				t.Helper()
				if cfg.RepoPath != "/tmp/my-mcp" {
					t.Fatalf("RepoPath = %q, want /tmp/my-mcp", cfg.RepoPath)
				}
				if cfg.JSONPath != "out.json" || cfg.SARIFPath != "out.sarif" || cfg.HTMLPath != "out.html" {
					t.Fatalf("unexpected report paths: %+v", cfg)
				}
				if !cfg.NoColor || !cfg.VerifiedOnly || !cfg.Strict || !cfg.IncludeBuild || !cfg.Interfile {
					t.Fatalf("expected boolean flags true: %+v", cfg)
				}
				if cfg.FailOn != "medium" {
					t.Fatalf("FailOn = %q, want medium", cfg.FailOn)
				}
			},
		},
		{
			name: "flags before repo path with verify and run-cmd workspace claim",
			args: []string{
				"audit",
				"--verify",
				"--image=localhost/mcp-test:v1",
				"--run-cmd", `python3 server.py --root={workspace} --extra "{workspace}/sub"`,
				"--timeout", "45s",
				"--verify-budget", "5m",
				"--fail-on=critical",
				"./target-repo",
			},
			check: func(t *testing.T, cfg Config) {
				t.Helper()
				if !cfg.Verify || cfg.Image != "localhost/mcp-test:v1" {
					t.Fatalf("unexpected verify config: %+v", cfg)
				}
				if cfg.Timeout != 45*time.Second || cfg.VerifyBudget != 5*time.Minute {
					t.Fatalf("unexpected durations: timeout=%s budget=%s", cfg.Timeout, cfg.VerifyBudget)
				}
				if !cfg.HasWorkspaceClaim {
					t.Fatal("expected HasWorkspaceClaim = true")
				}
				wantArgv := []string{"python3", "server.py", "--root=/workspace", "--extra", "/workspace/sub"}
				if !slices.Equal(cfg.RunCmdArgv, wantArgv) {
					t.Fatalf("RunCmdArgv = %#v, want %#v", cfg.RunCmdArgv, wantArgv)
				}
				if cfg.FailOn != "critical" {
					t.Fatalf("FailOn = %q, want critical", cfg.FailOn)
				}
			},
		},
		{
			name: "include-build and interfile before repo path",
			args: []string{"audit", "--include-build", "--interfile", "./repo"},
			check: func(t *testing.T, cfg Config) {
				t.Helper()
				if cfg.RepoPath != "./repo" || !cfg.IncludeBuild || !cfg.Interfile {
					t.Fatalf("unexpected config: %+v", cfg)
				}
			},
		},
		{
			name: "repo path starting with dash after double dash",
			args: []string{"audit", "--fail-on", "low", "--", "-weird-repo"},
			check: func(t *testing.T, cfg Config) {
				t.Helper()
				if cfg.RepoPath != "-weird-repo" {
					t.Fatalf("RepoPath = %q, want -weird-repo", cfg.RepoPath)
				}
				if cfg.FailOn != "low" {
					t.Fatalf("FailOn = %q, want low", cfg.FailOn)
				}
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			cfg, err := Parse(tc.args)
			if err != nil {
				t.Fatalf("Parse(%v) returned unexpected error: %v", tc.args, err)
			}
			tc.check(t, cfg)
		})
	}
}

func TestParseLanguages(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		raw  string
		want []string
	}{
		{"ALL", []string{"javascript", "python", "typescript"}},
		{"py,ts,js", []string{"javascript", "python", "typescript"}},
		{"TypeScript, PY,ts,python", []string{"python", "typescript"}},
		{"JavaScript", []string{"javascript"}},
	} {
		cfg, err := Parse([]string{"audit", "--lang", tc.raw, "./repo"})
		if err != nil || !slices.Equal(cfg.Languages, tc.want) {
			t.Errorf("--lang %q: got %q, %v; want %q", tc.raw, cfg.Languages, err, tc.want)
		}
	}
	for _, tc := range []struct {
		raw     string
		wantErr string
	}{
		{"", "invalid --lang token"},
		{"   ", "invalid --lang token"},
		{"go", "invalid --lang token"},
		{"python,", "invalid --lang token"},
		{",ts", "invalid --lang token"},
		{"py,,js", "invalid --lang token"},
		{"all,ts", "cannot be combined"},
		{"js,ALL", "cannot be combined"},
	} {
		if _, err := Parse([]string{"audit", "./repo", "--lang=" + tc.raw}); err == nil || !strings.Contains(strings.ToLower(err.Error()), tc.wantErr) {
			t.Errorf("--lang %q: err = %v, want substring %q", tc.raw, err, tc.wantErr)
		}
	}
}

func TestParseTargetEnv(t *testing.T) {
	t.Parallel()
	const literal = "  fixture = $(literal)  "
	for _, tc := range []struct {
		name, runCmd, claim string
	}{
		{"env only", "", "target_env_workspace_placeholder"},
		{"run command without a claim", "server.py", "target_env_workspace_placeholder"},
		{"both claims", "server.py {workspace}", "run_cmd_workspace_placeholder"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			args := []string{
				"audit", "--target-env", "_TOKEN2=" + literal, "./repo",
				"--target-env=ALLOWED_DIR={workspace}/data/{workspace}",
				"--target-env=WORKSPACE_ONLY={workspace}",
				"--target-env=PYTHONDONTWRITEBYTECODE=1",
				"--target-env", "EMPTY=", "--target-env=DEBUG=1", "--target-env=ON=true",
				"--target-env=OFF=false", "--target-env=ROOT=/workspace",
			}
			if tc.runCmd != "" {
				args = append(args, "--run-cmd", tc.runCmd)
			}
			cfg, err := Parse(args)
			if err != nil {
				t.Fatal(err)
			}
			want := []EnvVar{
				{Key: "_TOKEN2", Value: literal},
				{Key: "ALLOWED_DIR", Value: "/workspace/data//workspace"},
				{Key: "WORKSPACE_ONLY", Value: "/workspace"},
				{Key: "PYTHONDONTWRITEBYTECODE", Value: "1"},
				{Key: "EMPTY"}, {Key: "DEBUG", Value: "1"}, {Key: "ON", Value: "true"},
				{Key: "OFF", Value: "false"}, {Key: "ROOT", Value: "/workspace"},
			}
			if !slices.Equal(cfg.TargetEnv, want) || !cfg.HasWorkspaceClaim || cfg.WorkspaceClaimSource != tc.claim {
				t.Fatalf("environment=%v workspace=%t claim=%q", cfg.TargetEnv, cfg.HasWorkspaceClaim, cfg.WorkspaceClaimSource)
			}
			protected := []string{literal, "/workspace/data//workspace", "{workspace}/data/{workspace}"}
			if got := cfg.RedactedTargetEnvValues(); !slices.Equal(got, protected) {
				t.Fatalf("redaction values = %q, want %q", got, protected)
			}
		})
	}

	t.Run("literal workspace placeholder is not redacted", func(t *testing.T) {
		cfg, err := Parse([]string{"audit", "./repo", "--target-env", "ALLOWED_DIR={workspace}"})
		if err != nil {
			t.Fatal(err)
		}
		if !cfg.HasWorkspaceClaim || cfg.WorkspaceClaimSource != "target_env_workspace_placeholder" ||
			!slices.Equal(cfg.TargetEnv, []EnvVar{{Key: "ALLOWED_DIR", Value: "/workspace"}}) ||
			len(cfg.RedactedTargetEnvValues()) != 0 {
			t.Fatalf("env=%v claim=%q redacted=%q", cfg.TargetEnv, cfg.WorkspaceClaimSource, cfg.RedactedTargetEnvValues())
		}
	})

	t.Run("common non-secret config values excluded while secret-like values protected", func(t *testing.T) {
		args := []string{
			"audit", "./repo",
			"--target-env=LOG_LEVEL=info",
			"--target-env=MODE=none",
			"--target-env=FORMAT=json",
			"--target-env=SEVERITY=high",
			"--target-env=PORT=8080",
			"--target-env=HOST=localhost",
			"--target-env=ENV=production",
			"--target-env=SHORT_KEY=sk-1234",
			"--target-env=API_KEY=sk-12345",
			"--target-env=MIXED=Secr3tKey",
			"--target-env=LONG_LOWER=supersecretvalue",
		}
		cfg, err := Parse(args)
		if err != nil {
			t.Fatal(err)
		}
		want := []string{"sk-12345", "Secr3tKey", "supersecretvalue"}
		if got := cfg.RedactedTargetEnvValues(); !slices.Equal(got, want) {
			t.Fatalf("redaction values = %q, want %q", got, want)
		}
	})
}

func TestParseSeccompMode(t *testing.T) {
	t.Parallel()
	cfg, err := Parse([]string{"audit", "./repo", "--verify", "--image", "fixture"})
	if err != nil || cfg.SeccompMode != SeccompAuto {
		t.Fatalf("default seccomp mode = %q, %v; want %q", cfg.SeccompMode, err, SeccompAuto)
	}
	for _, mode := range []string{SeccompAuto, SeccompRequire, SeccompOff} {
		cfg, err := Parse([]string{"audit", "./repo", "--verify", "--image", "fixture", "--seccomp=" + mode})
		if err != nil || cfg.SeccompMode != mode {
			t.Fatalf("--seccomp=%s: mode=%q err=%v", mode, cfg.SeccompMode, err)
		}
	}
	for _, mode := range []string{"bogus", "AUTO", ""} {
		if _, err := Parse([]string{"audit", "./repo", "--verify", "--image", "fixture", "--seccomp=" + mode}); err == nil || !strings.Contains(err.Error(), "invalid --seccomp") {
			t.Fatalf("--seccomp=%q err = %v, want invalid --seccomp error", mode, err)
		}
	}
	if _, err := Parse([]string{"audit", "./repo", "--seccomp=require"}); err == nil || !strings.Contains(err.Error(), "--seccomp requires --verify") {
		t.Fatalf("--seccomp without --verify err = %v", err)
	}
}

func TestParseTargetEnvStubURL(t *testing.T) {
	t.Parallel()
	cfg, err := Parse([]string{"audit", "./repo", "--target-env", "STUB={stub_url}", "--target-env", "PLAIN=" + StubLoopbackURL})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(cfg.TargetEnv, []EnvVar{{Key: "STUB", Value: StubLoopbackURL}, {Key: "PLAIN", Value: StubLoopbackURL}}) {
		t.Fatalf("target env = %+v", cfg.TargetEnv)
	}
	if cfg.HasWorkspaceClaim || cfg.WorkspaceClaimSource != "" {
		t.Fatalf("stub_url must not set workspace claim: %q", cfg.WorkspaceClaimSource)
	}
	if got := cfg.RedactedTargetEnvValues(); len(got) != 0 {
		t.Fatalf("stub_url values must not be protected redactions: %q", got)
	}

	combined, err := Parse([]string{"audit", "./repo", "--target-env", "ENDPOINTS={stub_url},dir={workspace}"})
	if err != nil {
		t.Fatal(err)
	}
	if !combined.HasWorkspaceClaim || combined.WorkspaceClaimSource != "target_env_workspace_placeholder" {
		t.Fatalf("combined placeholders lost workspace claim: %+v", combined)
	}
	if want := []EnvVar{{Key: "ENDPOINTS", Value: StubLoopbackURL + ",dir=/workspace"}}; !slices.Equal(combined.TargetEnv, want) {
		t.Fatalf("combined env = %+v, want %+v", combined.TargetEnv, want)
	}
}

func TestParseTargetEnvLimits(t *testing.T) {
	t.Parallel()
	args := []string{"audit", "./repo"}
	for i := range 32 {
		args = append(args, fmt.Sprintf("--target-env=VAR%d=%s", i, strings.Repeat("a", 4<<10)))
	}
	cfg, err := Parse(args)
	if err != nil || len(cfg.TargetEnv) != 32 || cfg.HasWorkspaceClaim || cfg.WorkspaceClaimSource != "" {
		t.Fatalf("at the limit: pairs=%d claim=%q error=%v", len(cfg.TargetEnv), cfg.WorkspaceClaimSource, err)
	}
	const secret = "synthetic confidential value"
	_, err = Parse(append(args, "--target-env=LAST="+secret))
	if err == nil || !strings.Contains(err.Error(), "at most 32") || strings.Contains(err.Error(), secret) {
		t.Fatalf("pair limit error = %v", err)
	}
}

func TestParseRejectsInvalidTargetEnvWithoutEchoingValues(t *testing.T) {
	t.Parallel()
	const secret = "synthetic confidential value"
	for _, tc := range []struct {
		name string
		args []string
		want string
	}{
		{"missing argument", []string{"--target-env"}, "flag needs an argument: -target-env"},
		{"bare key", []string{"--target-env", "API_KEY"}, "KEY=VALUE"},
		{"empty key", []string{"--target-env==" + secret}, "valid environment key"},
		{"numeric prefix", []string{"--target-env=9API_KEY=" + secret}, "valid environment key"},
		{"punctuation", []string{"--target-env=API-KEY=" + secret}, "valid environment key"},
		{"non-ASCII key", []string{"--target-env=clé=" + secret}, "valid environment key"},
		{"NUL in key", []string{"--target-env=A\x00=" + secret}, "valid environment key"},
		{"NUL in value", []string{"--target-env", "API_KEY=" + secret + "\x00"}, "NUL byte"},
		{"oversize", []string{"--target-env=API_KEY=" + strings.Repeat("a", 4<<10) + secret}, "4 KiB"},
		{"duplicate", []string{"--target-env=API_KEY=initial", "--target-env", "API_KEY=" + secret}, "duplicate key"},
		{"conflicting fixed setting", []string{"--target-env=PYTHONDONTWRITEBYTECODE=" + secret}, "fixed sandbox setting"},
		{"conflicting fixed setting zero", []string{"--target-env=PYTHONDONTWRITEBYTECODE=0"}, "fixed sandbox setting"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Parse(append([]string{"audit", "./repo"}, tc.args...))
			if err == nil || !strings.Contains(err.Error(), tc.want) || strings.Contains(err.Error(), secret) {
				t.Fatalf("error = %v, want safe diagnostic containing %q", err, tc.want)
			}
		})
	}

	for _, key := range []string{
		"PATH", "HOME", "TMPDIR", "TEMP", "TMP", "LD_PRELOAD", "DYLD_INSERT_LIBRARIES",
		"PYTHONPATH", "PYTHONSTARTUP", "PYTHONHOME", "PYTHONINSPECT",
		"NODE_OPTIONS", "NODE_PATH", "NODE_EXTRA_CA_CERTS", "UV_CONFIG_FILE",
		"CONTAINER_HOST", "DOCKER_HOST", "PODMAN_CONNECTIONS_CONF", "XDG_CONFIG_HOME",
		"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY", "Http_Proxy", "DyLd_Foo",
	} {
		t.Run(key, func(t *testing.T) {
			for _, spelling := range []string{key, strings.ToLower(key)} {
				_, err := Parse([]string{"audit", "./repo", "--target-env", spelling + "=" + secret})
				if err == nil || !strings.Contains(err.Error(), "forbidden environment key") || strings.Contains(err.Error(), secret) {
					t.Fatalf("key %q: expected safe rejection, got %v", spelling, err)
				}
			}
		})
	}
}

func TestParseValidationErrors(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		args        []string
		errContains string
	}{
		{
			name:        "no arguments",
			args:        nil,
			errContains: "missing subcommand",
		},
		{
			name:        "unknown subcommand",
			args:        []string{"scan", "./repo"},
			errContains: "unknown subcommand",
		},
		{
			name:        "missing repo path",
			args:        []string{"audit"},
			errContains: "missing required <repo-path>",
		},
		{
			name:        "extra positional argument",
			args:        []string{"audit", "./repo1", "./repo2"},
			errContains: "extra positional",
		},
		{
			name:        "unknown flag after repo path",
			args:        []string{"audit", "./repo", "--does-not-exist"},
			errContains: "flag provided but not defined",
		},
		{
			name:        "verify without image",
			args:        []string{"audit", "./repo", "--verify"},
			errContains: "--verify requires --image",
		},
		{
			name:        "verify with blank image",
			args:        []string{"audit", "./repo", "--verify", "--image", "   "},
			errContains: "--verify requires --image",
		},
		{
			name:        "invalid fail-on severity",
			args:        []string{"audit", "./repo", "--fail-on", "info"},
			errContains: "invalid --fail-on",
		},
		{
			name:        "zero timeout",
			args:        []string{"audit", "./repo", "--timeout", "0s"},
			errContains: "--timeout must be positive",
		},
		{
			name:        "negative timeout",
			args:        []string{"audit", "./repo", "--timeout", "-5s"},
			errContains: "--timeout must be positive",
		},
		{
			name:        "non-positive verify budget",
			args:        []string{"audit", "./repo", "--verify-budget", "0s"},
			errContains: "--verify-budget must be positive",
		},
		{
			name:        "explicit empty json path",
			args:        []string{"audit", "./repo", "--json", ""},
			errContains: "--json path must not be empty",
		},
		{
			name:        "explicit empty run-cmd",
			args:        []string{"audit", "./repo", "--run-cmd", ""},
			errContains: "empty argv",
		},
		{
			name:        "rejected run-cmd shell metachar",
			args:        []string{"audit", "./repo", "--run-cmd", "python3 server.py | cat"},
			errContains: "shell metacharacter",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, err := Parse(tc.args)
			if err == nil {
				t.Fatalf("Parse(%v) succeeded, want error containing %q", tc.args, tc.errContains)
			}
			if !strings.Contains(err.Error(), tc.errContains) {
				t.Fatalf("Parse(%v) error = %q, want substring %q", tc.args, err.Error(), tc.errContains)
			}
		})
	}
}

func TestTokenizeRunCmdValid(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name          string
		raw           string
		wantArgv      []string
		wantWorkspace bool
	}{
		{
			name:          "simple ASCII whitespace split",
			raw:           "  python3\t-m\nserver\r\n--stdio  ",
			wantArgv:      []string{"python3", "-m", "server", "--stdio"},
			wantWorkspace: false,
		},
		{
			name:          "single quotes are completely literal",
			raw:           `python3 'a\"b\\c' '$HOME' 'x | y'`,
			wantArgv:      []string{"python3", `a\"b\\c`, "$HOME", "x | y"},
			wantWorkspace: false,
		},
		{
			name:          "double quotes escape only quote and backslash",
			raw:           `python3 "hello \"world\" \\ \n \$VAR"`,
			wantArgv:      []string{"python3", `hello "world" \ \n \$VAR`},
			wantWorkspace: false,
		},
		{
			name:          "outside quotes backslash escapes next char",
			raw:           `python3 my\ dir/server.py \$NOT_EXPANDED \|literal`,
			wantArgv:      []string{"python3", "my dir/server.py", "$NOT_EXPANDED", "|literal"},
			wantWorkspace: false,
		},
		{
			name:          "no expansion of variables globs or tilde",
			raw:           `python3 "$HOME" '$USER' ~/workspace *.py [a-z]?.py`,
			wantArgv:      []string{"python3", "$HOME", "$USER", "~/workspace", "*.py", "[a-z]?.py"},
			wantWorkspace: false,
		},
		{
			name:          "workspace substitution standalone and embedded in tokens",
			raw:           `python3 server.py {workspace} --root={workspace} "{workspace}/nested/{workspace}"`,
			wantArgv:      []string{"python3", "server.py", "/workspace", "--root=/workspace", "/workspace/nested//workspace"},
			wantWorkspace: true,
		},
		{
			name:          "empty quoted non-first argument preserved",
			raw:           `python3 -c "" ''`,
			wantArgv:      []string{"python3", "-c", "", ""},
			wantWorkspace: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			argv, hasWorkspace, err := TokenizeRunCmd(tc.raw)
			if err != nil {
				t.Fatalf("TokenizeRunCmd(%q) unexpected error: %v", tc.raw, err)
			}
			if !slices.Equal(argv, tc.wantArgv) {
				t.Fatalf("argv = %#v, want %#v", argv, tc.wantArgv)
			}
			if hasWorkspace != tc.wantWorkspace {
				t.Fatalf("hasWorkspace = %v, want %v", hasWorkspace, tc.wantWorkspace)
			}
		})
	}
}

func TestTokenizeRunCmdRejected(t *testing.T) {
	t.Parallel()

	metachars := []string{"|", "&", ";", "<", ">", "(", ")", "$", "`"}
	for _, mc := range metachars {
		t.Run("unquoted_metachar_"+mc, func(t *testing.T) {
			t.Parallel()
			raw := "python3 server.py " + mc + " arg"
			_, _, err := TokenizeRunCmd(raw)
			if err == nil || !strings.Contains(err.Error(), "metacharacter") {
				t.Fatalf("TokenizeRunCmd(%q) err = %v, want metacharacter rejection", raw, err)
			}
		})
	}

	otherBad := []struct {
		name    string
		raw     string
		wantErr string
	}{
		{name: "empty string", raw: "", wantErr: "empty argv"},
		{name: "whitespace only", raw: "   \t\n  ", wantErr: "empty argv"},
		{name: "empty first token", raw: `"" --arg`, wantErr: "empty executable"},
		{name: "single-quoted empty first token", raw: `'' --arg`, wantErr: "empty executable"},
		{name: "unterminated single quote", raw: "python3 'server.py", wantErr: "unterminated single quote"},
		{name: "unterminated double quote", raw: `python3 "server.py`, wantErr: "unterminated double quote"},
		{name: "unterminated double quote after escaped quote", raw: `python3 "server.py\"`, wantErr: "unterminated double quote"},
		{name: "trailing backslash inside double quote", raw: `python3 "abc\`, wantErr: "unterminated"},
		{name: "trailing backslash outside quotes", raw: `python3 server.py\`, wantErr: "unterminated escape"},
		{name: "unquoted variable syntax", raw: "python3 $HOME/server.py", wantErr: "metacharacter"},
		{name: "unquoted command substitution", raw: "python3 $(pwd)/server.py", wantErr: "metacharacter"},
		{name: "unquoted backtick substitution", raw: "python3 `pwd`/server.py", wantErr: "metacharacter"},
		{name: "NUL byte", raw: "python3\x00server.py", wantErr: "NUL"},
	}

	for _, tc := range otherBad {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, _, err := TokenizeRunCmd(tc.raw)
			if err == nil || !strings.Contains(strings.ToLower(err.Error()), strings.ToLower(tc.wantErr)) {
				t.Fatalf("TokenizeRunCmd(%q) err = %v, want substring %q", tc.raw, err, tc.wantErr)
			}
		})
	}
}

func TestValidateTargetEnv(t *testing.T) {
	t.Parallel()
	valid := []EnvVar{
		{Key: "API_TOKEN", Value: "secret-123"},
		{Key: "PYTHONDONTWRITEBYTECODE", Value: "1"},
	}
	if err := ValidateTargetEnv(valid); err != nil {
		t.Fatalf("ValidateTargetEnv(valid) = %v", err)
	}
	tooMany := make([]EnvVar, 33)
	for i := range tooMany {
		tooMany[i] = EnvVar{Key: fmt.Sprintf("K_%d", i), Value: "v"}
	}
	for _, tc := range []struct {
		name    string
		entries []EnvVar
	}{
		{"over cap", tooMany},
		{"duplicate key", []EnvVar{{Key: "FOO", Value: "1"}, {Key: "FOO", Value: "2"}}},
		{"blocked loader key", []EnvVar{{Key: "LD_PRELOAD", Value: "/x.so"}}},
		{"blocked pythonpath", []EnvVar{{Key: "PYTHONPATH", Value: "/x"}}},
		{"blocked pythondontwritebytecode value", []EnvVar{{Key: "PYTHONDONTWRITEBYTECODE", Value: "0"}}},
		{"NUL in value", []EnvVar{{Key: "FOO", Value: "a\x00b"}}},
		{"oversized value", []EnvVar{{Key: "FOO", Value: strings.Repeat("a", 4097)}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if err := ValidateTargetEnv(tc.entries); err == nil {
				t.Fatalf("ValidateTargetEnv(%s) succeeded, want error", tc.name)
			}
		})
	}
}

func TestParseVersionQueryAllowSubcommandFalse(t *testing.T) {
	t.Parallel()
	if ok, err := ParseVersionQuery([]string{"--version"}, false); !ok || err != nil {
		t.Fatalf("--version with allowSubcommand=false: ok=%v err=%v", ok, err)
	}
	if ok, err := ParseVersionQuery([]string{"version"}, false); ok || err != nil {
		t.Fatalf("bare version with allowSubcommand=false: ok=%v err=%v, want (false, nil)", ok, err)
	}
}
