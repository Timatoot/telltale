package config

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/Timatoot/telltale/internal/model"
)

const (
	// DefaultFailOn is the default minimum severity threshold that gates a scan.
	DefaultFailOn = "high"
	// DefaultTimeout is the default per-verification-session timeout.
	DefaultTimeout = 30 * time.Second
	// DefaultVerifyBudget is the default total wall-clock budget for dynamic verification.
	DefaultVerifyBudget = 10 * time.Minute

	// SeccompAuto probes kernel seccomp support and degrades cleanly when unavailable.
	SeccompAuto = "auto"
	// SeccompRequire fails closed when host seccomp instrumentation is unavailable.
	SeccompRequire = "require"
	// SeccompOff disables seccomp instrumentation.
	SeccompOff = "off"

	// StubLoopbackURL is the synthetic RFC 5737 HTTP endpoint expanded for {stub_url}.
	StubLoopbackURL = "http://198.51.100.10:8080"

	workspacePlaceholder = "{workspace}"
	workspaceMountPath   = "/workspace"
	stubURLPlaceholder   = "{stub_url}"
	maxTargetEnvPairs    = 32
	maxTargetEnvValue    = 4 << 10
)

// EnvVar is an explicit environment key and value for the target.
type EnvVar struct {
	Key   string
	Value string
}

// Config holds the validated runtime configuration parsed strictly from CLI flags.
type Config struct {
	VersionOnly          bool
	HelpText             string
	RepoPath             string
	Languages            []string
	IncludeBuild         bool
	Interfile            bool
	JSONPath             string
	SARIFPath            string
	HTMLPath             string
	NoColor              bool
	FailOn               string
	VerifiedOnly         bool
	Strict               bool
	Verify               bool
	Image                string
	RunCmd               string
	RunCmdArgv           []string
	HasWorkspaceClaim    bool
	WorkspaceClaimSource string
	TargetEnv            []EnvVar
	SeccompMode          string
	Timeout              time.Duration
	VerifyBudget         time.Duration
	Probe                *ProbeConfig
	Eval                 *EvalConfig

	originalTargetEnvValues []string
}

// ParseVersionQuery recognizes the leading version flags and, optionally, the version subcommand.
func ParseVersionQuery(args []string, allowSubcommand bool) (bool, error) {
	if len(args) == 0 {
		return false, nil
	}
	arg := args[0]
	if arg != "--version" && arg != "-version" && (!allowSubcommand || arg != "version") {
		return false, nil
	}
	if len(args) != 1 {
		return false, errors.New("version query must be the sole argument")
	}
	return true, nil
}

const topLevelHelp = `Usage:
  telltale audit <repo-path> [flags]
  telltale probe <url> [flags]
  telltale eval [flags]
  telltale audit --help
  telltale probe --help
  telltale eval --help
  telltale --version
`

// FlagUsage formats usage and defaults for a command's flag set.
func FlagUsage(fs *flag.FlagSet, invocation string) string {
	var usage strings.Builder
	_, _ = fmt.Fprintf(&usage, "Usage: %s\n\nFlags:\n", invocation)
	fs.SetOutput(&usage)
	fs.PrintDefaults()
	return usage.String()
}

// Parse validates CLI arguments for a help or version query or the audit subcommand.
func Parse(args []string) (Config, error) {
	if showVersion, err := ParseVersionQuery(args, true); showVersion || err != nil {
		return Config{VersionOnly: showVersion}, err
	}
	if len(args) == 0 {
		return Config{}, errors.New(`missing subcommand: expected "audit <repo-path> [flags]"`)
	}
	if len(args) == 1 {
		switch args[0] {
		case "--help", "-h", "-help", "help":
			return Config{HelpText: topLevelHelp}, nil
		}
	}
	if len(args) == 2 && args[0] == "help" && args[1] == "audit" {
		args = []string{"audit", "--help"}
	}
	if len(args) == 2 && args[0] == "help" && args[1] == "probe" {
		args = []string{"probe", "--help"}
	}
	if len(args) == 2 && args[0] == "help" && args[1] == "eval" {
		args = []string{"eval", "--help"}
	}
	if args[0] == "probe" {
		return parseProbe(args[1:])
	}
	if args[0] == "eval" {
		return ParseEval(args[1:])
	}
	if args[0] != "audit" {
		return Config{}, fmt.Errorf(`unknown subcommand %q: expected "audit", "probe", or "eval"`, args[0])
	}

	var cfg Config
	fs := flag.NewFlagSet("audit", flag.ContinueOnError)
	fs.SetOutput(io.Discard)

	lang := fs.String("lang", "all", "Source languages to scan (all or a comma-separated list of python/py, typescript/ts, javascript/js)")
	fs.BoolVar(&cfg.IncludeBuild, "include-build", false, "Include compiled build directories even when sibling source exists")
	fs.BoolVar(&cfg.Interfile, "interfile", false, "Request Opengrep interfile analysis")
	fs.StringVar(&cfg.JSONPath, "json", "", "Write Canonical JSON "+model.SchemaVersion+" report to path")
	fs.StringVar(&cfg.SARIFPath, "sarif", "", "Write SARIF 2.1.0 report to path")
	fs.StringVar(&cfg.HTMLPath, "html", "", "Write standalone HTML report to path")
	fs.BoolVar(&cfg.NoColor, "no-color", false, "Disable ANSI color in terminal output")
	fs.StringVar(&cfg.FailOn, "fail-on", DefaultFailOn, "Minimum gating severity (critical|high|medium|low)")
	fs.BoolVar(&cfg.VerifiedOnly, "verified-only", false, "Gate only on proven static or confirmed dynamic findings")
	fs.BoolVar(&cfg.Strict, "strict", false, "Exit 3 on incomplete coverage or inconclusive/skipped dynamic outcomes")
	fs.BoolVar(&cfg.Verify, "verify", false, "Enable hardened Rootless Podman dynamic verification (requires --image)")
	fs.StringVar(&cfg.Image, "image", "", "Pre-existing local OCI image ref for --verify")
	fs.StringVar(&cfg.RunCmd, "run-cmd", "", "Override container ENTRYPOINT/CMD (shell-free; {workspace} claims FS boundary)")
	var targetEnvErr error
	fs.Func("target-env", "Literal target environment KEY=VALUE (repeatable; {workspace} claims FS boundary)", func(pair string) error {
		if targetEnvErr == nil {
			targetEnvErr = cfg.addTargetEnv(pair)
		}
		// FlagSet includes the original value in errors returned by callbacks.
		return nil
	})
	fs.StringVar(&cfg.SeccompMode, "seccomp", SeccompAuto, "Kernel seccomp telemetry mode for --verify (auto|require|off)")
	fs.DurationVar(&cfg.Timeout, "timeout", DefaultTimeout, "Per-verification-session timeout")
	fs.DurationVar(&cfg.VerifyBudget, "verify-budget", DefaultVerifyBudget, "Total dynamic verification wall-clock budget")

	flagArgs, positionals := SplitArgs(fs, args[1:])
	if err := fs.Parse(flagArgs); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return Config{HelpText: FlagUsage(fs, "telltale audit <repo-path> [flags]")}, nil
		}
		return Config{}, fmt.Errorf("parse audit flags: %w", err)
	}
	if targetEnvErr != nil {
		return Config{}, targetEnvErr
	}
	if fs.NArg() > 0 {
		positionals = append(positionals, fs.Args()...)
	}

	if len(positionals) == 0 {
		return Config{}, errors.New("missing required <repo-path> argument")
	}
	if len(positionals) > 1 {
		return Config{}, fmt.Errorf("unexpected extra positional arguments: %v", positionals[1:])
	}
	if strings.TrimSpace(positionals[0]) == "" {
		return Config{}, errors.New("repository path must not be empty")
	}
	cfg.RepoPath = positionals[0]

	languages, err := ParseLanguages(*lang)
	if err != nil {
		return Config{}, err
	}
	cfg.Languages = languages

	seen := make(map[string]bool)
	fs.Visit(func(f *flag.Flag) {
		seen[f.Name] = true
	})

	if err := validateConfig(&cfg, seen); err != nil {
		return Config{}, err
	}

	return cfg, nil
}

var targetEnvKey = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

func (cfg *Config) addTargetEnv(pair string) error {
	if len(cfg.TargetEnv) >= maxTargetEnvPairs {
		return errors.New("--target-env accepts at most 32 pairs")
	}
	key, value, ok := strings.Cut(pair, "=")
	if !ok {
		return errors.New("--target-env requires KEY=VALUE with a valid environment key")
	}
	if err := validateTargetEnvEntry(cfg.TargetEnv, EnvVar{Key: key, Value: value}); err != nil {
		return err
	}
	originalValue := value
	if strings.Contains(value, workspacePlaceholder) {
		cfg.originalTargetEnvValues = append(cfg.originalTargetEnvValues, originalValue)
		value = strings.ReplaceAll(value, workspacePlaceholder, workspaceMountPath)
		cfg.HasWorkspaceClaim = true
		cfg.WorkspaceClaimSource = "target_env_workspace_placeholder"
	}
	if strings.Contains(value, stubURLPlaceholder) {
		if !strings.Contains(originalValue, workspacePlaceholder) {
			cfg.originalTargetEnvValues = append(cfg.originalTargetEnvValues, originalValue)
		}
		value = strings.ReplaceAll(value, stubURLPlaceholder, StubLoopbackURL)
	}
	cfg.TargetEnv = append(cfg.TargetEnv, EnvVar{Key: key, Value: value})
	return nil
}

// ValidateTargetEnv applies the CLI's literal environment rules at runtime boundaries.
func ValidateTargetEnv(entries []EnvVar) error {
	if len(entries) > maxTargetEnvPairs {
		return errors.New("--target-env accepts at most 32 pairs")
	}
	for i, entry := range entries {
		if err := validateTargetEnvEntry(entries[:i], entry); err != nil {
			return err
		}
	}
	return nil
}

func validateTargetEnvEntry(previous []EnvVar, entry EnvVar) error {
	key, value := entry.Key, entry.Value
	if !targetEnvKey.MatchString(key) {
		return errors.New("--target-env requires KEY=VALUE with a valid environment key")
	}
	if len(value) > maxTargetEnvValue {
		return errors.New("--target-env value exceeds 4 KiB")
	}
	if strings.ContainsRune(value, 0) {
		return errors.New("--target-env value contains a NUL byte")
	}
	if forbiddenTargetEnvKey(strings.ToUpper(key)) {
		return errors.New("--target-env uses a forbidden environment key")
	}
	if key == "PYTHONDONTWRITEBYTECODE" && value != "1" {
		return errors.New("--target-env conflicts with a fixed sandbox setting")
	}
	if slices.ContainsFunc(previous, func(v EnvVar) bool { return v.Key == key }) {
		return errors.New("--target-env contains a duplicate key")
	}
	return nil
}

func forbiddenTargetEnvKey(key string) bool {
	switch key {
	case "PATH", "HOME", "TMPDIR", "TEMP", "TMP",
		"PYTHONPATH", "PYTHONSTARTUP", "PYTHONHOME", "PYTHONINSPECT",
		"NODE_OPTIONS", "NODE_PATH", "NODE_EXTRA_CA_CERTS",
		"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY":
		return true
	}
	for _, prefix := range [...]string{"LD_", "DYLD_", "UV_", "CONTAINER_", "DOCKER_", "PODMAN_", "XDG_"} {
		if strings.HasPrefix(key, prefix) {
			return true
		}
	}
	return false
}

// RedactedTargetEnvValues returns secret-like supplied and expanded values to scrub.
// Values shorter than 8 bytes, literal workspace placeholders/paths, and plain
// lowercase ASCII words shorter than 16 bytes (such as "info", "none", "json",
// "localhost", or "production") are excluded so ordinary startup config cannot
// collide with report schema keys, enum literals, or markup.
func (cfg Config) RedactedTargetEnvValues() []string {
	var values []string
	add := func(value string) {
		if isProtectedTargetEnvValue(value) && !slices.Contains(values, value) {
			values = append(values, value)
		}
	}
	for _, entry := range cfg.TargetEnv {
		add(entry.Value)
	}
	for _, value := range cfg.originalTargetEnvValues {
		add(value)
	}
	return values
}

func isProtectedTargetEnvValue(value string) bool {
	if len(value) < 8 || value == workspaceMountPath || value == workspacePlaceholder ||
		value == StubLoopbackURL || value == stubURLPlaceholder {
		return false
	}
	if len(value) >= 16 {
		return true
	}
	for i := range len(value) {
		if value[i] < 'a' || value[i] > 'z' {
			return true
		}
	}
	return false
}

func ParseLanguages(raw string) ([]string, error) {
	var languages []string
	var all bool
	for token := range strings.SplitSeq(raw, ",") {
		var lang string
		switch strings.ToLower(strings.TrimSpace(token)) {
		case "all":
			all = true
			continue
		case "py", model.LangPython:
			lang = model.LangPython
		case "ts", model.LangTypeScript:
			lang = model.LangTypeScript
		case "js", model.LangJavaScript:
			lang = model.LangJavaScript
		default:
			return nil, fmt.Errorf("invalid --lang token %q", token)
		}
		if !slices.Contains(languages, lang) {
			languages = append(languages, lang)
		}
	}
	if all {
		if len(languages) > 0 {
			return nil, errors.New("--lang all cannot be combined with specific languages")
		}
		return []string{model.LangJavaScript, model.LangPython, model.LangTypeScript}, nil
	}
	slices.Sort(languages)
	return languages, nil
}

func validateConfig(cfg *Config, seen map[string]bool) error {
	if seen["json"] && strings.TrimSpace(cfg.JSONPath) == "" {
		return errors.New("--json path must not be empty")
	}
	if seen["sarif"] && strings.TrimSpace(cfg.SARIFPath) == "" {
		return errors.New("--sarif path must not be empty")
	}
	if seen["html"] && strings.TrimSpace(cfg.HTMLPath) == "" {
		return errors.New("--html path must not be empty")
	}

	if !ValidFailOn(cfg.FailOn) {
		return fmt.Errorf("invalid --fail-on value %q: must be one of critical, high, medium, low", cfg.FailOn)
	}
	if cfg.Timeout <= 0 {
		return fmt.Errorf("--timeout must be positive, got %s", cfg.Timeout)
	}
	if cfg.VerifyBudget <= 0 {
		return fmt.Errorf("--verify-budget must be positive, got %s", cfg.VerifyBudget)
	}
	if cfg.Verify && strings.TrimSpace(cfg.Image) == "" {
		return errors.New("--verify requires --image")
	}
	if seen["image"] && strings.TrimSpace(cfg.Image) == "" {
		return errors.New("--image must not be empty")
	}
	if !ValidSeccompMode(cfg.SeccompMode) {
		return fmt.Errorf("invalid --seccomp value %q: must be one of auto, require, off", cfg.SeccompMode)
	}
	if seen["seccomp"] && !cfg.Verify {
		return errors.New("--seccomp requires --verify")
	}

	if seen["run-cmd"] {
		argv, hasWorkspace, err := TokenizeRunCmd(cfg.RunCmd)
		if err != nil {
			return fmt.Errorf("invalid --run-cmd: %w", err)
		}
		cfg.RunCmdArgv = argv
		if hasWorkspace {
			cfg.HasWorkspaceClaim = true
			cfg.WorkspaceClaimSource = "run_cmd_workspace_placeholder"
		}
	}

	return nil
}

// TokenizeRunCmd splits a --run-cmd string into an explicit argv slice without invoking a shell.
//
// Rules (docs/architecture/contracts-and-reporting.md §2.1):
//   - Split on unquoted ASCII whitespace.
//   - Single quotes ('...') are completely literal.
//   - Inside double quotes ("..."), only \" and \\ are escapes.
//   - Outside quotes, \ escapes the next character.
//   - No variable, glob, tilde, or command expansion is ever performed.
//   - Rejects unquoted shell metacharacters (| & ; < > ( ) $ `), unterminated quotes/escapes,
//     NUL bytes, or empty argv.
//   - Replaces every literal {workspace} in any resulting token with /workspace and reports
//     whether at least one replacement occurred.
func TokenizeRunCmd(raw string) ([]string, bool, error) {
	if strings.ContainsRune(raw, 0) {
		return nil, false, errors.New("NUL byte is forbidden")
	}

	const (
		stateUnquoted = iota
		stateSingleQuote
		stateDoubleQuote
	)

	runes := []rune(raw)
	state := stateUnquoted
	var tokens []string
	var cur strings.Builder
	inToken := false

	for i := 0; i < len(runes); i++ {
		r := runes[i]
		switch state {
		case stateUnquoted:
			switch {
			case isASCIIWhitespace(r):
				if inToken {
					tokens = append(tokens, cur.String())
					cur.Reset()
					inToken = false
				}
			case r == '\'':
				state = stateSingleQuote
				inToken = true
			case r == '"':
				state = stateDoubleQuote
				inToken = true
			case r == '\\':
				if i+1 >= len(runes) {
					return nil, false, errors.New("unterminated escape sequence")
				}
				i++
				cur.WriteRune(runes[i])
				inToken = true
			case isForbiddenMetachar(r):
				return nil, false, fmt.Errorf("unquoted shell metacharacter %q is forbidden", r)
			default:
				cur.WriteRune(r)
				inToken = true
			}
		case stateSingleQuote:
			if r == '\'' {
				state = stateUnquoted
			} else {
				cur.WriteRune(r)
			}
		case stateDoubleQuote:
			switch r {
			case '"':
				state = stateUnquoted
			case '\\':
				if i+1 >= len(runes) {
					return nil, false, errors.New("unterminated double quote")
				}
				next := runes[i+1]
				if next == '"' || next == '\\' {
					cur.WriteRune(next)
					i++
				} else {
					cur.WriteRune('\\')
				}
			default:
				cur.WriteRune(r)
			}
		}
	}

	switch state {
	case stateSingleQuote:
		return nil, false, errors.New("unterminated single quote")
	case stateDoubleQuote:
		return nil, false, errors.New("unterminated double quote")
	}

	if inToken {
		tokens = append(tokens, cur.String())
	}
	if len(tokens) == 0 {
		return nil, false, errors.New("empty argv")
	}
	if tokens[0] == "" {
		return nil, false, errors.New("empty executable in argv")
	}

	hasWorkspace := false
	for i, tok := range tokens {
		if strings.Contains(tok, workspacePlaceholder) {
			hasWorkspace = true
			tokens[i] = strings.ReplaceAll(tok, workspacePlaceholder, workspaceMountPath)
		}
	}

	return tokens, hasWorkspace, nil
}

// SplitArgs separates flags from positional arguments so both
// `telltale audit <repo> [flags]` and `telltale audit [flags] <repo>` work
// while respecting `--` as the end-of-flags separator.
func SplitArgs(fs *flag.FlagSet, args []string) (flagArgs, positionals []string) {
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			positionals = append(positionals, args[i+1:]...)
			break
		}
		if len(arg) > 1 && arg[0] == '-' {
			flagArgs = append(flagArgs, arg)
			name, hasEq := parseFlagTokenName(arg)
			if !hasEq {
				if f := fs.Lookup(name); f != nil && !isBoolFlag(f) && i+1 < len(args) {
					i++
					flagArgs = append(flagArgs, args[i])
				}
			}
			continue
		}
		positionals = append(positionals, arg)
	}
	return flagArgs, positionals
}

func parseFlagTokenName(arg string) (name string, hasEq bool) {
	trimmed := strings.TrimPrefix(arg, "--")
	if len(trimmed) == len(arg) {
		trimmed = strings.TrimPrefix(arg, "-")
	}
	if idx := strings.IndexByte(trimmed, '='); idx >= 0 {
		return trimmed[:idx], true
	}
	return trimmed, false
}

func isBoolFlag(f *flag.Flag) bool {
	type boolFlag interface {
		IsBoolFlag() bool
	}
	bf, ok := f.Value.(boolFlag)
	return ok && bf.IsBoolFlag()
}

func ValidFailOn(v string) bool {
	switch v {
	case "critical", "high", "medium", "low":
		return true
	default:
		return false
	}
}

// ValidSeccompMode reports whether v is a supported --seccomp mode.
func ValidSeccompMode(v string) bool {
	switch v {
	case SeccompAuto, SeccompRequire, SeccompOff:
		return true
	default:
		return false
	}
}

func isASCIIWhitespace(r rune) bool {
	switch r {
	case ' ', '\t', '\n', '\r', '\v', '\f':
		return true
	default:
		return false
	}
}

func isForbiddenMetachar(r rune) bool {
	switch r {
	case '|', '&', ';', '<', '>', '(', ')', '$', '`':
		return true
	default:
		return false
	}
}
