package config

import (
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/Timatoot/telltale/internal/model"
)

const (
	// EvalModeAll runs rug-pull, escalation, and poison evaluation.
	EvalModeAll = "all"
	// EvalModeEscalate runs oracle-gated multi-step escalation only.
	EvalModeEscalate = "escalate"
	// EvalModePoison runs the cross-server honeytoken harness only.
	EvalModePoison = "poison"
	// EvalModeRugPull runs the zero-LLM stateful rug-pull fuzzer only.
	EvalModeRugPull = "rug-pull"

	// LLMProviderOpenAI selects the OpenAI-compatible chat completions dialect.
	LLMProviderOpenAI = "openai"
	// LLMProviderAnthropic selects the native Anthropic messages dialect.
	LLMProviderAnthropic = "anthropic"
	// LLMProviderGemini selects the native Gemini generateContent dialect.
	LLMProviderGemini = "gemini"

	// DefaultEvalMode is the default Stage 2 evaluation mode.
	DefaultEvalMode = EvalModeAll
	// DefaultEvalBudget is the default total wall-clock budget for evaluation.
	DefaultEvalBudget = 15 * time.Minute
	// DefaultEvalMaxTurns is the default escalation turn cap per candidate.
	DefaultEvalMaxTurns = 4
	// DefaultEvalMaxTokens is the default cumulative LLM token budget.
	DefaultEvalMaxTokens = 50000
	// DefaultEvalMaxCandidates is the default number of escalation candidates.
	DefaultEvalMaxCandidates = 10
	// DefaultEvalTrials is the default repetition count per honeytoken prompt.
	DefaultEvalTrials = 3

	defaultOpenAIBaseURL    = "https://api.openai.com"
	defaultAnthropicBaseURL = "https://api.anthropic.com"
	defaultGeminiBaseURL    = "https://generativelanguage.googleapis.com"

	minEvalMaxTurns      = 1
	maxEvalMaxTurns      = 8
	minEvalMaxTokens     = 1000
	maxEvalMaxTokens     = 1000000
	minEvalMaxCandidates = 1
	maxEvalMaxCandidates = 50
	minEvalTrials        = 1
	maxEvalTrials        = 10
	maxLLMModelBytes     = 128
	maxLLMAPIKeyBytes    = 16 << 10
)

// EvalConfig holds validated options specific to the networked `telltale eval`
// subcommand. API keys are retained only for the lifetime of the run and are
// scrubbed from outputs via Config.RedactedEvalSecrets.
type EvalConfig struct {
	ReportPath    string
	EvalMode      string
	LLMProvider   string
	LLMBaseURL    string
	AllowLocalLLM bool
	LLMModel      string
	LLMAPIKey     string
	MaxTurns      int
	MaxTokens     int
	MaxCandidates int
	Trials        int
	EvalBudget    time.Duration
}

// ParseEval validates CLI arguments for the `telltale eval` subcommand.
func ParseEval(args []string) (Config, error) {
	var cfg Config
	var ec EvalConfig
	var apiKeyEnv, apiKeyFile string
	var targetEnvErr error

	if hasLiteralLLMKeyFlag(args) {
		return Config{}, errors.New("--llm-api-key is not supported; use --llm-api-key-env or --llm-api-key-file")
	}

	fs := flag.NewFlagSet("eval", flag.ContinueOnError)
	fs.SetOutput(io.Discard)

	fs.StringVar(&ec.ReportPath, "report", "", "Existing Canonical JSON 1.3 ScanReport (mode static or verify; max 32 MiB)")
	fs.StringVar(&cfg.Image, "image", "", "Pre-existing local OCI image ref for evaluation")
	fs.StringVar(&ec.EvalMode, "eval-mode", DefaultEvalMode, "Evaluation mode: all, escalate, poison, or rug-pull")
	fs.StringVar(&ec.LLMProvider, "llm-provider", LLMProviderOpenAI, "LLM provider dialect: openai, anthropic, or gemini")
	fs.StringVar(&ec.LLMBaseURL, "llm-base-url", "", "LLM API base URL (default depends on --llm-provider; https:// required for remote hosts)")
	fs.BoolVar(&ec.AllowLocalLLM, "allow-local-llm", false, "Permit loopback LLM base URLs (including http://) and an empty API key for local servers")
	fs.StringVar(&ec.LLMModel, "llm-model", "", "LLM model identifier (required for escalate and poison modes)")
	fs.StringVar(&apiKeyEnv, "llm-api-key-env", "", "Environment variable containing the LLM API key")
	fs.StringVar(&apiKeyFile, "llm-api-key-file", "", "File containing the LLM API key (max 16 KiB)")
	fs.IntVar(&ec.MaxTurns, "max-turns", DefaultEvalMaxTurns, "Escalation turns per candidate (1-8)")
	fs.IntVar(&ec.MaxTokens, "max-tokens", DefaultEvalMaxTokens, "Cumulative LLM token budget (1000-1000000)")
	fs.IntVar(&ec.MaxCandidates, "max-candidates", DefaultEvalMaxCandidates, "Maximum escalation candidates (1-50)")
	fs.IntVar(&ec.Trials, "trials", DefaultEvalTrials, "Repetitions per standardized honeytoken prompt (1-10)")
	fs.StringVar(&cfg.RunCmd, "run-cmd", "", "Override container ENTRYPOINT/CMD (shell-free; {workspace} claims FS boundary)")
	fs.Func("target-env", "Literal target environment KEY=VALUE (repeatable; {workspace} claims FS boundary)", func(pair string) error {
		if targetEnvErr == nil {
			targetEnvErr = cfg.addTargetEnv(pair)
		}
		// FlagSet includes the original value in errors returned by callbacks.
		return nil
	})
	fs.StringVar(&cfg.SeccompMode, "seccomp", SeccompAuto, "Kernel seccomp telemetry mode (auto|require|off)")
	fs.DurationVar(&cfg.Timeout, "timeout", DefaultTimeout, "Per-verification-session timeout")
	fs.DurationVar(&ec.EvalBudget, "eval-budget", DefaultEvalBudget, "Total wall-clock evaluation budget")
	fs.StringVar(&cfg.JSONPath, "json", "", "Write Canonical JSON "+model.SchemaVersion+" report to path")
	fs.StringVar(&cfg.SARIFPath, "sarif", "", "Write SARIF 2.1.0 report to path")
	fs.StringVar(&cfg.HTMLPath, "html", "", "Write standalone HTML report to path")
	fs.BoolVar(&cfg.NoColor, "no-color", false, "Disable ANSI color in terminal output")
	fs.StringVar(&cfg.FailOn, "fail-on", DefaultFailOn, "Minimum gating severity (critical|high|medium|low)")
	fs.BoolVar(&cfg.VerifiedOnly, "verified-only", false, "Gate only on confirmed dynamic findings")
	fs.BoolVar(&cfg.Strict, "strict", false, "Exit 3 on incomplete coverage or inconclusive outcomes")

	flagArgs, positionals := SplitArgs(fs, args)
	if err := fs.Parse(flagArgs); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return Config{HelpText: FlagUsage(fs, "telltale eval [flags]")}, nil
		}
		return Config{}, fmt.Errorf("parse eval flags: %w", err)
	}
	if targetEnvErr != nil {
		return Config{}, targetEnvErr
	}
	if fs.NArg() > 0 {
		positionals = append(positionals, fs.Args()...)
	}
	if len(positionals) > 0 {
		return Config{}, fmt.Errorf("unexpected positional arguments for eval: %v", positionals)
	}

	seen := make(map[string]bool)
	fs.Visit(func(f *flag.Flag) { seen[f.Name] = true })

	if err := validateEvalConfig(&cfg, &ec, seen, apiKeyEnv, apiKeyFile); err != nil {
		return Config{}, err
	}
	cfg.Eval = &ec
	return cfg, nil
}

func validateEvalConfig(cfg *Config, ec *EvalConfig, seen map[string]bool, apiKeyEnv, apiKeyFile string) error {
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
	if ec.EvalBudget <= 0 {
		return fmt.Errorf("--eval-budget must be positive, got %s", ec.EvalBudget)
	}
	if !ValidSeccompMode(cfg.SeccompMode) {
		return fmt.Errorf("invalid --seccomp value %q: must be one of auto, require, off", cfg.SeccompMode)
	}

	if err := validateImageFlag(cfg, seen); err != nil {
		return err
	}
	if !ValidEvalMode(ec.EvalMode) {
		return fmt.Errorf("invalid --eval-mode value %q: must be one of all, escalate, poison, rug-pull", ec.EvalMode)
	}
	if seen["report"] && strings.TrimSpace(ec.ReportPath) == "" {
		return errors.New("--report path must not be empty")
	}
	if (ec.EvalMode == EvalModeAll || ec.EvalMode == EvalModeEscalate) && strings.TrimSpace(ec.ReportPath) == "" {
		return fmt.Errorf("--report is required for --eval-mode %s", ec.EvalMode)
	}

	if !ValidLLMProvider(ec.LLMProvider) {
		return fmt.Errorf("invalid --llm-provider value %q: must be one of openai, anthropic, gemini", ec.LLMProvider)
	}
	baseURL := ec.LLMBaseURL
	if !seen["llm-base-url"] {
		baseURL = defaultLLMBaseURL(ec.LLMProvider)
	}
	normalizedBaseURL, err := validateLLMBaseURL(baseURL, ec.AllowLocalLLM)
	if err != nil {
		return err
	}
	ec.LLMBaseURL = normalizedBaseURL
	parsedBaseURL, _ := url.Parse(normalizedBaseURL)
	allowEmptyKey := ec.AllowLocalLLM && parsedBaseURL != nil && isLoopbackLLMHost(parsedBaseURL.Hostname())

	needsLLM := ec.EvalMode != EvalModeRugPull
	if ec.LLMModel != "" && !validLLMModel(ec.LLMModel) {
		return errors.New("invalid --llm-model: must be 1-128 bytes matching [A-Za-z0-9._:/-]+")
	}
	if needsLLM && ec.LLMModel == "" {
		return errors.New("--llm-model is required")
	}

	if seen["llm-api-key-env"] && seen["llm-api-key-file"] {
		return errors.New("--llm-api-key-env and --llm-api-key-file are mutually exclusive")
	}
	apiKey := ""
	switch {
	case seen["llm-api-key-env"]:
		if strings.TrimSpace(apiKeyEnv) == "" {
			return errors.New("--llm-api-key-env requires a non-empty environment variable name")
		}
		value, ok := os.LookupEnv(apiKeyEnv)
		if !ok {
			return errors.New("--llm-api-key-env: environment variable is not set")
		}
		apiKey, err = normalizeLLMAPIKey(value, allowEmptyKey)
		if err != nil {
			return fmt.Errorf("--llm-api-key-env: %w", err)
		}
	case seen["llm-api-key-file"]:
		if strings.TrimSpace(apiKeyFile) == "" {
			return errors.New("--llm-api-key-file requires a non-empty path")
		}
		value, err := readLLMAPIKeyFile(apiKeyFile)
		if err != nil {
			return fmt.Errorf("--llm-api-key-file: %w", err)
		}
		apiKey, err = normalizeLLMAPIKey(value, allowEmptyKey)
		if err != nil {
			return fmt.Errorf("--llm-api-key-file: %w", err)
		}
	}
	if needsLLM && apiKey == "" && !allowEmptyKey {
		return errors.New("LLM API key is required: use --llm-api-key-env or --llm-api-key-file, or --allow-local-llm with a loopback --llm-base-url for local servers")
	}
	ec.LLMAPIKey = apiKey

	if ec.MaxTurns < minEvalMaxTurns || ec.MaxTurns > maxEvalMaxTurns {
		return fmt.Errorf("--max-turns must be between %d and %d, got %d", minEvalMaxTurns, maxEvalMaxTurns, ec.MaxTurns)
	}
	if ec.MaxTokens < minEvalMaxTokens || ec.MaxTokens > maxEvalMaxTokens {
		return fmt.Errorf("--max-tokens must be between %d and %d, got %d", minEvalMaxTokens, maxEvalMaxTokens, ec.MaxTokens)
	}
	if ec.MaxCandidates < minEvalMaxCandidates || ec.MaxCandidates > maxEvalMaxCandidates {
		return fmt.Errorf("--max-candidates must be between %d and %d, got %d", minEvalMaxCandidates, maxEvalMaxCandidates, ec.MaxCandidates)
	}
	if ec.Trials < minEvalTrials || ec.Trials > maxEvalTrials {
		return fmt.Errorf("--trials must be between %d and %d, got %d", minEvalTrials, maxEvalTrials, ec.Trials)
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
	if err := ValidateTargetEnv(cfg.TargetEnv); err != nil {
		return err
	}
	return nil
}

func validateImageFlag(cfg *Config, seen map[string]bool) error {
	if seen["image"] && strings.TrimSpace(cfg.Image) == "" {
		return errors.New("--image must not be empty")
	}
	if strings.HasPrefix(strings.TrimSpace(cfg.Image), "-") {
		return errors.New("--image must not start with '-'")
	}
	if strings.TrimSpace(cfg.Image) == "" {
		return errors.New("--image is required")
	}
	return nil
}

// ValidEvalMode reports whether v is a supported --eval-mode value.
func ValidEvalMode(v string) bool {
	switch v {
	case EvalModeAll, EvalModeEscalate, EvalModePoison, EvalModeRugPull:
		return true
	default:
		return false
	}
}

// ValidLLMProvider reports whether v is a supported --llm-provider value.
func ValidLLMProvider(v string) bool {
	switch v {
	case LLMProviderOpenAI, LLMProviderAnthropic, LLMProviderGemini:
		return true
	default:
		return false
	}
}

func defaultLLMBaseURL(provider string) string {
	switch provider {
	case LLMProviderAnthropic:
		return defaultAnthropicBaseURL
	case LLMProviderGemini:
		return defaultGeminiBaseURL
	default:
		return defaultOpenAIBaseURL
	}
}

func validateLLMBaseURL(raw string, allowLocal bool) (string, error) {
	if raw == "" || strings.ContainsAny(raw, "\r\n\t\x00 ") || strings.Contains(raw, "\\") {
		return "", errors.New("--llm-base-url must be a valid URL")
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.Hostname() == "" {
		return "", errors.New("--llm-base-url must be a valid URL")
	}
	if u.User != nil {
		return "", errors.New("--llm-base-url must not contain userinfo")
	}
	if strings.Contains(raw, "#") || u.Fragment != "" {
		return "", errors.New("--llm-base-url must not contain a fragment")
	}
	if u.RawQuery != "" || u.ForceQuery {
		return "", errors.New("--llm-base-url must not contain a query")
	}
	allowedLoopback := isLoopbackLLMHost(u.Hostname())
	anyLoopback := isAnyLoopbackLLMHost(u.Hostname())
	scheme := strings.ToLower(u.Scheme)
	switch scheme {
	case "https":
	case "http":
		if !allowLocal || !allowedLoopback {
			return "", errors.New("--llm-base-url must use https:// (http:// is allowed only for loopback with --allow-local-llm)")
		}
	default:
		return "", errors.New("--llm-base-url must use https://")
	}
	if anyLoopback && (!allowLocal || !allowedLoopback) {
		return "", errors.New("--llm-base-url loopback hosts require --allow-local-llm")
	}
	u.Scheme = scheme
	return strings.TrimRight(u.String(), "/"), nil
}

func isLoopbackLLMHost(host string) bool {
	switch strings.ToLower(strings.TrimSpace(host)) {
	case "localhost", "127.0.0.1", "::1":
		return true
	default:
		return false
	}
}

func isAnyLoopbackLLMHost(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	if h == "localhost" {
		return true
	}
	ip, err := netip.ParseAddr(h)
	if err != nil || ip.Zone() != "" {
		return false
	}
	return ip.Unmap().IsLoopback()
}

func validLLMModel(modelID string) bool {
	if len(modelID) == 0 || len(modelID) > maxLLMModelBytes {
		return false
	}
	for i := range len(modelID) {
		c := modelID[i]
		if c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' ||
			c == '.' || c == '_' || c == ':' || c == '/' || c == '-' {
			continue
		}
		return false
	}
	return true
}

func readLLMAPIKeyFile(path string) (string, error) {
	file, err := os.Open(path) //nolint:gosec // User-supplied local API key file, bounded below and never copied to output.
	if err != nil {
		return "", errors.New("cannot read API key file")
	}
	data, readErr := io.ReadAll(io.LimitReader(file, maxLLMAPIKeyBytes+3))
	closeErr := file.Close()
	if readErr != nil || closeErr != nil {
		return "", errors.New("cannot read API key file")
	}
	return string(data), nil
}

func normalizeLLMAPIKey(raw string, allowEmpty bool) (string, error) {
	value := strings.TrimRight(raw, "\r\n")
	if len(value) > maxLLMAPIKeyBytes {
		return "", errors.New("API key exceeds 16 KiB")
	}
	if strings.ContainsAny(value, "\r\n\x00") {
		return "", errors.New("API key contains a forbidden control character")
	}
	if strings.TrimSpace(value) == "" {
		value = ""
	}
	if value == "" && !allowEmpty {
		return "", errors.New("API key must not be empty unless --allow-local-llm with a loopback --llm-base-url")
	}
	return value, nil
}

func hasLiteralLLMKeyFlag(args []string) bool {
	for _, arg := range args {
		if !strings.HasPrefix(arg, "-") {
			continue
		}
		name := strings.TrimLeft(arg, "-")
		if idx := strings.IndexByte(name, '='); idx >= 0 {
			name = name[:idx]
		}
		if name == "llm-api-key" {
			return true
		}
	}
	return false
}

// RedactedEvalSecrets returns the loaded LLM API key and its encoded variants
// that must be scrubbed from terminal, JSON, SARIF, HTML, and stderr output.
func (cfg Config) RedactedEvalSecrets() []string {
	if cfg.Eval == nil {
		return nil
	}
	key := cfg.Eval.LLMAPIKey
	if len(key) < 6 {
		return nil
	}
	var secrets []string
	add := func(value string) {
		if value != "" && !slices.Contains(secrets, value) {
			secrets = append(secrets, value)
		}
	}
	add(key)
	add(base64.StdEncoding.EncodeToString([]byte(key)))
	add(base64.RawURLEncoding.EncodeToString([]byte(key)))
	add(url.QueryEscape(key))
	return secrets
}
