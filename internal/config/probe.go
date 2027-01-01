package config

import (
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/Timatoot/telltale/internal/model"
)

const (
	// DefaultProbeTimeout is the default per-HTTP-request timeout for live probes.
	DefaultProbeTimeout = 10 * time.Second
	// DefaultProbeBudget is the default total wall-clock budget for a live probe run.
	DefaultProbeBudget = 2 * time.Minute
	// DefaultTaskSampleCount is the default number of task IDs sampled by active task checks.
	DefaultTaskSampleCount = 16
	// MinTaskSampleCount is the minimum bounded task sample count.
	MinTaskSampleCount = 10
	// MaxTaskSampleCount is the maximum bounded task sample count.
	MaxTaskSampleCount = 30
	// H2StdioEndpoint is the canonical report endpoint for H2-over-stdio probes.
	H2StdioEndpoint = "h2-stdio://stdio"
	// H2StdioTargetURL is the synthetic HTTP URL used for rawprobe checks over
	// local stdio pipes (the h2stdio transport ignores the authority).
	H2StdioTargetURL   = "http://h2-stdio.local/mcp"
	maxProbeTokenBytes = 16 << 10
	maxTaskToolName    = 256
)

// ProbeConfig holds validated options specific to the networked `telltale probe`
// subcommand. Tokens are retained only for the lifetime of the run and are
// scrubbed from every output channel via Config.RedactedProbeSecrets.
type ProbeConfig struct {
	TargetURL          string // Validated request URL (query preserved)
	Endpoint           string // Canonical report URL (userinfo/query/fragment stripped)
	Era                string // "auto", "2025-11-25", "2026-07-28", or "2027-draft"
	ActiveConformance  bool
	AllowPrivateTarget bool
	TokenA             string
	TokenB             string
	WrongAudToken      string
	WrongAudTokenEnv   string
	WrongAudTokenFile  string
	ElicitationTool    string
	ProbeBudget        time.Duration
	TaskTool           string
	TaskSampleCount    int
	WebhookListen      string
	WebhookCallbackURL string
	WebhookTLSCert     string
	WebhookTLSKey      string
	H2Stdio            bool
	UnsafeHostStdio    bool
	StdioCmd           string
	StdioCmdArgv       []string
}

func parseProbe(args []string) (Config, error) {
	var cfg Config
	var pc ProbeConfig
	var tokenA, tokenAEnv, tokenAFile string
	var tokenB, tokenBEnv, tokenBFile string
	var wrongAudToken, wrongAudTokenEnv, wrongAudTokenFile string
	var targetEnvErr error
	var err error

	fs := flag.NewFlagSet("probe", flag.ContinueOnError)
	fs.SetOutput(io.Discard)

	fs.StringVar(&pc.Era, "era", "auto", "Protocol era: auto, 2025-11-25, 2026-07-28, or 2027-draft")
	fs.BoolVar(&pc.ActiveConformance, "active-conformance", false, "Enable opt-in state-creating or mutating conformance probes")
	fs.BoolVar(&pc.AllowPrivateTarget, "allow-private-target", false, "Allow private/loopback addresses for the primary target only")
	fs.StringVar(&tokenA, "token-a", "", "Principal A bearer token literal (max 16 KiB)")
	fs.StringVar(&tokenAEnv, "token-a-env", "", "Environment variable containing Principal A bearer token")
	fs.StringVar(&tokenAFile, "token-a-file", "", "File containing Principal A bearer token (max 16 KiB)")
	fs.StringVar(&tokenB, "token-b", "", "Principal B bearer token literal (max 16 KiB)")
	fs.StringVar(&tokenBEnv, "token-b-env", "", "Environment variable containing Principal B bearer token")
	fs.StringVar(&tokenBFile, "token-b-file", "", "File containing Principal B bearer token (max 16 KiB)")
	fs.StringVar(&wrongAudToken, "wrong-aud-token", "", "Valid-signature wrong-audience bearer token literal for AUTH-03 (max 16 KiB)")
	fs.StringVar(&wrongAudTokenEnv, "wrong-aud-token-env", "", "Environment variable containing the wrong-audience bearer token for AUTH-03")
	fs.StringVar(&wrongAudTokenFile, "wrong-aud-token-file", "", "File containing the wrong-audience bearer token for AUTH-03 (max 16 KiB)")
	fs.StringVar(&pc.ElicitationTool, "elicitation-tool", "", "Explicit read-only elicitation tool for active MRTR probes")
	fs.DurationVar(&cfg.Timeout, "timeout", DefaultProbeTimeout, "Per-HTTP-request timeout")
	fs.DurationVar(&pc.ProbeBudget, "probe-budget", DefaultProbeBudget, "Total wall-clock probe budget")
	fs.StringVar(&pc.TaskTool, "task-tool", "", "Explicit readOnlyHint=true tool name for active task sampling")
	fs.IntVar(&pc.TaskSampleCount, "task-sample-count", DefaultTaskSampleCount, "Active task sample count (10-30)")
	fs.StringVar(&pc.WebhookListen, "webhook-listen", "", "Ephemeral webhook callback listener host:port (requires --active-conformance)")
	fs.StringVar(&pc.WebhookCallbackURL, "webhook-callback-url", "", "Externally reachable https:// base URL for the webhook listener (requires --active-conformance)")
	fs.StringVar(&pc.WebhookTLSCert, "webhook-tls-cert", "", "Optional webhook listener TLS certificate path (requires --webhook-tls-key)")
	fs.StringVar(&pc.WebhookTLSKey, "webhook-tls-key", "", "Optional webhook listener TLS key path (requires --webhook-tls-cert)")
	fs.BoolVar(&pc.H2Stdio, "h2-stdio", false, "Probe HTTP/2 over stdio (requires --image or --unsafe-host-stdio)")
	fs.StringVar(&cfg.Image, "image", "", "Pre-existing local OCI image ref for --h2-stdio")
	fs.StringVar(&cfg.RunCmd, "run-cmd", "", "Override container ENTRYPOINT/CMD for --h2-stdio (shell-free)")
	fs.Func("target-env", "Literal target environment KEY=VALUE for --h2-stdio (repeatable)", func(pair string) error {
		if targetEnvErr == nil {
			targetEnvErr = cfg.addTargetEnv(pair)
		}
		return nil
	})
	fs.BoolVar(&pc.UnsafeHostStdio, "unsafe-host-stdio", false, "Explicitly run --stdio-cmd on the host (unsafe; bypasses Podman)")
	fs.StringVar(&pc.StdioCmd, "stdio-cmd", "", "Host command argv for --unsafe-host-stdio (shell-free tokenizer)")
	fs.StringVar(&cfg.JSONPath, "json", "", "Write Canonical JSON "+model.SchemaVersion+" report to path")
	fs.StringVar(&cfg.SARIFPath, "sarif", "", "Write SARIF 2.1.0 report to path")
	fs.StringVar(&cfg.HTMLPath, "html", "", "Write standalone HTML report to path")
	fs.BoolVar(&cfg.NoColor, "no-color", false, "Disable ANSI color in terminal output")
	fs.StringVar(&cfg.FailOn, "fail-on", DefaultFailOn, "Minimum gating severity (critical|high|medium|low)")
	fs.BoolVar(&cfg.VerifiedOnly, "verified-only", false, "Gate only on confirmed dynamic findings")
	fs.BoolVar(&cfg.Strict, "strict", false, "Exit 3 when any executed probe is inconclusive")

	flagArgs, positionals := SplitArgs(fs, args)
	if err := fs.Parse(flagArgs); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return Config{HelpText: FlagUsage(fs, "telltale probe <url> [flags]")}, nil
		}
		return Config{}, fmt.Errorf("parse probe flags: %w", err)
	}
	if targetEnvErr != nil {
		return Config{}, targetEnvErr
	}
	if fs.NArg() > 0 {
		positionals = append(positionals, fs.Args()...)
	}
	h2Mode := pc.H2Stdio || pc.UnsafeHostStdio
	if h2Mode {
		if len(positionals) > 0 {
			return Config{}, errors.New("unexpected positional arguments with --h2-stdio mode")
		}
		pc.H2Stdio = true
		pc.TargetURL = H2StdioTargetURL
		pc.Endpoint = H2StdioEndpoint
	} else {
		if len(positionals) == 0 {
			return Config{}, errors.New("missing required <url> argument")
		}
		if len(positionals) > 1 {
			return Config{}, errors.New("unexpected extra positional arguments for probe")
		}
		targetURL, endpoint, err := parseProbeTarget(positionals[0])
		if err != nil {
			return Config{}, err
		}
		pc.TargetURL = targetURL
		pc.Endpoint = endpoint
	}

	seen := make(map[string]bool)
	fs.Visit(func(f *flag.Flag) { seen[f.Name] = true })

	if !ValidProbeEra(pc.Era) {
		return Config{}, fmt.Errorf("invalid --era value %q: must be one of auto, 2025-11-25, 2026-07-28, 2027-draft", pc.Era)
	}
	if err := validateProbeConfig(&cfg, &pc, seen); err != nil {
		return Config{}, err
	}

	tokenA, err = resolveProbeToken("a", seen, tokenA, tokenAEnv, tokenAFile)
	if err != nil {
		return Config{}, err
	}
	tokenB, err = resolveProbeToken("b", seen, tokenB, tokenBEnv, tokenBFile)
	if err != nil {
		return Config{}, err
	}
	wrongAudToken, err = resolveProbeTokenFlags("wrong-aud-token", seen, wrongAudToken, wrongAudTokenEnv, wrongAudTokenFile)
	if err != nil {
		return Config{}, err
	}
	if tokenB != "" && tokenA == "" {
		return Config{}, errors.New("--token-b requires Principal A to also be configured")
	}
	pc.TokenA = tokenA
	pc.TokenB = tokenB
	pc.WrongAudToken = wrongAudToken
	pc.WrongAudTokenEnv = wrongAudTokenEnv
	pc.WrongAudTokenFile = wrongAudTokenFile
	cfg.Probe = &pc
	return cfg, nil
}

func validateProbeConfig(cfg *Config, pc *ProbeConfig, seen map[string]bool) error {
	if seen["json"] && strings.TrimSpace(cfg.JSONPath) == "" {
		return errors.New("--json path must not be empty")
	}
	if seen["sarif"] && strings.TrimSpace(cfg.SARIFPath) == "" {
		return errors.New("--sarif path must not be empty")
	}
	if seen["html"] && strings.TrimSpace(cfg.HTMLPath) == "" {
		return errors.New("--html path must not be empty")
	}
	if seen["elicitation-tool"] && strings.TrimSpace(pc.ElicitationTool) == "" {
		return errors.New("--elicitation-tool must not be empty")
	}
	if pc.ElicitationTool != "" {
		if len(pc.ElicitationTool) > maxTaskToolName {
			return fmt.Errorf("--elicitation-tool exceeds %d bytes", maxTaskToolName)
		}
		if strings.ContainsAny(pc.ElicitationTool, "\r\n\x00") {
			return errors.New("--elicitation-tool contains a forbidden control character")
		}
	}
	if !ValidFailOn(cfg.FailOn) {
		return fmt.Errorf("invalid --fail-on value %q: must be one of critical, high, medium, low", cfg.FailOn)
	}
	if cfg.Timeout <= 0 {
		return fmt.Errorf("--timeout must be positive, got %s", cfg.Timeout)
	}
	if pc.ProbeBudget <= 0 {
		return fmt.Errorf("--probe-budget must be positive, got %s", pc.ProbeBudget)
	}
	if seen["task-tool"] && strings.TrimSpace(pc.TaskTool) == "" {
		return errors.New("--task-tool must not be empty")
	}
	if pc.TaskTool != "" {
		if len(pc.TaskTool) > maxTaskToolName {
			return fmt.Errorf("--task-tool exceeds %d bytes", maxTaskToolName)
		}
		if strings.ContainsAny(pc.TaskTool, "\r\n\x00") {
			return errors.New("--task-tool contains a forbidden control character")
		}
	}
	if pc.TaskSampleCount < MinTaskSampleCount || pc.TaskSampleCount > MaxTaskSampleCount {
		return fmt.Errorf("--task-sample-count must be between %d and %d, got %d",
			MinTaskSampleCount, MaxTaskSampleCount, pc.TaskSampleCount)
	}
	if err := validateProbeWebhookFlags(pc, seen); err != nil {
		return err
	}

	h2Mode := pc.H2Stdio || pc.UnsafeHostStdio
	if !h2Mode {
		switch {
		case seen["image"]:
			return errors.New("--image requires --h2-stdio")
		case seen["run-cmd"]:
			return errors.New("--run-cmd requires --h2-stdio")
		case seen["target-env"] || len(cfg.TargetEnv) > 0:
			return errors.New("--target-env requires --h2-stdio")
		case seen["stdio-cmd"]:
			return errors.New("--stdio-cmd requires --unsafe-host-stdio")
		}
		return nil
	}

	if pc.UnsafeHostStdio {
		switch {
		case seen["image"]:
			return errors.New("--image cannot be combined with --unsafe-host-stdio")
		case seen["run-cmd"]:
			return errors.New("--run-cmd cannot be combined with --unsafe-host-stdio")
		case seen["target-env"] || len(cfg.TargetEnv) > 0:
			return errors.New("--target-env cannot be combined with --unsafe-host-stdio")
		case !seen["stdio-cmd"] || strings.TrimSpace(pc.StdioCmd) == "":
			return errors.New("--unsafe-host-stdio requires --stdio-cmd")
		}
		argv, _, err := TokenizeRunCmd(pc.StdioCmd)
		if err != nil {
			return fmt.Errorf("invalid --stdio-cmd: %w", err)
		}
		pc.StdioCmdArgv = argv
		return nil
	}

	if seen["stdio-cmd"] {
		return errors.New("--stdio-cmd requires --unsafe-host-stdio")
	}
	if seen["image"] && strings.TrimSpace(cfg.Image) == "" {
		return errors.New("--image must not be empty")
	}
	if strings.HasPrefix(strings.TrimSpace(cfg.Image), "-") {
		return errors.New("--image must not start with '-'")
	}
	if strings.TrimSpace(cfg.Image) == "" {
		return errors.New("--h2-stdio requires --image or --unsafe-host-stdio")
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

func validateProbeWebhookFlags(pc *ProbeConfig, seen map[string]bool) error {
	webhookFlagNames := []string{"webhook-listen", "webhook-callback-url", "webhook-tls-cert", "webhook-tls-key"}
	anySupplied := false
	for _, name := range webhookFlagNames {
		if seen[name] {
			anySupplied = true
			break
		}
	}
	if !anySupplied {
		return nil
	}
	if !pc.ActiveConformance {
		return errors.New("webhook harness flags require --active-conformance")
	}

	if seen["webhook-listen"] {
		if strings.TrimSpace(pc.WebhookListen) == "" {
			return errors.New("--webhook-listen must not be empty")
		}
		if strings.ContainsAny(pc.WebhookListen, "\r\n\x00") {
			return errors.New("--webhook-listen contains a forbidden control character")
		}
		host, port, err := net.SplitHostPort(pc.WebhookListen)
		if err != nil || port == "" {
			return errors.New("--webhook-listen must be a valid host:port address")
		}
		if strings.ContainsAny(host, "\r\n\x00") {
			return errors.New("--webhook-listen contains a forbidden control character")
		}
		portNumber, err := strconv.Atoi(port)
		if err != nil || portNumber < 0 || portNumber > 65535 {
			return errors.New("--webhook-listen requires a valid TCP port")
		}
	}

	if seen["webhook-callback-url"] {
		if strings.TrimSpace(pc.WebhookCallbackURL) == "" {
			return errors.New("--webhook-callback-url must not be empty")
		}
		if strings.ContainsAny(pc.WebhookCallbackURL, "\r\n\x00") {
			return errors.New("--webhook-callback-url contains a forbidden control character")
		}
		if !strings.HasPrefix(pc.WebhookCallbackURL, "https://") {
			return errors.New("--webhook-callback-url must use https://")
		}
		parsed, err := url.Parse(pc.WebhookCallbackURL)
		if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.Hostname() == "" {
			return errors.New("--webhook-callback-url must be a valid https:// URL")
		}
		if parsed.User != nil {
			return errors.New("--webhook-callback-url must not contain userinfo")
		}
		if parsed.RawQuery != "" || parsed.ForceQuery || parsed.Fragment != "" || strings.Contains(pc.WebhookCallbackURL, "#") {
			return errors.New("--webhook-callback-url must not contain a query or fragment")
		}
	}

	certSet := seen["webhook-tls-cert"]
	keySet := seen["webhook-tls-key"]
	if certSet || keySet {
		if certSet && strings.TrimSpace(pc.WebhookTLSCert) == "" {
			return errors.New("--webhook-tls-cert must not be empty")
		}
		if keySet && strings.TrimSpace(pc.WebhookTLSKey) == "" {
			return errors.New("--webhook-tls-key must not be empty")
		}
		if strings.ContainsAny(pc.WebhookTLSCert, "\r\n\x00") {
			return errors.New("--webhook-tls-cert contains a forbidden control character")
		}
		if strings.ContainsAny(pc.WebhookTLSKey, "\r\n\x00") {
			return errors.New("--webhook-tls-key contains a forbidden control character")
		}
		if certSet != keySet {
			return errors.New("--webhook-tls-cert and --webhook-tls-key must be provided together")
		}
	}
	return nil
}

// ValidProbeEra reports whether value is an accepted --era argument.
func ValidProbeEra(value string) bool {
	switch value {
	case "auto", string(model.Era20251125), string(model.Era20260728), string(model.Era2027Draft):
		return true
	default:
		return false
	}
}

func parseProbeTarget(raw string) (targetURL, endpoint string, err error) {
	if raw == "" || strings.TrimSpace(raw) != raw {
		return "", "", errors.New("invalid target URL: must be a valid http:// or https:// URL")
	}
	u, parseErr := url.Parse(raw)
	if parseErr != nil {
		return "", "", errors.New("invalid target URL: must be a valid http:// or https:// URL")
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return "", "", errors.New("invalid target URL: scheme must be http or https")
	}
	if u.User != nil {
		return "", "", errors.New("invalid target URL: userinfo is not allowed")
	}
	if strings.Contains(raw, "#") || u.Fragment != "" {
		return "", "", errors.New("invalid target URL: fragment is not allowed")
	}
	if u.Host == "" || u.Hostname() == "" {
		return "", "", errors.New("invalid target URL: host must not be empty")
	}
	display := *u
	display.User = nil
	display.RawQuery = ""
	display.ForceQuery = false
	display.Fragment = ""
	display.RawFragment = ""
	return u.String(), display.String(), nil
}

func resolveProbeToken(principal string, seen map[string]bool, literal, envName, filePath string) (string, error) {
	return resolveProbeTokenFlags("token-"+principal, seen, literal, envName, filePath)
}

func resolveProbeTokenFlags(base string, seen map[string]bool, literal, envName, filePath string) (string, error) {
	names := []string{base, base + "-env", base + "-file"}
	sources := 0
	for _, name := range names {
		if seen[name] {
			sources++
		}
	}
	if sources == 0 {
		return "", nil
	}
	if sources > 1 {
		return "", fmt.Errorf("--%s, --%s, and --%s are mutually exclusive", names[0], names[1], names[2])
	}

	var value string
	var sourceFlag string
	switch {
	case seen[names[0]]:
		sourceFlag = "--" + names[0]
		value = literal
	case seen[names[1]]:
		sourceFlag = "--" + names[1]
		if envName == "" {
			return "", fmt.Errorf("%s requires a non-empty environment variable name", sourceFlag)
		}
		envValue, ok := os.LookupEnv(envName)
		if !ok || envValue == "" {
			return "", fmt.Errorf("%s: environment variable is not set or empty", sourceFlag)
		}
		value = envValue
	case seen[names[2]]:
		sourceFlag = "--" + names[2]
		if strings.TrimSpace(filePath) == "" {
			return "", fmt.Errorf("%s requires a non-empty path", sourceFlag)
		}
		fileValue, err := readProbeTokenFile(filePath)
		if err != nil {
			return "", fmt.Errorf("%s: %w", sourceFlag, err)
		}
		value = fileValue
	}
	if err := validateProbeTokenValue(value); err != nil {
		return "", fmt.Errorf("%s: %w", sourceFlag, err)
	}
	return value, nil
}

func readProbeTokenFile(path string) (string, error) {
	file, err := os.Open(path) //nolint:gosec // User-supplied local token file, bounded below and never copied to output.
	if err != nil {
		return "", errors.New("cannot read token file")
	}
	info, statErr := file.Stat()
	if statErr != nil {
		_ = file.Close()
		return "", errors.New("cannot read token file")
	}
	if !info.Mode().IsRegular() {
		_ = file.Close()
		return "", errors.New("token file must be a regular file")
	}
	data, readErr := io.ReadAll(io.LimitReader(file, maxProbeTokenBytes+3))
	closeErr := file.Close()
	if readErr != nil || closeErr != nil {
		return "", errors.New("cannot read token file")
	}
	return strings.TrimRight(string(data), "\r\n"), nil
}

func validateProbeTokenValue(value string) error {
	if strings.TrimSpace(value) == "" {
		return errors.New("token must not be empty")
	}
	if len(value) > maxProbeTokenBytes {
		return errors.New("token exceeds 16 KiB")
	}
	if strings.ContainsAny(value, "\r\n\x00") {
		return errors.New("token contains a forbidden control character")
	}
	return nil
}

// RedactedProbeSecrets returns the supplied probe tokens and encoded variants
// that must be scrubbed from terminal, JSON, SARIF, HTML, and stderr output.
func (cfg Config) RedactedProbeSecrets() []string {
	if cfg.Probe == nil {
		return nil
	}
	var secrets []string
	addToken := func(token string) {
		if len(token) < 6 {
			return
		}
		add := func(value string) {
			if value != "" && !containsString(secrets, value) {
				secrets = append(secrets, value)
			}
		}
		add(token)
		add(base64.StdEncoding.EncodeToString([]byte(token)))
		add(base64.RawURLEncoding.EncodeToString([]byte(token)))
		add(url.QueryEscape(token))
		parts := strings.Split(token, ".")
		if len(parts) == 3 && len(parts[2]) >= 8 {
			add(parts[2])
			if len(parts[1]) >= 8 {
				add(parts[1])
			}
		}
	}
	addToken(cfg.Probe.TokenA)
	addToken(cfg.Probe.TokenB)
	addToken(cfg.Probe.WrongAudToken)
	return secrets
}

func containsString(items []string, want string) bool {
	for _, item := range items {
		if item == want {
			return true
		}
	}
	return false
}
