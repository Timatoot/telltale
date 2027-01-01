package probe

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/Timatoot/telltale/internal/config"
	"github.com/Timatoot/telltale/internal/model"
	"github.com/Timatoot/telltale/internal/rawprobe"
)

const (
	defaultProbeBudget = 2 * time.Minute
	checkCleanupGrace  = 5 * time.Second
)

// Config configures a live probe runner.
type Config struct {
	TargetURL            string
	Endpoint             string
	Era                  string
	ActiveConformance    bool
	AllowPrivateTarget   bool
	TokenA               string
	TokenB               string
	WrongAudToken        string
	TaskTool             string
	TaskSampleCount      int
	ElicitationTool      string
	WebhookListen        string
	WebhookCallbackURL   string
	WebhookTLSCert       string
	WebhookTLSKey        string
	RequestTimeout       time.Duration
	ProbeBudget          time.Duration
	MaxResponseBytes     int64
	UserAgent            string
	TLSConfig            *tls.Config
	PrimaryDialContext   rawprobe.DialFunc
	SecondaryDialContext rawprobe.DialFunc
	Policy               model.Policy
	Checks               []Check

	H2Stdio         bool
	UnsafeHostStdio bool
	Image           string
	RunCmd          string
	RunCmdArgv      []string
	TargetEnv       []config.EnvVar
	StdioCmd        string
	StdioCmdArgv    []string

	h2SessionFactory func(context.Context, Config) (h2StdioSession, error)
}

// Result is the outcome of one probe run.
type Result struct {
	Report           *model.ScanReport
	Negotiation      rawprobe.EraNegotiation
	Checks           []CheckResult
	NegotiationError error
	RedactionSecrets []string
}

// DefaultChecks returns the built-in read-only probe schedule in deterministic
// execution order. Feature check files register their checks here.
func DefaultChecks() []Check {
	return []Check{
		{
			Name:    "http-dns-rebinding",
			CheckID: "HTTP-01",
			Run:     CheckDNSRebinding,
		},
		{
			Name:              "http-stateless-hygiene",
			CheckID:           "HTTP-02",
			RequiresDiscovery: true,
			Run:               CheckStatelessHygiene,
		},
		{
			Name:              "http-header-smuggling",
			CheckID:           "HTTP-04",
			RequiresDiscovery: true,
			Run:               CheckHeaderSmuggling,
		},
		{
			Name:              "schema-x-mcp-header",
			CheckID:           "HTTP-05",
			RequiresDiscovery: true,
			Run:               CheckXMCPHeader,
		},
		{
			Name:              "schema-hygiene",
			CheckID:           "SCH-01",
			RequiresDiscovery: true,
			Run:               CheckSchemaHygiene,
		},
		{
			Name:              "http-cache-leakage",
			CheckID:           "HTTP-06",
			RequiresDiscovery: true,
			Run:               CheckCache,
		},
		{
			Name:    "http-dual-era-drift",
			CheckID: "HTTP-07",
			Run:     CheckDualEraDrift,
		},
		{
			Name:              "http-concurrent-isolation",
			CheckID:           "HTTP-08",
			RequiresOptIn:     true,
			RequiresDiscovery: true,
			Run:               CheckConcurrentIsolation,
		},
		{
			Name:    "oauth-prm",
			CheckID: "AUTH-01",
			Run:     CheckOAuthPRM,
		},
		{
			Name:    "oauth-as-metadata",
			CheckID: "AUTH-02",
			Run:     CheckOAuthASMetadata,
		},
		{
			Name:    "oauth-token-validation",
			CheckID: "AUTH-03",
			Run:     CheckOAuthTokenValidation,
		},
		{
			Name:    "oauth-cimd",
			CheckID: "AUTH-04",
			Run:     CheckOAuthCIMD,
		},
		{
			Name:    "oauth-dcr",
			CheckID: "AUTH-05",
			Run:     CheckOAuthDCR,
		},
		{
			Name:          "oauth-dpop-matrix",
			CheckID:       "AUTH-06",
			RequiresOptIn: true,
			Run:           CheckDPoP,
		},
		{
			Name:    "oauth-idjag",
			CheckID: "AUTH-07",
			Run:     CheckIDJAG,
		},
		{
			Name:    "oauth-wif-spiffe",
			CheckID: "AUTH-08",
			Run:     CheckWIF,
		},
		{
			Name:              "oauth-session-security",
			CheckID:           "AUTH-09",
			RequiresOptIn:     true,
			RequiresDiscovery: true,
			Run:               CheckSessionSecurity,
		},
		{
			Name:              "mcp-apps",
			CheckID:           "EXT-05",
			RequiresDiscovery: true,
			Run:               CheckMCPApps,
		},
		{
			Name:              "agent-skills",
			CheckID:           "SKL-01",
			RequiresDiscovery: true,
			Run:               CheckSkills,
		},
		{
			Name:              "tasks-conformance",
			CheckID:           "EXT-01",
			RequiresDiscovery: true,
			Run:               CheckTasks,
		},
		{
			Name:              "tasks-entropy",
			CheckID:           "EXT-02",
			RequiresOptIn:     true,
			RequiresDiscovery: true,
			Run:               CheckTaskEntropy,
		},
		{
			Name:               "tasks-cross-principal",
			CheckID:            "EXT-02",
			RequiresOptIn:      true,
			RequiresPrincipalB: true,
			RequiresDiscovery:  true,
			Run:                CheckTaskCrossPrincipal,
		},
		{
			Name:              "elicitation-mrtr",
			CheckID:           "EXT-03",
			RequiresDiscovery: true,
			Run:               CheckElicitationAndMRTR,
		},
		{
			Name:    "server-cards",
			CheckID: "CARD-01",
			Run:     CheckServerCards,
		},
		{
			Name:              "events-webhooks",
			CheckID:           "EVT-01",
			RequiresDiscovery: true,
			Run:               CheckEventsAndWebhooks,
		},
		{
			Name:              "prompt-instruction-poison",
			CheckID:           "POI-01",
			RequiresDiscovery: true,
			Run:               CheckPromptAndInstructionPoison,
		},
	}
}

// Run negotiates the protocol era and executes the budget-bounded probe
// schedule against the configured target. Target misbehavior is represented as
// an inconclusive result, never as a fatal runner error.
func Run(ctx context.Context, cfg Config) (*Result, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if cfg.H2Stdio {
		return RunH2Stdio(ctx, cfg)
	}
	if cfg.TargetURL == "" {
		return nil, errors.New("probe: target URL is required")
	}
	endpoint := cfg.Endpoint
	if endpoint == "" {
		endpoint = cfg.TargetURL
	}
	budget := cfg.ProbeBudget
	if budget < 0 {
		return nil, errors.New("probe: budget must not be negative")
	}
	if budget == 0 {
		budget = defaultProbeBudget
	}

	client, err := rawprobe.NewClient(rawprobe.Config{
		TargetURL:            cfg.TargetURL,
		AllowPrivateTarget:   cfg.AllowPrivateTarget,
		RequestTimeout:       cfg.RequestTimeout,
		MaxResponseBytes:     cfg.MaxResponseBytes,
		UserAgent:            cfg.UserAgent,
		TLSConfig:            cfg.TLSConfig,
		PrimaryDialContext:   cfg.PrimaryDialContext,
		SecondaryDialContext: cfg.SecondaryDialContext,
	})
	if err != nil {
		return nil, fmt.Errorf("create probe client: %w", err)
	}
	if cfg.TokenA != "" {
		client.SetBearerToken(cfg.TokenA)
	}

	budgetCtx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()

	forcedEra := model.ProtocolEra(cfg.Era)
	switch forcedEra {
	case "", "auto", model.Era20251125, model.Era20260728, model.Era2027Draft:
	default:
		return nil, fmt.Errorf("probe: %w: %q", rawprobe.ErrInvalidEra, cfg.Era)
	}
	negotiation, negErr := rawprobe.NegotiateEra(budgetCtx, client, forcedEra)
	era := negotiation.Era
	if era == "" {
		switch forcedEra {
		case "", "auto":
			era = model.Era20260728
		default:
			era = forcedEra
		}
	}
	if negErr != nil {
		if err := ctx.Err(); err != nil {
			return nil, fmt.Errorf("probe interrupted: %w", err)
		}
		if !negotiation.AuthRequired {
			var earlyResults []CheckResult
			if negotiation.StaleErrorCode == rawprobe.ErrCodeDraftUnsupportedVersion {
				cc := &CheckContext{
					Endpoint:    endpoint,
					TargetURL:   cfg.TargetURL,
					Era:         era,
					Negotiation: negotiation,
				}
				earlyResults = []CheckResult{{
					Name:     "http-header-smuggling",
					CheckID:  "HTTP-04",
					Status:   StatusInconclusive,
					Detail:   "protocol era negotiation failed after server emitted stale draft error code -32004",
					Findings: []model.Finding{staleNegotiationVersionFinding(cc)},
				}}
			}
			builder := &ProbeReportBuilder{
				Endpoint:     endpoint,
				ProtocolEra:  era,
				Results:      earlyResults,
				Inconclusive: true,
			}
			report := builder.Build(cfg.Policy)
			if earlyResults == nil {
				earlyResults = []CheckResult{}
			}
			return &Result{
				Report:           report,
				Negotiation:      negotiation,
				Checks:           earlyResults,
				NegotiationError: negErr,
			}, nil
		}
	}

	checks := cfg.Checks
	if checks == nil {
		checks = DefaultChecks()
	}
	checkCtx := &CheckContext{
		Context:            budgetCtx,
		Client:             client,
		Negotiation:        negotiation,
		Era:                era,
		Endpoint:           endpoint,
		TargetURL:          cfg.TargetURL,
		ActiveConformance:  cfg.ActiveConformance,
		TokenA:             cfg.TokenA,
		TokenB:             cfg.TokenB,
		WrongAudToken:      cfg.WrongAudToken,
		TaskTool:           cfg.TaskTool,
		TaskSampleCount:    cfg.TaskSampleCount,
		ElicitationTool:    cfg.ElicitationTool,
		WebhookListen:      cfg.WebhookListen,
		WebhookCallbackURL: cfg.WebhookCallbackURL,
		WebhookTLSCert:     cfg.WebhookTLSCert,
		WebhookTLSKey:      cfg.WebhookTLSKey,
		oauthCache:         newOAuthMemo(),
	}

	results := make([]CheckResult, 0, len(checks))
	budgetExhausted := false
	for _, check := range checks {
		if err := ctx.Err(); err != nil {
			return nil, fmt.Errorf("probe interrupted: %w", err)
		}
		result := CheckResult{Name: check.Name, CheckID: check.CheckID}
		if check.RequiresOptIn && !cfg.ActiveConformance {
			result.Status = StatusSkippedOptIn
			result.Detail = "requires --active-conformance"
			results = append(results, result)
			continue
		}
		if check.RequiresPrincipalB && cfg.TokenB == "" {
			result.Status = StatusSkippedOptIn
			result.Detail = "requires --token-b"
			results = append(results, result)
			continue
		}
		if check.RequiresDiscovery && negotiation.AuthRequired {
			if cfg.TokenA == "" {
				result.Status = StatusSkippedOptIn
				result.Detail = "requires --token-a for authenticated discovery"
			} else {
				result.Status = StatusInconclusive
				result.Detail = "authenticated discovery failed with HTTP 401"
			}
			results = append(results, result)
			continue
		}
		if budgetExhausted || budgetCtx.Err() != nil {
			if err := ctx.Err(); err != nil {
				return nil, fmt.Errorf("probe interrupted: %w", err)
			}
			budgetExhausted = true
			result.Status = StatusInconclusive
			result.Detail = "probe budget exhausted"
			results = append(results, result)
			continue
		}

		outcome := runCheck(budgetCtx, checkCtx, check)
		if outcome.timedOut {
			if err := ctx.Err(); err != nil {
				return &Result{RedactionSecrets: outcome.result.RedactionSecrets}, fmt.Errorf("probe interrupted: %w", err)
			}
			budgetExhausted = true
			results = append(results, timedOutCheckResult(outcome, check))
			continue
		}
		normalized := normalizeCheckResult(outcome.result, check)
		results = append(results, normalized)
	}

	builder := &ProbeReportBuilder{
		Endpoint:     endpoint,
		ProtocolEra:  era,
		Results:      results,
		Inconclusive: negotiation.AuthRequired && cfg.TokenA != "",
	}
	redactionSecrets := collectProbeRedactionSecrets(results)
	report := builder.Build(cfg.Policy)
	return &Result{
		Report:           report,
		Negotiation:      negotiation,
		Checks:           results,
		NegotiationError: negErr,
		RedactionSecrets: redactionSecrets,
	}, nil
}

func collectProbeRedactionSecrets(results []CheckResult) []string {
	var secrets []string
	for _, result := range results {
		for _, secret := range result.RedactionSecrets {
			if secret != "" && !slices.Contains(secrets, secret) {
				secrets = append(secrets, secret)
			}
		}
	}
	return secrets
}

type checkOutcome struct {
	result   CheckResult
	timedOut bool
}

func runCheck(ctx context.Context, checkCtx *CheckContext, check Check) checkOutcome {
	done := make(chan CheckResult, 1)
	go func() {
		defer func() {
			if recover() != nil {
				done <- CheckResult{Status: StatusInconclusive, Detail: "check panicked"}
			}
		}()
		if check.Run == nil {
			done <- CheckResult{Status: StatusInconclusive, Detail: "check has no runner"}
			return
		}
		done <- check.Run(checkCtx)
	}()
	select {
	case result := <-done:
		return checkOutcome{result: result}
	case <-ctx.Done():
		grace := time.NewTimer(checkCleanupGrace)
		defer grace.Stop()
		select {
		case result := <-done:
			return checkOutcome{result: result, timedOut: true}
		case <-grace.C:
			return checkOutcome{timedOut: true}
		}
	}
}

func normalizeCheckResult(result CheckResult, check Check) CheckResult {
	if check.Name != "" {
		result.Name = check.Name
	}
	if check.CheckID != "" {
		result.CheckID = check.CheckID
	}
	if result.Status == "" {
		result.Status = StatusCompleted
	}
	switch result.Status {
	case StatusCompleted, StatusInconclusive:
	case StatusSkippedOptIn:
		result.Findings = nil
	default:
		result.Status = StatusInconclusive
		result.Detail = "invalid check status"
		result.Findings = nil
	}
	return result
}

func timedOutCheckResult(outcome checkOutcome, check Check) CheckResult {
	normalized := normalizeCheckResult(outcome.result, check)
	result := CheckResult{
		Name:             normalized.Name,
		CheckID:          normalized.CheckID,
		Status:           StatusInconclusive,
		Detail:           "probe budget exhausted",
		RedactionSecrets: normalized.RedactionSecrets,
	}
	status := outcome.result.Status
	if status == "" {
		status = StatusCompleted
	}
	switch status {
	case StatusCompleted, StatusInconclusive:
		result.Findings = sortedProbeFindings(normalized.Findings)
		if normalized.Detail != "" && normalized.Detail != result.Detail {
			result.Detail += ": " + normalized.Detail
		}
	}
	return result
}
