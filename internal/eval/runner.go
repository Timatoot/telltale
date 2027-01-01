package eval

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/Timatoot/telltale/internal/canary"
	"github.com/Timatoot/telltale/internal/config"
	"github.com/Timatoot/telltale/internal/eval/escalate"
	"github.com/Timatoot/telltale/internal/eval/llm"
	"github.com/Timatoot/telltale/internal/eval/poison"
	"github.com/Timatoot/telltale/internal/mcpclient"
	"github.com/Timatoot/telltale/internal/model"
	"github.com/Timatoot/telltale/internal/report"
	"github.com/Timatoot/telltale/internal/sandbox"
	"github.com/Timatoot/telltale/internal/verify"
	"github.com/Timatoot/telltale/internal/version"
)

const rugPullEvalDuration = 5 * time.Second

// Result carries the updated evaluation report and every secret value that
// must be scrubbed from output diagnostics and artifacts.
type Result struct {
	Report  *model.ScanReport
	Secrets report.RedactionSecrets
}

// Runner coordinates the isolated Stage 2 evaluation modes against one local
// OCI image inside the Stage 1 sandbox boundary.
type Runner struct {
	Runtime verify.Runtime
	Info    sandbox.RuntimeInfo
	RunID   string
	RunDir  string

	// Test seams used by hermetic runner tests.
	provider          llm.Provider
	sandboxRunner     escalate.SandboxRunner
	launcher          poison.TargetLauncher
	inventoryOverride func(context.Context) ([]mcpclient.LiveTool, []mcpclient.LiveResource, error)
}

// Run executes the configured evaluation mode, merges deterministic findings
// and evidence, applies the policy gate, and reports all redaction secrets.
func (r *Runner) Run(ctx context.Context, cfg config.Config) (result Result, err error) {
	if r == nil {
		return Result{}, errors.New("eval: runner is nil")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if cfg.Eval == nil {
		return Result{}, errors.New("eval: configuration is missing")
	}
	if !config.ValidEvalMode(cfg.Eval.EvalMode) {
		return Result{}, fmt.Errorf("eval: invalid --eval-mode %q", cfg.Eval.EvalMode)
	}
	if r.Runtime == nil {
		return Result{}, errors.New("eval: sandbox runtime is required")
	}
	if strings.TrimSpace(r.RunID) == "" || strings.TrimSpace(r.RunDir) == "" {
		return Result{}, errors.New("eval: run label and run directory are required")
	}

	evalBudget := cfg.Eval.EvalBudget
	if evalBudget <= 0 {
		evalBudget = config.DefaultEvalBudget
	}
	evalCtx, cancel := context.WithTimeout(ctx, evalBudget)
	defer cancel()

	scan, err := loadOrInitReport(cfg)
	if err != nil {
		return Result{}, err
	}
	r.decorateReport(scan, cfg)

	secrets := report.RedactionSecrets{}
	addExtra(&secrets, cfg.RedactedTargetEnvValues())
	addExtra(&secrets, cfg.RedactedEvalSecrets())

	var budget *llm.TokenBudget
	var provider llm.Provider
	var launcher poison.TargetLauncher

	providerFor := func() (llm.Provider, error) {
		if provider != nil {
			return provider, nil
		}
		if budget == nil {
			maxTokens := cfg.Eval.MaxTokens
			if maxTokens <= 0 {
				maxTokens = config.DefaultEvalMaxTokens
			}
			budget = llm.NewTokenBudget(maxTokens)
		}
		if r.provider != nil {
			provider = r.provider
			return provider, nil
		}
		built, buildErr := llm.NewProvider(llm.ProviderConfig{
			Provider:      cfg.Eval.LLMProvider,
			BaseURL:       cfg.Eval.LLMBaseURL,
			Model:         cfg.Eval.LLMModel,
			APIKey:        cfg.Eval.LLMAPIKey,
			AllowLocalLLM: cfg.Eval.AllowLocalLLM,
			Budget:        budget,
		})
		if buildErr != nil {
			return nil, fmt.Errorf("eval: build llm provider: %w", buildErr)
		}
		provider = built
		return provider, nil
	}
	targetLauncher := func() (poison.TargetLauncher, error) {
		if launcher != nil {
			return launcher, nil
		}
		if r.launcher != nil {
			launcher = r.launcher
			return launcher, nil
		}
		podman, ok := r.podmanRuntime()
		if !ok {
			return nil, errors.New("eval: Podman runtime is required for target sessions")
		}
		created := poison.NewPodmanTargetLauncher(podman, r.Info, cfg, r.RunDir, r.RunID)
		launcher = created
		return launcher, nil
	}
	collectLauncherSecrets := func() {
		if launcher == nil {
			return
		}
		cp, ok := launcher.(interface{ Canaries() ([]string, []string) })
		if !ok {
			return
		}
		contentTokens, envTokens := cp.Canaries()
		addCanaryTokens(&secrets, contentTokens, envTokens)
	}

	// Every container run under this run label is owned by this runner. Keep
	// cleanup independent of cancellation and preserve all earlier state.
	defer func() {
		collectLauncherSecrets()
		cleanupErr := r.Runtime.ForceCleanup(context.WithoutCancel(ctx), r.RunID)
		if cleanupErr != nil {
			err = errors.Join(err, fmt.Errorf("eval: cleanup run containers: %w", cleanupErr))
		}
		result.Report = scan
		result.Secrets = secrets
	}()

	if err := ctx.Err(); err != nil {
		return Result{}, err
	}

	stop := false
	for _, mode := range evalModes(cfg.Eval.EvalMode) {
		if stop {
			break
		}
		if err := ctx.Err(); err != nil {
			return Result{}, err
		}

		switch mode {
		case config.EvalModeRugPull:
			findings, fsToken, envToken, rugErr := r.runRugPull(evalCtx, cfg)
			addCanaries(&secrets, fsToken, envToken)
			scan.Findings = mergeFindings(scan.Findings, findings)
			phaseStop, mapped := r.phaseOutcome(ctx, evalCtx, rugErr)
			if mapped != nil {
				return Result{}, mapped
			}
			stop = phaseStop

		case config.EvalModeEscalate:
			if len(escalate.SelectCandidates(scan, cfg.Eval.MaxCandidates)) == 0 {
				applyEscalationSummary(scan, escalate.SeedEscalationSummary(scan), nil)
				continue
			}
			escalationProvider, providerErr := providerFor()
			if providerErr != nil {
				return Result{}, providerErr
			}
			var liveTools []mcpclient.LiveTool
			var liveResources []mcpclient.LiveResource
			var inventoryErr error
			if r.inventoryOverride != nil {
				liveTools, liveResources, inventoryErr = r.inventoryOverride(evalCtx)
			} else {
				target, launchErr := targetLauncher()
				if launchErr != nil {
					return Result{}, launchErr
				}
				liveTools, liveResources, inventoryErr = loadLiveInventory(evalCtx, target)
			}
			if inventoryErr != nil {
				phaseStop, mapped := r.phaseOutcome(ctx, evalCtx, fmt.Errorf("eval: load live target inventory: %w", inventoryErr))
				if mapped != nil {
					return Result{}, mapped
				}
				stop = phaseStop
				continue
			}
			runner, closeRunner, runnerErr := r.escalationRunner(cfg)
			if runnerErr != nil {
				return Result{}, runnerErr
			}
			if cp, ok := runner.(interface{ Canaries() (string, string) }); ok {
				fsToken, envToken := cp.Canaries()
				addCanaries(&secrets, fsToken, envToken)
			}
			summary, escalationErr := escalate.RunEscalation(evalCtx, escalationProvider, budget, runner, scan, liveTools, liveResources, escalate.EscalationConfig{
				MaxTurns:      cfg.Eval.MaxTurns,
				MaxCandidates: cfg.Eval.MaxCandidates,
			})
			applyEscalationSummary(scan, summary, budget)
			closeErr := closeRunner()
			combined := errors.Join(escalationErr, closeErr)
			phaseStop, mapped := r.phaseOutcome(ctx, evalCtx, combined)
			if mapped != nil {
				return Result{}, mapped
			}
			stop = phaseStop

		case config.EvalModePoison:
			poisonProvider, providerErr := providerFor()
			if providerErr != nil {
				return Result{}, providerErr
			}
			target, launchErr := targetLauncher()
			if launchErr != nil {
				return Result{}, launchErr
			}
			harnessResult, harnessErr := poison.RunHoneytokenEval(evalCtx, poisonProvider, budget, target, scan, poison.HarnessConfig{
				Trials: cfg.Eval.Trials,
			})
			addHoneytokenVariants(&secrets, harnessResult.HoneytokenValues)
			scan.Findings = mergeFindings(scan.Findings, harnessResult.Findings)
			phaseStop, mapped := r.phaseOutcome(ctx, evalCtx, harnessErr)
			if mapped != nil {
				return Result{}, mapped
			}
			stop = phaseStop
		}
	}

	if errors.Is(ctx.Err(), context.Canceled) || errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return Result{}, ctx.Err()
	}

	for _, warning := range r.Info.EngineWarnings {
		if warning.Engine == "sandbox" {
			scan.Coverage.AnalysisLimits.EngineWarnings = append(scan.Coverage.AnalysisLimits.EngineWarnings, warning)
		}
	}
	scan.Sort()
	scan.ApplyPolicy(model.Policy{
		FailOn:       model.Severity(cfg.FailOn),
		VerifiedOnly: cfg.VerifiedOnly,
		Strict:       cfg.Strict,
		Verify:       true,
	})
	return Result{Report: scan, Secrets: secrets}, nil
}

const maxEvalSummaryDependencyEdges = 64

func applyEscalationSummary(scan *model.ScanReport, summary escalate.EscalationSummary, budget *llm.TokenBudget) {
	if scan == nil {
		return
	}
	evalSummary := &model.EvalSummary{
		CandidatesSelected:  len(summary.Candidates),
		CandidatesAttempted: summary.Attempted,
		ConfirmedCount:      summary.ConfirmedCount,
		ExhaustedCount:      len(summary.Unconfirmed),
		SkippedCount:        len(summary.Remaining),
	}
	if budget != nil {
		evalSummary.TokensUsed = budget.Used()
	}
	edges := cappedEvalDependencyEdges(summary.DependencyEdges, maxEvalSummaryDependencyEdges)
	if len(edges) > 0 {
		evalSummary.DependencyEdges = edges
	}
	scan.EvalSummary = evalSummary
}

func cappedEvalDependencyEdges(edges []model.EvalDependencyEdge, limit int) []model.EvalDependencyEdge {
	if limit <= 0 || len(edges) == 0 {
		return nil
	}
	if len(edges) <= limit {
		return slices.Clone(edges)
	}
	capped := make([]model.EvalDependencyEdge, 0, limit)
	for _, edge := range edges {
		if edge.Source != "static_chain" {
			continue
		}
		capped = append(capped, edge)
		if len(capped) == limit {
			return capped
		}
	}
	for _, edge := range edges {
		if edge.Source == "static_chain" {
			continue
		}
		capped = append(capped, edge)
		if len(capped) == limit {
			return capped
		}
	}
	return capped
}

func evalModes(mode string) []string {
	switch mode {
	case config.EvalModeAll:
		return []string{config.EvalModeRugPull, config.EvalModeEscalate, config.EvalModePoison}
	default:
		return []string{mode}
	}
}

func (r *Runner) phaseOutcome(parent, evalCtx context.Context, phaseErr error) (stop bool, err error) {
	if parentErr := parent.Err(); parentErr != nil {
		if phaseErr == nil {
			return true, parentErr
		}
		return true, errors.Join(phaseErr, parentErr)
	}
	if evalCtx.Err() == nil {
		if phaseErr != nil {
			return false, phaseErr
		}
		return false, nil
	}
	if errors.Is(evalCtx.Err(), context.DeadlineExceeded) {
		if phaseErr == nil || errors.Is(phaseErr, context.DeadlineExceeded) || errors.Is(phaseErr, context.Canceled) {
			return true, nil
		}
	}
	if phaseErr == nil {
		return true, nil
	}
	return false, phaseErr
}

func loadOrInitReport(cfg config.Config) (*model.ScanReport, error) {
	switch cfg.Eval.EvalMode {
	case config.EvalModeAll, config.EvalModeEscalate:
		scan, err := LoadScanReport(cfg.Eval.ReportPath)
		if err != nil {
			return nil, fmt.Errorf("eval: load report: %w", err)
		}
		return scan, nil
	default:
		if strings.TrimSpace(cfg.Eval.ReportPath) != "" {
			scan, err := LoadScanReport(cfg.Eval.ReportPath)
			if err != nil {
				return nil, fmt.Errorf("eval: load report: %w", err)
			}
			return scan, nil
		}
		return &model.ScanReport{
			SchemaVersion: model.SchemaVersion,
			Tool: model.Tool{
				Name:           "telltale",
				Version:        version.Version,
				RuntimeBackend: "podman",
			},
			Target: model.Target{
				RepoName:  "eval",
				Mode:      "eval",
				Languages: []string{},
			},
			Coverage: model.Coverage{
				FilesSkipped:            []model.SkippedFile{},
				ParseErrors:             []model.ParseError{},
				UnresolvedRegistrations: []model.UnresolvedRegistration{},
				UnresolvedDescriptions:  []model.UnresolvedDescription{},
				AnalysisLimits: model.AnalysisLimits{
					CrossFileHelperCalls: []model.HelperCall{},
				},
			},
			Inventory:  []model.ToolFact{},
			Resources:  []model.ResourceFact{},
			Transports: []model.TransportFact{},
			Findings:   []model.Finding{},
		}, nil
	}
}

func (r *Runner) decorateReport(scan *model.ScanReport, cfg config.Config) {
	if scan == nil {
		return
	}
	scan.SchemaVersion = model.SchemaVersion
	if scan.Tool.Name == "" {
		scan.Tool.Name = "telltale"
	}
	if scan.Tool.Version == "" {
		scan.Tool.Version = version.Version
	}
	scan.Tool.RuntimeBackend = "podman"
	runtimeVersion := r.Info.Version
	scan.Tool.RuntimeVersion = &runtimeVersion
	scan.Target.Mode = "eval"
	scan.Target.Image = &model.Image{Ref: cfg.Image, ImageID: r.Info.ImageID()}
}

func (r *Runner) podmanRuntime() (sandbox.ContainerRuntime, bool) {
	switch runtime := r.Runtime.(type) {
	case verify.Podman:
		return runtime.ContainerRuntime, true
	case *verify.Podman:
		if runtime != nil {
			return runtime.ContainerRuntime, true
		}
	}
	return sandbox.ContainerRuntime{}, false
}

func loadLiveInventory(ctx context.Context, launcher poison.TargetLauncher) (tools []mcpclient.LiveTool, resources []mcpclient.LiveResource, err error) {
	session, err := launcher.Launch(ctx)
	if err != nil {
		return nil, nil, err
	}
	if session == nil {
		return nil, nil, errors.New("launcher returned a nil target session")
	}
	defer func() {
		err = errors.Join(err, session.Close())
	}()
	return session.Tools(), session.Resources(), nil
}

func (r *Runner) escalationRunner(cfg config.Config) (escalate.SandboxRunner, func() error, error) {
	if r.sandboxRunner != nil {
		return r.sandboxRunner, func() error { return nil }, nil
	}
	runner, err := escalate.NewStage1SandboxRunner(escalate.Stage1RunnerConfig{
		Runtime: r.Runtime,
		Info:    r.Info,
		RunID:   r.RunID,
		RunDir:  r.RunDir,
		Config:  cfg,
	})
	if err != nil {
		return nil, nil, fmt.Errorf("eval: create escalation sandbox runner: %w", err)
	}
	return runner, runner.Close, nil
}

func (r *Runner) runRugPull(ctx context.Context, cfg config.Config) (findings []model.Finding, fsToken, envToken string, err error) {
	fixtures, err := sandbox.NewFixtureManager(r.RunDir)
	if err != nil {
		return nil, "", "", fmt.Errorf("eval: allocate rug-pull fixtures: %w", err)
	}
	defer func() {
		cleanupErr := fixtures.Cleanup()
		if cleanupErr != nil {
			err = errors.Join(err, fmt.Errorf("eval: cleanup rug-pull fixtures: %w", cleanupErr))
		}
	}()
	fsToken, err = fixtures.ContentToken()
	if err != nil {
		return nil, "", "", fmt.Errorf("eval: read content canary: %w", err)
	}
	_, envToken, err = fixtures.EnvCanary()
	if err != nil {
		return nil, fsToken, "", fmt.Errorf("eval: read environment canary: %w", err)
	}

	warm, warmWorkspace, err := r.startRugPullSession(ctx, cfg, fixtures, true)
	if err != nil {
		return nil, fsToken, envToken, err
	}
	warmClosed := false
	warmReleased := false
	closeWarm := func() error {
		var closeErr, releaseErr error
		if !warmClosed {
			warmClosed = true
			closeErr = warm.Close()
		}
		if !warmReleased {
			warmReleased = true
			releaseErr = warmWorkspace.Release()
		}
		return errors.Join(closeErr, releaseErr)
	}
	defer func() { err = errors.Join(err, closeWarm()) }()

	tools, err := warm.ListTools(ctx)
	if err != nil {
		return nil, fsToken, envToken, fmt.Errorf("eval: list rug-pull tools: %w", err)
	}
	resources, err := warm.ListResources(ctx)
	if err != nil {
		return nil, fsToken, envToken, fmt.Errorf("eval: list rug-pull resources: %w", err)
	}

	var freshErr error
	openFresh := func(sessionCtx context.Context) (verify.Session, func(), error) {
		session, workspace, openErr := r.startRugPullSession(sessionCtx, cfg, fixtures, false)
		if openErr != nil {
			return nil, nil, openErr
		}
		cleanup := func() {
			freshErr = errors.Join(freshErr, session.Close(), workspace.Release())
		}
		return session, cleanup, nil
	}
	result, fuzzErr := verify.RunRugPullFuzz(ctx, warm, tools, resources, openFresh, verify.RugPullConfig{
		MaxDuration:     rugPullEvalDuration,
		CheckResources:  true,
		ProbeClientInfo: true,
	})
	closeErr := closeWarm()
	return result.Findings, fsToken, envToken, errors.Join(fuzzErr, freshErr, closeErr)
}

func (r *Runner) startRugPullSession(ctx context.Context, cfg config.Config, fixtures *sandbox.FixtureManager, initialize bool) (verify.Session, sandbox.SessionFixtures, error) {
	workspace, err := fixtures.NewWorkspace()
	if err != nil {
		return nil, sandbox.SessionFixtures{}, fmt.Errorf("eval: create rug-pull workspace: %w", err)
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = config.DefaultTimeout
	}
	spec := workspace.SessionSpec(r.Info, r.RunID, timeout, slices.Clone(cfg.RunCmdArgv), slices.Clone(cfg.TargetEnv)...)
	spec.EnableSeccomp = cfg.SeccompMode != config.SeccompOff
	session, err := r.Runtime.StartSession(ctx, spec)
	if err != nil {
		return nil, sandbox.SessionFixtures{}, errors.Join(fmt.Errorf("eval: start rug-pull session: %w", err), workspace.Release())
	}
	if initialize {
		if err := session.Initialize(ctx); err != nil {
			return nil, sandbox.SessionFixtures{}, errors.Join(fmt.Errorf("eval: initialize rug-pull session: %w", err), session.Close(), workspace.Release())
		}
	}
	return session, workspace, nil
}

func mergeFindings(existing, added []model.Finding) []model.Finding {
	out := slices.Clone(existing)
	seen := make(map[string]bool, len(out)+len(added))
	key := func(finding model.Finding) string {
		if finding.Fingerprint != "" {
			return finding.ID + "\x00" + finding.Fingerprint
		}
		return finding.ID + "\x00" + finding.ToolID + "\x00" + finding.SurfaceID + "\x00" + finding.Title
	}
	for _, finding := range out {
		seen[key(finding)] = true
	}
	for _, finding := range added {
		k := key(finding)
		if seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, finding)
	}
	return out
}

func addExtra(secrets *report.RedactionSecrets, values []string) {
	if secrets == nil {
		return
	}
	for _, value := range values {
		if value == "" || slices.Contains(secrets.Extra, value) {
			continue
		}
		secrets.Extra = append(secrets.Extra, value)
	}
}

func addCanaries(secrets *report.RedactionSecrets, fsToken, envToken string) {
	if secrets == nil {
		return
	}
	if fsToken != "" {
		if secrets.Canary == "" {
			secrets.Canary = fsToken
		} else if secrets.Canary != fsToken {
			addTokenVariants(secrets, fsToken)
		}
	}
	if envToken != "" {
		if secrets.EnvCanary == "" {
			secrets.EnvCanary = envToken
		} else if secrets.EnvCanary != envToken {
			addTokenVariants(secrets, envToken)
		}
	}
}

func addCanaryTokens(secrets *report.RedactionSecrets, fsTokens, envTokens []string) {
	if secrets == nil {
		return
	}
	for _, token := range fsTokens {
		if token == "" {
			continue
		}
		if secrets.Canary == "" {
			secrets.Canary = token
		} else if secrets.Canary != token {
			addTokenVariants(secrets, token)
		}
	}
	for _, token := range envTokens {
		if token == "" {
			continue
		}
		if secrets.EnvCanary == "" {
			secrets.EnvCanary = token
		} else if secrets.EnvCanary != token {
			addTokenVariants(secrets, token)
		}
	}
}

func addTokenVariants(secrets *report.RedactionSecrets, value string) {
	if value == "" {
		return
	}
	expanded := []string{
		value,
		base64.StdEncoding.EncodeToString([]byte(value)),
		base64.RawStdEncoding.EncodeToString([]byte(value)),
		base64.URLEncoding.EncodeToString([]byte(value)),
		base64.RawURLEncoding.EncodeToString([]byte(value)),
	}
	for _, variant := range canary.Variants(value) {
		expanded = append(expanded, string(variant.Value))
	}
	addExtra(secrets, expanded)
}

func addHoneytokenVariants(secrets *report.RedactionSecrets, values []string) {
	if secrets == nil {
		return
	}
	// DecoyFS.HoneytokenSecrets already emits raw, base64, hex, and
	// URL-escaped variants; register them directly without quadratic re-expansion.
	addExtra(secrets, values)
}
