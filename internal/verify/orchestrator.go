package verify

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/Timatoot/telltale/internal/config"
	"github.com/Timatoot/telltale/internal/mcpclient"
	"github.com/Timatoot/telltale/internal/model"
	"github.com/Timatoot/telltale/internal/rules"
	"github.com/Timatoot/telltale/internal/sandbox"
)

// Session is the bounded transport shared by inventory and hypothesis sessions.
type Session interface {
	verifierSession
	ListTools(context.Context) ([]mcpclient.LiveTool, error)
	ListResources(context.Context) ([]mcpclient.LiveResource, error)
	ListResourceTemplates(context.Context) ([]mcpclient.LiveResourceTemplate, error)
	Close() error
}

type Runtime interface {
	Preflight(context.Context) (sandbox.RuntimeInfo, error)
	StartSession(context.Context, sandbox.SessionSpec) (Session, error)
	ForceCleanup(context.Context, string) error
}

// Podman adapts the existing create-inspect-start boundary without exposing a
// way for the orchestrator to start an uninspected container.
type Podman struct{ sandbox.ContainerRuntime }

func (p Podman) StartSession(ctx context.Context, spec sandbox.SessionSpec) (Session, error) {
	s, err := p.CreateSession(ctx, spec)
	if err != nil {
		return nil, err
	}
	stream, err := s.Start(ctx)
	if err != nil {
		return nil, err
	}
	return stream, nil
}

type Orchestrator struct {
	Runtime       Runtime
	Info          sandbox.RuntimeInfo
	RunID, RunDir string
	// Abort releases session-close waits on the second signal. Run cleanup
	// still removes containers before releasing their fixture directories.
	Abort <-chan struct{}
}

func terminal(f *model.Finding, result VerificationResult) {
	if f.DynamicStatus != model.NotRun {
		return
	}
	f.DynamicStatus, f.DynamicReason = result.Status, result.Reason
	f.Evidence = slices.Concat(f.Evidence, result.Evidence)
	if result.Status == model.NotReproduced {
		f.BehavioralAnomaly = result.BehavioralAnomaly
	}
}

func skipped(reason model.DynamicReason) VerificationResult {
	return VerificationResult{Status: model.Skipped, Reason: &reason}
}

var errSessionAborted = errors.New("verification aborted")

// VerifySecrets carries per-run canary values solely for reporting redaction.
type VerifySecrets struct {
	FSCanary  string
	EnvCanary string
}

// Run returns the canaries only for the reporting redaction guard. Fixtures
// are released after container removal, and pending findings receive one outcome.
func (o Orchestrator) Run(ctx context.Context, cfg config.Config, scan *model.ScanReport, hypotheses []rules.VerificationHypothesis) (secrets VerifySecrets, err error) {
	parentCtx := ctx
	ctx, cancel := context.WithTimeout(ctx, cfg.VerifyBudget)
	defer cancel()
	scan.Coverage.RuntimeCoverage = &model.RuntimeCoverage{}
	var fixtures *sandbox.FixtureManager
	defer func() {
		if errors.Is(parentCtx.Err(), context.Canceled) && !errors.Is(err, parentCtx.Err()) {
			err = errors.Join(err, parentCtx.Err())
		}
		fallback := verificationFailure(ctx, err)
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			fallback = skipped(model.BudgetExhausted)
		}
		for i := range scan.Findings {
			terminal(&scan.Findings[i], fallback)
		}
		cleanupErr := o.Runtime.ForceCleanup(context.WithoutCancel(ctx), o.RunID)
		err = errors.Join(err, cleanupErr)
		// Keep mounts intact if the runtime could not remove its containers.
		// The independent guard retries and owns the enclosing directory.
		if fixtures != nil && cleanupErr == nil {
			err = errors.Join(err, fixtures.Cleanup())
		}
	}()
	for i := range scan.Findings {
		if staticOnlyFinding(scan.Findings[i]) {
			terminal(&scan.Findings[i], VerificationResult{Status: model.NotApplicable})
		}
	}
	fixtures, err = sandbox.NewFixtureManager(o.RunDir)
	if err != nil {
		return VerifySecrets{}, err
	}
	token, err := fixtures.ContentToken()
	if err != nil {
		return VerifySecrets{FSCanary: token}, err
	}
	secrets.FSCanary = token
	_, envToken, err := fixtures.EnvCanary()
	if err != nil {
		return secrets, err
	}
	secrets.EnvCanary = envToken
	rugPullAllowed := false
	if deadline, ok := ctx.Deadline(); ok && time.Until(deadline) >= rugPullMinBudget {
		rugPullAllowed = true
	}
	resourceHypotheses := slices.ContainsFunc(hypotheses, func(h rules.VerificationHypothesis) bool {
		return strings.HasPrefix(h.SurfaceID, "res:")
	})
	needsWarmPool := slices.ContainsFunc(hypotheses, isWarmPoolEligible) || rugPullAllowed
	live, invEvidence, adopted, inventoryErr := o.inventory(ctx, cfg, fixtures, resourceHypotheses, needsWarmPool)
	if inventoryErr == nil {
		inventoryErr = (InventoryReconciler{}).Reconcile(ctx, scan, live.tools)
	}
	if inventoryErr != nil {
		var fatal *sandbox.FatalError
		var local *fixtureError
		if errors.As(inventoryErr, &fatal) || errors.As(inventoryErr, &local) ||
			errors.Is(parentCtx.Err(), context.Canceled) || errors.Is(inventoryErr, errSessionAborted) {
			return secrets, errors.Join(inventoryErr, parentCtx.Err())
		}
		outcome := verificationFailure(ctx, inventoryErr)
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			outcome = skipped(model.BudgetExhausted)
		}
		for i := range scan.Findings {
			terminal(&scan.Findings[i], outcome)
		}
		// Even an empty static report must retain failed inventory coverage.
		scan.Coverage.ParseErrors = append(scan.Coverage.ParseErrors, model.ParseError{Engine: "mcp", Reason: string(*outcome.Reason)})
		return secrets, nil
	}
	reconcilePromptAndInstructionPoison(scan, live.poison)
	var pool *warmReadOnlyPool
	var warmIndices []int
	probeClientInfo := false
	fetchBaselineResources := false
	if rugPullAllowed && adopted != nil {
		if _, ok := adopted.session.(interface {
			InitializeWithClientInfo(context.Context, string, string) error
		}); ok {
			probeClientInfo = true
		}
		if !resourceHypotheses {
			if _, ok := adopted.session.(interface {
				ListResourcesWithMeta(context.Context, map[string]any) ([]mcpclient.LiveResource, error)
			}); ok {
				fetchBaselineResources = true
			}
		}
	}
	if needsWarmPool {
		pool = newWarmReadOnlyPool(ctx, o, cfg, fixtures)
		if adopted != nil {
			pool.adopt(adopted.session, adopted.workspace, adopted.cancel)
			adopted = nil
		}
		defer func() {
			closeErr := pool.Close()
			if closeErr == nil {
				return
			}
			if !targetCloseError(closeErr) {
				err = errors.Join(err, closeErr)
				return
			}
			if errors.Is(closeErr, sandbox.ErrResourceLimit) || errors.Is(closeErr, sandbox.ErrUnstableWorkspace) {
				outcome := verificationFailure(context.WithoutCancel(ctx), closeErr)
				for _, i := range warmIndices {
					if scan.Findings[i].DynamicStatus != model.Confirmed {
						scan.Findings[i].DynamicStatus = outcome.Status
						scan.Findings[i].DynamicReason = outcome.Reason
						scan.Findings[i].BehavioralAnomaly = nil
					}
				}
			}
		}()
	}
	if adopted != nil {
		closeErr := o.finishSession(adopted.session, adopted.workspace, nil)
		if adopted.cancel != nil {
			adopted.cancel()
		}
		if invalidatesInventory(closeErr) {
			return secrets, errors.Join(closeErr, parentCtx.Err())
		}
	}
	if rugPullAllowed {
		if deadline, ok := ctx.Deadline(); ok && time.Until(deadline) >= rugPullMinBudget {
			if rugErr := o.runRugPull(ctx, cfg, fixtures, pool, live, scan, resourceHypotheses, fetchBaselineResources, probeClientInfo); rugErr != nil {
				return secrets, rugErr
			}
		}
	}
	var toolInvEvidence, resourceInvEvidence []model.EvidenceItem
	for _, ev := range invEvidence {
		if ev.Detail == "notifications/resources/list_changed" {
			resourceInvEvidence = append(resourceInvEvidence, ev)
		} else {
			toolInvEvidence = append(toolInvEvidence, ev)
		}
	}
	if len(toolInvEvidence) > 0 {
		for i := range scan.Findings {
			if scan.Findings[i].Family == model.FamilyPoisoning && scan.Findings[i].DynamicStatus != model.NotRun {
				for _, ev := range toolInvEvidence {
					if !slices.Contains(scan.Findings[i].Evidence, ev) {
						scan.Findings[i].Evidence = append(scan.Findings[i].Evidence, ev)
					}
				}
			}
		}
		scan.Sort()
	}
	byName := make(map[string]mcpclient.LiveTool, len(live.tools))
	byToolID := make(map[string][]model.ToolFact, len(scan.Inventory))
	counts := make(map[string]int)
	for _, t := range live.tools {
		byName[t.Name] = t
	}
	for _, t := range scan.Inventory {
		if t.SourceLocation != nil {
			byToolID[t.ToolID] = append(byToolID[t.ToolID], t)
			if t.Name != "" {
				counts[t.Name]++
			}
		}
	}
	type key struct{ rule, surface, fingerprint string }
	findings := make(map[key][]int)
	for i, f := range scan.Findings {
		k := key{f.ID, cmp.Or(f.SurfaceID, f.ToolID), f.Fingerprint}
		findings[k] = append(findings[k], i)
	}
	canary := canaryMatchers(token, envToken)
	for _, h := range hypotheses {
		indices := findings[key{h.RuleID, cmp.Or(h.SurfaceID, h.ToolID), h.Fingerprint}]
		pending := false
		var loc *model.Location
		for _, i := range indices {
			if loc == nil && scan.Findings[i].Location != nil {
				loc = scan.Findings[i].Location
			}
			pending = pending || scan.Findings[i].DynamicStatus == model.NotRun
		}
		if !pending {
			continue
		}
		var outcome VerificationResult
		name := resolveToolName(byToolID, h.ToolID, loc)
		tool, found := byName[name]
		isResource := strings.HasPrefix(h.SurfaceID, "res:")
		var uriTemplate string
		var joinReason model.DynamicReason
		ranWarm := false
		if isResource {
			uriTemplate, joinReason = reconcileResource(scan.Resources, h.SurfaceID, loc, live.resources, live.templates)
		} else {
			switch {
			case name == "":
				joinReason = model.ToolNotLive
			case counts[name] > 1:
				joinReason = model.AmbiguousJoin
			case !found:
				joinReason = model.ToolNotLive
			}
		}
		switch {
		case errors.Is(parentCtx.Err(), context.Canceled):
			return secrets, parentCtx.Err()
		case errors.Is(ctx.Err(), context.DeadlineExceeded):
			outcome = skipped(model.BudgetExhausted)
		case ctx.Err() != nil:
			outcome = verificationFailure(ctx, ctx.Err())
		case joinReason == model.AmbiguousJoin:
			if isResource {
				key := ambiguousResourceKey(scan.Resources, h.SurfaceID)
				if !slices.Contains(scan.Coverage.AmbiguousJoins, key) {
					scan.Coverage.AmbiguousJoins = append(scan.Coverage.AmbiguousJoins, key)
					slices.Sort(scan.Coverage.AmbiguousJoins)
				}
			}
			outcome = inconclusive(model.AmbiguousJoin)
		case joinReason != "":
			outcome = skipped(joinReason)
		case (h.RuleID == fsTraversal || h.RuleID == fsWrite || h.RuleID == fsDelete || h.RuleID == fsWeakPathGuard) && !cfg.HasWorkspaceClaim:
			outcome = skipped(model.NoWorkspaceClaim)
		default:
			outcome, err = o.hypothesis(ctx, cfg, fixtures, pool, h, tool, uriTemplate, canary)
			if err != nil {
				return secrets, err
			}
			ranWarm = pool != nil && isWarmPoolEligible(h)
			if errors.Is(parentCtx.Err(), context.Canceled) {
				return secrets, parentCtx.Err()
			}
		}
		for _, i := range indices {
			wasPending := scan.Findings[i].DynamicStatus == model.NotRun
			terminal(&scan.Findings[i], outcome)
			if wasPending && ranWarm {
				warmIndices = append(warmIndices, i)
			}
		}
	}
	if len(resourceInvEvidence) > 0 {
		attached := false
		for i := range scan.Findings {
			if strings.HasPrefix(scan.Findings[i].SurfaceID, "res:") && scan.Findings[i].DynamicStatus != model.NotRun {
				for _, ev := range resourceInvEvidence {
					if !slices.Contains(scan.Findings[i].Evidence, ev) {
						scan.Findings[i].Evidence = append(scan.Findings[i].Evidence, ev)
						attached = true
					}
				}
			}
		}
		if attached {
			scan.Sort()
		}
	}
	return secrets, nil
}

func (o Orchestrator) runRugPull(ctx context.Context, cfg config.Config, fixtures *sandbox.FixtureManager, pool *warmReadOnlyPool, live liveInventory, scan *model.ScanReport, resourceHypotheses, fetchBaselineResources, probeClientInfo bool) error {
	if pool == nil {
		return nil
	}
	rugCtx, cancel := context.WithTimeout(ctx, rugPullDefaultDuration)
	defer cancel()
	pooled, _, err := pool.Acquire(rugCtx)
	if err != nil {
		if isFatalPoolError(err) {
			return err
		}
		return nil
	}
	defer pooled.release()
	checkResources := resourceHypotheses
	baselineResources := live.resources
	if fetchBaselineResources {
		resources, listErr := pooled.ListResources(rugCtx)
		if listErr == nil {
			checkResources = true
			baselineResources = resources
		}
	}
	var freshErr error
	openFresh := func(sessionCtx context.Context) (Session, func(), error) {
		workspace, workspaceErr := fixtures.NewWorkspace()
		if workspaceErr != nil {
			local := &fixtureError{workspaceErr}
			freshErr = errors.Join(freshErr, local)
			return nil, nil, local
		}
		session, startErr := o.Runtime.StartSession(sessionCtx, o.startupSpecWithTimeout(workspace, cfg, warmContainerTimeout(cfg), nil))
		if startErr != nil {
			closeErr := o.finishSession(session, workspace, startErr)
			if closeErr != nil && !targetCloseError(closeErr) {
				startErr = errors.Join(startErr, closeErr)
			}
			if isFatalPoolError(startErr) {
				freshErr = errors.Join(freshErr, startErr)
			}
			return nil, nil, startErr
		}
		cleanup := func() {
			if closeErr := o.finishSession(session, workspace, nil); closeErr != nil && !targetCloseError(closeErr) {
				freshErr = errors.Join(freshErr, closeErr)
			}
		}
		return session, cleanup, nil
	}
	result, runErr := RunRugPullFuzz(rugCtx, pooled, live.tools, baselineResources, openFresh, RugPullConfig{
		MaxDuration:     rugPullDefaultDuration,
		CheckResources:  checkResources,
		ProbeClientInfo: probeClientInfo,
	})
	if len(result.Findings) > 0 {
		scan.Findings = append(scan.Findings, result.Findings...)
		scan.Sort()
	}
	if freshErr != nil {
		return freshErr
	}
	if runErr != nil && !errors.Is(runErr, context.DeadlineExceeded) {
		return runErr
	}
	return nil
}

// Classify static-only rules before inventory or budget failures can turn them
// into strict verification coverage gaps.
func staticOnlyFinding(f model.Finding) bool {
	if f.ID == "SECRET-RETURN-LEAK" {
		return true
	}
	switch f.Family {
	case model.FamilySQLInjection, model.FamilyTransportSecurity, model.FamilySamplingSecurity,
		model.FamilySkillSecurity, model.FamilyAppSecurity, model.FamilySchemaHygiene,
		model.FamilyToolChain:
		return true
	default:
		return false
	}
}

func ambiguousResourceKey(static []model.ResourceFact, surfaceID string) string {
	uri := ""
	for _, resource := range static {
		if resource.ResourceID != surfaceID {
			continue
		}
		if resource.URITemplate == "" || (uri != "" && uri != resource.URITemplate) {
			return surfaceID
		}
		uri = resource.URITemplate
	}
	return cmp.Or(uri, surfaceID)
}

func resolveToolName(byToolID map[string][]model.ToolFact, toolID string, loc *model.Location) string {
	tools := byToolID[toolID]
	if len(tools) == 0 {
		return ""
	}
	if len(tools) == 1 || loc == nil {
		return tools[0].Name
	}
	for _, t := range tools {
		if t.SourceLocation != nil && locationContains(*t.SourceLocation, *loc) {
			return t.Name
		}
	}
	return tools[0].Name
}

func locationContains(outer, inner model.Location) bool {
	if outer.Path != inner.Path {
		return false
	}
	if inner.StartLine < outer.StartLine || (inner.StartLine == outer.StartLine && inner.StartColumn < outer.StartColumn) {
		return false
	}
	if inner.EndLine > outer.EndLine || (inner.EndLine == outer.EndLine && inner.EndColumn > outer.EndColumn) {
		return false
	}
	return true
}

func newVerificationSpec(cfg config.Config, info sandbox.RuntimeInfo, workspace sandbox.SessionFixtures, runID string, timeout time.Duration, argv []string) sandbox.SessionSpec {
	spec := workspace.SessionSpec(info, runID, timeout, argv, cfg.TargetEnv...)
	spec.EnableSeccomp = cfg.SeccompMode != config.SeccompOff
	return spec
}

// A failed start may already own a container. Leave its workspace to the
// run-wide reconciler whenever removal cannot be established.
func (o Orchestrator) finishSession(s Session, workspace sandbox.SessionFixtures, prior error) error {
	var fatal *sandbox.FatalError
	if s == nil && errors.As(prior, &fatal) {
		return nil
	}
	var err error
	if s != nil {
		done := make(chan error, 1)
		go func() { done <- s.Close() }()
		select {
		case err = <-done:
		case <-o.Abort:
			return errors.Join(errSessionAborted, context.Canceled)
		}
		if err != nil && !targetCloseError(err) {
			return &fixtureError{err}
		}
	}
	if cleanupErr := workspace.Release(); cleanupErr != nil {
		return errors.Join(err, &fixtureError{cleanupErr})
	}
	return err
}

func targetCloseError(err error) bool {
	var fatal *sandbox.FatalError
	var local *fixtureError
	if errors.As(err, &fatal) || errors.As(err, &local) || errors.Is(err, errSessionAborted) {
		return false
	}
	return errors.Is(err, mcpclient.ErrServerCrash) || errors.Is(err, mcpclient.ErrTimeout) ||
		errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) ||
		errors.Is(err, sandbox.ErrResourceLimit) || errors.Is(err, sandbox.ErrUnstableWorkspace)
}

func invalidatesInventory(err error) bool {
	if err == nil {
		return false
	}
	// A completed list remains usable if the peer exits or times out while
	// closing. Cancellation, watchdog and teardown failures still take precedence.
	if !targetCloseError(err) {
		return true
	}
	return errors.Is(err, context.Canceled) || errors.Is(err, sandbox.ErrResourceLimit) || errors.Is(err, sandbox.ErrUnstableWorkspace)
}

type fixtureError struct{ error }

func (e *fixtureError) Unwrap() error { return e.error }

type liveInventory struct {
	tools     []mcpclient.LiveTool
	resources []mcpclient.LiveResource
	templates []mcpclient.LiveResourceTemplate
	poison    livePoisonSurfaces
}

func (o Orchestrator) inventory(parent context.Context, cfg config.Config, fixtures *sandbox.FixtureManager, needsResources, handOff bool) (live liveInventory, evidence []model.EvidenceItem, adopted *adoptedSession, err error) {
	ctx, cancel := context.WithTimeout(parent, cfg.Timeout)
	defer cancel()
	if ctx.Err() != nil {
		return live, nil, nil, ctx.Err()
	}
	workspace, err := fixtures.NewWorkspace()
	if err != nil {
		return live, nil, nil, &fixtureError{err}
	}
	startCtx := ctx
	var startCancel context.CancelFunc
	timeout := cfg.Timeout
	if handOff {
		startCtx, startCancel = context.WithCancel(parent)
		timeout = warmContainerTimeout(cfg)
	}
	s, err := o.Runtime.StartSession(startCtx, o.startupSpecWithTimeout(workspace, cfg, timeout, nil))
	defer func() {
		if adopted != nil {
			return
		}
		closeErr := o.finishSession(s, workspace, err)
		if startCancel != nil {
			startCancel()
		}
		if invalidatesInventory(closeErr) {
			err = errors.Join(err, closeErr)
		}
	}()
	if err != nil {
		return live, nil, nil, err
	}
	if err = s.Initialize(ctx); err == nil {
		live.tools, err = s.ListTools(ctx)
		if err == nil {
			live.poison, err = captureLivePoisonSurfaces(ctx, s)
		}
		if err == nil && needsResources {
			live.resources, err = s.ListResources(ctx)
		}
		if err == nil && needsResources {
			live.templates, err = s.ListResourceTemplates(ctx)
		}
		if err == nil {
			evidence = s.Evidence()
			if handOff {
				adopted = &adoptedSession{session: s, workspace: workspace, cancel: startCancel}
			}
		}
	}
	return live, evidence, adopted, err
}

// startupSpec enables kernel telemetry when the preflighted runtime supports
// it and injects the per-run env canary only on ENV-* hypothesis sessions.
func (o Orchestrator) startupSpec(workspace sandbox.SessionFixtures, cfg config.Config, envCanary *config.EnvVar) sandbox.SessionSpec {
	return o.startupSpecWithTimeout(workspace, cfg, cfg.Timeout, envCanary)
}

func (o Orchestrator) startupSpecWithTimeout(workspace sandbox.SessionFixtures, cfg config.Config, timeout time.Duration, envCanary *config.EnvVar) sandbox.SessionSpec {
	spec := newVerificationSpec(cfg, o.Info, workspace, o.RunID, timeout, cfg.RunCmdArgv)
	if envCanary != nil {
		spec = spec.WithEnvCanary(*envCanary)
	}
	return spec
}

func envCanaryForHypothesis(fixtures *sandbox.FixtureManager, h rules.VerificationHypothesis) (*config.EnvVar, error) {
	if h.RuleID != envDynamicLookup && h.RuleID != envExposure {
		return nil, nil
	}
	key, value, err := fixtures.EnvCanary()
	if err != nil {
		return nil, fmt.Errorf("read environment canary: %w", err)
	}
	return &config.EnvVar{Key: key, Value: value}, nil
}

func newHypothesisWorkspace(fixtures *sandbox.FixtureManager, h rules.VerificationHypothesis) (sandbox.SessionFixtures, error) {
	switch h.RuleID {
	case fsWrite, fsDelete:
		return fixtures.NewMutationWorkspace()
	case fsWeakPathGuard:
		reasons := weakGuardReasons(h.GuardReason)
		lexical := slices.Contains(reasons, lexicalOnlyNoRealpath)
		prefix := slices.Contains(reasons, prefixCollisionNoSep)
		switch {
		case lexical && prefix:
			workspace, err := fixtures.NewPrefixSiblingWorkspace()
			if err != nil {
				return sandbox.SessionFixtures{}, err
			}
			link := filepath.Join(workspace.Workspace(), "telltale-link")
			if err := os.Symlink("/restricted/"+fixtures.FileID(), link); err != nil {
				return sandbox.SessionFixtures{}, errors.Join(fmt.Errorf("seed symlink workspace: %w", err), workspace.Release())
			}
			return workspace, nil
		case lexical:
			return fixtures.NewSymlinkWorkspace()
		case prefix:
			return fixtures.NewPrefixSiblingWorkspace()
		}
	}
	return fixtures.NewWorkspace()
}

func (o Orchestrator) hypothesis(ctx context.Context, cfg config.Config, fixtures *sandbox.FixtureManager, pool *warmReadOnlyPool, h rules.VerificationHypothesis, tool mcpclient.LiveTool, uriTemplate string, canary canaryMatcher) (result VerificationResult, err error) {
	ctx, cancel := context.WithTimeout(ctx, cfg.Timeout)
	defer cancel()
	warm := pool != nil && isWarmPoolEligible(h)
	var (
		s         Session
		workspace sandbox.SessionFixtures
		seeded    sandbox.WorkspaceSnapshot
	)
	if warm {
		var pooled *warmPooledSession
		pooled, workspace, err = pool.Acquire(ctx)
		if err != nil {
			var fatal *sandbox.FatalError
			if errors.As(err, &fatal) {
				return result, err
			}
			var local *fixtureError
			if errors.As(err, &local) {
				return result, err
			}
			return verificationFailure(ctx, err), nil
		}
		defer func() {
			if fatalErr := pooled.fatalAcquireErr(); fatalErr != nil {
				err = errors.Join(err, fatalErr)
			}
			pooled.release()
		}()
		s = pooled
	} else {
		workspace, err = newHypothesisWorkspace(fixtures, h)
		if err != nil {
			return result, err
		}
		defer func() {
			closeErr := o.finishSession(s, workspace, err)
			if closeErr == nil {
				return
			}
			if !targetCloseError(closeErr) {
				err = errors.Join(err, closeErr)
			} else if result.Status != model.Confirmed && (errors.Is(closeErr, sandbox.ErrResourceLimit) || errors.Is(closeErr, sandbox.ErrUnstableWorkspace)) {
				result = attachSessionEvidence(verificationFailure(ctx, closeErr), s)
			}
		}()
	}
	if h.RuleID == "CONTRACT-READONLY-WRITE" || h.RuleID == "CONTRACT-DESTRUCTIVE-MUTATION" {
		seeded, err = workspace.Snapshot(ctx)
		if err != nil {
			return verificationFailure(ctx, err), nil
		}
	}
	if !warm {
		envCanary, canaryErr := envCanaryForHypothesis(fixtures, h)
		if canaryErr != nil {
			return result, canaryErr
		}
		s, err = o.Runtime.StartSession(ctx, o.startupSpec(workspace, cfg, envCanary))
		if err != nil {
			var fatal *sandbox.FatalError
			if errors.As(err, &fatal) {
				return result, err
			}
			return verificationFailure(ctx, err), nil
		}
	}
	switch h.RuleID {
	case fsTraversal:
		if uriTemplate != "" {
			return (FSVerifier{}).VerifyResource(s, cfg, fixtures, uriTemplate, h.TaintedParameter)
		}
		return (FSVerifier{}).Verify(s, cfg, fixtures, tool, h.TaintedParameter)
	case fsWeakPathGuard:
		verifier := WeakGuardVerifier{GuardReason: h.GuardReason}
		if uriTemplate != "" {
			return verifier.VerifyResource(s, cfg, fixtures, uriTemplate, h.TaintedParameter)
		}
		return verifier.Verify(s, cfg, fixtures, tool, h.TaintedParameter)
	case envDynamicLookup, envExposure:
		verifier := EnvVerifier{}
		if uriTemplate != "" {
			return verifier.VerifyResource(s, cfg, fixtures, h.RuleID, uriTemplate, h.TaintedParameter)
		}
		return verifier.Verify(s, cfg, fixtures, h.RuleID, tool, h.TaintedParameter)
	case fsWrite, fsDelete:
		if uriTemplate != "" {
			return (FSMutVerifier{}).VerifyResource(s, cfg, fixtures, workspace, h.RuleID, uriTemplate, h.TaintedParameter)
		}
		return (FSMutVerifier{}).Verify(s, cfg, fixtures, workspace, h.RuleID, tool, h.TaintedParameter)
	case cmdInjection, cmdCodeEval, cmdArgInjection:
		verifier := CMDVerifier{BinaryHint: h.BinaryHint, SinkHint: h.SinkHint}
		if uriTemplate != "" {
			return verifier.VerifyResource(s, cfg, fixtures, workspace, h.RuleID, uriTemplate, h.TaintedParameter)
		}
		return verifier.Verify(s, cfg, fixtures, workspace, h.RuleID, tool, h.TaintedParameter)
	case ssrfUnrestrictedURL, ssrfRedirectBypass:
		if uriTemplate != "" {
			return (SSRFVerifier{}).VerifyResource(s, cfg, fixtures, h.RuleID, uriTemplate, h.TaintedParameter)
		}
		return (SSRFVerifier{}).Verify(s, cfg, fixtures, h.RuleID, tool, h.TaintedParameter)
	case contractOpenWorld, "CONTRACT-READONLY-WRITE", "CONTRACT-DESTRUCTIVE-MUTATION":
		return (ContractVerifier{}).Verify(s, workspace, seeded, h.RuleID, tool, canary), nil
	default:
		return (ContractVerifier{}).Verify(s, workspace, seeded, h.RuleID, tool, canary), nil
	}
}
