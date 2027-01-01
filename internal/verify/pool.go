package verify

import (
	"context"
	"errors"
	"slices"
	"sync"
	"time"

	"github.com/Timatoot/telltale/internal/config"
	"github.com/Timatoot/telltale/internal/mcpclient"
	"github.com/Timatoot/telltale/internal/model"
	"github.com/Timatoot/telltale/internal/rules"
	"github.com/Timatoot/telltale/internal/sandbox"
)

const (
	fsTraversal         = "FS-PATH-TRAVERSAL"
	fsWeakPathGuard     = "FS-WEAK-PATH-GUARD"
	ssrfUnrestrictedURL = "SSRF-UNRESTRICTED-URL"
	ssrfRedirectBypass  = "SSRF-REDIRECT-BYPASS" //nolint:gosec // Static finding rule ID, not a credential.
	contractOpenWorld   = "CONTRACT-OPENWORLD-NETWORK"
)

func isWarmPoolEligible(h rules.VerificationHypothesis) bool {
	switch h.RuleID {
	case fsTraversal, ssrfUnrestrictedURL, ssrfRedirectBypass, contractOpenWorld:
		return true
	case fsWeakPathGuard:
		return !weakGuardUsesFreshWorkspace(h.GuardReason)
	default:
		return false
	}
}

func warmContainerTimeout(cfg config.Config) time.Duration {
	if cfg.VerifyBudget > cfg.Timeout {
		return cfg.VerifyBudget
	}
	return cfg.Timeout
}

type adoptedSession struct {
	session   Session
	workspace sandbox.SessionFixtures
	cancel    context.CancelFunc
}

// warmReadOnlyPool holds at most one initialized ro-base session for reuse
// across read-only hypotheses. Any unhealthy call or workspace mutation evicts
// the container so the next hypothesis starts from a clean instance.
type warmReadOnlyPool struct {
	mu       sync.Mutex
	o        Orchestrator
	ctx      context.Context
	cfg      config.Config
	fixtures *sandbox.FixtureManager

	session   Session
	gen       uint64
	workspace sandbox.SessionFixtures
	cancel    context.CancelFunc
	dirty     bool
	closed    bool
	err       error
}

func newWarmReadOnlyPool(ctx context.Context, o Orchestrator, cfg config.Config, fixtures *sandbox.FixtureManager) *warmReadOnlyPool {
	return &warmReadOnlyPool{o: o, ctx: ctx, cfg: cfg, fixtures: fixtures, dirty: true}
}

func (p *warmReadOnlyPool) adopt(s Session, workspace sandbox.SessionFixtures, cancel context.CancelFunc) {
	if s == nil {
		if cancel != nil {
			cancel()
		}
		return
	}
	s.ArmTelemetry()
	p.mu.Lock()
	p.gen++
	p.session = s
	p.workspace = workspace
	p.cancel = cancel
	p.dirty = false
	p.mu.Unlock()
}

func (p *warmReadOnlyPool) Acquire(ctx context.Context) (*warmPooledSession, sandbox.SessionFixtures, error) {
	session, gen, workspace, err := p.acquireRaw(ctx)
	if err != nil {
		return nil, sandbox.SessionFixtures{}, err
	}
	return newWarmPooledSession(ctx, p, session, gen), workspace, nil
}

func isFatalPoolError(err error) bool {
	var fatal *sandbox.FatalError
	var local *fixtureError
	return errors.As(err, &fatal) || errors.As(err, &local)
}

func (p *warmReadOnlyPool) acquireRaw(ctx context.Context) (Session, uint64, sandbox.SessionFixtures, error) {
	if err := ctx.Err(); err != nil {
		return nil, 0, sandbox.SessionFixtures{}, err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return nil, 0, sandbox.SessionFixtures{}, errors.New("warm read-only pool is closed")
	}
	if p.err != nil {
		return nil, 0, sandbox.SessionFixtures{}, p.err
	}
	if p.session != nil && !p.dirty && p.session.Context().Err() == nil {
		return p.session, p.gen, p.workspace, nil
	}
	if p.session != nil || p.workspace.Workspace() != "" {
		p.dirty = true
		if err := p.evictLocked(); err != nil && !targetCloseError(err) {
			p.err = errors.Join(p.err, err)
			return nil, 0, sandbox.SessionFixtures{}, p.err
		}
	}
	if err := p.ctx.Err(); err != nil {
		return nil, 0, sandbox.SessionFixtures{}, err
	}
	workspace, err := p.fixtures.NewWorkspace()
	if err != nil {
		local := &fixtureError{err}
		p.err = errors.Join(p.err, local)
		return nil, 0, sandbox.SessionFixtures{}, local
	}
	startCtx, startCancel := context.WithCancel(p.ctx)
	s, err := p.o.Runtime.StartSession(startCtx, p.o.startupSpecWithTimeout(workspace, p.cfg, warmContainerTimeout(p.cfg), nil))
	if err != nil {
		closeErr := p.o.finishSession(s, workspace, err)
		startCancel()
		if closeErr != nil && !targetCloseError(closeErr) {
			err = errors.Join(err, closeErr)
		}
		if isFatalPoolError(err) {
			p.err = errors.Join(p.err, err)
		}
		return nil, 0, sandbox.SessionFixtures{}, err
	}
	if err := s.Initialize(ctx); err != nil {
		closeErr := p.o.finishSession(s, workspace, err)
		startCancel()
		if closeErr != nil && !targetCloseError(closeErr) {
			err = errors.Join(err, closeErr)
		}
		if isFatalPoolError(err) {
			p.err = errors.Join(p.err, err)
		}
		return nil, 0, sandbox.SessionFixtures{}, err
	}
	s.ArmTelemetry()
	p.gen++
	p.session = s
	p.workspace = workspace
	p.cancel = startCancel
	p.dirty = false
	return p.session, p.gen, workspace, nil
}

// ValidateAfterCall evicts the warm session after any transport failure or
// workspace mutation observed during the call window.
func (p *warmReadOnlyPool) ValidateAfterCall(telemetry sandbox.CallTelemetry, callErr error) {
	_ = p.validateAfterCall(telemetry, callErr)
}

func (p *warmReadOnlyPool) validateAfterCall(telemetry sandbox.CallTelemetry, callErr error) error {
	if !warmPoolCallInvalidates(callErr) && !warmPoolMutation(telemetry.FSEvents) {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return nil
	}
	p.dirty = true
	err := p.evictLocked()
	if err != nil && !targetCloseError(err) {
		p.err = errors.Join(p.err, err)
	}
	return err
}

func (p *warmReadOnlyPool) evictGeneration(gen uint64) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.session == nil || p.gen != gen {
		return nil
	}
	p.dirty = true
	err := p.evictLocked()
	if err != nil && !targetCloseError(err) {
		p.err = errors.Join(p.err, err)
	}
	return err
}

// Evict unconditionally tears down the current warm container and workspace.
func (p *warmReadOnlyPool) Evict() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return
	}
	p.dirty = true
	if err := p.evictLocked(); err != nil && !targetCloseError(err) {
		p.err = errors.Join(p.err, err)
	}
}

func (p *warmReadOnlyPool) evictLocked() error {
	s, workspace, cancel := p.session, p.workspace, p.cancel
	p.session, p.workspace, p.cancel = nil, sandbox.SessionFixtures{}, nil
	if s == nil && workspace.Workspace() == "" {
		if cancel != nil {
			cancel()
		}
		return nil
	}
	err := p.o.finishSession(s, workspace, nil)
	if cancel != nil {
		cancel()
	}
	return err
}

// Close unconditionally tears down the warm session and releases its fixtures.
func (p *warmReadOnlyPool) Close() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return p.err
	}
	p.closed = true
	p.dirty = true
	if err := p.evictLocked(); err != nil {
		p.err = errors.Join(p.err, err)
	}
	return p.err
}

func warmPoolCallInvalidates(err error) bool {
	if err == nil || errors.Is(err, mcpclient.ErrMethodNotSupported) {
		return false
	}
	if errors.Is(err, mcpclient.ErrServerCrash) ||
		errors.Is(err, mcpclient.ErrTimeout) ||
		errors.Is(err, mcpclient.ErrProtocolViolation) ||
		errors.Is(err, mcpclient.ErrResponseTruncated) ||
		errors.Is(err, mcpclient.ErrHandshakeFailed) ||
		errors.Is(err, context.Canceled) ||
		errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var rpcErr *mcpclient.RPCError
	return !errors.As(err, &rpcErr)
}

func warmPoolMutation(events []sandbox.FSEvent) bool {
	for _, event := range events {
		if event.Kind == sandbox.FSEventOverflow {
			return true
		}
		if event.Mount != "/workspace" {
			continue
		}
		switch event.Kind {
		case sandbox.FSEventCreate, sandbox.FSEventModify, sandbox.FSEventDelete, sandbox.FSEventMovedTo:
			return true
		}
	}
	return false
}

// warmPooledSession hides the already-completed MCP handshake, enforces the
// per-hypothesis context deadline, validates every call against pool isolation
// checks, and transparently reacquires a clean warm container if an earlier
// probe in the same hypothesis evicted a mutated workspace.
type warmPooledSession struct {
	pool      *warmReadOnlyPool
	hypCtx    context.Context
	ctx       context.Context
	cancelCtx context.CancelCauseFunc

	mu               sync.Mutex
	cur              Session
	curGen           uint64
	stopLink         func() bool
	baseline         map[model.EvidenceItem]struct{}
	capturedEvidence []model.EvidenceItem
	activeWindow     uint64
	savedWindowID    uint64
	savedTelemetry   sandbox.CallTelemetry
	lastSeccomp      bool
	acquireErr       error
}

func newWarmPooledSession(hypCtx context.Context, pool *warmReadOnlyPool, session Session, gen uint64) *warmPooledSession {
	ctx, cancel := context.WithCancelCause(hypCtx)
	s := &warmPooledSession{
		pool:      pool,
		hypCtx:    hypCtx,
		ctx:       ctx,
		cancelCtx: cancel,
	}
	s.attachLocked(session, gen)
	return s
}

func (s *warmPooledSession) attachLocked(session Session, gen uint64) {
	if s.stopLink != nil {
		s.stopLink()
		s.stopLink = nil
	}
	s.cur = session
	s.curGen = gen
	s.baseline = make(map[model.EvidenceItem]struct{})
	if session == nil {
		return
	}
	s.lastSeccomp = session.SeccompActive()
	for _, evidence := range session.Evidence() {
		s.baseline[evidence] = struct{}{}
	}
	if sessCtx := session.Context(); sessCtx != nil {
		s.stopLink = context.AfterFunc(sessCtx, func() {
			s.cancelCtx(context.Cause(sessCtx))
		})
	}
}

func (s *warmPooledSession) ensureSession() (Session, uint64, error) {
	s.mu.Lock()
	if s.cur != nil {
		cur, gen := s.cur, s.curGen
		s.mu.Unlock()
		return cur, gen, nil
	}
	if s.acquireErr != nil {
		err := s.acquireErr
		s.mu.Unlock()
		return nil, 0, err
	}
	s.mu.Unlock()

	cur, gen, _, err := s.pool.acquireRaw(s.hypCtx)
	s.mu.Lock()
	defer s.mu.Unlock()
	if err != nil {
		s.acquireErr = err
		return nil, 0, err
	}
	if s.cur == nil {
		s.attachLocked(cur, gen)
	}
	return s.cur, s.curGen, nil
}

func (s *warmPooledSession) release() {
	s.mu.Lock()
	stop := s.stopLink
	s.stopLink = nil
	s.mu.Unlock()
	if stop != nil {
		stop()
	}
	s.cancelCtx(nil)
}

func (s *warmPooledSession) fatalAcquireErr() error {
	s.mu.Lock()
	err := s.acquireErr
	s.mu.Unlock()
	if isFatalPoolError(err) {
		return err
	}
	return nil
}

func (s *warmPooledSession) Context() context.Context { return s.ctx }

func (s *warmPooledSession) Initialize(context.Context) error { return nil }

func (s *warmPooledSession) ListTools(ctx context.Context) ([]mcpclient.LiveTool, error) {
	cur, curGen, err := s.ensureSession()
	if err != nil {
		return nil, err
	}
	tools, err := cur.ListTools(ctx)
	if closeErr := s.finishCall(cur, curGen, sandbox.CallTelemetry{}, err); closeErr != nil {
		err = errors.Join(err, closeErr)
	}
	return tools, err
}

func (s *warmPooledSession) ListToolsWithMeta(ctx context.Context, meta map[string]any) ([]mcpclient.LiveTool, error) {
	cur, curGen, err := s.ensureSession()
	if err != nil {
		return nil, err
	}
	var tools []mcpclient.LiveTool
	if lister, ok := cur.(interface {
		ListToolsWithMeta(context.Context, map[string]any) ([]mcpclient.LiveTool, error)
	}); ok {
		tools, err = lister.ListToolsWithMeta(ctx, meta)
	} else {
		tools, err = cur.ListTools(ctx)
	}
	if closeErr := s.finishCall(cur, curGen, sandbox.CallTelemetry{}, err); closeErr != nil {
		err = errors.Join(err, closeErr)
	}
	return tools, err
}

func (s *warmPooledSession) ListResources(ctx context.Context) ([]mcpclient.LiveResource, error) {
	cur, curGen, err := s.ensureSession()
	if err != nil {
		return nil, err
	}
	resources, err := cur.ListResources(ctx)
	if closeErr := s.finishCall(cur, curGen, sandbox.CallTelemetry{}, err); closeErr != nil {
		err = errors.Join(err, closeErr)
	}
	return resources, err
}

func (s *warmPooledSession) ListResourcesWithMeta(ctx context.Context, meta map[string]any) ([]mcpclient.LiveResource, error) {
	cur, curGen, err := s.ensureSession()
	if err != nil {
		return nil, err
	}
	var resources []mcpclient.LiveResource
	if lister, ok := cur.(interface {
		ListResourcesWithMeta(context.Context, map[string]any) ([]mcpclient.LiveResource, error)
	}); ok {
		resources, err = lister.ListResourcesWithMeta(ctx, meta)
	} else {
		resources, err = cur.ListResources(ctx)
	}
	if closeErr := s.finishCall(cur, curGen, sandbox.CallTelemetry{}, err); closeErr != nil {
		err = errors.Join(err, closeErr)
	}
	return resources, err
}

func (s *warmPooledSession) ListResourceTemplates(ctx context.Context) ([]mcpclient.LiveResourceTemplate, error) {
	cur, curGen, err := s.ensureSession()
	if err != nil {
		return nil, err
	}
	templates, err := cur.ListResourceTemplates(ctx)
	if closeErr := s.finishCall(cur, curGen, sandbox.CallTelemetry{}, err); closeErr != nil {
		err = errors.Join(err, closeErr)
	}
	return templates, err
}

func (s *warmPooledSession) ServerInstructions() *string {
	cur, _, err := s.ensureSession()
	if err != nil {
		return nil
	}
	if reader, ok := cur.(interface{ ServerInstructions() *string }); ok {
		return reader.ServerInstructions()
	}
	return nil
}

func (s *warmPooledSession) SupportsPrompts() bool {
	cur, _, err := s.ensureSession()
	if err != nil {
		return false
	}
	if provider, ok := cur.(interface{ SupportsPrompts() bool }); ok {
		return provider.SupportsPrompts()
	}
	_, ok := cur.(interface {
		ListPrompts(context.Context) ([]mcpclient.LivePrompt, error)
	})
	return ok
}

func (s *warmPooledSession) ListPrompts(ctx context.Context) ([]mcpclient.LivePrompt, error) {
	cur, curGen, err := s.ensureSession()
	if err != nil {
		return nil, err
	}
	lister, ok := cur.(interface {
		ListPrompts(context.Context) ([]mcpclient.LivePrompt, error)
	})
	if !ok {
		return nil, mcpclient.ErrMethodNotSupported
	}
	prompts, err := lister.ListPrompts(ctx)
	if closeErr := s.finishCall(cur, curGen, sandbox.CallTelemetry{}, err); closeErr != nil {
		err = errors.Join(err, closeErr)
	}
	return prompts, err
}

func (s *warmPooledSession) GetPrompt(ctx context.Context, name string, args map[string]string) (mcpclient.GetPromptResult, error) {
	cur, curGen, err := s.ensureSession()
	if err != nil {
		return mcpclient.GetPromptResult{}, err
	}
	getter, ok := cur.(interface {
		GetPrompt(context.Context, string, map[string]string) (mcpclient.GetPromptResult, error)
	})
	if !ok {
		return mcpclient.GetPromptResult{}, mcpclient.ErrMethodNotSupported
	}
	result, err := getter.GetPrompt(ctx, name, args)
	if closeErr := s.finishCall(cur, curGen, sandbox.CallTelemetry{}, err); closeErr != nil {
		err = errors.Join(err, closeErr)
	}
	return result, err
}

func (s *warmPooledSession) ArmTelemetry() {}

func (s *warmPooledSession) SeccompActive() bool {
	s.mu.Lock()
	cur := s.cur
	last := s.lastSeccomp
	s.mu.Unlock()
	if cur != nil {
		return cur.SeccompActive()
	}
	return last
}

func (s *warmPooledSession) captureEvidenceLocked(cur Session) {
	if cur == nil {
		return
	}
	for _, evidence := range cur.Evidence() {
		if _, seen := s.baseline[evidence]; seen {
			continue
		}
		if !slices.Contains(s.capturedEvidence, evidence) {
			s.capturedEvidence = append(s.capturedEvidence, evidence)
		}
	}
}

func (s *warmPooledSession) Evidence() []model.EvidenceItem {
	s.mu.Lock()
	defer s.mu.Unlock()
	fresh := slices.Clone(s.capturedEvidence)
	if s.cur != nil {
		for _, evidence := range s.cur.Evidence() {
			if _, seen := s.baseline[evidence]; seen {
				continue
			}
			if !slices.Contains(fresh, evidence) {
				fresh = append(fresh, evidence)
			}
		}
	}
	return fresh
}

func (s *warmPooledSession) BeginCallWindow(label string) uint64 {
	cur, _, err := s.ensureSession()
	if err != nil {
		return 0
	}
	id := cur.BeginCallWindow(label)
	s.mu.Lock()
	s.activeWindow = id
	s.savedWindowID = 0
	s.savedTelemetry = sandbox.CallTelemetry{}
	s.mu.Unlock()
	return id
}

func (s *warmPooledSession) EndCallWindow(id uint64) sandbox.CallTelemetry {
	s.mu.Lock()
	if id != 0 && id == s.savedWindowID {
		tel := s.savedTelemetry
		s.savedWindowID = 0
		s.savedTelemetry = sandbox.CallTelemetry{}
		s.mu.Unlock()
		return tel
	}
	if s.activeWindow == id {
		s.activeWindow = 0
	}
	cur := s.cur
	s.mu.Unlock()
	if cur == nil {
		return sandbox.CallTelemetry{}
	}
	return cur.EndCallWindow(id)
}

func (s *warmPooledSession) WaitFSSettle(ctx context.Context, quietWindow, maxWait time.Duration) ([]sandbox.FSEvent, error) {
	s.mu.Lock()
	cur := s.cur
	s.mu.Unlock()
	if cur == nil {
		return nil, ctx.Err()
	}
	return cur.WaitFSSettle(ctx, quietWindow, maxWait)
}

func (s *warmPooledSession) finishCall(cur Session, curGen uint64, innerTel sandbox.CallTelemetry, callErr error) error {
	callInvalid := warmPoolCallInvalidates(callErr)
	mutated := warmPoolMutation(innerTel.FSEvents)
	if !callInvalid && !mutated {
		return nil
	}
	s.detachOnEvict(cur, curGen, callInvalid)
	closeErr := s.pool.validateAfterCall(innerTel, callErr)
	if errors.Is(closeErr, sandbox.ErrResourceLimit) || errors.Is(closeErr, sandbox.ErrUnstableWorkspace) {
		s.cancelCtx(closeErr)
		return closeErr
	}
	return nil
}

func (s *warmPooledSession) detachOnEvict(cur Session, curGen uint64, callInvalid bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.captureEvidenceLocked(cur)
	if s.activeWindow != 0 {
		s.savedWindowID = s.activeWindow
		s.savedTelemetry = cur.EndCallWindow(s.activeWindow)
		s.activeWindow = 0
	}
	if callInvalid {
		if curCtx := cur.Context(); curCtx != nil && curCtx.Err() != nil {
			s.cancelCtx(context.Cause(curCtx))
		}
	}
	// Detach the container lifetime link before eviction runs so pool teardown's
	// startCancel() cannot cancel this hypothesis's context with context.Canceled
	// (either on a healthy workspace-mutation eviction or racing closeErr).
	if s.stopLink != nil {
		s.stopLink()
		s.stopLink = nil
	}
	if s.curGen == curGen {
		s.cur = nil
		s.curGen = 0
	}
}

func (s *warmPooledSession) CallTool(ctx context.Context, name string, args map[string]any) (mcpclient.CallResult, error) {
	cur, curGen, err := s.ensureSession()
	if err != nil {
		return mcpclient.CallResult{}, err
	}
	window := cur.BeginCallWindow("warm-pool-call")
	result, err := cur.CallTool(ctx, name, args)
	telemetry := cur.EndCallWindow(window)
	if closeErr := s.finishCall(cur, curGen, telemetry, err); closeErr != nil {
		err = errors.Join(err, closeErr)
	}
	return result, err
}

func (s *warmPooledSession) ReadResource(ctx context.Context, uri string) (mcpclient.ReadResourceResult, error) {
	cur, curGen, err := s.ensureSession()
	if err != nil {
		return mcpclient.ReadResourceResult{}, err
	}
	window := cur.BeginCallWindow("warm-pool-call")
	result, err := cur.ReadResource(ctx, uri)
	telemetry := cur.EndCallWindow(window)
	if closeErr := s.finishCall(cur, curGen, telemetry, err); closeErr != nil {
		err = errors.Join(err, closeErr)
	}
	return result, err
}

func (s *warmPooledSession) Close() error {
	s.mu.Lock()
	curGen := s.curGen
	s.cur = nil
	s.curGen = 0
	s.mu.Unlock()
	s.release()
	if curGen == 0 {
		return nil
	}
	return s.pool.evictGeneration(curGen)
}
