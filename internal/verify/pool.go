package verify

import (
	"context"
	"errors"
	"sync"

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
		return h.GuardReason != "lexical_only_no_realpath" && h.GuardReason != "prefix_collision_no_sep"
	default:
		return false
	}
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
	p.session = s
	p.workspace = workspace
	p.cancel = cancel
	p.dirty = false
	p.mu.Unlock()
}

func (p *warmReadOnlyPool) Acquire(ctx context.Context) (Session, sandbox.SessionFixtures, error) {
	if err := ctx.Err(); err != nil {
		return nil, sandbox.SessionFixtures{}, err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return nil, sandbox.SessionFixtures{}, errors.New("warm read-only pool is closed")
	}
	if p.err != nil {
		return nil, sandbox.SessionFixtures{}, p.err
	}
	if p.session != nil && !p.dirty && p.session.Context().Err() == nil {
		return p.wrapLocked(), p.workspace, nil
	}
	if p.session != nil || p.workspace.Workspace() != "" {
		p.dirty = true
		if err := p.evictLocked(); err != nil && !targetCloseError(err) {
			p.err = errors.Join(p.err, err)
			return nil, sandbox.SessionFixtures{}, p.err
		}
	}
	if err := p.ctx.Err(); err != nil {
		return nil, sandbox.SessionFixtures{}, err
	}
	workspace, err := p.fixtures.NewWorkspace()
	if err != nil {
		return nil, sandbox.SessionFixtures{}, err
	}
	startCtx, startCancel := context.WithTimeout(p.ctx, p.cfg.Timeout)
	s, err := p.o.Runtime.StartSession(startCtx, workspace.SessionSpec(p.o.Info, p.o.RunID, p.cfg.Timeout, p.cfg.RunCmdArgv, p.cfg.TargetEnv...))
	if err != nil {
		closeErr := p.o.finishSession(s, workspace, err)
		startCancel()
		if closeErr != nil && !targetCloseError(closeErr) {
			err = errors.Join(err, closeErr)
		}
		return nil, sandbox.SessionFixtures{}, err
	}
	if err := s.Initialize(startCtx); err != nil {
		closeErr := p.o.finishSession(s, workspace, err)
		startCancel()
		if closeErr != nil && !targetCloseError(closeErr) {
			err = errors.Join(err, closeErr)
		}
		return nil, sandbox.SessionFixtures{}, err
	}
	s.ArmTelemetry()
	p.session = s
	p.workspace = workspace
	p.cancel = startCancel
	p.dirty = false
	return p.wrapLocked(), workspace, nil
}

func (p *warmReadOnlyPool) wrapLocked() Session {
	baseline := make(map[model.EvidenceItem]struct{})
	for _, evidence := range p.session.Evidence() {
		baseline[evidence] = struct{}{}
	}
	return &warmPooledSession{Session: p.session, pool: p, baseline: baseline}
}

// ValidateAfterCall evicts the warm session after any transport failure or
// workspace mutation observed during the call window.
func (p *warmReadOnlyPool) ValidateAfterCall(telemetry sandbox.CallTelemetry, callErr error) {
	if !warmPoolCallInvalidates(callErr) && !warmPoolMutation(telemetry.FSEvents) {
		return
	}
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

func (p *warmReadOnlyPool) evictSession(target Session) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.session != target {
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
	if err == nil {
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

// warmPooledSession hides the already-completed MCP handshake and validates
// every tool or resource call against the pool's isolation checks.
type warmPooledSession struct {
	Session
	pool     *warmReadOnlyPool
	baseline map[model.EvidenceItem]struct{}
}

func (s *warmPooledSession) Initialize(context.Context) error { return nil }

func (s *warmPooledSession) Evidence() []model.EvidenceItem {
	var fresh []model.EvidenceItem
	for _, evidence := range s.Session.Evidence() {
		if _, seen := s.baseline[evidence]; seen {
			continue
		}
		fresh = append(fresh, evidence)
	}
	return fresh
}

func (s *warmPooledSession) CallTool(ctx context.Context, name string, args map[string]any) (mcpclient.CallResult, error) {
	window := s.BeginCallWindow("warm-pool-call")
	result, err := s.Session.CallTool(ctx, name, args)
	telemetry := s.EndCallWindow(window)
	s.pool.ValidateAfterCall(telemetry, err)
	return result, err
}

func (s *warmPooledSession) ReadResource(ctx context.Context, uri string) (mcpclient.ReadResourceResult, error) {
	window := s.BeginCallWindow("warm-pool-call")
	result, err := s.Session.ReadResource(ctx, uri)
	telemetry := s.EndCallWindow(window)
	s.pool.ValidateAfterCall(telemetry, err)
	return result, err
}

func (s *warmPooledSession) Close() error {
	return s.pool.evictSession(s.Session)
}
