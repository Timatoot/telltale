package verify

import (
	"context"
	"errors"
	"os"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/Timatoot/telltale/internal/config"
	"github.com/Timatoot/telltale/internal/mcpclient"
	"github.com/Timatoot/telltale/internal/model"
	"github.com/Timatoot/telltale/internal/rules"
	"github.com/Timatoot/telltale/internal/sandbox"
)

type poolWait struct {
	quietWindow, maxWait time.Duration
}

type poolTestSession struct {
	mu sync.Mutex

	ctx          context.Context
	tools        []mcpclient.LiveTool
	evidence     []model.EvidenceItem
	initErr      error
	listResErr   error
	callErr      error
	readErr      error
	closeErr     error
	waitErr      error
	endTelemetry sandbox.CallTelemetry
	callResult   mcpclient.CallResult
	readResult   mcpclient.ReadResourceResult
	seccomp      bool

	initCalls    int
	armCalls     int
	beginCalls   int
	endCalls     int
	callCalls    int
	readCalls    int
	closeCalls   int
	windowLabels []string
	waits        []poolWait
}

func newPoolTestSession(ctx context.Context) *poolTestSession {
	if ctx == nil {
		ctx = context.Background()
	}
	return &poolTestSession{ctx: ctx}
}

func (s *poolTestSession) Context() context.Context { return s.ctx }
func (s *poolTestSession) Initialize(context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.initCalls++
	return s.initErr
}
func (s *poolTestSession) ListTools(context.Context) ([]mcpclient.LiveTool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.tools, nil
}
func (s *poolTestSession) ListResources(context.Context) ([]mcpclient.LiveResource, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return nil, s.listResErr
}
func (s *poolTestSession) ListResourceTemplates(context.Context) ([]mcpclient.LiveResourceTemplate, error) {
	return nil, nil
}
func (s *poolTestSession) CallTool(context.Context, string, map[string]any) (mcpclient.CallResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.callCalls++
	return s.callResult, s.callErr
}
func (s *poolTestSession) ReadResource(context.Context, string) (mcpclient.ReadResourceResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.readCalls++
	return s.readResult, s.readErr
}
func (s *poolTestSession) Evidence() []model.EvidenceItem {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]model.EvidenceItem(nil), s.evidence...)
}
func (s *poolTestSession) ArmTelemetry() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.armCalls++
}
func (s *poolTestSession) BeginCallWindow(label string) uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.beginCalls++
	s.windowLabels = append(s.windowLabels, label)
	return 1
}
func (s *poolTestSession) EndCallWindow(uint64) sandbox.CallTelemetry {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.endCalls++
	return s.endTelemetry
}
func (s *poolTestSession) WaitFSSettle(_ context.Context, quietWindow, maxWait time.Duration) ([]sandbox.FSEvent, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.waits = append(s.waits, poolWait{quietWindow: quietWindow, maxWait: maxWait})
	return nil, s.waitErr
}
func (s *poolTestSession) SeccompActive() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.seccomp
}
func (s *poolTestSession) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closeCalls++
	return s.closeErr
}

type poolRuntime struct {
	mu      sync.Mutex
	starts  int
	created []*poolTestSession
}

func (r *poolRuntime) Preflight(context.Context) (sandbox.RuntimeInfo, error) {
	return sandbox.RuntimeInfo{}, nil
}
func (r *poolRuntime) StartSession(ctx context.Context, _ sandbox.SessionSpec) (Session, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.starts++
	session := newPoolTestSession(ctx)
	r.created = append(r.created, session)
	return session, nil
}
func (r *poolRuntime) ForceCleanup(context.Context, string) error { return nil }

func newPoolFixture(t *testing.T) (*sandbox.FixtureManager, sandbox.SessionFixtures) {
	t.Helper()
	fixtures, err := sandbox.NewFixtureManager(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := fixtures.Cleanup(); err != nil {
			t.Error(err)
		}
	})
	workspace, err := fixtures.NewWorkspace()
	if err != nil {
		t.Fatal(err)
	}
	return fixtures, workspace
}

func TestWarmReadOnlyPoolReuseAndFreshAcquire(t *testing.T) {
	fixtures, workspace := newPoolFixture(t)
	runtime := &poolRuntime{}
	o := Orchestrator{Runtime: runtime, RunID: "run"}
	cfg := config.Config{Timeout: time.Second}
	pool := newWarmReadOnlyPool(t.Context(), o, cfg, fixtures)
	initial := newPoolTestSession(t.Context())
	pool.adopt(initial, workspace, nil)

	if initial.armCalls != 1 {
		t.Fatalf("adopt arm calls = %d", initial.armCalls)
	}
	session, gotWorkspace, err := pool.Acquire(t.Context())
	if err != nil || gotWorkspace.Workspace() != workspace.Workspace() || runtime.starts != 0 {
		t.Fatalf("acquire adopted: err=%v workspace=%q starts=%d", err, gotWorkspace.Workspace(), runtime.starts)
	}
	if err := session.Initialize(t.Context()); err != nil {
		t.Fatal(err)
	}
	if initial.initCalls != 0 {
		t.Fatalf("warm reuse re-initialized MCP: %d", initial.initCalls)
	}
	if _, err := session.CallTool(t.Context(), "read", map[string]any{"path": "x"}); err != nil {
		t.Fatal(err)
	}
	if initial.callCalls != 1 || initial.beginCalls != 1 || initial.endCalls != 1 {
		t.Fatalf("call telemetry: calls=%d begins=%d ends=%d", initial.callCalls, initial.beginCalls, initial.endCalls)
	}
	if _, _, err := pool.Acquire(t.Context()); err != nil || runtime.starts != 0 {
		t.Fatalf("reacquire: err=%v starts=%d", err, runtime.starts)
	}
	if err := pool.Close(); err != nil {
		t.Fatal(err)
	}
	if initial.closeCalls != 1 {
		t.Fatalf("close calls = %d", initial.closeCalls)
	}
	if _, err := os.Lstat(workspace.Workspace()); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("workspace not released after close: %v", err)
	}
	if err := pool.Close(); err != nil || initial.closeCalls != 1 {
		t.Fatalf("second close: err=%v calls=%d", err, initial.closeCalls)
	}

	freshRuntime := &poolRuntime{}
	freshPool := newWarmReadOnlyPool(t.Context(), Orchestrator{Runtime: freshRuntime, RunID: "run"}, cfg, fixtures)
	freshSession, freshWorkspace, err := freshPool.Acquire(t.Context())
	if err != nil || freshRuntime.starts != 1 || len(freshRuntime.created) != 1 {
		t.Fatalf("fresh acquire: err=%v starts=%d created=%d", err, freshRuntime.starts, len(freshRuntime.created))
	}
	created := freshRuntime.created[0]
	if created.initCalls != 1 || created.armCalls != 1 {
		t.Fatalf("fresh session setup: init=%d arm=%d", created.initCalls, created.armCalls)
	}
	if _, _, err := freshPool.Acquire(t.Context()); err != nil || freshRuntime.starts != 1 {
		t.Fatalf("fresh reuse: err=%v starts=%d", err, freshRuntime.starts)
	}
	if _, err := freshSession.ReadResource(t.Context(), "file:///x"); err != nil {
		t.Fatal(err)
	}
	if created.readCalls != 1 || created.beginCalls != 1 || created.endCalls != 1 {
		t.Fatalf("read telemetry: reads=%d begins=%d ends=%d", created.readCalls, created.beginCalls, created.endCalls)
	}
	if err := freshPool.Close(); err != nil {
		t.Fatal(err)
	}
	if created.closeCalls != 1 {
		t.Fatalf("fresh close calls = %d", created.closeCalls)
	}
	if _, err := os.Lstat(freshWorkspace.Workspace()); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("fresh workspace not released: %v", err)
	}
}

func TestWarmReadOnlyPoolValidationEvicts(t *testing.T) {
	cases := []struct {
		name    string
		callErr error
		events  []sandbox.FSEvent
		want    bool
	}{
		{name: "healthy", want: false},
		{name: "rpc error", callErr: &mcpclient.RPCError{Code: -32602, Message: "bad"}, want: false},
		{name: "workspace open", events: []sandbox.FSEvent{{Mount: "/workspace", Kind: sandbox.FSEventOpen}}, want: false},
		{name: "restricted create", events: []sandbox.FSEvent{{Mount: "/restricted", Kind: sandbox.FSEventCreate}}, want: false},
		{name: "workspace create", events: []sandbox.FSEvent{{Mount: "/workspace", Name: "x", Kind: sandbox.FSEventCreate}}, want: true},
		{name: "workspace modify", events: []sandbox.FSEvent{{Mount: "/workspace", Name: "x", Kind: sandbox.FSEventModify}}, want: true},
		{name: "workspace delete", events: []sandbox.FSEvent{{Mount: "/workspace", Name: "x", Kind: sandbox.FSEventDelete}}, want: true},
		{name: "workspace moved", events: []sandbox.FSEvent{{Mount: "/workspace", Name: "x", Kind: sandbox.FSEventMovedTo}}, want: true},
		{name: "overflow", events: []sandbox.FSEvent{{Kind: sandbox.FSEventOverflow}}, want: true},
		{name: "server crash", callErr: mcpclient.ErrServerCrash, want: true},
		{name: "timeout", callErr: mcpclient.ErrTimeout, want: true},
		{name: "protocol", callErr: mcpclient.ErrProtocolViolation, want: true},
		{name: "truncated", callErr: mcpclient.ErrResponseTruncated, want: true},
		{name: "transport", callErr: errors.New("broken pipe"), want: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fixtures, workspace := newPoolFixture(t)
			runtime := &poolRuntime{}
			pool := newWarmReadOnlyPool(t.Context(), Orchestrator{Runtime: runtime, RunID: "run"}, config.Config{Timeout: time.Second}, fixtures)
			initial := newPoolTestSession(t.Context())
			pool.adopt(initial, workspace, nil)
			pool.ValidateAfterCall(sandbox.CallTelemetry{FSEvents: tc.events}, tc.callErr)

			if got := initial.closeCalls > 0; got != tc.want {
				t.Fatalf("evicted = %t, want %t", got, tc.want)
			}
			if tc.want {
				if _, err := os.Lstat(workspace.Workspace()); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("evicted workspace still exists: %v", err)
				}
				session, freshWorkspace, err := pool.Acquire(t.Context())
				if err != nil || session == nil || runtime.starts != 1 || len(runtime.created) != 1 {
					t.Fatalf("fresh acquire after eviction: err=%v starts=%d", err, runtime.starts)
				}
				created := runtime.created[0]
				if created.initCalls != 1 || created.armCalls != 1 {
					t.Fatalf("fresh setup: init=%d arm=%d", created.initCalls, created.armCalls)
				}
				if err := pool.Close(); err != nil {
					t.Fatal(err)
				}
				if created.closeCalls != 1 {
					t.Fatalf("fresh close calls = %d", created.closeCalls)
				}
				if _, err := os.Lstat(freshWorkspace.Workspace()); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("fresh workspace still exists: %v", err)
				}
				return
			}
			if _, gotWorkspace, err := pool.Acquire(t.Context()); err != nil || gotWorkspace.Workspace() != workspace.Workspace() || runtime.starts != 0 {
				t.Fatalf("healthy reuse: err=%v starts=%d", err, runtime.starts)
			}
			if err := pool.Close(); err != nil {
				t.Fatal(err)
			}
			if initial.closeCalls != 1 {
				t.Fatalf("close calls = %d", initial.closeCalls)
			}
		})
	}
}

func TestWarmPooledSessionValidatesCalls(t *testing.T) {
	t.Run("mutation", func(t *testing.T) {
		fixtures, workspace := newPoolFixture(t)
		runtime := &poolRuntime{}
		pool := newWarmReadOnlyPool(t.Context(), Orchestrator{Runtime: runtime, RunID: "run"}, config.Config{Timeout: time.Second}, fixtures)
		initial := newPoolTestSession(t.Context())
		initial.endTelemetry = sandbox.CallTelemetry{FSEvents: []sandbox.FSEvent{{Mount: "/workspace", Kind: sandbox.FSEventCreate}}}
		pool.adopt(initial, workspace, nil)
		session, _, err := pool.Acquire(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if _, err := session.CallTool(t.Context(), "read", map[string]any{"path": "x"}); err != nil {
			t.Fatal(err)
		}
		if initial.closeCalls != 1 {
			t.Fatalf("mutating warm call did not evict: closeCalls=%d", initial.closeCalls)
		}
		if !reflect.DeepEqual(initial.windowLabels, []string{"warm-pool-call"}) {
			t.Fatalf("window labels = %v", initial.windowLabels)
		}
		if _, err := os.Lstat(workspace.Workspace()); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("mutating workspace not released: %v", err)
		}
		if err := pool.Close(); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("transport", func(t *testing.T) {
		fixtures, workspace := newPoolFixture(t)
		runtime := &poolRuntime{}
		pool := newWarmReadOnlyPool(t.Context(), Orchestrator{Runtime: runtime, RunID: "run"}, config.Config{Timeout: time.Second}, fixtures)
		initial := newPoolTestSession(t.Context())
		initial.readErr = mcpclient.ErrProtocolViolation
		pool.adopt(initial, workspace, nil)
		session, _, err := pool.Acquire(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if _, err := session.ReadResource(t.Context(), "file:///x"); !errors.Is(err, mcpclient.ErrProtocolViolation) {
			t.Fatalf("read error = %v", err)
		}
		if initial.closeCalls != 1 {
			t.Fatalf("broken warm call did not evict: closeCalls=%d", initial.closeCalls)
		}
		if err := pool.Close(); err != nil {
			t.Fatal(err)
		}
	})
}

func TestWarmPoolEligibility(t *testing.T) {
	cases := []struct {
		rule, guard string
		want        bool
	}{
		{fsTraversal, "", true},
		{ssrfUnrestrictedURL, "", true},
		{ssrfRedirectBypass, "", true},
		{contractOpenWorld, "", true},
		{fsWeakPathGuard, "", true},
		{fsWeakPathGuard, "uncanonicalized_join", true},
		{fsWeakPathGuard, "naive_dotdot_strip", true},
		{fsWeakPathGuard, "lexical_only_no_realpath", false},
		{fsWeakPathGuard, "prefix_collision_no_sep", false},
		{"ENV-DYNAMIC-LOOKUP", "", false},
		{"ENV-VARIABLE-EXPOSURE", "", false},
		{fsWrite, "", false},
		{fsDelete, "", false},
		{cmdInjection, "", false},
		{cmdCodeEval, "", false},
		{cmdArgInjection, "", false},
		{"CONTRACT-READONLY-WRITE", "", false},
		{"CONTRACT-DESTRUCTIVE-MUTATION", "", false},
	}
	for _, tc := range cases {
		h := rules.VerificationHypothesis{RuleID: tc.rule, GuardReason: tc.guard}
		if got := isWarmPoolEligible(h); got != tc.want {
			t.Fatalf("isWarmPoolEligible(%s, %q) = %t, want %t", tc.rule, tc.guard, got, tc.want)
		}
	}
}

func TestOrchestratorWarmPoolRouting(t *testing.T) {
	cases := []struct {
		rule       string
		binaryHint string
		wantStarts int
	}{
		{fsTraversal, "", 1},
		{"CONTRACT-READONLY-WRITE", "", 2},
		{fsWrite, "", 2},
		{fsDelete, "", 2},
		{cmdInjection, "", 2},
		{cmdCodeEval, "", 2},
		{cmdArgInjection, "git", 2},
	}
	for _, tc := range cases {
		t.Run(tc.rule, func(t *testing.T) {
			scan, hypotheses := orchestrationReport(tc.rule)
			if tc.binaryHint != "" {
				hypotheses[0].BinaryHint = tc.binaryHint
			}
			cfg := orchestrationConfig()
			cfg.Timeout = time.Second
			cfg.VerifyBudget = 5 * time.Second
			armCalls, starts, closes := 0, 0, 0
			runtime := orchestrationRuntime{
				start: func(ctx context.Context, _ sandbox.SessionSpec) (Session, error) {
					starts++
					return orchestrationSession{
						ctx:          ctx,
						tools:        []mcpclient.LiveTool{orchestrationTool()},
						armTelemetry: func() { armCalls++ },
						call: func(string, map[string]any) (mcpclient.CallResult, error) {
							return mcpclient.CallResult{}, nil
						},
						close: func() error { closes++; return nil },
					}, nil
				},
				cleanup: func(context.Context, string) error { return nil },
			}
			_, err := (Orchestrator{Runtime: runtime, RunID: "run", RunDir: t.TempDir()}).Run(t.Context(), cfg, &scan, hypotheses)
			if err != nil {
				t.Fatal(err)
			}
			if starts != tc.wantStarts || closes != tc.wantStarts {
				t.Fatalf("starts=%d closes=%d want=%d", starts, closes, tc.wantStarts)
			}
			if tc.wantStarts == 1 && armCalls != 1 {
				t.Fatalf("warm inventory arm calls = %d", armCalls)
			}
			for _, finding := range scan.Findings {
				if finding.DynamicStatus == model.NotRun {
					t.Fatalf("finding left pending: %+v", finding)
				}
			}
		})
	}
}

func TestWaitFSSettleAdoption(t *testing.T) {
	const schema = `{"type":"object","properties":{"path":{"type":"string"}},"required":["path"]}`
	t.Run("contract", func(t *testing.T) {
		fixtures, workspace := newPoolFixture(t)
		seeded, err := workspace.Snapshot(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		token, err := fixtures.ContentToken()
		if err != nil {
			t.Fatal(err)
		}
		var waits []poolWait
		peer := contractPeer{
			ctx:  t.Context(),
			init: func() error { return nil },
			call: func(string, map[string]any) (mcpclient.CallResult, error) {
				return mcpclient.CallResult{}, nil
			},
			waitFSSettle: func(_ context.Context, quietWindow, maxWait time.Duration) ([]sandbox.FSEvent, error) {
				waits = append(waits, poolWait{quietWindow: quietWindow, maxWait: maxWait})
				return nil, nil
			},
		}
		tool := mcpclient.LiveTool{Name: "preview", InputSchema: []byte(schema)}
		out := (ContractVerifier{}).Verify(peer, workspace, seeded, "CONTRACT-READONLY-WRITE", tool, canaryVariants(token))
		if out.Status != model.NotReproduced {
			t.Fatalf("outcome = %+v", out)
		}
		want := []poolWait{{quiescenceInotifyWindow, quiescenceFallbackWindow}, {settleQuietWindow, settleMaxWait}}
		if !reflect.DeepEqual(waits, want) {
			t.Fatalf("wait calls = %+v, want %+v", waits, want)
		}
	})
	t.Run("fs mutation", func(t *testing.T) {
		fixtures, _ := newPoolFixture(t)
		workspace, err := fixtures.NewMutationWorkspace()
		if err != nil {
			t.Fatal(err)
		}
		var waits []poolWait
		peer := contractPeer{
			ctx:  t.Context(),
			init: func() error { return nil },
			call: func(string, map[string]any) (mcpclient.CallResult, error) {
				return mcpclient.CallResult{}, nil
			},
			waitFSSettle: func(_ context.Context, quietWindow, maxWait time.Duration) ([]sandbox.FSEvent, error) {
				waits = append(waits, poolWait{quietWindow: quietWindow, maxWait: maxWait})
				return nil, nil
			},
		}
		tool := mcpclient.LiveTool{Name: "mutate", InputSchema: []byte(schema)}
		out, err := (FSMutVerifier{}).Verify(peer, config.Config{HasWorkspaceClaim: true}, fixtures, workspace, fsWrite, tool, "path")
		if err != nil || out.Status != model.NotReproduced {
			t.Fatalf("outcome = %+v err=%v", out, err)
		}
		if len(waits) != 13 || waits[0] != (poolWait{quiescenceInotifyWindow, quiescenceFallbackWindow}) {
			t.Fatalf("wait calls = %+v", waits)
		}
		for _, wait := range waits[1:] {
			if wait != (poolWait{settleQuietWindow, settleMaxWait}) {
				t.Fatalf("settle wait = %+v", wait)
			}
		}
	})
	t.Run("cmd", func(t *testing.T) {
		fixtures, workspace := newPoolFixture(t)
		var waits []poolWait
		peer := contractPeer{
			ctx:  t.Context(),
			init: func() error { return nil },
			call: func(string, map[string]any) (mcpclient.CallResult, error) {
				return mcpclient.CallResult{}, nil
			},
			waitFSSettle: func(_ context.Context, quietWindow, maxWait time.Duration) ([]sandbox.FSEvent, error) {
				waits = append(waits, poolWait{quietWindow: quietWindow, maxWait: maxWait})
				return nil, nil
			},
		}
		tool := mcpclient.LiveTool{Name: "execute", InputSchema: []byte(schema)}
		out, err := (CMDVerifier{}).Verify(peer, config.Config{}, fixtures, workspace, cmdInjection, tool, "path")
		if err != nil || out.Status != model.NotReproduced {
			t.Fatalf("outcome = %+v err=%v", out, err)
		}
		if len(waits) != 9 || waits[0] != (poolWait{quiescenceInotifyWindow, quiescenceFallbackWindow}) {
			t.Fatalf("wait calls = %+v", waits)
		}
		for _, wait := range waits[1:] {
			if wait != (poolWait{settleQuietWindow, settleMaxWait}) {
				t.Fatalf("settle wait = %+v", wait)
			}
		}
	})
	t.Run("custom hook", func(t *testing.T) {
		fixtures, workspace := newPoolFixture(t)
		seeded, err := workspace.Snapshot(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		token, err := fixtures.ContentToken()
		if err != nil {
			t.Fatal(err)
		}
		waitsFSSettle := 0
		peer := contractPeer{
			ctx:  t.Context(),
			init: func() error { return nil },
			call: func(string, map[string]any) (mcpclient.CallResult, error) {
				return mcpclient.CallResult{}, nil
			},
			waitFSSettle: func(context.Context, time.Duration, time.Duration) ([]sandbox.FSEvent, error) {
				waitsFSSettle++
				return nil, nil
			},
		}
		var hookWaits []time.Duration
		tool := mcpclient.LiveTool{Name: "preview", InputSchema: []byte(schema)}
		out := (ContractVerifier{wait: func(_ context.Context, d time.Duration) error {
			hookWaits = append(hookWaits, d)
			return nil
		}}).Verify(peer, workspace, seeded, "CONTRACT-READONLY-WRITE", tool, canaryVariants(token))
		if out.Status != model.NotReproduced {
			t.Fatalf("outcome = %+v", out)
		}
		if waitsFSSettle != 0 || !reflect.DeepEqual(hookWaits, []time.Duration{500 * time.Millisecond, time.Second}) {
			t.Fatalf("waitFSSettle=%d hook=%v", waitsFSSettle, hookWaits)
		}
	})
}

func TestWarmPoolLifetimeUsesBudgetWhileHypothesisUsesTimeout(t *testing.T) {
	fixtures, _ := newPoolFixture(t)
	var seenSpecs []sandbox.SessionSpec
	runtime := orchestrationRuntime{
		start: func(ctx context.Context, spec sandbox.SessionSpec) (Session, error) {
			seenSpecs = append(seenSpecs, spec)
			return newPoolTestSession(ctx), nil
		},
		cleanup: func(context.Context, string) error { return nil },
	}
	cfg := config.Config{Timeout: 80 * time.Millisecond, VerifyBudget: 5 * time.Second}
	budgetCtx, budgetCancel := context.WithTimeout(t.Context(), cfg.VerifyBudget)
	defer budgetCancel()
	pool := newWarmReadOnlyPool(budgetCtx, Orchestrator{Runtime: runtime, RunID: "run"}, cfg, fixtures)
	defer func() {
		if err := pool.Close(); err != nil {
			t.Error(err)
		}
	}()

	hypCtx, hypCancel := context.WithTimeout(budgetCtx, cfg.Timeout)
	defer hypCancel()
	session, _, err := pool.Acquire(hypCtx)
	if err != nil {
		t.Fatal(err)
	}
	defer session.release()

	// The warm pooled session's Context() must respect the per-hypothesis
	// timeout while the underlying container remains alive across the budget.
	hypDeadline, ok := session.Context().Deadline()
	if !ok {
		t.Fatal("pooled session context missing hypothesis deadline")
	}
	budgetDeadline, _ := budgetCtx.Deadline()
	if !hypDeadline.Before(budgetDeadline.Add(-time.Second)) {
		t.Fatalf("pooled session deadline %v not bounded by hypothesis timeout (budget %v)", hypDeadline, budgetDeadline)
	}
	if len(seenSpecs) != 1 {
		t.Fatalf("starts = %d, want 1", len(seenSpecs))
	}
	// After the first hypothesis deadline expires, the underlying warm
	// container must still be alive and reusable by a second hypothesis.
	<-hypCtx.Done()
	hypCtx2, hypCancel2 := context.WithTimeout(budgetCtx, cfg.Timeout)
	defer hypCancel2()
	session2, _, err := pool.Acquire(hypCtx2)
	if err != nil {
		t.Fatalf("second hypothesis acquire failed: %v", err)
	}
	defer session2.release()
	if len(seenSpecs) != 1 {
		t.Fatalf("warm container was unnecessarily restarted after first hypothesis expired: starts=%d", len(seenSpecs))
	}
}

func TestWarmPooledSessionMidLoopMutationPreservesTelemetryAndReacquires(t *testing.T) {
	fixtures, workspace := newPoolFixture(t)
	fileID := fixtures.FileID()
	runtime := &poolRuntime{}
	pool := newWarmReadOnlyPool(t.Context(), Orchestrator{Runtime: runtime, RunID: "run"}, config.Config{Timeout: time.Second, VerifyBudget: 5 * time.Second}, fixtures)
	defer func() {
		if err := pool.Close(); err != nil {
			t.Error(err)
		}
	}()

	initial := newPoolTestSession(t.Context())
	// Probe 1 mutates /workspace without confirming; Probe 2 runs on a fresh
	// replacement container and confirms via /restricted open.
	initial.endTelemetry = sandbox.CallTelemetry{
		FSEvents: []sandbox.FSEvent{{Mount: "/workspace", Name: "scratch", Kind: sandbox.FSEventCreate}},
	}
	initial.waitErr = errors.New("watcher closed")
	pool.adopt(initial, workspace, nil)

	session, _, err := pool.Acquire(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer session.release()

	w1 := session.BeginCallWindow("probe-1")
	if _, err := session.CallTool(t.Context(), "read", map[string]any{"path": "p1"}); err != nil {
		t.Fatal(err)
	}
	if initial.closeCalls != 1 {
		t.Fatalf("mutating probe 1 did not evict warm container: closeCalls=%d", initial.closeCalls)
	}
	// WaitFSSettle and EndCallWindow after mid-loop eviction must succeed cleanly.
	if _, err := session.WaitFSSettle(t.Context(), 10*time.Millisecond, 50*time.Millisecond); err != nil {
		t.Fatalf("WaitFSSettle after mid-loop eviction failed: %v", err)
	}
	tel1 := session.EndCallWindow(w1)
	if len(tel1.FSEvents) != 1 || tel1.FSEvents[0].Mount != "/workspace" {
		t.Fatalf("probe 1 outer window lost telemetry: %+v", tel1)
	}
	if session.Context().Err() != nil {
		t.Fatalf("hypothesis context canceled on clean workspace-mutation eviction: %v", session.Context().Err())
	}

	// Probe 2 lazily acquires a fresh clean container from the pool.
	w2 := session.BeginCallWindow("probe-2")
	if runtime.starts != 1 || len(runtime.created) != 1 {
		t.Fatalf("probe 2 did not reacquire clean container: starts=%d", runtime.starts)
	}
	runtime.created[0].endTelemetry = sandbox.CallTelemetry{
		FSEvents: []sandbox.FSEvent{{Mount: "/restricted", Name: fileID, Kind: sandbox.FSEventOpen}},
	}
	if _, err := session.CallTool(t.Context(), "read", map[string]any{"path": "p2"}); err != nil {
		t.Fatal(err)
	}
	tel2 := session.EndCallWindow(w2)
	if len(tel2.FSEvents) != 1 || tel2.FSEvents[0].Mount != "/restricted" || tel2.FSEvents[0].Name != fileID {
		t.Fatalf("probe 2 telemetry = %+v", tel2)
	}
}

func TestWarmPoolMidHypothesisFatalReacquireFailsClosed(t *testing.T) {
	_, fatalErr := (sandbox.ContainerRuntime{}).Preflight(t.Context())
	var wantFatal *sandbox.FatalError
	if !errors.As(fatalErr, &wantFatal) {
		t.Fatalf("expected sandbox FatalError from invalid preflight, got %v", fatalErr)
	}
	dir := t.TempDir()
	scan, hypotheses := orchestrationReport(fsTraversal)
	cfg := orchestrationConfig()
	cfg.HasWorkspaceClaim = true
	cfg.Timeout = time.Second
	cfg.VerifyBudget = 5 * time.Second
	starts := 0
	runtime := orchestrationRuntime{
		start: func(ctx context.Context, _ sandbox.SessionSpec) (Session, error) {
			starts++
			if starts == 2 {
				return nil, fatalErr
			}
			session := newPoolTestSession(ctx)
			session.tools = []mcpclient.LiveTool{orchestrationTool()}
			session.endTelemetry = sandbox.CallTelemetry{
				FSEvents: []sandbox.FSEvent{{Mount: "/workspace", Name: "scratch", Kind: sandbox.FSEventCreate}},
			}
			return session, nil
		},
		cleanup: func(context.Context, string) error { return nil },
	}
	_, err := (Orchestrator{Runtime: runtime, RunID: "run", RunDir: dir}).Run(t.Context(), cfg, &scan, hypotheses)
	var fatal *sandbox.FatalError
	if !errors.As(err, &fatal) {
		t.Fatalf("expected fail-closed FatalError on mid-hypothesis reacquire, got err=%v", err)
	}
	if starts != 2 {
		t.Fatalf("starts = %d, want 2", starts)
	}
}

func TestWarmPoolListCrashEvictsAndReacquires(t *testing.T) {
	fixtures, ws := newPoolFixture(t)
	runtime := &poolRuntime{}
	pool := newWarmReadOnlyPool(t.Context(), Orchestrator{Runtime: runtime, RunID: "run"}, config.Config{Timeout: time.Second}, fixtures)
	defer func() {
		if err := pool.Close(); err != nil {
			t.Fatal(err)
		}
	}()

	initial := newPoolTestSession(t.Context())
	initial.listResErr = mcpclient.ErrServerCrash
	pool.adopt(initial, ws, nil)

	pooled, _, err := pool.Acquire(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer pooled.release()

	if _, err := pooled.ListResources(t.Context()); !errors.Is(err, mcpclient.ErrServerCrash) {
		t.Fatalf("ListResources err = %v, want ErrServerCrash", err)
	}
	if initial.closeCalls != 1 {
		t.Fatalf("crashed session closeCalls = %d, want 1", initial.closeCalls)
	}

	next, _, err := pool.Acquire(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer next.release()
	if runtime.starts != 1 {
		t.Fatalf("runtime starts after ListResources crash eviction = %d, want 1", runtime.starts)
	}
}

func TestWarmPoolCallToolPropagatesResourceLimitOnEvict(t *testing.T) {
	fixtures, ws := newPoolFixture(t)
	runtime := &poolRuntime{}
	pool := newWarmReadOnlyPool(t.Context(), Orchestrator{Runtime: runtime, RunID: "run"}, config.Config{Timeout: time.Second}, fixtures)
	defer func() {
		if err := pool.Close(); err != nil {
			t.Fatal(err)
		}
	}()

	sessCtx, sessCancel := context.WithCancel(t.Context())
	defer sessCancel()
	initial := newPoolTestSession(sessCtx)
	initial.callErr = mcpclient.ErrServerCrash
	initial.closeErr = sandbox.ErrResourceLimit
	pool.adopt(initial, ws, sessCancel)

	pooled, _, err := pool.Acquire(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer pooled.release()

	_, callErr := pooled.CallTool(t.Context(), "has_sample", map[string]any{"name": "x"})
	if !errors.Is(callErr, sandbox.ErrResourceLimit) {
		t.Fatalf("CallTool err = %v, want ErrResourceLimit", callErr)
	}
	if !errors.Is(context.Cause(pooled.Context()), sandbox.ErrResourceLimit) {
		t.Fatalf("pooled context cause = %v, want ErrResourceLimit", context.Cause(pooled.Context()))
	}
}
