package probe

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/Timatoot/telltale/internal/config"
	"github.com/Timatoot/telltale/internal/h2stdio"
	"github.com/Timatoot/telltale/internal/mcpclient"
	"github.com/Timatoot/telltale/internal/model"
	"github.com/Timatoot/telltale/internal/rawprobe"
	"github.com/Timatoot/telltale/internal/sandbox"
)

const (
	h2StdioCleanupTimeout       = 15 * time.Second
	h2StdioSniffFallbackTimeout = 200 * time.Millisecond
	hostStdioGrace              = time.Second
	hostStdioTermGrace          = 500 * time.Millisecond
)

type h2StdioSession interface {
	Stdout() io.ReadCloser
	Stdin() io.WriteCloser
	Close() error
}

func defaultH2StdioSessionFactory(ctx context.Context, cfg Config) (h2StdioSession, error) {
	if cfg.UnsafeHostStdio {
		argv := cfg.StdioCmdArgv
		if len(argv) == 0 && strings.TrimSpace(cfg.StdioCmd) != "" {
			parsed, _, err := config.TokenizeRunCmd(cfg.StdioCmd)
			if err != nil {
				return nil, fmt.Errorf("invalid --stdio-cmd: %w", err)
			}
			argv = parsed
		}
		return startHostH2StdioSession(ctx, argv)
	}
	return startPodmanH2StdioSession(ctx, cfg)
}

// RunH2Stdio runs the P2 H2-01/H2-02 checks and delegates the P0 SEP-2243,
// SEP-2549, and pkg/schemalint checks over a local HTTP/2-over-stdio session.
func RunH2Stdio(ctx context.Context, cfg Config) (result *Result, err error) {
	if ctx == nil {
		ctx = context.Background()
	}
	endpoint := cfg.Endpoint
	if endpoint == "" {
		endpoint = config.H2StdioEndpoint
	}
	targetURL := cfg.TargetURL
	if targetURL == "" {
		targetURL = config.H2StdioTargetURL
	}
	era := model.ProtocolEra(cfg.Era)
	switch era {
	case "", "auto":
		era = model.Era2027Draft
	case model.Era20251125, model.Era20260728, model.Era2027Draft:
	default:
		return nil, fmt.Errorf("probe: %w: %q", rawprobe.ErrInvalidEra, cfg.Era)
	}
	budget := cfg.ProbeBudget
	if budget < 0 {
		return nil, errors.New("probe: budget must not be negative")
	}
	if budget == 0 {
		budget = defaultProbeBudget
	}
	budgetCtx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	if ctxErr := ctx.Err(); ctxErr != nil {
		return nil, fmt.Errorf("probe interrupted: %w", ctxErr)
	}

	factory := cfg.h2SessionFactory
	if factory == nil {
		factory = defaultH2StdioSessionFactory
	}
	session, err := factory(budgetCtx, cfg)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, errors.Join(fmt.Errorf("probe interrupted: %w", ctxErr), err)
		}
		return nil, err
	}
	transport := h2stdio.NewTransport(session.Stdout(), session.Stdin())
	defer func() {
		cleanupErr := closeH2StdioResources(transport, session)
		if cleanupErr != nil {
			err = errors.Join(err, cleanupErr)
		}
	}()

	client, err := rawprobe.NewClient(rawprobe.Config{
		TargetURL:        targetURL,
		RequestTimeout:   cfg.RequestTimeout,
		MaxResponseBytes: cfg.MaxResponseBytes,
		UserAgent:        cfg.UserAgent,
		PrimaryTransport: transport,
	})
	if err != nil {
		return nil, fmt.Errorf("create probe client: %w", err)
	}
	if cfg.TokenA != "" {
		client.SetBearerToken(cfg.TokenA)
	}

	checkCtx := &CheckContext{
		Context:           budgetCtx,
		Client:            client,
		Negotiation:       rawprobe.EraNegotiation{Era: era},
		Era:               era,
		Endpoint:          endpoint,
		TargetURL:         targetURL,
		ActiveConformance: cfg.ActiveConformance,
		TokenA:            cfg.TokenA,
		TokenB:            cfg.TokenB,
		WrongAudToken:     cfg.WrongAudToken,
		TaskTool:          cfg.TaskTool,
		TaskSampleCount:   cfg.TaskSampleCount,
		ElicitationTool:   cfg.ElicitationTool,
		oauthCache:        newOAuthMemo(),
	}

	delegated := []Check{
		{Name: "http-header-smuggling", CheckID: "HTTP-04", Run: CheckHeaderSmuggling},
		{Name: "http-cache-leakage", CheckID: "HTTP-06", Run: CheckCache},
		{Name: "schema-hygiene", CheckID: "SCH-01", Run: CheckSchemaLint},
	}
	delegatedResults := make([]CheckResult, 0, len(delegated))
	budgetExhausted := false
	for _, check := range delegated {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, fmt.Errorf("probe interrupted: %w", ctxErr)
		}
		item := CheckResult{Name: check.Name, CheckID: check.CheckID}
		if budgetExhausted || budgetCtx.Err() != nil {
			if ctxErr := ctx.Err(); ctxErr != nil {
				return nil, fmt.Errorf("probe interrupted: %w", ctxErr)
			}
			budgetExhausted = true
			item.Status = StatusInconclusive
			item.Detail = "probe budget exhausted"
			delegatedResults = append(delegatedResults, item)
			continue
		}
		outcome := runCheck(budgetCtx, checkCtx, check)
		if outcome.timedOut {
			if ctxErr := ctx.Err(); ctxErr != nil {
				return nil, fmt.Errorf("probe interrupted: %w", ctxErr)
			}
			budgetExhausted = true
			item.Status = StatusInconclusive
			item.Detail = "probe budget exhausted"
			delegatedResults = append(delegatedResults, item)
			continue
		}
		delegatedResults = append(delegatedResults, normalizeCheckResult(outcome.result, check))
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		return nil, fmt.Errorf("probe interrupted: %w", ctxErr)
	}

	sniff := transport.Conn().SniffResult()
	if !sniff.Complete && budgetCtx.Err() == nil {
		sniffCtx, sniffCancel := context.WithTimeout(budgetCtx, h2StdioSniffFallbackTimeout)
		sniff = transport.Conn().Sniff(sniffCtx)
		sniffCancel()
	}
	results := make([]CheckResult, 0, len(delegatedResults)+2)
	results = append(results,
		h2StdioPollutionResult(checkCtx, sniff),
		h2StdioSettingsResult(checkCtx, sniff),
	)
	results = append(results, delegatedResults...)

	builder := &ProbeReportBuilder{
		Endpoint:    endpoint,
		ProtocolEra: era,
		Results:     results,
	}
	report := builder.Build(cfg.Policy)
	return &Result{
		Report:      report,
		Negotiation: rawprobe.EraNegotiation{Era: era},
		Checks:      results,
	}, nil
}

func h2StdioPollutionResult(cc *CheckContext, sniff h2stdio.SniffResult) CheckResult {
	result := CheckResult{Name: "h2-stdio-stdout-pollution", CheckID: "H2-01"}
	switch {
	case sniff.Pollution:
		detail := "Server stdout emitted non-HTTP/2 bytes before the initial HTTP/2 SETTINGS frame."
		if sniff.Excerpt != "" {
			detail += fmt.Sprintf(" Leading bytes: %q.", sniff.Excerpt)
		}
		result.Status = StatusCompleted
		result.Findings = []model.Finding{
			h2StdioFinding(cc, findingH2StdioStdoutPollution, "stdout", "stdout_preface", detail),
		}
	case sniff.Complete && !sniff.Incomplete && sniff.SettingsObserved && !sniff.ClientPreface:
		result.Status = StatusCompleted
		result.Detail = "server stdout began with a valid HTTP/2 preface"
	default:
		result.Status = StatusInconclusive
		result.Detail = "server stdout preface was not observed"
	}
	return result
}

func h2StdioSettingsResult(cc *CheckContext, sniff h2stdio.SniffResult) CheckResult {
	result := CheckResult{Name: "h2-stdio-settings-bounds", CheckID: "H2-02"}
	if !sniff.SettingsObserved {
		result.Status = StatusInconclusive
		if sniff.Pollution {
			result.Detail = "no valid initial HTTP/2 SETTINGS frame observed because stdout was polluted"
		} else {
			result.Detail = "no valid initial HTTP/2 SETTINGS frame observed"
		}
		return result
	}
	violations := h2stdio.SettingsViolations(sniff.Settings)
	findings := make([]model.Finding, 0, len(violations))
	for _, violation := range violations {
		anchor := fmt.Sprintf("setting:0x%X", violation.SettingID)
		findings = append(findings, h2StdioFinding(
			cc,
			findingH2StdioSettingsDOSUnbound,
			"settings",
			anchor,
			violation.Detail(),
		))
	}
	if len(findings) > 0 {
		sortProbeFindings(findings)
	}
	result.Status = StatusCompleted
	result.Findings = findings
	if len(findings) == 0 {
		result.Detail = "initial HTTP/2 SETTINGS values are within bounded limits"
	}
	return result
}

func h2StdioFinding(cc *CheckContext, id, surface, anchor, detail string) model.Finding {
	finding := cc.probeFinding(id, surface, anchor, detail)
	if len(finding.Evidence) > 0 {
		finding.Evidence[0].Source = model.SourceH2Stdio
	}
	return finding
}

func closeH2StdioResources(transport *h2stdio.Transport, session h2StdioSession) error {
	var errs []error
	if transport != nil {
		if err := transport.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	if session != nil {
		if err := session.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func isH2TargetCloseError(err error) bool {
	if err == nil {
		return false
	}
	var fatal *sandbox.FatalError
	if errors.As(err, &fatal) {
		return false
	}
	return errors.Is(err, mcpclient.ErrServerCrash) ||
		errors.Is(err, mcpclient.ErrTimeout) ||
		errors.Is(err, sandbox.ErrResourceLimit) ||
		errors.Is(err, sandbox.ErrUnstableWorkspace)
}

func startPodmanH2StdioSession(ctx context.Context, cfg Config) (h2StdioSession, error) {
	if strings.TrimSpace(cfg.Image) == "" {
		return nil, errors.New("probe: --h2-stdio requires --image")
	}
	runtime := sandbox.ContainerRuntime{Image: cfg.Image}
	info, err := runtime.Preflight(ctx)
	if err != nil {
		return nil, err
	}
	runID, err := newH2RunID()
	if err != nil {
		return nil, fmt.Errorf("probe: generate run id: %w", err)
	}
	runDir, err := os.MkdirTemp("", "telltale-h2stdio-")
	if err != nil {
		return nil, fmt.Errorf("probe: create run directory: %w", err)
	}
	fixtures, err := sandbox.NewFixtureManager(runDir)
	if err != nil {
		removeErr := os.RemoveAll(runDir)
		return nil, errors.Join(fmt.Errorf("probe: initialize fixtures: %w", err), removeErr)
	}
	workspace, err := fixtures.NewWorkspace()
	if err != nil {
		cleanupCtx, cancel := context.WithTimeout(context.Background(), h2StdioCleanupTimeout)
		defer cancel()
		cleanupErr := cleanupPodmanRun(cleanupCtx, runtime, "", fixtures, runDir)
		return nil, errors.Join(fmt.Errorf("probe: create session workspace: %w", err), cleanupErr)
	}
	runArgv := cfg.RunCmdArgv
	if len(runArgv) == 0 && strings.TrimSpace(cfg.RunCmd) != "" {
		parsed, _, err := config.TokenizeRunCmd(cfg.RunCmd)
		if err != nil {
			cleanupCtx, cancel := context.WithTimeout(context.Background(), h2StdioCleanupTimeout)
			defer cancel()
			cleanupErr := cleanupPodmanRun(cleanupCtx, runtime, "", fixtures, runDir)
			return nil, errors.Join(fmt.Errorf("invalid --run-cmd: %w", err), cleanupErr)
		}
		runArgv = parsed
	}
	if err := config.ValidateTargetEnv(cfg.TargetEnv); err != nil {
		cleanupCtx, cancel := context.WithTimeout(context.Background(), h2StdioCleanupTimeout)
		defer cancel()
		cleanupErr := cleanupPodmanRun(cleanupCtx, runtime, "", fixtures, runDir)
		return nil, errors.Join(err, cleanupErr)
	}
	timeout := cfg.ProbeBudget
	if timeout <= 0 {
		timeout = defaultProbeBudget
	}
	spec := workspace.SessionSpec(info, runID, timeout, runArgv, cfg.TargetEnv...)
	session, err := runtime.CreateSession(ctx, spec)
	if err != nil {
		cleanupCtx, cancel := context.WithTimeout(context.Background(), h2StdioCleanupTimeout)
		defer cancel()
		cleanupErr := cleanupPodmanRun(cleanupCtx, runtime, runID, fixtures, runDir)
		return nil, errors.Join(err, cleanupErr)
	}
	raw, err := session.StartRaw(ctx)
	if err != nil {
		cleanupCtx, cancel := context.WithTimeout(context.Background(), h2StdioCleanupTimeout)
		defer cancel()
		cleanupErr := cleanupPodmanRun(cleanupCtx, runtime, runID, fixtures, runDir)
		return nil, errors.Join(err, cleanupErr)
	}
	stderrDone := make(chan struct{})
	go func() {
		defer close(stderrDone)
		if stderr := raw.Stderr(); stderr != nil {
			_, _ = io.Copy(io.Discard, stderr)
		}
	}()
	return &podmanH2StdioSession{
		raw:        raw,
		runtime:    runtime,
		runID:      runID,
		fixtures:   fixtures,
		runDir:     runDir,
		stderrDone: stderrDone,
	}, nil
}

type podmanH2StdioSession struct {
	raw        *sandbox.RawStdioSession
	runtime    sandbox.ContainerRuntime
	runID      string
	fixtures   *sandbox.FixtureManager
	runDir     string
	stderrDone chan struct{}
	closeOnce  sync.Once
	closeErr   error
}

func (s *podmanH2StdioSession) Stdout() io.ReadCloser { return s.raw.Stdout() }
func (s *podmanH2StdioSession) Stdin() io.WriteCloser { return s.raw.Stdin() }

func (s *podmanH2StdioSession) Close() error {
	s.closeOnce.Do(func() {
		var errs []error
		if s.raw != nil {
			if err := s.raw.Close(); err != nil && !isH2TargetCloseError(err) {
				errs = append(errs, err)
			}
		}
		if s.stderrDone != nil {
			<-s.stderrDone
		}
		cleanupCtx, cancel := context.WithTimeout(context.Background(), h2StdioCleanupTimeout)
		defer cancel()
		cleanupErr := cleanupPodmanRun(cleanupCtx, s.runtime, s.runID, s.fixtures, s.runDir)
		if cleanupErr != nil {
			errs = append(errs, cleanupErr)
		}
		s.closeErr = errors.Join(errs...)
	})
	return s.closeErr
}

func cleanupPodmanRun(ctx context.Context, runtime sandbox.ContainerRuntime, runID string, fixtures *sandbox.FixtureManager, runDir string) error {
	var errs []error
	cleanupErr := forceCleanupRun(ctx, runtime, runID)
	if cleanupErr != nil {
		errs = append(errs, cleanupErr)
	} else {
		if fixtures != nil {
			if err := fixtures.Cleanup(); err != nil {
				errs = append(errs, err)
			}
		}
		if runDir != "" {
			if err := os.RemoveAll(runDir); err != nil {
				errs = append(errs, err)
			}
		}
	}
	return errors.Join(errs...)
}

func forceCleanupRun(ctx context.Context, runtime sandbox.ContainerRuntime, runID string) error {
	if runID == "" {
		return nil
	}
	var err error
	for attempt := range 3 {
		if attempt > 0 {
			time.Sleep(time.Duration(attempt) * 250 * time.Millisecond)
		}
		err = runtime.ForceCleanup(ctx, runID)
		if err == nil || ctx.Err() != nil {
			return err
		}
	}
	return err
}

func newH2RunID() (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(raw[:]), nil
}

type hostH2StdioSession struct {
	cmd       *exec.Cmd
	stdin     io.WriteCloser
	stdout    io.ReadCloser
	exited    chan struct{}
	closeOnce sync.Once
	closeErr  error
}

func startHostH2StdioSession(ctx context.Context, argv []string) (*hostH2StdioSession, error) {
	if len(argv) == 0 || strings.TrimSpace(argv[0]) == "" {
		return nil, errors.New("probe: --unsafe-host-stdio requires --stdio-cmd")
	}
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...) //nolint:gosec // Explicit --unsafe-host-stdio opt-in runs shell-free tokenized argv.
	cmd.Env = hostStdioEnv()
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, Pdeathsig: syscall.SIGKILL}
	cmd.Cancel = func() error { return signalProcessGroup(cmd, syscall.SIGTERM) }
	cmd.WaitDelay = time.Second

	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, fmt.Errorf("probe: create stdio stdin: %w", err)
	}
	stdoutR, stdoutW, err := os.Pipe()
	if err != nil {
		_ = stdin.Close()
		return nil, fmt.Errorf("probe: create stdio stdout: %w", err)
	}
	cmd.Stdout = stdoutW
	cmd.Stderr = io.Discard
	if err := cmd.Start(); err != nil {
		_ = stdin.Close()
		_ = stdoutW.Close()
		_ = stdoutR.Close()
		return nil, fmt.Errorf("probe: start --stdio-cmd: %w", err)
	}
	_ = stdoutW.Close()
	session := &hostH2StdioSession{
		cmd:    cmd,
		stdin:  stdin,
		stdout: stdoutR,
		exited: make(chan struct{}),
	}
	go func() {
		_ = cmd.Wait()
		close(session.exited)
	}()
	return session, nil
}

func hostStdioEnv() []string {
	env := []string{"LANG=C.UTF-8"}
	for _, key := range []string{"PATH", "HOME", "TMPDIR", "XDG_RUNTIME_DIR"} {
		if value, ok := os.LookupEnv(key); ok {
			env = append(env, key+"="+value)
		}
	}
	return env
}

func signalProcessGroup(cmd *exec.Cmd, signal syscall.Signal) error {
	if cmd == nil || cmd.Process == nil {
		return nil
	}
	err := syscall.Kill(-cmd.Process.Pid, signal)
	if errors.Is(err, syscall.ESRCH) {
		return os.ErrProcessDone
	}
	return err
}

func (s *hostH2StdioSession) Stdout() io.ReadCloser { return s.stdout }
func (s *hostH2StdioSession) Stdin() io.WriteCloser { return s.stdin }

func (s *hostH2StdioSession) Close() error {
	s.closeOnce.Do(func() {
		_ = s.stdin.Close()
		timer := time.NewTimer(hostStdioGrace)
		exited := false
		select {
		case <-s.exited:
			exited = true
		case <-timer.C:
		}
		timer.Stop()
		if !exited {
			_ = signalProcessGroup(s.cmd, syscall.SIGTERM)
			timer = time.NewTimer(hostStdioTermGrace)
			select {
			case <-s.exited:
				exited = true
			case <-timer.C:
			}
			timer.Stop()
		}
		if !exited {
			_ = signalProcessGroup(s.cmd, syscall.SIGKILL)
			timer = time.NewTimer(hostStdioTermGrace)
			select {
			case <-s.exited:
			case <-timer.C:
				s.closeErr = errors.New("probe: host stdio process did not exit after SIGKILL")
			}
			timer.Stop()
		}
		_ = s.stdout.Close()
	})
	return s.closeErr
}
