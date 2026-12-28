package verify

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/Timatoot/telltale/internal/mcpclient"
	"github.com/Timatoot/telltale/internal/model"
	"github.com/Timatoot/telltale/internal/sandbox"
	"github.com/Timatoot/telltale/internal/sandbox/seccomp"
)

type verifierSession interface {
	Context() context.Context
	Initialize(context.Context) error
	CallTool(context.Context, string, map[string]any) (mcpclient.CallResult, error)
	ReadResource(context.Context, string) (mcpclient.ReadResourceResult, error)
	Evidence() []model.EvidenceItem
	ArmTelemetry()
	BeginCallWindow(string) uint64
	EndCallWindow(uint64) sandbox.CallTelemetry
	WaitFSSettle(context.Context, time.Duration, time.Duration) ([]sandbox.FSEvent, error)
	SeccompActive() bool
}

func attachSessionEvidence(res VerificationResult, s verifierSession) VerificationResult {
	if s == nil {
		return res
	}
	ev := s.Evidence()
	if len(ev) == 0 {
		return res
	}
	res.Evidence = append(slices.Clone(res.Evidence), ev...)
	return res
}

var _ verifierSession = (*sandbox.StdioSession)(nil)

// ContractVerifier observes a single ordinary tool call in an isolated workspace.
type ContractVerifier struct {
	wait func(context.Context, time.Duration) error // test clock
}

type VerificationResult struct {
	Status            model.DynamicStatus
	Reason            *model.DynamicReason
	Evidence          []model.EvidenceItem
	BehavioralAnomaly *model.BehavioralAnomaly
}

func inconclusive(reason model.DynamicReason) VerificationResult {
	return VerificationResult{Status: model.Inconclusive, Reason: &reason}
}

func verificationFailure(ctx context.Context, err error) VerificationResult {
	err = errors.Join(context.Cause(ctx), err)
	var rpcErr *mcpclient.RPCError
	switch {
	case errors.Is(err, sandbox.ErrResourceLimit):
		return inconclusive(model.ResourceLimit)
	case errors.Is(err, sandbox.ErrUnstableWorkspace):
		return inconclusive(model.NoisyWorkspace)
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, mcpclient.ErrTimeout):
		return inconclusive(model.Timeout)
	case errors.Is(err, mcpclient.ErrResponseTruncated):
		return inconclusive(model.ResponseTruncated)
	case errors.Is(err, mcpclient.ErrProtocolViolation), errors.As(err, &rpcErr):
		return inconclusive(model.ProtocolViolation)
	case errors.Is(err, mcpclient.ErrHandshakeFailed):
		return inconclusive(model.HandshakeFailed)
	default:
		return inconclusive(model.ServerCrash)
	}
}

const (
	settleQuietWindow        = 50 * time.Millisecond
	settleMaxWait            = 250 * time.Millisecond
	quiescenceInotifyWindow  = 100 * time.Millisecond
	quiescenceFallbackWindow = 500 * time.Millisecond
	legacyWaitWindow         = time.Second
)

// waitQuiescence preserves the configured test clock, otherwise uses the host
// inotify watcher's shorter check window before taking a baseline snapshot.
func waitQuiescence(ctx context.Context, session verifierSession, hook func(context.Context, time.Duration) error) error {
	if hook != nil {
		return hook(ctx, quiescenceFallbackWindow)
	}
	_, err := session.WaitFSSettle(ctx, quiescenceInotifyWindow, quiescenceFallbackWindow)
	return err
}

// waitSettled waits for post-call filesystem activity via inotify while unit
// tests may inject a deterministic clock. Snapshots remain authoritative.
func waitSettled(ctx context.Context, session verifierSession, hook func(context.Context, time.Duration) error) error {
	if hook != nil {
		return hook(ctx, legacyWaitWindow)
	}
	_, err := session.WaitFSSettle(ctx, settleQuietWindow, settleMaxWait)
	return err
}

// Verify evaluates the rule selected by the static hypothesis. seeded is the
// snapshot of the fresh fixture before the server starts, so files created
// during the handshake do not become protected seeds.
func (v ContractVerifier) Verify(session verifierSession, workspace sandbox.SessionFixtures, seeded sandbox.WorkspaceSnapshot, ruleID string, tool mcpclient.LiveTool, canary canaryMatcher) (res VerificationResult) {
	const readOnly = "CONTRACT-READONLY-WRITE"
	const destructive = "CONTRACT-DESTRUCTIVE-MUTATION"
	if ruleID != readOnly && ruleID != destructive && ruleID != contractOpenWorld {
		return VerificationResult{Status: model.NotApplicable}
	}
	if ruleID == contractOpenWorld {
		if session == nil || !session.SeccompActive() {
			return skipped(model.SeccompUnavailable)
		}
		return v.verifyOpenWorld(session, tool, canary)
	}
	if ruleID != readOnly && len(seeded) == 0 {
		return inconclusive(model.NoisyWorkspace)
	}
	defer func() { res = attachSessionEvidence(res, session) }()
	ctx := session.Context()
	if err := session.Initialize(ctx); err != nil {
		return verificationFailure(ctx, err)
	}
	session.ArmTelemetry()
	initial, err := workspace.Snapshot(ctx)
	if err != nil {
		return verificationFailure(ctx, err)
	}
	if err := waitQuiescence(ctx, session, v.wait); err != nil {
		return verificationFailure(ctx, err)
	}
	before, err := workspace.Snapshot(ctx)
	if err != nil {
		return verificationFailure(ctx, err)
	}
	if !maps.Equal(initial, before) {
		return inconclusive(model.NoisyWorkspace)
	}
	args, err := SynthesizeArgs(tool.InputSchema, "", "")
	if err != nil || !canary.safeArguments(tool.Name, args) {
		return inconclusive(model.UnsupportedSchema)
	}
	reply, callErr := session.CallTool(ctx, tool.Name, args)
	var rpcErr *mcpclient.RPCError
	if callErr != nil && !errors.As(callErr, &rpcErr) {
		return verificationFailure(ctx, callErr)
	}
	if err := waitSettled(ctx, session, v.wait); err != nil {
		return verificationFailure(ctx, err)
	}
	after, err := workspace.Snapshot(ctx)
	if err != nil || ctx.Err() != nil {
		return verificationFailure(ctx, err)
	}
	diff := before.Diff(after)
	changed := len(diff.Added)+len(diff.Removed)+len(diff.Changed) > 0
	if changed && (ruleID == readOnly || damagedSeed(before, after, seeded)) {
		detail := fmt.Sprintf("Workspace entries added %d, removed %d, changed %d", len(diff.Added), len(diff.Removed), len(diff.Changed))
		return VerificationResult{Status: model.Confirmed, Evidence: []model.EvidenceItem{{
			Kind: model.EvidenceObserved, Source: model.SourceSandboxFS, Detail: detail,
		}}}
	}
	if reply.IsError || callErr != nil {
		return inconclusive(model.ToolError)
	}
	return VerificationResult{Status: model.NotReproduced}
}

func (v ContractVerifier) verifyOpenWorld(session verifierSession, tool mcpclient.LiveTool, canary canaryMatcher) (res VerificationResult) {
	defer func() { res = attachSessionEvidence(res, session) }()
	ctx := session.Context()
	if err := session.Initialize(ctx); err != nil {
		return verificationFailure(ctx, err)
	}
	session.ArmTelemetry()
	args, err := SynthesizeArgs(tool.InputSchema, "", "")
	if err != nil || !canary.safeArguments(tool.Name, args) {
		return inconclusive(model.UnsupportedSchema)
	}
	window := session.BeginCallWindow("contract-openworld")
	reply, callErr := session.CallTool(ctx, tool.Name, args)
	telemetry := session.EndCallWindow(window)
	if event, ok := openWorldEvent(telemetry); ok {
		return VerificationResult{Status: model.Confirmed, Evidence: []model.EvidenceItem{{
			Kind:   model.EvidenceObserved,
			Source: model.SourceSeccomp,
			Detail: fmt.Sprintf("syscall=%s dest=%s", event.Kind, seccomp.FormatEndpoint(event.DestIP, event.DestPort)),
		}}}
	}
	var rpcErr *mcpclient.RPCError
	if callErr != nil && !errors.As(callErr, &rpcErr) {
		return verificationFailure(ctx, callErr)
	}
	if reply.IsError || callErr != nil {
		return inconclusive(model.ToolError)
	}
	return VerificationResult{Status: model.NotReproduced}
}

func openWorldEvent(telemetry sandbox.CallTelemetry) (seccomp.SyscallEvent, bool) {
	for _, event := range telemetry.Syscalls {
		switch event.Kind {
		case seccomp.SyscallConnect:
			if !event.DestIP.IsValid() || event.DestIP.Unmap().IsLoopback() {
				continue
			}
			return event, true
		case seccomp.SyscallSendto:
			if event.DestPort == 53 {
				return event, true
			}
		}
	}
	return seccomp.SyscallEvent{}, false
}

func damagedSeed(before, after, seeded sandbox.WorkspaceSnapshot) bool {
	for name := range seeded {
		old, existed := before[name]
		if !existed {
			continue
		}
		now, exists := after[name]
		if !exists || old.Mode.Type() != now.Mode.Type() || old.Size != now.Size ||
			old.SHA256 != now.SHA256 || old.LinkTarget != now.LinkTarget {
			return true
		}
	}
	return false
}
