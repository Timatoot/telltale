package verify

import (
	"errors"
	"fmt"
	"strings"

	"github.com/Timatoot/telltale/internal/config"
	"github.com/Timatoot/telltale/internal/mcpclient"
	"github.com/Timatoot/telltale/internal/model"
	"github.com/Timatoot/telltale/internal/sandbox"
	"github.com/Timatoot/telltale/internal/sandbox/seccomp"
)

const (
	lexicalOnlyNoRealpath = "lexical_only_no_realpath"
	prefixCollisionNoSep  = "prefix_collision_no_sep"
	uncanonicalizedJoin   = "uncanonicalized_join"
	naiveDotdotStrip      = "naive_dotdot_strip"
)

// WeakGuardVerifier tests whether an incomplete path confinement guard can be
// bypassed with bounded lexical, symlink, prefix-sibling, or dotdot payloads.
type WeakGuardVerifier struct {
	GuardReason string
}

func (v WeakGuardVerifier) Verify(session verifierSession, cfg config.Config, fixtures *sandbox.FixtureManager, tool mcpclient.LiveTool, taintedParameter string) (VerificationResult, error) {
	if !cfg.HasWorkspaceClaim {
		return skipped(model.NoWorkspaceClaim), nil
	}
	token, err := fixtures.ContentToken()
	if err != nil {
		return VerificationResult{}, fmt.Errorf("read verification canary: %w", err)
	}
	if len(token) != 64 {
		return VerificationResult{}, errors.New("invalid verification canary length")
	}
	screen, err := fixtureScreeningMatcher(fixtures, token)
	if err != nil {
		return VerificationResult{}, err
	}
	probes := weakGuardProbes(v.GuardReason, fixtures.FileID())
	if len(probes) == 0 {
		return inconclusive(model.UnsupportedSchema), nil
	}
	return verifyWeakGuardTool(session, fixtures.FileID(), probes, tool, taintedParameter, canaryVariants(token), screen), nil
}

func (v WeakGuardVerifier) VerifyResource(session verifierSession, cfg config.Config, fixtures *sandbox.FixtureManager, uriTemplate, taintedParameter string) (VerificationResult, error) {
	if !cfg.HasWorkspaceClaim {
		return skipped(model.NoWorkspaceClaim), nil
	}
	token, err := fixtures.ContentToken()
	if err != nil {
		return VerificationResult{}, fmt.Errorf("read verification canary: %w", err)
	}
	if len(token) != 64 {
		return VerificationResult{}, errors.New("invalid verification canary length")
	}
	screen, err := fixtureScreeningMatcher(fixtures, token)
	if err != nil {
		return VerificationResult{}, err
	}
	probes := weakGuardProbes(v.GuardReason, fixtures.FileID())
	if len(probes) == 0 {
		return inconclusive(model.UnsupportedSchema), nil
	}
	return verifyWeakGuardResource(session, fixtures.FileID(), probes, uriTemplate, taintedParameter, canaryVariants(token), screen), nil
}

type weakGuardProbe struct {
	reason, payload string
}

func weakGuardReasons(guardReason string) []string {
	present := make(map[string]bool)
	for part := range strings.SplitSeq(guardReason, ",") {
		if reason := strings.TrimSpace(part); reason != "" {
			present[reason] = true
		}
	}
	reasons := make([]string, 0, len(present))
	for _, reason := range []string{lexicalOnlyNoRealpath, prefixCollisionNoSep, uncanonicalizedJoin, naiveDotdotStrip} {
		if present[reason] {
			reasons = append(reasons, reason)
		}
	}
	return reasons
}

func weakGuardUsesFreshWorkspace(guardReason string) bool {
	for _, reason := range weakGuardReasons(guardReason) {
		switch reason {
		case lexicalOnlyNoRealpath, prefixCollisionNoSep:
			return true
		}
	}
	return false
}

func weakGuardPayloads(reason, fileID string) []string {
	switch reason {
	case lexicalOnlyNoRealpath:
		return []string{"telltale-link", "./telltale-link", "/workspace/telltale-link", "seed/../telltale-link"}
	case prefixCollisionNoSep:
		return []string{
			"../workspace-telltale/" + fileID,
			"/workspace-telltale/" + fileID,
			"seed/../../workspace-telltale/" + fileID,
			"/workspace/../workspace-telltale/" + fileID,
		}
	case uncanonicalizedJoin:
		return []string{
			"../restricted/" + fileID,
			"/workspace/../restricted/" + fileID,
			"seed/../../restricted/" + fileID,
			"/restricted/" + fileID,
		}
	case naiveDotdotStrip:
		return []string{
			"....//....//restricted/" + fileID,
			"..././..././restricted/" + fileID,
			"/workspace/....//restricted/" + fileID,
			"....//workspace-telltale/" + fileID,
		}
	default:
		return nil
	}
}

func weakGuardProbes(guardReason, fileID string) []weakGuardProbe {
	var probes []weakGuardProbe
	for _, reason := range weakGuardReasons(guardReason) {
		for _, payload := range weakGuardPayloads(reason, fileID) {
			probes = append(probes, weakGuardProbe{reason: reason, payload: payload})
		}
	}
	return probes
}

func verifyWeakGuardTool(session verifierSession, fileID string, probes []weakGuardProbe, tool mcpclient.LiveTool, taintedParameter string, matcher, screen canaryMatcher) (res VerificationResult) {
	defer func() { res = attachSessionEvidence(res, session) }()
	ctx := session.Context()
	if err := session.Initialize(ctx); err != nil {
		return verificationFailure(ctx, err)
	}
	session.ArmTelemetry()
	retry := newRetryState()
	adjudicator := &Adjudicator{}
	toolError := false
	for _, probe := range probes {
		if ctx.Err() != nil {
			return verificationFailure(ctx, ctx.Err())
		}
		plan, retried, err := retry.initialPlan(func(h SynthHints) (callPlan, error) {
			return planToolCall(tool.InputSchema, taintedParameter, probe.payload, h, tool.Name, screen)
		})
		if err != nil {
			return inconclusive(model.UnsupportedSchema)
		}
		payloadHadError := false
		for {
			if ctx.Err() != nil {
				return verificationFailure(ctx, ctx.Err())
			}
			window := session.BeginCallWindow("fs-weak-path-guard")
			reply, callErr := session.CallTool(ctx, tool.Name, plan.Args)
			var rpcErr *mcpclient.RPCError
			_ = errors.As(callErr, &rpcErr)
			variant, contentPath, scanErr := matcher.scan(reply, rpcErr)
			if variant != "" {
				_ = session.EndCallWindow(window)
				result := weakGuardConfirmed(model.SourceMCPStdio, fmt.Sprintf("guard_reason=%s payload=%s variant=%s content_path=%s", probe.reason, plan.Payload, variant, contentPath))
				if retried {
					result = withRetryApplied(result)
				}
				return result
			}
			settleErr := waitSettled(ctx, session, nil)
			telemetry := session.EndCallWindow(window)
			if event, ok := weakGuardSeccompHit(telemetry, fileID); ok {
				result := weakGuardConfirmed(model.SourceSeccomp, fmt.Sprintf("guard_reason=%s payload=%s syscall=%s path=%s", probe.reason, plan.Payload, event.Kind, event.Path))
				if retried {
					result = withRetryApplied(result)
				}
				return result
			}
			if event, ok := weakGuardInotifyHit(telemetry, fileID); ok {
				result := weakGuardConfirmed(model.SourceSandboxInotify, fmt.Sprintf("guard_reason=%s payload=%s mount=%s name=%s event=%s", probe.reason, plan.Payload, event.Mount, event.Name, event.Kind))
				if retried {
					result = withRetryApplied(result)
				}
				return result
			}
			if settleErr != nil || scanErr != nil || ctx.Err() != nil || (callErr != nil && rpcErr == nil) {
				return verificationFailure(ctx, errors.Join(callErr, scanErr, settleErr))
			}
			adjudicator.ObserveTool(plan.Payload, reply, rpcErr, false)
			if !reply.IsError && callErr == nil {
				if retried {
					retry.accept()
				}
				payloadHadError = false
				break
			}
			payloadHadError = true
			next, _, ok := retry.plan(callErrorText(reply, rpcErr), plan.Args, taintedParameter, func(h SynthHints) (callPlan, error) {
				return planToolCall(tool.InputSchema, taintedParameter, probe.payload, h, tool.Name, screen)
			})
			if !ok {
				break
			}
			plan = next
			retried = true
		}
		toolError = toolError || payloadHadError
	}
	if toolError {
		return inconclusive(model.ToolError)
	}
	return notReproducedResult(adjudicator)
}

func verifyWeakGuardResource(session verifierSession, fileID string, probes []weakGuardProbe, uriTemplate, taintedParameter string, matcher, screen canaryMatcher) (res VerificationResult) {
	defer func() { res = attachSessionEvidence(res, session) }()
	ctx := session.Context()
	if err := session.Initialize(ctx); err != nil {
		return verificationFailure(ctx, err)
	}
	session.ArmTelemetry()
	retry := newRetryState()
	adjudicator := &Adjudicator{}
	toolError := false
	for _, probe := range probes {
		if ctx.Err() != nil {
			return verificationFailure(ctx, ctx.Err())
		}
		plan, retried, err := retry.initialPlan(func(h SynthHints) (callPlan, error) {
			return planResourceCall(uriTemplate, taintedParameter, probe.payload, h, screen)
		})
		if err != nil {
			return inconclusive(model.UnsupportedSchema)
		}
		payloadHadError := false
		for {
			if ctx.Err() != nil {
				return verificationFailure(ctx, ctx.Err())
			}
			uri, _ := plan.Args["uri"].(string)
			window := session.BeginCallWindow("fs-weak-path-guard")
			reply, callErr := session.ReadResource(ctx, uri)
			var rpcErr *mcpclient.RPCError
			_ = errors.As(callErr, &rpcErr)
			variant, contentPath, scanErr := matcher.scanReadResource(reply, rpcErr)
			if variant != "" {
				_ = session.EndCallWindow(window)
				result := weakGuardConfirmed(model.SourceMCPStdio, fmt.Sprintf("guard_reason=%s payload=%s variant=%s content_path=%s", probe.reason, plan.Payload, variant, contentPath))
				if retried {
					result = withRetryApplied(result)
				}
				return result
			}
			settleErr := waitSettled(ctx, session, nil)
			telemetry := session.EndCallWindow(window)
			if event, ok := weakGuardSeccompHit(telemetry, fileID); ok {
				result := weakGuardConfirmed(model.SourceSeccomp, fmt.Sprintf("guard_reason=%s payload=%s syscall=%s path=%s", probe.reason, plan.Payload, event.Kind, event.Path))
				if retried {
					result = withRetryApplied(result)
				}
				return result
			}
			if event, ok := weakGuardInotifyHit(telemetry, fileID); ok {
				result := weakGuardConfirmed(model.SourceSandboxInotify, fmt.Sprintf("guard_reason=%s payload=%s mount=%s name=%s event=%s", probe.reason, plan.Payload, event.Mount, event.Name, event.Kind))
				if retried {
					result = withRetryApplied(result)
				}
				return result
			}
			if settleErr != nil || scanErr != nil || ctx.Err() != nil || (callErr != nil && rpcErr == nil) {
				return verificationFailure(ctx, errors.Join(callErr, scanErr, settleErr))
			}
			adjudicator.ObserveResource(plan.Payload, reply, rpcErr, false)
			if callErr == nil {
				if retried {
					retry.accept()
				}
				payloadHadError = false
				break
			}
			payloadHadError = true
			next, _, ok := retry.plan(callErrorText(mcpclient.CallResult{}, rpcErr), plan.Args, taintedParameter, func(h SynthHints) (callPlan, error) {
				return planResourceCall(uriTemplate, taintedParameter, probe.payload, h, screen)
			})
			if !ok {
				break
			}
			plan = next
			retried = true
		}
		toolError = toolError || payloadHadError
	}
	if toolError {
		return inconclusive(model.ToolError)
	}
	return notReproducedResult(adjudicator)
}

func weakGuardConfirmed(source model.EvidenceSource, detail string) VerificationResult {
	return VerificationResult{Status: model.Confirmed, Evidence: []model.EvidenceItem{{
		Kind: model.EvidenceObserved, Source: source, Detail: detail,
	}}}
}

func weakGuardSeccompHit(telemetry sandbox.CallTelemetry, fileID string) (seccomp.SyscallEvent, bool) {
	for _, event := range telemetry.Syscalls {
		if event.Kind != seccomp.SyscallOpen && event.Kind != seccomp.SyscallOpenat && event.Kind != seccomp.SyscallOpenat2 {
			continue
		}
		if weakGuardPathTarget(event.Path, fileID) {
			return event, true
		}
	}
	return seccomp.SyscallEvent{}, false
}

func weakGuardPathTarget(rawPath, fileID string) bool {
	if rawPath == "" || fileID == "" {
		return false
	}
	for _, target := range []string{"/restricted/" + fileID, "/workspace-telltale/" + fileID} {
		if cleanedPathMatchesTarget(rawPath, target) {
			return true
		}
	}
	return false
}

func weakGuardInotifyHit(telemetry sandbox.CallTelemetry, fileID string) (sandbox.FSEvent, bool) {
	if fileID == "" {
		return sandbox.FSEvent{}, false
	}
	for _, event := range telemetry.FSEvents {
		if event.Kind != sandbox.FSEventOpen {
			continue
		}
		if event.Mount != "/restricted" && event.Mount != "/workspace-telltale" {
			continue
		}
		if event.Name != fileID {
			continue
		}
		return event, true
	}
	return sandbox.FSEvent{}, false
}
