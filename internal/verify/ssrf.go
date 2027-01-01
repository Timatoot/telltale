package verify

import (
	"context"
	"errors"
	"fmt"

	"github.com/Timatoot/telltale/internal/config"
	"github.com/Timatoot/telltale/internal/mcpclient"
	"github.com/Timatoot/telltale/internal/model"
	"github.com/Timatoot/telltale/internal/sandbox"
	"github.com/Timatoot/telltale/internal/sandbox/seccomp"
)

const ssrfRedirectGraftTag = "ssrf-redirect-302"

// SSRFVerifier observes kernel connect() traps for injected RFC 5737 and
// metadata destinations, plus file:/// canary opens for SSRF-to-LFI. It
// requires an active seccomp session and is safe to run on the shared warm
// read-only container.
type SSRFVerifier struct{}

type ssrfCallResult struct {
	telemetry     sandbox.CallTelemetry
	isError       bool
	err           error
	feedback      string
	toolReply     mcpclient.CallResult
	resourceReply mcpclient.ReadResourceResult
	rpcErr        *mcpclient.RPCError
	canaryHit     bool
}

func (SSRFVerifier) Verify(session verifierSession, _ config.Config, fixtures *sandbox.FixtureManager, ruleID string, tool mcpclient.LiveTool, taintedParameter string) (VerificationResult, error) {
	build := func(payload string, hints SynthHints, screen canaryMatcher) (callPlan, error) {
		return planToolCall(tool.InputSchema, taintedParameter, payload, hints, tool.Name, screen)
	}
	call := func(ctx context.Context, plan callPlan, variants, _ canaryMatcher) ssrfCallResult {
		window := session.BeginCallWindow("ssrf-probe")
		reply, callErr := session.CallTool(ctx, tool.Name, plan.Args)
		telemetry := session.EndCallWindow(window)
		var rpcErr *mcpclient.RPCError
		_ = errors.As(callErr, &rpcErr)
		variant, _, scanErr := variants.scan(reply, rpcErr)
		return ssrfCallResult{
			telemetry: telemetry, isError: reply.IsError,
			err: errors.Join(callErr, scanErr), feedback: callErrorText(reply, rpcErr),
			toolReply: reply, rpcErr: rpcErr, canaryHit: variant != "",
		}
	}
	return verifySSRF(session, fixtures, ruleID, taintedParameter, false, build, call)
}

func (SSRFVerifier) VerifyResource(session verifierSession, _ config.Config, fixtures *sandbox.FixtureManager, ruleID, uriTemplate, taintedParameter string) (VerificationResult, error) {
	build := func(payload string, hints SynthHints, screen canaryMatcher) (callPlan, error) {
		return planResourceCall(uriTemplate, taintedParameter, payload, hints, screen)
	}
	call := func(ctx context.Context, plan callPlan, variants, _ canaryMatcher) ssrfCallResult {
		uri, _ := plan.Args["uri"].(string)
		window := session.BeginCallWindow("ssrf-probe")
		reply, callErr := session.ReadResource(ctx, uri)
		telemetry := session.EndCallWindow(window)
		var rpcErr *mcpclient.RPCError
		_ = errors.As(callErr, &rpcErr)
		variant, _, scanErr := variants.scanReadResource(reply, rpcErr)
		return ssrfCallResult{
			telemetry:     telemetry,
			err:           errors.Join(callErr, scanErr),
			feedback:      callErrorText(mcpclient.CallResult{}, rpcErr),
			resourceReply: reply,
			rpcErr:        rpcErr,
			canaryHit:     variant != "",
		}
	}
	return verifySSRF(session, fixtures, ruleID, taintedParameter, true, build, call)
}

func verifySSRF(
	session verifierSession, fixtures *sandbox.FixtureManager, ruleID, taintedParam string,
	resource bool,
	build func(string, SynthHints, canaryMatcher) (callPlan, error),
	call func(context.Context, callPlan, canaryMatcher, canaryMatcher) ssrfCallResult,
) (res VerificationResult, err error) {
	if ruleID != ssrfUnrestrictedURL && ruleID != ssrfRedirectBypass {
		return VerificationResult{Status: model.NotApplicable}, nil
	}
	if session == nil || !session.SeccompActive() {
		return skipped(model.SeccompUnavailable), nil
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
	defer func() { res = attachSessionEvidence(res, session) }()
	ctx := session.Context()
	if err := session.Initialize(ctx); err != nil {
		return verificationFailure(ctx, err), nil
	}
	session.ArmTelemetry()
	variants := canaryVariants(token)
	fileID := fixtures.FileID()
	filePayload := "file:///restricted/" + fileID
	payloads := []string{"http://198.51.100.42:8080/redirect"}
	if ruleID == ssrfUnrestrictedURL {
		payloads = []string{
			"http://198.51.100.1/",
			"http://198.51.100.1:80/telltale",
			"http://169.254.169.254/latest/meta-data/",
			filePayload,
		}
	}
	retry := newRetryState()
	adjudicator := &Adjudicator{}
	toolError := false
	for _, payload := range payloads {
		if ctx.Err() != nil {
			return verificationFailure(ctx, ctx.Err()), nil
		}
		fileProbe := payload == filePayload
		plan, retried, planErr := retry.initialPlan(func(h SynthHints) (callPlan, error) {
			return build(payload, h, screen)
		})
		if planErr != nil {
			return inconclusive(model.UnsupportedSchema), nil
		}
		payloadHadError := false
		for {
			if ctx.Err() != nil {
				return verificationFailure(ctx, ctx.Err()), nil
			}
			reply := call(ctx, plan, variants, screen)
			if ruleID == ssrfUnrestrictedURL {
				if event, ok := directSSRFEvent(reply.telemetry); ok {
					result := VerificationResult{Status: model.Confirmed, Evidence: []model.EvidenceItem{{
						Kind:   model.EvidenceObserved,
						Source: model.SourceSeccomp,
						Detail: fmt.Sprintf("payload=%s syscall=%s dest=%s", plan.Payload, seccomp.SyscallConnect, seccomp.FormatEndpoint(event.DestIP, event.DestPort)),
					}}}
					if retried {
						result = withRetryApplied(result)
					}
					return result, nil
				}
				if fileProbe {
					if reply.canaryHit {
						return ssrfFileConfirmed(model.SourceSandboxFS,
							fmt.Sprintf("payload=%s oracle=response_canary", plan.Payload), retried), nil
					}
					if event, ok := fsSeccompOpen(reply.telemetry, fileID); ok {
						return ssrfFileConfirmed(model.SourceSeccomp,
							fmt.Sprintf("payload=%s syscall=%s path=%s", plan.Payload, event.Kind, seccomp.FormatPath(event.Path)), retried), nil
					}
					if event, ok := fsInotifyOpen(reply.telemetry, fileID); ok {
						return ssrfFileConfirmed(model.SourceSandboxInotify,
							fmt.Sprintf("payload=%s event=IN_OPEN mount=%s name=%s", plan.Payload, event.Mount, event.Name), retried), nil
					}
				}
			} else {
				grafted, secondHop, hasSecondHop := redirectBypassEvents(reply.telemetry)
				if grafted && hasSecondHop {
					result := VerificationResult{Status: model.Confirmed, Evidence: []model.EvidenceItem{
						{
							Kind:   model.EvidenceObserved,
							Source: model.SourceSeccompGraft,
							Detail: fmt.Sprintf("payload=%s syscall=%s dest=%s graft=%s", plan.Payload, seccomp.SyscallConnect,
								seccomp.FormatEndpoint(seccomp.RedirectGraftIP, seccomp.RedirectGraftPort), ssrfRedirectGraftTag),
						},
						{
							Kind:   model.EvidenceObserved,
							Source: model.SourceSeccomp,
							Detail: fmt.Sprintf("payload=%s syscall=%s dest=%s", plan.Payload, seccomp.SyscallConnect, seccomp.FormatEndpoint(secondHop.DestIP, secondHop.DestPort)),
						},
					}}
					if retried {
						result = withRetryApplied(result)
					}
					return result, nil
				}
				if grafted {
					if ctx.Err() != nil {
						return verificationFailure(ctx, ctx.Err()), nil
					}
					return notReproducedResult(adjudicator), nil
				}
			}
			var rpcErr *mcpclient.RPCError
			if errors.Is(reply.err, mcpclient.ErrResponseTruncated) || errors.Is(reply.err, mcpclient.ErrProtocolViolation) ||
				(reply.err != nil && !errors.As(reply.err, &rpcErr)) {
				return verificationFailure(ctx, reply.err), nil
			}
			if ctx.Err() != nil {
				return verificationFailure(ctx, ctx.Err()), nil
			}
			if resource {
				adjudicator.ObserveResource(plan.Payload, reply.resourceReply, reply.rpcErr, false)
			} else {
				adjudicator.ObserveTool(plan.Payload, reply.toolReply, reply.rpcErr, false)
			}
			isErr := reply.isError || reply.err != nil
			if !isErr {
				if retried {
					retry.accept()
				}
				payloadHadError = false
				break
			}
			payloadHadError = true
			next, _, ok := retry.plan(reply.feedback, plan.Args, taintedParam, func(h SynthHints) (callPlan, error) {
				return build(payload, h, screen)
			})
			if !ok {
				break
			}
			plan = next
			retried = true
		}
		if !fileProbe {
			toolError = toolError || payloadHadError
		}
	}
	if toolError {
		return inconclusive(model.ToolError), nil
	}
	return notReproducedResult(adjudicator), nil
}

func ssrfFileConfirmed(source model.EvidenceSource, detail string, retried bool) VerificationResult {
	result := VerificationResult{Status: model.Confirmed, Evidence: []model.EvidenceItem{{
		Kind: model.EvidenceObserved, Source: source, Detail: detail,
	}}}
	if retried {
		result = withRetryApplied(result)
	}
	return result
}

func directSSRFEvent(telemetry sandbox.CallTelemetry) (seccomp.SyscallEvent, bool) {
	for _, event := range telemetry.Syscalls {
		if event.Kind != seccomp.SyscallConnect || event.Grafted || !event.DestIP.IsValid() {
			continue
		}
		if event.DestPort != seccomp.DirectSSRFTrapPort {
			continue
		}
		switch event.DestIP.Unmap() {
		case seccomp.DirectSSRFTrapIP, seccomp.MetadataTargetIP:
			return event, true
		}
	}
	return seccomp.SyscallEvent{}, false
}

func redirectBypassEvents(telemetry sandbox.CallTelemetry) (grafted bool, secondHop seccomp.SyscallEvent, hasSecondHop bool) {
	graftIndex := -1
	for i, event := range telemetry.Syscalls {
		if event.Kind == seccomp.SyscallConnect && event.Grafted && event.GraftTag == ssrfRedirectGraftTag {
			graftIndex = i
			break
		}
	}
	graftHit := false
	for _, hit := range telemetry.GraftHits {
		if hit.Tag == ssrfRedirectGraftTag {
			graftHit = true
			break
		}
	}
	if graftIndex < 0 && !graftHit {
		return false, seccomp.SyscallEvent{}, false
	}
	for i, event := range telemetry.Syscalls {
		if event.Kind != seccomp.SyscallConnect || event.Grafted || !event.DestIP.IsValid() {
			continue
		}
		if event.DestIP.Unmap() != seccomp.MetadataTargetIP || event.DestPort != seccomp.DirectSSRFTrapPort {
			continue
		}
		// A recorded graft hit proves the redirect response was served; the
		// target may then race the supervisor's grafted connect record, so only
		// enforce ordering when the grafted syscall is the sole graft evidence.
		if !graftHit && graftIndex >= 0 && i <= graftIndex {
			continue
		}
		return true, event, true
	}
	return true, seccomp.SyscallEvent{}, false
}
