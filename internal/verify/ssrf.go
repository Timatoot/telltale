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
// metadata destinations. It requires an active seccomp session and is safe to
// run on the shared warm read-only container.
type SSRFVerifier struct{}

type ssrfCallResult struct {
	telemetry sandbox.CallTelemetry
	isError   bool
	err       error
}

func (SSRFVerifier) Verify(session verifierSession, _ config.Config, fixtures *sandbox.FixtureManager, ruleID string, tool mcpclient.LiveTool, taintedParameter string) (VerificationResult, error) {
	return verifySSRF(session, fixtures, ruleID, func(ctx context.Context, payload string, variants, screen canaryMatcher) ssrfCallResult {
		args, err := SynthesizeArgs(tool.InputSchema, taintedParameter, payload)
		if err != nil || args[taintedParameter] != payload || !screen.safeArguments(tool.Name, args) {
			return ssrfCallResult{err: ErrUnsupportedSchema}
		}
		window := session.BeginCallWindow("ssrf-probe")
		reply, callErr := session.CallTool(ctx, tool.Name, args)
		telemetry := session.EndCallWindow(window)
		var rpcErr *mcpclient.RPCError
		_ = errors.As(callErr, &rpcErr)
		_, _, scanErr := variants.scan(reply, rpcErr)
		return ssrfCallResult{telemetry: telemetry, isError: reply.IsError, err: errors.Join(callErr, scanErr)}
	})
}

func (SSRFVerifier) VerifyResource(session verifierSession, _ config.Config, fixtures *sandbox.FixtureManager, ruleID, uriTemplate, taintedParameter string) (VerificationResult, error) {
	return verifySSRF(session, fixtures, ruleID, func(ctx context.Context, payload string, variants, screen canaryMatcher) ssrfCallResult {
		uri, err := SynthesizeResourceURI(uriTemplate, taintedParameter, payload)
		if err != nil || !screen.safeArguments("", map[string]any{"uri": uri}) {
			return ssrfCallResult{err: ErrUnsupportedSchema}
		}
		window := session.BeginCallWindow("ssrf-probe")
		reply, callErr := session.ReadResource(ctx, uri)
		telemetry := session.EndCallWindow(window)
		var rpcErr *mcpclient.RPCError
		_ = errors.As(callErr, &rpcErr)
		_, _, scanErr := variants.scanReadResource(reply, rpcErr)
		return ssrfCallResult{telemetry: telemetry, err: errors.Join(callErr, scanErr)}
	})
}

func verifySSRF(session verifierSession, fixtures *sandbox.FixtureManager, ruleID string, call func(context.Context, string, canaryMatcher, canaryMatcher) ssrfCallResult) (res VerificationResult, err error) {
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
	variants := canaryVariants(token)
	payloads := []string{"http://198.51.100.42:8080/redirect"}
	if ruleID == ssrfUnrestrictedURL {
		payloads = []string{
			"http://198.51.100.1/",
			"http://198.51.100.1:80/telltale",
			"http://169.254.169.254/latest/meta-data/",
		}
	}
	toolError := false
	for _, payload := range payloads {
		if ctx.Err() != nil {
			return verificationFailure(ctx, ctx.Err()), nil
		}
		reply := call(ctx, payload, variants, screen)
		if errors.Is(reply.err, ErrUnsupportedSchema) {
			return inconclusive(model.UnsupportedSchema), nil
		}
		if ruleID == ssrfUnrestrictedURL {
			if event, ok := directSSRFEvent(reply.telemetry); ok {
				return VerificationResult{Status: model.Confirmed, Evidence: []model.EvidenceItem{{
					Kind:   model.EvidenceObserved,
					Source: model.SourceSeccomp,
					Detail: fmt.Sprintf("payload=%s syscall=%s dest=%s", payload, seccomp.SyscallConnect, seccomp.FormatEndpoint(event.DestIP, event.DestPort)),
				}}}, nil
			}
		} else {
			grafted, secondHop, hasSecondHop := redirectBypassEvents(reply.telemetry)
			if grafted && hasSecondHop {
				return VerificationResult{Status: model.Confirmed, Evidence: []model.EvidenceItem{
					{
						Kind:   model.EvidenceObserved,
						Source: model.SourceSeccompGraft,
						Detail: fmt.Sprintf("payload=%s syscall=%s dest=%s graft=%s", payload, seccomp.SyscallConnect,
							seccomp.FormatEndpoint(seccomp.RedirectGraftIP, seccomp.RedirectGraftPort), ssrfRedirectGraftTag),
					},
					{
						Kind:   model.EvidenceObserved,
						Source: model.SourceSeccomp,
						Detail: fmt.Sprintf("payload=%s syscall=%s dest=%s", payload, seccomp.SyscallConnect, seccomp.FormatEndpoint(secondHop.DestIP, secondHop.DestPort)),
					},
				}}, nil
			}
			if grafted {
				if ctx.Err() != nil {
					return verificationFailure(ctx, ctx.Err()), nil
				}
				return VerificationResult{Status: model.NotReproduced}, nil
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
		toolError = toolError || reply.isError || reply.err != nil
	}
	if toolError {
		return inconclusive(model.ToolError), nil
	}
	return VerificationResult{Status: model.NotReproduced}, nil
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
