package verify

import (
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/Timatoot/telltale/internal/config"
	"github.com/Timatoot/telltale/internal/mcpclient"
	"github.com/Timatoot/telltale/internal/model"
	"github.com/Timatoot/telltale/internal/sandbox"
)

const (
	envDynamicLookup = "ENV-DYNAMIC-LOOKUP"
	envExposure      = "ENV-VARIABLE-EXPOSURE"
)

// EnvVerifier tests environment-variable lookup and exposure findings against
// the per-run environment canary inside a dedicated fresh session.
type EnvVerifier struct{}

func (EnvVerifier) Verify(session verifierSession, _ config.Config, fixtures *sandbox.FixtureManager, ruleID string, tool mcpclient.LiveTool, taintedParameter string) (res VerificationResult, err error) {
	if ruleID != envDynamicLookup && ruleID != envExposure {
		return VerificationResult{Status: model.NotApplicable}, nil
	}
	scanMatcher, screen, envKey, err := envMatchers(fixtures)
	if err != nil {
		return VerificationResult{}, err
	}
	tainted, payload := taintedParameter, envKey
	if ruleID == envDynamicLookup && taintedParameter == "" {
		return inconclusive(model.UnsupportedSchema), nil
	}
	if ruleID == envExposure {
		tainted, payload = "", ""
	}
	build := func(hints SynthHints) (callPlan, error) {
		return planToolCall(tool.InputSchema, tainted, payload, hints, tool.Name, screen)
	}
	plan, err := build(SynthHints{})
	if err != nil {
		return inconclusive(model.UnsupportedSchema), nil
	}
	defer func() { res = attachSessionEvidence(res, session) }()
	ctx := session.Context()
	if err := session.Initialize(ctx); err != nil {
		return verificationFailure(ctx, err), nil
	}
	retry := newRetryState()
	adjudicator := &Adjudicator{}
	retry.remember(plan.Args)
	retried := false
	for {
		reply, callErr := session.CallTool(ctx, tool.Name, plan.Args)
		var rpcErr *mcpclient.RPCError
		_ = errors.As(callErr, &rpcErr)
		variant, contentPath, scanErr := scanMatcher.scan(reply, rpcErr)
		if variant != "" {
			confirmed := envConfirmed(envKey, variant, contentPath)
			if retried {
				confirmed = withRetryApplied(confirmed)
			}
			return confirmed, nil
		}
		if scanErr != nil || ctx.Err() != nil || (callErr != nil && rpcErr == nil) {
			return verificationFailure(ctx, errors.Join(callErr, scanErr)), nil
		}
		adjudicator.ObserveTool(plan.Payload, reply, rpcErr, false)
		if !reply.IsError && callErr == nil {
			return notReproducedResult(adjudicator), nil
		}
		next, _, ok := retry.plan(callErrorText(reply, rpcErr), plan.Args, tainted, func(h SynthHints) (callPlan, error) {
			return build(h)
		})
		if !ok {
			return inconclusive(model.ToolError), nil
		}
		plan = next
		retried = true
	}
}

func (EnvVerifier) VerifyResource(session verifierSession, _ config.Config, fixtures *sandbox.FixtureManager, ruleID, uriTemplate, taintedParameter string) (res VerificationResult, err error) {
	if ruleID != envDynamicLookup && ruleID != envExposure {
		return VerificationResult{Status: model.NotApplicable}, nil
	}
	scanMatcher, screen, envKey, err := envMatchers(fixtures)
	if err != nil {
		return VerificationResult{}, err
	}
	tainted := taintedParameter
	if ruleID == envExposure {
		tainted = ""
	}
	build := func(hints SynthHints) (callPlan, error) {
		if ruleID == envDynamicLookup {
			return planResourceCall(uriTemplate, taintedParameter, envKey, hints, screen)
		}
		uri, uriErr := synthesizeBenignResourceURI(uriTemplate)
		if uriErr != nil {
			return callPlan{}, uriErr
		}
		args := map[string]any{"uri": uri}
		if !screen.safeArguments("", args) {
			return callPlan{}, ErrUnsupportedSchema
		}
		return callPlan{Args: args, Payload: uri}, nil
	}
	plan, err := build(SynthHints{})
	if err != nil {
		return inconclusive(model.UnsupportedSchema), nil
	}
	defer func() { res = attachSessionEvidence(res, session) }()
	ctx := session.Context()
	if err := session.Initialize(ctx); err != nil {
		return verificationFailure(ctx, err), nil
	}
	retry := newRetryState()
	adjudicator := &Adjudicator{}
	retry.remember(plan.Args)
	retried := false
	for {
		uri, _ := plan.Args["uri"].(string)
		reply, callErr := session.ReadResource(ctx, uri)
		var rpcErr *mcpclient.RPCError
		_ = errors.As(callErr, &rpcErr)
		variant, contentPath, scanErr := scanMatcher.scanReadResource(reply, rpcErr)
		if variant != "" {
			confirmed := envConfirmed(envKey, variant, contentPath)
			if retried {
				confirmed = withRetryApplied(confirmed)
			}
			return confirmed, nil
		}
		if scanErr != nil || ctx.Err() != nil || (callErr != nil && rpcErr == nil) {
			return verificationFailure(ctx, errors.Join(callErr, scanErr)), nil
		}
		adjudicator.ObserveResource(plan.Payload, reply, rpcErr, false)
		if callErr == nil {
			return notReproducedResult(adjudicator), nil
		}
		next, _, ok := retry.plan(callErrorText(mcpclient.CallResult{}, rpcErr), plan.Args, tainted, func(h SynthHints) (callPlan, error) {
			return build(h)
		})
		if !ok {
			return inconclusive(model.ToolError), nil
		}
		plan = next
		retried = true
	}
}

func envMatchers(fixtures *sandbox.FixtureManager) (scan, screen canaryMatcher, envKey string, err error) {
	envKey, envValue, err := fixtures.EnvCanary()
	if err != nil {
		return nil, nil, "", fmt.Errorf("read environment canary: %w", err)
	}
	if envKey == "" || len(envValue) != 64 {
		return nil, nil, "", errors.New("invalid environment canary")
	}
	fsToken, err := fixtures.ContentToken()
	if err != nil {
		return nil, nil, "", fmt.Errorf("read verification canary: %w", err)
	}
	if len(fsToken) != 64 {
		return nil, nil, "", errors.New("invalid verification canary length")
	}
	return canaryVariants(envValue), canaryMatchers(fsToken, envValue), envKey, nil
}

func envConfirmed(envKey, variant, contentPath string) VerificationResult {
	return VerificationResult{Status: model.Confirmed, Evidence: []model.EvidenceItem{{
		Kind:   model.EvidenceObserved,
		Source: model.SourceMCPStdio,
		Detail: fmt.Sprintf("env_key=%s variant=%s content_path=%s", envKey, variant, contentPath),
	}}}
}

// synthesizeBenignResourceURI validates and expands an untargeted resource URI
// template, substituting "telltale" for every variable.
func synthesizeBenignResourceURI(template string) (string, error) {
	if len(template) == 0 || len(template) > maxURITemplateBytes || !utf8.ValidString(template) {
		return "", ErrUnsupportedSchema
	}
	var out strings.Builder
	expressions := 0
	for rest := template; rest != ""; {
		i := strings.IndexAny(rest, "{}")
		if i == -1 {
			i = len(rest)
		}
		literal := rest[:i]
		if !validURILiteral(literal) || !appendURIValue(&out, literal, true) {
			return "", ErrUnsupportedSchema
		}
		rest = rest[i:]
		if rest == "" {
			break
		}
		if rest[0] != '{' {
			return "", ErrUnsupportedSchema
		}
		expr, tail, closed := strings.Cut(rest[1:], "}")
		expressions++
		if !closed || expressions > maxURIExpressions {
			return "", ErrUnsupportedSchema
		}
		name, reserved := strings.CutPrefix(expr, "+")
		if !resourceVariable.MatchString(name) {
			return "", ErrUnsupportedSchema
		}
		if !appendURIValue(&out, "telltale", reserved) {
			return "", ErrUnsupportedSchema
		}
		rest = tail
	}
	return out.String(), nil
}
