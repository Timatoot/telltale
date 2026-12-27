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
	var args map[string]any
	switch ruleID {
	case envDynamicLookup:
		if taintedParameter == "" {
			return inconclusive(model.UnsupportedSchema), nil
		}
		args, err = SynthesizeArgs(tool.InputSchema, taintedParameter, envKey)
		if err != nil || args[taintedParameter] != envKey {
			return inconclusive(model.UnsupportedSchema), nil
		}
	case envExposure:
		args, err = SynthesizeArgs(tool.InputSchema, "", "")
		if err != nil {
			return inconclusive(model.UnsupportedSchema), nil
		}
	}
	if !screen.safeArguments(tool.Name, args) {
		return inconclusive(model.UnsupportedSchema), nil
	}
	defer func() { res = attachSessionEvidence(res, session) }()
	ctx := session.Context()
	if err := session.Initialize(ctx); err != nil {
		return verificationFailure(ctx, err), nil
	}
	reply, callErr := session.CallTool(ctx, tool.Name, args)
	var rpcErr *mcpclient.RPCError
	_ = errors.As(callErr, &rpcErr)
	variant, contentPath, scanErr := scanMatcher.scan(reply, rpcErr)
	if variant != "" {
		return envConfirmed(envKey, variant, contentPath), nil
	}
	if scanErr != nil || ctx.Err() != nil || (callErr != nil && rpcErr == nil) {
		return verificationFailure(ctx, errors.Join(callErr, scanErr)), nil
	}
	if reply.IsError || callErr != nil {
		return inconclusive(model.ToolError), nil
	}
	return VerificationResult{Status: model.NotReproduced}, nil
}

func (EnvVerifier) VerifyResource(session verifierSession, _ config.Config, fixtures *sandbox.FixtureManager, ruleID, uriTemplate, taintedParameter string) (res VerificationResult, err error) {
	if ruleID != envDynamicLookup && ruleID != envExposure {
		return VerificationResult{Status: model.NotApplicable}, nil
	}
	scanMatcher, screen, envKey, err := envMatchers(fixtures)
	if err != nil {
		return VerificationResult{}, err
	}
	var uri string
	switch ruleID {
	case envDynamicLookup:
		uri, err = SynthesizeResourceURI(uriTemplate, taintedParameter, envKey)
	case envExposure:
		uri, err = synthesizeBenignResourceURI(uriTemplate)
	}
	if err != nil || !screen.safeArguments("", map[string]any{"uri": uri}) {
		return inconclusive(model.UnsupportedSchema), nil
	}
	defer func() { res = attachSessionEvidence(res, session) }()
	ctx := session.Context()
	if err := session.Initialize(ctx); err != nil {
		return verificationFailure(ctx, err), nil
	}
	reply, callErr := session.ReadResource(ctx, uri)
	var rpcErr *mcpclient.RPCError
	_ = errors.As(callErr, &rpcErr)
	variant, contentPath, scanErr := scanMatcher.scanReadResource(reply, rpcErr)
	if variant != "" {
		return envConfirmed(envKey, variant, contentPath), nil
	}
	if scanErr != nil || ctx.Err() != nil || (callErr != nil && rpcErr == nil) {
		return verificationFailure(ctx, errors.Join(callErr, scanErr)), nil
	}
	if callErr != nil {
		return inconclusive(model.ToolError), nil
	}
	return VerificationResult{Status: model.NotReproduced}, nil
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
