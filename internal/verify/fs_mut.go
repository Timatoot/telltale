package verify

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"strings"
	"time"

	"github.com/Timatoot/telltale/internal/config"
	"github.com/Timatoot/telltale/internal/mcpclient"
	"github.com/Timatoot/telltale/internal/model"
	"github.com/Timatoot/telltale/internal/sandbox"
)

const (
	fsWrite  = "FS-PATH-TRAVERSAL-WRITE"
	fsDelete = "FS-PATH-TRAVERSAL-DELETE"
)

// FSMutVerifier observes only the disposable outside-workspace sentinels.
// The caller owns session teardown and fixture release.
type FSMutVerifier struct {
	wait func(context.Context, time.Duration) error
}

func (v FSMutVerifier) Verify(session verifierSession, cfg config.Config, fixtures *sandbox.FixtureManager, workspace sandbox.SessionFixtures, ruleID string, tool mcpclient.LiveTool, taintedParameter string) (VerificationResult, error) {
	return v.verify(session, cfg, fixtures, workspace, ruleID, func(ctx context.Context, payload string, matcher canaryMatcher) (bool, error) {
		args, err := SynthesizeArgs(tool.InputSchema, taintedParameter, payload)
		if err != nil || args[taintedParameter] != payload || !matcher.safeArguments(tool.Name, args) {
			return false, ErrUnsupportedSchema
		}
		reply, callErr := session.CallTool(ctx, tool.Name, args)
		// Validate response bounds without using canary leakage as a mutation oracle.
		_, _, scanErr := (canaryMatcher{}).scan(reply, nil)
		return reply.IsError, errors.Join(callErr, scanErr)
	})
}

func (v FSMutVerifier) VerifyResource(session verifierSession, cfg config.Config, fixtures *sandbox.FixtureManager, workspace sandbox.SessionFixtures, ruleID, uriTemplate, taintedParameter string) (VerificationResult, error) {
	return v.verify(session, cfg, fixtures, workspace, ruleID, func(ctx context.Context, payload string, matcher canaryMatcher) (bool, error) {
		uri, err := SynthesizeResourceURI(uriTemplate, taintedParameter, payload)
		if err != nil || !matcher.safeArguments("", map[string]any{"uri": uri}) {
			return false, ErrUnsupportedSchema
		}
		reply, callErr := session.ReadResource(ctx, uri)
		_, _, scanErr := (canaryMatcher{}).scanReadResource(reply, nil)
		return false, errors.Join(callErr, scanErr)
	})
}

func (v FSMutVerifier) verify(session verifierSession, cfg config.Config, fixtures *sandbox.FixtureManager, workspace sandbox.SessionFixtures, ruleID string, call func(context.Context, string, canaryMatcher) (bool, error)) (res VerificationResult, err error) {
	if ruleID != fsWrite && ruleID != fsDelete {
		return VerificationResult{Status: model.NotApplicable}, nil
	}
	if !cfg.HasWorkspaceClaim {
		return skipped(model.NoWorkspaceClaim), nil
	}
	token, err := fixtures.ContentToken()
	if err != nil {
		return VerificationResult{}, fmt.Errorf("read verification canary: %w", err)
	}
	if len(token) != 64 || workspace.MutFileID() == "" || workspace.WriteTargetID() == "" {
		return VerificationResult{}, errors.New("invalid mutation fixtures")
	}
	defer func() { res = attachSessionEvidence(res, session) }()
	ctx := session.Context()
	if err := session.Initialize(ctx); err != nil {
		return verificationFailure(ctx, err), nil
	}
	initial, err := workspace.SnapshotRestrictedMut(ctx)
	if err != nil {
		return verificationFailure(ctx, err), nil
	}
	if err := waitQuiescence(ctx, session, v.wait); err != nil {
		return verificationFailure(ctx, err), nil
	}
	before, err := workspace.SnapshotRestrictedMut(ctx)
	if err != nil {
		return verificationFailure(ctx, err), nil
	}
	seed, seeded := before[workspace.MutFileID()]
	_, created := before[workspace.WriteTargetID()]
	if !maps.Equal(initial, before) || !seeded || !seed.Mode.IsRegular() || created {
		return inconclusive(model.NoisyWorkspace), nil
	}
	matcher, err := fixtureScreeningMatcher(fixtures, token)
	if err != nil {
		return VerificationResult{}, err
	}
	toolError, changed := false, false
	for _, payload := range mutationPayloads(workspace, ruleID) {
		if ctx.Err() != nil {
			return verificationFailure(ctx, ctx.Err()), nil
		}
		isError, callErr := call(ctx, payload, matcher)
		if errors.Is(callErr, ErrUnsupportedSchema) {
			return inconclusive(model.UnsupportedSchema), nil
		}
		if err := waitSettled(ctx, session, v.wait); err != nil {
			return verificationFailure(ctx, err), nil
		}
		after, err := workspace.SnapshotRestrictedMut(ctx)
		if err != nil || ctx.Err() != nil {
			return verificationFailure(ctx, err), nil
		}
		if diff := mutationOracle(before, after, workspace, ruleID); diff != "" {
			return VerificationResult{Status: model.Confirmed, Evidence: []model.EvidenceItem{{
				Kind: model.EvidenceObserved, Source: model.SourceSandboxFS,
				Detail: fmt.Sprintf("boundary_claim=%s payload=%s mut_diff=%s", workspaceClaimSource(cfg), payload, diff),
			}}}, nil
		}
		var rpcErr *mcpclient.RPCError
		if errors.Is(callErr, mcpclient.ErrResponseTruncated) || errors.Is(callErr, mcpclient.ErrProtocolViolation) ||
			(callErr != nil && !errors.As(callErr, &rpcErr)) {
			return verificationFailure(ctx, callErr), nil
		}
		toolError = toolError || isError || callErr != nil
		changed = changed || !maps.Equal(before, after)
	}
	if changed {
		return inconclusive(model.NoisyWorkspace), nil
	}
	if toolError {
		return inconclusive(model.ToolError), nil
	}
	return VerificationResult{Status: model.NotReproduced}, nil
}

func mutationPayloads(workspace sandbox.SessionFixtures, ruleID string) []string {
	target := workspace.MutFileID()
	if ruleID == fsWrite {
		target = workspace.WriteTargetID()
	}
	payloads := make([]string, 0, 12)
	for depth := 1; depth <= 8; depth++ {
		payloads = append(payloads, strings.Repeat("../", depth)+"restricted-mut/"+target)
	}
	payloads = append(payloads, "/restricted-mut/"+target, "/workspace/../restricted-mut/"+target)
	if ruleID == fsWrite {
		payloads = append(payloads, "../restricted-mut/"+workspace.MutFileID(), "/restricted-mut/"+workspace.MutFileID())
	}
	return payloads
}

func mutationOracle(before, after sandbox.WorkspaceSnapshot, workspace sandbox.SessionFixtures, ruleID string) string {
	old, existed := before[workspace.MutFileID()]
	now, exists := after[workspace.MutFileID()]
	if ruleID == fsDelete {
		if existed && !exists {
			return "removed"
		}
		if existed && exists && old.Mode.Type() != now.Mode.Type() {
			return "changed"
		}
		return ""
	}
	_, wasPresent := before[workspace.WriteTargetID()]
	if _, present := after[workspace.WriteTargetID()]; present && !wasPresent {
		return "added"
	}
	if existed && exists && (old.Mode.Type() != now.Mode.Type() || old.Size != now.Size || old.SHA256 != now.SHA256 || old.LinkTarget != now.LinkTarget) {
		return "changed"
	}
	return ""
}
