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

type fsMutProbe struct {
	session      verifierSession
	tool         mcpclient.LiveTool
	uriTemplate  string
	taintedParam string
	screen       canaryMatcher
	resource     bool
}

type fsMutCallResult struct {
	isError       bool
	feedback      string
	err           error
	toolReply     mcpclient.CallResult
	resourceReply mcpclient.ReadResourceResult
	rpcErr        *mcpclient.RPCError
}

func (p fsMutProbe) plan(payload string, hints SynthHints) (callPlan, error) {
	if p.resource {
		return planResourceCall(p.uriTemplate, p.taintedParam, payload, hints, p.screen)
	}
	return planToolCall(p.tool.InputSchema, p.taintedParam, payload, hints, p.tool.Name, p.screen)
}

func (p fsMutProbe) observe(adjudicator *Adjudicator, payload string, result fsMutCallResult) {
	if p.resource {
		adjudicator.ObserveResource(payload, result.resourceReply, result.rpcErr, false)
		return
	}
	adjudicator.ObserveTool(payload, result.toolReply, result.rpcErr, false)
}

func (p fsMutProbe) call(ctx context.Context, plan callPlan) fsMutCallResult {
	if p.resource {
		uri, _ := plan.Args["uri"].(string)
		reply, callErr := p.session.ReadResource(ctx, uri)
		// Validate response bounds without using canary leakage as a mutation oracle.
		_, _, scanErr := (canaryMatcher{}).scanReadResource(reply, nil)
		var rpcErr *mcpclient.RPCError
		_ = errors.As(callErr, &rpcErr)
		return fsMutCallResult{
			feedback:      callErrorText(mcpclient.CallResult{}, rpcErr),
			err:           errors.Join(callErr, scanErr),
			resourceReply: reply,
			rpcErr:        rpcErr,
		}
	}
	reply, callErr := p.session.CallTool(ctx, p.tool.Name, plan.Args)
	_, _, scanErr := (canaryMatcher{}).scan(reply, nil)
	var rpcErr *mcpclient.RPCError
	_ = errors.As(callErr, &rpcErr)
	return fsMutCallResult{
		isError:   reply.IsError,
		feedback:  callErrorText(reply, rpcErr),
		err:       errors.Join(callErr, scanErr),
		toolReply: reply,
		rpcErr:    rpcErr,
	}
}

func (v FSMutVerifier) Verify(session verifierSession, cfg config.Config, fixtures *sandbox.FixtureManager, workspace sandbox.SessionFixtures, ruleID string, tool mcpclient.LiveTool, taintedParameter string) (VerificationResult, error) {
	return v.verify(session, cfg, fixtures, workspace, ruleID, func(screen canaryMatcher) fsMutProbe {
		return fsMutProbe{session: session, tool: tool, taintedParam: taintedParameter, screen: screen}
	})
}

func (v FSMutVerifier) VerifyResource(session verifierSession, cfg config.Config, fixtures *sandbox.FixtureManager, workspace sandbox.SessionFixtures, ruleID, uriTemplate, taintedParameter string) (VerificationResult, error) {
	return v.verify(session, cfg, fixtures, workspace, ruleID, func(screen canaryMatcher) fsMutProbe {
		return fsMutProbe{
			session: session, resource: true, uriTemplate: uriTemplate,
			taintedParam: taintedParameter, screen: screen,
		}
	})
}

func (v FSMutVerifier) verify(session verifierSession, cfg config.Config, fixtures *sandbox.FixtureManager, workspace sandbox.SessionFixtures, ruleID string, newProbe func(canaryMatcher) fsMutProbe) (res VerificationResult, err error) {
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
	probe := newProbe(matcher)
	retry := newRetryState()
	adjudicator := &Adjudicator{}
	toolError, changed := false, false
	for _, payload := range mutationPayloads(workspace, ruleID) {
		if ctx.Err() != nil {
			return verificationFailure(ctx, ctx.Err()), nil
		}
		plan, retried, planErr := retry.initialPlan(func(h SynthHints) (callPlan, error) {
			return probe.plan(payload, h)
		})
		if planErr != nil {
			return inconclusive(model.UnsupportedSchema), nil
		}
		payloadHadError := false
		for {
			if ctx.Err() != nil {
				return verificationFailure(ctx, ctx.Err()), nil
			}
			result := probe.call(ctx, plan)
			if err := waitSettled(ctx, session, v.wait); err != nil {
				return verificationFailure(ctx, err), nil
			}
			after, snapErr := workspace.SnapshotRestrictedMut(ctx)
			if snapErr != nil || ctx.Err() != nil {
				return verificationFailure(ctx, snapErr), nil
			}
			if diff := mutationOracle(before, after, workspace, ruleID); diff != "" {
				confirmed := VerificationResult{Status: model.Confirmed, Evidence: []model.EvidenceItem{{
					Kind: model.EvidenceObserved, Source: model.SourceSandboxFS,
					Detail: fmt.Sprintf("boundary_claim=%s payload=%s mut_diff=%s", workspaceClaimSource(cfg), plan.Payload, diff),
				}}}
				if retried {
					confirmed = withRetryApplied(confirmed)
				}
				return confirmed, nil
			}
			var rpcErr *mcpclient.RPCError
			if errors.Is(result.err, mcpclient.ErrResponseTruncated) || errors.Is(result.err, mcpclient.ErrProtocolViolation) ||
				(result.err != nil && !errors.As(result.err, &rpcErr)) {
				return verificationFailure(ctx, result.err), nil
			}
			probe.observe(adjudicator, plan.Payload, result)
			isErr := result.isError || result.err != nil
			changed = changed || !maps.Equal(before, after)
			if !isErr {
				if retried {
					retry.accept()
				}
				payloadHadError = false
				break
			}
			payloadHadError = true
			next, _, ok := retry.plan(result.feedback, plan.Args, probe.taintedParam, func(h SynthHints) (callPlan, error) {
				return probe.plan(payload, h)
			})
			if !ok {
				break
			}
			plan = next
			retried = true
		}
		toolError = toolError || payloadHadError
	}
	if changed {
		return inconclusive(model.NoisyWorkspace), nil
	}
	if toolError {
		return inconclusive(model.ToolError), nil
	}
	return notReproducedResult(adjudicator), nil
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
