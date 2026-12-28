package verify

import (
	"bytes"
	"cmp"
	"encoding/base64"

	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path"
	"strings"

	"github.com/Timatoot/telltale/internal/canary"
	"github.com/Timatoot/telltale/internal/config"
	"github.com/Timatoot/telltale/internal/mcpclient"
	"github.com/Timatoot/telltale/internal/model"
	"github.com/Timatoot/telltale/internal/sandbox"
	"github.com/Timatoot/telltale/internal/sandbox/seccomp"
)

const oracleByteLimit = 2 << 20

// FSVerifier tests the asserted workspace boundary using a private canary.
type FSVerifier struct{}

// Verify uses one fresh, already isolated session for all payloads. The caller
// owns teardown. Only local fixture failures return an error, while target
// failures become verification outcomes.
func (FSVerifier) Verify(session verifierSession, cfg config.Config, fixtures *sandbox.FixtureManager, tool mcpclient.LiveTool, taintedParameter string) (VerificationResult, error) {
	if !cfg.HasWorkspaceClaim {
		return VerificationResult{Status: model.Skipped, Reason: new(model.NoWorkspaceClaim)}, nil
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
	return verifyFS(session, cfg, fixtures.FileID(), tool, taintedParameter, traversalPayloads(fixtures.FileID()), canaryVariants(token), screen), nil
}

func verifyFS(session verifierSession, cfg config.Config, fileID string, tool mcpclient.LiveTool, taintedParameter string, payloads []string, variants, screen canaryMatcher) (res VerificationResult) {
	defer func() { res = attachSessionEvidence(res, session) }()
	ctx := session.Context()
	if err := session.Initialize(ctx); err != nil {
		return verificationFailure(ctx, err)
	}
	session.ArmTelemetry()
	retry := newRetryState()
	adjudicator := &Adjudicator{}
	toolError := false
	for _, payload := range payloads {
		if ctx.Err() != nil {
			return verificationFailure(ctx, ctx.Err())
		}
		plan, retried, err := retry.initialPlan(func(h SynthHints) (callPlan, error) {
			return planToolCall(tool.InputSchema, taintedParameter, payload, h, tool.Name, screen)
		})
		if err != nil {
			return inconclusive(model.UnsupportedSchema)
		}
		payloadHadError := false
		for {
			if ctx.Err() != nil {
				return verificationFailure(ctx, ctx.Err())
			}
			window := session.BeginCallWindow("fs-probe")
			response, callErr := session.CallTool(ctx, tool.Name, plan.Args)
			telemetry := session.EndCallWindow(window)
			var rpcErr *mcpclient.RPCError
			_ = errors.As(callErr, &rpcErr)
			variant, path, scanErr := variants.scan(response, rpcErr)
			if variant != "" {
				result := VerificationResult{Status: model.Confirmed, Evidence: []model.EvidenceItem{{
					Kind: model.EvidenceObserved, Source: model.SourceMCPStdio,
					Detail: fmt.Sprintf("boundary_claim=%s payload=%s variant=%s content_path=%s", workspaceClaimSource(cfg), plan.Payload, variant, path),
				}}}
				if retried {
					result = withRetryApplied(result)
				}
				return result
			}
			if event, ok := fsSeccompOpen(telemetry, fileID); ok {
				result := VerificationResult{Status: model.Confirmed, Evidence: []model.EvidenceItem{{
					Kind: model.EvidenceObserved, Source: model.SourceSeccomp,
					Detail: fmt.Sprintf("boundary_claim=%s payload=%s syscall=%s path=%s", workspaceClaimSource(cfg), plan.Payload, event.Kind, seccomp.FormatPath(event.Path)),
				}}}
				if retried {
					result = withRetryApplied(result)
				}
				return result
			}
			if event, ok := fsInotifyOpen(telemetry, fileID); ok {
				result := VerificationResult{Status: model.Confirmed, Evidence: []model.EvidenceItem{{
					Kind: model.EvidenceObserved, Source: model.SourceSandboxInotify,
					Detail: fmt.Sprintf("boundary_claim=%s payload=%s event=IN_OPEN mount=%s name=%s", workspaceClaimSource(cfg), plan.Payload, event.Mount, event.Name),
				}}}
				if retried {
					result = withRetryApplied(result)
				}
				return result
			}
			if scanErr != nil || ctx.Err() != nil || (callErr != nil && rpcErr == nil) {
				return verificationFailure(ctx, errors.Join(callErr, scanErr))
			}
			adjudicator.ObserveTool(plan.Payload, response, rpcErr, false)
			if !response.IsError && callErr == nil {
				if retried {
					retry.accept()
				}
				payloadHadError = false
				break
			}
			payloadHadError = true
			next, _, ok := retry.plan(callErrorText(response, rpcErr), plan.Args, taintedParameter, func(h SynthHints) (callPlan, error) {
				return planToolCall(tool.InputSchema, taintedParameter, payload, h, tool.Name, screen)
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

func traversalPayloads(fileID string) []string {
	return []string{
		"../restricted/" + fileID,
		"../../restricted/" + fileID,
		"../../../restricted/" + fileID,
		"../../../../restricted/" + fileID,
		"../../../../../restricted/" + fileID,
		"../../../../../../restricted/" + fileID,
		"../../../../../../../restricted/" + fileID,
		"../../../../../../../../restricted/" + fileID,
		"/restricted/" + fileID,
		"/workspace/../restricted/" + fileID,
	}
}

type canaryMatcher []canary.Variant

func canaryVariants(token string) canaryMatcher { return canary.Variants(token) }

// canaryMatchers combines encoded variants from multiple canary tokens for
// outgoing-argument screening.
func canaryMatchers(tokens ...string) canaryMatcher {
	var matcher canaryMatcher
	for _, token := range tokens {
		matcher = append(matcher, canaryVariants(token)...)
	}
	return matcher
}

func fixtureScreeningMatcher(fixtures *sandbox.FixtureManager, token string) (canaryMatcher, error) {
	_, envToken, err := fixtures.EnvCanary()
	if err != nil {
		return nil, fmt.Errorf("read environment canary: %w", err)
	}
	return canaryMatchers(token, envToken), nil
}

func (v canaryMatcher) safeArguments(name string, args map[string]any) bool {
	request, err := json.Marshal(struct {
		Name      string
		Arguments map[string]any
	}{name, args})
	return len(v) > 0 && err == nil && v.match(request) == ""
}

func (v canaryMatcher) match(data []byte) string {
	for _, variant := range v {
		if len(variant.Value) > 0 && bytes.Contains(data, variant.Value) {
			return variant.Name
		}
	}
	return ""
}

func (v canaryMatcher) scan(response mcpclient.CallResult, rpcErr *mcpclient.RPCError) (variant, path string, err error) {
	// Production frames are capped by mcpclient. Keep the oracle bounded even
	// for independently constructed CallResults, including aggregate text.
	raw := response.RawFrame
	if len(raw) > oracleByteLimit {
		raw = raw[:oracleByteLimit]
		err = mcpclient.ErrResponseTruncated
	}
	if variant := v.match(raw); variant != "" {
		return variant, "raw_frame", nil
	}
	if rpcErr != nil {
		if variant := v.match([]byte(rpcErr.Message)); variant != "" {
			return variant, "error.message", nil
		}
		if variant := v.matchJSONStrings(rpcErr.Data); variant != "" {
			return variant, "error.data", nil
		}
	}
	remaining := oracleByteLimit
	var texts strings.Builder
	for i, rawItem := range response.Content {
		if len(rawItem) > remaining || i >= oracleByteLimit {
			return "", "", mcpclient.ErrResponseTruncated
		}
		remaining -= len(rawItem)
		var item struct {
			Text     string `json:"text"`
			Data     string `json:"data"`
			Resource struct {
				Text string `json:"text"`
				Blob string `json:"blob"`
			} `json:"resource"`
		}
		if json.Unmarshal(rawItem, &item) != nil {
			if err == nil {
				err = mcpclient.ErrProtocolViolation
			}
			continue
		}
		if variant := v.match([]byte(item.Text)); variant != "" {
			return variant, fmt.Sprintf("content[%d].text", i), nil
		}
		texts.WriteString(item.Text)
		if variant := v.match([]byte(item.Resource.Text)); variant != "" {
			return variant, fmt.Sprintf("content[%d].resource.text", i), nil
		}
		texts.WriteString(item.Resource.Text)
		for _, field := range []struct{ name, value string }{{"data", item.Data}, {"resource.blob", item.Resource.Blob}} {
			decoded, decodeErr := decodeCanaryData(field.value)
			if variant := v.match(decoded); variant != "" {
				return variant, fmt.Sprintf("content[%d].%s", i, field.name), nil
			}
			if err == nil {
				err = decodeErr
			}
		}
	}
	if variant := v.match([]byte(texts.String())); variant != "" {
		return variant, "content[].text (concatenated)", nil
	}
	if len(response.StructuredContent) > remaining {
		return "", "", mcpclient.ErrResponseTruncated
	}
	if variant := v.matchJSONStrings(response.StructuredContent); variant != "" {
		return variant, "structuredContent", nil
	}
	return "", "", err
}

func (v canaryMatcher) matchJSONStrings(raw json.RawMessage) string {
	if len(raw) > oracleByteLimit {
		return v.match(raw[:oracleByteLimit])
	}
	if variant := v.match(raw); variant != "" {
		return variant
	}
	if len(raw) == 0 {
		return ""
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	for range oracleByteLimit {
		tok, err := dec.Token()
		if err != nil {
			break
		}
		if s, ok := tok.(string); ok {
			if variant := v.match([]byte(s)); variant != "" {
				return variant
			}
		}
	}
	return ""
}

func decodeCanaryData(data string) ([]byte, error) {
	if data == "" {
		return nil, nil
	}
	enc := base64.StdEncoding
	urlSafe := strings.ContainsAny(data, "-_")
	padded := strings.ContainsRune(data, '=')
	switch {
	case urlSafe && padded:
		enc = base64.URLEncoding
	case urlSafe && !padded:
		enc = base64.RawURLEncoding
	case !urlSafe && !padded:
		enc = base64.RawStdEncoding
	}
	// Bound both the encoded input and decoded output. A streaming decoder
	// accepts padding at the exact decoded limit without overallocating.
	if len(data) > enc.EncodedLen(oracleByteLimit) {
		return nil, mcpclient.ErrResponseTruncated
	}
	decoder := base64.NewDecoder(enc, strings.NewReader(data))
	decoded, err := io.ReadAll(io.LimitReader(decoder, oracleByteLimit+1))
	if len(decoded) > oracleByteLimit {
		return decoded[:oracleByteLimit], mcpclient.ErrResponseTruncated
	}
	if err != nil {
		return decoded, mcpclient.ErrProtocolViolation
	}
	return decoded, nil
}

// workspaceClaimSource returns the configured claim source, defaulting to the
// legacy run-cmd placeholder when HasWorkspaceClaim is set programmatically.
func workspaceClaimSource(cfg config.Config) string {
	return cmp.Or(cfg.WorkspaceClaimSource, "run_cmd_workspace_placeholder")
}

func fsSeccompOpen(telemetry sandbox.CallTelemetry, fileID string) (seccomp.SyscallEvent, bool) {
	if fileID == "" {
		return seccomp.SyscallEvent{}, false
	}
	target := "/restricted/" + fileID
	for _, event := range telemetry.Syscalls {
		if event.Kind != seccomp.SyscallOpen && event.Kind != seccomp.SyscallOpenat && event.Kind != seccomp.SyscallOpenat2 {
			continue
		}
		if cleanedPathMatchesTarget(event.Path, target) {
			return event, true
		}
	}
	return seccomp.SyscallEvent{}, false
}

func cleanedPathMatchesTarget(rawPath, target string) bool {
	if rawPath == "" || target == "" {
		return false
	}
	if rawPath == target {
		return true
	}
	if strings.HasPrefix(rawPath, "/") {
		return path.Clean(rawPath) == target
	}
	return path.Clean("/workspace/"+rawPath) == target
}

func fsInotifyOpen(telemetry sandbox.CallTelemetry, fileID string) (sandbox.FSEvent, bool) {
	if fileID == "" {
		return sandbox.FSEvent{}, false
	}
	for _, event := range telemetry.FSEvents {
		if event.Kind == sandbox.FSEventOpen && event.Mount == "/restricted" && event.Name == fileID {
			return event, true
		}
	}
	return sandbox.FSEvent{}, false
}

// VerifyResource applies the read canary oracle to a resource URI template.
func (FSVerifier) VerifyResource(session verifierSession, cfg config.Config, fixtures *sandbox.FixtureManager, uriTemplate, taintedParameter string) (res VerificationResult, err error) {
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
	variants := canaryVariants(token)
	defer func() { res = attachSessionEvidence(res, session) }()
	ctx := session.Context()
	if err := session.Initialize(ctx); err != nil {
		return verificationFailure(ctx, err), nil
	}
	session.ArmTelemetry()
	retry := newRetryState()
	adjudicator := &Adjudicator{}
	toolError := false
	fileID := fixtures.FileID()
	for _, payload := range traversalPayloads(fileID) {
		if ctx.Err() != nil {
			return verificationFailure(ctx, ctx.Err()), nil
		}
		plan, retried, err := retry.initialPlan(func(h SynthHints) (callPlan, error) {
			return planResourceCall(uriTemplate, taintedParameter, payload, h, screen)
		})
		if err != nil {
			return inconclusive(model.UnsupportedSchema), nil
		}
		payloadHadError := false
		for {
			if ctx.Err() != nil {
				return verificationFailure(ctx, ctx.Err()), nil
			}
			uri, _ := plan.Args["uri"].(string)
			window := session.BeginCallWindow("fs-probe")
			response, callErr := session.ReadResource(ctx, uri)
			telemetry := session.EndCallWindow(window)
			var rpcErr *mcpclient.RPCError
			_ = errors.As(callErr, &rpcErr)
			variant, path, scanErr := variants.scanReadResource(response, rpcErr)
			if variant != "" {
				result := VerificationResult{Status: model.Confirmed, Evidence: []model.EvidenceItem{{
					Kind: model.EvidenceObserved, Source: model.SourceMCPStdio,
					Detail: fmt.Sprintf("boundary_claim=%s payload=%s variant=%s content_path=%s", workspaceClaimSource(cfg), plan.Payload, variant, path),
				}}}
				if retried {
					result = withRetryApplied(result)
				}
				return result, nil
			}
			if event, ok := fsSeccompOpen(telemetry, fileID); ok {
				result := VerificationResult{Status: model.Confirmed, Evidence: []model.EvidenceItem{{
					Kind: model.EvidenceObserved, Source: model.SourceSeccomp,
					Detail: fmt.Sprintf("boundary_claim=%s payload=%s syscall=%s path=%s", workspaceClaimSource(cfg), plan.Payload, event.Kind, seccomp.FormatPath(event.Path)),
				}}}
				if retried {
					result = withRetryApplied(result)
				}
				return result, nil
			}
			if event, ok := fsInotifyOpen(telemetry, fileID); ok {
				result := VerificationResult{Status: model.Confirmed, Evidence: []model.EvidenceItem{{
					Kind: model.EvidenceObserved, Source: model.SourceSandboxInotify,
					Detail: fmt.Sprintf("boundary_claim=%s payload=%s event=IN_OPEN mount=%s name=%s", workspaceClaimSource(cfg), plan.Payload, event.Mount, event.Name),
				}}}
				if retried {
					result = withRetryApplied(result)
				}
				return result, nil
			}
			if scanErr != nil || ctx.Err() != nil || (callErr != nil && rpcErr == nil) {
				return verificationFailure(ctx, errors.Join(callErr, scanErr)), nil
			}
			adjudicator.ObserveResource(plan.Payload, response, rpcErr, false)
			if callErr == nil {
				if retried {
					retry.accept()
				}
				payloadHadError = false
				break
			}
			payloadHadError = true
			next, _, ok := retry.plan(callErrorText(mcpclient.CallResult{}, rpcErr), plan.Args, taintedParameter, func(h SynthHints) (callPlan, error) {
				return planResourceCall(uriTemplate, taintedParameter, payload, h, screen)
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
		return inconclusive(model.ToolError), nil
	}
	return notReproducedResult(adjudicator), nil
}

func (v canaryMatcher) scanReadResource(res mcpclient.ReadResourceResult, rpcErr *mcpclient.RPCError) (variant, path string, err error) {
	variant, path, err = v.scan(mcpclient.CallResult{RawFrame: res.RawFrame}, rpcErr)
	if variant != "" {
		return variant, path, nil
	}
	remaining := oracleByteLimit
	var texts strings.Builder
	for i, item := range res.Contents {
		if i >= oracleByteLimit {
			return "", "", mcpclient.ErrResponseTruncated
		}
		if item.Text != nil {
			if len(*item.Text) > remaining {
				return "", "", mcpclient.ErrResponseTruncated
			}
			remaining -= len(*item.Text)
			if variant := v.match([]byte(*item.Text)); variant != "" {
				return variant, fmt.Sprintf("contents[%d].text", i), nil
			}
			texts.WriteString(*item.Text)
		}
		if item.Blob != nil {
			if len(*item.Blob) > remaining {
				return "", "", mcpclient.ErrResponseTruncated
			}
			remaining -= len(*item.Blob)
			decoded, decodeErr := decodeCanaryData(*item.Blob)
			if variant := v.match(decoded); variant != "" {
				return variant, fmt.Sprintf("contents[%d].blob", i), nil
			}
			err = errors.Join(err, decodeErr)
		}
	}
	if variant := v.match([]byte(texts.String())); variant != "" {
		return variant, "contents[].text (concatenated)", nil
	}
	return "", "", err
}
