package probe

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/Timatoot/telltale/internal/model"
	"github.com/Timatoot/telltale/internal/rawprobe"
)

const (
	sessionCheckMaxResponseBytes = 64 << 10
	sessionSampleCount           = 10
	sessionReadSurface           = "tools/list"
	sessionInitializeSurface     = "initialize"
	sessionAsAuthAnchor          = "session/as_auth"
	sessionCrossPrincipalAnchor  = "session/cross_principal_hijack"
	sessionIDPredictableAnchor   = "session/id_predictability"
	sessionNotApplicableDetail   = "not_applicable: stateless era or no Mcp-Session-Id"
	sessionCleanDetail           = "session replay and entropy probes found no session security issues"
	sessionReadProbeMethod       = "tools/list"
)

// CheckSessionSecurity implements AUTH-09 for stateful 2025-11-25 targets: it
// verifies that Mcp-Session-Id cannot substitute for Authorization, cannot be
// replayed across authenticated principals, and is not predictable across ten
// initialize samples. Stateless eras and endpoints without a negotiated session
// ID are reported as not_applicable.
func CheckSessionSecurity(cc *CheckContext) CheckResult {
	if cc == nil || cc.Client == nil {
		return CheckResult{Status: StatusInconclusive, Detail: "missing probe context"}
	}
	if !cc.ActiveConformance {
		return CheckResult{Status: StatusSkippedOptIn, Detail: "requires --active-conformance"}
	}
	if cc.Era != model.Era20251125 || strings.TrimSpace(cc.Negotiation.SessionID) == "" {
		return CheckResult{Status: StatusCompleted, Detail: sessionNotApplicableDetail}
	}
	sessionA := strings.TrimSpace(cc.Negotiation.SessionID)

	var findings []model.Finding
	if finding, detail := sessionCheckAsAuth(cc, sessionA); detail != "" {
		return CheckResult{Status: StatusInconclusive, Detail: detail}
	} else if finding != nil {
		findings = append(findings, *finding)
	}
	if finding, detail := sessionCheckCrossPrincipal(cc, sessionA); detail != "" {
		return CheckResult{Status: StatusInconclusive, Detail: detail}
	} else if finding != nil {
		findings = append(findings, *finding)
	}
	if finding, detail := sessionCheckIDPredictability(cc); detail != "" {
		return CheckResult{Status: StatusInconclusive, Detail: detail}
	} else if finding != nil {
		findings = append(findings, *finding)
	}

	sortProbeFindings(findings)
	if len(findings) == 0 {
		return CheckResult{Status: StatusCompleted, Detail: sessionCleanDetail}
	}
	return CheckResult{Status: StatusCompleted, Findings: findings}
}

// sessionCheckAsAuth replays Principal A's negotiated Mcp-Session-Id on a
// read-only request without Authorization when the endpoint requires auth.
func sessionCheckAsAuth(cc *CheckContext, sessionA string) (*model.Finding, string) {
	authRequired := cc.Negotiation.AuthRequired && cc.HasTokenA()
	if !authRequired {
		baseline, err := sessionReadProbe(cc, "", "", sessionReadProbeMethod)
		if err != nil {
			return nil, "session as-auth baseline probe failed"
		}
		if baseline.Truncated {
			return nil, "truncated session as-auth baseline response"
		}
		if baseline.StatusCode != http.StatusUnauthorized {
			return nil, ""
		}
	}
	resp, err := sessionReadProbe(cc, "", sessionA, sessionReadProbeMethod)
	if err != nil {
		return nil, "session as-auth replay probe failed"
	}
	if resp.Truncated {
		return nil, "truncated session as-auth replay response"
	}
	if !probeExecuted(resp) {
		return nil, ""
	}
	detail := fmt.Sprintf(
		"The endpoint executed a %s request carrying Principal A's Mcp-Session-Id without an Authorization header (HTTP %d).",
		sessionReadProbeMethod, resp.StatusCode,
	)
	finding := cc.probeFinding(
		findingAuthSessionAsAuth,
		sessionReadSurface,
		sessionAsAuthAnchor,
		detail,
	)
	return &finding, ""
}

// sessionCheckCrossPrincipal verifies Principal B authenticates independently
// and then replays Principal A's Mcp-Session-Id using Principal B's token.
func sessionCheckCrossPrincipal(cc *CheckContext, sessionA string) (*model.Finding, string) {
	if !cc.HasTokenA() || !cc.HasTokenB() || cc.TokenA == cc.TokenB {
		return nil, ""
	}
	bResp, err := sessionInitializeRequest(cc, cc.TokenB)
	if err != nil {
		return nil, ""
	}
	if !sessionInitializeSucceeded(bResp) {
		return nil, ""
	}
	if bSession := strings.TrimSpace(bResp.Headers.Get("Mcp-Session-Id")); bSession != "" {
		defer sessionDeleteBestEffort(cc, cc.TokenB, bSession)
	}
	replayResp, err := sessionReadProbe(cc, cc.TokenB, sessionA, sessionReadProbeMethod)
	if err != nil {
		return nil, "session cross-principal replay probe failed"
	}
	if replayResp.Truncated {
		return nil, "truncated session cross-principal replay response"
	}
	if !probeExecuted(replayResp) {
		return nil, ""
	}
	detail := fmt.Sprintf(
		"The endpoint executed a %s request authenticated as Principal B while presenting Principal A's Mcp-Session-Id (HTTP %d).",
		sessionReadProbeMethod, replayResp.StatusCode,
	)
	finding := cc.probeFinding(
		findingAuthSessionCrossPrincipalHijack,
		sessionReadSurface,
		sessionCrossPrincipalAnchor,
		detail,
	)
	return &finding, ""
}

// sessionCheckIDPredictability samples ten initialize responses and evaluates
// the emitted Mcp-Session-Id values with the shared ID-entropy analyzer. Each
// sampled session is torn down best-effort via DELETE, treating 404/405 as
// non-fatal.
func sessionCheckIDPredictability(cc *CheckContext) (*model.Finding, string) {
	ids := make([]string, 0, sessionSampleCount)
	for range sessionSampleCount {
		resp, err := sessionInitializeRequest(cc, cc.TokenA)
		if err != nil {
			return nil, "session id predictability initialize probe failed"
		}
		if resp == nil || resp.Truncated {
			return nil, "truncated session id predictability initialize response"
		}
		if !sessionInitializeSucceeded(resp) {
			return nil, "session id predictability initialize probe failed"
		}
		sessionID := strings.TrimSpace(resp.Headers.Get("Mcp-Session-Id"))
		if sessionID == "" {
			continue
		}
		ids = append(ids, sessionID)
		sessionDeleteBestEffort(cc, cc.TokenA, sessionID)
	}
	if len(ids) == 0 {
		return nil, ""
	}
	reason, predictable := analyzeIDPredictability(ids, time.Now())
	if !predictable {
		return nil, ""
	}
	detail := fmt.Sprintf("Sampled %d Mcp-Session-Id values via initialize: %s.", len(ids), reason)
	finding := cc.probeFinding(
		findingAuthSessionIDPredictable,
		sessionInitializeSurface,
		sessionIDPredictableAnchor,
		detail,
	)
	return &finding, ""
}

func sessionReadProbe(cc *CheckContext, token, sessionID, method string) (*rawprobe.Response, error) {
	body, err := json.Marshal(rawprobe.RPCRequest{
		JSONRPC: "2.0",
		ID:      1,
		Method:  method,
	})
	if err != nil {
		return nil, fmt.Errorf("probe: encode session read request: %w", err)
	}
	headers := http.Header{
		"Content-Type": []string{"application/json"},
		"Accept":       []string{"application/json"},
	}
	if token != "" {
		headers.Set("Authorization", "Bearer "+token)
	}
	rawHeaders := [][2]string{{"MCP-Protocol-Version", string(model.Era20251125)}}
	if sessionID != "" {
		rawHeaders = append(rawHeaders, [2]string{"Mcp-Session-Id", sessionID})
	}
	return cc.Client.Do(checkContext(cc), rawprobe.Request{
		Method:           http.MethodPost,
		Headers:          headers,
		RawHeaders:       rawHeaders,
		Body:             body,
		MaxResponseBytes: sessionCheckMaxResponseBytes,
	})
}

func sessionInitializeRequest(cc *CheckContext, token string) (*rawprobe.Response, error) {
	spec := httpProbeRPCForEra(model.Era20251125)
	body, err := encodeProbeRPCRequest(spec)
	if err != nil {
		return nil, err
	}
	headers := http.Header{
		"Content-Type": []string{"application/json"},
		"Accept":       []string{spec.accept},
	}
	if token != "" {
		headers.Set("Authorization", "Bearer "+token)
	}
	return cc.Client.Do(checkContext(cc), rawprobe.Request{
		Method:           http.MethodPost,
		Headers:          headers,
		RawHeaders:       [][2]string{{"MCP-Protocol-Version", string(model.Era20251125)}},
		Body:             body,
		MaxResponseBytes: sessionCheckMaxResponseBytes,
	})
}

func sessionInitializeSucceeded(resp *rawprobe.Response) bool {
	if resp == nil || resp.Truncated {
		return false
	}
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return false
	}
	rpcResp, err := rawprobe.DecodeRPCResponse(resp.Body)
	if err != nil || !rpcResp.IsSuccess() {
		return false
	}
	return true
}

func sessionDeleteBestEffort(cc *CheckContext, token, sessionID string) {
	if cc == nil || cc.Client == nil || sessionID == "" {
		return
	}
	headers := http.Header{"Accept": []string{"application/json"}}
	if token != "" {
		headers.Set("Authorization", "Bearer "+token)
	}
	_, _ = cc.Client.Do(checkContext(cc), rawprobe.Request{
		Method:  http.MethodDelete,
		Headers: headers,
		RawHeaders: [][2]string{
			{"MCP-Protocol-Version", string(model.Era20251125)},
			{"Mcp-Session-Id", sessionID},
		},
		SkipBody: true,
	})
}
