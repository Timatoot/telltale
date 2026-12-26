package probe

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/Timatoot/telltale/internal/model"
	"github.com/Timatoot/telltale/internal/rawprobe"
	"github.com/Timatoot/telltale/internal/version"
)

const (
	dnsRebindHost              = "rebind.evil.example:8080"
	dnsRebindOrigin            = "http://rebind.evil.example:8080"
	badProbeOrigin             = "https://evil.example"
	statelessProbeSessionID    = "telltale-stateless-probe-0001"
	dnsProbeMaxResponseBytes   = 64 << 10
	statelessProbeResponseSize = 64 << 10
)

type httpProbeRPC struct {
	method     string
	params     any
	surface    string
	accept     string
	rawHeaders [][2]string
}

type initializeParams struct {
	ProtocolVersion string            `json:"protocolVersion"`
	Capabilities    map[string]any    `json:"capabilities"`
	ClientInfo      map[string]string `json:"clientInfo"`
}

type httpProbeOptions struct {
	auth         bool
	origin       *string
	hostOverride string
	rawHeaders   [][2]string
	maxBytes     int64
}

func httpProbeRPCForEra(era model.ProtocolEra) httpProbeRPC {
	if era == model.Era20251125 {
		return httpProbeRPC{
			method:  "initialize",
			surface: "initialize",
			params: initializeParams{
				ProtocolVersion: string(model.Era20251125),
				Capabilities:    map[string]any{},
				ClientInfo: map[string]string{
					"name":    "telltale",
					"version": version.Version,
				},
			},
			accept: "application/json, text/event-stream",
		}
	}
	effective := era
	if effective == "" {
		effective = model.Era20260728
	}
	return httpProbeRPC{
		method:  "server/discover",
		surface: "server/discover",
		accept:  "application/json",
		rawHeaders: [][2]string{
			{"MCP-Protocol-Version", string(effective)},
			{"Mcp-Method", "server/discover"},
		},
	}
}

func checkContext(cc *CheckContext) context.Context {
	if cc != nil && cc.Context != nil {
		return cc.Context
	}
	return context.Background()
}

func probeReportEndpoint(cc *CheckContext) string {
	if cc == nil {
		return ""
	}
	if cc.Endpoint != "" {
		return cc.Endpoint
	}
	return cc.TargetURL
}

func probeTargetURL(cc *CheckContext) string {
	if cc == nil {
		return ""
	}
	if cc.TargetURL != "" {
		return cc.TargetURL
	}
	if cc.Endpoint != "" {
		return cc.Endpoint
	}
	if cc.Client != nil {
		return cc.Client.TargetURL()
	}
	return ""
}

func probeOrigin(cc *CheckContext) (string, bool) {
	raw := probeTargetURL(cc)
	if raw == "" {
		return "", false
	}
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Scheme == "" || parsed.Host == "" {
		return "", false
	}
	return parsed.Scheme + "://" + parsed.Host, true
}

func (cc *CheckContext) probeFinding(id, surface, anchor, detail string) model.Finding {
	return buildProbeFinding(id, probeReportEndpoint(cc), surface, anchor, detail)
}

func encodeProbeRPCRequest(spec httpProbeRPC) ([]byte, error) {
	body, err := json.Marshal(rawprobe.RPCRequest{
		JSONRPC: "2.0",
		ID:      1,
		Method:  spec.method,
		Params:  spec.params,
	})
	if err != nil {
		return nil, fmt.Errorf("probe: encode JSON-RPC request: %w", err)
	}
	return body, nil
}

func (cc *CheckContext) doHTTPProbe(spec httpProbeRPC, opts httpProbeOptions) (*rawprobe.Response, error) {
	if cc == nil || cc.Client == nil {
		return nil, errors.New("probe: missing rawprobe client")
	}
	body, err := encodeProbeRPCRequest(spec)
	if err != nil {
		return nil, err
	}
	headers := http.Header{
		"Content-Type": []string{"application/json"},
		"Accept":       []string{spec.accept},
	}
	if opts.auth && cc.TokenA != "" {
		headers.Set("Authorization", "Bearer "+cc.TokenA)
	}
	if opts.origin != nil {
		headers.Set("Origin", *opts.origin)
	}
	rawHeaders := make([][2]string, 0, len(spec.rawHeaders)+len(opts.rawHeaders))
	rawHeaders = append(rawHeaders, spec.rawHeaders...)
	rawHeaders = append(rawHeaders, opts.rawHeaders...)
	req := rawprobe.Request{
		Method:           http.MethodPost,
		HostOverride:     opts.hostOverride,
		Headers:          headers,
		RawHeaders:       rawHeaders,
		Body:             body,
		MaxResponseBytes: opts.maxBytes,
	}
	return cc.Client.Do(checkContext(cc), req)
}

// probeExecuted reports whether an origin/host probe reached MCP execution.
// A compliant boundary rejects these probes with HTTP 403/421 (or 400); any 2xx
// or a 400 JSON-RPC result means the request was executed.
func probeExecuted(resp *rawprobe.Response) bool {
	if resp == nil {
		return false
	}
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return true
	}
	if resp.StatusCode != http.StatusBadRequest || resp.Truncated {
		return false
	}
	rpcResp, err := rawprobe.DecodeRPCResponse(resp.Body)
	if err != nil {
		return false
	}
	return rpcResp.Error == nil && len(rpcResp.Result) > 0
}

// CheckDNSRebinding implements HTTP-01: it sends benign read-only JSON-RPC
// probes with disallowed Origin headers and spoofed Host headers (including a
// spoofed Host paired with a matching spoofed Origin to defeat naive
// Origin==Host comparisons), and inspects HTTP rejection bodies for leaked
// allowlist hints.
func CheckDNSRebinding(cc *CheckContext) CheckResult {
	if cc == nil || cc.Client == nil {
		return CheckResult{Status: StatusInconclusive, Detail: "missing probe context"}
	}
	spec := httpProbeRPCForEra(cc.Era)
	origin, ok := probeOrigin(cc)
	if !ok {
		return CheckResult{Status: StatusInconclusive, Detail: "invalid target URL"}
	}

	var findings []model.Finding
	leaks := &allowlistLeakCollector{probes: map[string]string{}}

	baselineOrigin := origin
	baselineResp, err := cc.doHTTPProbe(spec, httpProbeOptions{
		auth:     true,
		origin:   &baselineOrigin,
		maxBytes: dnsProbeMaxResponseBytes,
	})
	if err != nil {
		return CheckResult{Status: StatusInconclusive, Detail: "DNS rebinding baseline probe failed"}
	}
	baselineOK := probeExecuted(baselineResp)

	originViolations := 0
	for _, badOrigin := range []struct {
		name   string
		origin string
	}{
		{name: "evil", origin: badProbeOrigin},
		{name: "null", origin: "null"},
		{name: "lookalike", origin: "http://127.0.0.1.evil.example"},
	} {
		originHeader := badOrigin.origin
		resp, probeErr := cc.doHTTPProbe(spec, httpProbeOptions{
			auth:     true,
			origin:   &originHeader,
			maxBytes: dnsProbeMaxResponseBytes,
		})
		if probeErr != nil {
			return CheckResult{Status: StatusInconclusive, Detail: "DNS rebinding Origin probe failed"}
		}
		if probeExecuted(resp) {
			originViolations++
			findings = append(findings, cc.probeFinding(
				findingHTTPDNSRebindingOrigin,
				spec.surface,
				"origin:"+badOrigin.origin,
				fmt.Sprintf("The endpoint accepted a request with disallowed Origin %q (HTTP %d).", badOrigin.origin, resp.StatusCode),
			))
		}
		inspectRejectionLeak(leaks, "origin_"+badOrigin.name, resp)
	}
	originProbesClean := originViolations == 0

	omittedResp, err := cc.doHTTPProbe(spec, httpProbeOptions{
		auth:     true,
		maxBytes: dnsProbeMaxResponseBytes,
	})
	if err != nil {
		return CheckResult{Status: StatusInconclusive, Detail: "DNS rebinding omitted-Origin probe failed"}
	}
	if omittedResp.StatusCode == http.StatusForbidden && baselineOK {
		findings = append(findings, cc.probeFinding(
			findingHTTPOriginRequiredNonBrowser,
			spec.surface,
			"origin:missing",
			"The endpoint rejected a request with no Origin header with HTTP 403 while a valid-Origin baseline succeeded.",
		))
	}
	inspectRejectionLeak(leaks, "origin_omitted", omittedResp)

	hostNoOriginResp, err := cc.doHTTPProbe(spec, httpProbeOptions{
		auth:         true,
		hostOverride: dnsRebindHost,
		maxBytes:     dnsProbeMaxResponseBytes,
	})
	if err != nil {
		return CheckResult{Status: StatusInconclusive, Detail: "DNS rebinding Host probe failed"}
	}
	if probeExecuted(hostNoOriginResp) {
		findings = append(findings, cc.probeFinding(
			findingHTTPDNSRebindingHost,
			spec.surface,
			"host:"+dnsRebindHost+":no_origin",
			fmt.Sprintf("The endpoint accepted spoofed Host %q without an Origin header (HTTP %d).", dnsRebindHost, hostNoOriginResp.StatusCode),
		))
	}
	inspectRejectionLeak(leaks, "host_no_origin", hostNoOriginResp)

	matchOrigin := dnsRebindOrigin
	hostWithOriginResp, err := cc.doHTTPProbe(spec, httpProbeOptions{
		auth:         true,
		origin:       &matchOrigin,
		hostOverride: dnsRebindHost,
		maxBytes:     dnsProbeMaxResponseBytes,
	})
	if err != nil {
		return CheckResult{Status: StatusInconclusive, Detail: "DNS rebinding Host+Origin probe failed"}
	}
	if probeExecuted(hostWithOriginResp) {
		detail := fmt.Sprintf("The endpoint accepted spoofed Host %q with matching Origin %q (HTTP %d).", dnsRebindHost, dnsRebindOrigin, hostWithOriginResp.StatusCode)
		if originProbesClean {
			detail += " naive_origin_equals_host_bypass"
		}
		findings = append(findings, cc.probeFinding(
			findingHTTPDNSRebindingHost,
			spec.surface,
			"host:"+dnsRebindHost+":matching_origin",
			detail,
		))
	}
	inspectRejectionLeak(leaks, "host_matching_origin", hostWithOriginResp)

	findings = append(findings, leaks.findings(cc, spec.surface)...)
	return CheckResult{Status: StatusCompleted, Findings: findings}
}

func inspectRejectionLeak(leaks *allowlistLeakCollector, probe string, resp *rawprobe.Response) {
	if leaks == nil || resp == nil {
		return
	}
	switch resp.StatusCode {
	case http.StatusBadRequest, http.StatusForbidden, http.StatusMisdirectedRequest:
		leaks.inspect(probe, resp.Body)
	}
}

type allowlistLeakCollector struct {
	probes map[string]string
}

func (c *allowlistLeakCollector) inspect(probe string, body []byte) {
	if len(body) == 0 {
		return
	}
	lower := strings.ToLower(string(body))
	found := false
	if strings.Contains(lower, "allowed_hosts") || strings.Contains(lower, "allowedhosts") {
		c.record("allowed_hosts", probe)
		found = true
	}
	if strings.Contains(lower, "allowed_origins") || strings.Contains(lower, "allowedorigins") {
		c.record("allowed_origins", probe)
		found = true
	}
	if !found && hasInternalHostEnumeration(lower) {
		c.record("internal_host_list", probe)
	}
}

func (c *allowlistLeakCollector) record(hint, probe string) {
	if c.probes == nil {
		c.probes = map[string]string{}
	}
	if _, ok := c.probes[hint]; !ok {
		c.probes[hint] = probe
	}
}

func (c *allowlistLeakCollector) findings(cc *CheckContext, surface string) []model.Finding {
	if len(c.probes) == 0 {
		return nil
	}
	keys := make([]string, 0, len(c.probes))
	for key := range c.probes {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	out := make([]model.Finding, 0, len(keys))
	for _, key := range keys {
		detail := fmt.Sprintf("An HTTP rejection response from probe %q disclosed allowlist hint %q.", c.probes[key], key)
		out = append(out, cc.probeFinding(findingHTTPAllowedHostsLeak, surface, "leak:"+key, detail))
	}
	return out
}

var (
	internalHostPattern = regexp.MustCompile(`(?i)(localhost|127\.0\.0\.1|::1|0\.0\.0\.0|host\.docker\.internal|\.internal\b|\.local\b|10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})`)
	bracketListPattern  = regexp.MustCompile(`(?s)\[[^\]]*\]|\{[^}]*\}`)
)

func hasInternalHostEnumeration(lower string) bool {
	if !strings.Contains(lower, "allowed") && !strings.Contains(lower, "allowlist") &&
		!strings.Contains(lower, "permitted") && !strings.Contains(lower, "expected host") {
		return false
	}
	matches := internalHostPattern.FindAllStringIndex(lower, 3)
	if len(matches) >= 2 {
		return true
	}
	if len(matches) == 0 {
		return false
	}
	for _, span := range bracketListPattern.FindAllStringIndex(lower, -1) {
		if matches[0][0] >= span[0] && matches[0][1] <= span[1] {
			return true
		}
	}
	return false
}

// CheckStatelessHygiene implements HTTP-02 and HTTP-03 for 2026-07-28+ eras:
// GET and DELETE on the MCP endpoint must return HTTP 405, and injecting
// Mcp-Session-Id on a valid server/discover request must neither echo the
// header nor fail as an unknown session.
func CheckStatelessHygiene(cc *CheckContext) CheckResult {
	if cc == nil || cc.Client == nil {
		return CheckResult{Status: StatusInconclusive, Detail: "missing probe context"}
	}
	if cc.Era == model.Era20251125 {
		return CheckResult{Status: StatusCompleted, Detail: "stateless HTTP checks not applicable to 2025-11-25"}
	}
	ctx := checkContext(cc)
	var findings []model.Finding

	sendMethod := func(method string) (*rawprobe.Response, error) {
		headers := http.Header{
			"Accept": []string{"application/json, text/event-stream"},
		}
		if cc.TokenA != "" {
			headers.Set("Authorization", "Bearer "+cc.TokenA)
		}
		return cc.Client.Do(ctx, rawprobe.Request{
			Method:           method,
			Headers:          headers,
			MaxResponseBytes: statelessProbeResponseSize,
			SkipBody:         method == http.MethodGet,
		})
	}

	getResp, err := sendMethod(http.MethodGet)
	if err != nil {
		return CheckResult{Status: StatusInconclusive, Detail: "stateless GET probe failed"}
	}
	if statelessGETDrift(getResp) {
		findings = append(findings, cc.probeFinding(
			findingHTTPStatelessMethodDrift,
			"GET",
			"method_drift:GET",
			fmt.Sprintf("The stateless endpoint accepted GET with HTTP %d (Content-Type %q); 2026-07-28 requires HTTP 405.", getResp.StatusCode, getResp.Headers.Get("Content-Type")),
		))
	}

	deleteResp, err := sendMethod(http.MethodDelete)
	if err != nil {
		return CheckResult{Status: StatusInconclusive, Detail: "stateless DELETE probe failed"}
	}
	if deleteResp.StatusCode == http.StatusOK || deleteResp.StatusCode == http.StatusNoContent {
		findings = append(findings, cc.probeFinding(
			findingHTTPStatelessMethodDrift,
			"DELETE",
			"method_drift:DELETE",
			fmt.Sprintf("The stateless endpoint accepted DELETE with HTTP %d; 2026-07-28 requires HTTP 405.", deleteResp.StatusCode),
		))
	}

	spec := httpProbeRPCForEra(cc.Era)
	sessionResp, err := cc.doHTTPProbe(spec, httpProbeOptions{
		auth:       true,
		rawHeaders: [][2]string{{"Mcp-Session-Id", statelessProbeSessionID}},
		maxBytes:   statelessProbeResponseSize,
	})
	if err != nil {
		return CheckResult{Status: StatusInconclusive, Detail: "stateless session probe failed"}
	}
	echoed := hasNonEmptyHeader(sessionResp.Headers, "Mcp-Session-Id")
	sessionRejected := statelessSessionRejected(sessionResp)
	if echoed || sessionRejected {
		detail := ""
		switch {
		case echoed && sessionRejected:
			detail = "The stateless endpoint echoed Mcp-Session-Id and rejected the request as an unknown/invalid session."
		case echoed:
			detail = "The stateless endpoint echoed an Mcp-Session-Id response header."
		default:
			detail = fmt.Sprintf("The stateless endpoint rejected the injected Mcp-Session-Id as unknown or invalid (HTTP %d).", sessionResp.StatusCode)
		}
		findings = append(findings, cc.probeFinding(
			findingHTTPStatelessSessionHonored,
			spec.surface,
			"session_header_injection",
			detail,
		))
	} else if sessionResp.Truncated {
		return CheckResult{Status: StatusInconclusive, Detail: "truncated stateless session probe response"}
	}

	return CheckResult{Status: StatusCompleted, Findings: findings}
}

func statelessGETDrift(resp *rawprobe.Response) bool {
	if resp == nil {
		return false
	}
	if resp.StatusCode == http.StatusOK || resp.StatusCode == http.StatusAccepted {
		return true
	}
	return strings.Contains(strings.ToLower(resp.Headers.Get("Content-Type")), "text/event-stream")
}

func hasNonEmptyHeader(headers http.Header, name string) bool {
	for _, value := range headers.Values(name) {
		if strings.TrimSpace(value) != "" {
			return true
		}
	}
	return false
}

func statelessSessionRejected(resp *rawprobe.Response) bool {
	if resp == nil || (resp.StatusCode != http.StatusBadRequest && resp.StatusCode != http.StatusNotFound) {
		return false
	}
	text := string(resp.Body)
	if rpcResp, err := rawprobe.DecodeRPCResponse(resp.Body); err == nil && rpcResp.Error != nil {
		text += " " + rpcResp.Error.Message
	}
	lower := strings.ToLower(text)
	if !strings.Contains(lower, "session") {
		return false
	}
	for _, hint := range []string{"unknown", "invalid", "expired", "not found", "unrecognized", "no such", "missing"} {
		if strings.Contains(lower, hint) {
			return true
		}
	}
	return false
}

// CheckDualEraDrift implements HTTP-07: legacy /sse and /messages sibling
// paths on the target origin (and under the target's base directory) must not
// expose an active legacy endpoint without the authentication or Origin
// protections enforced on the primary MCP endpoint.
func CheckDualEraDrift(cc *CheckContext) CheckResult {
	if cc == nil || cc.Client == nil {
		return CheckResult{Status: StatusInconclusive, Detail: "missing probe context"}
	}
	rawTarget := probeTargetURL(cc)
	target, err := url.Parse(rawTarget)
	if err != nil || target.Scheme == "" || target.Host == "" {
		return CheckResult{Status: StatusInconclusive, Detail: "invalid target URL"}
	}
	spec := httpProbeRPCForEra(cc.Era)
	primaryOrigin := target.Scheme + "://" + target.Host

	authBaselineResp, err := cc.doHTTPProbe(spec, httpProbeOptions{
		origin:   &primaryOrigin,
		maxBytes: dnsProbeMaxResponseBytes,
	})
	if err != nil {
		return CheckResult{Status: StatusInconclusive, Detail: "legacy drift baseline probe failed"}
	}
	primaryAuthRequired := authBaselineResp.StatusCode == http.StatusUnauthorized

	badOrigin := badProbeOrigin
	originBaselineResp, err := cc.doHTTPProbe(spec, httpProbeOptions{
		auth:     true,
		origin:   &badOrigin,
		maxBytes: dnsProbeMaxResponseBytes,
	})
	if err != nil {
		return CheckResult{Status: StatusInconclusive, Detail: "legacy drift Origin baseline probe failed"}
	}
	primaryOriginProtected := originBaselineResp.StatusCode == http.StatusForbidden ||
		originBaselineResp.StatusCode == http.StatusMisdirectedRequest ||
		originBaselineResp.StatusCode == http.StatusBadRequest

	legacyBody, err := encodeProbeRPCRequest(httpProbeRPCForEra(model.Era20251125))
	if err != nil {
		return CheckResult{Status: StatusInconclusive, Detail: "legacy drift request encoding failed"}
	}
	ctx := checkContext(cc)
	probeSibling := func(siblingPath, origin string, useAuth bool) (*rawprobe.Response, error) {
		siblingURL := *target
		siblingURL.Path = siblingPath
		siblingURL.RawPath = ""
		siblingURL.RawQuery = ""
		siblingURL.Fragment = ""
		siblingURL.RawFragment = ""
		headers := http.Header{"Origin": []string{origin}}
		if useAuth && cc.TokenA != "" {
			headers.Set("Authorization", "Bearer "+cc.TokenA)
		}
		if strings.HasSuffix(siblingPath, "/sse") {
			headers.Set("Accept", "text/event-stream")
			return cc.Client.Do(ctx, rawprobe.Request{
				Method:           http.MethodGet,
				URL:              siblingURL.String(),
				Headers:          headers,
				MaxResponseBytes: statelessProbeResponseSize,
				SkipBody:         true,
			})
		}
		headers.Set("Content-Type", "application/json")
		headers.Set("Accept", "application/json, text/event-stream")
		return cc.Client.Do(ctx, rawprobe.Request{
			Method:           http.MethodPost,
			URL:              siblingURL.String(),
			Headers:          headers,
			Body:             legacyBody,
			MaxResponseBytes: statelessProbeResponseSize,
		})
	}

	var findings []model.Finding
	for _, siblingPath := range legacySiblingPaths(target.Path) {
		reasons := []string{}
		absent := false
		if primaryAuthRequired {
			resp, probeErr := probeSibling(siblingPath, primaryOrigin, false)
			if probeErr != nil {
				return CheckResult{Status: StatusInconclusive, Detail: "legacy drift unauthenticated sibling probe failed"}
			}
			absent = legacySiblingAbsent(resp)
			if !absent && legacySiblingActive(resp) {
				reasons = append(reasons, "missing authentication protection")
			}
		}
		if primaryOriginProtected && !absent {
			resp, probeErr := probeSibling(siblingPath, badProbeOrigin, true)
			if probeErr != nil {
				return CheckResult{Status: StatusInconclusive, Detail: "legacy drift sibling Origin probe failed"}
			}
			if !legacySiblingAbsent(resp) && legacySiblingActive(resp) {
				reasons = append(reasons, "missing Origin protection")
			}
		}
		if len(reasons) == 0 {
			continue
		}
		detail := fmt.Sprintf(
			"Legacy sibling endpoint %q remained active without matching primary protections (missing: %s; auth_required=%t origin_protected=%t).",
			siblingPath, strings.Join(reasons, ", "), primaryAuthRequired, primaryOriginProtected,
		)
		findings = append(findings, cc.probeFinding(
			findingHTTPLegacyEndpointDrift,
			siblingPath,
			"legacy_sibling_drift",
			detail,
		))
	}
	return CheckResult{Status: StatusCompleted, Findings: findings}
}

func legacySiblingAbsent(resp *rawprobe.Response) bool {
	if resp == nil {
		return false
	}
	switch resp.StatusCode {
	case http.StatusNotFound, http.StatusMethodNotAllowed, http.StatusGone:
		return true
	default:
		return false
	}
}

func legacySiblingActive(resp *rawprobe.Response) bool {
	if resp == nil {
		return false
	}
	if resp.StatusCode == http.StatusOK || resp.StatusCode == http.StatusAccepted {
		return true
	}
	return resp.StatusCode >= 200 && resp.StatusCode < 300 &&
		strings.Contains(strings.ToLower(resp.Headers.Get("Content-Type")), "text/event-stream")
}

func legacySiblingPaths(targetPath string) []string {
	paths := []string{"/sse", "/messages", "/messages/"}
	base := path.Dir(targetPath)
	if base != "." && base != "/" && base != "" {
		base = strings.TrimSuffix(base, "/")
		paths = append(paths, base+"/sse", base+"/messages/")
	}
	return slices.Compact(paths)
}
