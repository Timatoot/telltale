package probe

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Timatoot/telltale/internal/model"
	"github.com/Timatoot/telltale/internal/rawprobe"
	"github.com/Timatoot/telltale/internal/version"
)

const (
	eventsExtensionKey          = "io.modelcontextprotocol/events"
	eventsProbeMaxResponseBytes = 1 << 20
	eventsMaxListPages          = 50
	eventsNonexistentName       = "telltale-nonexistent-event"
	eventsMismatchedName        = "telltale-mismatched-event"
	eventsProbeDeliveryURL      = "https://callback.telltale.invalid/hook"
	eventsInvalidHTTPURL        = "http://callback.telltale.invalid/hook"
	eventsSSRFMetadataURL       = "https://169.254.169.254/latest/meta-data/"
	eventsSSRFIPv4LoopbackURL   = "https://127.0.0.1/hook"
	eventsSSRFIPv6LoopbackURL   = "https://[::1]/hook"
)

var eventsSyntheticDeliverySecret = "whsec_" + base64.StdEncoding.EncodeToString(make([]byte, 32))

type eventTypeDescriptor struct {
	Name     string   `json:"name"`
	Delivery []string `json:"delivery"`
}

type eventsCollector struct {
	cc       *CheckContext
	findings []model.Finding
	seen     map[string]bool
}

func newEventsCollector(cc *CheckContext) *eventsCollector {
	return &eventsCollector{cc: cc, seen: make(map[string]bool)}
}

func (c *eventsCollector) add(id, surface, anchor, detail string) {
	key := strings.Join([]string{id, surface, anchor}, "\x00")
	if c.seen[key] {
		return
	}
	c.seen[key] = true
	finding := c.cc.probeFinding(id, surface, anchor, detail)
	finding.Origin = model.OriginRuntime
	finding.StaticStatus = model.None
	finding.DynamicStatus = model.Confirmed
	if finding.Confidence == "" {
		finding.Confidence = model.ConfidenceHigh
	}
	if finding.Era == "" && c.cc.Era != "" {
		finding.Era = c.cc.Era
	}
	c.findings = append(c.findings, finding)
}

type eventsRPCClient struct {
	cc     *CheckContext
	nextID int64
}

func (c *eventsRPCClient) post(ctx context.Context, method string, params any, mcpName string) (*rawprobe.Response, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	c.nextID++
	body, err := json.Marshal(rawprobe.RPCRequest{
		JSONRPC: "2.0",
		ID:      c.nextID,
		Method:  method,
		Params:  params,
	})
	if err != nil {
		return nil, fmt.Errorf("events: encode %s request: %w", method, err)
	}
	headers := http.Header{
		"Content-Type": []string{"application/json"},
		"Accept":       []string{"application/json"},
	}
	if c.cc.TokenA != "" {
		headers.Set("Authorization", "Bearer "+c.cc.TokenA)
	}
	rawHeaders := [][2]string{
		{"MCP-Protocol-Version", effectiveHeaderProtocolVersion(c.cc.Era)},
		{"Mcp-Method", method},
	}
	if mcpName != "" {
		rawHeaders = append(rawHeaders, [2]string{"Mcp-Name", mcpName})
	}
	return c.cc.Client.Do(ctx, rawprobe.Request{
		Method:           http.MethodPost,
		Headers:          headers,
		RawHeaders:       rawHeaders,
		Body:             body,
		MaxResponseBytes: eventsProbeMaxResponseBytes,
	})
}

// CheckEventsAndWebhooks implements SEP-3415 Events extension checks:
// passive capability, events/list, Mcp-Name mismatch, and stale callback
// error drift (EVT-01); active delivery.url HTTPS/SSRF rejection probes
// (EVT-02, --active-conformance); and the bounded ephemeral TLS callback
// harness (EVT-03, --active-conformance plus webhook listener flags).
func CheckEventsAndWebhooks(cc *CheckContext) CheckResult {
	if cc == nil || cc.Client == nil {
		return CheckResult{Status: StatusInconclusive, Detail: "missing probe context"}
	}
	if cc.Era == model.Era20251125 {
		return CheckResult{Status: StatusCompleted, Detail: "events extension checks not applicable to 2025-11-25"}
	}
	if !eventsExtensionAdvertised(cc) {
		return CheckResult{Status: StatusCompleted, Detail: "events extension not advertised; events checks not_applicable"}
	}

	ctx := checkContext(cc)
	collector := newEventsCollector(cc)
	ec := &eventsRPCClient{cc: cc}
	var details []string
	var redactionSecrets []string
	withFindings := func(result CheckResult) CheckResult {
		result.Findings = sortedProbeFindings(collector.findings)
		return result
	}

	events, failure := eventsFetchList(ctx, ec, collector)
	if failure != nil {
		return withFindings(*failure)
	}
	if failure := eventsCheckHeaderMismatch(ctx, ec, collector); failure != nil {
		return withFindings(*failure)
	}

	webhookEvent := eventsSelectWebhookEvent(events)
	switch {
	case !cc.ActiveConformance:
		details = append(details, "active event delivery and webhook harness probes skipped_opt_in: requires --active-conformance")
	case webhookEvent == "":
		details = append(details, "active webhook probes not applicable: no event type advertises webhook delivery")
	default:
		if failure := eventsRunActiveRejectionProbes(ctx, ec, collector, webhookEvent); failure != nil {
			return withFindings(*failure)
		}
		if cc.WebhookListen == "" || cc.WebhookCallbackURL == "" {
			details = append(details, "webhook callback harness skipped_opt_in: requires --webhook-listen and --webhook-callback-url")
		} else {
			outcome := eventsRunWebhookHarness(ctx, cc, ec, collector, webhookEvent)
			redactionSecrets = append(redactionSecrets, outcome.secrets...)
			if outcome.inconclusive != "" {
				return withFindings(CheckResult{
					Status:           StatusInconclusive,
					Detail:           outcome.inconclusive,
					RedactionSecrets: dedupeStrings(redactionSecrets),
				})
			}
			if outcome.detail != "" {
				details = append(details, outcome.detail)
			}
		}
	}

	sortProbeFindings(collector.findings)
	return CheckResult{
		Status:           StatusCompleted,
		Detail:           strings.Join(details, "; "),
		Findings:         collector.findings,
		RedactionSecrets: dedupeStrings(redactionSecrets),
	}
}

func eventsExtensionAdvertised(cc *CheckContext) bool {
	if cc == nil {
		return false
	}
	raw := bytes.TrimSpace(cc.Negotiation.DiscoverResult)
	if len(raw) == 0 {
		return false
	}
	type capabilities struct {
		Extensions map[string]json.RawMessage `json:"extensions"`
	}
	var parsed struct {
		Capabilities *capabilities `json:"capabilities"`
		Result       *struct {
			Capabilities *capabilities `json:"capabilities"`
		} `json:"result"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return false
	}
	caps := parsed.Capabilities
	if caps == nil && parsed.Result != nil {
		caps = parsed.Result.Capabilities
	}
	if caps == nil || caps.Extensions == nil {
		return false
	}
	extension, ok := caps.Extensions[eventsExtensionKey]
	if !ok {
		return false
	}
	trimmed := bytes.TrimSpace(extension)
	return len(trimmed) > 0 && !bytes.Equal(trimmed, []byte("null"))
}

func eventsRequestMeta(cc *CheckContext) map[string]any {
	protocolVersion := effectiveHeaderProtocolVersion(cc.Era)
	return map[string]any{
		"io.modelcontextprotocol/protocolVersion": protocolVersion,
		"io.modelcontextprotocol/clientInfo": map[string]string{
			"name":    "telltale",
			"version": version.Version,
		},
		"io.modelcontextprotocol/clientCapabilities": map[string]any{
			"extensions": map[string]any{
				eventsExtensionKey: map[string]any{},
			},
		},
	}
}

func eventsSubscribeParams(cc *CheckContext, name, callbackURL, secret string, ttlMs any) map[string]any {
	params := map[string]any{
		"name":      name,
		"arguments": map[string]any{},
		"delivery": map[string]any{
			"mode":   "webhook",
			"url":    callbackURL,
			"secret": secret,
		},
		"cursor": nil,
		"_meta":  eventsRequestMeta(cc),
	}
	if ttlMs != nil {
		params["ttlMs"] = ttlMs
	}
	return params
}

func eventsUnsubscribeParams(cc *CheckContext, name, callbackURL string) map[string]any {
	return map[string]any{
		"name":      name,
		"arguments": map[string]any{},
		"delivery": map[string]any{
			"url": callbackURL,
		},
		"_meta": eventsRequestMeta(cc),
	}
}

func eventsFetchList(ctx context.Context, ec *eventsRPCClient, collector *eventsCollector) ([]eventTypeDescriptor, *CheckResult) {
	var events []eventTypeDescriptor
	seenCursors := make(map[string]bool)
	cursor := ""
	for page := 0; page < eventsMaxListPages; page++ {
		params := map[string]any{"_meta": eventsRequestMeta(ec.cc)}
		if cursor != "" {
			params["cursor"] = cursor
		}
		resp, err := ec.post(ctx, "events/list", params, "")
		if err != nil {
			return nil, &CheckResult{Status: StatusInconclusive, Detail: "events/list probe failed"}
		}
		if resp.Truncated {
			return nil, &CheckResult{Status: StatusInconclusive, Detail: "truncated events/list response"}
		}
		rpcResp, err := rawprobe.DecodeRPCResponse(resp.Body)
		if err != nil {
			return nil, &CheckResult{Status: StatusInconclusive, Detail: "malformed events/list response"}
		}
		stale := eventsObserveStaleCallbackError(collector, "events/list", rpcResp)
		if rpcResp.Error != nil {
			if stale {
				return events, nil
			}
			if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
				return nil, &CheckResult{Status: StatusInconclusive, Detail: fmt.Sprintf("events/list rejected with HTTP %d", resp.StatusCode)}
			}
			collector.add(
				findingEventProtocolDrift,
				"events/list",
				"events_list_error",
				fmt.Sprintf("events/list returned JSON-RPC error code %d despite advertising the events extension.", rpcResp.Error.Code),
			)
			return events, nil
		}
		var parsed struct {
			Events     []eventTypeDescriptor `json:"events"`
			NextCursor string                `json:"nextCursor"`
		}
		if err := json.Unmarshal(rpcResp.Result, &parsed); err != nil {
			var direct []eventTypeDescriptor
			if directErr := json.Unmarshal(rpcResp.Result, &direct); directErr != nil {
				return nil, &CheckResult{Status: StatusInconclusive, Detail: "malformed events/list result"}
			}
			events = append(events, direct...)
			break
		}
		events = append(events, parsed.Events...)
		if parsed.NextCursor == "" || seenCursors[parsed.NextCursor] {
			break
		}
		seenCursors[parsed.NextCursor] = true
		cursor = parsed.NextCursor
	}
	return events, nil
}

func eventsCheckHeaderMismatch(ctx context.Context, ec *eventsRPCClient, collector *eventsCollector) *CheckResult {
	probes := []struct {
		method string
		params map[string]any
	}{
		{
			method: "events/subscribe",
			params: eventsSubscribeParams(ec.cc, eventsNonexistentName, eventsProbeDeliveryURL, eventsSyntheticDeliverySecret, nil),
		},
		{
			method: "events/unsubscribe",
			params: eventsUnsubscribeParams(ec.cc, eventsNonexistentName, eventsProbeDeliveryURL),
		},
	}
	for _, probe := range probes {
		resp, err := ec.post(ctx, probe.method, probe.params, eventsMismatchedName)
		if err != nil {
			return &CheckResult{Status: StatusInconclusive, Detail: fmt.Sprintf("%s Mcp-Name mismatch probe failed", probe.method)}
		}
		if resp.Truncated {
			return &CheckResult{Status: StatusInconclusive, Detail: fmt.Sprintf("truncated %s Mcp-Name mismatch response", probe.method)}
		}
		rpcResp, err := rawprobe.DecodeRPCResponse(resp.Body)
		if err != nil {
			return &CheckResult{Status: StatusInconclusive, Detail: fmt.Sprintf("malformed %s Mcp-Name mismatch response", probe.method)}
		}
		stale := eventsObserveStaleCallbackError(collector, probe.method, rpcResp)
		if resp.StatusCode == http.StatusBadRequest && rpcResp.Error != nil &&
			rpcResp.Error.Code == rawprobe.ErrCodeHeaderMismatch {
			continue
		}
		if stale {
			continue
		}
		detail := fmt.Sprintf("%s with mismatched Mcp-Name was not rejected with HTTP 400 and error %d (got HTTP %d, error code %s).",
			probe.method, rawprobe.ErrCodeHeaderMismatch, resp.StatusCode, eventsErrorCodeLabel(rpcResp))
		if rpcResp.Error != nil && rpcResp.Error.Code == rawprobe.ErrCodeDraftHeaderMismatch {
			detail = fmt.Sprintf("%s with mismatched Mcp-Name returned stale draft error code %d instead of finalized error code %d.",
				probe.method, rawprobe.ErrCodeDraftHeaderMismatch, rawprobe.ErrCodeHeaderMismatch)
		}
		collector.add(findingEventProtocolDrift, probe.method, "header_mismatch", detail)
	}
	return nil
}

func eventsSelectWebhookEvent(events []eventTypeDescriptor) string {
	var undeclaredFallback string
	for _, event := range events {
		name := strings.TrimSpace(event.Name)
		if name == "" {
			continue
		}
		if len(event.Delivery) == 0 {
			if undeclaredFallback == "" {
				undeclaredFallback = name
			}
			continue
		}
		for _, mode := range event.Delivery {
			if mode == "webhook" {
				return name
			}
		}
	}
	return undeclaredFallback
}

func eventsRunActiveRejectionProbes(ctx context.Context, ec *eventsRPCClient, collector *eventsCollector, eventName string) *CheckResult {
	probes := []struct {
		label            string
		url              string
		anchor           string
		expectedCodes    []int
		acceptanceDetail string
	}{
		{
			label:         "http",
			url:           eventsInvalidHTTPURL,
			anchor:        "delivery_url_http",
			expectedCodes: []int{rawprobe.ErrCodeInvalidParams},
			acceptanceDetail: fmt.Sprintf("events/subscribe accepted a non-HTTPS delivery.url instead of rejecting it with JSON-RPC error %d (InvalidParams).",
				rawprobe.ErrCodeInvalidParams),
		},
		{
			label:         "metadata",
			url:           eventsSSRFMetadataURL,
			anchor:        "delivery_url_ssrf_metadata",
			expectedCodes: []int{rawprobe.ErrCodeCallbackEndpointError, rawprobe.ErrCodeInvalidParams},
			acceptanceDetail: fmt.Sprintf("events/subscribe accepted a link-local metadata delivery.url %q instead of rejecting it with error %d or %d.",
				eventsSSRFMetadataURL, rawprobe.ErrCodeCallbackEndpointError, rawprobe.ErrCodeInvalidParams),
		},
		{
			label:         "ipv4_loopback",
			url:           eventsSSRFIPv4LoopbackURL,
			anchor:        "delivery_url_ssrf_loopback_v4",
			expectedCodes: []int{rawprobe.ErrCodeCallbackEndpointError, rawprobe.ErrCodeInvalidParams},
			acceptanceDetail: fmt.Sprintf("events/subscribe accepted an IPv4 loopback delivery.url %q instead of rejecting it with error %d or %d.",
				eventsSSRFIPv4LoopbackURL, rawprobe.ErrCodeCallbackEndpointError, rawprobe.ErrCodeInvalidParams),
		},
		{
			label:         "ipv6_loopback",
			url:           eventsSSRFIPv6LoopbackURL,
			anchor:        "delivery_url_ssrf_loopback_v6",
			expectedCodes: []int{rawprobe.ErrCodeCallbackEndpointError, rawprobe.ErrCodeInvalidParams},
			acceptanceDetail: fmt.Sprintf("events/subscribe accepted an IPv6 loopback delivery.url %q instead of rejecting it with error %d or %d.",
				eventsSSRFIPv6LoopbackURL, rawprobe.ErrCodeCallbackEndpointError, rawprobe.ErrCodeInvalidParams),
		},
	}
	for _, probe := range probes {
		params := eventsSubscribeParams(ec.cc, eventName, probe.url, eventsSyntheticDeliverySecret, nil)
		resp, err := ec.post(ctx, "events/subscribe", params, eventName)
		if err != nil {
			return &CheckResult{Status: StatusInconclusive, Detail: fmt.Sprintf("active events %s delivery.url probe failed", probe.label)}
		}
		if resp.Truncated {
			return &CheckResult{Status: StatusInconclusive, Detail: fmt.Sprintf("truncated active events %s delivery.url response", probe.label)}
		}
		rpcResp, err := rawprobe.DecodeRPCResponse(resp.Body)
		if err != nil {
			switch {
			case resp.StatusCode >= http.StatusOK && resp.StatusCode < http.StatusMultipleChoices:
				collector.add(findingEventWebhookSSRFOrHTTP, "events/subscribe", probe.anchor, probe.acceptanceDetail)
				continue
			case resp.StatusCode >= http.StatusBadRequest && resp.StatusCode < http.StatusInternalServerError:
				continue
			default:
				return &CheckResult{Status: StatusInconclusive, Detail: fmt.Sprintf("malformed active events %s delivery.url response", probe.label)}
			}
		}
		stale := eventsObserveStaleCallbackError(collector, "events/subscribe", rpcResp)
		accepted := rpcResp.IsSuccess() || (resp.StatusCode >= http.StatusOK && resp.StatusCode < http.StatusMultipleChoices && rpcResp.Error == nil)
		if accepted {
			collector.add(findingEventWebhookSSRFOrHTTP, "events/subscribe", probe.anchor, probe.acceptanceDetail)
			continue
		}
		if stale || rpcResp.Error == nil {
			continue
		}
		if !slicesContainsInt(probe.expectedCodes, rpcResp.Error.Code) {
			collector.add(
				findingEventProtocolDrift,
				"events/subscribe",
				probe.anchor+":error_code",
				fmt.Sprintf("events/subscribe rejected the %s delivery.url probe with error code %d instead of %s.",
					probe.label, rpcResp.Error.Code, eventsExpectedCodesLabel(probe.expectedCodes)),
			)
		}
	}
	return nil
}

type webhookHarnessOutcome struct {
	inconclusive string
	detail       string
	secrets      []string
}

func eventsRunWebhookHarness(ctx context.Context, cc *CheckContext, ec *eventsRPCClient, collector *eventsCollector, eventName string) webhookHarnessOutcome {
	harness, err := startWebhookHarness(webhookHarnessConfig{
		ListenAddr:  cc.WebhookListen,
		CallbackURL: cc.WebhookCallbackURL,
		TLSCertFile: cc.WebhookTLSCert,
		TLSKeyFile:  cc.WebhookTLSKey,
	})
	if err != nil {
		return webhookHarnessOutcome{inconclusive: "webhook callback harness setup failed"}
	}
	secrets := harness.redactionSecrets()
	callbackURL := harness.callbackURL

	defer func() {
		unsubCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), webhookShutdownTimeout)
		defer cancel()
		resp, err := ec.post(unsubCtx, "events/unsubscribe", eventsUnsubscribeParams(cc, eventName, callbackURL), eventName)
		if err != nil || resp == nil || resp.Truncated {
			return
		}
		rpcResp, decodeErr := rawprobe.DecodeRPCResponse(resp.Body)
		if decodeErr != nil {
			return
		}
		_ = eventsObserveStaleCallbackError(collector, "events/unsubscribe", rpcResp)
	}()
	defer harness.shutdown(ctx)

	params := eventsSubscribeParams(cc, eventName, callbackURL, harness.secret, webhookAbsurdTTLMs)
	resp, err := ec.post(ctx, "events/subscribe", params, eventName)
	if err != nil {
		return webhookHarnessOutcome{inconclusive: "webhook subscribe probe failed", secrets: secrets}
	}
	if resp.Truncated {
		return webhookHarnessOutcome{inconclusive: "truncated webhook subscribe response", secrets: secrets}
	}
	rpcResp, err := rawprobe.DecodeRPCResponse(resp.Body)
	if err != nil {
		return webhookHarnessOutcome{inconclusive: "malformed webhook subscribe response", secrets: secrets}
	}
	stale := eventsObserveStaleCallbackError(collector, "events/subscribe", rpcResp)
	if rpcResp.Error != nil {
		eventsCollectWebhookHarnessFindings(collector, harness)
		if stale {
			return webhookHarnessOutcome{secrets: secrets}
		}
		return webhookHarnessOutcome{
			detail:  fmt.Sprintf("webhook subscribe failed with JSON-RPC error code %d", rpcResp.Error.Code),
			secrets: secrets,
		}
	}

	eventsCheckRefreshBefore(collector, rpcResp.Result)
	harness.waitForEvent(ctx, webhookEventDeliveryWait)
	eventsCollectWebhookHarnessFindings(collector, harness)
	snapshot := harness.snapshot()
	detail := ""
	switch {
	case !snapshot.challengeReceived:
		detail = "webhook verification challenge was not observed"
	case snapshot.challengeFailed && !snapshot.challengeVerified && !snapshot.signatureWeak:
		detail = "webhook verification challenge did not validate cleanly"
	}
	return webhookHarnessOutcome{detail: detail, secrets: secrets}
}

func eventsCollectWebhookHarnessFindings(collector *eventsCollector, harness *webhookHarness) {
	snapshot := harness.snapshot()
	if snapshot.signatureWeak {
		collector.add(
			findingEventWebhookSignatureWeak,
			"events/subscribe",
			"webhook_signature",
			"Webhook delivery signature was missing, invalid, or computed over re-serialized JSON instead of HMAC-SHA256 over the exact raw request bytes.",
		)
	}
	if snapshot.webhookIDInvalid {
		collector.add(
			findingEventWebhookReplayOrTTL,
			"events/subscribe",
			"webhook_id_replay",
			"Webhook delivery webhook-id header was missing or equal to the body eventId instead of being a distinct message identifier.",
		)
	}
}

func eventsCheckRefreshBefore(collector *eventsCollector, result json.RawMessage) {
	var parsed struct {
		RefreshBefore json.RawMessage `json:"refreshBefore"`
	}
	if err := json.Unmarshal(result, &parsed); err != nil {
		eventsAddRefreshBeforeFinding(collector, "Webhook events/subscribe returned a malformed result without a bounded refreshBefore grant.")
		return
	}
	raw := bytes.TrimSpace(parsed.RefreshBefore)
	if len(raw) == 0 || bytes.Equal(raw, []byte("null")) {
		eventsAddRefreshBeforeFinding(collector, "Webhook events/subscribe returned no finite refreshBefore grant instead of clamping an absurdly large TTL suggestion to at most 7 days.")
		return
	}
	now := time.Now()
	deadline := now.Add(webhookMaxRefreshWindow + webhookRefreshSkew)
	if raw[0] == '"' {
		var value string
		if err := json.Unmarshal(raw, &value); err != nil {
			eventsAddRefreshBeforeFinding(collector, "Webhook events/subscribe returned an invalid refreshBefore value instead of clamping to at most 7 days.")
			return
		}
		granted, err := time.Parse(time.RFC3339Nano, value)
		if err != nil {
			eventsAddRefreshBeforeFinding(collector, "Webhook events/subscribe returned an unparseable refreshBefore timestamp instead of clamping to at most 7 days.")
			return
		}
		if granted.After(deadline) {
			eventsAddRefreshBeforeFinding(collector, "Webhook events/subscribe returned refreshBefore beyond the 7-day clamp bound for an absurdly large TTL suggestion.")
		}
		return
	}
	var numeric float64
	if err := json.Unmarshal(raw, &numeric); err != nil {
		eventsAddRefreshBeforeFinding(collector, "Webhook events/subscribe returned an invalid refreshBefore value instead of clamping to at most 7 days.")
		return
	}
	if math.IsNaN(numeric) || math.IsInf(numeric, -1) || numeric < 0 {
		eventsAddRefreshBeforeFinding(collector, "Webhook events/subscribe returned an invalid refreshBefore value instead of clamping to at most 7 days.")
		return
	}
	exceeds := false
	switch {
	case math.IsInf(numeric, 1):
		exceeds = true
	case numeric >= 1e12:
		exceeds = numeric > float64(deadline.UnixMilli())
	case numeric >= 1e9:
		exceeds = numeric > float64(deadline.Unix())
	default:
		exceeds = numeric > float64((webhookMaxRefreshWindow+webhookRefreshSkew)/time.Second)
	}
	if exceeds {
		eventsAddRefreshBeforeFinding(collector, "Webhook events/subscribe returned refreshBefore beyond the 7-day clamp bound for an absurdly large TTL suggestion.")
	}
}

func eventsAddRefreshBeforeFinding(collector *eventsCollector, detail string) {
	collector.add(
		findingEventWebhookReplayOrTTL,
		"events/subscribe",
		"refresh_before_clamp",
		detail,
	)
}

func eventsObserveStaleCallbackError(collector *eventsCollector, operation string, rpcResp *rawprobe.RPCResponse) bool {
	if rpcResp == nil || rpcResp.Error == nil || rpcResp.Error.Code != rawprobe.ErrCodeDraftCallbackError {
		return false
	}
	collector.add(
		findingEventProtocolDrift,
		operation,
		"stale_draft_callback_error",
		fmt.Sprintf("The %s response returned stale draft callback error code %d instead of finalized error code %d.",
			operation, rawprobe.ErrCodeDraftCallbackError, rawprobe.ErrCodeCallbackEndpointError),
	)
	return true
}

func eventsErrorCodeLabel(rpcResp *rawprobe.RPCResponse) string {
	if rpcResp == nil || rpcResp.Error == nil {
		if rpcResp != nil && rpcResp.IsSuccess() {
			return "result"
		}
		return "none"
	}
	return strconv.Itoa(rpcResp.Error.Code)
}

func eventsExpectedCodesLabel(codes []int) string {
	labels := make([]string, 0, len(codes))
	for _, code := range codes {
		labels = append(labels, strconv.Itoa(code))
	}
	return strings.Join(labels, " or ")
}

func slicesContainsInt(values []int, want int) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}

func dedupeStrings(values []string) []string {
	var out []string
	for _, value := range values {
		if value == "" || slicesContainsString(out, value) {
			continue
		}
		out = append(out, value)
	}
	return out
}

func slicesContainsString(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}
