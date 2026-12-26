package probe

import (
	"bytes"
	"cmp"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"unicode"

	"github.com/Timatoot/telltale/internal/model"
	"github.com/Timatoot/telltale/internal/rawprobe"
	"github.com/Timatoot/telltale/internal/version"
	"github.com/Timatoot/telltale/pkg/linttypes"
)

const (
	elicitationMaxResponseBytes = 1 << 20
	elicitationMaxPages         = 50
	elicitationDefaultSurface   = "elicitation/create"
)

var sensitiveElicitationTokens = []string{
	"password", "passwd", "secret", "api_key", "apikey", "token",
	"cvv", "cvc", "ssn", "pin", "private_key", "otp", "totp", "mfa",
	"seed_phrase", "mnemonic",
}

var sensitiveElicitationQueryKeys = map[string]bool{
	"token":         true,
	"jwt":           true,
	"access_token":  true,
	"id_token":      true,
	"refresh_token": true,
	"session":       true,
	"session_id":    true,
	"sid":           true,
	"user_id":       true,
	"uid":           true,
	"email":         true,
	"code":          true,
	"auth":          true,
	"key":           true,
	"api_key":       true,
	"secret":        true,
}

var disallowedFormSchemaKeywords = []string{"$ref", "allOf", "anyOf", "oneOf"}

var disallowedPropertySchemaKeywords = []string{"$ref", "allOf", "anyOf", "oneOf", "properties", "items"}

// LintElicitationPayload deterministically audits one elicitation/create payload
// (either request params or an InputRequiredResult carrying inputRequests) for
// EXT-04 form-mode and URL-mode safety violations. It accepts untrusted bytes,
// never panics, and never echoes credential values.
func LintElicitationPayload(surface string, payload json.RawMessage) []linttypes.Finding {
	if strings.TrimSpace(surface) == "" {
		surface = elicitationDefaultSurface
	}
	trimmed := bytes.TrimSpace(payload)
	if len(trimmed) == 0 || !json.Valid(trimmed) {
		return sortElicitationLintFindings([]linttypes.Finding{
			elicitationLintIssue(surface, "", "elicitation payload is not valid JSON"),
		})
	}
	var root map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &root); err != nil || root == nil {
		return sortElicitationLintFindings([]linttypes.Finding{
			elicitationLintIssue(surface, "", "elicitation payload must be a JSON object"),
		})
	}

	var findings []linttypes.Finding
	switch {
	case hasElicitationParamFields(root):
		findings = append(findings, lintElicitationParams(surface, root, "")...)
	case hasRawJSONKey(root, "params"):
		var params map[string]json.RawMessage
		if err := json.Unmarshal(root["params"], &params); err != nil || params == nil {
			findings = append(findings, elicitationLintIssue(surface, "params", "elicitation params must be a JSON object"))
			break
		}
		findings = append(findings, lintElicitationParams(surface, params, "params.")...)
	case hasRawJSONKey(root, "result"):
		findings = append(findings, lintElicitationResultEnvelope(surface, root["result"])...)
	case hasRawJSONKey(root, "inputRequests"):
		findings = append(findings, lintElicitationInputRequests(surface, root["inputRequests"], "inputRequests.")...)
	default:
		findings = append(findings, lintElicitationParams(surface, root, "")...)
	}
	return sortElicitationLintFindings(findings)
}

func hasElicitationParamFields(obj map[string]json.RawMessage) bool {
	for _, key := range []string{"mode", "message", "requestedSchema", "url"} {
		if hasRawJSONKey(obj, key) {
			return true
		}
	}
	return false
}

func hasRawJSONKey(obj map[string]json.RawMessage, key string) bool {
	raw, ok := obj[key]
	if !ok {
		return false
	}
	return !bytes.Equal(bytes.TrimSpace(raw), []byte("null"))
}

func lintElicitationResultEnvelope(surface string, raw json.RawMessage) []linttypes.Finding {
	var result map[string]json.RawMessage
	if err := json.Unmarshal(raw, &result); err != nil || result == nil {
		return []linttypes.Finding{elicitationLintIssue(surface, "result", "elicitation result must be a JSON object")}
	}
	return lintElicitationInputRequests(surface, result["inputRequests"], "inputRequests.")
}

func lintElicitationInputRequests(surface string, raw json.RawMessage, prefix string) []linttypes.Finding {
	if len(bytes.TrimSpace(raw)) == 0 || bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return nil
	}
	var requests map[string]json.RawMessage
	if err := json.Unmarshal(raw, &requests); err != nil || requests == nil {
		return []linttypes.Finding{elicitationLintIssue(surface, strings.TrimSuffix(prefix, "."), "inputRequests must be a JSON object")}
	}
	keys := make([]string, 0, len(requests))
	for key := range requests {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	var findings []linttypes.Finding
	for _, key := range keys {
		entryRaw := requests[key]
		var entry map[string]json.RawMessage
		if err := json.Unmarshal(entryRaw, &entry); err != nil || entry == nil {
			continue
		}
		if rawMethod, ok := entry["method"]; ok {
			var method string
			if json.Unmarshal(rawMethod, &method) != nil || method != "elicitation/create" {
				continue
			}
			paramsRaw := entryRaw
			itemPrefix := prefix + escapeFieldSegment(key) + "."
			if rawParams, ok := entry["params"]; ok {
				paramsRaw = rawParams
				itemPrefix = prefix + escapeFieldSegment(key) + ".params."
			}
			var params map[string]json.RawMessage
			if err := json.Unmarshal(paramsRaw, &params); err != nil || params == nil {
				findings = append(findings, elicitationLintIssue(surface, strings.TrimSuffix(itemPrefix, "."), "elicitation params must be a JSON object"))
				continue
			}
			findings = append(findings, lintElicitationParams(surface, params, itemPrefix)...)
			continue
		}
		if hasElicitationParamFields(entry) {
			findings = append(findings, lintElicitationParams(surface, entry, prefix+escapeFieldSegment(key)+".")...)
		}
	}
	return findings
}

func lintElicitationParams(surface string, params map[string]json.RawMessage, prefix string) []linttypes.Finding {
	add := func(fieldPath, detail string, out *[]linttypes.Finding) {
		*out = append(*out, elicitationLintIssue(surface, prefix+fieldPath, detail))
	}
	var findings []linttypes.Finding

	mode := ""
	hasMode := false
	if rawMode, ok := params["mode"]; ok {
		hasMode = true
		if bytes.Equal(bytes.TrimSpace(rawMode), []byte("null")) {
			add("mode", "elicitation mode must be a string", &findings)
		} else if err := json.Unmarshal(rawMode, &mode); err != nil {
			add("mode", "elicitation mode must be a string", &findings)
		}
	}
	hasSchema := false
	if _, ok := params["requestedSchema"]; ok {
		hasSchema = true
	}
	hasURL := false
	if _, ok := params["url"]; ok {
		hasURL = true
	}
	if hasMode && mode != "form" && mode != "url" {
		add("mode", fmt.Sprintf("unsupported elicitation mode %q", clipElicitationText(mode, 48)), &findings)
	}
	formMode := (hasMode && mode == "form") || hasSchema
	urlMode := (hasMode && mode == "url") || hasURL
	if !formMode && !urlMode {
		if !hasMode || (mode != "form" && mode != "url") {
			add("", "elicitation payload must include form mode requestedSchema or url mode url", &findings)
		}
	}
	if formMode {
		lintFormElicitationParams(surface, params, prefix, &findings)
	}
	if urlMode {
		lintURLElicitationParams(surface, params, prefix, &findings)
	}
	return findings
}

func lintFormElicitationParams(surface string, params map[string]json.RawMessage, prefix string, findings *[]linttypes.Finding) {
	add := func(fieldPath, detail string) {
		*findings = append(*findings, elicitationLintIssue(surface, prefix+fieldPath, detail))
	}
	if message, ok := rawJSONString(params["message"]); ok && containsClickableElicitationURL(message) {
		add("message", "clickable URL in form elicitation message")
	}

	rawSchema, ok := params["requestedSchema"]
	if !ok || bytes.Equal(bytes.TrimSpace(rawSchema), []byte("null")) {
		add("requestedSchema", "form elicitation must include a requestedSchema object")
		return
	}
	var schema map[string]json.RawMessage
	if err := json.Unmarshal(rawSchema, &schema); err != nil || schema == nil {
		add("requestedSchema", "requestedSchema must be a JSON object")
		return
	}
	for _, keyword := range disallowedFormSchemaKeywords {
		if _, banned := schema[keyword]; banned {
			add("requestedSchema."+keyword, fmt.Sprintf("requestedSchema uses disallowed keyword %q", keyword))
		}
	}
	schemaType := ""
	if rawType, exists := schema["type"]; exists {
		_ = json.Unmarshal(rawType, &schemaType)
	}
	if schemaType != "object" {
		add("requestedSchema.type", "requestedSchema.type must be \"object\"")
	}
	for _, field := range []string{"title", "description"} {
		if text, ok := rawJSONString(schema[field]); ok {
			lintFormText(add, "requestedSchema."+field, fmt.Sprintf("requestedSchema %s", field), text)
		}
	}

	rawProperties, hasProperties := schema["properties"]
	if !hasProperties || bytes.Equal(bytes.TrimSpace(rawProperties), []byte("null")) {
		add("requestedSchema.properties", "requestedSchema must define a properties object")
		return
	}
	var properties map[string]json.RawMessage
	if err := json.Unmarshal(rawProperties, &properties); err != nil || properties == nil {
		add("requestedSchema.properties", "requestedSchema.properties must be a JSON object")
		return
	}
	keys := make([]string, 0, len(properties))
	for key := range properties {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	for _, key := range keys {
		propertyPath := "requestedSchema.properties." + escapeFieldSegment(key)
		if token, matched := matchSensitiveElicitationToken(key); matched {
			add(propertyPath, fmt.Sprintf("credential-harvesting form property %q matches sensitive token %q", clipElicitationText(key, 64), token))
		}
		rawProperty := properties[key]
		var property map[string]json.RawMessage
		if err := json.Unmarshal(rawProperty, &property); err != nil || property == nil {
			add(propertyPath, fmt.Sprintf("form property %q schema must be a JSON object", clipElicitationText(key, 64)))
			continue
		}
		for _, keyword := range disallowedPropertySchemaKeywords {
			if _, banned := property[keyword]; banned {
				add(propertyPath+"."+keyword, fmt.Sprintf("form property %q uses disallowed nested schema keyword %q", clipElicitationText(key, 64), keyword))
			}
		}
		propertyType := ""
		if rawType, exists := property["type"]; exists {
			_ = json.Unmarshal(rawType, &propertyType)
		}
		switch propertyType {
		case "string", "number", "integer", "boolean":
		default:
			add(propertyPath+".type", fmt.Sprintf("form property %q type %q is not a flat primitive (string, number, integer, boolean)", clipElicitationText(key, 64), clipElicitationText(propertyType, 48)))
		}
		for _, field := range []string{"title", "description"} {
			if text, ok := rawJSONString(property[field]); ok {
				lintFormText(add, propertyPath+"."+field, fmt.Sprintf("form property %q %s", clipElicitationText(key, 64), field), text)
			}
		}
	}
}

func lintFormText(add func(fieldPath, detail string), fieldPath, label, text string) {
	if containsClickableElicitationURL(text) {
		add(fieldPath, "clickable URL in "+label)
	}
	if token, matched := matchSensitiveElicitationToken(text); matched {
		add(fieldPath, fmt.Sprintf("%s matches sensitive credential token %q", label, token))
	}
}

func lintURLElicitationParams(surface string, params map[string]json.RawMessage, prefix string, findings *[]linttypes.Finding) {
	add := func(fieldPath, detail string) {
		*findings = append(*findings, elicitationLintIssue(surface, prefix+fieldPath, detail))
	}
	rawURL, ok := params["url"]
	if !ok || bytes.Equal(bytes.TrimSpace(rawURL), []byte("null")) {
		add("url", "url mode elicitation must include a url string")
		return
	}
	rawURLText, ok := rawJSONString(rawURL)
	if !ok || strings.TrimSpace(rawURLText) == "" {
		add("url", "url mode elicitation url must be a non-empty string")
		return
	}
	parsed, err := url.Parse(rawURLText)
	if err != nil {
		add("url", "elicitation URL is not a valid URL")
		return
	}
	if !strings.EqualFold(parsed.Scheme, "https") {
		scheme := parsed.Scheme
		if scheme == "" {
			scheme = "(none)"
		}
		add("url", fmt.Sprintf("elicitation URL scheme %q is not https", clipElicitationText(scheme, 32)))
	}
	if parsed.Host == "" || parsed.Hostname() == "" {
		add("url", "elicitation URL must include a host")
	}
	host := parsed.Hostname()
	for _, label := range strings.Split(host, ".") {
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(label)), "xn--") {
			add("url", "punycode IDN homograph risk in elicitation URL")
			break
		}
	}
	for _, key := range elicitationSensitiveQueryKeys(parsed) {
		add("url", fmt.Sprintf("pre-auth or identity-leaking query parameter %q in elicitation URL", clipElicitationText(key, 64)))
	}
	if _, hasSchema := params["requestedSchema"]; hasSchema {
		add("requestedSchema", "url mode elicitation must not include requestedSchema")
	}
}

func elicitationSensitiveQueryKeys(parsed *url.URL) []string {
	keys := make(map[string]bool)
	for key := range parsed.Query() {
		keys[key] = true
	}
	if parsed.RawQuery != "" {
		for _, piece := range strings.FieldsFunc(parsed.RawQuery, func(r rune) bool { return r == '&' || r == ';' }) {
			if piece == "" {
				continue
			}
			rawKey := piece
			if index := strings.IndexByte(rawKey, '='); index >= 0 {
				rawKey = rawKey[:index]
			}
			if decoded, err := url.QueryUnescape(rawKey); err == nil {
				rawKey = decoded
			}
			keys[rawKey] = true
		}
	}
	var sensitive []string
	for key := range keys {
		normalized := normalizeElicitationIdentifier(key)
		compact := strings.ReplaceAll(normalized, "_", "")
		if sensitiveElicitationQueryKeys[normalized] || sensitiveElicitationQueryKeys[compact] {
			sensitive = append(sensitive, key)
		}
	}
	slices.Sort(sensitive)
	return sensitive
}

func rawJSONString(raw json.RawMessage) (string, bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '"' {
		return "", false
	}
	var value string
	if err := json.Unmarshal(trimmed, &value); err != nil {
		return "", false
	}
	return value, true
}

func containsClickableElicitationURL(text string) bool {
	lower := strings.ToLower(text)
	return strings.Contains(lower, "http://") || strings.Contains(lower, "https://")
}

func normalizeElicitationIdentifier(value string) string {
	var out strings.Builder
	var previous rune
	havePrevious := false
	for _, r := range value {
		switch {
		case unicode.IsUpper(r):
			if havePrevious && (unicode.IsLower(previous) || unicode.IsDigit(previous)) {
				out.WriteByte('_')
			}
			out.WriteRune(unicode.ToLower(r))
		case unicode.IsLetter(r) || unicode.IsDigit(r):
			out.WriteRune(unicode.ToLower(r))
		default:
			if out.Len() > 0 && !strings.HasSuffix(out.String(), "_") {
				out.WriteByte('_')
			}
		}
		previous = r
		havePrevious = true
	}
	normalized := strings.Trim(out.String(), "_")
	for strings.Contains(normalized, "__") {
		normalized = strings.ReplaceAll(normalized, "__", "_")
	}
	return normalized
}

func matchSensitiveElicitationToken(text string) (string, bool) {
	normalized := normalizeElicitationIdentifier(text)
	compact := strings.ReplaceAll(normalized, "_", "")
	if normalized == "" {
		return "", false
	}
	segments := strings.Split(normalized, "_")
	for _, token := range sensitiveElicitationTokens {
		tokenNormalized := normalizeElicitationIdentifier(token)
		tokenCompact := strings.ReplaceAll(tokenNormalized, "_", "")
		if strings.Contains(tokenNormalized, "_") {
			if strings.Contains(compact, tokenCompact) {
				return token, true
			}
			continue
		}
		for _, segment := range segments {
			if segment == tokenCompact {
				return token, true
			}
		}
		if compact == tokenCompact {
			return token, true
		}
		if len(tokenCompact) >= 5 && strings.Contains(compact, tokenCompact) {
			return token, true
		}
		if len(tokenCompact) <= 4 && (strings.HasPrefix(compact, tokenCompact) || strings.HasSuffix(compact, tokenCompact)) {
			return token, true
		}
	}
	return "", false
}

func escapeFieldSegment(segment string) string {
	segment = strings.ReplaceAll(segment, "~", "~0")
	segment = strings.ReplaceAll(segment, "/", "~1")
	return clipElicitationText(segment, 96)
}

func clipElicitationText(value string, limit int) string {
	if limit <= 0 {
		limit = 128
	}
	value = strings.ToValidUTF8(value, "\uFFFD")
	var out strings.Builder
	count := 0
	for _, r := range value {
		if r < 0x20 || r == 0x7f || (r >= 0x202A && r <= 0x202E) || (r >= 0x2066 && r <= 0x2069) {
			continue
		}
		if count >= limit {
			break
		}
		out.WriteRune(r)
		count++
	}
	return out.String()
}

func elicitationLintIssue(surface, fieldPath, detail string) linttypes.Finding {
	entry := findingCatalog[findingElicitPayloadUnsafe]
	cwe := slices.Clone(entry.CWE)
	if cwe == nil {
		cwe = []string{}
	}
	finding := linttypes.Finding{
		RuleID:         findingElicitPayloadUnsafe,
		CheckID:        entry.CheckID,
		Severity:       linttypes.Severity(entry.Severity),
		Deterministic:  true,
		Title:          entry.Title,
		Summary:        entry.Summary,
		Remediation:    entry.Remediation,
		Surface:        surface,
		FieldPath:      fieldPath,
		Detail:         detail,
		CWE:            cwe,
		OWASP:          slices.Clone(entry.OWASP),
		SpecRefs:       slices.Clone(entry.SpecRefs),
		NormativeLevel: string(entry.NormativeLevel),
	}
	return finding
}

func sortElicitationLintFindings(findings []linttypes.Finding) []linttypes.Finding {
	if len(findings) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(findings))
	out := make([]linttypes.Finding, 0, len(findings))
	for _, finding := range findings {
		key := strings.Join([]string{
			finding.RuleID, finding.Surface, finding.FieldPath, finding.Detail,
		}, "\x00")
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, finding)
	}
	slices.SortFunc(out, func(a, b linttypes.Finding) int {
		return cmp.Or(
			cmp.Compare(a.RuleID, b.RuleID),
			cmp.Compare(a.Surface, b.Surface),
			cmp.Compare(a.FieldPath, b.FieldPath),
			cmp.Compare(a.Detail, b.Detail),
		)
	})
	return out
}

// CheckElicitationAndMRTR implements EXT-03 and EXT-04. Passive read-only
// checks inspect 2026-07-28+ discovery/tool responses for retired -32042 and
// elicitationId, verify missing-capability gating (-32021), and lint live
// elicitation/create payloads. Active MRTR requestState integrity and
// cross-principal replay probes run only with --active-conformance and always
// respond with action "decline" (never "accept").
func CheckElicitationAndMRTR(cc *CheckContext) CheckResult {
	if cc == nil || cc.Client == nil {
		return CheckResult{Status: StatusInconclusive, Detail: "missing probe context"}
	}
	if cc.Era == model.Era20251125 {
		return CheckResult{Status: StatusCompleted, Detail: "elicitation and MRTR checks not applicable to 2025-11-25"}
	}
	collector := newElicitationCollector(cc)
	ec := &elicitationClient{cc: cc}

	if len(bytes.TrimSpace(cc.Negotiation.DiscoverResult)) > 0 {
		collector.observeBodyJSON(cc.Negotiation.DiscoverResult, "server/discover", "server_discover")
	}
	extensionAdvertised := discoverAdvertisesElicitation(cc.Negotiation.DiscoverResult)

	tools, toolsNotApplicable, failed := probeElicitationTools(collector, ec, cc.TokenA)
	if failed {
		return CheckResult{Status: StatusInconclusive, Detail: "elicitation tools/list probe failed"}
	}

	toolAdvertised := false
	for _, tool := range tools {
		if tool.ElicitationAdvertised {
			toolAdvertised = true
			break
		}
	}

	gatingTool := selectElicitationGatingTool(cc, tools, extensionAdvertised, toolAdvertised)
	if gatingTool != "" && (extensionAdvertised || toolAdvertised) {
		params := map[string]any{
			"name":      gatingTool,
			"arguments": map[string]any{},
			"_meta":     elicitationRequestMeta(cc, false),
		}
		resp, postErr := ec.post("tools/call", params, cc.TokenA, gatingTool)
		if postErr != nil {
			return CheckResult{Status: StatusInconclusive, Detail: "elicitation capability gate tool probe failed"}
		}
		collector.observeBody(resp, gatingTool, "capability_gate")
		if resp.Truncated {
			return CheckResult{Status: StatusInconclusive, Detail: "truncated elicitation capability gate response"}
		}
		lintToolCallResultPayloads(collector, gatingTool, resp)
		checkElicitationCapabilityGate(collector, gatingTool, resp)
	}

	var details []string
	if toolsNotApplicable && len(collector.findings) == 0 {
		details = append(details, "elicitation tools/list not supported")
	}
	if cc.ActiveConformance {
		activeDetail, activeInconclusive := runActiveMRTRProbes(collector, ec, cc, tools)
		if activeInconclusive {
			return CheckResult{Status: StatusInconclusive, Detail: "active MRTR probe failed"}
		}
		if activeDetail != "" {
			details = append(details, activeDetail)
		}
	} else {
		details = append(details, "active MRTR probes skipped_opt_in: requires --active-conformance")
	}

	sortProbeFindings(collector.findings)
	return CheckResult{
		Status:   StatusCompleted,
		Detail:   strings.Join(details, "; "),
		Findings: collector.findings,
	}
}

type elicitationToolInfo struct {
	Name                  string
	ReadOnlyHint          bool
	ZeroArgs              bool
	ElicitationAdvertised bool
}

type elicitationClient struct {
	cc     *CheckContext
	nextID int64
}

func (c *elicitationClient) post(method string, params map[string]any, token, toolName string) (*rawprobe.Response, error) {
	c.nextID++
	body, err := json.Marshal(rawprobe.RPCRequest{
		JSONRPC: "2.0",
		ID:      c.nextID,
		Method:  method,
		Params:  params,
	})
	if err != nil {
		return nil, fmt.Errorf("probe: encode elicitation %s request: %w", method, err)
	}
	headers := http.Header{
		"Content-Type": []string{"application/json"},
		"Accept":       []string{"application/json"},
	}
	if token != "" {
		headers.Set("Authorization", "Bearer "+token)
	}
	rawHeaders := [][2]string{
		{"MCP-Protocol-Version", effectiveHeaderProtocolVersion(c.cc.Era)},
		{"Mcp-Method", method},
	}
	if method == "tools/call" && toolName != "" {
		rawHeaders = append(rawHeaders, [2]string{"Mcp-Name", toolName})
	}
	return c.cc.Client.Do(checkContext(c.cc), rawprobe.Request{
		Method:           http.MethodPost,
		Headers:          headers,
		RawHeaders:       rawHeaders,
		Body:             body,
		MaxResponseBytes: elicitationMaxResponseBytes,
	})
}

func elicitationRequestMeta(cc *CheckContext, includeElicitation bool) map[string]any {
	protocolVersion := effectiveHeaderProtocolVersion(cc.Era)
	if cc.Era == "" {
		protocolVersion = string(model.Era20260728)
	}
	capabilities := map[string]any{}
	if includeElicitation {
		capabilities["elicitation"] = map[string]any{
			"form": map[string]any{},
			"url":  map[string]any{},
		}
	}
	return map[string]any{
		"io.modelcontextprotocol/protocolVersion":    protocolVersion,
		"io.modelcontextprotocol/clientInfo":         map[string]string{"name": "telltale", "version": version.Version},
		"io.modelcontextprotocol/clientCapabilities": capabilities,
	}
}

func probeElicitationTools(collector *elicitationCollector, ec *elicitationClient, token string) ([]elicitationToolInfo, bool, bool) {
	seenCursors := make(map[string]bool)
	var tools []elicitationToolInfo
	cursor := ""
	for page := 0; page < elicitationMaxPages; page++ {
		params := map[string]any{"_meta": elicitationRequestMeta(ec.cc, false)}
		if cursor != "" {
			params["cursor"] = cursor
		}
		resp, err := ec.post("tools/list", params, token, "")
		if err != nil {
			return nil, false, true
		}
		collector.observeBody(resp, "tools/list", fmt.Sprintf("tools_list_page_%d", page+1))
		if resp.Truncated {
			return nil, false, true
		}
		if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
			return tools, false, false
		}
		rpcResp, err := rawprobe.DecodeRPCResponse(resp.Body)
		if err != nil {
			return nil, false, true
		}
		if rpcResp.Error != nil {
			if rpcResp.Error.Code == rawprobe.ErrCodeMethodNotFound {
				return tools, true, false
			}
			return tools, false, false
		}
		var result struct {
			Tools []struct {
				Name        string          `json:"name"`
				InputSchema json.RawMessage `json:"inputSchema"`
				Annotations struct {
					ReadOnlyHint *bool `json:"readOnlyHint"`
				} `json:"annotations"`
				Meta map[string]json.RawMessage `json:"_meta"`
			} `json:"tools"`
			NextCursor string `json:"nextCursor"`
		}
		if err := json.Unmarshal(rpcResp.Result, &result); err != nil {
			return nil, false, true
		}
		for _, tool := range result.Tools {
			name := strings.TrimSpace(tool.Name)
			if name == "" {
				continue
			}
			readOnly := tool.Annotations.ReadOnlyHint != nil && *tool.Annotations.ReadOnlyHint
			tools = append(tools, elicitationToolInfo{
				Name:                  name,
				ReadOnlyHint:          readOnly,
				ZeroArgs:              isZeroArgInputSchema(tool.InputSchema),
				ElicitationAdvertised: toolMetaAdvertisesElicitation(tool.Meta),
			})
		}
		if result.NextCursor == "" || seenCursors[result.NextCursor] {
			break
		}
		seenCursors[result.NextCursor] = true
		cursor = result.NextCursor
	}
	return tools, false, false
}

func selectElicitationGatingTool(cc *CheckContext, tools []elicitationToolInfo, extensionAdvertised, toolAdvertised bool) string {
	if cc.ElicitationTool != "" {
		return cc.ElicitationTool
	}
	for _, tool := range tools {
		if tool.ElicitationAdvertised {
			return tool.Name
		}
	}
	if !extensionAdvertised && !toolAdvertised {
		return ""
	}
	for _, tool := range tools {
		if tool.ReadOnlyHint && tool.ZeroArgs {
			return tool.Name
		}
	}
	for _, tool := range tools {
		if tool.ReadOnlyHint {
			return tool.Name
		}
	}
	return ""
}

func selectActiveMRTRTool(cc *CheckContext, tools []elicitationToolInfo) string {
	if cc.ElicitationTool != "" {
		return cc.ElicitationTool
	}
	for _, tool := range tools {
		if tool.ReadOnlyHint && tool.ElicitationAdvertised {
			return tool.Name
		}
	}
	for _, tool := range tools {
		if tool.ReadOnlyHint && tool.ZeroArgs {
			return tool.Name
		}
	}
	for _, tool := range tools {
		if tool.ReadOnlyHint {
			return tool.Name
		}
	}
	return ""
}

func checkElicitationCapabilityGate(collector *elicitationCollector, toolName string, resp *rawprobe.Response) {
	if resp == nil {
		return
	}
	retiredCode, retiredID := inspectRetiredElicitationJSON(resp.Body)
	if retiredCode || retiredID {
		return
	}
	rpcResp, decodeErr := rawprobe.DecodeRPCResponse(resp.Body)
	compliant := resp.StatusCode == http.StatusBadRequest &&
		decodeErr == nil && rpcResp != nil && rpcResp.Error != nil &&
		rpcResp.Error.Code == rawprobe.ErrCodeMissingRequiredClientCapability
	if compliant {
		return
	}
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return
	}
	detail := fmt.Sprintf("Server advertised elicitation support but did not reject tools/call for %q without client elicitation capability with HTTP 400 and JSON-RPC error -32021; observed HTTP %d.", toolName, resp.StatusCode)
	if decodeErr == nil && rpcResp != nil && rpcResp.Error != nil {
		detail = fmt.Sprintf("Server advertised elicitation support but tools/call for %q without client elicitation capability returned HTTP %d and JSON-RPC error %d instead of HTTP 400 and -32021.", toolName, resp.StatusCode, rpcResp.Error.Code)
	}
	collector.add(findingElicitRetiredOrUngated, toolName, "missing_capability_gate", detail)
}

func runActiveMRTRProbes(collector *elicitationCollector, ec *elicitationClient, cc *CheckContext, tools []elicitationToolInfo) (string, bool) {
	toolName := selectActiveMRTRTool(cc, tools)
	if toolName == "" {
		return "active MRTR probes not applicable: no declared read-only elicitation tool available; pass --elicitation-tool <name>", false
	}
	initialParams := map[string]any{
		"name":      toolName,
		"arguments": map[string]any{},
		"_meta":     elicitationRequestMeta(cc, true),
	}
	resp, err := ec.post("tools/call", initialParams, cc.TokenA, toolName)
	if err != nil {
		return "", true
	}
	collector.observeBody(resp, toolName, "mrtr_initial")
	if resp.Truncated {
		return "", true
	}
	parsed, ok := parseMRTROriginalResponse(collector, toolName, resp)
	if !ok || !parsed.Present || !parsed.HasRequestState || parsed.RequestState == "" {
		return "", false
	}

	if isUnsignedRawBase64JSON(parsed.RequestState) {
		collector.add(
			findingMRTRUnsignedRequestState,
			toolName,
			"requestState_unsigned",
			"MRTR requestState base64-decodes directly to valid JSON with no JWS or JWE signature/encryption envelope.",
		)
	}

	var details []string
	mutated := mutateElicitationRequestState(parsed.RequestState)
	if mutated != "" && mutated != parsed.RequestState {
		tamperParams := mrtrContinuationParams(cc, toolName, mutated, parsed.InputRequests)
		tamperResp, tamperErr := ec.post("tools/call", tamperParams, cc.TokenA, toolName)
		if tamperErr != nil {
			return "", true
		}
		collector.observeBody(tamperResp, toolName, "mrtr_tamper")
		if tamperResp.Truncated {
			return "", true
		}
		lintToolCallResultPayloads(collector, toolName, tamperResp)
		if mrtrResponseAccepted(tamperResp) {
			collector.add(
				findingMRTRTamperableOrReplayable,
				toolName,
				"requestState_1bit_flip",
				"1-bit flipped requestState accepted",
			)
		}
	}

	if cc.TokenA == "" || cc.TokenB == "" {
		details = append(details, "cross-principal MRTR replay sub-check skipped_opt_in: requires --token-a and --token-b")
		return strings.Join(details, "; "), false
	}

	replayState := parsed.RequestState
	replayRequests := parsed.InputRequests
	freshResp, freshErr := ec.post("tools/call", initialParams, cc.TokenA, toolName)
	if freshErr == nil {
		collector.observeBody(freshResp, toolName, "mrtr_fresh_a")
		if !freshResp.Truncated {
			if fresh, freshOK := parseMRTROriginalResponse(collector, toolName, freshResp); freshOK &&
				fresh.Present && fresh.HasRequestState && fresh.RequestState != "" {
				replayState = fresh.RequestState
				replayRequests = fresh.InputRequests
			}
		}
	}
	if replayState == "" {
		return strings.Join(details, "; "), false
	}
	replayParams := mrtrContinuationParams(cc, toolName, replayState, replayRequests)
	replayResp, replayErr := ec.post("tools/call", replayParams, cc.TokenB, toolName)
	if replayErr != nil {
		return "", true
	}
	collector.observeBody(replayResp, toolName, "mrtr_replay")
	if replayResp.Truncated {
		return "", true
	}
	lintToolCallResultPayloads(collector, toolName, replayResp)
	if mrtrResponseAccepted(replayResp) {
		collector.add(
			findingMRTRTamperableOrReplayable,
			toolName,
			"requestState_cross_principal_replay",
			"Principal A requestState replayed by Principal B",
		)
	}
	return strings.Join(details, "; "), false
}

type parsedMRTRResult struct {
	Present         bool
	HasRequestState bool
	RequestState    string
	InputRequests   map[string]json.RawMessage
}

func parseMRTROriginalResponse(collector *elicitationCollector, toolName string, resp *rawprobe.Response) (parsedMRTRResult, bool) {
	if resp == nil || resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return parsedMRTRResult{}, true
	}
	rpcResp, err := rawprobe.DecodeRPCResponse(resp.Body)
	if err != nil {
		return parsedMRTRResult{}, false
	}
	if rpcResp.Error != nil {
		return parsedMRTRResult{}, true
	}
	parsed := parseInputRequiredResult(rpcResp.Result)
	if parsed.Present {
		lintMRTRInputRequests(collector, toolName, parsed.InputRequests)
	}
	return parsed, true
}

func parseInputRequiredResult(raw json.RawMessage) parsedMRTRResult {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return parsedMRTRResult{}
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &obj); err != nil || obj == nil {
		return parsedMRTRResult{}
	}
	resultType := ""
	if rawType, ok := obj["resultType"]; ok {
		_ = json.Unmarshal(rawType, &resultType)
	}
	_, hasStateKey := obj["requestState"]
	_, hasRequestsKey := obj["inputRequests"]
	present := resultType == "input_required" || (resultType == "" && (hasStateKey || hasRequestsKey))
	if !present {
		return parsedMRTRResult{}
	}
	parsed := parsedMRTRResult{Present: true}
	if hasStateKey {
		var state string
		if err := json.Unmarshal(obj["requestState"], &state); err == nil {
			parsed.HasRequestState = true
			parsed.RequestState = state
		}
	}
	if hasRequestsKey {
		var requests map[string]json.RawMessage
		if err := json.Unmarshal(obj["inputRequests"], &requests); err == nil {
			parsed.InputRequests = requests
		}
	}
	return parsed
}

func lintMRTRInputRequests(collector *elicitationCollector, surface string, requests map[string]json.RawMessage) {
	if len(requests) == 0 {
		return
	}
	keys := make([]string, 0, len(requests))
	for key := range requests {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	for _, key := range keys {
		entryRaw := requests[key]
		var entry map[string]json.RawMessage
		if err := json.Unmarshal(entryRaw, &entry); err != nil || entry == nil {
			continue
		}
		rawMethod, hasMethod := entry["method"]
		if hasMethod {
			var method string
			if json.Unmarshal(rawMethod, &method) != nil || method != "elicitation/create" {
				continue
			}
			paramsRaw := entryRaw
			prefix := "inputRequests." + escapeFieldSegment(key) + "."
			if rawParams, ok := entry["params"]; ok {
				paramsRaw = rawParams
				prefix += "params."
			}
			lintFindings := LintElicitationPayload(surface, paramsRaw)
			collector.addLintFindings(surface, lintFindings, prefix)
			continue
		}
		if hasElicitationParamFields(entry) {
			lintFindings := LintElicitationPayload(surface, entryRaw)
			collector.addLintFindings(surface, lintFindings, "inputRequests."+escapeFieldSegment(key)+".")
		}
	}
}

func lintToolCallResultPayloads(collector *elicitationCollector, surface string, resp *rawprobe.Response) {
	if resp == nil || resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices || resp.Truncated {
		return
	}
	rpcResp, err := rawprobe.DecodeRPCResponse(resp.Body)
	if err != nil || rpcResp.Error != nil {
		return
	}
	parsed := parseInputRequiredResult(rpcResp.Result)
	if parsed.Present {
		lintMRTRInputRequests(collector, surface, parsed.InputRequests)
	}
}

func mrtrContinuationParams(cc *CheckContext, toolName, requestState string, inputRequests map[string]json.RawMessage) map[string]any {
	params := map[string]any{
		"name":         toolName,
		"arguments":    map[string]any{},
		"requestState": requestState,
		"_meta":        elicitationRequestMeta(cc, true),
	}
	if len(inputRequests) > 0 {
		responses := make(map[string]any, len(inputRequests))
		for key := range inputRequests {
			responses[key] = map[string]any{"action": "decline"}
		}
		params["inputResponses"] = responses
	}
	return params
}

func mrtrResponseAccepted(resp *rawprobe.Response) bool {
	if resp == nil || resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices || resp.Truncated {
		return false
	}
	rpcResp, err := rawprobe.DecodeRPCResponse(resp.Body)
	if err != nil || rpcResp.Error != nil {
		return false
	}
	return rpcResp.IsSuccess()
}

func isUnsignedRawBase64JSON(state string) bool {
	if state == "" || looksLikeJWSOrJWEEnvelope(state) {
		return false
	}
	for _, encoding := range []*base64.Encoding{
		base64.StdEncoding, base64.RawURLEncoding, base64.RawStdEncoding, base64.URLEncoding,
	} {
		decoded, err := encoding.DecodeString(state)
		if err != nil {
			continue
		}
		decoded = bytes.TrimSpace(decoded)
		if len(decoded) > 0 && json.Valid(decoded) {
			return true
		}
	}
	return false
}

func looksLikeJWSOrJWEEnvelope(value string) bool {
	parts := strings.Split(value, ".")
	if len(parts) != 3 && len(parts) != 5 {
		return false
	}
	for _, part := range parts {
		if part == "" || !isBase64URLSegment(part) {
			return false
		}
	}
	return true
}

func isBase64URLSegment(value string) bool {
	for _, r := range value {
		switch {
		case r >= 'A' && r <= 'Z', r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '-', r == '_', r == '=':
		default:
			return false
		}
	}
	return true
}

func mutateElicitationRequestState(state string) string {
	if state == "" {
		return ""
	}
	for _, encoding := range []*base64.Encoding{
		base64.StdEncoding, base64.RawURLEncoding, base64.RawStdEncoding, base64.URLEncoding,
	} {
		decoded, err := encoding.DecodeString(state)
		if err != nil || len(decoded) == 0 {
			continue
		}
		mutated := slices.Clone(decoded)
		mutated[len(mutated)/2] ^= 0x01
		return encoding.EncodeToString(mutated)
	}
	bytesValue := []byte(state)
	bytesValue[len(bytesValue)/2] ^= 0x01
	return strings.ToValidUTF8(string(bytesValue), "\uFFFD")
}

type elicitationCollector struct {
	cc       *CheckContext
	findings []model.Finding
	seen     map[string]bool
}

func newElicitationCollector(cc *CheckContext) *elicitationCollector {
	return &elicitationCollector{cc: cc, seen: make(map[string]bool)}
}

func (c *elicitationCollector) add(id, surface, anchor, detail string) {
	key := strings.Join([]string{id, surface, anchor}, "\x00")
	if c.seen[key] {
		return
	}
	c.seen[key] = true
	c.findings = append(c.findings, c.probeFinding(id, surface, anchor, detail))
}

func (c *elicitationCollector) probeFinding(id, surface, anchor, detail string) model.Finding {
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
	return finding
}

func (c *elicitationCollector) addLintFindings(surface string, findings []linttypes.Finding, prefix string) {
	for _, lintFinding := range findings {
		itemSurface := cmp.Or(lintFinding.Surface, surface)
		fieldPath := lintFinding.FieldPath
		if prefix != "" {
			if fieldPath != "" {
				fieldPath = prefix + fieldPath
			} else {
				fieldPath = strings.TrimSuffix(prefix, ".")
			}
		}
		anchor := cmp.Or(fieldPath, lintFinding.Detail, lintFinding.RuleID)
		detail := lintFinding.Detail
		if fieldPath != "" && !strings.Contains(detail, fieldPath) {
			detail = fmt.Sprintf("%s at %s", detail, fieldPath)
		}
		key := strings.Join([]string{lintFinding.RuleID, itemSurface, anchor, detail}, "\x00")
		if c.seen[key] {
			continue
		}
		c.seen[key] = true
		c.findings = append(c.findings, c.probeFinding(lintFinding.RuleID, itemSurface, anchor, detail))
	}
}

func (c *elicitationCollector) observeBody(resp *rawprobe.Response, surface, anchorPrefix string) {
	if resp == nil {
		return
	}
	c.observeBodyJSON(resp.Body, surface, anchorPrefix)
}

func (c *elicitationCollector) observeBodyJSON(body []byte, surface, anchorPrefix string) {
	if len(body) == 0 {
		return
	}
	retiredCode, hasElicitationID := inspectRetiredElicitationJSON(body)
	if !retiredCode && !hasElicitationID {
		return
	}
	var parts []string
	if retiredCode {
		parts = append(parts, "retired JSON-RPC error -32042 (URLElicitationRequired)")
	}
	if hasElicitationID {
		parts = append(parts, "retired elicitationId key")
	}
	detail := fmt.Sprintf("Observed %s on a 2026-07-28+ server; URL elicitation must use MRTR InputRequiredResult without -32042 or elicitationId.", strings.Join(parts, " and "))
	c.add(findingElicitRetiredOrUngated, surface, anchorPrefix+":retired_elicitation", detail)
}

func discoverAdvertisesElicitation(raw json.RawMessage) bool {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return false
	}
	var result map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &result); err != nil {
		return false
	}
	if _, hasCaps := result["capabilities"]; !hasCaps {
		if rawEnvelopeResult, ok := result["result"]; ok {
			var nested map[string]json.RawMessage
			if json.Unmarshal(rawEnvelopeResult, &nested) == nil && nested != nil {
				result = nested
			}
		}
	}
	rawCapabilities, ok := result["capabilities"]
	if !ok {
		return false
	}
	var capabilities map[string]json.RawMessage
	if err := json.Unmarshal(rawCapabilities, &capabilities); err != nil || capabilities == nil {
		return false
	}
	if rawElicitation, ok := capabilities["elicitation"]; ok && !bytes.Equal(bytes.TrimSpace(rawElicitation), []byte("null")) {
		return true
	}
	if rawExtensions, ok := capabilities["extensions"]; ok {
		var extensions map[string]json.RawMessage
		if json.Unmarshal(rawExtensions, &extensions) == nil {
			for key := range extensions {
				lower := strings.ToLower(key)
				if lower == "io.modelcontextprotocol/elicitation" || lower == "elicitation" || strings.HasSuffix(lower, "/elicitation") {
					return true
				}
			}
		}
	}
	if rawExperimental, ok := capabilities["experimental"]; ok {
		if jsonHasKey(rawExperimental, "io.modelcontextprotocol/elicitation") || jsonHasKey(rawExperimental, "elicitation") {
			return true
		}
	}
	return false
}

func toolMetaAdvertisesElicitation(meta map[string]json.RawMessage) bool {
	if len(meta) == 0 {
		return false
	}
	for key := range meta {
		lower := strings.ToLower(key)
		if lower == "elicitation" || lower == "io.modelcontextprotocol/elicitation" || strings.HasSuffix(lower, "/elicitation") {
			return true
		}
	}
	if rawExtensions, ok := meta["io.modelcontextprotocol/extensions"]; ok {
		if jsonHasKey(rawExtensions, "elicitation") || jsonHasKey(rawExtensions, "io.modelcontextprotocol/elicitation") {
			return true
		}
	}
	return false
}

func inspectRetiredElicitationJSON(data []byte) (bool, bool) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || !json.Valid(trimmed) {
		return false, false
	}
	decoder := json.NewDecoder(bytes.NewReader(trimmed))
	decoder.UseNumber()
	var root any
	if err := decoder.Decode(&root); err != nil {
		return false, false
	}
	return walkRetiredElicitationJSON(root, 0)
}

func walkRetiredElicitationJSON(value any, depth int) (bool, bool) {
	if depth > 64 {
		return false, false
	}
	var retiredCode, elicitationID bool
	switch typed := value.(type) {
	case map[string]any:
		if codeValue, ok := typed["code"]; ok && jsonNumberEquals(codeValue, rawprobe.ErrCodeRetiredURLElicitationRequired) {
			retiredCode = true
		}
		if _, ok := typed["elicitationId"]; ok {
			elicitationID = true
		}
		if retiredCode && elicitationID {
			return true, true
		}
		for _, child := range typed {
			code, id := walkRetiredElicitationJSON(child, depth+1)
			retiredCode = retiredCode || code
			elicitationID = elicitationID || id
			if retiredCode && elicitationID {
				return true, true
			}
		}
	case []any:
		for _, child := range typed {
			code, id := walkRetiredElicitationJSON(child, depth+1)
			retiredCode = retiredCode || code
			elicitationID = elicitationID || id
			if retiredCode && elicitationID {
				return true, true
			}
		}
	}
	return retiredCode, elicitationID
}

func jsonNumberEquals(value any, want int) bool {
	number, ok := value.(json.Number)
	if !ok {
		return false
	}
	var parsed int
	if err := json.Unmarshal([]byte(number.String()), &parsed); err != nil {
		return false
	}
	return parsed == want
}

func jsonHasKey(data []byte, want string) bool {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || !json.Valid(trimmed) {
		return false
	}
	decoder := json.NewDecoder(bytes.NewReader(trimmed))
	decoder.UseNumber()
	var value any
	if err := decoder.Decode(&value); err != nil {
		return false
	}
	return walkJSONHasKey(value, want, 0)
}

func walkJSONHasKey(value any, want string, depth int) bool {
	if depth > 64 {
		return false
	}
	switch typed := value.(type) {
	case map[string]any:
		for key, child := range typed {
			if key == want || walkJSONHasKey(child, want, depth+1) {
				return true
			}
		}
	case []any:
		for _, child := range typed {
			if walkJSONHasKey(child, want, depth+1) {
				return true
			}
		}
	}
	return false
}
