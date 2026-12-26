package probe

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/Timatoot/telltale/internal/model"
	"github.com/Timatoot/telltale/internal/rawprobe"
)

const (
	cacheProbeMaxResponseBytes = 1 << 20
	cacheProbeMaxPages         = 50
	cacheHashPreviewLen        = 16
)

type cacheMetadata struct {
	present        bool
	ttlMs          int64
	ttlValid       bool
	effectiveScope string
	invalidReason  string
}

type cachePage struct {
	page   int
	resp   *rawprobe.Response
	meta   cacheMetadata
	hash   string
	result json.RawMessage
}

// CheckCache implements HTTP-06 (SEP-2549): it validates cache metadata on
// cacheable MCP methods, walks pagination for scope drift, compares canonical
// SHA-256 response hashes between Principal A and Principal B under public or
// default-public scope, and cross-checks Cache-Control / Vary: Authorization.
func CheckCache(cc *CheckContext) CheckResult {
	if cc == nil || cc.Client == nil {
		return CheckResult{Status: StatusInconclusive, Detail: "missing probe context"}
	}
	if cc.Era == model.Era20251125 {
		return CheckResult{Status: StatusCompleted, Detail: "cache metadata checks not applicable to 2025-11-25"}
	}
	ctx := checkContext(cc)
	differential := cc.TokenA != "" && cc.TokenB != ""

	var findings []model.Finding
	seenFindings := make(map[string]bool)
	addFinding := func(id, surface, anchor, detail string) {
		key := id + "\x00" + surface + "\x00" + anchor
		if seenFindings[key] {
			return
		}
		seenFindings[key] = true
		findings = append(findings, cc.probeFinding(id, surface, anchor, detail))
	}

	processMethod := func(method string, pagesA, pagesB []cachePage) {
		checkPages := func(pages []cachePage) {
			if len(pages) == 0 {
				return
			}
			firstScope := pages[0].meta.effectiveScope
			driftRecorded := false
			for _, page := range pages {
				if page.meta.present && page.meta.invalidReason != "" {
					addFinding(
						findingHTTPCacheContractInvalid,
						method,
						fmt.Sprintf("contract:%s:page:%d", method, page.page+1),
						fmt.Sprintf("Cache metadata for method %q page %d violates SEP-2549: %s.", method, page.page+1, page.meta.invalidReason),
					)
				}
				if !driftRecorded && page.page > 0 && page.meta.effectiveScope != firstScope {
					driftRecorded = true
					addFinding(
						findingHTTPCacheScopeDrift,
						method,
						"scope_drift:"+method,
						fmt.Sprintf("Cache scope drifted during pagination for method %q: page 1 effectiveScope=%q, page %d effectiveScope=%q.", method, firstScope, page.page+1, page.meta.effectiveScope),
					)
				}
			}
		}
		checkPages(pagesA)
		checkPages(pagesB)

		tenantDiff := make(map[int]bool)
		if differential {
			limit := len(pagesA)
			if len(pagesB) < limit {
				limit = len(pagesB)
			}
			for i := 0; i < limit; i++ {
				payloadDiff := pagesA[i].hash != "" && pagesB[i].hash != "" && pagesA[i].hash != pagesB[i].hash
				if payloadDiff || pagesA[i].meta.effectiveScope != pagesB[i].meta.effectiveScope {
					tenantDiff[pagesA[i].page] = true
				}
			}
		}

		checkHeaders := func(pages []cachePage, authenticated bool) {
			if !authenticated {
				return
			}
			for _, page := range pages {
				directives := parseCacheControl(page.resp.Headers.Values("Cache-Control"))
				_, hasPublic := directives["public"]
				_, hasSMaxAge := directives["s-maxage"]
				_, hasPrivate := directives["private"]
				_, hasNoStore := directives["no-store"]
				if (page.meta.effectiveScope == "private" || tenantDiff[page.page]) &&
					(hasPublic || hasSMaxAge) && !hasPrivate && !hasNoStore {
					addFinding(
						findingHTTPCacheHeaderMismatch,
						method,
						fmt.Sprintf("header_public_conflict:%s:page:%d", method, page.page+1),
						fmt.Sprintf("Authenticated response for method %q page %d advertises a private or tenant-varying cache scope while HTTP Cache-Control contains public or s-maxage without private/no-store.", method, page.page+1),
					)
				}
				httpCacheable := !hasNoStore && (hasPositiveCacheControlSeconds(directives, "max-age") || hasPositiveCacheControlSeconds(directives, "s-maxage"))
				cacheable := (page.meta.ttlValid && page.meta.ttlMs > 0) || httpCacheable
				if cacheable && !varyAllowsAuthorization(page.resp.Headers) {
					addFinding(
						findingHTTPCacheHeaderMismatch,
						method,
						fmt.Sprintf("header_vary_missing:%s:page:%d", method, page.page+1),
						fmt.Sprintf("Cacheable authenticated response for method %q page %d (ttlMs > 0 or positive Cache-Control max-age/s-maxage) lacks Vary: Authorization or Vary: *.", method, page.page+1),
					)
				}
			}
		}
		checkHeaders(pagesA, cc.TokenA != "")
		checkHeaders(pagesB, cc.TokenB != "")

		if differential {
			limit := len(pagesA)
			if len(pagesB) < limit {
				limit = len(pagesB)
			}
			for i := 0; i < limit; i++ {
				pageA := pagesA[i]
				pageB := pagesB[i]
				if pageA.hash == "" || pageB.hash == "" || pageA.hash == pageB.hash {
					continue
				}
				if pageA.meta.effectiveScope != "public" && pageB.meta.effectiveScope != "public" {
					continue
				}
				addFinding(
					findingHTTPCacheTenantLeak,
					method,
					fmt.Sprintf("tenant_leak:%s:page:%d", method, pageA.page+1),
					fmt.Sprintf("Method %q page %d returned divergent payloads across principals under effectiveScope \"public\": sha256(A)=%s sha256(B)=%s.",
						method, pageA.page+1, shortHash(pageA.hash), shortHash(pageB.hash)),
				)
			}
		}
	}

	runMethod := func(method string, paginated bool, paramsForCursor func(string) any, extraRawHeaders [][2]string) ([]cachePage, []cachePage, error) {
		pagesA, err := walkCacheMethod(ctx, cc, cc.TokenA, method, paginated, paramsForCursor, extraRawHeaders)
		if err != nil {
			return nil, nil, err
		}
		var pagesB []cachePage
		if differential {
			pagesB, err = walkCacheMethod(ctx, cc, cc.TokenB, method, paginated, paramsForCursor, extraRawHeaders)
			if err != nil {
				return nil, nil, err
			}
		}
		processMethod(method, pagesA, pagesB)
		return pagesA, pagesB, nil
	}

	noParams := func(string) any { return nil }
	cursorParams := func(cursor string) any {
		if cursor == "" {
			return nil
		}
		return map[string]any{"cursor": cursor}
	}

	discoverA, discoverB, err := runMethod("server/discover", false, noParams, nil)
	if err != nil {
		return CheckResult{Status: StatusInconclusive, Detail: "cache server/discover probe failed"}
	}

	toolsA, _, err := runMethod("tools/list", true, cursorParams, nil)
	if err != nil {
		return CheckResult{Status: StatusInconclusive, Detail: "cache tools/list probe failed"}
	}
	readOnlyTool := ""
	for _, page := range toolsA {
		if tool := firstReadOnlyZeroArgTool(page.result); tool != "" {
			readOnlyTool = tool
			break
		}
	}

	if _, _, err := runMethod("prompts/list", true, cursorParams, nil); err != nil {
		return CheckResult{Status: StatusInconclusive, Detail: "cache prompts/list probe failed"}
	}

	resourcesA, _, err := runMethod("resources/list", true, cursorParams, nil)
	if err != nil {
		return CheckResult{Status: StatusInconclusive, Detail: "cache resources/list probe failed"}
	}
	resourceURI := ""
	for _, page := range resourcesA {
		if uri := firstReadableResourceURI(page.result); uri != "" {
			resourceURI = uri
			break
		}
	}

	if _, _, err := runMethod("resources/templates/list", true, cursorParams, nil); err != nil {
		return CheckResult{Status: StatusInconclusive, Detail: "cache resources/templates/list probe failed"}
	}

	if resourceURI != "" {
		readParams := func(string) any {
			return map[string]any{"uri": resourceURI}
		}
		if _, _, err := runMethod("resources/read", false, readParams, nil); err != nil {
			return CheckResult{Status: StatusInconclusive, Detail: "cache resources/read probe failed"}
		}
	}

	skillsAdvertised := discoveryAdvertisesSkills(discoverA, discoverB)
	if skillsAdvertised {
		if _, _, err := runMethod("skills/list", true, cursorParams, nil); err != nil {
			return CheckResult{Status: StatusInconclusive, Detail: "cache skills/list probe failed"}
		}
	}

	if readOnlyTool != "" {
		callParams := func(string) any {
			return map[string]any{
				"name":      readOnlyTool,
				"arguments": map[string]any{},
			}
		}
		pages, err := walkCacheMethod(ctx, cc, cc.TokenA, "tools/call", false, callParams, [][2]string{{"Mcp-Name", readOnlyTool}})
		if err != nil {
			return CheckResult{Status: StatusInconclusive, Detail: "cache tools/call probe failed"}
		}
		for _, page := range pages {
			if !page.meta.present {
				continue
			}
			addFinding(
				findingHTTPCacheContractInvalid,
				"tools/call",
				"tools_call_cache_metadata",
				fmt.Sprintf("Cache metadata was present on a tools/call response for declared read-only zero-argument tool %q; SEP-2549 forbids cache metadata on tools/call responses.", readOnlyTool),
			)
		}
	}

	if len(findings) > 0 {
		sortProbeFindings(findings)
	}
	detail := ""
	if !differential {
		detail = "multi-tenant differential sub-check skipped_opt_in: requires --token-a and --token-b"
	}
	return CheckResult{Status: StatusCompleted, Detail: detail, Findings: findings}
}

func walkCacheMethod(
	ctx context.Context,
	cc *CheckContext,
	token string,
	method string,
	paginated bool,
	paramsForCursor func(string) any,
	extraRawHeaders [][2]string,
) ([]cachePage, error) {
	protocolVersion := string(cc.Era)
	if protocolVersion == "" || cc.Era == model.Era20251125 {
		protocolVersion = string(model.Era20260728)
	}
	seenCursors := make(map[string]bool)
	var pages []cachePage
	cursor := ""
	for pageIndex := 0; pageIndex < cacheProbeMaxPages; pageIndex++ {
		var params any
		if paramsForCursor != nil {
			params = paramsForCursor(cursor)
		}
		body, err := json.Marshal(rawprobe.RPCRequest{
			JSONRPC: "2.0",
			ID:      1,
			Method:  method,
			Params:  params,
		})
		if err != nil {
			return nil, fmt.Errorf("probe: encode cache %s request: %w", method, err)
		}
		headers := make(http.Header)
		headers.Set("Content-Type", "application/json")
		headers.Set("Accept", "application/json")
		if token != "" {
			headers.Set("Authorization", "Bearer "+token)
		}
		rawHeaders := make([][2]string, 0, 2+len(extraRawHeaders))
		rawHeaders = append(rawHeaders,
			[2]string{"MCP-Protocol-Version", protocolVersion},
			[2]string{"Mcp-Method", method},
		)
		rawHeaders = append(rawHeaders, extraRawHeaders...)
		resp, err := cc.Client.Do(ctx, rawprobe.Request{
			Method:           http.MethodPost,
			Headers:          headers,
			RawHeaders:       rawHeaders,
			Body:             body,
			MaxResponseBytes: cacheProbeMaxResponseBytes,
		})
		if err != nil {
			return nil, fmt.Errorf("probe: cache %s request: %w", method, err)
		}
		if resp.Truncated {
			return nil, fmt.Errorf("probe: cache %s response truncated", method)
		}
		if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
			if pageIndex == 0 {
				return nil, nil
			}
			return pages, nil
		}
		rpcResp, err := rawprobe.DecodeRPCResponse(resp.Body)
		if err != nil {
			return nil, fmt.Errorf("probe: decode cache %s response: %w", method, err)
		}
		if rpcResp.Error != nil {
			if pageIndex == 0 {
				return nil, nil
			}
			return pages, nil
		}
		hash, err := canonicalRPCResultHash(rpcResp.Result)
		if err != nil {
			return nil, fmt.Errorf("probe: hash cache %s result: %w", method, err)
		}
		pages = append(pages, cachePage{
			page:   pageIndex,
			resp:   resp,
			meta:   parseCacheMetadata(rpcResp, resp.Body),
			hash:   hash,
			result: rpcResp.Result,
		})
		if !paginated {
			break
		}
		nextCursor := extractNextCursor(rpcResp.Result)
		if nextCursor == "" || seenCursors[nextCursor] {
			break
		}
		seenCursors[nextCursor] = true
		cursor = nextCursor
	}
	return pages, nil
}

func parseCacheMetadata(rpcResp *rawprobe.RPCResponse, body []byte) cacheMetadata {
	raw, present := extractCacheMetadata(rpcResp, body)
	if !present {
		return cacheMetadata{effectiveScope: "none"}
	}
	info := cacheMetadata{present: true, effectiveScope: "invalid"}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(raw, &obj); err != nil || obj == nil {
		info.invalidReason = "cache metadata must be a JSON object"
		return info
	}
	var reasons []string
	ttlRaw, hasTTL := obj["ttlMs"]
	if !hasTTL {
		reasons = append(reasons, "missing ttlMs")
	} else if ttl, ok := parseNonNegativeJSONInteger(ttlRaw); ok {
		info.ttlMs = ttl
		info.ttlValid = true
	} else {
		reasons = append(reasons, "ttlMs must be a non-negative integer")
	}
	scopeRaw, hasScope := obj["cacheScope"]
	explicitScope := ""
	if hasScope {
		var scope string
		if err := json.Unmarshal(scopeRaw, &scope); err != nil {
			reasons = append(reasons, "cacheScope must be a string")
		} else if scope != "public" && scope != "private" && scope != "none" {
			reasons = append(reasons, "cacheScope must be one of public, private, or none")
		} else {
			explicitScope = scope
		}
	}
	if len(reasons) > 0 {
		info.invalidReason = strings.Join(reasons, "; ")
		return info
	}
	switch {
	case hasScope:
		info.effectiveScope = explicitScope
	case info.ttlValid && info.ttlMs > 0:
		info.effectiveScope = "public"
	default:
		info.effectiveScope = "none"
	}
	return info
}

func extractCacheMetadata(rpcResp *rawprobe.RPCResponse, body []byte) (json.RawMessage, bool) {
	if rpcResp != nil && len(rpcResp.Result) > 0 {
		if raw, ok := cacheMetadataFromObject(rpcResp.Result); ok {
			return raw, true
		}
	}
	if len(body) > 0 {
		var envelope map[string]json.RawMessage
		if err := json.Unmarshal(body, &envelope); err == nil {
			if raw, ok := cacheMetadataFromMap(envelope); ok {
				return raw, true
			}
		}
	}
	return nil, false
}

func cacheMetadataFromObject(raw json.RawMessage) (json.RawMessage, bool) {
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(raw, &obj); err != nil {
		return nil, false
	}
	return cacheMetadataFromMap(obj)
}

func cacheMetadataFromMap(obj map[string]json.RawMessage) (json.RawMessage, bool) {
	if metaRaw, ok := obj["_meta"]; ok {
		var meta map[string]json.RawMessage
		if err := json.Unmarshal(metaRaw, &meta); err == nil {
			if raw, ok := meta["io.modelcontextprotocol/cache"]; ok {
				return raw, true
			}
			if raw, ok := meta["cache"]; ok {
				return raw, true
			}
		}
	}
	if raw, ok := obj["cache"]; ok {
		return raw, true
	}
	return nil, false
}

func parseNonNegativeJSONInteger(raw json.RawMessage) (int64, bool) {
	text := strings.TrimSpace(string(raw))
	if text == "" || text[0] == '"' || text == "null" {
		return 0, false
	}
	value, err := strconv.ParseInt(text, 10, 64)
	if err != nil || value < 0 {
		return 0, false
	}
	return value, true
}

func canonicalRPCResultHash(raw json.RawMessage) (string, error) {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var value any
	if err := decoder.Decode(&value); err != nil {
		return "", err
	}
	canonical, err := json.Marshal(value)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(canonical)
	return hex.EncodeToString(sum[:]), nil
}

func shortHash(hash string) string {
	if len(hash) > cacheHashPreviewLen {
		return hash[:cacheHashPreviewLen]
	}
	return hash
}

func extractNextCursor(raw json.RawMessage) string {
	var page struct {
		NextCursor *string `json:"nextCursor"`
	}
	if err := json.Unmarshal(raw, &page); err != nil || page.NextCursor == nil {
		return ""
	}
	return *page.NextCursor
}

func firstReadableResourceURI(raw json.RawMessage) string {
	var page struct {
		Resources []struct {
			URI string `json:"uri"`
		} `json:"resources"`
	}
	if err := json.Unmarshal(raw, &page); err != nil {
		return ""
	}
	for _, resource := range page.Resources {
		uri := strings.TrimSpace(resource.URI)
		if uri == "" || strings.HasPrefix(strings.ToLower(uri), "ui://") {
			continue
		}
		return uri
	}
	return ""
}

func firstReadOnlyZeroArgTool(raw json.RawMessage) string {
	var page struct {
		Tools []struct {
			Name        string          `json:"name"`
			InputSchema json.RawMessage `json:"inputSchema"`
			Annotations struct {
				ReadOnlyHint *bool `json:"readOnlyHint"`
			} `json:"annotations"`
		} `json:"tools"`
	}
	if err := json.Unmarshal(raw, &page); err != nil {
		return ""
	}
	for _, tool := range page.Tools {
		if tool.Name == "" || tool.Annotations.ReadOnlyHint == nil || !*tool.Annotations.ReadOnlyHint {
			continue
		}
		if isZeroArgInputSchema(tool.InputSchema) {
			return tool.Name
		}
	}
	return ""
}

func isZeroArgInputSchema(raw json.RawMessage) bool {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return true
	}
	var schema struct {
		Properties json.RawMessage `json:"properties"`
		Required   json.RawMessage `json:"required"`
	}
	if err := json.Unmarshal(raw, &schema); err != nil {
		return false
	}
	if props := bytes.TrimSpace(schema.Properties); len(props) > 0 {
		var properties map[string]json.RawMessage
		if err := json.Unmarshal(props, &properties); err != nil || len(properties) > 0 {
			return false
		}
	}
	if required := bytes.TrimSpace(schema.Required); len(required) > 0 {
		var names []string
		if err := json.Unmarshal(required, &names); err != nil || len(names) > 0 {
			return false
		}
	}
	return true
}

func discoveryAdvertisesSkills(discoverA, discoverB []cachePage) bool {
	for _, pages := range [][]cachePage{discoverA, discoverB} {
		for _, page := range pages {
			if skillsCapabilityAdvertised(page.result) {
				return true
			}
		}
	}
	return false
}

func skillsCapabilityAdvertised(raw json.RawMessage) bool {
	if len(bytes.TrimSpace(raw)) == 0 {
		return false
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var value any
	if err := decoder.Decode(&value); err != nil {
		return false
	}
	return containsSkillCapability(value)
}

func containsSkillCapability(value any) bool {
	switch typed := value.(type) {
	case map[string]any:
		for key, child := range typed {
			if strings.Contains(strings.ToLower(key), "skill") {
				return true
			}
			if containsSkillCapability(child) {
				return true
			}
		}
	case []any:
		for _, child := range typed {
			if containsSkillCapability(child) {
				return true
			}
		}
	}
	return false
}

func parseCacheControl(values []string) map[string]string {
	directives := make(map[string]string)
	for _, value := range values {
		for _, part := range strings.Split(value, ",") {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			name := part
			arg := ""
			if idx := strings.IndexByte(part, '='); idx >= 0 {
				name = strings.TrimSpace(part[:idx])
				arg = strings.TrimSpace(part[idx+1:])
			}
			directives[strings.ToLower(name)] = arg
		}
	}
	return directives
}

func hasPositiveCacheControlSeconds(directives map[string]string, name string) bool {
	raw, ok := directives[name]
	if !ok {
		return false
	}
	trimmed := strings.Trim(strings.TrimSpace(raw), `"`)
	secs, err := strconv.ParseInt(trimmed, 10, 64)
	return err == nil && secs > 0
}

func varyAllowsAuthorization(headers http.Header) bool {
	for _, value := range headers.Values("Vary") {
		for _, part := range strings.Split(value, ",") {
			token := strings.TrimSpace(part)
			if token == "*" || strings.EqualFold(token, "Authorization") {
				return true
			}
		}
	}
	return false
}
