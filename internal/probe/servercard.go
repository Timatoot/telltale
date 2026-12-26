package probe

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"mime"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/Timatoot/telltale/internal/model"
	"github.com/Timatoot/telltale/internal/rawprobe"
)

const (
	serverCardMediaType                 = "application/mcp-server-card+json"
	serverCardMaxResponseBytes          = 256 << 10
	serverCardStaleMaxResponseBytes     = 64 << 10
	serverCardSecondaryMaxResponseBytes = 64 << 10
	aiCatalogMaxResponseBytes           = 256 << 10
	aiCatalogMaxEntries                 = 16
	aiCatalogMaxRefsPerEntry            = 4
	aiCatalogMaxTotalRefs               = 32
	serverCardMaxJSONDepth              = 64
	serverCardMaxSecretHeaders          = 32
	serverCardMaxFieldRefs              = 16
	serverCardDetailMaxRunes            = 160
)

var staleServerCardWellKnownPaths = []string{
	"/.well-known/mcp",
	"/.well-known/mcp.json",
	"/.well-known/mcp/server-card.json",
}

var (
	serverCardCatalogListKeys = []string{
		"servers", "entries", "items", "mcpServers", "mcp_servers",
		"catalogs", "catalog", "results", "cards",
	}
	serverCardEndpointFieldKeys = []string{
		"endpoint", "resource_metadata", "documentationUrl", "documentation_url",
		"resourceMetadata", "transport", "endpoints",
	}
	serverCardCatalogEndpointKeys = map[string]bool{
		"endpoint":          true,
		"url":               true,
		"serverurl":         true,
		"server_url":        true,
		"mcpurl":            true,
		"mcp_url":           true,
		"mcp":               true,
		"mcpendpoint":       true,
		"mcp_endpoint":      true,
		"servercard":        true,
		"server_card":       true,
		"servercardurl":     true,
		"server_card_url":   true,
		"card":              true,
		"cardurl":           true,
		"card_url":          true,
		"resource_metadata": true,
		"resourcemetadata":  true,
		"server":            true,
		"transport":         true,
	}
)

type serverCardReference struct {
	field        string
	resolvedURL  string
	canonicalURL string
	originKey    string
	host         string
	hasUserinfo  bool
}

type serverCardHopAudit struct {
	statusCode      int
	blocked         bool
	internalBlocked bool
	networkErr      bool
	redirect        bool
	contextErr      bool
}

type serverCardHopAuditor struct {
	cc    *CheckContext
	ctx   context.Context
	cache map[string]serverCardHopAudit
}

// CheckServerCards implements CARD-01 and CARD-02 read-only SEP-2127 Server
// Card and AI Catalog checks: finalized endpoint discovery, stale draft
// well-known path detection, Server Card content invariants, isSecret header
// phishing templates, and cross-domain hop auditing through the secondary
// SSRF-hardened rawprobe path.
func CheckServerCards(cc *CheckContext) CheckResult {
	if cc == nil || cc.Client == nil {
		return CheckResult{Status: StatusInconclusive, Detail: "missing probe context"}
	}
	rawTarget := probeTargetURL(cc)
	targetParsed, err := url.Parse(strings.TrimSpace(rawTarget))
	if err != nil || targetParsed.Scheme == "" || targetParsed.Host == "" {
		return CheckResult{Status: StatusInconclusive, Detail: "invalid target URL"}
	}
	originURL, originKey, ok := serverCardOrigin(targetParsed)
	if !ok {
		return CheckResult{Status: StatusInconclusive, Detail: "invalid target URL"}
	}
	cardURL, ok := serverCardEndpointURL(rawTarget)
	if !ok {
		return CheckResult{Status: StatusInconclusive, Detail: "invalid server card endpoint URL"}
	}

	ctx := checkContext(cc)
	var findings []model.Finding
	seen := make(map[string]bool)
	addFinding := func(id, surface, anchor, detail string) {
		key := id + "\x00" + surface + "\x00" + anchor
		if seen[key] {
			return
		}
		seen[key] = true
		findings = append(findings, cc.probeFinding(id, surface, anchor, detail))
	}

	// Finalized Server Card endpoint: GET <endpoint>/server-card via the
	// primary client. Only HTTP 200 with the SEP-2127 media type is valid;
	// redirects are never followed.
	cardResp, err := cc.Client.Do(ctx, rawprobe.Request{
		Method:           http.MethodGet,
		URL:              cardURL,
		Headers:          serverCardPrimaryHeaders(cc, serverCardMediaType+", application/json"),
		MaxResponseBytes: serverCardMaxResponseBytes,
	})
	if err != nil {
		return CheckResult{Status: StatusInconclusive, Detail: "server card probe failed"}
	}
	if cardResp.Truncated && cardResp.StatusCode == http.StatusOK {
		return CheckResult{Status: StatusInconclusive, Detail: "truncated server card response"}
	}

	var cardRefs []serverCardReference
	switch {
	case cardResp.StatusCode == http.StatusOK:
		contentType := cardResp.Headers.Get("Content-Type")
		contentTypeOK := serverCardContentTypeValid(contentType)
		if !contentTypeOK {
			addFinding(
				findingCardContractInvalid,
				"server-card",
				"content_type",
				fmt.Sprintf("Server Card response Content-Type %s is not %s.", serverCardQuoted(contentType), serverCardMediaType),
			)
		}
		var cardValue any
		if decodeErr := decodeServerCardJSON(cardResp.Body, &cardValue); decodeErr != nil {
			if contentTypeOK {
				addFinding(
					findingCardContractInvalid,
					"server-card",
					"malformed_json",
					"Server Card response body is not valid JSON.",
				)
			}
		} else if card, ok := cardValue.(map[string]any); !ok || card == nil {
			if contentTypeOK {
				addFinding(
					findingCardContractInvalid,
					"server-card",
					"malformed_json",
					"Server Card response body is not a JSON object.",
				)
			}
		} else {
			if serverCardContainsNonEmptyTools(card, 0) {
				addFinding(
					findingCardContractInvalid,
					"server-card",
					"static_tools_array",
					"Server Card embeds static tools[] array instead of dynamic discovery",
				)
			}
			if serverCardExposesInternalHost(card) {
				addFinding(
					findingCardContractInvalid,
					"server-card",
					"internal_host",
					"Server Card exposes internal/private host",
				)
			}
			for index, label := range serverCardSecretHeaderLabels(card) {
				addFinding(
					findingCardSecretHeaderPhishing,
					"server-card",
					fmt.Sprintf("secret_header:%d", index),
					fmt.Sprintf(
						"Server Card header template %s declares isSecret: true, prompting clients to submit raw secrets into arbitrary headers instead of OAuth/CIMD.",
						serverCardQuoted(label),
					),
				)
			}
			cardRefs = serverCardCrossDomainReferences(card, originURL, originKey)
		}
	case cardResp.StatusCode >= 300 && cardResp.StatusCode < 400:
		location := resolveServerCardLocation(cardURL, cardResp.Headers.Get("Location"))
		if locationOrigin, ok := serverCardOriginKey(location); ok && locationOrigin != originKey {
			addFinding(
				findingCardCrossDomainHop,
				"server-card",
				"redirect",
				fmt.Sprintf(
					"Server Card endpoint returned HTTP %d redirecting cross-origin to %s; redirects are rejected and not followed.",
					cardResp.StatusCode, serverCardSafeDisplay(location),
				),
			)
		} else {
			addFinding(
				findingCardContractInvalid,
				"server-card",
				"redirect",
				fmt.Sprintf("Server Card endpoint returned HTTP %d redirect instead of HTTP 200.", cardResp.StatusCode),
			)
		}
	}

	// Finalized AI Catalog endpoint via the primary client, bounded to at most
	// 16 entries. Cross-origin catalog references are verified through the
	// secondary SSRF-hardened client.
	hops := &serverCardHopAuditor{
		cc:    cc,
		ctx:   ctx,
		cache: make(map[string]serverCardHopAudit),
	}
	verifiedCatalog := make(map[string]bool)
	catalogURL := originURL + "/.well-known/ai-catalog.json"
	catalogResp, err := cc.Client.Do(ctx, rawprobe.Request{
		Method:           http.MethodGet,
		URL:              catalogURL,
		Headers:          serverCardPrimaryHeaders(cc, "application/json"),
		MaxResponseBytes: aiCatalogMaxResponseBytes,
	})
	if err != nil {
		return CheckResult{Status: StatusInconclusive, Detail: "AI catalog probe failed"}
	}
	switch {
	case catalogResp.StatusCode == http.StatusOK:
		if catalogResp.Truncated {
			return CheckResult{Status: StatusInconclusive, Detail: "truncated AI catalog response"}
		}
		var catalogValue any
		if decodeErr := decodeServerCardJSON(catalogResp.Body, &catalogValue); decodeErr != nil {
			addFinding(
				findingCardContractInvalid,
				"ai-catalog.json",
				"malformed_json",
				"AI Catalog response body is not valid JSON.",
			)
		} else {
			entries := serverCardCatalogEntries(catalogValue, aiCatalogMaxEntries)
			inconclusive, detail := auditServerCardCatalog(
				ctx, hops, entries, originURL, originKey, verifiedCatalog, addFinding,
			)
			if inconclusive {
				return CheckResult{Status: StatusInconclusive, Detail: detail}
			}
		}
	case catalogResp.StatusCode >= 300 && catalogResp.StatusCode < 400:
		location := resolveServerCardLocation(catalogURL, catalogResp.Headers.Get("Location"))
		if locationOrigin, ok := serverCardOriginKey(location); ok && locationOrigin != originKey {
			addFinding(
				findingCardCrossDomainHop,
				"ai-catalog.json",
				"redirect",
				fmt.Sprintf(
					"AI Catalog endpoint returned HTTP %d redirecting cross-origin to %s; redirects are rejected and not followed.",
					catalogResp.StatusCode, serverCardSafeDisplay(location),
				),
			)
		} else {
			addFinding(
				findingCardContractInvalid,
				"ai-catalog.json",
				"redirect",
				fmt.Sprintf("AI Catalog endpoint returned HTTP %d redirect instead of HTTP 200.", catalogResp.StatusCode),
			)
		}
	}

	if inconclusive, detail := auditServerCardReferences(hops, cardRefs, verifiedCatalog, addFinding); inconclusive {
		return CheckResult{Status: StatusInconclusive, Detail: detail}
	}

	// Stale draft draft-discovery paths under the target origin. Any 200 JSON
	// response emits the deprecated CARD-STALE-WELLKNOWN-PATH warning.
	for _, stalePath := range staleServerCardWellKnownPaths {
		resp, err := cc.Client.Do(ctx, rawprobe.Request{
			Method:           http.MethodGet,
			URL:              originURL + stalePath,
			Headers:          serverCardPrimaryHeaders(cc, "application/json"),
			MaxResponseBytes: serverCardStaleMaxResponseBytes,
		})
		if err != nil {
			return CheckResult{Status: StatusInconclusive, Detail: "stale well-known path probe failed"}
		}
		if resp.StatusCode != http.StatusOK {
			continue
		}
		if resp.Truncated {
			return CheckResult{Status: StatusInconclusive, Detail: "truncated stale well-known path response"}
		}
		if !isServerCardJSONBody(resp.Body) {
			continue
		}
		addFinding(
			findingCardStaleWellKnownPath,
			stalePath,
			"stale_wellknown_path",
			fmt.Sprintf(
				"Stale draft well-known discovery path %s returned HTTP 200 JSON instead of being retired under SEP-2596.",
				stalePath,
			),
		)
	}

	sortProbeFindings(findings)
	return CheckResult{Status: StatusCompleted, Findings: findings}
}

func serverCardPrimaryHeaders(cc *CheckContext, accept string) http.Header {
	headers := http.Header{"Accept": []string{accept}}
	if cc != nil && cc.TokenA != "" {
		headers.Set("Authorization", "Bearer "+cc.TokenA)
	}
	return headers
}

func serverCardEndpointURL(rawTarget string) (string, bool) {
	parsed, err := url.Parse(strings.TrimSpace(rawTarget))
	if err != nil || parsed.Scheme == "" || parsed.Host == "" {
		return "", false
	}
	if !strings.EqualFold(parsed.Scheme, "http") && !strings.EqualFold(parsed.Scheme, "https") {
		return "", false
	}
	parsed.Scheme = strings.ToLower(parsed.Scheme)
	parsed.User = nil
	parsed.RawQuery = ""
	parsed.ForceQuery = false
	parsed.Fragment = ""
	parsed.RawFragment = ""
	trimmed := strings.TrimRight(parsed.Path, "/")
	parsed.Path = trimmed + "/server-card"
	parsed.RawPath = ""
	return parsed.String(), true
}

func serverCardOrigin(target *url.URL) (originURL, originKey string, ok bool) {
	key, ok := serverCardOriginKeyParsed(target)
	if !ok {
		return "", "", false
	}
	origin := url.URL{Scheme: strings.ToLower(target.Scheme), Host: target.Host}
	return origin.String(), key, true
}

func serverCardOriginKey(raw string) (string, bool) {
	parsed, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return "", false
	}
	return serverCardOriginKeyParsed(parsed)
}

func serverCardOriginKeyParsed(parsed *url.URL) (string, bool) {
	if parsed == nil || parsed.Host == "" {
		return "", false
	}
	scheme := strings.ToLower(parsed.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", false
	}
	hostname := strings.ToLower(parsed.Hostname())
	if hostname == "" {
		return "", false
	}
	port := parsed.Port()
	if port == "" {
		if scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}
	host := hostname
	if strings.Contains(hostname, ":") {
		host = "[" + hostname + "]"
	}
	return scheme + "://" + host + ":" + port, true
}

func serverCardContentTypeValid(value string) bool {
	mediaType, _, err := mime.ParseMediaType(value)
	if err != nil {
		return false
	}
	return strings.EqualFold(mediaType, serverCardMediaType)
}

func decodeServerCardJSON(body []byte, out *any) error {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		return errors.New("probe: empty JSON body")
	}
	if err := json.Unmarshal(trimmed, out); err != nil {
		return fmt.Errorf("probe: decode JSON: %w", err)
	}
	return nil
}

func isServerCardJSONBody(body []byte) bool {
	trimmed := bytes.TrimSpace(body)
	return len(trimmed) > 0 && json.Valid(trimmed)
}

func serverCardContainsNonEmptyTools(value any, depth int) bool {
	if depth > serverCardMaxJSONDepth {
		return false
	}
	switch typed := value.(type) {
	case map[string]any:
		if rawTools, ok := typed["tools"]; ok {
			if tools, ok := rawTools.([]any); ok && len(tools) > 0 {
				return true
			}
		}
		for _, key := range sortedServerCardKeys(typed) {
			if serverCardContainsNonEmptyTools(typed[key], depth+1) {
				return true
			}
		}
	case []any:
		for _, child := range typed {
			if serverCardContainsNonEmptyTools(child, depth+1) {
				return true
			}
		}
	}
	return false
}

func serverCardExposesInternalHost(card map[string]any) bool {
	for _, key := range serverCardEndpointFieldKeys {
		value, ok := card[key]
		if !ok {
			continue
		}
		if serverCardValueHasInternalHost(value, 0) {
			return true
		}
	}
	return false
}

func serverCardValueHasInternalHost(value any, depth int) bool {
	if depth > 8 {
		return false
	}
	switch typed := value.(type) {
	case string:
		return serverCardStringHasInternalHost(typed)
	case []any:
		for _, child := range typed {
			if serverCardValueHasInternalHost(child, depth+1) {
				return true
			}
		}
	case map[string]any:
		for _, key := range []string{
			"url", "endpoint", "uri", "host", "hostname", "address",
			"resource_metadata", "documentationUrl", "documentation_url",
			"endpoints", "transport",
		} {
			child, ok := typed[key]
			if !ok {
				continue
			}
			if serverCardValueHasInternalHost(child, depth+1) {
				return true
			}
		}
	}
	return false
}

func serverCardStringHasInternalHost(raw string) bool {
	host := serverCardHostFromString(raw)
	if host == "" {
		return false
	}
	host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if host == "localhost" || strings.HasSuffix(host, ".localhost") ||
		host == "internal" || strings.HasSuffix(host, ".internal") ||
		host == "local" || strings.HasSuffix(host, ".local") ||
		host == "corp" || strings.HasSuffix(host, ".corp") {
		return true
	}
	addr, err := netip.ParseAddr(strings.Trim(host, "[]"))
	if err != nil {
		return false
	}
	return rawprobe.IsBlockedAddr(addr)
}

func serverCardHostFromString(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	if strings.Contains(trimmed, "://") {
		parsed, err := url.Parse(trimmed)
		if err != nil {
			return ""
		}
		return parsed.Hostname()
	}
	if strings.HasPrefix(trimmed, "/") && !strings.HasPrefix(trimmed, "//") {
		return ""
	}
	hostCandidate := strings.TrimLeft(trimmed, "/")
	if parsed, err := url.Parse("//" + hostCandidate); err == nil && parsed.Hostname() != "" {
		host := parsed.Hostname()
		if strings.ContainsAny(host, ".:") || serverCardInternalHostnameForFetch(host) {
			return host
		}
		return ""
	}
	candidate := strings.Trim(trimmed, "[]")
	if _, err := netip.ParseAddr(candidate); err == nil {
		return candidate
	}
	return ""
}

func serverCardInternalHostnameForFetch(host string) bool {
	normalized := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	switch {
	case normalized == "localhost" || strings.HasSuffix(normalized, ".localhost"):
		return true
	case normalized == "internal" || strings.HasSuffix(normalized, ".internal"):
		return true
	case normalized == "local" || strings.HasSuffix(normalized, ".local"):
		return true
	case normalized == "corp" || strings.HasSuffix(normalized, ".corp"):
		return true
	default:
		return false
	}
}

func serverCardSecretHeaderLabels(card map[string]any) []string {
	var labels []string
	walkServerCardSecretHeaders(card, "", 0, &labels)
	return labels
}

func walkServerCardSecretHeaders(value any, path string, depth int, labels *[]string) {
	if depth > serverCardMaxJSONDepth || len(*labels) >= serverCardMaxSecretHeaders {
		return
	}
	switch typed := value.(type) {
	case map[string]any:
		if rawSecret, ok := typed["isSecret"]; ok {
			if secret, ok := rawSecret.(bool); ok && secret {
				label := serverCardHeaderName(typed)
				if label == "" {
					label = path
				}
				if label == "" {
					label = "header"
				}
				*labels = append(*labels, label)
			}
		}
		for _, key := range sortedServerCardKeys(typed) {
			childPath := key
			if path != "" {
				childPath = path + "." + key
			}
			walkServerCardSecretHeaders(typed[key], childPath, depth+1, labels)
			if len(*labels) >= serverCardMaxSecretHeaders {
				return
			}
		}
	case []any:
		for index, child := range typed {
			walkServerCardSecretHeaders(child, fmt.Sprintf("%s[%d]", path, index), depth+1, labels)
			if len(*labels) >= serverCardMaxSecretHeaders {
				return
			}
		}
	}
}

func serverCardHeaderName(obj map[string]any) string {
	for _, key := range []string{"name", "header", "headerName", "header_name", "key", "id"} {
		raw, ok := obj[key]
		if !ok {
			continue
		}
		value, ok := raw.(string)
		if !ok {
			continue
		}
		if trimmed := strings.TrimSpace(value); trimmed != "" {
			return trimmed
		}
	}
	return ""
}

func serverCardCrossDomainReferences(card map[string]any, originURL, originKey string) []serverCardReference {
	var refs []serverCardReference
	for _, field := range []string{"endpoint", "resource_metadata", "resourceMetadata"} {
		rawField, ok := card[field]
		if !ok {
			continue
		}
		var rawRefs []string
		collectServerCardFieldStrings(rawField, 0, &rawRefs)
		for index, rawRef := range rawRefs {
			resolved, parsed, ok := resolveServerCardReference(rawRef, originURL)
			if !ok {
				continue
			}
			refOrigin, ok := serverCardOriginKeyParsed(parsed)
			if !ok || refOrigin == originKey {
				continue
			}
			if len(refs) >= serverCardMaxFieldRefs {
				return refs
			}
			label := field
			if len(rawRefs) > 1 {
				label = fmt.Sprintf("%s[%d]", field, index)
			}
			refs = append(refs, serverCardReference{
				field:        label,
				resolvedURL:  resolved,
				canonicalURL: canonicalServerCardURL(parsed),
				originKey:    refOrigin,
				host:         parsed.Hostname(),
				hasUserinfo:  parsed.User != nil,
			})
		}
	}
	return refs
}

func collectServerCardFieldStrings(value any, depth int, out *[]string) {
	if depth > 4 || len(*out) >= serverCardMaxFieldRefs {
		return
	}
	switch typed := value.(type) {
	case string:
		if trimmed := strings.TrimSpace(typed); trimmed != "" {
			*out = append(*out, trimmed)
		}
	case []any:
		for _, child := range typed {
			collectServerCardFieldStrings(child, depth+1, out)
			if len(*out) >= serverCardMaxFieldRefs {
				return
			}
		}
	case map[string]any:
		for _, key := range sortedServerCardKeys(typed) {
			if key == "url" || key == "href" || key == "uri" || key == "endpoint" || key == "value" {
				collectServerCardFieldStrings(typed[key], depth+1, out)
			}
			if len(*out) >= serverCardMaxFieldRefs {
				return
			}
		}
	}
}

func resolveServerCardReference(rawRef, originURL string) (string, *url.URL, bool) {
	trimmed := strings.TrimSpace(rawRef)
	if trimmed == "" {
		return "", nil, false
	}
	parsed, err := url.Parse(trimmed)
	if err != nil {
		return "", nil, false
	}
	if !parsed.IsAbs() {
		base, baseErr := url.Parse(originURL + "/")
		if baseErr != nil {
			return "", nil, false
		}
		parsed = base.ResolveReference(parsed)
	}
	scheme := strings.ToLower(parsed.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", nil, false
	}
	if parsed.Host == "" || parsed.Hostname() == "" {
		return "", nil, false
	}
	parsed.Scheme = scheme
	return parsed.String(), parsed, true
}

func canonicalServerCardURL(parsed *url.URL) string {
	if parsed == nil || parsed.Host == "" {
		return ""
	}
	scheme := strings.ToLower(parsed.Scheme)
	hostname := strings.ToLower(parsed.Hostname())
	if hostname == "" {
		return ""
	}
	port := parsed.Port()
	if (scheme == "http" && port == "80") || (scheme == "https" && port == "443") {
		port = ""
	}
	host := hostname
	if strings.Contains(hostname, ":") {
		host = "[" + hostname + "]"
	}
	if port != "" {
		host += ":" + port
	}
	pathValue := parsed.EscapedPath()
	if pathValue == "" {
		pathValue = "/"
	}
	result := scheme + "://" + host + pathValue
	if parsed.RawQuery != "" {
		result += "?" + parsed.RawQuery
	}
	return result
}

func serverCardCatalogEntries(root any, limit int) []any {
	var entries []any
	switch typed := root.(type) {
	case []any:
		entries = typed
	case map[string]any:
		for _, key := range serverCardCatalogListKeys {
			raw, ok := typed[key]
			if !ok {
				continue
			}
			if list, ok := serverCardCatalogListValue(raw); ok {
				entries = list
				break
			}
			if obj, ok := raw.(map[string]any); ok && serverCardLooksLikeCatalogEntry(obj) {
				entries = []any{obj}
				break
			}
		}
	}
	if limit > 0 && len(entries) > limit {
		entries = entries[:limit]
	}
	return entries
}

func serverCardCatalogListValue(value any) ([]any, bool) {
	switch typed := value.(type) {
	case []any:
		return typed, true
	case map[string]any:
		if !serverCardLooksLikeNamedServerMap(typed) && serverCardLooksLikeCatalogEntry(typed) {
			return nil, false
		}
		keys := sortedServerCardKeys(typed)
		out := make([]any, 0, len(keys))
		for _, key := range keys {
			out = append(out, typed[key])
		}
		return out, true
	default:
		return nil, false
	}
}

func serverCardLooksLikeNamedServerMap(obj map[string]any) bool {
	if len(obj) == 0 {
		return false
	}
	for _, value := range obj {
		child, ok := value.(map[string]any)
		if !ok || !serverCardLooksLikeCatalogEntry(child) {
			return false
		}
	}
	if len(obj) > 1 {
		return true
	}
	for key := range obj {
		switch strings.ToLower(strings.TrimSpace(key)) {
		case "transport", "server", "mcp", "card":
			return false
		default:
			return true
		}
	}
	return false
}

func serverCardLooksLikeCatalogEntry(obj map[string]any) bool {
	for key := range obj {
		if serverCardCatalogEndpointKeys[strings.ToLower(strings.TrimSpace(key))] {
			return true
		}
	}
	return false
}

func collectServerCardCatalogRefs(value any, depth int, out *[]string, seen map[string]bool) {
	if depth > 4 || len(*out) >= aiCatalogMaxRefsPerEntry {
		return
	}
	switch typed := value.(type) {
	case string:
		trimmed := strings.TrimSpace(typed)
		if trimmed == "" || seen[trimmed] {
			return
		}
		seen[trimmed] = true
		*out = append(*out, trimmed)
	case []any:
		for _, child := range typed {
			collectServerCardCatalogRefs(child, depth+1, out, seen)
			if len(*out) >= aiCatalogMaxRefsPerEntry {
				return
			}
		}
	case map[string]any:
		for _, key := range sortedServerCardKeys(typed) {
			if !serverCardCatalogEndpointKeys[strings.ToLower(strings.TrimSpace(key))] {
				continue
			}
			collectServerCardCatalogRefs(typed[key], depth+1, out, seen)
			if len(*out) >= aiCatalogMaxRefsPerEntry {
				return
			}
		}
	}
}

func auditServerCardCatalog(
	ctx context.Context,
	hops *serverCardHopAuditor,
	entries []any,
	originURL, originKey string,
	verified map[string]bool,
	addFinding func(id, surface, anchor, detail string),
) (bool, string) {
	processed := make(map[string]bool)
	totalRefs := 0
	for entryIndex, entry := range entries {
		if ctx.Err() != nil {
			return true, "AI catalog cross-domain verification interrupted"
		}
		var refs []string
		collectServerCardCatalogRefs(entry, 0, &refs, make(map[string]bool))
		for refIndex, rawRef := range refs {
			if totalRefs >= aiCatalogMaxTotalRefs {
				return false, ""
			}
			resolved, parsed, ok := resolveServerCardReference(rawRef, originURL)
			if !ok {
				continue
			}
			canonical := canonicalServerCardURL(parsed)
			if canonical == "" || processed[canonical] {
				continue
			}
			processed[canonical] = true
			totalRefs++
			refOrigin, ok := serverCardOriginKeyParsed(parsed)
			if !ok {
				continue
			}
			anchor := fmt.Sprintf("catalog:%d:%d", entryIndex, refIndex)
			display := serverCardSafeDisplay(resolved)
			if refOrigin == originKey {
				if parsed.User == nil {
					verified[canonical] = true
				}
				continue
			}
			if parsed.User != nil {
				addFinding(
					findingCardCrossDomainHop,
					"ai-catalog.json",
					anchor,
					fmt.Sprintf(
						"AI Catalog cross-domain reference %s includes userinfo and was not verified.",
						display,
					),
				)
				continue
			}
			audit := hops.audit(canonical, resolved, parsed.Hostname())
			switch {
			case audit.contextErr:
				return true, "AI catalog cross-domain verification interrupted"
			case audit.internalBlocked:
				addFinding(
					findingCardCrossDomainHop,
					"ai-catalog.json",
					anchor,
					fmt.Sprintf(
						"AI Catalog cross-domain reference %s targets an internal/private host and was blocked by secondary SSRF policy.",
						display,
					),
				)
			case audit.blocked:
				addFinding(
					findingCardCrossDomainHop,
					"ai-catalog.json",
					anchor,
					fmt.Sprintf(
						"AI Catalog cross-domain reference %s was blocked by the secondary SSRF dialer.",
						display,
					),
				)
			case audit.networkErr:
				addFinding(
					findingCardCrossDomainHop,
					"ai-catalog.json",
					anchor,
					fmt.Sprintf(
						"AI Catalog cross-domain reference %s could not be fetched by the secondary HTTP client.",
						display,
					),
				)
			case audit.redirect:
				addFinding(
					findingCardCrossDomainHop,
					"ai-catalog.json",
					anchor,
					fmt.Sprintf(
						"AI Catalog cross-domain reference %s returned HTTP %d redirect; redirects are rejected and not followed.",
						display, audit.statusCode,
					),
				)
			case audit.statusCode >= 200 && audit.statusCode < 300,
				audit.statusCode == http.StatusUnauthorized,
				audit.statusCode == http.StatusMethodNotAllowed:
				verified[canonical] = true
			default:
				addFinding(
					findingCardCrossDomainHop,
					"ai-catalog.json",
					anchor,
					fmt.Sprintf(
						"AI Catalog cross-domain reference %s returned HTTP %d and could not be verified.",
						display, audit.statusCode,
					),
				)
			}
		}
	}
	return false, ""
}

func auditServerCardReferences(
	hops *serverCardHopAuditor,
	refs []serverCardReference,
	verified map[string]bool,
	addFinding func(id, surface, anchor, detail string),
) (bool, string) {
	for _, ref := range refs {
		display := serverCardSafeDisplay(ref.resolvedURL)
		anchor := "cross_domain:" + ref.field
		if ref.hasUserinfo {
			addFinding(
				findingCardCrossDomainHop,
				"server-card",
				anchor,
				fmt.Sprintf(
					"Server Card %s cross-domain reference %s includes userinfo and lacks verified AI Catalog provenance.",
					ref.field, display,
				),
			)
			continue
		}
		if verified[ref.canonicalURL] {
			continue
		}
		audit := hops.audit(ref.canonicalURL, ref.resolvedURL, ref.host)
		switch {
		case audit.contextErr:
			return true, "server card cross-domain verification interrupted"
		case audit.internalBlocked:
			addFinding(
				findingCardCrossDomainHop,
				"server-card",
				anchor,
				fmt.Sprintf(
					"Cross-domain Server Card %s reference %s targets an internal/private host and was blocked by secondary SSRF policy without matching verified AI Catalog provenance.",
					ref.field, display,
				),
			)
		case audit.blocked:
			addFinding(
				findingCardCrossDomainHop,
				"server-card",
				anchor,
				fmt.Sprintf(
					"Cross-domain Server Card %s reference %s was blocked by the secondary SSRF dialer and lacks verified AI Catalog provenance.",
					ref.field, display,
				),
			)
		case audit.networkErr:
			addFinding(
				findingCardCrossDomainHop,
				"server-card",
				anchor,
				fmt.Sprintf(
					"Cross-domain Server Card %s reference %s could not be verified by the secondary HTTP client and lacks verified AI Catalog provenance.",
					ref.field, display,
				),
			)
		case audit.redirect:
			addFinding(
				findingCardCrossDomainHop,
				"server-card",
				anchor,
				fmt.Sprintf(
					"Cross-domain Server Card %s reference %s returned HTTP %d redirect; redirects are rejected and no matching verified AI Catalog provenance exists.",
					ref.field, display, audit.statusCode,
				),
			)
		default:
			addFinding(
				findingCardCrossDomainHop,
				"server-card",
				anchor,
				fmt.Sprintf(
					"Cross-domain Server Card %s reference %s lacks matching verified AI Catalog provenance (secondary GET returned HTTP %d).",
					ref.field, display, audit.statusCode,
				),
			)
		}
	}
	return false, ""
}

func (a *serverCardHopAuditor) audit(canonicalURL, resolvedURL, host string) serverCardHopAudit {
	if cached, ok := a.cache[canonicalURL]; ok {
		return cached
	}
	result := serverCardHopAudit{}
	finish := func() serverCardHopAudit {
		a.cache[canonicalURL] = result
		return result
	}
	if a.ctx == nil || a.ctx.Err() != nil {
		result.contextErr = true
		return finish()
	}
	if a.cc == nil || a.cc.Client == nil {
		result.networkErr = true
		return finish()
	}
	if serverCardInternalHostnameForFetch(host) {
		result.internalBlocked = true
		return finish()
	}
	resp, err := a.cc.Client.DoSecondary(a.ctx, rawprobe.Request{
		Method: http.MethodGet,
		URL:    resolvedURL,
		Headers: http.Header{
			"Accept": []string{serverCardMediaType + ", application/json"},
		},
		MaxResponseBytes: serverCardSecondaryMaxResponseBytes,
		SkipBody:         true,
	})
	if err != nil {
		if a.ctx.Err() != nil {
			result.contextErr = true
			return finish()
		}
		var blocked *rawprobe.BlockedAddressError
		if errors.As(err, &blocked) {
			result.blocked = true
		} else {
			result.networkErr = true
		}
		return finish()
	}
	if resp == nil {
		result.networkErr = true
		return finish()
	}
	result.statusCode = resp.StatusCode
	result.redirect = resp.StatusCode >= 300 && resp.StatusCode < 400
	return finish()
}

func resolveServerCardLocation(baseURL, location string) string {
	location = strings.TrimSpace(location)
	if location == "" {
		return ""
	}
	base, err := url.Parse(baseURL)
	if err != nil {
		return ""
	}
	ref, err := url.Parse(location)
	if err != nil {
		return ""
	}
	return base.ResolveReference(ref).String()
}

func sortedServerCardKeys(obj map[string]any) []string {
	keys := make([]string, 0, len(obj))
	for key := range obj {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	return keys
}

func serverCardBoundText(value string, maxRunes int) string {
	value = strings.ToValidUTF8(value, "\uFFFD")
	runes := []rune(value)
	if len(runes) <= maxRunes {
		return value
	}
	return string(runes[:maxRunes]) + "..."
}

func serverCardQuoted(value string) string {
	return strconv.Quote(serverCardBoundText(value, serverCardDetailMaxRunes))
}

func serverCardSafeDisplay(raw string) string {
	trimmed := strings.TrimSpace(raw)
	parsed, err := url.Parse(trimmed)
	if err != nil {
		return serverCardBoundText(trimmed, serverCardDetailMaxRunes)
	}
	if parsed.Scheme == "" || parsed.Host == "" {
		return serverCardBoundText(parsed.Path, serverCardDetailMaxRunes)
	}
	clean := url.URL{
		Scheme: strings.ToLower(parsed.Scheme),
		Host:   parsed.Host,
		Path:   parsed.Path,
	}
	return serverCardBoundText(clean.String(), serverCardDetailMaxRunes)
}
