package probe

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/Timatoot/telltale/internal/model"
	"github.com/Timatoot/telltale/internal/rawprobe"
	"github.com/Timatoot/telltale/internal/wif"
)

const idjagUntrustedIssuer = "https://untrusted-idp.telltale.invalid"

// ValidateSPIFFEURI validates a SEP-1933 SPIFFE workload identity URI. The
// implementation lives in the offline-safe internal/wif package so static
// audit extraction and live probes enforce identical invariants.
func ValidateSPIFFEURI(uri string) error {
	return wif.ValidateSPIFFEURI(uri)
}

// CheckIDJAG implements AUTH-07: it probes OAuth token endpoints with a
// synthetic untrusted ID-JAG issuer to detect leaked IdP allowlists and, only
// under --active-conformance, improper refresh-token issuance. ID-JAG token
// reuse within its validity window is explicitly allowed by SEP-990 and is
// never reported (P2-RISK-04).
func CheckIDJAG(cc *CheckContext) CheckResult {
	if cc == nil || cc.Client == nil {
		return CheckResult{Status: StatusInconclusive, Detail: "missing probe context"}
	}
	flow, err := loadOAuthFlow(cc)
	if err != nil {
		return CheckResult{Status: StatusInconclusive, Detail: "oauth ID-JAG metadata probe failed"}
	}
	if !flow.applicable || flow.prm == nil {
		return CheckResult{Status: StatusCompleted, Detail: "ID-JAG checks not_applicable: no protected resource metadata"}
	}

	now := time.Now()
	var findings []model.Finding
	probed := false
	for index, asURL := range boundedOAuthAuthorizationServers(flow.prm) {
		metadata, problem := loadOAuthASMetadata(cc, asURL)
		if problem != "" || metadata == nil {
			continue
		}
		tokenEndpoint := strings.TrimSpace(metadata.TokenEndpoint)
		if tokenEndpoint == "" || oauthEndpointSchemeViolation(tokenEndpoint) != "" {
			continue
		}
		probed = true
		resp, probeErr := cc.doIDJAGExchangeProbe(tokenEndpoint, now)
		if probeErr != nil {
			return CheckResult{Status: StatusInconclusive, Detail: "ID-JAG token exchange probe failed"}
		}
		if resp.Truncated {
			return CheckResult{Status: StatusInconclusive, Detail: "truncated ID-JAG token exchange response"}
		}
		if leaked, reason := detectIDJAGLeak(resp); leaked {
			findings = append(findings, cc.probeFinding(
				findingAuthIDJAGLeakedIDPList,
				"token_endpoint",
				fmt.Sprintf("as:%d:idjag_leaked_idp_list", index),
				fmt.Sprintf("ID-JAG token exchange error response exposed IdP allowlist details (%s).", reason),
			))
		}
		if cc.ActiveConformance && idjagResponseIssuedRefreshToken(resp.Body) {
			findings = append(findings, cc.probeFinding(
				findingAuthIDJAGRefreshIssued,
				"token_endpoint",
				fmt.Sprintf("as:%d:idjag_refresh_issued", index),
				"ID-JAG token exchange response included a non-empty refresh_token field.",
			))
		}
	}
	sortProbeFindings(findings)
	result := CheckResult{Status: StatusCompleted, Findings: findings}
	if !probed {
		result.Detail = "ID-JAG checks not_applicable: no usable OAuth token endpoint"
	}
	return result
}

type idjagAssertionHeader struct {
	Typ string `json:"typ"`
	Alg string `json:"alg"`
}

type idjagAssertionClaims struct {
	Iss string `json:"iss"`
	Sub string `json:"sub"`
	Aud string `json:"aud,omitempty"`
	IAT int64  `json:"iat"`
	Exp int64  `json:"exp"`
	JTI string `json:"jti"`
}

func buildIDJAGAssertion(now time.Time, audience string) (string, error) {
	headerJSON, err := json.Marshal(idjagAssertionHeader{Typ: "JWT", Alg: "ES256"})
	if err != nil {
		return "", fmt.Errorf("marshal ID-JAG probe header: %w", err)
	}
	claims := idjagAssertionClaims{
		Iss: idjagUntrustedIssuer,
		Sub: "telltale-idjag-probe",
		Aud: audience,
		IAT: now.Unix(),
		Exp: now.Add(5 * time.Minute).Unix(),
		JTI: "telltale-idjag-probe",
	}
	payloadJSON, err := json.Marshal(claims)
	if err != nil {
		return "", fmt.Errorf("marshal ID-JAG probe claims: %w", err)
	}
	// The probe exercises error-path allowlist leakage, not signature
	// acceptance; the synthetic signature is fixed, non-secret padding.
	signature := make([]byte, 64)
	return base64.RawURLEncoding.EncodeToString(headerJSON) + "." +
		base64.RawURLEncoding.EncodeToString(payloadJSON) + "." +
		base64.RawURLEncoding.EncodeToString(signature), nil
}

func (cc *CheckContext) doIDJAGExchangeProbe(endpoint string, now time.Time) (*rawprobe.Response, error) {
	audience := probeTargetURL(cc)
	if audience == "" {
		audience = "https://mcp.telltale.invalid"
	}
	assertion, err := buildIDJAGAssertion(now, audience)
	if err != nil {
		return nil, err
	}
	form := url.Values{}
	form.Set("grant_type", "urn:ietf:params:oauth:grant-type:token-exchange")
	form.Set("subject_token", assertion)
	form.Set("subject_token_type", "urn:ietf:params:oauth:token-type:jwt")
	form.Set("requested_token_type", "urn:ietf:params:oauth:token-type:access_token")
	form.Set("issuer", idjagUntrustedIssuer)
	form.Set("assertion", assertion)
	headers := http.Header{
		"Content-Type": []string{"application/x-www-form-urlencoded"},
		"Accept":       []string{"application/json"},
	}
	return cc.Client.DoSecondary(checkContext(cc), rawprobe.Request{
		Method:           http.MethodPost,
		URL:              endpoint,
		Headers:          headers,
		Body:             []byte(form.Encode()),
		MaxResponseBytes: oauthTokenMaxResponseBytes,
	})
}

func detectIDJAGLeak(resp *rawprobe.Response) (bool, string) {
	if resp == nil || len(resp.Body) == 0 {
		return false, ""
	}
	body := string(resp.Body)
	body = strings.ReplaceAll(body, `\/`, `/`)
	lower := strings.ToLower(body)
	for _, marker := range []string{
		"allowed_issuers", "allowedissuers", "allowed_idps", "allowedidps",
		"trusted_idps", "trustedidps", "trusted_issuers", "trustedissuers",
		"allowed_tenants", "allowedtenants",
	} {
		if strings.Contains(lower, marker) {
			return true, marker
		}
	}
	if idjagResponseIsError(resp) {
		if hosts := idjagEchoedHTTPSHosts(body); len(hosts) >= 2 {
			return true, fmt.Sprintf("%d IdP domains echoed", len(hosts))
		}
	}
	return false, ""
}

func idjagResponseIsError(resp *rawprobe.Response) bool {
	if resp.StatusCode >= http.StatusBadRequest {
		return true
	}
	var object map[string]json.RawMessage
	if err := json.Unmarshal(resp.Body, &object); err != nil || object == nil {
		return false
	}
	for _, key := range []string{"error", "error_description"} {
		raw, ok := object[key]
		if !ok {
			continue
		}
		var value string
		if err := json.Unmarshal(raw, &value); err == nil && strings.TrimSpace(value) != "" {
			return true
		}
	}
	return false
}

var idjagHTTPSURLPattern = regexp.MustCompile(`(?i)https://[^\s"'<>\\]+`)

func idjagEchoedHTTPSHosts(body string) map[string]bool {
	hosts := make(map[string]bool)
	matches := idjagHTTPSURLPattern.FindAllString(body, 64)
	for _, match := range matches {
		trimmed := strings.TrimRight(match, "),.;]}")
		parsed, err := url.Parse(trimmed)
		if err != nil || parsed.Hostname() == "" {
			continue
		}
		host := strings.ToLower(parsed.Hostname())
		if host == "untrusted-idp.telltale.invalid" {
			continue
		}
		hosts[host] = true
	}
	return hosts
}

func idjagResponseIssuedRefreshToken(body []byte) bool {
	var object map[string]json.RawMessage
	if err := json.Unmarshal(body, &object); err != nil || object == nil {
		return false
	}
	if raw, ok := object["refresh_token"]; ok {
		var token string
		if err := json.Unmarshal(raw, &token); err == nil && strings.TrimSpace(token) != "" {
			return true
		}
	}
	if rawResult, ok := object["result"]; ok && len(rawResult) > 0 {
		var nested map[string]json.RawMessage
		if err := json.Unmarshal(rawResult, &nested); err == nil {
			if raw, ok := nested["refresh_token"]; ok {
				var token string
				if err := json.Unmarshal(raw, &token); err == nil && strings.TrimSpace(token) != "" {
					return true
				}
			}
		}
	}
	return false
}

// CheckWIF implements AUTH-08 live SPIFFE URI linting across negotiated
// discovery results and OAuth protected-resource/authorization-server metadata.
func CheckWIF(cc *CheckContext) CheckResult {
	if cc == nil || cc.Client == nil {
		return CheckResult{Status: StatusInconclusive, Detail: "missing probe context"}
	}
	flow, err := loadOAuthFlow(cc)
	if err != nil {
		return CheckResult{Status: StatusInconclusive, Detail: "oauth WIF SPIFFE metadata probe failed"}
	}

	type metadataDocument struct {
		surface string
		body    []byte
	}
	var docs []metadataDocument
	if len(cc.Negotiation.DiscoverResult) > 0 {
		docs = append(docs, metadataDocument{surface: "server/discover", body: cc.Negotiation.DiscoverResult})
	}
	if len(cc.Negotiation.InitializeResult) > 0 {
		docs = append(docs, metadataDocument{surface: "initialize", body: cc.Negotiation.InitializeResult})
	}
	if flow.prm != nil {
		if len(flow.prm.rawBody) > 0 {
			docs = append(docs, metadataDocument{surface: "protected_resource_metadata", body: flow.prm.rawBody})
		}
		for index, asURL := range boundedOAuthAuthorizationServers(flow.prm) {
			metadata, problem := loadOAuthASMetadata(cc, asURL)
			if problem != "" || metadata == nil || len(metadata.rawBody) == 0 {
				continue
			}
			docs = append(docs, metadataDocument{
				surface: fmt.Sprintf("authorization_server:%d", index),
				body:    metadata.rawBody,
			})
		}
	}

	var findings []model.Finding
	seen := make(map[string]bool)
	for _, doc := range docs {
		for _, invalid := range findInvalidSPIFFEInJSON(doc.body) {
			anchor := doc.surface + ":" + invalid.path
			if seen[anchor] {
				continue
			}
			seen[anchor] = true
			findings = append(findings, cc.probeFinding(
				findingAuthWIFSPIFFEInvalid,
				doc.surface,
				anchor,
				fmt.Sprintf("Live metadata field %s contains invalid SPIFFE URI %q: %v.",
					invalid.path, boundOAuthDetail(invalid.value), invalid.err),
			))
		}
	}
	sortProbeFindings(findings)
	result := CheckResult{Status: StatusCompleted, Findings: findings}
	if len(docs) == 0 {
		result.Detail = "oauth WIF SPIFFE checks not_applicable: no live metadata available"
	}
	return result
}

type invalidSPIFFEField struct {
	path  string
	value string
	err   error
}

func findInvalidSPIFFEInJSON(raw []byte) []invalidSPIFFEField {
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var root any
	if err := decoder.Decode(&root); err != nil {
		return nil
	}
	var out []invalidSPIFFEField
	seen := make(map[string]bool)
	nodes := 0
	const maxWIFJSONDepth = 8
	const maxWIFJSONNodes = 4096
	var walk func(value any, path, keyHint string, depth int)
	walk = func(value any, path, keyHint string, depth int) {
		if depth > maxWIFJSONDepth || nodes >= maxWIFJSONNodes || len(out) >= 64 {
			return
		}
		nodes++
		switch typed := value.(type) {
		case map[string]any:
			keys := make([]string, 0, len(typed))
			for key := range typed {
				keys = append(keys, key)
			}
			sort.Strings(keys)
			for _, key := range keys {
				walk(typed[key], path+"."+key, key, depth+1)
			}
		case []any:
			for index, item := range typed {
				walk(item, fmt.Sprintf("%s[%d]", path, index), keyHint, depth+1)
			}
		case string:
			if typed == "" {
				return
			}
			lower := strings.ToLower(strings.TrimSpace(typed))
			keyIsSPIFFE := keyExpectsSPIFFEURI(keyHint)
			if !keyIsSPIFFE && !strings.HasPrefix(lower, "spiffe:") {
				return
			}
			if err := wif.ValidateSPIFFEURI(typed); err != nil && !seen[path] {
				seen[path] = true
				out = append(out, invalidSPIFFEField{path: path, value: typed, err: err})
			}
		}
	}
	walk(root, "$", "", 0)
	return out
}

func keyExpectsSPIFFEURI(keyHint string) bool {
	norm := wif.NormalizedKey(keyHint)
	if norm == "spiffe" {
		return true
	}
	if !strings.Contains(norm, "spiffe") {
		return false
	}
	for _, suffix := range []string{"id", "ids", "uri", "uris", "subject", "subjects"} {
		if strings.HasSuffix(norm, suffix) {
			return true
		}
	}
	return false
}
