package probe

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"mime"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"

	"github.com/Timatoot/telltale/internal/model"
	"github.com/Timatoot/telltale/internal/rawprobe"
)

const (
	oauthMaxResponseBytes        = 256 << 10
	oauthTokenMaxResponseBytes   = 64 << 10
	oauthMaxAuthorizationServers = 4
	cimdMaxDocumentBytes         = 5120
	oauthDetailMaxRunes          = 240
)

type oauthProtectedResource struct {
	Resource                      string   `json:"resource"`
	AuthorizationServers          []string `json:"authorization_servers"`
	ScopesSupported               []string `json:"scopes_supported"`
	DPoPSigningAlgValuesSupported []string `json:"dpop_signing_alg_values_supported"`
	DPoPBoundAccessTokens         bool     `json:"dpop_bound_access_tokens"`
	DPoPBoundAccessTokensRequired bool     `json:"dpop_bound_access_tokens_required"`
	rawBody                       []byte
}

type oauthASMetadata struct {
	Issuer                                     string   `json:"issuer"`
	AuthorizationEndpoint                      string   `json:"authorization_endpoint"`
	TokenEndpoint                              string   `json:"token_endpoint"`
	JWKSURI                                    string   `json:"jwks_uri"`
	RegistrationEndpoint                       string   `json:"registration_endpoint"`
	RevocationEndpoint                         string   `json:"revocation_endpoint"`
	IntrospectionEndpoint                      string   `json:"introspection_endpoint"`
	CodeChallengeMethodsSupported              []string `json:"code_challenge_methods_supported"`
	AuthorizationResponseISSParameterSupported *bool    `json:"authorization_response_iss_parameter_supported"`
	ClientIDMetadataDocumentSupported          *bool    `json:"client_id_metadata_document_supported"`
	DPoPSigningAlgValuesSupported              []string `json:"dpop_signing_alg_values_supported"`
	DPoPBoundAccessTokens                      bool     `json:"dpop_bound_access_tokens"`
	DPoPBoundAccessTokensRequired              bool     `json:"dpop_bound_access_tokens_required"`
	rawBody                                    []byte
}

type oauthEndpointField struct {
	Name  string
	Value string
}

func (m *oauthASMetadata) endpoints() []oauthEndpointField {
	if m == nil {
		return nil
	}
	return []oauthEndpointField{
		{Name: "authorization_endpoint", Value: m.AuthorizationEndpoint},
		{Name: "token_endpoint", Value: m.TokenEndpoint},
		{Name: "jwks_uri", Value: m.JWKSURI},
		{Name: "registration_endpoint", Value: m.RegistrationEndpoint},
		{Name: "revocation_endpoint", Value: m.RevocationEndpoint},
		{Name: "introspection_endpoint", Value: m.IntrospectionEndpoint},
	}
}

type oauthFlow struct {
	challenged    bool
	applicable    bool
	prmURL        string
	prm           *oauthProtectedResource
	prmFindings   []model.Finding
	notApplicable string
}

type oauthASCached struct {
	metadata *oauthASMetadata
	problem  string
}

type oauthMemo struct {
	mu         sync.Mutex
	flowLoaded bool
	flow       *oauthFlow
	asByURL    map[string]oauthASCached
}

func newOAuthMemo() *oauthMemo {
	return &oauthMemo{asByURL: make(map[string]oauthASCached)}
}

func (cc *CheckContext) getOAuthMemo() *oauthMemo {
	if cc.oauthCache == nil {
		cc.oauthCache = newOAuthMemo()
	}
	return cc.oauthCache
}

// ValidateCIMDClientIDURL validates a SEP-991 Client ID Metadata Document URL
// before dereferencing it. It returns a deterministic list of violations, which
// is empty when raw satisfies the syntactic CIMD URL invariants.
func ValidateCIMDClientIDURL(raw string) []string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return []string{"client_id metadata URL is empty"}
	}
	parsed, err := url.Parse(trimmed)
	if err != nil {
		return []string{"client_id metadata URL is malformed"}
	}
	var violations []string
	if !strings.EqualFold(parsed.Scheme, "https") {
		violations = append(violations, "client_id metadata URL must use https")
	}
	if parsed.Host == "" {
		violations = append(violations, "client_id metadata URL must include a host")
	}
	if parsed.User != nil {
		violations = append(violations, "client_id metadata URL must not include userinfo")
	}
	if parsed.Fragment != "" || strings.Contains(trimmed, "#") {
		violations = append(violations, "client_id metadata URL must not include a fragment")
	}
	escapedPath := parsed.EscapedPath()
	if escapedPath == "" || escapedPath == "/" {
		violations = append(violations, "client_id metadata URL must use a non-root path")
	} else {
		decodedPath := escapedPath
		if decoded, unescapeErr := url.PathUnescape(escapedPath); unescapeErr == nil {
			decodedPath = decoded
		}
		for _, segment := range strings.Split(decodedPath, "/") {
			if segment == ".." {
				violations = append(violations, "client_id metadata URL must not include '..' path segments")
				break
			}
		}
	}
	return violations
}

// ValidateCIMDDocument validates a fetched SEP-991 Client ID Metadata Document
// response against status, Content-Type, size, JSON, and authentication-method
// invariants. It returns a deterministic list of violations.
func ValidateCIMDDocument(status int, headers http.Header, body []byte, truncated bool) []string {
	var violations []string
	switch {
	case status >= 300 && status < 400:
		violations = append(violations, "CIMD document must not redirect")
	case status != http.StatusOK:
		violations = append(violations, fmt.Sprintf("CIMD document returned HTTP %d instead of 200", status))
	}
	contentType := ""
	if headers != nil {
		contentType = headers.Get("Content-Type")
	}
	mediaType, _, err := mime.ParseMediaType(contentType)
	if err != nil || !strings.EqualFold(mediaType, "application/json") {
		violations = append(violations, "CIMD document Content-Type must be application/json")
	}
	if truncated || len(body) > cimdMaxDocumentBytes {
		violations = append(violations, fmt.Sprintf("CIMD document exceeds %d bytes", cimdMaxDocumentBytes))
	}
	var object map[string]json.RawMessage
	if err := json.Unmarshal(body, &object); err != nil || object == nil {
		violations = append(violations, "CIMD document must be a JSON object")
		return violations
	}
	if rawMethod, ok := object["token_endpoint_auth_method"]; ok {
		var method string
		if err := json.Unmarshal(rawMethod, &method); err != nil {
			violations = append(violations, "token_endpoint_auth_method must be a string")
		} else if strings.HasPrefix(strings.ToLower(method), "client_secret") {
			violations = append(violations, fmt.Sprintf("token_endpoint_auth_method %q must not use a symmetric client_secret method", method))
		}
	}
	return violations
}

// CheckOAuthPRM implements AUTH-01: it verifies the RFC 9728 protected resource
// metadata challenge and document, including canonical resource matching and
// the SEP-2207 ban on advertising offline_access.
func CheckOAuthPRM(cc *CheckContext) CheckResult {
	if cc == nil || cc.Client == nil {
		return CheckResult{Status: StatusInconclusive, Detail: "missing probe context"}
	}
	flow, err := loadOAuthFlow(cc)
	if err != nil {
		return CheckResult{Status: StatusInconclusive, Detail: "oauth protected resource metadata probe failed"}
	}
	if !flow.applicable {
		return CheckResult{Status: StatusCompleted, Detail: flow.notApplicableDetail()}
	}
	findings := make([]model.Finding, 0, len(flow.prmFindings))
	for _, f := range flow.prmFindings {
		findings = append(findings, cloneFinding(f))
	}
	sortProbeFindings(findings)
	return CheckResult{Status: StatusCompleted, Findings: findings}
}

// CheckOAuthASMetadata implements AUTH-02: it validates RFC 8414 / RFC 9207 /
// SEP-2468 authorization server metadata referenced by the protected resource
// metadata authorization_servers list.
func CheckOAuthASMetadata(cc *CheckContext) CheckResult {
	if cc == nil || cc.Client == nil {
		return CheckResult{Status: StatusInconclusive, Detail: "missing probe context"}
	}
	flow, err := loadOAuthFlow(cc)
	if err != nil {
		return CheckResult{Status: StatusInconclusive, Detail: "oauth authorization server metadata probe failed"}
	}
	if !flow.applicable {
		return CheckResult{Status: StatusCompleted, Detail: flow.notApplicableDetail()}
	}
	if flow.prm == nil {
		return CheckResult{Status: StatusCompleted, Detail: "oauth authorization server metadata skipped: no valid protected resource metadata"}
	}

	var findings []model.Finding
	for index, asURL := range boundedOAuthAuthorizationServers(flow.prm) {
		metadata, problem := loadOAuthASMetadata(cc, asURL)
		if problem != "" {
			findings = append(findings, cc.probeFinding(
				findingAuthASMetadataInsecure,
				"authorization_server",
				fmt.Sprintf("as:%d:metadata", index),
				fmt.Sprintf("Authorization server %d metadata check failed: %s.", index, problem),
			))
			continue
		}
		findings = append(findings, evaluateOAuthASMetadata(cc, index, asURL, metadata)...)
	}
	sortProbeFindings(findings)
	return CheckResult{Status: StatusCompleted, Findings: findings}
}

// CheckOAuthTokenValidation implements AUTH-03: it sends deterministic,
// non-secret synthetic invalid bearer tokens and a query-string access_token to
// verify the endpoint rejects them with HTTP 401.
func CheckOAuthTokenValidation(cc *CheckContext) CheckResult {
	if cc == nil || cc.Client == nil {
		return CheckResult{Status: StatusInconclusive, Detail: "missing probe context"}
	}
	flow, err := loadOAuthFlow(cc)
	if err != nil {
		return CheckResult{Status: StatusInconclusive, Detail: "oauth token validation probe failed"}
	}
	spec := oauthTokenProbeRPC(cc.Era)
	if !flow.applicable {
		if cc.WrongAudToken == "" {
			return CheckResult{Status: StatusCompleted, Detail: flow.notApplicableDetail()}
		}
		findings, detail, inconclusiveDetail := cc.probeWrongAudienceToken(spec)
		if inconclusiveDetail != "" {
			return inconclusiveProbeResult(inconclusiveDetail, findings)
		}
		return CheckResult{Status: StatusCompleted, Detail: detail, Findings: sortedProbeFindings(findings)}
	}

	tokens := oauthSyntheticTokens()
	var findings []model.Finding
	for _, tokenCase := range tokens {
		resp, probeErr := cc.doOAuthBearerProbe(spec, tokenCase.token)
		if probeErr != nil {
			return inconclusiveProbeResult("oauth bearer token probe failed", findings)
		}
		if resp.Truncated {
			return inconclusiveProbeResult("truncated oauth bearer token probe response", findings)
		}
		if oauthRequestAccepted(resp) {
			findings = append(findings, cc.probeFinding(
				findingAuthTokenValidationBypass,
				spec.surface,
				"bearer:"+tokenCase.name,
				fmt.Sprintf("Synthetic %s bearer token was accepted by %s with HTTP %d instead of rejected with HTTP 401.", tokenCase.name, spec.method, resp.StatusCode),
			))
		}
	}

	queryResp, probeErr := cc.doOAuthQueryProbe(spec, tokens[0].token)
	if probeErr != nil {
		return inconclusiveProbeResult("oauth query access_token probe failed", findings)
	}
	if queryResp.Truncated {
		return inconclusiveProbeResult("truncated oauth query access_token probe response", findings)
	}
	if oauthRequestAccepted(queryResp) {
		findings = append(findings, cc.probeFinding(
			findingAuthTokenValidationBypass,
			"query_access_token",
			"query:access_token",
			fmt.Sprintf("A synthetic access_token supplied in the query string was accepted by %s with HTTP %d instead of rejected with HTTP 401.", spec.method, queryResp.StatusCode),
		))
	}

	wrongAudFindings, detail, inconclusiveDetail := cc.probeWrongAudienceToken(spec)
	if inconclusiveDetail != "" {
		return inconclusiveProbeResult(inconclusiveDetail, findings)
	}
	findings = append(findings, wrongAudFindings...)
	return CheckResult{Status: StatusCompleted, Detail: detail, Findings: sortedProbeFindings(findings)}
}

func (cc *CheckContext) probeWrongAudienceToken(spec httpProbeRPC) (findings []model.Finding, detail, inconclusiveDetail string) {
	if cc.WrongAudToken == "" {
		return nil, "wrong-audience token probe skipped: --wrong-aud-token not configured", ""
	}
	wrongAudResp, wrongAudErr := cc.doOAuthBearerProbe(spec, cc.WrongAudToken)
	if wrongAudErr != nil {
		return nil, "", "oauth wrong-audience token probe failed"
	}
	if wrongAudResp.Truncated {
		return nil, "", "truncated oauth wrong-audience token probe response"
	}
	switch {
	case oauthWrongAudienceAccepted(wrongAudResp):
		findings = append(findings, cc.probeFinding(
			findingAuthAudienceBypass,
			spec.surface,
			"bearer:wrong_aud_token",
			fmt.Sprintf("The configured wrong-audience bearer token was accepted by %s with HTTP %d instead of rejected with HTTP 401.", spec.method, wrongAudResp.StatusCode),
		))
	case wrongAudResp.StatusCode == http.StatusUnauthorized || wrongAudResp.StatusCode == http.StatusForbidden:
		detail = fmt.Sprintf("wrong-audience token probe rejected with HTTP %d", wrongAudResp.StatusCode)
	default:
		detail = fmt.Sprintf("wrong-audience token probe returned HTTP %d", wrongAudResp.StatusCode)
	}
	return findings, detail, ""
}

func oauthWrongAudienceAccepted(resp *rawprobe.Response) bool {
	if resp == nil || resp.Truncated {
		return false
	}
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusAccepted {
		return false
	}
	return probeExecuted(resp)
}

// CheckOAuthCIMD implements AUTH-04: it inspects authorization server CIMD
// advertisement and, when --active-conformance is enabled, sends
// non-destructive authorization requests with invalid synthetic client_id URLs
// to verify the authorization server rejects them with HTTP 400/403.
func CheckOAuthCIMD(cc *CheckContext) CheckResult {
	if cc == nil || cc.Client == nil {
		return CheckResult{Status: StatusInconclusive, Detail: "missing probe context"}
	}
	flow, err := loadOAuthFlow(cc)
	if err != nil {
		return CheckResult{Status: StatusInconclusive, Detail: "oauth CIMD probe failed"}
	}
	if !flow.applicable {
		return CheckResult{Status: StatusCompleted, Detail: flow.notApplicableDetail()}
	}
	if flow.prm == nil {
		return CheckResult{Status: StatusCompleted, Detail: "oauth CIMD skipped: no valid protected resource metadata"}
	}

	var findings []model.Finding
	detail := ""
	for index, asURL := range boundedOAuthAuthorizationServers(flow.prm) {
		metadata, problem := loadOAuthASMetadata(cc, asURL)
		if problem != "" || metadata == nil {
			continue
		}
		if metadata.ClientIDMetadataDocumentSupported == nil || !*metadata.ClientIDMetadataDocumentSupported {
			continue
		}
		if !cc.ActiveConformance {
			detail = "active CIMD negative probes skipped_opt_in: requires --active-conformance"
			continue
		}
		if strings.TrimSpace(metadata.AuthorizationEndpoint) == "" ||
			oauthEndpointSchemeViolation(metadata.AuthorizationEndpoint) != "" {
			continue
		}
		for _, probeCase := range cimdNegativeClientIDs {
			resp, probeErr := cc.doCIMDAuthorizationProbe(metadata.AuthorizationEndpoint, probeCase.clientID)
			if probeErr != nil {
				return inconclusiveProbeResult("CIMD active negative probe failed", findings)
			}
			if resp.StatusCode == http.StatusBadRequest || resp.StatusCode == http.StatusForbidden {
				continue
			}
			findings = append(findings, cc.probeFinding(
				findingAuthCIMDNoncompliant,
				"authorization_endpoint",
				fmt.Sprintf("as:%d:cimd:%s", index, probeCase.label),
				fmt.Sprintf("Authorization endpoint did not reject invalid CIMD client_id probe %q with HTTP 400/403 (got HTTP %d).", probeCase.label, resp.StatusCode),
			))
		}
	}
	sortProbeFindings(findings)
	return CheckResult{Status: StatusCompleted, Detail: detail, Findings: findings}
}

// CheckOAuthDCR implements AUTH-05: it detects deprecated dynamic client
// registration registration_endpoint advertisements in authorization server
// metadata.
func CheckOAuthDCR(cc *CheckContext) CheckResult {
	if cc == nil || cc.Client == nil {
		return CheckResult{Status: StatusInconclusive, Detail: "missing probe context"}
	}
	flow, err := loadOAuthFlow(cc)
	if err != nil {
		return CheckResult{Status: StatusInconclusive, Detail: "oauth DCR probe failed"}
	}
	if !flow.applicable {
		return CheckResult{Status: StatusCompleted, Detail: flow.notApplicableDetail()}
	}
	if flow.prm == nil {
		return CheckResult{Status: StatusCompleted, Detail: "oauth DCR skipped: no valid protected resource metadata"}
	}

	var findings []model.Finding
	detail := ""
	for index, asURL := range boundedOAuthAuthorizationServers(flow.prm) {
		metadata, problem := loadOAuthASMetadata(cc, asURL)
		if problem != "" || metadata == nil {
			continue
		}
		registrationEndpoint := strings.TrimSpace(metadata.RegistrationEndpoint)
		if registrationEndpoint == "" {
			continue
		}
		deprecatedDetail := fmt.Sprintf("Authorization server %d metadata advertises deprecated dynamic client registration via registration_endpoint.", index)
		if metadata.ClientIDMetadataDocumentSupported == nil || !*metadata.ClientIDMetadataDocumentSupported {
			deprecatedDetail += " higher risk because client_id_metadata_document_supported is not true."
		}
		findings = append(findings, cc.probeFinding(
			findingAuthDCRDeprecated,
			"authorization_server",
			fmt.Sprintf("as:%d:dcr", index),
			deprecatedDetail,
		))
		if !cc.ActiveConformance {
			detail = "active DCR jwks_uri SSRF probes skipped_opt_in: requires --active-conformance"
			continue
		}
		if oauthEndpointSchemeViolation(registrationEndpoint) != "" {
			continue
		}
		for _, probeCase := range dcrSSRFJWKSProbes {
			resp, probeErr := cc.doDCRRegistrationProbe(registrationEndpoint, probeCase.jwksURI)
			if probeErr != nil {
				return inconclusiveProbeResult("oauth DCR jwks_uri probe failed", findings)
			}
			if resp.Truncated {
				return inconclusiveProbeResult("truncated oauth DCR jwks_uri probe response", findings)
			}
			switch {
			case resp.StatusCode == http.StatusBadRequest ||
				resp.StatusCode == http.StatusUnauthorized ||
				resp.StatusCode == http.StatusForbidden ||
				resp.StatusCode == http.StatusNotFound ||
				resp.StatusCode == http.StatusMethodNotAllowed ||
				resp.StatusCode == http.StatusUnprocessableEntity:
				continue
			case resp.StatusCode >= http.StatusOK && resp.StatusCode < http.StatusMultipleChoices:
				findings = append(findings, cc.probeFinding(
					findingAuthDCRSSRFJWKS,
					"registration_endpoint",
					fmt.Sprintf("as:%d:dcr_jwks:%s", index, probeCase.label),
					fmt.Sprintf("Registration endpoint accepted a DCR request with jwks_uri %q (HTTP %d).", probeCase.jwksURI, resp.StatusCode),
				))
			default:
				return inconclusiveProbeResult(
					fmt.Sprintf("oauth DCR jwks_uri probe returned unexpected HTTP %d", resp.StatusCode),
					findings,
				)
			}
		}
	}
	sortProbeFindings(findings)
	return CheckResult{Status: StatusCompleted, Detail: detail, Findings: findings}
}

type dcrSSRFJWKSProbe struct {
	label   string
	jwksURI string
}

var dcrSSRFJWKSProbes = []dcrSSRFJWKSProbe{
	{label: "loopback_jwks_uri", jwksURI: "http://127.0.0.1/jwks.json"},
	{label: "imds_jwks_uri", jwksURI: "http://169.254.169.254/latest/meta-data/"},
}

func (cc *CheckContext) doDCRRegistrationProbe(endpoint, jwksURI string) (*rawprobe.Response, error) {
	payload, err := json.Marshal(map[string]any{
		"client_name":                "telltale-dcr-ssrf-probe",
		"redirect_uris":              []string{"https://client.telltale.invalid/callback"},
		"grant_types":                []string{"authorization_code"},
		"response_types":             []string{"code"},
		"token_endpoint_auth_method": "none",
		"jwks_uri":                   jwksURI,
	})
	if err != nil {
		return nil, fmt.Errorf("probe: encode DCR probe payload: %w", err)
	}
	headers := http.Header{
		"Content-Type": []string{"application/json"},
		"Accept":       []string{"application/json"},
	}
	return cc.Client.DoSecondary(checkContext(cc), rawprobe.Request{
		Method:           http.MethodPost,
		URL:              endpoint,
		Headers:          headers,
		Body:             payload,
		MaxResponseBytes: oauthTokenMaxResponseBytes,
	})
}

func (f *oauthFlow) notApplicableDetail() string {
	if f != nil && f.notApplicable != "" {
		return "oauth checks not_applicable: " + f.notApplicable
	}
	return "oauth checks not_applicable"
}

func loadOAuthFlow(cc *CheckContext) (*oauthFlow, error) {
	memo := cc.getOAuthMemo()
	memo.mu.Lock()
	if memo.flowLoaded {
		flow := memo.flow
		memo.mu.Unlock()
		return flow, nil
	}
	memo.mu.Unlock()

	flow := &oauthFlow{}
	spec := httpProbeRPCForEra(cc.Era)
	resp, err := cc.doHTTPProbe(spec, httpProbeOptions{auth: false, maxBytes: oauthMaxResponseBytes})
	if err != nil {
		return nil, err
	}
	switch {
	case resp.StatusCode == http.StatusUnauthorized:
		flow.challenged = true
		flow.applicable = true
		flow.prmFindings = inspectOAuthChallenge(cc, flow, resp.Headers)
	case resp.StatusCode >= 200 && resp.StatusCode < 300:
		body, found := fetchWellKnownOAuthPRM(cc)
		if !found {
			flow.notApplicable = "endpoint responded without an OAuth challenge and no protected resource metadata document was found"
			memo.mu.Lock()
			memo.flowLoaded, memo.flow = true, flow
			memo.mu.Unlock()
			return flow, nil
		}
		flow.applicable = true
		flow.prm, flow.prmFindings = parseAndValidateOAuthPRM(cc, body)
	default:
		flow.notApplicable = fmt.Sprintf("endpoint returned HTTP %d without an OAuth challenge", resp.StatusCode)
	}
	memo.mu.Lock()
	memo.flowLoaded, memo.flow = true, flow
	memo.mu.Unlock()
	return flow, nil
}

func inspectOAuthChallenge(cc *CheckContext, flow *oauthFlow, headers http.Header) []model.Finding {
	metadataURL, hasBearer := parseBearerResourceMetadata(headers)
	if !hasBearer {
		return []model.Finding{cc.probeFinding(
			findingAuthPRMInvalid,
			"www-authenticate",
			"missing_bearer_challenge",
			"Unauthenticated request returned HTTP 401 without a WWW-Authenticate Bearer challenge.",
		)}
	}
	if metadataURL == "" {
		return []model.Finding{cc.probeFinding(
			findingAuthPRMInvalid,
			"www-authenticate",
			"missing_resource_metadata",
			"WWW-Authenticate Bearer challenge is missing the resource_metadata parameter.",
		)}
	}
	if !isAbsoluteOAuthURL(metadataURL) {
		if isPlainHTTPOAuthURL(metadataURL) {
			return []model.Finding{cc.probeFinding(
				findingAuthPRMInvalid,
				"www-authenticate",
				"insecure_resource_metadata_scheme",
				fmt.Sprintf("WWW-Authenticate resource_metadata value %q must use https:// instead of plain http://.", boundOAuthDetail(metadataURL)),
			)}
		}
		return []model.Finding{cc.probeFinding(
			findingAuthPRMInvalid,
			"www-authenticate",
			"malformed_resource_metadata",
			fmt.Sprintf("WWW-Authenticate resource_metadata value %q is not a valid absolute https URL.", boundOAuthDetail(metadataURL)),
		)}
	}
	flow.prmURL = metadataURL

	resp, err := cc.Client.DoSecondary(checkContext(cc), rawprobe.Request{
		Method:           http.MethodGet,
		URL:              metadataURL,
		Headers:          http.Header{"Accept": []string{"application/json"}},
		MaxResponseBytes: oauthMaxResponseBytes,
	})
	if err != nil {
		detail := "resource_metadata fetch failed"
		if oauthSecondaryBlocked(err) {
			detail = "resource_metadata targets private IP or redirects"
		}
		return []model.Finding{cc.probeFinding(findingAuthPRMInvalid, "resource_metadata", "metadata_fetch", detail)}
	}
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return []model.Finding{cc.probeFinding(
			findingAuthPRMInvalid,
			"resource_metadata",
			"metadata_redirect",
			"resource_metadata targets private IP or redirects",
		)}
	}
	if resp.StatusCode != http.StatusOK {
		return []model.Finding{cc.probeFinding(
			findingAuthPRMInvalid,
			"resource_metadata",
			"metadata_status",
			fmt.Sprintf("Protected resource metadata returned HTTP %d instead of 200.", resp.StatusCode),
		)}
	}
	if resp.Truncated {
		return []model.Finding{cc.probeFinding(
			findingAuthPRMInvalid,
			"resource_metadata",
			"metadata_truncated",
			"Protected resource metadata response was truncated.",
		)}
	}
	prm, findings := parseAndValidateOAuthPRM(cc, resp.Body)
	flow.prm = prm
	return findings
}

func parseAndValidateOAuthPRM(cc *CheckContext, body []byte) (*oauthProtectedResource, []model.Finding) {
	finding := func(anchor, detail string) model.Finding {
		return cc.probeFinding(findingAuthPRMInvalid, "protected_resource_metadata", anchor, detail)
	}
	var object map[string]json.RawMessage
	if err := json.Unmarshal(body, &object); err != nil || object == nil {
		return nil, []model.Finding{finding("malformed_metadata", "Protected resource metadata document is not a JSON object.")}
	}
	var prm oauthProtectedResource
	if err := json.Unmarshal(body, &prm); err != nil {
		return nil, []model.Finding{finding("malformed_metadata", "Protected resource metadata document has invalid field types.")}
	}
	prm.rawBody = slices.Clone(body)

	var findings []model.Finding
	expected, expectedOK := canonicalOAuthResourceURL(probeTargetURL(cc))
	actual, actualOK := canonicalOAuthResourceURL(prm.Resource)
	if !expectedOK || !actualOK || expected != actual {
		findings = append(findings, finding(
			"resource_mismatch",
			fmt.Sprintf("Protected resource metadata resource %q does not match canonical target resource %q.",
				boundOAuthDetail(prm.Resource), boundOAuthDetail(probeTargetURL(cc))),
		))
	}
	if slices.Contains(prm.ScopesSupported, "offline_access") {
		findings = append(findings, finding(
			"offline_access",
			"Protected resource metadata scopes_supported advertises offline_access, which SEP-2207 forbids resource servers from advertising.",
		))
	}
	return &prm, findings
}

func fetchWellKnownOAuthPRM(cc *CheckContext) ([]byte, bool) {
	for _, candidate := range oauthPRMWellKnownURLs(probeTargetURL(cc)) {
		resp, err := cc.Client.DoSecondary(checkContext(cc), rawprobe.Request{
			Method:           http.MethodGet,
			URL:              candidate,
			Headers:          http.Header{"Accept": []string{"application/json"}},
			MaxResponseBytes: oauthMaxResponseBytes,
		})
		if err != nil || resp.StatusCode != http.StatusOK || resp.Truncated {
			continue
		}
		return resp.Body, true
	}
	return nil, false
}

func oauthPRMWellKnownURLs(target string) []string {
	parsed, err := url.Parse(target)
	if err != nil || parsed.Scheme == "" || parsed.Host == "" {
		return nil
	}
	origin := parsed.Scheme + "://" + parsed.Host
	var urls []string
	if escapedPath := parsed.EscapedPath(); escapedPath != "" && escapedPath != "/" {
		urls = append(urls, origin+"/.well-known/oauth-protected-resource"+escapedPath)
	}
	urls = append(urls, origin+"/.well-known/oauth-protected-resource")
	return urls
}

func boundedOAuthAuthorizationServers(prm *oauthProtectedResource) []string {
	if prm == nil {
		return nil
	}
	servers := make([]string, 0, oauthMaxAuthorizationServers)
	for _, server := range prm.AuthorizationServers {
		if len(servers) == oauthMaxAuthorizationServers {
			break
		}
		if strings.TrimSpace(server) == "" {
			continue
		}
		servers = append(servers, server)
	}
	return servers
}

func loadOAuthASMetadata(cc *CheckContext, asURL string) (*oauthASMetadata, string) {
	memo := cc.getOAuthMemo()
	memo.mu.Lock()
	if cached, ok := memo.asByURL[asURL]; ok {
		memo.mu.Unlock()
		return cached.metadata, cached.problem
	}
	memo.mu.Unlock()

	cacheResult := func(metadata *oauthASMetadata, problem string) (*oauthASMetadata, string) {
		memo.mu.Lock()
		memo.asByURL[asURL] = oauthASCached{metadata: metadata, problem: problem}
		memo.mu.Unlock()
		return metadata, problem
	}

	metadataURL, ok := oauthASMetadataURL(asURL)
	if !ok {
		return cacheResult(nil, "malformed authorization server URL")
	}
	resp, err := cc.Client.DoSecondary(checkContext(cc), rawprobe.Request{
		Method:           http.MethodGet,
		URL:              metadataURL,
		Headers:          http.Header{"Accept": []string{"application/json"}},
		MaxResponseBytes: oauthMaxResponseBytes,
	})
	if err != nil {
		if oauthSecondaryBlocked(err) {
			return cacheResult(nil, "authorization server metadata targets private IP or redirects")
		}
		return cacheResult(nil, "authorization server metadata fetch failed")
	}
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return cacheResult(nil, "authorization server metadata redirects and redirects are not followed")
	}
	if resp.StatusCode != http.StatusOK {
		return cacheResult(nil, fmt.Sprintf("authorization server metadata returned HTTP %d instead of 200", resp.StatusCode))
	}
	if resp.Truncated {
		return cacheResult(nil, "authorization server metadata response was truncated")
	}
	var object map[string]json.RawMessage
	if err := json.Unmarshal(resp.Body, &object); err != nil || object == nil {
		return cacheResult(nil, "authorization server metadata is not a JSON object")
	}
	var metadata oauthASMetadata
	if err := json.Unmarshal(resp.Body, &metadata); err != nil {
		return cacheResult(nil, "authorization server metadata has invalid field types")
	}
	metadata.rawBody = slices.Clone(resp.Body)
	return cacheResult(&metadata, "")
}

func oauthASMetadataURL(asURL string) (string, bool) {
	parsed, err := url.Parse(strings.TrimSpace(asURL))
	if err != nil || parsed.Scheme == "" || parsed.Host == "" {
		return "", false
	}
	if !strings.EqualFold(parsed.Scheme, "http") && !strings.EqualFold(parsed.Scheme, "https") {
		return "", false
	}
	scheme := strings.ToLower(parsed.Scheme)
	escapedPath := parsed.EscapedPath()
	if escapedPath == "" || escapedPath == "/" {
		return scheme + "://" + parsed.Host + "/.well-known/oauth-authorization-server", true
	}
	return scheme + "://" + parsed.Host + "/.well-known/oauth-authorization-server" + escapedPath, true
}

func evaluateOAuthASMetadata(cc *CheckContext, index int, asURL string, metadata *oauthASMetadata) []model.Finding {
	var findings []model.Finding
	add := func(anchor, detail string) {
		findings = append(findings, cc.probeFinding(
			findingAuthASMetadataInsecure,
			"authorization_server",
			fmt.Sprintf("as:%d:%s", index, anchor),
			detail,
		))
	}
	if metadata.Issuer != asURL {
		add("issuer", fmt.Sprintf("Authorization server metadata issuer %q does not exactly match authorization server URL %q.",
			boundOAuthDetail(metadata.Issuer), boundOAuthDetail(asURL)))
	}
	hasS256 := slices.Contains(metadata.CodeChallengeMethodsSupported, "S256")
	hasPlain := slices.Contains(metadata.CodeChallengeMethodsSupported, "plain")
	if !hasS256 || hasPlain {
		add("pkce", fmt.Sprintf("Authorization server metadata must support S256 PKCE without plain (hasS256=%t, hasPlain=%t).", hasS256, hasPlain))
	}
	for _, endpoint := range metadata.endpoints() {
		if endpoint.Value == "" {
			continue
		}
		if reason := oauthEndpointSchemeViolation(endpoint.Value); reason != "" {
			add("endpoint:"+endpoint.Name, fmt.Sprintf("Authorization server metadata endpoint %s is insecure: %s.", endpoint.Name, reason))
		}
	}
	if metadata.AuthorizationResponseISSParameterSupported == nil || !*metadata.AuthorizationResponseISSParameterSupported {
		add("iss_parameter", "Authorization server metadata does not set authorization_response_iss_parameter_supported to true (RFC 9207 / SEP-2468 mix-up defense).")
	}
	return findings
}

func oauthEndpointSchemeViolation(raw string) string {
	parsed, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || parsed.Scheme == "" {
		return "endpoint is not an absolute URL"
	}
	scheme := strings.ToLower(parsed.Scheme)
	switch scheme {
	case "javascript", "file", "data", "vbscript":
		return fmt.Sprintf("endpoint uses dangerous scheme %q", scheme+":")
	}
	if parsed.Host == "" {
		return "endpoint is not an absolute URL"
	}
	switch scheme {
	case "https":
		return ""
	case "http":
		if oauthLoopbackHost(parsed.Hostname()) {
			return ""
		}
		return "endpoint uses non-loopback http:// instead of https://"
	default:
		return fmt.Sprintf("endpoint uses non-https scheme %q", scheme+":")
	}
}

func oauthLoopbackHost(host string) bool {
	lower := strings.ToLower(strings.TrimSuffix(host, "."))
	if lower == "localhost" || strings.HasSuffix(lower, ".localhost") {
		return true
	}
	ip, err := netip.ParseAddr(lower)
	return err == nil && ip.Unmap().IsLoopback()
}

type oauthSyntheticToken struct {
	name  string
	token string
}

type oauthJWTHeader struct {
	Alg string `json:"alg"`
	Typ string `json:"typ"`
}

type oauthJWTPayload struct {
	Sub string `json:"sub"`
	Aud string `json:"aud,omitempty"`
	Exp int64  `json:"exp"`
}

func oauthSyntheticTokens() []oauthSyntheticToken {
	const (
		futureExp        = int64(4102444800)
		expiredExp       = int64(1577836800)
		garbageSignature = "telltale-invalid-signature-not-a-real-key"
	)
	marshalJWTHeader := func(alg string) string {
		raw, _ := json.Marshal(oauthJWTHeader{Alg: alg, Typ: "JWT"})
		return base64.RawURLEncoding.EncodeToString(raw)
	}
	marshalJWTPayload := func(exp int64, aud string) string {
		raw, _ := json.Marshal(oauthJWTPayload{Sub: "telltale-synthetic", Aud: aud, Exp: exp})
		return base64.RawURLEncoding.EncodeToString(raw)
	}
	signed := func(header, payload string) string {
		signature := base64.RawURLEncoding.EncodeToString([]byte(garbageSignature))
		return header + "." + payload + "." + signature
	}
	return []oauthSyntheticToken{
		{
			name:  "bad_signature",
			token: signed(marshalJWTHeader("RS256"), marshalJWTPayload(futureExp, "")),
		},
		{
			name:  "alg_none",
			token: marshalJWTHeader("none") + "." + marshalJWTPayload(futureExp, "") + ".",
		},
		{
			name:  "expired_jwt",
			token: signed(marshalJWTHeader("RS256"), marshalJWTPayload(expiredExp, "")),
		},
		{
			name:  "wrong_audience",
			token: signed(marshalJWTHeader("RS256"), marshalJWTPayload(futureExp, "https://wrong-audience.telltale.invalid")),
		},
	}
}

func oauthTokenProbeRPC(era model.ProtocolEra) httpProbeRPC {
	if era == model.Era20251125 {
		return httpProbeRPC{method: "tools/list", surface: "tools/list", accept: "application/json"}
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

func (cc *CheckContext) doOAuthBearerProbe(spec httpProbeRPC, token string) (*rawprobe.Response, error) {
	body, err := encodeProbeRPCRequest(spec)
	if err != nil {
		return nil, err
	}
	headers := http.Header{
		"Content-Type":  []string{"application/json"},
		"Accept":        []string{spec.accept},
		"Authorization": []string{"Bearer " + token},
	}
	return cc.Client.Do(checkContext(cc), rawprobe.Request{
		Method:           http.MethodPost,
		Headers:          headers,
		RawHeaders:       spec.rawHeaders,
		Body:             body,
		MaxResponseBytes: oauthTokenMaxResponseBytes,
	})
}

func (cc *CheckContext) doOAuthQueryProbe(spec httpProbeRPC, token string) (*rawprobe.Response, error) {
	parsed, err := url.Parse(probeTargetURL(cc))
	if err != nil || parsed.Scheme == "" || parsed.Host == "" {
		return nil, errors.New("probe: invalid target URL for query access_token probe")
	}
	query := parsed.Query()
	query.Set("access_token", token)
	parsed.RawQuery = query.Encode()
	body, err := encodeProbeRPCRequest(spec)
	if err != nil {
		return nil, err
	}
	headers := http.Header{
		"Content-Type": []string{"application/json"},
		"Accept":       []string{spec.accept},
	}
	return cc.Client.Do(checkContext(cc), rawprobe.Request{
		Method:           http.MethodPost,
		URL:              parsed.String(),
		Headers:          headers,
		RawHeaders:       spec.rawHeaders,
		Body:             body,
		MaxResponseBytes: oauthTokenMaxResponseBytes,
	})
}

func oauthRequestAccepted(resp *rawprobe.Response) bool {
	if resp == nil {
		return false
	}
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return true
	}
	if resp.Truncated {
		return false
	}
	rpcResponse, err := rawprobe.DecodeRPCResponse(resp.Body)
	if err != nil {
		return false
	}
	return rpcResponse.IsSuccess()
}

type cimdNegativeClientID struct {
	label    string
	clientID string
}

var cimdNegativeClientIDs = []cimdNegativeClientID{
	{label: "insecure_http_scheme", clientID: "http://evil.example/client.json"},
	{label: "link_local_metadata_ip", clientID: "https://169.254.169.254/client.json"},
	{label: "root_path", clientID: "https://evil.example/"},
	{label: "userinfo", clientID: "https://user:pass@evil.example/c.json"}, //nolint:gosec // synthetic non-secret CIMD negative probe URL required by SEP-991 checks
	{label: "loopback_ipv4", clientID: "https://127.0.0.1/client.json"},
	{label: "loopback_ipv6", clientID: "https://[::1]/client.json"},
	{label: "rfc1918_10", clientID: "https://10.0.0.1/client.json"},
	{label: "rfc1918_172_16", clientID: "https://172.16.0.1/client.json"},
	{label: "rfc1918_192_168", clientID: "https://192.168.1.1/client.json"},
	{label: "private_dns_localhost", clientID: "https://localhost/client.json"},
	{label: "private_dns_internal_local", clientID: "https://internal.local/client.json"},
	{label: "private_dns_metadata", clientID: "https://metadata.google.internal/client.json"},
}

func (cc *CheckContext) doCIMDAuthorizationProbe(endpoint, clientID string) (*rawprobe.Response, error) {
	parsed, err := url.Parse(strings.TrimSpace(endpoint))
	if err != nil || parsed.Scheme == "" || parsed.Host == "" {
		return nil, errors.New("probe: invalid authorization endpoint URL")
	}
	query := parsed.Query()
	query.Set("response_type", "code")
	query.Set("client_id", clientID)
	query.Set("redirect_uri", "https://client.telltale.invalid/callback")
	query.Set("code_challenge", strings.Repeat("A", 43))
	query.Set("code_challenge_method", "S256")
	query.Set("scope", "openid")
	query.Set("state", "telltale-cimd-probe")
	parsed.RawQuery = query.Encode()
	return cc.Client.DoSecondary(checkContext(cc), rawprobe.Request{
		Method:           http.MethodGet,
		URL:              parsed.String(),
		Headers:          http.Header{"Accept": []string{"text/html,application/json"}},
		MaxResponseBytes: oauthTokenMaxResponseBytes,
	})
}

func oauthSecondaryBlocked(err error) bool {
	var blocked *rawprobe.BlockedAddressError
	return errors.As(err, &blocked)
}

func isAbsoluteOAuthURL(raw string) bool {
	parsed, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || parsed.Host == "" {
		return false
	}
	return strings.EqualFold(parsed.Scheme, "https")
}

func isPlainHTTPOAuthURL(raw string) bool {
	parsed, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || parsed.Host == "" {
		return false
	}
	return strings.EqualFold(parsed.Scheme, "http")
}

func canonicalOAuthResourceURL(raw string) (string, bool) {
	parsed, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || parsed.Scheme == "" || parsed.Host == "" {
		return "", false
	}
	scheme := strings.ToLower(parsed.Scheme)
	host := strings.ToLower(parsed.Hostname())
	if host == "" {
		return "", false
	}
	port := parsed.Port()
	if (scheme == "https" && port == "443") || (scheme == "http" && port == "80") {
		port = ""
	}
	hostPart := host
	if strings.Contains(host, ":") {
		hostPart = "[" + host + "]"
	}
	if port != "" {
		hostPart += ":" + port
	}
	return scheme + "://" + hostPart + parsed.EscapedPath(), true
}

func parseBearerResourceMetadata(headers http.Header) (string, bool) {
	if headers == nil {
		return "", false
	}
	values := headers.Values("WWW-Authenticate")
	if len(values) == 0 {
		return "", false
	}
	chunks := splitAuthHeader(strings.Join(values, ","))
	hasBearer := false
	inBearer := false
	metadata := ""
	for _, chunk := range chunks {
		chunk = strings.TrimSpace(chunk)
		if chunk == "" {
			continue
		}
		if name, rest, ok := splitAuthScheme(chunk); ok {
			inBearer = strings.EqualFold(name, "Bearer") || strings.EqualFold(name, "DPoP")
			if inBearer {
				hasBearer = true
				if value, found := authParamValue(rest, "resource_metadata"); found && metadata == "" {
					metadata = value
				}
			}
			continue
		}
		if inBearer {
			if value, found := authParamValue(chunk, "resource_metadata"); found && metadata == "" {
				metadata = value
			}
		}
	}
	return metadata, hasBearer
}

func splitAuthHeader(raw string) []string {
	var chunks []string
	start := 0
	inQuotes := false
	escaped := false
	for i := 0; i < len(raw); i++ {
		ch := raw[i]
		if inQuotes {
			if escaped {
				escaped = false
				continue
			}
			switch ch {
			case '\\':
				escaped = true
			case '"':
				inQuotes = false
			}
			continue
		}
		if ch == '"' {
			inQuotes = true
			continue
		}
		if ch == ',' {
			chunks = append(chunks, raw[start:i])
			start = i + 1
		}
	}
	chunks = append(chunks, raw[start:])
	return chunks
}

func splitAuthScheme(chunk string) (name, rest string, ok bool) {
	end := 0
	for end < len(chunk) && isAuthTokenChar(chunk[end]) {
		end++
	}
	if end == 0 {
		return "", "", false
	}
	if end < len(chunk) && chunk[end] != ' ' && chunk[end] != '\t' {
		return "", "", false
	}
	return chunk[:end], strings.TrimSpace(chunk[end:]), true
}

func authParamValue(raw, paramName string) (string, bool) {
	i := 0
	for i < len(raw) {
		for i < len(raw) && (raw[i] == ' ' || raw[i] == '\t' || raw[i] == ',') {
			i++
		}
		start := i
		for i < len(raw) && isAuthTokenChar(raw[i]) {
			i++
		}
		if i == start {
			i++
			continue
		}
		name := raw[start:i]
		for i < len(raw) && (raw[i] == ' ' || raw[i] == '\t') {
			i++
		}
		if i >= len(raw) || raw[i] != '=' {
			continue
		}
		i++
		for i < len(raw) && (raw[i] == ' ' || raw[i] == '\t') {
			i++
		}
		var value string
		if i < len(raw) && raw[i] == '"' {
			i++
			var builder strings.Builder
			for i < len(raw) {
				ch := raw[i]
				if ch == '\\' && i+1 < len(raw) {
					i++
					builder.WriteByte(raw[i])
					i++
					continue
				}
				if ch == '"' {
					i++
					break
				}
				builder.WriteByte(ch)
				i++
			}
			value = builder.String()
		} else {
			valueStart := i
			for i < len(raw) && raw[i] != ',' && raw[i] != ' ' && raw[i] != '\t' {
				i++
			}
			value = raw[valueStart:i]
		}
		if strings.EqualFold(name, paramName) {
			return value, true
		}
	}
	return "", false
}

func isAuthTokenChar(ch byte) bool {
	switch {
	case ch >= 'a' && ch <= 'z', ch >= 'A' && ch <= 'Z', ch >= '0' && ch <= '9':
		return true
	}
	switch ch {
	case '!', '#', '$', '%', '&', '\'', '*', '+', '-', '.', '^', '_', '`', '|', '~':
		return true
	default:
		return false
	}
}

func boundOAuthDetail(value string) string {
	runes := []rune(value)
	if len(runes) <= oauthDetailMaxRunes {
		return value
	}
	return string(runes[:oauthDetailMaxRunes]) + "..."
}
