package probe

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/Timatoot/telltale/internal/model"
)

func TestSPIFFEURIValidation(t *testing.T) {
	valid := []string{
		"spiffe://example.org",
		"spiffe://prod.example.org/ns/mcp/sa/server",
		"spiffe://trust-domain_1.example/Workload/Path-2.0",
		"spiffe://example.org/a",
		"spiffe://" + strings.Repeat("a", 255),
		"spiffe://" + strings.Repeat("a", 255) + "/" + strings.Repeat("b", 2048-9-255-1),
	}
	for _, uri := range valid {
		if err := ValidateSPIFFEURI(uri); err != nil {
			t.Errorf("ValidateSPIFFEURI(%q) = %v, want nil", uri, err)
		}
	}

	invalid := []struct {
		name string
		uri  string
	}{
		{"empty", ""},
		{"too_long", "spiffe://example.org/" + strings.Repeat("a", 2049)},
		{"uppercase_scheme", "SPIFFE://example.org/workload"},
		{"mixed_scheme", "Spiffe://example.org/workload"},
		{"wrong_scheme", "https://example.org/workload"},
		{"missing_slashes", "spiffe:/example.org/workload"},
		{"empty_trust_domain", "spiffe://"},
		{"empty_trust_domain_with_path", "spiffe:///workload"},
		{"trust_domain_too_long", "spiffe://" + strings.Repeat("a", 256)},
		{"uppercase_trust_domain", "spiffe://Prod.example.org/workload"},
		{"wildcard_trust_domain", "spiffe://*.example.org/workload"},
		{"invalid_trust_domain_char", "spiffe://exa$mple.org/workload"},
		{"userinfo", "spiffe://user:pass@example.org/workload"},
		{"userinfo_no_password", "spiffe://user@example.org/workload"},
		{"port", "spiffe://example.org:443/workload"},
		{"ipv6_authority", "spiffe://[::1]/workload"},
		{"query", "spiffe://example.org/workload?x=1"},
		{"fragment", "spiffe://example.org/workload#frag"},
		{"double_slash_segment", "spiffe://example.org//workload"},
		{"inner_double_slash_segment", "spiffe://example.org/ns//sa"},
		{"trailing_slash", "spiffe://example.org/workload/"},
		{"dot_segment", "spiffe://example.org/./workload"},
		{"dotdot_segment", "spiffe://example.org/../workload"},
		{"dotdot_only", "spiffe://example.org/.."},
		{"wildcard_path", "spiffe://example.org/workload/*"},
		{"percent_path", "spiffe://example.org/workload%2Fsa"},
		{"space_path", "spiffe://example.org/workload sa"},
		{"colon_path", "spiffe://example.org/workload:sa"},
		{"unicode_path", "spiffe://example.org/workload/é"},
		{"backslash_path", "spiffe://example.org/workload\\sa"},
		{"leading_space", " spiffe://example.org/workload"},
	}
	for _, tc := range invalid {
		t.Run(tc.name, func(t *testing.T) {
			if err := ValidateSPIFFEURI(tc.uri); err == nil {
				t.Fatalf("ValidateSPIFFEURI(%q) = nil, want error", tc.uri)
			}
		})
	}
}

func TestWIFCatalogAndSchedule(t *testing.T) {
	entries := map[string]struct {
		checkID  string
		severity model.Severity
		family   model.Family
		cwe      []string
		owasp    []string
		specRefs []string
		norm     model.NormativeLevel
	}{
		findingAuthDPOPValidationBypass: {"AUTH-06", model.Critical, model.FamilyAuthSecurity, []string{"CWE-287", "CWE-347"}, []string{"MCP07"}, []string{"SEP-1932", "RFC-9449"}, model.NormativeMUST},
		findingAuthIDJAGLeakedIDPList:   {"AUTH-07", model.Medium, model.FamilyAuthSecurity, []string{"CWE-200", "CWE-209"}, []string{"MCP07"}, []string{"SEP-990"}, model.NormativeSHOULD},
		findingAuthIDJAGRefreshIssued:   {"AUTH-07", model.High, model.FamilyAuthSecurity, []string{"CWE-287", "CWE-613"}, []string{"MCP07"}, []string{"SEP-990"}, model.NormativeMUST},
		findingAuthWIFSPIFFEInvalid:     {"AUTH-08", model.Medium, model.FamilyAuthSecurity, []string{"CWE-20", "CWE-287"}, []string{"MCP07"}, []string{"SEP-1933"}, model.NormativeMUST},
		findingTransportWIFStaticSecret: {"AUTH-08", model.High, model.FamilyTransportSecurity, []string{"CWE-798"}, []string{"MCP01", "MCP07"}, []string{"SEP-1933"}, model.NormativeSHOULD},
	}
	for id, want := range entries {
		entry, ok := findingCatalog[id]
		if !ok || entry.CheckID != want.checkID || entry.Severity != want.severity ||
			entry.Family != want.family || !slices.Equal(entry.CWE, want.cwe) ||
			!slices.Equal(entry.OWASP, want.owasp) || !slices.Equal(entry.SpecRefs, want.specRefs) ||
			entry.NormativeLevel != want.norm || entry.Title == "" || entry.Summary == "" ||
			entry.Remediation == "" || entry.DeprecationMilestone != "" {
			t.Fatalf("catalog %s = %+v, want %+v", id, entry, want)
		}
	}
	found := map[string]bool{}
	for _, check := range DefaultChecks() {
		switch check.CheckID {
		case "AUTH-07":
			found["AUTH-07"] = true
			if check.Name != "oauth-idjag" || check.Run == nil || check.RequiresOptIn || check.RequiresDiscovery {
				t.Fatalf("unexpected AUTH-07 schedule: %+v", check)
			}
		case "AUTH-08":
			found["AUTH-08"] = true
			if check.Name != "oauth-wif-spiffe" || check.Run == nil || check.RequiresOptIn || check.RequiresDiscovery {
				t.Fatalf("unexpected AUTH-08 schedule: %+v", check)
			}
		}
	}
	if !found["AUTH-07"] || !found["AUTH-08"] {
		t.Fatalf("DefaultChecks missing AUTH-07/AUTH-08: %+v", found)
	}
}

type idjagMockResult struct {
	server   *httptest.Server
	mu       sync.Mutex
	requests []string
}

func newIDJAGTestServer(t *testing.T, tokenHandler func(w http.ResponseWriter, r *http.Request, body string)) *idjagMockResult {
	t.Helper()
	m := &idjagMockResult{}
	var srv *httptest.Server
	srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/mcp":
			w.Header().Set("WWW-Authenticate", fmt.Sprintf(`Bearer resource_metadata="%s/.well-known/oauth-protected-resource"`, srv.URL))
			w.WriteHeader(http.StatusUnauthorized)
		case "/.well-known/oauth-protected-resource":
			writeOAuthJSON(w, http.StatusOK, fmt.Sprintf(
				`{"resource":%q,"authorization_servers":[%q],"scopes_supported":["read"]}`,
				srv.URL+"/mcp", srv.URL))
		case "/.well-known/oauth-authorization-server":
			writeOAuthJSON(w, http.StatusOK, fmt.Sprintf(
				`{"issuer":%q,"token_endpoint":%q,"code_challenge_methods_supported":["S256"],"authorization_response_iss_parameter_supported":true}`,
				srv.URL, srv.URL+"/token"))
		case "/token":
			body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
			m.mu.Lock()
			m.requests = append(m.requests, r.Method+" "+r.URL.Path+" "+string(body))
			m.mu.Unlock()
			tokenHandler(w, r, string(body))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	m.server = srv
	return m
}

func TestIDJAGLeakedIdPAllowlist(t *testing.T) {
	cases := []struct {
		name         string
		status       int
		body         string
		wantFinding  bool
		wantDetailIn string
	}{
		{
			name:         "allowed_issuers_key",
			status:       http.StatusBadRequest,
			body:         `{"error":"invalid_issuer","allowed_issuers":["https://idp.corp.example"]}`,
			wantFinding:  true,
			wantDetailIn: "allowed_issuers",
		},
		{
			name:         "trusted_idps_key",
			status:       http.StatusBadRequest,
			body:         `{"error":"invalid_issuer","trusted_idps":["https://idp.corp.example"]}`,
			wantFinding:  true,
			wantDetailIn: "trusted_idps",
		},
		{
			name:         "multiple_https_domains_echoed",
			status:       http.StatusUnauthorized,
			body:         `{"error":"invalid_issuer","error_description":"issuer must be one of https://idp-a.internal https://idp-b.internal"}`,
			wantFinding:  true,
			wantDetailIn: "IdP domains echoed",
		},
		{
			name:        "single_untrusted_issuer_echo_clean",
			status:      http.StatusBadRequest,
			body:        `{"error":"invalid_issuer","error_description":"untrusted issuer https://untrusted-idp.telltale.invalid"}`,
			wantFinding: false,
		},
		{
			name:        "untrusted_issuer_plus_single_docs_url_clean",
			status:      http.StatusBadRequest,
			body:        `{"error":"invalid_issuer","error_description":"untrusted issuer https://untrusted-idp.telltale.invalid","error_uri":"https://docs.example/errors"}`,
			wantFinding: false,
		},
		{
			name:        "generic_error_clean",
			status:      http.StatusBadRequest,
			body:        `{"error":"invalid_request"}`,
			wantFinding: false,
		},
		{
			name:        "success_clean",
			status:      http.StatusOK,
			body:        `{"access_token":"synthetic-access","token_type":"Bearer"}`,
			wantFinding: false,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			mock := newIDJAGTestServer(t, func(w http.ResponseWriter, r *http.Request, body string) {
				writeOAuthJSON(w, tc.status, tc.body)
			})
			cc := newOAuthTestContext(t, mock.server.URL+"/mcp", model.Era20260728, "", true)
			result := CheckIDJAG(cc)
			if result.Status != StatusCompleted {
				t.Fatalf("status = %s detail=%q", result.Status, result.Detail)
			}
			findings := findingsByID(result.Findings, findingAuthIDJAGLeakedIDPList)
			if tc.wantFinding {
				if len(findings) != 1 {
					t.Fatalf("findings = %+v, want 1", result.Findings)
				}
				finding := findings[0]
				if finding.Severity != model.Medium || finding.Family != model.FamilyAuthSecurity ||
					finding.Mappings.CheckID != "AUTH-07" ||
					!slices.Equal(finding.Mappings.CWE, []string{"CWE-200", "CWE-209"}) ||
					!slices.Equal(finding.Mappings.OWASP, []string{"MCP07"}) ||
					!slices.Equal(finding.Mappings.SpecRefs, []string{"SEP-990"}) ||
					finding.NormativeLevel != model.NormativeSHOULD ||
					finding.SurfaceID != "token_endpoint" ||
					!strings.Contains(finding.Evidence[0].Detail, tc.wantDetailIn) ||
					strings.Contains(finding.Evidence[0].Detail, "idp.corp.example") {
					t.Fatalf("unexpected IDJAG finding: %+v", finding)
				}
			} else if len(findings) != 0 {
				t.Fatalf("unexpected leak findings: %+v", findings)
			}
			if len(mock.requests) != 1 {
				t.Fatalf("token endpoint requests = %d, want 1", len(mock.requests))
			}
			request := mock.requests[0]
			if !strings.HasPrefix(request, "POST /token ") ||
				!strings.Contains(request, "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Atoken-exchange") ||
				!strings.Contains(request, "issuer=https%3A%2F%2Funtrusted-idp.telltale.invalid") ||
				!strings.Contains(request, "assertion=") {
				t.Fatalf("unexpected ID-JAG exchange request: %q", request)
			}
		})
	}
}

func TestIDJAGRefreshTokenIssuanceActiveOnly(t *testing.T) {
	const refreshToken = "refresh-token-must-not-leak"
	mock := newIDJAGTestServer(t, func(w http.ResponseWriter, r *http.Request, body string) {
		writeOAuthJSON(w, http.StatusOK, fmt.Sprintf(
			`{"access_token":"synthetic-access","refresh_token":%q,"token_type":"Bearer"}`,
			refreshToken))
	})

	t.Run("inactive does not probe refresh issuance", func(t *testing.T) {
		cc := newOAuthTestContext(t, mock.server.URL+"/mcp", model.Era20260728, "", true)
		cc.ActiveConformance = false
		result := CheckIDJAG(cc)
		if result.Status != StatusCompleted || len(findingsByID(result.Findings, findingAuthIDJAGRefreshIssued)) != 0 {
			t.Fatalf("inactive result = %+v", result)
		}
	})

	t.Run("active reports refresh_token issuance", func(t *testing.T) {
		cc := newOAuthTestContext(t, mock.server.URL+"/mcp", model.Era20260728, "", true)
		cc.ActiveConformance = true
		result := CheckIDJAG(cc)
		if result.Status != StatusCompleted {
			t.Fatalf("status = %s detail=%q", result.Status, result.Detail)
		}
		findings := findingsByID(result.Findings, findingAuthIDJAGRefreshIssued)
		if len(findings) != 1 {
			t.Fatalf("findings = %+v, want 1", result.Findings)
		}
		finding := findings[0]
		if finding.Severity != model.High || finding.Family != model.FamilyAuthSecurity ||
			finding.Mappings.CheckID != "AUTH-07" ||
			!slices.Equal(finding.Mappings.CWE, []string{"CWE-287", "CWE-613"}) ||
			!slices.Equal(finding.Mappings.OWASP, []string{"MCP07"}) ||
			!slices.Equal(finding.Mappings.SpecRefs, []string{"SEP-990"}) ||
			finding.NormativeLevel != model.NormativeMUST ||
			!strings.Contains(finding.Evidence[0].Detail, "refresh_token") {
			t.Fatalf("unexpected refresh finding: %+v", finding)
		}
		raw, err := json.Marshal(finding)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(raw), refreshToken) {
			t.Fatalf("finding leaked refresh token: %s", raw)
		}
	})
}

func TestIDJAGSpecAllowedReuseNotFlagged(t *testing.T) {
	var mu sync.Mutex
	calls := 0
	mock := newIDJAGTestServer(t, func(w http.ResponseWriter, r *http.Request, body string) {
		mu.Lock()
		calls++
		mu.Unlock()
		writeOAuthJSON(w, http.StatusOK, `{"access_token":"reused-spec-allowed-token","token_type":"Bearer","expires_in":300}`)
	})
	cc := newOAuthTestContext(t, mock.server.URL+"/mcp", model.Era20260728, "", true)
	cc.ActiveConformance = true
	for i := 0; i < 2; i++ {
		result := CheckIDJAG(cc)
		if result.Status != StatusCompleted || len(result.Findings) != 0 {
			t.Fatalf("ID-JAG token reuse run %d flagged: %+v", i, result)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if calls != 2 {
		t.Fatalf("token endpoint calls = %d, want 2 repeated exchanges", calls)
	}
}

func TestIDJAGNotApplicableAndErrors(t *testing.T) {
	t.Run("no oauth metadata", func(t *testing.T) {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.NotFound(w, r)
		}))
		t.Cleanup(srv.Close)
		cc := newOAuthTestContext(t, srv.URL+"/mcp", model.Era20260728, "", true)
		result := CheckIDJAG(cc)
		if result.Status != StatusCompleted || len(result.Findings) != 0 ||
			!strings.Contains(result.Detail, "not_applicable") {
			t.Fatalf("not-applicable result = %+v", result)
		}
	})

	t.Run("no usable token endpoint", func(t *testing.T) {
		var srv *httptest.Server
		srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/mcp":
				w.Header().Set("WWW-Authenticate", fmt.Sprintf(`Bearer resource_metadata="%s/.well-known/oauth-protected-resource"`, srv.URL))
				w.WriteHeader(http.StatusUnauthorized)
			case "/.well-known/oauth-protected-resource":
				writeOAuthJSON(w, http.StatusOK, fmt.Sprintf(`{"resource":%q,"authorization_servers":[%q]}`, srv.URL+"/mcp", srv.URL))
			case "/.well-known/oauth-authorization-server":
				writeOAuthJSON(w, http.StatusOK, fmt.Sprintf(`{"issuer":%q,"token_endpoint":"http://insecure.example/token"}`, srv.URL))
			default:
				http.NotFound(w, r)
			}
		}))
		t.Cleanup(srv.Close)
		cc := newOAuthTestContext(t, srv.URL+"/mcp", model.Era20260728, "", true)
		result := CheckIDJAG(cc)
		if result.Status != StatusCompleted || len(result.Findings) != 0 ||
			!strings.Contains(result.Detail, "not_applicable") {
			t.Fatalf("insecure endpoint result = %+v", result)
		}
	})

	t.Run("nil context inconclusive", func(t *testing.T) {
		if result := CheckIDJAG(nil); result.Status != StatusInconclusive {
			t.Fatalf("nil context = %+v", result)
		}
	})
}

func TestWIFLiveSPIFFEMetadataLint(t *testing.T) {
	t.Run("invalid PRM and AS SPIFFE URIs reported", func(t *testing.T) {
		var srv *httptest.Server
		srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/mcp":
				w.Header().Set("WWW-Authenticate", fmt.Sprintf(`Bearer resource_metadata="%s/.well-known/oauth-protected-resource"`, srv.URL))
				w.WriteHeader(http.StatusUnauthorized)
			case "/.well-known/oauth-protected-resource":
				writeOAuthJSON(w, http.StatusOK, fmt.Sprintf(
					`{"resource":%q,"authorization_servers":[%q],"spiffe_id":"SPIFFE://Prod.Example.org/workload"}`,
					srv.URL+"/mcp", srv.URL))
			case "/.well-known/oauth-authorization-server":
				writeOAuthJSON(w, http.StatusOK, fmt.Sprintf(
					`{"issuer":%q,"token_endpoint":%q,"workload_identity":"spiffe://prod.example.org/ns/mcp/../sa"}`,
					srv.URL, srv.URL+"/token"))
			default:
				http.NotFound(w, r)
			}
		}))
		t.Cleanup(srv.Close)
		cc := newOAuthTestContext(t, srv.URL+"/mcp", model.Era20260728, "", true)
		result := CheckWIF(cc)
		if result.Status != StatusCompleted {
			t.Fatalf("status = %s detail=%q", result.Status, result.Detail)
		}
		findings := findingsByID(result.Findings, findingAuthWIFSPIFFEInvalid)
		if len(findings) != 2 {
			t.Fatalf("findings = %+v, want 2", result.Findings)
		}
		surfaces := map[string]bool{}
		for _, finding := range findings {
			if finding.Severity != model.Medium || finding.Family != model.FamilyAuthSecurity ||
				finding.Mappings.CheckID != "AUTH-08" ||
				!slices.Equal(finding.Mappings.CWE, []string{"CWE-20", "CWE-287"}) ||
				!slices.Equal(finding.Mappings.OWASP, []string{"MCP07"}) ||
				!slices.Equal(finding.Mappings.SpecRefs, []string{"SEP-1933"}) ||
				finding.NormativeLevel != model.NormativeMUST ||
				!strings.Contains(finding.Evidence[0].Detail, "invalid SPIFFE URI") {
				t.Fatalf("unexpected live SPIFFE finding: %+v", finding)
			}
			surfaces[finding.SurfaceID] = true
		}
		if !surfaces["protected_resource_metadata"] || !surfaces["authorization_server:0"] {
			t.Fatalf("unexpected SPIFFE finding surfaces: %+v", surfaces)
		}
	})

	t.Run("valid SPIFFE URIs clean", func(t *testing.T) {
		var srv *httptest.Server
		srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/mcp":
				w.Header().Set("WWW-Authenticate", fmt.Sprintf(`Bearer resource_metadata="%s/.well-known/oauth-protected-resource"`, srv.URL))
				w.WriteHeader(http.StatusUnauthorized)
			case "/.well-known/oauth-protected-resource":
				writeOAuthJSON(w, http.StatusOK, fmt.Sprintf(
					`{"resource":%q,"authorization_servers":[%q],"spiffe_id":"spiffe://prod.example.org/ns/mcp/sa/server"}`,
					srv.URL+"/mcp", srv.URL))
			case "/.well-known/oauth-authorization-server":
				writeOAuthJSON(w, http.StatusOK, fmt.Sprintf(
					`{"issuer":%q,"token_endpoint":%q,"workload_identity":"spiffe://prod.example.org/ns/mcp/sa/auth"}`,
					srv.URL, srv.URL+"/token"))
			default:
				http.NotFound(w, r)
			}
		}))
		t.Cleanup(srv.Close)
		cc := newOAuthTestContext(t, srv.URL+"/mcp", model.Era20260728, "", true)
		result := CheckWIF(cc)
		if result.Status != StatusCompleted || len(result.Findings) != 0 {
			t.Fatalf("valid SPIFFE result = %+v", result)
		}
	})

	t.Run("discover result invalid SPIFFE detected", func(t *testing.T) {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.NotFound(w, r)
		}))
		t.Cleanup(srv.Close)
		cc := newOAuthTestContext(t, srv.URL+"/mcp", model.Era20260728, "", true)
		cc.Negotiation.DiscoverResult = json.RawMessage(`{"spiffe_id":"spiffe://prod.example.org/workload/*"}`)
		result := CheckWIF(cc)
		if result.Status != StatusCompleted {
			t.Fatalf("status = %s detail=%q", result.Status, result.Detail)
		}
		findings := findingsByID(result.Findings, findingAuthWIFSPIFFEInvalid)
		if len(findings) != 1 || findings[0].SurfaceID != "server/discover" ||
			!strings.Contains(findings[0].Evidence[0].Detail, "$.spiffe_id") {
			t.Fatalf("discover SPIFFE findings = %+v", result.Findings)
		}
	})

	t.Run("non-URI spiffe metadata keys stay clean while spiffe_id is validated", func(t *testing.T) {
		var srv *httptest.Server
		srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/mcp":
				w.Header().Set("WWW-Authenticate", fmt.Sprintf(`Bearer resource_metadata="%s/.well-known/oauth-protected-resource"`, srv.URL))
				w.WriteHeader(http.StatusUnauthorized)
			case "/.well-known/oauth-protected-resource":
				writeOAuthJSON(w, http.StatusOK, fmt.Sprintf(
					`{"resource":%q,"authorization_servers":[%q],"spiffe_trust_domain":"prod.example.org","spiffe_bundle_endpoint":"https://bundles.example/jwks","spiffe_id":"https://not-spiffe.example"}`,
					srv.URL+"/mcp", srv.URL))
			case "/.well-known/oauth-authorization-server":
				writeOAuthJSON(w, http.StatusOK, fmt.Sprintf(
					`{"issuer":%q,"token_endpoint":%q}`,
					srv.URL, srv.URL+"/token"))
			default:
				http.NotFound(w, r)
			}
		}))
		t.Cleanup(srv.Close)
		cc := newOAuthTestContext(t, srv.URL+"/mcp", model.Era20260728, "", true)
		result := CheckWIF(cc)
		if result.Status != StatusCompleted {
			t.Fatalf("status = %s detail=%q", result.Status, result.Detail)
		}
		findings := findingsByID(result.Findings, findingAuthWIFSPIFFEInvalid)
		if len(findings) != 1 || !strings.Contains(findings[0].Evidence[0].Detail, "$.spiffe_id") {
			t.Fatalf("expected only $.spiffe_id finding, got %+v", findings)
		}
	})

	t.Run("no metadata not applicable", func(t *testing.T) {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.NotFound(w, r)
		}))
		t.Cleanup(srv.Close)
		cc := newOAuthTestContext(t, srv.URL+"/mcp", model.Era20260728, "", true)
		result := CheckWIF(cc)
		if result.Status != StatusCompleted || len(result.Findings) != 0 ||
			!strings.Contains(result.Detail, "not_applicable") {
			t.Fatalf("no-metadata result = %+v", result)
		}
		if result := CheckWIF(nil); result.Status != StatusInconclusive {
			t.Fatalf("nil context = %+v", result)
		}
	})
}
