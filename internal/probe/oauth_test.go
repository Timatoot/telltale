package probe

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Timatoot/telltale/internal/model"
	"github.com/Timatoot/telltale/internal/rawprobe"
)

func newOAuthTestContext(t *testing.T, targetURL string, era model.ProtocolEra, tokenA string, allowSecondary bool) *CheckContext {
	t.Helper()
	cfg := rawprobe.Config{
		TargetURL:          targetURL,
		AllowPrivateTarget: true,
		RequestTimeout:     2 * time.Second,
	}
	if allowSecondary {
		dialer := &net.Dialer{Timeout: 2 * time.Second}
		cfg.SecondaryDialContext = dialer.DialContext
	}
	client, err := rawprobe.NewClient(cfg)
	if err != nil {
		t.Fatalf("rawprobe.NewClient: %v", err)
	}
	if tokenA != "" {
		client.SetBearerToken(tokenA)
	}
	return &CheckContext{
		Context:   context.Background(),
		Client:    client,
		Era:       era,
		Endpoint:  targetURL,
		TargetURL: targetURL,
		TokenA:    tokenA,
	}
}

func writeOAuthJSON(w http.ResponseWriter, status int, body string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(json.RawMessage(body))
}

func compliantOAuthPRM(srvURL, resourcePath string) string {
	return fmt.Sprintf(`{"resource":%q,"authorization_servers":[%q],"scopes_supported":["read"]}`,
		srvURL+resourcePath, srvURL)
}

func compliantOAuthAS(srvURL string) string {
	return fmt.Sprintf(`{"issuer":%q,"authorization_endpoint":%q,"token_endpoint":%q,"jwks_uri":%q,"code_challenge_methods_supported":["S256"],"authorization_response_iss_parameter_supported":true}`,
		srvURL, srvURL+"/authorize", srvURL+"/token", srvURL+"/jwks")
}

func oauthBearerChallenge(metadataURL string) string {
	return fmt.Sprintf(`Bearer resource_metadata="%s"`, metadataURL)
}

func TestOAuthCompliantFlow(t *testing.T) {
	var mu sync.Mutex
	var tokenProbeCount int
	var prmRequests, asRequests int
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/mcp":
			if r.Header.Get("Authorization") != "" || r.URL.Query().Get("access_token") != "" {
				mu.Lock()
				tokenProbeCount++
				mu.Unlock()
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			w.Header().Set("WWW-Authenticate", oauthBearerChallenge(srv.URL+"/.well-known/oauth-protected-resource"))
			w.WriteHeader(http.StatusUnauthorized)
		case "/.well-known/oauth-protected-resource":
			mu.Lock()
			prmRequests++
			mu.Unlock()
			writeOAuthJSON(w, http.StatusOK, compliantOAuthPRM(srv.URL, "/mcp"))
		case "/.well-known/oauth-authorization-server":
			mu.Lock()
			asRequests++
			mu.Unlock()
			writeOAuthJSON(w, http.StatusOK, compliantOAuthAS(srv.URL))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)

	cc := newOAuthTestContext(t, srv.URL+"/mcp", model.Era20260728, "", true)
	for _, tc := range []struct {
		name string
		run  func(*CheckContext) CheckResult
	}{
		{"AUTH-01", CheckOAuthPRM},
		{"AUTH-02", CheckOAuthASMetadata},
		{"AUTH-03", CheckOAuthTokenValidation},
		{"AUTH-04", CheckOAuthCIMD},
		{"AUTH-05", CheckOAuthDCR},
	} {
		result := tc.run(cc)
		if result.Status != StatusCompleted || len(result.Findings) != 0 {
			t.Fatalf("%s result = %+v, want completed with no findings", tc.name, result)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if tokenProbeCount != 5 {
		t.Fatalf("token probes = %d, want 4 synthetic bearer + 1 query", tokenProbeCount)
	}
	if prmRequests == 0 || asRequests == 0 {
		t.Fatalf("metadata requests: prm=%d as=%d, want both fetched", prmRequests, asRequests)
	}
}

func TestOAuthPRMInvalid(t *testing.T) {
	type testCase struct {
		name               string
		handler            func(w http.ResponseWriter, r *http.Request, srv *httptest.Server)
		allowSecondary     bool
		wantDetailContains []string
		wantExactDetail    string
		wantFindingCount   int
	}
	serverWith := func(t *testing.T, handler func(w http.ResponseWriter, r *http.Request, srv *httptest.Server)) *httptest.Server {
		t.Helper()
		var srv *httptest.Server
		srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			handler(w, r, srv)
		}))
		t.Cleanup(srv.Close)
		return srv
	}

	tests := []testCase{
		{
			name: "missing_www_authenticate",
			handler: func(w http.ResponseWriter, r *http.Request, srv *httptest.Server) {
				w.WriteHeader(http.StatusUnauthorized)
			},
			wantDetailContains: []string{"WWW-Authenticate"},
			wantFindingCount:   1,
		},
		{
			name: "non_bearer_challenge",
			handler: func(w http.ResponseWriter, r *http.Request, srv *httptest.Server) {
				w.Header().Set("WWW-Authenticate", `Basic realm="mcp"`)
				w.WriteHeader(http.StatusUnauthorized)
			},
			wantDetailContains: []string{"Bearer"},
			wantFindingCount:   1,
		},
		{
			name: "missing_resource_metadata",
			handler: func(w http.ResponseWriter, r *http.Request, srv *httptest.Server) {
				w.Header().Set("WWW-Authenticate", `Bearer realm="mcp"`)
				w.WriteHeader(http.StatusUnauthorized)
			},
			wantDetailContains: []string{"resource_metadata"},
			wantFindingCount:   1,
		},
		{
			name: "malformed_resource_metadata",
			handler: func(w http.ResponseWriter, r *http.Request, srv *httptest.Server) {
				w.Header().Set("WWW-Authenticate", `Bearer resource_metadata="not-a-url"`)
				w.WriteHeader(http.StatusUnauthorized)
			},
			wantDetailContains: []string{"not a valid absolute"},
			wantFindingCount:   1,
		},
		{
			name: "private_metadata_blocked",
			handler: func(w http.ResponseWriter, r *http.Request, srv *httptest.Server) {
				w.Header().Set("WWW-Authenticate", oauthBearerChallenge(srv.URL+"/.well-known/oauth-protected-resource"))
				w.WriteHeader(http.StatusUnauthorized)
			},
			allowSecondary:   false,
			wantExactDetail:  "resource_metadata targets private IP or redirects",
			wantFindingCount: 1,
		},
		{
			name: "metadata_redirect",
			handler: func(w http.ResponseWriter, r *http.Request, srv *httptest.Server) {
				switch r.URL.Path {
				case "/mcp":
					w.Header().Set("WWW-Authenticate", oauthBearerChallenge(srv.URL+"/.well-known/oauth-protected-resource"))
					w.WriteHeader(http.StatusUnauthorized)
				default:
					http.Redirect(w, r, "https://evil.example/metadata", http.StatusFound)
				}
			},
			allowSecondary:   true,
			wantExactDetail:  "resource_metadata targets private IP or redirects",
			wantFindingCount: 1,
		},
		{
			name: "resource_mismatch_and_offline_access",
			handler: func(w http.ResponseWriter, r *http.Request, srv *httptest.Server) {
				switch r.URL.Path {
				case "/mcp":
					w.Header().Set("WWW-Authenticate", oauthBearerChallenge(srv.URL+"/.well-known/oauth-protected-resource"))
					w.WriteHeader(http.StatusUnauthorized)
				default:
					writeOAuthJSON(w, http.StatusOK, fmt.Sprintf(`{"resource":%q,"scopes_supported":["offline_access"]}`, srv.URL+"/wrong"))
				}
			},
			allowSecondary:     true,
			wantDetailContains: []string{"does not match canonical target", "offline_access"},
			wantFindingCount:   2,
		},
	}

	for _, tc := range tests {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			srv := serverWith(t, func(w http.ResponseWriter, r *http.Request, srv *httptest.Server) {
				tc.handler(w, r, srv)
			})
			cc := newOAuthTestContext(t, srv.URL+"/mcp", model.Era20260728, "", tc.allowSecondary)
			result := CheckOAuthPRM(cc)
			if result.Status != StatusCompleted {
				t.Fatalf("status = %s detail=%q", result.Status, result.Detail)
			}
			findings := findingsByID(result.Findings, findingAuthPRMInvalid)
			if len(findings) != tc.wantFindingCount {
				t.Fatalf("findings = %+v, want %d", result.Findings, tc.wantFindingCount)
			}
			for _, finding := range findings {
				if finding.Severity != model.High || finding.Family != model.FamilyAuthSecurity ||
					finding.Mappings.CheckID != "AUTH-01" ||
					!slices.Equal(finding.Mappings.CWE, []string{"CWE-306", "CWE-345"}) ||
					!slices.Equal(finding.Mappings.OWASP, []string{"MCP07"}) ||
					!slices.Equal(finding.Mappings.SpecRefs, []string{"RFC-9728", "SEP-2207"}) ||
					finding.NormativeLevel != model.NormativeMUST ||
					len(finding.Evidence) != 1 {
					t.Fatalf("unexpected AUTH-01 metadata: %+v", finding)
				}
			}
			var details []string
			for _, finding := range findings {
				details = append(details, finding.Evidence[0].Detail)
			}
			joined := strings.Join(details, "\n")
			for _, want := range tc.wantDetailContains {
				if !strings.Contains(joined, want) {
					t.Fatalf("details = %q, want substring %q", joined, want)
				}
			}
			if tc.wantExactDetail != "" {
				if len(details) != 1 || details[0] != tc.wantExactDetail {
					t.Fatalf("details = %q, want exactly %q", details, tc.wantExactDetail)
				}
			}
		})
	}
}

func TestOAuthPRMUsesSecondaryDialer(t *testing.T) {
	var mu sync.Mutex
	var secondaryAddrs []string
	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/mcp" {
			w.Header().Set("WWW-Authenticate", oauthBearerChallenge("http://secondary.example.test:1234/prm"))
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(targetSrv.Close)

	client, err := rawprobe.NewClient(rawprobe.Config{
		TargetURL:          targetSrv.URL + "/mcp",
		AllowPrivateTarget: true,
		RequestTimeout:     2 * time.Second,
		SecondaryDialContext: func(_ context.Context, _, addr string) (net.Conn, error) {
			mu.Lock()
			secondaryAddrs = append(secondaryAddrs, addr)
			mu.Unlock()
			return nil, errors.New("synthetic secondary dial failure")
		},
	})
	if err != nil {
		t.Fatalf("rawprobe.NewClient: %v", err)
	}
	cc := &CheckContext{
		Context:   context.Background(),
		Client:    client,
		Era:       model.Era20260728,
		Endpoint:  targetSrv.URL + "/mcp",
		TargetURL: targetSrv.URL + "/mcp",
	}
	result := CheckOAuthPRM(cc)
	if result.Status != StatusCompleted {
		t.Fatalf("status = %s detail=%q", result.Status, result.Detail)
	}
	mu.Lock()
	defer mu.Unlock()
	if !slices.Contains(secondaryAddrs, "secondary.example.test:1234") {
		t.Fatalf("secondary dial not used for resource_metadata: %v", secondaryAddrs)
	}
}

func TestOAuthASMetadataFindings(t *testing.T) {
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/mcp":
			w.Header().Set("WWW-Authenticate", oauthBearerChallenge(srv.URL+"/.well-known/oauth-protected-resource"))
			w.WriteHeader(http.StatusUnauthorized)
		case "/.well-known/oauth-protected-resource":
			writeOAuthJSON(w, http.StatusOK, compliantOAuthPRM(srv.URL, "/mcp"))
		case "/.well-known/oauth-authorization-server":
			writeOAuthJSON(w, http.StatusOK, `{
				"issuer":"https://wrong-issuer.example",
				"authorization_endpoint":"javascript:alert(1)",
				"token_endpoint":"http://evil.example/token",
				"jwks_uri":"file:///etc/passwd",
				"revocation_endpoint":"data:text/plain,abc",
				"introspection_endpoint":"vbscript:msgbox",
				"code_challenge_methods_supported":["plain","S256"],
				"authorization_response_iss_parameter_supported":false
			}`)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)

	cc := newOAuthTestContext(t, srv.URL+"/mcp", model.Era20260728, "", true)
	result := CheckOAuthASMetadata(cc)
	if result.Status != StatusCompleted {
		t.Fatalf("status = %s detail=%q", result.Status, result.Detail)
	}
	findings := findingsByID(result.Findings, findingAuthASMetadataInsecure)
	if len(findings) != 8 {
		t.Fatalf("AUTH-02 findings = %d, want 8: %+v", len(findings), findings)
	}
	var details []string
	anchors := make(map[string]bool)
	for _, finding := range findings {
		if finding.Severity != model.High || finding.Family != model.FamilyAuthSecurity ||
			finding.Mappings.CheckID != "AUTH-02" ||
			!slices.Equal(finding.Mappings.CWE, []string{"CWE-319", "CWE-345", "CWE-79"}) ||
			!slices.Equal(finding.Mappings.OWASP, []string{"MCP07"}) ||
			!slices.Equal(finding.Mappings.SpecRefs, []string{"RFC-8414", "RFC-9207", "SEP-2468"}) ||
			finding.NormativeLevel != model.NormativeMUST ||
			len(finding.Evidence) != 1 {
			t.Fatalf("unexpected AUTH-02 metadata: %+v", finding)
		}
		details = append(details, finding.Evidence[0].Detail)
		anchors[finding.Fingerprint] = true
	}
	if len(anchors) != len(findings) {
		t.Fatalf("AUTH-02 findings did not have distinct fingerprints: %+v", findings)
	}
	joined := strings.Join(details, "\n")
	for _, want := range []string{
		"issuer", "S256", "authorization_endpoint", "dangerous scheme",
		"non-loopback http", "jwks_uri", "revocation_endpoint", "introspection_endpoint",
		"authorization_response_iss_parameter_supported",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("AUTH-02 details missing %q:\n%s", want, joined)
		}
	}
}

func TestOAuthASMetadataBoundedServersAndPathAware(t *testing.T) {
	var mu sync.Mutex
	var metadataPaths []string
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/mcp":
			w.Header().Set("WWW-Authenticate", oauthBearerChallenge(srv.URL+"/.well-known/oauth-protected-resource"))
			w.WriteHeader(http.StatusUnauthorized)
		case "/.well-known/oauth-protected-resource":
			servers := make([]string, 0, 5)
			for i := 1; i <= 5; i++ {
				servers = append(servers, fmt.Sprintf("%s/as%d", srv.URL, i))
			}
			raw, _ := json.Marshal(map[string]any{
				"resource":              srv.URL + "/mcp",
				"authorization_servers": servers,
			})
			writeOAuthJSON(w, http.StatusOK, string(raw))
		default:
			if strings.HasPrefix(r.URL.Path, "/.well-known/oauth-authorization-server/") {
				mu.Lock()
				metadataPaths = append(metadataPaths, r.URL.Path)
				mu.Unlock()
				http.NotFound(w, r)
				return
			}
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)

	cc := newOAuthTestContext(t, srv.URL+"/mcp", model.Era20260728, "", true)
	result := CheckOAuthASMetadata(cc)
	if result.Status != StatusCompleted {
		t.Fatalf("status = %s detail=%q", result.Status, result.Detail)
	}
	if got := len(findingsByID(result.Findings, findingAuthASMetadataInsecure)); got != 4 {
		t.Fatalf("findings = %d, want 4 (bounded max 4 authorization servers)", got)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(metadataPaths) != 4 {
		t.Fatalf("metadata requests = %v, want 4", metadataPaths)
	}
	for i := 1; i <= 4; i++ {
		want := fmt.Sprintf("/.well-known/oauth-authorization-server/as%d", i)
		if !slices.Contains(metadataPaths, want) {
			t.Fatalf("metadata paths = %v, missing %q", metadataPaths, want)
		}
	}
}

func TestOAuthASMetadataCompliantPathAware(t *testing.T) {
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/mcp":
			w.Header().Set("WWW-Authenticate", oauthBearerChallenge(srv.URL+"/.well-known/oauth-protected-resource"))
			w.WriteHeader(http.StatusUnauthorized)
		case "/.well-known/oauth-protected-resource":
			raw, _ := json.Marshal(map[string]any{
				"resource":              srv.URL + "/mcp",
				"authorization_servers": []string{srv.URL + "/tenant"},
			})
			writeOAuthJSON(w, http.StatusOK, string(raw))
		case "/.well-known/oauth-authorization-server/tenant":
			issuer := srv.URL + "/tenant"
			writeOAuthJSON(w, http.StatusOK, fmt.Sprintf(`{"issuer":%q,"authorization_endpoint":%q,"token_endpoint":%q,"jwks_uri":%q,"code_challenge_methods_supported":["S256"],"authorization_response_iss_parameter_supported":true}`,
				issuer, issuer+"/authorize", issuer+"/token", issuer+"/jwks"))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)

	cc := newOAuthTestContext(t, srv.URL+"/mcp", model.Era20260728, "", true)
	result := CheckOAuthASMetadata(cc)
	if result.Status != StatusCompleted || len(result.Findings) != 0 {
		t.Fatalf("path-aware metadata result = %+v", result)
	}
}

func TestOAuthTokenValidationBypass(t *testing.T) {
	var mu sync.Mutex
	var seenAuths []string
	var seenQuery bool
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/mcp":
			auth := r.Header.Get("Authorization")
			queryToken := r.URL.Query().Get("access_token")
			mu.Lock()
			if auth != "" {
				seenAuths = append(seenAuths, auth)
			}
			if queryToken != "" {
				seenQuery = true
			}
			mu.Unlock()
			if auth == "" && queryToken == "" {
				w.Header().Set("WWW-Authenticate", oauthBearerChallenge(srv.URL+"/.well-known/oauth-protected-resource"))
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"accepted":true}}`)
		case "/.well-known/oauth-protected-resource":
			writeOAuthJSON(w, http.StatusOK, compliantOAuthPRM(srv.URL, "/mcp"))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)

	cc := newOAuthTestContext(t, srv.URL+"/mcp", model.Era20260728, "", true)
	result := CheckOAuthTokenValidation(cc)
	if result.Status != StatusCompleted {
		t.Fatalf("status = %s detail=%q", result.Status, result.Detail)
	}
	findings := findingsByID(result.Findings, findingAuthTokenValidationBypass)
	if len(findings) != 5 {
		t.Fatalf("findings = %d, want 4 bearer + 1 query: %+v", len(findings), findings)
	}
	seenNames := make(map[string]bool)
	for _, finding := range findings {
		if finding.Severity != model.Critical || finding.Family != model.FamilyAuthSecurity ||
			finding.Mappings.CheckID != "AUTH-03" ||
			!slices.Equal(finding.Mappings.CWE, []string{"CWE-287", "CWE-347", "CWE-598"}) ||
			!slices.Equal(finding.Mappings.OWASP, []string{"MCP07"}) ||
			!slices.Equal(finding.Mappings.SpecRefs, []string{"RFC-8707", "RFC-6750"}) ||
			finding.NormativeLevel != model.NormativeMUST ||
			len(finding.Evidence) != 1 {
			t.Fatalf("unexpected AUTH-03 metadata: %+v", finding)
		}
		detail := finding.Evidence[0].Detail
		for _, name := range []string{"bad_signature", "alg_none", "expired_jwt", "wrong_audience", "access_token"} {
			if strings.Contains(detail, name) {
				seenNames[name] = true
			}
		}
	}
	for _, name := range []string{"bad_signature", "alg_none", "expired_jwt", "wrong_audience", "access_token"} {
		if !seenNames[name] {
			t.Fatalf("missing token probe finding for %q: %+v", name, findings)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if len(seenAuths) != 4 || !seenQuery {
		t.Fatalf("token probes seen: auths=%v query=%t", seenAuths, seenQuery)
	}
	if !slices.Contains(seenAuths, "Bearer "+oauthSyntheticTokens()[1].token) {
		t.Fatalf("alg_none synthetic token not sent: %v", seenAuths)
	}
}

func TestOAuthSyntheticTokensDeterministic(t *testing.T) {
	first := oauthSyntheticTokens()
	second := oauthSyntheticTokens()
	if len(first) != 4 {
		t.Fatalf("synthetic tokens = %d, want 4", len(first))
	}
	wantNames := []string{"bad_signature", "alg_none", "expired_jwt", "wrong_audience"}
	for i, token := range first {
		if token.name != wantNames[i] || token.token != second[i].token {
			t.Fatalf("token %d = %+v / %+v, want name %q deterministic", i, token, second[i], wantNames[i])
		}
		parts := strings.Split(token.token, ".")
		if len(parts) != 3 {
			t.Fatalf("token %q is not a 3-part JWT: %q", token.name, token.token)
		}
		headerJSON, err := base64.RawURLEncoding.DecodeString(parts[0])
		if err != nil {
			t.Fatalf("decode header %q: %v", token.name, err)
		}
		var header struct {
			Alg string `json:"alg"`
		}
		if err := json.Unmarshal(headerJSON, &header); err != nil {
			t.Fatalf("parse header %q: %v", token.name, err)
		}
		if token.name == "alg_none" {
			if header.Alg != "none" || parts[2] != "" {
				t.Fatalf("alg_none token header=%+v sig=%q", header, parts[2])
			}
			continue
		}
		if header.Alg != "RS256" || parts[2] == "" {
			t.Fatalf("signed token %q header=%+v sig=%q", token.name, header, parts[2])
		}
		payloadJSON, err := base64.RawURLEncoding.DecodeString(parts[1])
		if err != nil {
			t.Fatalf("decode payload %q: %v", token.name, err)
		}
		var payload struct {
			Aud string `json:"aud"`
			Exp int64  `json:"exp"`
		}
		if err := json.Unmarshal(payloadJSON, &payload); err != nil {
			t.Fatalf("parse payload %q: %v", token.name, err)
		}
		switch token.name {
		case "expired_jwt":
			if payload.Exp != 1577836800 {
				t.Fatalf("expired_jwt exp = %d", payload.Exp)
			}
		case "wrong_audience":
			if payload.Aud != "https://wrong-audience.telltale.invalid" {
				t.Fatalf("wrong_audience aud = %q", payload.Aud)
			}
		}
	}
	if oauthTokenProbeRPC(model.Era20251125).method != "tools/list" {
		t.Fatalf("legacy token probe method = %q, want tools/list", oauthTokenProbeRPC(model.Era20251125).method)
	}
}

func TestOAuthCIMDValidation(t *testing.T) {
	urlCases := []struct {
		name    string
		raw     string
		wantErr bool
	}{
		{"valid", "https://client.example.test/metadata.json", false},
		{"valid_nested", "https://client.example.test/clients/123/meta.json", false},
		{"empty", "", true},
		{"insecure_http", "http://client.example.test/meta.json", true},
		{"root_path", "https://client.example.test/", true},
		{"empty_path", "https://client.example.test", true},
		{"userinfo", "https://user:pass@client.example.test/meta.json", true},
		{"fragment", "https://client.example.test/meta.json#frag", true},
		{"dotdot", "https://client.example.test/clients/../meta.json", true},
		{"encoded_dotdot", "https://client.example.test/clients/%2e%2e/meta.json", true},
		{"malformed", "://bad", true},
	}
	for _, tc := range urlCases {
		tc := tc
		t.Run("url_"+tc.name, func(t *testing.T) {
			violations := ValidateCIMDClientIDURL(tc.raw)
			if tc.wantErr && len(violations) == 0 {
				t.Fatalf("ValidateCIMDClientIDURL(%q) = empty, want violations", tc.raw)
			}
			if !tc.wantErr && len(violations) != 0 {
				t.Fatalf("ValidateCIMDClientIDURL(%q) = %v, want none", tc.raw, violations)
			}
		})
	}

	jsonHeaders := http.Header{"Content-Type": []string{"application/json; charset=utf-8"}}
	docCases := []struct {
		name      string
		status    int
		headers   http.Header
		body      string
		truncated bool
		wantErr   bool
	}{
		{"valid_private_key_jwt", 200, jsonHeaders, `{"client_id":"https://client.example.test/meta.json","token_endpoint_auth_method":"private_key_jwt"}`, false, false},
		{"valid_no_method", 200, jsonHeaders, `{"client_id":"https://client.example.test/meta.json"}`, false, false},
		{"valid_public", 200, jsonHeaders, `{"token_endpoint_auth_method":"none"}`, false, false},
		{"redirect", 302, jsonHeaders, `{}`, false, true},
		{"not_found", 404, jsonHeaders, `{}`, false, true},
		{"bad_content_type", 200, http.Header{"Content-Type": []string{"text/html"}}, `{}`, false, true},
		{"missing_content_type", 200, http.Header{}, `{}`, false, true},
		{"truncated", 200, jsonHeaders, `{}`, true, true},
		{"oversize", 200, jsonHeaders, `{"pad":"` + strings.Repeat("a", 5120) + `"}`, false, true},
		{"invalid_json", 200, jsonHeaders, `not-json`, false, true},
		{"json_array", 200, jsonHeaders, `[]`, false, true},
		{"client_secret_basic", 200, jsonHeaders, `{"token_endpoint_auth_method":"client_secret_basic"}`, false, true},
		{"client_secret_post", 200, jsonHeaders, `{"token_endpoint_auth_method":"client_secret_post"}`, false, true},
		{"client_secret_jwt", 200, jsonHeaders, `{"token_endpoint_auth_method":"client_secret_jwt"}`, false, true},
		{"non_string_method", 200, jsonHeaders, `{"token_endpoint_auth_method":123}`, false, true},
	}
	for _, tc := range docCases {
		tc := tc
		t.Run("doc_"+tc.name, func(t *testing.T) {
			violations := ValidateCIMDDocument(tc.status, tc.headers, []byte(tc.body), tc.truncated)
			if tc.wantErr && len(violations) == 0 {
				t.Fatalf("ValidateCIMDDocument(%s) = empty, want violations", tc.name)
			}
			if !tc.wantErr && len(violations) != 0 {
				t.Fatalf("ValidateCIMDDocument(%s) = %v, want none", tc.name, violations)
			}
		})
	}
}

type cimdProbeServer struct {
	server             *httptest.Server
	mu                 sync.Mutex
	authorizeClientIDs []string
}

func newCIMDProbeServer(t *testing.T, authorizeStatus int) *cimdProbeServer {
	t.Helper()
	cs := &cimdProbeServer{}
	cs.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/mcp":
			w.Header().Set("WWW-Authenticate", oauthBearerChallenge(cs.server.URL+"/.well-known/oauth-protected-resource"))
			w.WriteHeader(http.StatusUnauthorized)
		case "/.well-known/oauth-protected-resource":
			writeOAuthJSON(w, http.StatusOK, compliantOAuthPRM(cs.server.URL, "/mcp"))
		case "/.well-known/oauth-authorization-server":
			writeOAuthJSON(w, http.StatusOK, fmt.Sprintf(`{"issuer":%q,"authorization_endpoint":%q,"token_endpoint":%q,"jwks_uri":%q,"code_challenge_methods_supported":["S256"],"authorization_response_iss_parameter_supported":true,"client_id_metadata_document_supported":true}`,
				cs.server.URL, cs.server.URL+"/authorize", cs.server.URL+"/token", cs.server.URL+"/jwks"))
		case "/authorize":
			cs.mu.Lock()
			cs.authorizeClientIDs = append(cs.authorizeClientIDs, r.URL.Query().Get("client_id"))
			cs.mu.Unlock()
			w.WriteHeader(authorizeStatus)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(cs.server.Close)
	return cs
}

func TestOAuthCIMDActiveNegativeProbes(t *testing.T) {
	t.Run("compliant_active", func(t *testing.T) {
		cs := newCIMDProbeServer(t, http.StatusBadRequest)
		cc := newOAuthTestContext(t, cs.server.URL+"/mcp", model.Era20260728, "", true)
		cc.ActiveConformance = true
		result := CheckOAuthCIMD(cc)
		if result.Status != StatusCompleted || len(result.Findings) != 0 {
			t.Fatalf("compliant active CIMD result = %+v", result)
		}
		cs.mu.Lock()
		got := slices.Clone(cs.authorizeClientIDs)
		cs.mu.Unlock()
		want := make([]string, 0, len(cimdNegativeClientIDs))
		for _, probeCase := range cimdNegativeClientIDs {
			want = append(want, probeCase.clientID)
		}
		slices.Sort(got)
		slices.Sort(want)
		if !slices.Equal(got, want) {
			t.Fatalf("authorize client_ids = %v, want %v", got, want)
		}
	})

	t.Run("inactive_skips_probes", func(t *testing.T) {
		cs := newCIMDProbeServer(t, http.StatusOK)
		cc := newOAuthTestContext(t, cs.server.URL+"/mcp", model.Era20260728, "", true)
		result := CheckOAuthCIMD(cc)
		if result.Status != StatusCompleted || len(result.Findings) != 0 {
			t.Fatalf("inactive CIMD result = %+v", result)
		}
		if !strings.Contains(result.Detail, "skipped_opt_in") {
			t.Fatalf("inactive CIMD detail = %q, want skipped_opt_in", result.Detail)
		}
		cs.mu.Lock()
		got := len(cs.authorizeClientIDs)
		cs.mu.Unlock()
		if got != 0 {
			t.Fatalf("inactive CIMD sent %d authorize probes, want 0", got)
		}
	})

	t.Run("noncompliant_accepts_invalid_client_ids", func(t *testing.T) {
		cs := newCIMDProbeServer(t, http.StatusOK)
		cc := newOAuthTestContext(t, cs.server.URL+"/mcp", model.Era20260728, "", true)
		cc.ActiveConformance = true
		result := CheckOAuthCIMD(cc)
		if result.Status != StatusCompleted {
			t.Fatalf("status = %s detail=%q", result.Status, result.Detail)
		}
		findings := findingsByID(result.Findings, findingAuthCIMDNoncompliant)
		if len(findings) != len(cimdNegativeClientIDs) {
			t.Fatalf("AUTH-04 findings = %d, want %d: %+v", len(findings), len(cimdNegativeClientIDs), findings)
		}
		fingerprints := make(map[string]bool)
		for _, finding := range findings {
			if finding.Severity != model.High || finding.Family != model.FamilyAuthSecurity ||
				finding.Mappings.CheckID != "AUTH-04" ||
				!slices.Equal(finding.Mappings.CWE, []string{"CWE-918", "CWE-345"}) ||
				!slices.Equal(finding.Mappings.OWASP, []string{"MCP07"}) ||
				!slices.Equal(finding.Mappings.SpecRefs, []string{"SEP-991"}) ||
				finding.NormativeLevel != model.NormativeMUST {
				t.Fatalf("unexpected AUTH-04 metadata: %+v", finding)
			}
			fingerprints[finding.Fingerprint] = true
		}
		if len(fingerprints) != len(findings) {
			t.Fatalf("AUTH-04 findings shared fingerprints: %+v", findings)
		}
	})
}

func TestOAuthDCRDeprecated(t *testing.T) {
	newServer := func(t *testing.T, registrationEndpoint string, cimdSupported *bool) *httptest.Server {
		t.Helper()
		var srv *httptest.Server
		srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/mcp":
				w.Header().Set("WWW-Authenticate", oauthBearerChallenge(srv.URL+"/.well-known/oauth-protected-resource"))
				w.WriteHeader(http.StatusUnauthorized)
			case "/.well-known/oauth-protected-resource":
				writeOAuthJSON(w, http.StatusOK, compliantOAuthPRM(srv.URL, "/mcp"))
			case "/.well-known/oauth-authorization-server":
				metadata := map[string]any{
					"issuer":                           srv.URL,
					"authorization_endpoint":           srv.URL + "/authorize",
					"token_endpoint":                   srv.URL + "/token",
					"jwks_uri":                         srv.URL + "/jwks",
					"code_challenge_methods_supported": []string{"S256"},
					"authorization_response_iss_parameter_supported": true,
				}
				if registrationEndpoint != "" {
					metadata["registration_endpoint"] = registrationEndpoint
				}
				if cimdSupported != nil {
					metadata["client_id_metadata_document_supported"] = *cimdSupported
				}
				raw, _ := json.Marshal(metadata)
				writeOAuthJSON(w, http.StatusOK, string(raw))
			default:
				http.NotFound(w, r)
			}
		}))
		t.Cleanup(srv.Close)
		return srv
	}

	t.Run("deprecated_without_cimd", func(t *testing.T) {
		noCIMD := false
		srv := newServer(t, "https://as.example.test/register", &noCIMD)
		cc := newOAuthTestContext(t, srv.URL+"/mcp", model.Era20260728, "", true)
		result := CheckOAuthDCR(cc)
		if result.Status != StatusCompleted {
			t.Fatalf("status = %s detail=%q", result.Status, result.Detail)
		}
		findings := findingsByID(result.Findings, findingAuthDCRDeprecated)
		if len(findings) != 1 {
			t.Fatalf("AUTH-05 findings = %+v, want 1", findings)
		}
		finding := findings[0]
		if finding.Severity != model.Medium || finding.Family != model.FamilyAuthSecurity ||
			finding.Mappings.CheckID != "AUTH-05" ||
			!slices.Equal(finding.Mappings.CWE, []string{"CWE-287", "CWE-757"}) ||
			!slices.Equal(finding.Mappings.OWASP, []string{"MCP07"}) ||
			!slices.Equal(finding.Mappings.SpecRefs, []string{"SEP-991", "PR-2858"}) ||
			finding.NormativeLevel != model.NormativeDeprecated ||
			finding.DeprecationMilestone != "PR-2858/SEP-991" ||
			len(finding.Evidence) != 1 ||
			!strings.Contains(finding.Evidence[0].Detail, "registration_endpoint") ||
			!strings.Contains(finding.Evidence[0].Detail, "higher risk") {
			t.Fatalf("unexpected AUTH-05 finding: %+v", finding)
		}
	})

	t.Run("deprecated_with_cimd_supported", func(t *testing.T) {
		hasCIMD := true
		srv := newServer(t, "https://as.example.test/register", &hasCIMD)
		cc := newOAuthTestContext(t, srv.URL+"/mcp", model.Era20260728, "", true)
		result := CheckOAuthDCR(cc)
		findings := findingsByID(result.Findings, findingAuthDCRDeprecated)
		if len(findings) != 1 {
			t.Fatalf("AUTH-05 findings = %+v, want 1", findings)
		}
		if strings.Contains(findings[0].Evidence[0].Detail, "higher risk") {
			t.Fatalf("AUTH-05 detail unexpectedly warned higher risk: %q", findings[0].Evidence[0].Detail)
		}
	})

	t.Run("no_registration_endpoint", func(t *testing.T) {
		srv := newServer(t, "", nil)
		cc := newOAuthTestContext(t, srv.URL+"/mcp", model.Era20260728, "", true)
		result := CheckOAuthDCR(cc)
		if result.Status != StatusCompleted || len(result.Findings) != 0 {
			t.Fatalf("no DCR result = %+v", result)
		}
	})
}

func TestOAuthNotApplicableAndAdvertisedPRM(t *testing.T) {
	t.Run("200_without_prm_not_applicable", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/mcp" {
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2026-07-28"}}`)
				return
			}
			http.NotFound(w, r)
		}))
		t.Cleanup(srv.Close)
		cc := newOAuthTestContext(t, srv.URL+"/mcp", model.Era20260728, "", true)
		for _, tc := range []struct {
			name string
			run  func(*CheckContext) CheckResult
		}{
			{"AUTH-01", CheckOAuthPRM},
			{"AUTH-02", CheckOAuthASMetadata},
			{"AUTH-03", CheckOAuthTokenValidation},
			{"AUTH-04", CheckOAuthCIMD},
			{"AUTH-05", CheckOAuthDCR},
		} {
			result := tc.run(cc)
			if result.Status != StatusCompleted || len(result.Findings) != 0 ||
				!strings.Contains(result.Detail, "not_applicable") {
				t.Fatalf("%s result = %+v, want completed not_applicable", tc.name, result)
			}
		}
	})

	t.Run("200_with_advertised_prm_runs_token_checks", func(t *testing.T) {
		var mu sync.Mutex
		var tokenRequests int
		var srv *httptest.Server
		srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/mcp":
				if r.Header.Get("Authorization") != "" || r.URL.Query().Get("access_token") != "" {
					mu.Lock()
					tokenRequests++
					mu.Unlock()
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{}}`)
			case "/.well-known/oauth-protected-resource/mcp":
				writeOAuthJSON(w, http.StatusOK, compliantOAuthPRM(srv.URL, "/mcp"))
			default:
				http.NotFound(w, r)
			}
		}))
		t.Cleanup(srv.Close)
		cc := newOAuthTestContext(t, srv.URL+"/mcp", model.Era20260728, "", true)
		result := CheckOAuthTokenValidation(cc)
		if result.Status != StatusCompleted {
			t.Fatalf("status = %s detail=%q", result.Status, result.Detail)
		}
		if got := len(findingsByID(result.Findings, findingAuthTokenValidationBypass)); got != 5 {
			t.Fatalf("token bypass findings = %d, want 5", got)
		}
		mu.Lock()
		defer mu.Unlock()
		if tokenRequests != 5 {
			t.Fatalf("token requests = %d, want 5", tokenRequests)
		}
	})
}

func TestOAuthScheduledInDefaultChecks(t *testing.T) {
	want := map[string]bool{
		"AUTH-01": false,
		"AUTH-02": false,
		"AUTH-03": false,
		"AUTH-04": false,
		"AUTH-05": false,
	}
	for _, check := range DefaultChecks() {
		if _, ok := want[check.CheckID]; ok {
			if check.Run == nil || check.Name == "" || check.RequiresDiscovery || check.RequiresPrincipalB {
				t.Fatalf("AUTH check must be scheduled read-only without discovery/B gating: %+v", check)
			}
			want[check.CheckID] = true
		}
	}
	for id, found := range want {
		if !found {
			t.Fatalf("DefaultChecks missing %s", id)
		}
	}
}

func TestOAuthLegacyEraInitializeDiscovery(t *testing.T) {
	var mu sync.Mutex
	var methods []string
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/mcp":
			body, _ := io.ReadAll(r.Body)
			var envelope struct {
				Method string `json:"method"`
			}
			_ = json.Unmarshal(body, &envelope)
			mu.Lock()
			methods = append(methods, envelope.Method)
			mu.Unlock()
			if r.Header.Get("Authorization") != "" || r.URL.Query().Get("access_token") != "" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			w.Header().Set("WWW-Authenticate", oauthBearerChallenge(srv.URL+"/.well-known/oauth-protected-resource"))
			w.WriteHeader(http.StatusUnauthorized)
		case "/.well-known/oauth-protected-resource/mcp":
			writeOAuthJSON(w, http.StatusOK, compliantOAuthPRM(srv.URL, "/mcp"))
		case "/.well-known/oauth-protected-resource":
			writeOAuthJSON(w, http.StatusOK, compliantOAuthPRM(srv.URL, "/mcp"))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	cc := newOAuthTestContext(t, srv.URL+"/mcp", model.Era20251125, "", true)
	_ = CheckOAuthPRM(cc)
	_ = CheckOAuthTokenValidation(cc)
	mu.Lock()
	defer mu.Unlock()
	if !slices.Contains(methods, "initialize") || !slices.Contains(methods, "tools/list") {
		t.Fatalf("legacy methods = %v, want initialize discovery and tools/list token probes", methods)
	}
}

func TestOAuthBearerParserVariants(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name       string
		values     []string
		wantURL    string
		wantBearer bool
	}{
		{"simple", []string{`Bearer resource_metadata="https://as.example/prm"`}, "https://as.example/prm", true},
		{"multiple_challenges", []string{`Basic realm="x", Bearer resource_metadata="https://as.example/prm", error="invalid_token"`}, "https://as.example/prm", true},
		{"unquoted", []string{`bearer resource_metadata=https://as.example/prm`}, "https://as.example/prm", true},
		{"quoted_comma", []string{`Bearer resource_metadata="https://as.example/prm?a=1,b=2"`}, "https://as.example/prm?a=1,b=2", true},
		{"multiple_headers", []string{`Basic realm="x"`, `Bearer resource_metadata="https://as.example/prm"`}, "https://as.example/prm", true},
		{"no_bearer", []string{`Basic realm="x"`}, "", false},
		{"bearer_without_param", []string{`Bearer realm="x"`}, "", true},
	}
	for _, tc := range tests {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			headers := http.Header{"Www-Authenticate": tc.values}
			gotURL, gotBearer := parseBearerResourceMetadata(headers)
			if gotURL != tc.wantURL || gotBearer != tc.wantBearer {
				t.Fatalf("parseBearerResourceMetadata = (%q, %t), want (%q, %t)", gotURL, gotBearer, tc.wantURL, tc.wantBearer)
			}
		})
	}
}

func TestOAuthEndpointSchemeAndResourceCanonicalization(t *testing.T) {
	t.Parallel()
	if got := oauthEndpointSchemeViolation("https://as.example/token"); got != "" {
		t.Fatalf("https endpoint flagged: %q", got)
	}
	if got := oauthEndpointSchemeViolation("http://127.0.0.1:8080/token"); got != "" {
		t.Fatalf("loopback http endpoint flagged: %q", got)
	}
	if got := oauthEndpointSchemeViolation("http://[::1]:8080/token"); got != "" {
		t.Fatalf("loopback IPv6 http endpoint flagged: %q", got)
	}
	if got := oauthEndpointSchemeViolation("http://evil.example/token"); !strings.Contains(got, "non-loopback") {
		t.Fatalf("non-loopback http endpoint = %q", got)
	}
	for _, raw := range []string{"javascript:alert(1)", "file:///etc/passwd", "data:text/plain,x", "vbscript:msgbox"} {
		if got := oauthEndpointSchemeViolation(raw); !strings.Contains(got, "dangerous scheme") {
			t.Fatalf("dangerous endpoint %q = %q", raw, got)
		}
	}
	canonical, ok := canonicalOAuthResourceURL("HTTPS://MCP.Example.TEST:443/mcp")
	if !ok || canonical != "https://mcp.example.test/mcp" {
		t.Fatalf("canonical resource = (%q, %t)", canonical, ok)
	}
	canonical, ok = canonicalOAuthResourceURL("http://example.test:80/mcp")
	if !ok || canonical != "http://example.test/mcp" {
		t.Fatalf("canonical default http port = (%q, %t)", canonical, ok)
	}
	if _, ok := canonicalOAuthResourceURL("not-a-url"); ok {
		t.Fatal("malformed resource accepted")
	}
	// Ensure net/url values with escaped paths remain comparable without mutation.
	rawURL := &url.URL{Scheme: "https", Host: "x.example", Path: "/mcp"}
	if rawURL.String() != "https://x.example/mcp" {
		t.Fatalf("unexpected url fixture: %s", rawURL)
	}
}

func TestOAuthMemoizesDiscoveryAndASMetadata(t *testing.T) {
	var mu sync.Mutex
	counts := make(map[string]int)
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		counts[r.URL.Path]++
		mu.Unlock()
		switch r.URL.Path {
		case "/mcp":
			w.Header().Set("WWW-Authenticate", oauthBearerChallenge(srv.URL+"/.well-known/oauth-protected-resource"))
			w.WriteHeader(http.StatusUnauthorized)
		case "/.well-known/oauth-protected-resource":
			writeOAuthJSON(w, http.StatusOK, fmt.Sprintf(`{"resource":%q,"authorization_servers":[%q],"scopes_supported":["read"]}`, srv.URL+"/mcp", srv.URL))
		case "/.well-known/oauth-authorization-server":
			writeOAuthJSON(w, http.StatusOK, fmt.Sprintf(`{
				"issuer":%q,
				"authorization_endpoint":%q,
				"token_endpoint":%q,
				"code_challenge_methods_supported":["S256"],
				"authorization_response_iss_parameter_supported":true,
				"client_id_metadata_document_supported":true
			}`, srv.URL, srv.URL+"/authorize", srv.URL+"/token"))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)

	cc := newOAuthTestContext(t, srv.URL+"/mcp", model.Era20260728, "", true)
	for _, fn := range []func(*CheckContext) CheckResult{
		CheckOAuthPRM,
		CheckOAuthASMetadata,
		CheckOAuthTokenValidation,
		CheckOAuthCIMD,
		CheckOAuthDCR,
	} {
		res := fn(cc)
		if res.Status != StatusCompleted || len(res.Findings) != 0 {
			t.Fatalf("unexpected check result: %+v", res)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if counts["/.well-known/oauth-protected-resource"] != 1 {
		t.Fatalf("PRM fetches = %d, want 1", counts["/.well-known/oauth-protected-resource"])
	}
	if counts["/.well-known/oauth-authorization-server"] != 1 {
		t.Fatalf("AS metadata fetches = %d, want 1", counts["/.well-known/oauth-authorization-server"])
	}
}
