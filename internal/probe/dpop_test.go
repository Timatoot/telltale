package probe

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Timatoot/telltale/internal/model"
)

type capturedDPoPProbe struct {
	Authorization string
	DPoP          string
	Method        string
	Path          string
	Body          string
}

type dpopTestServer struct {
	server        *httptest.Server
	mu            sync.Mutex
	probes        []capturedDPoPProbe
	acceptedIndex int
	advertiseMode string
	acceptAsRPC   bool
}

func newDPoPTestServer(t *testing.T, advertiseMode string, acceptedIndex int) *dpopTestServer {
	t.Helper()
	d := &dpopTestServer{acceptedIndex: acceptedIndex, advertiseMode: advertiseMode, acceptAsRPC: true}
	var srv *httptest.Server
	srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/mcp":
			auth := r.Header.Get("Authorization")
			if auth == "" {
				w.Header().Set("WWW-Authenticate", fmt.Sprintf(`Bearer resource_metadata="%s/.well-known/oauth-protected-resource"`, srv.URL))
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
			d.mu.Lock()
			index := len(d.probes)
			d.probes = append(d.probes, capturedDPoPProbe{
				Authorization: auth,
				DPoP:          r.Header.Get("DPoP"),
				Method:        r.Method,
				Path:          r.URL.Path,
				Body:          string(body),
			})
			d.mu.Unlock()
			if index == d.acceptedIndex {
				if d.acceptAsRPC {
					writeRPCJSON(w, `{"jsonrpc":"2.0","id":1,"result":{"ok":true}}`)
				} else {
					writeRPCJSON(w, `{"ok":true}`)
				}
				return
			}
			w.Header().Set("WWW-Authenticate", `DPoP error="invalid_dpop_proof"`)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = io.WriteString(w, `{"error":"invalid_dpop_proof"}`)
		case "/.well-known/oauth-protected-resource":
			dpop := ""
			if d.advertiseMode == "prm" {
				dpop = `,"dpop_signing_alg_values_supported":["ES256"]`
			}
			writeOAuthJSON(w, http.StatusOK, fmt.Sprintf(
				`{"resource":%q,"authorization_servers":[%q],"scopes_supported":["read"]%s}`,
				srv.URL+"/mcp", srv.URL, dpop))
		case "/.well-known/oauth-authorization-server":
			dpop := ""
			if d.advertiseMode == "as" {
				dpop = `,"dpop_signing_alg_values_supported":["ES256"]`
			}
			writeOAuthJSON(w, http.StatusOK, fmt.Sprintf(
				`{"issuer":%q,"token_endpoint":%q,"code_challenge_methods_supported":["S256"],"authorization_response_iss_parameter_supported":true%s}`,
				srv.URL, srv.URL+"/token", dpop))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	d.server = srv
	return d
}

func (d *dpopTestServer) captured() []capturedDPoPProbe {
	d.mu.Lock()
	defer d.mu.Unlock()
	return slices.Clone(d.probes)
}

func decodeJWTSegment(t *testing.T, segment string) map[string]any {
	t.Helper()
	raw, err := base64.RawURLEncoding.DecodeString(segment)
	if err != nil {
		t.Fatalf("decode JWT segment %q: %v", segment, err)
	}
	var object map[string]any
	if err := json.Unmarshal(raw, &object); err != nil {
		t.Fatalf("unmarshal JWT segment: %v", err)
	}
	return object
}

func decodeTestDPoPProof(t *testing.T, proof string) (map[string]any, map[string]any, string, []byte) {
	t.Helper()
	segments := strings.Split(proof, ".")
	if len(segments) != 3 {
		t.Fatalf("DPoP proof segments = %d, want 3: %q", len(segments), proof)
	}
	header := decodeJWTSegment(t, segments[0])
	payload := decodeJWTSegment(t, segments[1])
	signingInput := segments[0] + "." + segments[1]
	signature, err := base64.RawURLEncoding.DecodeString(segments[2])
	if err != nil {
		t.Fatalf("decode DPoP signature: %v", err)
	}
	return header, payload, signingInput, signature
}

func verifyTestDPoPSignature(t *testing.T, header map[string]any, signingInput string, signature []byte) *ecdsa.PublicKey {
	t.Helper()
	if len(signature) != 64 {
		t.Fatalf("ES256 signature length = %d, want 64", len(signature))
	}
	jwk, ok := header["jwk"].(map[string]any)
	if !ok {
		t.Fatalf("DPoP header missing jwk: %+v", header)
	}
	for _, privateField := range []string{"d", "p", "q", "dp", "dq", "qi", "k"} {
		if _, exists := jwk[privateField]; exists {
			t.Fatalf("DPoP public JWK leaked private field %q: %+v", privateField, jwk)
		}
	}
	if jwk["kty"] != "EC" || jwk["crv"] != "P-256" {
		t.Fatalf("unexpected JWK: %+v", jwk)
	}
	xBytes, err := base64.RawURLEncoding.DecodeString(jwk["x"].(string))
	if err != nil || len(xBytes) != 32 {
		t.Fatalf("invalid JWK x coordinate: %v", err)
	}
	yBytes, err := base64.RawURLEncoding.DecodeString(jwk["y"].(string))
	if err != nil || len(yBytes) != 32 {
		t.Fatalf("invalid JWK y coordinate: %v", err)
	}
	point := make([]byte, 0, 65)
	point = append(point, 0x04)
	point = append(point, xBytes...)
	point = append(point, yBytes...)
	pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), point)
	if err != nil {
		t.Fatalf("parse DPoP public key: %v", err)
	}
	digest := sha256.Sum256([]byte(signingInput))
	r := new(big.Int).SetBytes(signature[:32])
	s := new(big.Int).SetBytes(signature[32:])
	if !ecdsa.Verify(pub, digest[:], r, s) {
		t.Fatalf("DPoP ES256 signature did not verify")
	}
	return pub
}

func TestDPoPProofGeneratorAndThumbprint(t *testing.T) {
	key, err := GenerateDPoPKey()
	if err != nil {
		t.Fatalf("GenerateDPoPKey: %v", err)
	}
	if key.Curve != elliptic.P256() {
		t.Fatalf("curve = %v, want P-256", key.Curve)
	}
	now := time.Unix(1700000000, 0)
	proof, err := GenerateDPoPProof(key, DPoPProofOptions{
		Method:      http.MethodPost,
		URI:         "https://mcp.example.test/mcp",
		AccessToken: "token-material-123",
		IssuedAt:    now,
	})
	if err != nil {
		t.Fatalf("GenerateDPoPProof: %v", err)
	}
	header, payload, signingInput, signature := decodeTestDPoPProof(t, proof)
	if header["typ"] != "dpop+jwt" || header["alg"] != "ES256" {
		t.Fatalf("unexpected header: %+v", header)
	}
	pub := verifyTestDPoPSignature(t, header, signingInput, signature)
	thumbprint, err := JWKThumbprint(pub)
	if err != nil {
		t.Fatalf("JWKThumbprint: %v", err)
	}
	jwk := header["jwk"].(map[string]any)
	canonical := fmt.Sprintf(`{"crv":"P-256","kty":"EC","x":%q,"y":%q}`, jwk["x"].(string), jwk["y"].(string))
	digest := sha256.Sum256([]byte(canonical))
	if want := base64.RawURLEncoding.EncodeToString(digest[:]); thumbprint != want {
		t.Fatalf("thumbprint = %q, want RFC 7638 %q", thumbprint, want)
	}
	if len(thumbprint) != 43 {
		t.Fatalf("thumbprint length = %d, want 43", len(thumbprint))
	}
	if payload["htm"] != "POST" || payload["htu"] != "https://mcp.example.test/mcp" ||
		payload["iat"] != float64(1700000000) {
		t.Fatalf("unexpected payload: %+v", payload)
	}
	if payload["jti"] == "" {
		t.Fatal("DPoP payload missing jti")
	}
	accessDigest := sha256.Sum256([]byte("token-material-123"))
	if payload["ath"] != base64.RawURLEncoding.EncodeToString(accessDigest[:]) {
		t.Fatalf("unexpected ath: %v", payload["ath"])
	}
	if strings.Contains(proof, "token-material-123") {
		t.Fatalf("DPoP proof leaked raw access token")
	}

	secondProof, err := GenerateDPoPProof(key, DPoPProofOptions{
		Method: http.MethodPost, URI: "https://mcp.example.test/mcp", AccessToken: "token-material-123", IssuedAt: now,
	})
	if err != nil {
		t.Fatalf("second GenerateDPoPProof: %v", err)
	}
	_, secondPayload, _, _ := decodeTestDPoPProof(t, secondProof)
	if secondPayload["jti"] == payload["jti"] {
		t.Fatal("DPoP proofs reused jti across runs")
	}

	otherKey, err := GenerateDPoPKey()
	if err != nil {
		t.Fatalf("GenerateDPoPKey second: %v", err)
	}
	otherThumbprint, err := JWKThumbprint(&otherKey.PublicKey)
	if err != nil || otherThumbprint == thumbprint {
		t.Fatalf("ephemeral keys produced colliding thumbprint %q err=%v", otherThumbprint, err)
	}

	algNone, err := generateDPoPAlgNoneProof(key, DPoPProofOptions{
		Method: http.MethodPost, URI: "https://mcp.example.test/mcp", AccessToken: "token-material-123", IssuedAt: now,
	})
	if err != nil {
		t.Fatalf("generate alg=none proof: %v", err)
	}
	algHeader, _, _, algSig := decodeTestDPoPProof(t, algNone)
	if algHeader["alg"] != "none" || len(algSig) != 0 {
		t.Fatalf("unexpected alg=none proof: header=%+v sig=%v", algHeader, algSig)
	}
	if _, hasJWK := algHeader["jwk"]; !hasJWK {
		t.Fatalf("alg=none proof missing jwk: %+v", algHeader)
	}

	if _, err := GenerateDPoPProof(nil, DPoPProofOptions{Method: "POST", URI: "https://x"}); err == nil {
		t.Fatal("GenerateDPoPProof accepted nil key")
	}
	if _, err := JWKThumbprint(nil); err == nil {
		t.Fatal("JWKThumbprint accepted nil key")
	}

	// Deterministic padding when r or s is shorter than 32 bytes.
	shortSig, err := encodeECDSASignature(big.NewInt(1), big.NewInt(2))
	if err != nil {
		t.Fatalf("encodeECDSASignature short values: %v", err)
	}
	if len(shortSig) != 64 || shortSig[31] != 1 || shortSig[63] != 2 {
		t.Fatalf("unexpected short ECDSA signature padding: len=%d bytes=%x", len(shortSig), shortSig)
	}
	for i := 0; i < 31; i++ {
		if shortSig[i] != 0 || shortSig[32+i] != 0 {
			t.Fatalf("non-zero padding byte at %d: %x", i, shortSig)
		}
	}
}

func TestDPoPNegativeMatrixCompliantServerRejectsAllSevenProbes(t *testing.T) {
	tokenA := strings.Join([]string{"dpop", "principal", "a", "0123456789"}, "-")
	for _, mode := range []string{"prm", "as"} {
		t.Run("advertised_"+mode, func(t *testing.T) {
			mock := newDPoPTestServer(t, mode, -1)
			cc := newOAuthTestContext(t, mock.server.URL+"/mcp", model.Era20260728, tokenA, true)
			cc.ActiveConformance = true
			result := CheckDPoP(cc)
			if result.Status != StatusCompleted || len(result.Findings) != 0 {
				t.Fatalf("result = %+v, want completed with no findings", result)
			}
			captured := mock.captured()
			if len(captured) != 7 {
				t.Fatalf("captured probes = %d, want 7", len(captured))
			}
			now := time.Now().Unix()
			var primaryThumbprint string
			for index, probe := range captured {
				if probe.Method != http.MethodPost || probe.Path != "/mcp" || !strings.Contains(probe.Body, `"server/discover"`) {
					t.Fatalf("probe %d malformed request: %+v", index, probe)
				}
				if strings.Contains(probe.Authorization, tokenA) == false {
					t.Fatalf("probe %d missing tokenA authorization: %+v", index, probe)
				}
				switch index {
				case 0:
					if probe.Authorization != "Bearer "+tokenA || probe.DPoP != "" {
						t.Fatalf("bearer_downgrade = %+v", probe)
					}
				case 1:
					if probe.Authorization != "DPoP "+tokenA {
						t.Fatalf("wrong_htm auth = %q", probe.Authorization)
					}
					header, payload, signing, sig := decodeTestDPoPProof(t, probe.DPoP)
					if header["alg"] != "ES256" {
						t.Fatalf("wrong_htm header = %+v", header)
					}
					pub := verifyTestDPoPSignature(t, header, signing, sig)
					primaryThumbprint, _ = JWKThumbprint(pub)
					if payload["htm"] != "GET" {
						t.Fatalf("wrong_htm payload = %+v", payload)
					}
				case 2:
					header, payload, signing, sig := decodeTestDPoPProof(t, probe.DPoP)
					pub := verifyTestDPoPSignature(t, header, signing, sig)
					if thumbprint, _ := JWKThumbprint(pub); thumbprint != primaryThumbprint {
						t.Fatal("wrong_htu probe did not use primary associated key")
					}
					if payload["htm"] != "POST" || payload["htu"] != "https://wrong-host.telltale.invalid/other" {
						t.Fatalf("wrong_htu payload = %+v", payload)
					}
				case 3:
					header, payload, signing, sig := decodeTestDPoPProof(t, probe.DPoP)
					pub := verifyTestDPoPSignature(t, header, signing, sig)
					if thumbprint, _ := JWKThumbprint(pub); thumbprint != primaryThumbprint {
						t.Fatal("wrong_ath probe did not use primary associated key")
					}
					wrongDigest := sha256.Sum256([]byte("wrong-token-material"))
					want := base64.RawURLEncoding.EncodeToString(wrongDigest[:])
					if payload["ath"] != want {
						t.Fatalf("wrong_ath ath = %v, want %q", payload["ath"], want)
					}
				case 4:
					header, payload, signing, sig := decodeTestDPoPProof(t, probe.DPoP)
					pub := verifyTestDPoPSignature(t, header, signing, sig)
					if thumbprint, _ := JWKThumbprint(pub); thumbprint == primaryThumbprint {
						t.Fatal("bad_cnf_jkt probe reused associated key instead of fresh unassociated key")
					}
					if payload["htm"] != "POST" || payload["htu"] != mock.server.URL+"/mcp" {
						t.Fatalf("bad_cnf_jkt payload = %+v", payload)
					}
					accessDigest := sha256.Sum256([]byte(tokenA))
					if payload["ath"] != base64.RawURLEncoding.EncodeToString(accessDigest[:]) {
						t.Fatal("bad_cnf_jkt ath did not hash token-a")
					}
				case 5:
					header, payload, signing, sig := decodeTestDPoPProof(t, probe.DPoP)
					verifyTestDPoPSignature(t, header, signing, sig)
					iat, _ := payload["iat"].(float64)
					if int64(iat) > now-3000 || int64(iat) < now-3700 {
						t.Fatalf("expired_iat = %d, want about one hour ago", int64(iat))
					}
				case 6:
					header, payload, _, sig := decodeTestDPoPProof(t, probe.DPoP)
					if header["alg"] != "none" || len(sig) != 0 {
						t.Fatalf("alg_none header/sig = %+v/%d", header, len(sig))
					}
					if header["jwk"] == nil || payload["htm"] != "POST" {
						t.Fatalf("alg_none proof malformed: header=%+v payload=%+v", header, payload)
					}
				}
			}
		})
	}
}

func TestDPoPNegativeMatrixBypassFindings(t *testing.T) {
	tokenA := strings.Join([]string{"dpop", "principal", "b", "9876543210"}, "-")
	probeNames := []string{
		"bearer_downgrade", "wrong_htm", "wrong_htu", "wrong_ath",
		"bad_cnf_jkt", "expired_iat", "alg_none",
	}
	for index, name := range probeNames {
		t.Run(name, func(t *testing.T) {
			mock := newDPoPTestServer(t, "prm", index)
			cc := newOAuthTestContext(t, mock.server.URL+"/mcp", model.Era20260728, tokenA, true)
			cc.ActiveConformance = true
			result := CheckDPoP(cc)
			if result.Status != StatusCompleted || len(result.Findings) != 1 {
				t.Fatalf("result status=%s findings=%+v, want one finding", result.Status, result.Findings)
			}
			finding := result.Findings[0]
			entry := findingCatalog[findingAuthDPOPValidationBypass]
			if finding.ID != findingAuthDPOPValidationBypass || finding.Severity != model.Critical ||
				finding.Family != model.FamilyAuthSecurity || finding.Mappings.CheckID != "AUTH-06" ||
				!slices.Equal(finding.Mappings.CWE, []string{"CWE-287", "CWE-347"}) ||
				!slices.Equal(finding.Mappings.OWASP, []string{"MCP07"}) ||
				!slices.Equal(finding.Mappings.SpecRefs, []string{"SEP-1932", "RFC-9449"}) ||
				finding.NormativeLevel != model.NormativeMUST ||
				finding.SurfaceID != "server/discover" || len(finding.Evidence) != 1 {
				t.Fatalf("unexpected finding metadata: %+v", finding)
			}
			detail := finding.Evidence[0].Detail
			if !strings.Contains(detail, name) || !strings.Contains(detail, "HTTP 200") ||
				!strings.Contains(detail, "401") {
				t.Fatalf("detail %q does not identify bypassed probe %q", detail, name)
			}
			if strings.Contains(detail, tokenA) {
				t.Fatalf("finding detail leaked token: %q", detail)
			}
			wantFingerprint := model.ProbeFingerprint(findingAuthDPOPValidationBypass, cc.Endpoint, "server/discover", "dpop:"+name)
			if finding.Fingerprint != wantFingerprint {
				t.Fatalf("fingerprint = %q, want %q", finding.Fingerprint, wantFingerprint)
			}
			if len(mock.captured()) != 7 {
				t.Fatalf("captured probes = %d, want 7", len(mock.captured()))
			}
			_ = entry
		})
	}

	t.Run("jsonrpc result on non-2xx also counts as bypass", func(t *testing.T) {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/mcp":
				if r.Header.Get("Authorization") == "" {
					w.Header().Set("WWW-Authenticate", fmt.Sprintf(`Bearer resource_metadata="%s/.well-known/oauth-protected-resource"`, "https://"+r.Host))
					w.WriteHeader(http.StatusUnauthorized)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusBadRequest)
				_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"accepted":true}}`)
			case "/.well-known/oauth-protected-resource":
				writeOAuthJSON(w, http.StatusOK, fmt.Sprintf(
					`{"resource":%q,"authorization_servers":[%q],"dpop_signing_alg_values_supported":["ES256"]}`,
					"https://"+r.Host+"/mcp", "https://"+r.Host))
			case "/.well-known/oauth-authorization-server":
				writeOAuthJSON(w, http.StatusOK, fmt.Sprintf(
					`{"issuer":%q,"token_endpoint":%q}`,
					"https://"+r.Host, "https://"+r.Host+"/token"))
			default:
				http.NotFound(w, r)
			}
		}))
		t.Cleanup(srv.Close)
		cc := newOAuthTestContext(t, srv.URL+"/mcp", model.Era20260728, tokenA, true)
		cc.ActiveConformance = true
		result := CheckDPoP(cc)
		if result.Status != StatusCompleted || len(result.Findings) != 7 {
			t.Fatalf("result status=%s findings=%d, want 7 bypass findings", result.Status, len(result.Findings))
		}
	})
}

func TestDPoPNegativeMatrixGatingAndNotAdvertised(t *testing.T) {
	tokenA := strings.Join([]string{"dpop", "principal", "c", "1122334455"}, "-")
	mock := newDPoPTestServer(t, "as", -1)

	t.Run("inactive skips opt-in", func(t *testing.T) {
		cc := newOAuthTestContext(t, mock.server.URL+"/mcp", model.Era20260728, tokenA, true)
		result := CheckDPoP(cc)
		if result.Status != StatusSkippedOptIn || !strings.Contains(result.Detail, "--active-conformance") || len(result.Findings) != 0 {
			t.Fatalf("inactive result = %+v", result)
		}
		if len(mock.captured()) != 0 {
			t.Fatalf("inactive check made %d probes", len(mock.captured()))
		}
	})

	t.Run("missing token A skips", func(t *testing.T) {
		cc := newOAuthTestContext(t, mock.server.URL+"/mcp", model.Era20260728, "", true)
		cc.ActiveConformance = true
		result := CheckDPoP(cc)
		if result.Status != StatusSkippedOptIn || !strings.Contains(result.Detail, "--token-a") || len(result.Findings) != 0 {
			t.Fatalf("no-token result = %+v", result)
		}
	})

	t.Run("not advertised returns not applicable", func(t *testing.T) {
		plain := newDPoPTestServer(t, "none", -1)
		cc := newOAuthTestContext(t, plain.server.URL+"/mcp", model.Era20260728, tokenA, true)
		cc.ActiveConformance = true
		result := CheckDPoP(cc)
		if result.Status != StatusCompleted || len(result.Findings) != 0 ||
			!strings.Contains(result.Detail, "not_applicable") {
			t.Fatalf("not-advertised result = %+v", result)
		}
		if len(plain.captured()) != 0 {
			t.Fatalf("not-advertised check sent %d probes", len(plain.captured()))
		}
	})

	t.Run("missing context is inconclusive", func(t *testing.T) {
		if result := CheckDPoP(nil); result.Status != StatusInconclusive {
			t.Fatalf("nil context result = %+v", result)
		}
	})

	t.Run("dpop_bound_access_tokens_required in PRM triggers matrix", func(t *testing.T) {
		var srv *httptest.Server
		var probeCount atomic.Int32
		srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/mcp":
				if r.Header.Get("Authorization") == "" {
					w.Header().Set("WWW-Authenticate", fmt.Sprintf(`Bearer resource_metadata="%s/.well-known/oauth-protected-resource"`, srv.URL))
					w.WriteHeader(http.StatusUnauthorized)
					return
				}
				probeCount.Add(1)
				w.Header().Set("WWW-Authenticate", `DPoP error="invalid_dpop_proof"`)
				w.WriteHeader(http.StatusUnauthorized)
			case "/.well-known/oauth-protected-resource":
				writeOAuthJSON(w, http.StatusOK, fmt.Sprintf(
					`{"resource":%q,"authorization_servers":[%q],"dpop_bound_access_tokens_required":true}`,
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
		cc := newOAuthTestContext(t, srv.URL+"/mcp", model.Era20260728, tokenA, true)
		cc.ActiveConformance = true
		result := CheckDPoP(cc)
		if result.Status != StatusCompleted || len(result.Findings) != 0 || probeCount.Load() != 7 {
			t.Fatalf("dpop_bound_access_tokens_required result = %+v probes=%d", result, probeCount.Load())
		}
		if len(result.RedactionSecrets) < 10 {
			t.Fatalf("DPoP CheckResult.RedactionSecrets len = %d, want >= 10 encoded private key variants for both keys", len(result.RedactionSecrets))
		}
	})
}

func TestDPoPCatalogAndSchedule(t *testing.T) {
	entry, ok := findingCatalog[findingAuthDPOPValidationBypass]
	if !ok || entry.CheckID != "AUTH-06" || entry.Severity != model.Critical ||
		entry.Family != model.FamilyAuthSecurity ||
		!slices.Equal(entry.CWE, []string{"CWE-287", "CWE-347"}) ||
		!slices.Equal(entry.OWASP, []string{"MCP07"}) ||
		!slices.Equal(entry.SpecRefs, []string{"SEP-1932", "RFC-9449"}) ||
		entry.NormativeLevel != model.NormativeMUST ||
		entry.Title == "" || entry.Summary == "" || entry.Remediation == "" {
		t.Fatalf("AUTH-DPOP-VALIDATION-BYPASS catalog = %+v", entry)
	}
	var found bool
	for _, check := range DefaultChecks() {
		if check.CheckID == "AUTH-06" {
			found = true
			if check.Name != "oauth-dpop-matrix" || !check.RequiresOptIn || check.Run == nil || check.RequiresDiscovery || check.RequiresPrincipalB {
				t.Fatalf("unexpected AUTH-06 schedule: %+v", check)
			}
		}
	}
	if !found {
		t.Fatal("DefaultChecks missing AUTH-06")
	}
}
