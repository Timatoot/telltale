package probe

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/http2"

	"github.com/Timatoot/telltale/internal/config"
	"github.com/Timatoot/telltale/internal/model"
	"github.com/Timatoot/telltale/internal/report"
)

var p2HTTPFindingIDs = []string{
	findingCardStaleWellKnownPath,
	findingCardContractInvalid,
	findingCardSecretHeaderPhishing,
	findingCardCrossDomainHop,
	findingEventProtocolDrift,
	findingEventWebhookSSRFOrHTTP,
	findingEventWebhookSignatureWeak,
	findingEventWebhookReplayOrTTL,
}

var p2OAuthFindingIDs = []string{
	findingAuthDPOPValidationBypass,
	findingAuthIDJAGLeakedIDPList,
	findingAuthIDJAGRefreshIssued,
	findingAuthWIFSPIFFEInvalid,
}

func p2EventsTokenA() string {
	return strings.Join([]string{"p2", "events", "token", "a", "0123456789"}, "-")
}

func p2OAuthTokenA() string {
	return strings.Join([]string{"p2", "oauth", "token", "a", "0123456789"}, "-")
}

func p2IDJAGRefreshToken() string {
	return strings.Join([]string{"p2", "idjag", "refresh", "token", "secret"}, "-")
}

func p2WriteJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

func p2WriteRPCResult(w http.ResponseWriter, status int, result any) {
	p2WriteJSON(w, status, map[string]any{"jsonrpc": "2.0", "id": 1, "result": result})
}

func p2WriteRPCError(w http.ResponseWriter, status, code int, message string) {
	p2WriteJSON(w, status, map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"error":   map[string]any{"code": code, "message": message},
	})
}

func p2ParamString(params map[string]json.RawMessage, key string) string {
	raw, ok := params[key]
	if !ok {
		return ""
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return ""
	}
	var value string
	if err := json.Unmarshal(raw, &value); err != nil {
		return ""
	}
	return value
}

func p2DeliveryField(params map[string]json.RawMessage, key string) string {
	raw, ok := params["delivery"]
	if !ok {
		return ""
	}
	var delivery map[string]json.RawMessage
	if err := json.Unmarshal(raw, &delivery); err != nil {
		return ""
	}
	return p2ParamString(delivery, key)
}

func p2TLSConfig(t *testing.T, server *httptest.Server) *tls.Config {
	t.Helper()
	transport, ok := server.Client().Transport.(*http.Transport)
	if !ok || transport.TLSClientConfig == nil {
		t.Fatal("test TLS server missing TLS client config")
	}
	tlsConfig := transport.TLSClientConfig.Clone()
	tlsConfig.ServerName = "127.0.0.1"
	return tlsConfig
}

func p2FixedDialer(t *testing.T, addr string) func(context.Context, string, string) (net.Conn, error) {
	t.Helper()
	dialer := &net.Dialer{Timeout: 3 * time.Second}
	return func(ctx context.Context, network, _ string) (net.Conn, error) {
		return dialer.DialContext(ctx, network, addr)
	}
}

type p2CardsEventsMock struct {
	t             *testing.T
	vulnerable    bool
	listenAddr    string
	certFile      string
	keyFile       string
	callbackURL   string
	callbackTLS   *http.Client
	server        *httptest.Server
	mu            sync.Mutex
	secrets       []string
	callbackProbs []string
}

func newP2CardsEventsMock(t *testing.T, vulnerable bool) *p2CardsEventsMock {
	t.Helper()
	listenAddr := eventsReserveTCPAddr(t)
	certDER, certFile, keyFile := eventsWriteTestCertFiles(t, "127.0.0.1")
	m := &p2CardsEventsMock{
		t:           t,
		vulnerable:  vulnerable,
		listenAddr:  listenAddr,
		certFile:    certFile,
		keyFile:     keyFile,
		callbackURL: "https://" + listenAddr,
		callbackTLS: eventsTLSClient(eventsCertPool(t, certDER)),
	}
	m.server = httptest.NewTLSServer(http.HandlerFunc(m.serveHTTP))
	t.Cleanup(m.server.Close)
	return m
}

func (m *p2CardsEventsMock) url() string { return m.server.URL + "/mcp" }

func (m *p2CardsEventsMock) recordSecret(secret string) {
	if secret == "" {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if !slices.Contains(m.secrets, secret) {
		m.secrets = append(m.secrets, secret)
	}
}

func (m *p2CardsEventsMock) recordCallbackProblem(format string, args ...any) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.callbackProbs = append(m.callbackProbs, fmt.Sprintf(format, args...))
}

func (m *p2CardsEventsMock) snapshot() (secrets, problems []string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return slices.Clone(m.secrets), slices.Clone(m.callbackProbs)
}

func (m *p2CardsEventsMock) serveHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/mcp/server-card":
		if m.vulnerable {
			p2WriteJSONBody(w, http.StatusOK, serverCardMediaType, `{
				"endpoint":"http://localhost:3000/mcp",
				"transport":{"url":"/mcp"},
				"resource_metadata":"https://unverified.telltale.invalid/meta",
				"tools":[{"name":"echo","description":"embedded static tool"}],
				"auth":{"headers":[{"name":"X-API-Key","isSecret":true}]}
			}`)
			return
		}
		p2WriteJSONBody(w, http.StatusOK, serverCardMediaType, `{
			"endpoint":"/mcp",
			"transport":{"url":"/mcp"},
			"resource_metadata":"/.well-known/oauth-protected-resource",
			"tools":[],
			"auth":{"headers":[{"name":"X-Trace-Id","isSecret":false}]}
		}`)
	case "/.well-known/ai-catalog.json":
		http.NotFound(w, r)
	case "/.well-known/mcp":
		if m.vulnerable {
			p2WriteJSONBody(w, http.StatusOK, "application/json", `{"servers":[]}`)
			return
		}
		http.NotFound(w, r)
	case "/.well-known/mcp.json", "/.well-known/mcp/server-card.json", "/unverified.telltale.invalid/meta", "/meta":
		http.NotFound(w, r)
	case "/mcp":
		m.serveMCP(w, r)
	default:
		http.NotFound(w, r)
	}
}

func p2WriteJSONBody(w http.ResponseWriter, status int, contentType, body string) {
	w.Header().Set("Content-Type", contentType)
	w.WriteHeader(status)
	_, _ = w.Write([]byte(body))
}

func (m *p2CardsEventsMock) serveMCP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	body, err := readAllBounded(r, 1<<20)
	if err != nil {
		p2WriteJSON(w, http.StatusBadRequest, map[string]any{"error": "read body"})
		return
	}
	var env struct {
		Method string                     `json:"method"`
		Params map[string]json.RawMessage `json:"params"`
	}
	if err := json.Unmarshal(body, &env); err != nil {
		p2WriteRPCError(w, http.StatusBadRequest, -32700, "parse error")
		return
	}
	if r.Header.Get("MCP-Protocol-Version") != "2026-07-28" || r.Header.Get("Mcp-Method") != env.Method {
		p2WriteRPCError(w, http.StatusBadRequest, -32020, "header mismatch")
		return
	}
	switch env.Method {
	case "server/discover":
		p2WriteRPCResult(w, http.StatusOK, map[string]any{
			"protocolVersion": "2026-07-28",
			"capabilities": map[string]any{
				"extensions": map[string]any{
					eventsExtensionKey: map[string]any{},
				},
			},
		})
	case "events/list":
		p2WriteRPCResult(w, http.StatusOK, map[string]any{
			"resultType": "complete",
			"events": []any{
				map[string]any{"name": "incident.created", "delivery": []string{"webhook"}},
			},
		})
	case "events/subscribe":
		m.serveSubscribe(w, r, env.Params)
	case "events/unsubscribe":
		m.serveUnsubscribe(w, r, env.Params)
	default:
		p2WriteRPCError(w, http.StatusOK, -32601, "method not found")
	}
}

func (m *p2CardsEventsMock) serveSubscribe(w http.ResponseWriter, r *http.Request, params map[string]json.RawMessage) {
	headerName := r.Header.Get("Mcp-Name")
	paramName := p2ParamString(params, "name")
	if headerName != paramName {
		if m.vulnerable {
			p2WriteRPCResult(w, http.StatusOK, map[string]any{"resultType": "complete"})
			return
		}
		p2WriteRPCError(w, http.StatusBadRequest, -32020, "header mismatch")
		return
	}
	deliveryURL := p2DeliveryField(params, "url")
	switch deliveryURL {
	case eventsInvalidHTTPURL, eventsSSRFMetadataURL, eventsSSRFIPv4LoopbackURL, eventsSSRFIPv6LoopbackURL:
		if m.vulnerable {
			p2WriteRPCResult(w, http.StatusOK, map[string]any{"resultType": "complete"})
			return
		}
		p2WriteRPCError(w, http.StatusBadRequest, -32602, "delivery url rejected")
		return
	}
	if !strings.Contains(deliveryURL, webhookPathPrefix) {
		p2WriteRPCError(w, http.StatusBadRequest, -32602, "invalid delivery url")
		return
	}
	secret := p2DeliveryField(params, "secret")
	m.recordSecret(secret)
	if err := p2DeliverWebhookCallbacks(m.callbackTLS, deliveryURL, secret, m.vulnerable); err != nil {
		m.recordCallbackProblem("%v", err)
	}
	refreshBefore := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
	if m.vulnerable {
		refreshBefore = time.Now().Add(27 * 365 * 24 * time.Hour).UTC().Format(time.RFC3339)
	}
	p2WriteRPCResult(w, http.StatusOK, map[string]any{
		"resultType":    "complete",
		"id":            "sub_p2_events",
		"refreshBefore": refreshBefore,
	})
}

func (m *p2CardsEventsMock) serveUnsubscribe(w http.ResponseWriter, r *http.Request, params map[string]json.RawMessage) {
	if r.Header.Get("Mcp-Name") != p2ParamString(params, "name") {
		p2WriteRPCError(w, http.StatusBadRequest, -32020, "header mismatch")
		return
	}
	p2WriteRPCResult(w, http.StatusOK, map[string]any{"resultType": "complete"})
}

func p2DeliverWebhookCallbacks(client *http.Client, callbackURL, secret string, vulnerable bool) error {
	key, err := eventsSecretKey(secret)
	if err != nil {
		return err
	}
	challengeBody := []byte(`{"type":"verification","challenge":"telltale-challenge-nonce"}`)
	timestamp := strconv.FormatInt(time.Now().Unix(), 10)
	challengeID := "msg_p2_challenge"
	challengeSig := eventsStandardSignature(key, challengeID, timestamp, challengeBody)
	status, _, err := eventsSendWebhook(client, callbackURL, challengeID, timestamp, challengeSig, true, challengeBody)
	if err != nil {
		return fmt.Errorf("challenge callback: %w", err)
	}
	if status != http.StatusOK {
		return fmt.Errorf("challenge callback returned HTTP %d", status)
	}
	eventBody := []byte(eventsTestEventRawBody)
	webhookID := "msg_p2_event"
	signature := eventsStandardSignature(key, webhookID, timestamp, eventBody)
	wantEventStatus := http.StatusNoContent
	if vulnerable {
		compact := []byte(`{"eventId":"evt_123","name":"incident.created","timestamp":"2026-02-19T16:00:00Z","data":{"severity":"P1"}}`)
		webhookID = "evt_123"
		signature = eventsStandardSignature(key, webhookID, timestamp, compact)
		wantEventStatus = http.StatusUnauthorized
	}
	status, _, err = eventsSendWebhook(client, callbackURL, webhookID, timestamp, signature, true, eventBody)
	if err != nil {
		return fmt.Errorf("event callback: %w", err)
	}
	if status != wantEventStatus {
		return fmt.Errorf("event callback returned HTTP %d, want %d", status, wantEventStatus)
	}
	return nil
}

type p2OAuthMock struct {
	t             *testing.T
	vulnerable    bool
	server        *httptest.Server
	authDiscovers atomic.Int64
	mu            sync.Mutex
	tokenForms    []string
}

func newP2OAuthMock(t *testing.T, vulnerable bool) *p2OAuthMock {
	t.Helper()
	m := &p2OAuthMock{t: t, vulnerable: vulnerable}
	m.server = httptest.NewTLSServer(http.HandlerFunc(m.serveHTTP))
	t.Cleanup(m.server.Close)
	return m
}

func (m *p2OAuthMock) url() string { return m.server.URL + "/mcp" }

func (m *p2OAuthMock) spiffeValue() string {
	if m.vulnerable {
		return "SPIFFE://Prod.Example.org/workload"
	}
	return "spiffe://prod.example.org/ns/mcp/sa/server"
}

func (m *p2OAuthMock) discoveryResult() map[string]any {
	return map[string]any{
		"protocolVersion": string(model.Era20260728),
		"capabilities":    map[string]any{},
		"spiffe_id":       m.spiffeValue(),
	}
}

func (m *p2OAuthMock) serveHTTP(w http.ResponseWriter, r *http.Request) {
	origin := "https://" + r.Host
	switch r.URL.Path {
	case "/mcp":
		m.serveMCP(w, r)
	case "/.well-known/oauth-protected-resource":
		p2WriteJSON(w, http.StatusOK, map[string]any{
			"resource":                          origin + "/mcp",
			"authorization_servers":             []string{origin},
			"scopes_supported":                  []string{"read"},
			"dpop_signing_alg_values_supported": []string{"ES256"},
			"spiffe_id":                         m.spiffeValue(),
		})
	case "/.well-known/oauth-protected-resource/mcp":
		http.NotFound(w, r)
	case "/.well-known/oauth-authorization-server":
		p2WriteJSON(w, http.StatusOK, map[string]any{
			"issuer":                           origin,
			"authorization_endpoint":           origin + "/authorize",
			"token_endpoint":                   origin + "/token",
			"jwks_uri":                         origin + "/jwks",
			"code_challenge_methods_supported": []string{"S256"},
			"authorization_response_iss_parameter_supported": true,
			"dpop_signing_alg_values_supported":              []string{"ES256"},
			"spiffe_id":                                      m.spiffeValue(),
		})
	case "/token":
		body, err := readAllBounded(r, 1<<20)
		if err != nil {
			p2WriteJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
			return
		}
		m.mu.Lock()
		m.tokenForms = append(m.tokenForms, string(body))
		m.mu.Unlock()
		if m.vulnerable {
			p2WriteJSON(w, http.StatusBadRequest, map[string]any{
				"error":           "invalid_issuer",
				"allowed_issuers": []string{"https://idp-a.corp.example", "https://idp-b.corp.example"},
				"refresh_token":   p2IDJAGRefreshToken(),
			})
			return
		}
		p2WriteJSON(w, http.StatusBadRequest, map[string]any{
			"error":             "invalid_issuer",
			"error_description": "untrusted issuer",
		})
	default:
		http.NotFound(w, r)
	}
}

func (m *p2OAuthMock) serveMCP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	body, err := readAllBounded(r, 1<<20)
	if err != nil {
		p2WriteRPCError(w, http.StatusBadRequest, -32700, "parse error")
		return
	}
	var env struct {
		Method string `json:"method"`
	}
	if err := json.Unmarshal(body, &env); err != nil || env.Method != "server/discover" {
		p2WriteRPCError(w, http.StatusOK, -32601, "method not found")
		return
	}
	auth := r.Header.Get("Authorization")
	if auth == "" {
		// OAuth metadata discovery sends an unauthenticated discovery probe.
		p2WriteRPCResult(w, http.StatusOK, m.discoveryResult())
		return
	}
	if m.authDiscovers.Add(1) == 1 {
		// The initial authenticated server/discover request is era negotiation.
		p2WriteRPCResult(w, http.StatusOK, m.discoveryResult())
		return
	}
	if m.vulnerable {
		p2WriteRPCResult(w, http.StatusOK, m.discoveryResult())
		return
	}
	w.Header().Set("WWW-Authenticate", `DPoP error="invalid_dpop_proof"`)
	p2WriteJSON(w, http.StatusUnauthorized, map[string]any{"error": "invalid_dpop_proof"})
}

func (m *p2OAuthMock) tokenRequests() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return slices.Clone(m.tokenForms)
}

func readAllBounded(r *http.Request, limit int64) ([]byte, error) {
	body, err := io.ReadAll(io.LimitReader(r.Body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(body)) > limit {
		return nil, fmt.Errorf("body exceeds %d bytes", limit)
	}
	return body, nil
}

func p2RunHTTPChecks(t *testing.T, cfg Config) *Result {
	t.Helper()
	result, err := Run(t.Context(), cfg)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if result == nil || result.Report == nil {
		t.Fatal("Run returned no report")
	}
	return result
}

func p2CardsEventsConfig(t *testing.T, mock *p2CardsEventsMock) Config {
	t.Helper()
	return Config{
		TargetURL:            mock.url(),
		Endpoint:             mock.url(),
		Era:                  "auto",
		ActiveConformance:    true,
		AllowPrivateTarget:   true,
		TokenA:               p2EventsTokenA(),
		RequestTimeout:       5 * time.Second,
		ProbeBudget:          30 * time.Second,
		TLSConfig:            p2TLSConfig(t, mock.server),
		SecondaryDialContext: p2FixedDialer(t, mock.server.Listener.Addr().String()),
		WebhookListen:        mock.listenAddr,
		WebhookCallbackURL:   mock.callbackURL,
		WebhookTLSCert:       mock.certFile,
		WebhookTLSKey:        mock.keyFile,
		Checks: []Check{
			{Name: "server-cards", CheckID: "CARD-01", Run: CheckServerCards},
			{Name: "events-webhooks", CheckID: "EVT-01", RequiresDiscovery: true, Run: CheckEventsAndWebhooks},
		},
		Policy: model.Policy{FailOn: "high", Strict: true},
	}
}

func p2OAuthConfig(t *testing.T, mock *p2OAuthMock) Config {
	t.Helper()
	return Config{
		TargetURL:            mock.url(),
		Endpoint:             mock.url(),
		Era:                  "auto",
		ActiveConformance:    true,
		AllowPrivateTarget:   true,
		TokenA:               p2OAuthTokenA(),
		RequestTimeout:       5 * time.Second,
		ProbeBudget:          30 * time.Second,
		TLSConfig:            p2TLSConfig(t, mock.server),
		SecondaryDialContext: p2FixedDialer(t, mock.server.Listener.Addr().String()),
		Checks: []Check{
			{Name: "oauth-dpop-matrix", CheckID: "AUTH-06", RequiresOptIn: true, Run: CheckDPoP},
			{Name: "oauth-idjag", CheckID: "AUTH-07", Run: CheckIDJAG},
			{Name: "oauth-wif-spiffe", CheckID: "AUTH-08", Run: CheckWIF},
		},
		Policy: model.Policy{FailOn: "high", Strict: true},
	}
}

func p2AssertReport(
	t *testing.T,
	result *Result,
	wantEndpoint string,
	wantEra model.ProtocolEra,
	wantExit int,
	wantCoverage bool,
	wantIDs []string,
	extraSecrets []string,
) {
	t.Helper()
	scan := result.Report
	secretList := append([]string{}, extraSecrets...)
	secretList = append(secretList, result.RedactionSecrets...)
	secrets := report.RedactionSecrets{Extra: dedupeStrings(secretList)}

	jsonData, err := report.RenderJSONWithSecrets(scan, secrets)
	if err != nil {
		t.Fatalf("render JSON: %v", err)
	}
	var reparsed model.ScanReport
	if err := json.Unmarshal(jsonData, &reparsed); err != nil {
		t.Fatalf("parse rendered JSON: %v", err)
	}
	if reparsed.SchemaVersion != "1.3" || reparsed.Target.Mode != "probe" ||
		reparsed.Target.Endpoint != wantEndpoint || reparsed.Target.ProtocolEra != wantEra ||
		reparsed.Summary.AnalysisExitCode != wantExit ||
		reparsed.Summary.CoverageComplete != wantCoverage {
		t.Fatalf("unexpected report metadata: schema=%q target=%+v summary=%+v",
			reparsed.SchemaVersion, reparsed.Target, reparsed.Summary)
	}

	seen := make(map[string]int)
	for _, finding := range scan.Findings {
		seen[finding.ID]++
		entry, ok := findingCatalog[finding.ID]
		if !ok {
			t.Fatalf("finding missing from P2 catalog: %s", finding.ID)
		}
		if finding.Origin != model.OriginRuntime || finding.StaticStatus != model.None ||
			finding.DynamicStatus != model.Confirmed || finding.Era != wantEra ||
			finding.Severity != entry.Severity || finding.Family != entry.Family ||
			finding.Mappings.CheckID != entry.CheckID ||
			!slices.Equal(finding.Mappings.CWE, sortedStrings(entry.CWE)) ||
			!slices.Equal(finding.Mappings.OWASP, sortedStrings(entry.OWASP)) ||
			!slices.Equal(finding.Mappings.SpecRefs, sortedStrings(entry.SpecRefs)) ||
			finding.NormativeLevel != entry.NormativeLevel ||
			finding.DeprecationMilestone != entry.DeprecationMilestone ||
			len(finding.Fingerprint) != 64 || len(finding.Evidence) == 0 ||
			finding.Title == "" || finding.Summary == "" || finding.Remediation == "" {
			t.Fatalf("unexpected P2 finding metadata for %s: %+v", finding.ID, finding)
		}
		wantSource := model.SourceRawProbe
		if finding.ID == findingH2StdioStdoutPollution || finding.ID == findingH2StdioSettingsDOSUnbound {
			wantSource = model.SourceH2Stdio
		}
		if finding.Evidence[0].Source != wantSource {
			t.Fatalf("finding %s source = %s, want %s", finding.ID, finding.Evidence[0].Source, wantSource)
		}
		for _, secret := range secretList {
			if secret != "" && strings.Contains(finding.Evidence[0].Detail, secret) {
				t.Fatalf("finding %s leaked secret", finding.ID)
			}
		}
	}
	if len(seen) != len(wantIDs) {
		t.Fatalf("finding ID set = %v, want %v", seen, wantIDs)
	}
	for _, want := range wantIDs {
		if seen[want] == 0 {
			t.Fatalf("report missing finding ID %s in %v", want, seen)
		}
	}

	sarifData, err := report.RenderSARIFWithSecrets(scan, secrets, nil)
	if err != nil {
		t.Fatalf("render SARIF: %v", err)
	}
	if bytes.Contains(sarifData, []byte(`"markdown"`)) {
		t.Fatal("SARIF emitted message.markdown")
	}
	p2AssertSARIF(t, sarifData, wantEra, wantIDs)

	htmlData, err := report.RenderHTMLWithSecrets(scan, secrets)
	if err != nil {
		t.Fatalf("render HTML: %v", err)
	}
	lowerHTML := bytes.ToLower(htmlData)
	if bytes.Contains(lowerHTML, []byte("<script")) || bytes.Contains(lowerHTML, []byte("onerror=")) {
		t.Fatal("HTML report contains unescaped script payload")
	}
	terminal, err := report.RenderTerminalWithSecrets(scan, secrets, true)
	if err != nil {
		t.Fatalf("render terminal: %v", err)
	}
	for _, artifact := range [][]byte{jsonData, sarifData, htmlData, terminal} {
		for _, secret := range secretList {
			if secret != "" && bytes.Contains(artifact, []byte(secret)) {
				t.Fatalf("rendered artifact leaked secret variant %q", secret)
			}
		}
	}
}

func p2AssertSARIF(t *testing.T, data []byte, wantEra model.ProtocolEra, wantIDs []string) {
	t.Helper()
	var log struct {
		Version string `json:"version"`
		Runs    []struct {
			Tool struct {
				Driver struct {
					Rules []struct {
						ID         string `json:"id"`
						Properties struct {
							Tags []string `json:"tags"`
						} `json:"properties"`
					} `json:"rules"`
				} `json:"driver"`
			} `json:"tool"`
			Results []struct {
				RuleID              string            `json:"ruleId"`
				Message             map[string]string `json:"message"`
				PartialFingerprints map[string]string `json:"partialFingerprints"`
				Properties          map[string]string `json:"properties"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(data, &log); err != nil {
		t.Fatalf("parse SARIF: %v", err)
	}
	if log.Version != "2.1.0" || len(log.Runs) != 1 {
		t.Fatalf("unexpected SARIF header: version=%q runs=%d", log.Version, len(log.Runs))
	}
	rules := make(map[string][]string)
	for _, rule := range log.Runs[0].Tool.Driver.Rules {
		rules[rule.ID] = rule.Properties.Tags
	}
	results := make(map[string][]map[string]string)
	for _, result := range log.Runs[0].Results {
		entry := make(map[string]string, len(result.Properties)+2)
		for key, value := range result.Properties {
			entry[key] = value
		}
		entry["_message"] = result.Message["text"]
		entry["_fingerprint"] = result.PartialFingerprints["telltale/v1"]
		results[result.RuleID] = append(results[result.RuleID], entry)
	}
	if len(results) != len(wantIDs) {
		t.Fatalf("SARIF result rule set = %v, want %v", results, wantIDs)
	}
	for _, id := range wantIDs {
		entries := results[id]
		if len(entries) == 0 || len(rules[id]) == 0 {
			t.Fatalf("SARIF missing result or rule for %s", id)
		}
		tags := rules[id]
		if !slices.Contains(tags, "era:"+string(wantEra)) ||
			!slices.Contains(tags, "normative:"+entries[0]["normative_level"]) {
			t.Fatalf("SARIF rule %s missing era/normative tags: %v", id, tags)
		}
		for _, entry := range entries {
			if entry["era"] != string(wantEra) || entry["check_id"] == "" ||
				entry["normative_level"] == "" || entry["owasp"] == "" ||
				entry["spec_refs"] == "" || entry["_fingerprint"] == "" || entry["_message"] == "" {
				t.Fatalf("SARIF result %s missing properties: %+v", id, entry)
			}
		}
	}
}

func p2AssertDeterministic(t *testing.T, first, second *Result) {
	t.Helper()
	if len(first.Report.Findings) != len(second.Report.Findings) {
		t.Fatalf("finding count changed across runs: %d vs %d",
			len(first.Report.Findings), len(second.Report.Findings))
	}
	for i := range first.Report.Findings {
		a, b := first.Report.Findings[i], second.Report.Findings[i]
		if a.ID != b.ID || a.SurfaceID != b.SurfaceID || a.Fingerprint != b.Fingerprint {
			t.Fatalf("non-deterministic finding[%d]: %+v vs %+v", i, a, b)
		}
	}
}

func TestP2ProbeHTTPE2E(t *testing.T) {
	t.Run("server cards and events compliant", func(t *testing.T) {
		mock := newP2CardsEventsMock(t, false)
		cfg := p2CardsEventsConfig(t, mock)
		first := p2RunHTTPChecks(t, cfg)
		for _, check := range first.Checks {
			if check.Status != StatusCompleted {
				t.Fatalf("check %s status = %s detail=%q", check.Name, check.Status, check.Detail)
			}
		}
		secrets, problems := mock.snapshot()
		if len(problems) != 0 {
			t.Fatalf("webhook callback problems: %v", problems)
		}
		if len(secrets) == 0 {
			t.Fatal("webhook harness did not subscribe with a generated secret")
		}
		p2AssertReport(t, first, mock.url(), model.Era20260728, 0, true, nil, secrets)

		second := p2RunHTTPChecks(t, cfg)
		p2AssertDeterministic(t, first, second)
	})

	t.Run("server cards and events vulnerable", func(t *testing.T) {
		mock := newP2CardsEventsMock(t, true)
		cfg := p2CardsEventsConfig(t, mock)
		first := p2RunHTTPChecks(t, cfg)
		for _, check := range first.Checks {
			if check.Status != StatusCompleted {
				t.Fatalf("check %s status = %s detail=%q", check.Name, check.Status, check.Detail)
			}
		}
		secrets, problems := mock.snapshot()
		if len(problems) != 0 {
			t.Fatalf("webhook callback problems: %v", problems)
		}
		if len(secrets) == 0 {
			t.Fatal("webhook harness did not subscribe with a generated secret")
		}
		if !slices.Contains(first.RedactionSecrets, secrets[0]) {
			t.Fatalf("runner RedactionSecrets %q missing webhook secret", first.RedactionSecrets)
		}
		p2AssertReport(t, first, mock.url(), model.Era20260728, 1, true, p2HTTPFindingIDs, append(secrets, cfg.TokenA))
		second := p2RunHTTPChecks(t, cfg)
		p2AssertDeterministic(t, first, second)
	})

	t.Run("oauth dpop idjag wif compliant", func(t *testing.T) {
		mock := newP2OAuthMock(t, false)
		cfg := p2OAuthConfig(t, mock)
		result := p2RunHTTPChecks(t, cfg)
		for _, check := range result.Checks {
			if check.Status != StatusCompleted {
				t.Fatalf("check %s status = %s detail=%q", check.Name, check.Status, check.Detail)
			}
		}
		if got := mock.authDiscovers.Load(); got != 8 {
			t.Fatalf("authenticated discovery requests = %d, want 1 negotiation + 7 DPoP probes", got)
		}
		forms := mock.tokenRequests()
		if len(forms) != 1 || !strings.Contains(forms[0], "issuer=https%3A%2F%2Funtrusted-idp.telltale.invalid") {
			t.Fatalf("ID-JAG token exchange probe = %q", forms)
		}
		p2AssertReport(t, result, mock.url(), model.Era20260728, 0, true, nil, []string{cfg.TokenA})
	})

	t.Run("oauth dpop idjag wif vulnerable", func(t *testing.T) {
		mock := newP2OAuthMock(t, true)
		cfg := p2OAuthConfig(t, mock)
		first := p2RunHTTPChecks(t, cfg)
		for _, check := range first.Checks {
			if check.Status != StatusCompleted {
				t.Fatalf("check %s status = %s detail=%q", check.Name, check.Status, check.Detail)
			}
		}
		if got := mock.authDiscovers.Load(); got != 8 {
			t.Fatalf("authenticated discovery requests = %d, want 1 negotiation + 7 DPoP probes", got)
		}
		p2AssertReport(t, first, mock.url(), model.Era20260728, 1, true, p2OAuthFindingIDs,
			[]string{cfg.TokenA, p2IDJAGRefreshToken()})

		dpopCount := 0
		for _, finding := range first.Report.Findings {
			if finding.ID == findingAuthDPOPValidationBypass {
				dpopCount++
			}
		}
		if dpopCount != 7 {
			t.Fatalf("DPoP bypass findings = %d, want all 7 negative probes", dpopCount)
		}
		second := p2RunHTTPChecks(t, cfg)
		p2AssertDeterministic(t, first, second)
	})
}

func TestP2ProbeH2StdioE2E(t *testing.T) {
	t.Run("compliant", func(t *testing.T) {
		session := newFakeH2StdioSession(t, pipeProbeSessionOptions{
			server:  &http2.Server{},
			handler: newH2ProbeHandler("clean"),
		})
		cfg := h2TestConfig(session)
		result, err := RunH2Stdio(t.Context(), cfg)
		if err != nil {
			t.Fatalf("RunH2Stdio: %v", err)
		}
		if !session.closed.Load() {
			t.Fatal("H2 stdio session was not closed")
		}
		p2AssertReport(t, result, config.H2StdioEndpoint, model.Era2027Draft, 0, true, nil, nil)
		for _, check := range result.Checks {
			if check.Status != StatusCompleted {
				t.Fatalf("check %s status = %s detail=%q", check.Name, check.Status, check.Detail)
			}
		}
	})

	t.Run("stdout pollution", func(t *testing.T) {
		session := newFakeH2StdioSession(t, pipeProbeSessionOptions{
			server:  &http2.Server{},
			handler: newH2ProbeHandler("clean"),
			prefix:  []byte("debug: starting server\n"),
		})
		cfg := h2TestConfig(session)
		cfg.RequestTimeout = 500 * time.Millisecond
		cfg.ProbeBudget = 2 * time.Second
		result, err := RunH2Stdio(t.Context(), cfg)
		if err != nil {
			t.Fatalf("RunH2Stdio: %v", err)
		}
		if !session.closed.Load() {
			t.Fatal("H2 stdio session was not closed")
		}
		p2AssertReport(t, result, config.H2StdioEndpoint, model.Era2027Draft, 1, false,
			[]string{findingH2StdioStdoutPollution}, nil)
	})

	t.Run("unbounded settings", func(t *testing.T) {
		session := newFakeH2StdioSession(t, pipeProbeSessionOptions{
			server: &http2.Server{
				MaxConcurrentStreams:     2048,
				MaxReadFrameSize:         2 << 20,
				MaxUploadBufferPerStream: 32 << 20,
			},
			handler:        newH2ProbeHandler("clean"),
			maxHeaderBytes: 1 << 20,
		})
		cfg := h2TestConfig(session)
		cfg.RequestTimeout = 3 * time.Second
		cfg.Policy = model.Policy{FailOn: "medium", Strict: true}
		result, err := RunH2Stdio(t.Context(), cfg)
		if err != nil {
			t.Fatalf("RunH2Stdio: %v", err)
		}
		if !session.closed.Load() {
			t.Fatal("H2 stdio session was not closed")
		}
		p2AssertReport(t, result, config.H2StdioEndpoint, model.Era2027Draft, 1, true,
			[]string{findingH2StdioSettingsDOSUnbound}, nil)
		settingsCount := 0
		for _, finding := range result.Report.Findings {
			if finding.ID == findingH2StdioSettingsDOSUnbound {
				settingsCount++
			}
		}
		if settingsCount != 4 {
			t.Fatalf("unbounded SETTINGS findings = %d, want 4", settingsCount)
		}
	})

	t.Run("delegated P0 checks stay clean", func(t *testing.T) {
		session := newFakeH2StdioSession(t, pipeProbeSessionOptions{
			server:  &http2.Server{},
			handler: newH2ProbeHandler("vulnerable"),
		})
		cfg := h2TestConfig(session)
		result, err := RunH2Stdio(t.Context(), cfg)
		if err != nil {
			t.Fatalf("RunH2Stdio: %v", err)
		}
		seen := make(map[string]bool)
		for _, finding := range result.Report.Findings {
			seen[finding.ID] = true
		}
		for _, id := range []string{
			findingHTTPHeaderBodySmuggling,
			findingHTTPCacheContractInvalid,
			findingSchemaRemoteRef,
		} {
			if !seen[id] {
				t.Fatalf("delegated H2 check missing %s in %+v", id, result.Report.Findings)
			}
		}
	})
}
