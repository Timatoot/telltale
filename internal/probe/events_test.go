package probe

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Timatoot/telltale/internal/model"
	"github.com/Timatoot/telltale/internal/rawprobe"
)

type eventsTestRequest struct {
	Method  string
	Params  map[string]json.RawMessage
	Header  http.Header
	RawBody []byte
}

type eventsTestServer struct {
	server *httptest.Server
	mu     sync.Mutex
	calls  []eventsTestRequest
}

func newEventsTestServer(t *testing.T, handler func(http.ResponseWriter, eventsTestRequest)) *eventsTestServer {
	t.Helper()
	ts := &eventsTestServer{}
	ts.server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(io.LimitReader(r.Body, 2<<20))
		if err != nil {
			http.Error(w, "read body", http.StatusBadRequest)
			return
		}
		var envelope struct {
			Method string          `json:"method"`
			Params json.RawMessage `json:"params"`
		}
		if err := json.Unmarshal(body, &envelope); err != nil {
			http.Error(w, "bad json", http.StatusBadRequest)
			return
		}
		var params map[string]json.RawMessage
		if trimmed := bytes.TrimSpace(envelope.Params); len(trimmed) > 0 && !bytes.Equal(trimmed, []byte("null")) {
			_ = json.Unmarshal(trimmed, &params)
		}
		req := eventsTestRequest{
			Method:  envelope.Method,
			Params:  params,
			Header:  r.Header.Clone(),
			RawBody: slices.Clone(body),
		}
		ts.mu.Lock()
		ts.calls = append(ts.calls, req)
		ts.mu.Unlock()
		handler(w, req)
	}))
	t.Cleanup(ts.server.Close)
	return ts
}

func (s *eventsTestServer) snapshot() []eventsTestRequest {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.calls)
}

func (s *eventsTestServer) callsByMethod(method string) []eventsTestRequest {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []eventsTestRequest
	for _, call := range s.calls {
		if call.Method == method {
			out = append(out, call)
		}
	}
	return out
}

func eventsWriteJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

func eventsWriteRPCResult(w http.ResponseWriter, status int, result any) {
	eventsWriteJSON(w, status, map[string]any{"jsonrpc": "2.0", "id": 1, "result": result})
}

func eventsWriteRPCError(w http.ResponseWriter, status, code int, message string) {
	eventsWriteJSON(w, status, map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"error":   map[string]any{"code": code, "message": message},
	})
}

func eventsParamString(req eventsTestRequest, key string) string {
	raw, ok := req.Params[key]
	if !ok || len(bytes.TrimSpace(raw)) == 0 || bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return ""
	}
	var value string
	if err := json.Unmarshal(raw, &value); err != nil {
		return ""
	}
	return value
}

func eventsParamDelivery(req eventsTestRequest, key string) string {
	raw, ok := req.Params["delivery"]
	if !ok {
		return ""
	}
	var delivery map[string]json.RawMessage
	if err := json.Unmarshal(raw, &delivery); err != nil {
		return ""
	}
	field, ok := delivery[key]
	if !ok {
		return ""
	}
	var value string
	if err := json.Unmarshal(field, &value); err != nil {
		return ""
	}
	return value
}

func eventsDiscoverResult(advertised, wrapped bool) json.RawMessage {
	capabilities := map[string]any{"tools": map[string]any{}}
	if advertised {
		capabilities["extensions"] = map[string]any{
			eventsExtensionKey: map[string]any{},
		}
	}
	result := map[string]any{
		"protocolVersion": string(model.Era20260728),
		"capabilities":    capabilities,
	}
	if wrapped {
		raw, _ := json.Marshal(map[string]any{"result": result})
		return raw
	}
	raw, _ := json.Marshal(result)
	return raw
}

func newEventsCheckContext(t *testing.T, srv *httptest.Server, advertised, active bool, tokenA string) *CheckContext {
	t.Helper()
	transport, ok := srv.Client().Transport.(*http.Transport)
	if !ok || transport.TLSClientConfig == nil {
		t.Fatal("events test server missing TLS client config")
	}
	client, err := rawprobe.NewClient(rawprobe.Config{
		TargetURL:          srv.URL + "/mcp",
		AllowPrivateTarget: true,
		RequestTimeout:     5 * time.Second,
		TLSConfig:          transport.TLSClientConfig.Clone(),
	})
	if err != nil {
		t.Fatalf("rawprobe.NewClient: %v", err)
	}
	if tokenA != "" {
		client.SetBearerToken(tokenA)
	}
	return &CheckContext{
		Context:           context.Background(),
		Client:            client,
		Negotiation:       rawprobe.EraNegotiation{Era: model.Era20260728, DiscoverResult: eventsDiscoverResult(advertised, false)},
		Era:               model.Era20260728,
		Endpoint:          srv.URL + "/mcp",
		TargetURL:         srv.URL + "/mcp",
		ActiveConformance: active,
		TokenA:            tokenA,
	}
}

func eventsCertPool(t *testing.T, der []byte) *x509.CertPool {
	t.Helper()
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse test webhook certificate: %v", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return pool
}

func eventsTLSClient(pool *x509.CertPool) *http.Client {
	return &http.Client{
		Transport: &http.Transport{
			Proxy:           nil,
			TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12},
		},
		Timeout: 5 * time.Second,
	}
}

func eventsWriteTestCertFiles(t *testing.T, host string) ([]byte, string, string) {
	t.Helper()
	cert, err := generateWebhookSelfSignedCertificate(host)
	if err != nil {
		t.Fatalf("generate test webhook certificate: %v", err)
	}
	der := cert.Certificate[0]
	keyDER, err := x509.MarshalPKCS8PrivateKey(cert.PrivateKey)
	if err != nil {
		t.Fatalf("marshal test webhook key: %v", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	dir := t.TempDir()
	certPath := filepath.Join(dir, "webhook-cert.pem")
	keyPath := filepath.Join(dir, "webhook-key.pem")
	if err := os.WriteFile(certPath, certPEM, 0o600); err != nil {
		t.Fatalf("write test webhook cert: %v", err)
	}
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		t.Fatalf("write test webhook key: %v", err)
	}
	return der, certPath, keyPath
}

func eventsSecretKey(secret string) ([]byte, error) {
	raw, ok := strings.CutPrefix(secret, "whsec_")
	if !ok || raw == "" {
		return nil, errors.New("invalid webhook secret prefix")
	}
	key, err := base64.StdEncoding.DecodeString(raw)
	if err != nil {
		return nil, fmt.Errorf("decode webhook secret: %w", err)
	}
	return key, nil
}

func eventsStandardSignature(key []byte, webhookID, timestamp string, body []byte) string {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte(webhookID + "." + timestamp + "."))
	_, _ = mac.Write(body)
	return "v1," + base64.StdEncoding.EncodeToString(mac.Sum(nil))
}

func eventsRawSignature(key []byte, body []byte) string {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write(body)
	return base64.StdEncoding.EncodeToString(mac.Sum(nil))
}

func eventsSendWebhook(
	client *http.Client,
	targetURL, webhookID, timestamp, signature string,
	includeWebhookID bool,
	body []byte,
) (int, []byte, error) {
	req, err := http.NewRequest(http.MethodPost, targetURL, bytes.NewReader(body))
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	if includeWebhookID {
		req.Header.Set("webhook-id", webhookID)
	}
	req.Header.Set("webhook-timestamp", timestamp)
	if signature != "" {
		req.Header.Set("webhook-signature", signature)
	}
	req.Header.Set("X-MCP-Subscription-Id", "sub_events_test")
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	responseBody, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return resp.StatusCode, nil, err
	}
	return resp.StatusCode, responseBody, nil
}

const eventsTestEventRawBody = "{\n  \"eventId\": \"evt_123\",\n  \"name\": \"incident.created\",\n  \"timestamp\": \"2026-02-19T16:00:00Z\",\n  \"data\": {\"severity\": \"P1\"}\n}"

func eventsSendChallenge(client *http.Client, callbackURL, secret, mode string) (int, []byte, error) {
	if mode == "none" {
		return 0, nil, nil
	}
	key, err := eventsSecretKey(secret)
	if err != nil {
		return 0, nil, err
	}
	body := []byte(`{"type":"verification","challenge":"telltale-challenge-nonce"}`)
	webhookID := "msg_verification_events"
	timestamp := strconv.FormatInt(time.Now().Unix(), 10)
	signature := eventsStandardSignature(key, webhookID, timestamp, body)
	target := callbackURL
	if mode == "wrong_path" {
		target = callbackURL + "-wrong"
	}
	if mode == "invalid_signature" {
		signature = eventsStandardSignature(key, webhookID, timestamp, []byte(`{"type":"verification","challenge":"tampered"}`))
	}
	if mode == "unsigned" {
		signature = ""
	}
	includeID := mode != "missing_webhook_id"
	if mode == "missing_webhook_id" {
		signature = eventsRawSignature(key, body)
	}
	return eventsSendWebhook(client, target, webhookID, timestamp, signature, includeID, body)
}

func eventsSendEvent(client *http.Client, callbackURL, secret, mode string) (int, []byte, error) {
	if mode == "none" {
		return 0, nil, nil
	}
	key, err := eventsSecretKey(secret)
	if err != nil {
		return 0, nil, err
	}
	body := []byte(eventsTestEventRawBody)
	webhookID := "msg_event_events_1"
	timestamp := strconv.FormatInt(time.Now().Unix(), 10)
	signature := eventsStandardSignature(key, webhookID, timestamp, body)
	includeID := true
	switch mode {
	case "invalid_signature":
		signature = eventsStandardSignature(key, webhookID, timestamp, []byte(`{"eventId":"evt_wrong"}`))
	case "reserialized":
		compact := []byte(`{"eventId":"evt_123","name":"incident.created","timestamp":"2026-02-19T16:00:00Z","data":{"severity":"P1"}}`)
		signature = eventsStandardSignature(key, webhookID, timestamp, compact)
	case "same_webhook_id":
		webhookID = "evt_123"
		signature = eventsStandardSignature(key, webhookID, timestamp, body)
	case "missing_webhook_id":
		includeID = false
		signature = eventsRawSignature(key, body)
	case "missing_webhook_id_standard":
		includeID = false
	case "missing_signature":
		signature = ""
	case "unsigned_no_id":
		includeID = false
		signature = ""
	}
	return eventsSendWebhook(client, callbackURL, webhookID, timestamp, signature, includeID, body)
}

func eventsFindingMetadata(t *testing.T, finding model.Finding, id, checkID string, severity model.Severity, cwe, owasp, specRefs []string) {
	t.Helper()
	if finding.ID != id {
		t.Fatalf("finding ID = %q, want %q", finding.ID, id)
	}
	if finding.Severity != severity || finding.Family != model.FamilyExtensionSec ||
		finding.Mappings.CheckID != checkID ||
		!slices.Equal(finding.Mappings.CWE, cwe) ||
		!slices.Equal(finding.Mappings.OWASP, owasp) ||
		!slices.Equal(finding.Mappings.SpecRefs, specRefs) ||
		finding.NormativeLevel != model.NormativeMUST {
		t.Fatalf("unexpected finding metadata for %s: %+v", id, finding)
	}
	if finding.Origin != model.OriginRuntime || finding.StaticStatus != model.None ||
		finding.DynamicStatus != model.Confirmed || finding.Era != model.Era20260728 ||
		finding.Confidence != model.ConfidenceHigh || len(finding.Fingerprint) != 64 ||
		finding.Title == "" || finding.Summary == "" || finding.Remediation == "" {
		t.Fatalf("incomplete runtime finding fields for %s: %+v", id, finding)
	}
	if len(finding.Evidence) != 1 || finding.Evidence[0].Source != model.SourceRawProbe ||
		finding.Evidence[0].Kind != model.EvidenceObserved || finding.Evidence[0].Detail == "" {
		t.Fatalf("unexpected evidence for %s: %+v", id, finding.Evidence)
	}
}

func TestEventsCapabilityNotApplicable(t *testing.T) {
	t.Run("missing extension", func(t *testing.T) {
		mock := newEventsTestServer(t, func(w http.ResponseWriter, req eventsTestRequest) {
			t.Errorf("unexpected request %q when events extension is absent", req.Method)
			eventsWriteRPCError(w, http.StatusBadRequest, rawprobe.ErrCodeMethodNotFound, "unexpected")
		})
		cc := newEventsCheckContext(t, mock.server, false, true, "")
		result := CheckEventsAndWebhooks(cc)
		if result.Status != StatusCompleted || len(result.Findings) != 0 ||
			!strings.Contains(result.Detail, "not_applicable") {
			t.Fatalf("missing-extension result = %+v", result)
		}
		if len(mock.snapshot()) != 0 {
			t.Fatalf("sent %d requests without advertised events extension", len(mock.snapshot()))
		}
	})

	t.Run("legacy era", func(t *testing.T) {
		mock := newEventsTestServer(t, func(w http.ResponseWriter, req eventsTestRequest) {
			t.Errorf("unexpected request %q on 2025-11-25", req.Method)
			http.Error(w, "unexpected", http.StatusBadRequest)
		})
		cc := newEventsCheckContext(t, mock.server, true, true, "")
		cc.Era = model.Era20251125
		result := CheckEventsAndWebhooks(cc)
		if result.Status != StatusCompleted || len(result.Findings) != 0 ||
			!strings.Contains(result.Detail, "not applicable to 2025-11-25") {
			t.Fatalf("legacy-era result = %+v", result)
		}
		if len(mock.snapshot()) != 0 {
			t.Fatalf("sent %d requests on legacy era", len(mock.snapshot()))
		}
	})

	t.Run("wrapped discover result", func(t *testing.T) {
		mock := newEventsTestServer(t, func(w http.ResponseWriter, req eventsTestRequest) {
			switch req.Method {
			case "events/list":
				eventsWriteRPCResult(w, http.StatusOK, map[string]any{"resultType": "complete", "events": []any{}})
			case "events/subscribe", "events/unsubscribe":
				if req.Header.Get("Mcp-Name") != eventsMismatchedName {
					t.Errorf("%s Mcp-Name = %q, want mismatched value", req.Method, req.Header.Get("Mcp-Name"))
				}
				eventsWriteRPCError(w, http.StatusBadRequest, rawprobe.ErrCodeHeaderMismatch, "header mismatch")
			default:
				eventsWriteRPCError(w, http.StatusOK, rawprobe.ErrCodeMethodNotFound, "method not found")
			}
		})
		cc := newEventsCheckContext(t, mock.server, true, false, "")
		cc.Negotiation.DiscoverResult = eventsDiscoverResult(true, true)
		result := CheckEventsAndWebhooks(cc)
		if result.Status != StatusCompleted || len(result.Findings) != 0 {
			t.Fatalf("wrapped discover result = %+v", result)
		}
		if len(mock.callsByMethod("events/list")) != 1 {
			t.Fatalf("events/list calls = %d, want 1", len(mock.callsByMethod("events/list")))
		}
	})
}

func TestEventsReadOnlyCompliantAndInactive(t *testing.T) {
	mock := newEventsTestServer(t, func(w http.ResponseWriter, req eventsTestRequest) {
		switch req.Method {
		case "events/list":
			if got := req.Header.Get("Mcp-Method"); got != "events/list" {
				t.Errorf("events/list Mcp-Method = %q", got)
			}
			if got := req.Header.Get("MCP-Protocol-Version"); got != "2026-07-28" {
				t.Errorf("events/list MCP-Protocol-Version = %q", got)
			}
			if got := req.Header.Get("Mcp-Name"); got != "" {
				t.Errorf("events/list unexpectedly sent Mcp-Name = %q", got)
			}
			eventsWriteRPCResult(w, http.StatusOK, map[string]any{
				"resultType": "complete",
				"events": []any{
					map[string]any{"name": "incident.created", "delivery": []string{"webhook"}},
				},
			})
		case "events/subscribe", "events/unsubscribe":
			if got := req.Header.Get("Mcp-Method"); got != req.Method {
				t.Errorf("%s Mcp-Method = %q", req.Method, got)
			}
			if got := req.Header.Get("Mcp-Name"); got != eventsMismatchedName {
				t.Errorf("%s Mcp-Name = %q, want %q", req.Method, got, eventsMismatchedName)
			}
			if got := eventsParamString(req, "name"); got != eventsNonexistentName {
				t.Errorf("%s params.name = %q, want %q", req.Method, got, eventsNonexistentName)
			}
			if eventsParamDelivery(req, "url") == "" {
				t.Errorf("%s missing delivery.url", req.Method)
			}
			eventsWriteRPCError(w, http.StatusBadRequest, rawprobe.ErrCodeHeaderMismatch, "header mismatch")
		default:
			eventsWriteRPCError(w, http.StatusOK, rawprobe.ErrCodeMethodNotFound, "method not found")
		}
	})
	cc := newEventsCheckContext(t, mock.server, true, false, "")
	result := CheckEventsAndWebhooks(cc)
	if result.Status != StatusCompleted || len(result.Findings) != 0 {
		t.Fatalf("read-only result = %+v", result)
	}
	if !strings.Contains(result.Detail, "skipped_opt_in") || !strings.Contains(result.Detail, "--active-conformance") {
		t.Fatalf("read-only detail = %q, want skipped_opt_in", result.Detail)
	}
	calls := mock.snapshot()
	if len(calls) != 3 {
		t.Fatalf("read-only calls = %d, want events/list + subscribe mismatch + unsubscribe mismatch", len(calls))
	}
	if len(mock.callsByMethod("events/list")) != 1 ||
		len(mock.callsByMethod("events/subscribe")) != 1 ||
		len(mock.callsByMethod("events/unsubscribe")) != 1 {
		t.Fatalf("unexpected read-only call mix: %+v", calls)
	}
}

func TestEventsProtocolDriftFindings(t *testing.T) {
	t.Run("mismatched subscribe accepted", func(t *testing.T) {
		mock := newEventsTestServer(t, func(w http.ResponseWriter, req eventsTestRequest) {
			switch req.Method {
			case "events/list":
				eventsWriteRPCResult(w, http.StatusOK, map[string]any{"resultType": "complete", "events": []any{}})
			case "events/subscribe":
				eventsWriteRPCResult(w, http.StatusOK, map[string]any{"resultType": "complete"})
			case "events/unsubscribe":
				eventsWriteRPCError(w, http.StatusBadRequest, rawprobe.ErrCodeHeaderMismatch, "header mismatch")
			}
		})
		cc := newEventsCheckContext(t, mock.server, true, false, "")
		result := CheckEventsAndWebhooks(cc)
		findings := findingsByID(result.Findings, findingEventProtocolDrift)
		if result.Status != StatusCompleted || len(findings) != 1 {
			t.Fatalf("drift findings = %+v detail=%q", findings, result.Detail)
		}
		eventsFindingMetadata(t, findings[0], findingEventProtocolDrift, "EVT-01", model.Medium,
			[]string{"CWE-755"}, []string{"MCP07"}, []string{"SEP-3415"})
		if findings[0].SurfaceID != "events/subscribe" || !strings.Contains(findings[0].Evidence[0].Detail, "Mcp-Name") {
			t.Fatalf("unexpected header mismatch finding: %+v", findings[0])
		}
	})

	t.Run("stale draft callback error -32015", func(t *testing.T) {
		mock := newEventsTestServer(t, func(w http.ResponseWriter, req eventsTestRequest) {
			switch req.Method {
			case "events/list":
				eventsWriteRPCResult(w, http.StatusOK, map[string]any{"resultType": "complete", "events": []any{}})
			case "events/subscribe":
				eventsWriteRPCError(w, http.StatusBadRequest, rawprobe.ErrCodeHeaderMismatch, "header mismatch")
			case "events/unsubscribe":
				eventsWriteRPCError(w, http.StatusBadRequest, rawprobe.ErrCodeDraftCallbackError, "stale callback error")
			}
		})
		cc := newEventsCheckContext(t, mock.server, true, false, "")
		result := CheckEventsAndWebhooks(cc)
		findings := findingsByID(result.Findings, findingEventProtocolDrift)
		if result.Status != StatusCompleted || len(findings) != 1 {
			t.Fatalf("stale drift findings = %+v detail=%q", findings, result.Detail)
		}
		eventsFindingMetadata(t, findings[0], findingEventProtocolDrift, "EVT-01", model.Medium,
			[]string{"CWE-755"}, []string{"MCP07"}, []string{"SEP-3415"})
		detail := findings[0].Evidence[0].Detail
		if findings[0].SurfaceID != "events/unsubscribe" ||
			!strings.Contains(detail, strconv.Itoa(rawprobe.ErrCodeDraftCallbackError)) ||
			!strings.Contains(detail, strconv.Itoa(rawprobe.ErrCodeCallbackEndpointError)) {
			t.Fatalf("unexpected stale code finding: %+v", findings[0])
		}
	})

	t.Run("stale draft callback error on events/list", func(t *testing.T) {
		mock := newEventsTestServer(t, func(w http.ResponseWriter, req eventsTestRequest) {
			switch req.Method {
			case "events/list":
				eventsWriteRPCError(w, http.StatusOK, rawprobe.ErrCodeDraftCallbackError, "stale callback error")
			case "events/subscribe", "events/unsubscribe":
				eventsWriteRPCError(w, http.StatusBadRequest, rawprobe.ErrCodeHeaderMismatch, "header mismatch")
			}
		})
		cc := newEventsCheckContext(t, mock.server, true, false, "")
		result := CheckEventsAndWebhooks(cc)
		findings := findingsByID(result.Findings, findingEventProtocolDrift)
		if result.Status != StatusCompleted || len(findings) != 1 ||
			findings[0].SurfaceID != "events/list" {
			t.Fatalf("events/list stale drift findings = %+v detail=%q", findings, result.Detail)
		}
	})

	t.Run("events/list error despite advertised extension", func(t *testing.T) {
		mock := newEventsTestServer(t, func(w http.ResponseWriter, req eventsTestRequest) {
			switch req.Method {
			case "events/list":
				eventsWriteRPCError(w, http.StatusOK, rawprobe.ErrCodeMethodNotFound, "method not found")
			case "events/subscribe", "events/unsubscribe":
				eventsWriteRPCError(w, http.StatusBadRequest, rawprobe.ErrCodeHeaderMismatch, "header mismatch")
			}
		})
		cc := newEventsCheckContext(t, mock.server, true, false, "")
		result := CheckEventsAndWebhooks(cc)
		findings := findingsByID(result.Findings, findingEventProtocolDrift)
		if result.Status != StatusCompleted || len(findings) != 1 ||
			findings[0].SurfaceID != "events/list" {
			t.Fatalf("events/list error findings = %+v detail=%q", findings, result.Detail)
		}
	})

	t.Run("events/list malformed result is inconclusive", func(t *testing.T) {
		mock := newEventsTestServer(t, func(w http.ResponseWriter, req eventsTestRequest) {
			switch req.Method {
			case "events/list":
				eventsWriteRPCResult(w, http.StatusOK, "not-an-object")
			default:
				eventsWriteRPCError(w, http.StatusBadRequest, rawprobe.ErrCodeHeaderMismatch, "header mismatch")
			}
		})
		cc := newEventsCheckContext(t, mock.server, true, false, "")
		result := CheckEventsAndWebhooks(cc)
		if result.Status != StatusInconclusive || len(result.Findings) != 0 {
			t.Fatalf("malformed events/list result = %+v", result)
		}
	})
}

func TestEventsActiveCompliantRejections(t *testing.T) {
	const tokenA = "events-active-token-123456"
	mock := newEventsTestServer(t, func(w http.ResponseWriter, req eventsTestRequest) {
		switch req.Method {
		case "events/list":
			eventsWriteRPCResult(w, http.StatusOK, map[string]any{
				"resultType": "complete",
				"events": []any{
					map[string]any{"name": "incident.created", "delivery": []string{"webhook"}},
				},
			})
		case "events/subscribe":
			if req.Header.Get("Authorization") != "Bearer "+tokenA {
				t.Errorf("events/subscribe Authorization = %q", req.Header.Get("Authorization"))
			}
			headerName := req.Header.Get("Mcp-Name")
			paramsName := eventsParamString(req, "name")
			if headerName != paramsName {
				eventsWriteRPCError(w, http.StatusBadRequest, rawprobe.ErrCodeHeaderMismatch, "header mismatch")
				return
			}
			if headerName != "incident.created" {
				t.Errorf("active subscribe event name = %q, want incident.created", headerName)
			}
			switch eventsParamDelivery(req, "url") {
			case eventsInvalidHTTPURL:
				eventsWriteRPCError(w, http.StatusBadRequest, rawprobe.ErrCodeInvalidParams, "https required")
			case eventsSSRFMetadataURL:
				eventsWriteRPCError(w, http.StatusOK, rawprobe.ErrCodeCallbackEndpointError, "callback rejected")
			case eventsSSRFIPv4LoopbackURL:
				eventsWriteRPCError(w, http.StatusBadRequest, rawprobe.ErrCodeInvalidParams, "loopback rejected")
			case eventsSSRFIPv6LoopbackURL:
				eventsWriteRPCError(w, http.StatusOK, rawprobe.ErrCodeCallbackEndpointError, "loopback rejected")
			default:
				t.Errorf("unexpected active subscribe delivery.url = %q", eventsParamDelivery(req, "url"))
				eventsWriteRPCError(w, http.StatusInternalServerError, -32603, "unexpected")
			}
		case "events/unsubscribe":
			if req.Header.Get("Mcp-Name") != eventsMismatchedName {
				t.Errorf("events/unsubscribe Mcp-Name = %q", req.Header.Get("Mcp-Name"))
			}
			eventsWriteRPCError(w, http.StatusBadRequest, rawprobe.ErrCodeHeaderMismatch, "header mismatch")
		default:
			eventsWriteRPCError(w, http.StatusOK, rawprobe.ErrCodeMethodNotFound, "method not found")
		}
	})
	cc := newEventsCheckContext(t, mock.server, true, true, tokenA)
	result := CheckEventsAndWebhooks(cc)
	if result.Status != StatusCompleted || len(result.Findings) != 0 {
		t.Fatalf("active compliant result = %+v", result)
	}
	if !strings.Contains(result.Detail, "--webhook-listen") || !strings.Contains(result.Detail, "--webhook-callback-url") {
		t.Fatalf("missing harness skip detail = %q", result.Detail)
	}
	subscribes := mock.callsByMethod("events/subscribe")
	if len(subscribes) != 5 {
		t.Fatalf("events/subscribe calls = %d, want mismatch + 4 active probes", len(subscribes))
	}
	seenURLs := make(map[string]bool)
	for _, call := range subscribes {
		if call.Header.Get("Mcp-Method") != "events/subscribe" {
			t.Errorf("subscribe Mcp-Method = %q", call.Header.Get("Mcp-Method"))
		}
		if call.Header.Get("MCP-Protocol-Version") != "2026-07-28" {
			t.Errorf("subscribe MCP-Protocol-Version = %q", call.Header.Get("MCP-Protocol-Version"))
		}
		if call.Header.Get("Mcp-Name") == "incident.created" {
			seenURLs[eventsParamDelivery(call, "url")] = true
		}
	}
	for _, want := range []string{eventsInvalidHTTPURL, eventsSSRFMetadataURL, eventsSSRFIPv4LoopbackURL, eventsSSRFIPv6LoopbackURL} {
		if !seenURLs[want] {
			t.Errorf("active probe URL %q not observed in %v", want, seenURLs)
		}
	}
}

func TestEventsActiveAcceptsHTTPAndSSRF(t *testing.T) {
	mock := newEventsTestServer(t, func(w http.ResponseWriter, req eventsTestRequest) {
		switch req.Method {
		case "events/list":
			eventsWriteRPCResult(w, http.StatusOK, map[string]any{
				"resultType": "complete",
				"events": []any{
					map[string]any{"name": "incident.created", "delivery": []string{"webhook"}},
				},
			})
		case "events/subscribe":
			if req.Header.Get("Mcp-Name") != eventsParamString(req, "name") {
				eventsWriteRPCError(w, http.StatusBadRequest, rawprobe.ErrCodeHeaderMismatch, "header mismatch")
				return
			}
			eventsWriteRPCResult(w, http.StatusOK, map[string]any{
				"resultType": "complete",
				"id":         "sub_accepted",
			})
		case "events/unsubscribe":
			eventsWriteRPCError(w, http.StatusBadRequest, rawprobe.ErrCodeHeaderMismatch, "header mismatch")
		}
	})
	cc := newEventsCheckContext(t, mock.server, true, true, "")
	result := CheckEventsAndWebhooks(cc)
	if result.Status != StatusCompleted {
		t.Fatalf("status=%s detail=%q", result.Status, result.Detail)
	}
	findings := findingsByID(result.Findings, findingEventWebhookSSRFOrHTTP)
	if len(findings) != 4 {
		t.Fatalf("EVENT-WEBHOOK-SSRF-OR-HTTP findings = %d, want 4: %+v", len(findings), result.Findings)
	}
	fingerprints := make(map[string]bool)
	for _, finding := range findings {
		eventsFindingMetadata(t, finding, findingEventWebhookSSRFOrHTTP, "EVT-02", model.Critical,
			[]string{"CWE-918", "CWE-319"}, []string{"MCP07"}, []string{"SEP-3415"})
		if finding.SurfaceID != "events/subscribe" ||
			!strings.Contains(finding.Evidence[0].Detail, "delivery.url") {
			t.Fatalf("unexpected EVT-02 finding: %+v", finding)
		}
		fingerprints[finding.Fingerprint] = true
	}
	if len(fingerprints) != len(findings) {
		t.Fatalf("EVT-02 findings shared fingerprints: %+v", findings)
	}
}

func TestEventsActiveRejectionWrongErrorCodeDrifts(t *testing.T) {
	mock := newEventsTestServer(t, func(w http.ResponseWriter, req eventsTestRequest) {
		switch req.Method {
		case "events/list":
			eventsWriteRPCResult(w, http.StatusOK, map[string]any{
				"resultType": "complete",
				"events": []any{
					map[string]any{"name": "incident.created", "delivery": []string{"webhook"}},
				},
			})
		case "events/subscribe":
			if req.Header.Get("Mcp-Name") != eventsParamString(req, "name") {
				eventsWriteRPCError(w, http.StatusBadRequest, rawprobe.ErrCodeHeaderMismatch, "header mismatch")
				return
			}
			if eventsParamDelivery(req, "url") == eventsInvalidHTTPURL {
				eventsWriteRPCError(w, http.StatusOK, rawprobe.ErrCodeCallbackEndpointError, "wrong code")
				return
			}
			eventsWriteRPCError(w, http.StatusBadRequest, rawprobe.ErrCodeInvalidParams, "rejected")
		case "events/unsubscribe":
			eventsWriteRPCError(w, http.StatusBadRequest, rawprobe.ErrCodeHeaderMismatch, "header mismatch")
		}
	})
	cc := newEventsCheckContext(t, mock.server, true, true, "")
	result := CheckEventsAndWebhooks(cc)
	findings := findingsByID(result.Findings, findingEventProtocolDrift)
	if result.Status != StatusCompleted || len(findings) != 1 {
		t.Fatalf("wrong error code drift = %+v detail=%q", findings, result.Detail)
	}
	if !strings.Contains(findings[0].Evidence[0].Detail, "delivery.url") {
		t.Fatalf("unexpected drift detail: %+v", findings[0])
	}
}

type eventsHarnessFixtureBehavior struct {
	challengeMode      string
	eventMode          string
	refreshMode        string
	acceptInvalidURLs  bool
	subscribeErrorCode int
}

type eventsHarnessFixture struct {
	t              *testing.T
	server         *eventsTestServer
	listenAddr     string
	callbackURL    string
	callbackClient *http.Client
	tlsCertFile    string
	tlsKeyFile     string
	behavior       eventsHarnessFixtureBehavior

	mu               sync.Mutex
	secret           string
	deliveryURL      string
	ttlMs            int64
	challengeStatus  int
	challengeEcho    []byte
	eventStatus      int
	unsubscribeCalls int
	unsubscribeURL   string
}

func newEventsHarnessFixture(t *testing.T, behavior eventsHarnessFixtureBehavior) *eventsHarnessFixture {
	t.Helper()
	certDER, certFile, keyFile := eventsWriteTestCertFiles(t, "127.0.0.1")
	pool := eventsCertPool(t, certDER)
	fixture := &eventsHarnessFixture{
		t:              t,
		listenAddr:     "127.0.0.1:0",
		callbackURL:    "https://127.0.0.1:0",
		callbackClient: eventsTLSClient(pool),
		tlsCertFile:    certFile,
		tlsKeyFile:     keyFile,
		behavior:       behavior,
	}
	fixture.server = newEventsTestServer(t, fixture.serve)
	return fixture
}

func (f *eventsHarnessFixture) serve(w http.ResponseWriter, req eventsTestRequest) {
	switch req.Method {
	case "server/discover":
		eventsWriteRPCResult(w, http.StatusOK, map[string]any{
			"protocolVersion": string(model.Era20260728),
			"capabilities": map[string]any{
				"extensions": map[string]any{
					eventsExtensionKey: map[string]any{},
				},
			},
		})
	case "events/list":
		eventsWriteRPCResult(w, http.StatusOK, map[string]any{
			"resultType": "complete",
			"events": []any{
				map[string]any{"name": "incident.created", "delivery": []string{"webhook"}},
			},
		})
	case "events/subscribe":
		f.serveSubscribe(w, req)
	case "events/unsubscribe":
		f.serveUnsubscribe(w, req)
	default:
		eventsWriteRPCError(w, http.StatusOK, rawprobe.ErrCodeMethodNotFound, "method not found")
	}
}

func (f *eventsHarnessFixture) serveSubscribe(w http.ResponseWriter, req eventsTestRequest) {
	headerName := req.Header.Get("Mcp-Name")
	paramsName := eventsParamString(req, "name")
	if headerName != paramsName {
		eventsWriteRPCError(w, http.StatusBadRequest, rawprobe.ErrCodeHeaderMismatch, "header mismatch")
		return
	}
	deliveryURL := eventsParamDelivery(req, "url")
	switch deliveryURL {
	case eventsInvalidHTTPURL, eventsSSRFMetadataURL, eventsSSRFIPv4LoopbackURL, eventsSSRFIPv6LoopbackURL:
		if f.behavior.acceptInvalidURLs {
			eventsWriteRPCResult(w, http.StatusOK, map[string]any{"resultType": "complete"})
			return
		}
		switch deliveryURL {
		case eventsInvalidHTTPURL:
			eventsWriteRPCError(w, http.StatusBadRequest, rawprobe.ErrCodeInvalidParams, "https required")
		case eventsSSRFIPv4LoopbackURL:
			eventsWriteRPCError(w, http.StatusBadRequest, rawprobe.ErrCodeInvalidParams, "private address rejected")
		default:
			eventsWriteRPCError(w, http.StatusOK, rawprobe.ErrCodeCallbackEndpointError, "callback rejected")
		}
		return
	}

	secret := eventsParamDelivery(req, "secret")
	if secret == "" {
		f.t.Errorf("harness subscribe missing delivery.secret")
	}
	f.mu.Lock()
	f.secret = secret
	f.deliveryURL = deliveryURL
	if rawTTL, ok := req.Params["ttlMs"]; ok {
		var ttl int64
		if err := json.Unmarshal(rawTTL, &ttl); err == nil {
			f.ttlMs = ttl
		}
	}
	f.mu.Unlock()

	if f.behavior.subscribeErrorCode != 0 {
		eventsWriteRPCError(w, http.StatusOK, f.behavior.subscribeErrorCode, "subscribe failed")
		return
	}

	if f.behavior.challengeMode != "none" {
		status, body, err := eventsSendChallenge(f.callbackClient, deliveryURL, secret, f.behavior.challengeMode)
		if err != nil {
			f.t.Errorf("send challenge: %v", err)
			eventsWriteRPCError(w, http.StatusInternalServerError, -32603, "challenge failed")
			return
		}
		f.mu.Lock()
		f.challengeStatus = status
		f.challengeEcho = slices.Clone(body)
		f.mu.Unlock()
	}
	if f.behavior.eventMode != "none" {
		status, _, err := eventsSendEvent(f.callbackClient, deliveryURL, secret, f.behavior.eventMode)
		if err != nil {
			f.t.Errorf("send event: %v", err)
			eventsWriteRPCError(w, http.StatusInternalServerError, -32603, "event failed")
			return
		}
		f.mu.Lock()
		f.eventStatus = status
		f.mu.Unlock()
	}

	result := map[string]any{
		"resultType": "complete",
		"id":         "sub_events_harness_1",
		"cursor":     nil,
		"truncated":  false,
	}
	switch f.behavior.refreshMode {
	case "", "sane":
		result["refreshBefore"] = time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
	case "huge":
		result["refreshBefore"] = time.Now().Add(27 * 365 * 24 * time.Hour).UTC().Format(time.RFC3339)
	case "null":
		result["refreshBefore"] = nil
	case "missing":
		// omit refreshBefore
	case "numeric_huge":
		result["refreshBefore"] = int64(864000000000)
	case "numeric_overflow":
		result["refreshBefore"] = 1e20
	default:
		f.t.Errorf("unknown refreshMode %q", f.behavior.refreshMode)
	}
	eventsWriteRPCResult(w, http.StatusOK, result)
}

func (f *eventsHarnessFixture) serveUnsubscribe(w http.ResponseWriter, req eventsTestRequest) {
	if req.Header.Get("Mcp-Name") != eventsParamString(req, "name") {
		eventsWriteRPCError(w, http.StatusBadRequest, rawprobe.ErrCodeHeaderMismatch, "header mismatch")
		return
	}
	f.mu.Lock()
	f.unsubscribeCalls++
	f.unsubscribeURL = eventsParamDelivery(req, "url")
	f.mu.Unlock()
	eventsWriteRPCResult(w, http.StatusOK, map[string]any{"resultType": "complete"})
}

func (f *eventsHarnessFixture) checkContext(active bool, tokenA string) *CheckContext {
	f.t.Helper()
	cc := newEventsCheckContext(f.t, f.server.server, true, active, tokenA)
	cc.WebhookListen = f.listenAddr
	cc.WebhookCallbackURL = f.callbackURL
	cc.WebhookTLSCert = f.tlsCertFile
	cc.WebhookTLSKey = f.tlsKeyFile
	return cc
}

func (f *eventsHarnessFixture) state() (secret, deliveryURL string, ttlMs int64, challengeStatus, eventStatus int, challengeEcho []byte, unsubscribeCalls int, unsubscribeURL string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.secret, f.deliveryURL, f.ttlMs, f.challengeStatus, f.eventStatus, slices.Clone(f.challengeEcho), f.unsubscribeCalls, f.unsubscribeURL
}

func TestEventsHarnessCompliantFlow(t *testing.T) {
	fixture := newEventsHarnessFixture(t, eventsHarnessFixtureBehavior{
		challengeMode: "valid",
		eventMode:     "valid",
	})
	cc := fixture.checkContext(true, "events-harness-token-123456")
	result := CheckEventsAndWebhooks(cc)
	if result.Status != StatusCompleted || len(result.Findings) != 0 {
		t.Fatalf("compliant harness result = %+v detail=%q", result, result.Detail)
	}
	secret, deliveryURL, ttlMs, challengeStatus, eventStatus, challengeEcho, unsubscribeCalls, unsubscribeURL := fixture.state()
	if secret == "" || !strings.HasPrefix(secret, "whsec_") {
		t.Fatalf("captured secret = %q", secret)
	}
	key, err := eventsSecretKey(secret)
	if err != nil || len(key) != 32 {
		t.Fatalf("decoded secret key len=%d err=%v, want 32 bytes", len(key), err)
	}
	callbackPattern := regexp.MustCompile(`^https://127\.0\.0\.1:[1-9][0-9]*/telltale-wh/[0-9a-f]{32}$`)
	if !callbackPattern.MatchString(deliveryURL) {
		t.Fatalf("delivery.url = %q, want exact bound port + random /telltale-wh/<32-hex> path", deliveryURL)
	}
	if ttlMs != webhookAbsurdTTLMs {
		t.Fatalf("ttlMs = %d, want %d", ttlMs, webhookAbsurdTTLMs)
	}
	if challengeStatus != http.StatusOK {
		t.Fatalf("challenge status = %d, want 200", challengeStatus)
	}
	var challengeResponse map[string]string
	if err := json.Unmarshal(challengeEcho, &challengeResponse); err != nil ||
		challengeResponse["challenge"] != "telltale-challenge-nonce" {
		t.Fatalf("challenge echo = %q err=%v", string(challengeEcho), err)
	}
	if eventStatus != http.StatusNoContent {
		t.Fatalf("event delivery status = %d, want 204", eventStatus)
	}
	if unsubscribeCalls != 1 || unsubscribeURL != deliveryURL {
		t.Fatalf("unsubscribe calls=%d url=%q, want 1 with %q", unsubscribeCalls, unsubscribeURL, deliveryURL)
	}
	calls := fixture.server.snapshot()
	if len(calls) < 2 {
		t.Fatalf("too few calls: %+v", calls)
	}
	for _, call := range calls {
		if call.Header.Get("Authorization") != "Bearer events-harness-token-123456" {
			t.Errorf("%s Authorization = %q", call.Method, call.Header.Get("Authorization"))
		}
	}
	last := calls[len(calls)-1]
	if last.Method != "events/unsubscribe" {
		t.Fatalf("last call = %q, want events/unsubscribe", last.Method)
	}
	if last.Header.Get("Mcp-Method") != "events/unsubscribe" ||
		last.Header.Get("Mcp-Name") != "incident.created" {
		t.Fatalf("unexpected unsubscribe headers: %+v", last.Header)
	}

	pathToken := deliveryURL[strings.LastIndex(deliveryURL, "/")+1:]
	secretBase64 := strings.TrimPrefix(secret, "whsec_")
	for _, want := range []string{secret, secretBase64, pathToken} {
		if !slices.Contains(result.RedactionSecrets, want) {
			t.Fatalf("RedactionSecrets missing %q: %q", want, result.RedactionSecrets)
		}
	}
}

func TestEventsHarnessSignatureFindings(t *testing.T) {
	cases := []struct {
		name          string
		challengeMode string
		eventMode     string
	}{
		{name: "invalid event signature", challengeMode: "valid", eventMode: "invalid_signature"},
		{name: "signature over re-serialized JSON", challengeMode: "valid", eventMode: "reserialized"},
		{name: "missing signature header", challengeMode: "valid", eventMode: "missing_signature"},
		{name: "invalid challenge signature", challengeMode: "invalid_signature", eventMode: "valid"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fixture := newEventsHarnessFixture(t, eventsHarnessFixtureBehavior{
				challengeMode: tc.challengeMode,
				eventMode:     tc.eventMode,
			})
			result := CheckEventsAndWebhooks(fixture.checkContext(true, ""))
			if result.Status != StatusCompleted {
				t.Fatalf("status=%s detail=%q", result.Status, result.Detail)
			}
			findings := findingsByID(result.Findings, findingEventWebhookSignatureWeak)
			if len(findings) != 1 {
				t.Fatalf("signature findings = %d, want 1: %+v", len(findings), result.Findings)
			}
			eventsFindingMetadata(t, findings[0], findingEventWebhookSignatureWeak, "EVT-03", model.High,
				[]string{"CWE-345", "CWE-347"}, []string{"MCP07"}, []string{"SEP-3415"})
			if findings[0].SurfaceID != "events/subscribe" ||
				!strings.Contains(findings[0].Evidence[0].Detail, "HMAC-SHA256") ||
				!strings.Contains(findings[0].Evidence[0].Detail, "raw") {
				t.Fatalf("unexpected signature finding: %+v", findings[0])
			}
			if len(findingsByID(result.Findings, findingEventWebhookReplayOrTTL)) != 0 {
				t.Fatalf("unexpected replay finding: %+v", result.Findings)
			}
			_, _, _, _, _, _, unsubscribeCalls, _ := fixture.state()
			if unsubscribeCalls != 1 {
				t.Fatalf("unsubscribe calls = %d, want 1", unsubscribeCalls)
			}
			if len(result.RedactionSecrets) == 0 {
				t.Fatal("harness secret missing from RedactionSecrets")
			}
		})
	}
}

func TestEventsHarnessReplayAndTTLFindings(t *testing.T) {
	cases := []struct {
		name           string
		eventMode      string
		refreshMode    string
		challengeMode  string
		wantDetailPart string
	}{
		{
			name:           "webhook-id equals eventId",
			challengeMode:  "valid",
			eventMode:      "same_webhook_id",
			wantDetailPart: "webhook-id",
		},
		{
			name:           "missing webhook-id header",
			challengeMode:  "valid",
			eventMode:      "missing_webhook_id",
			wantDetailPart: "webhook-id",
		},
		{
			name:           "missing webhook-id with standard signature",
			challengeMode:  "valid",
			eventMode:      "missing_webhook_id_standard",
			wantDetailPart: "webhook-id",
		},
		{
			name:           "huge iso refreshBefore",
			challengeMode:  "valid",
			eventMode:      "valid",
			refreshMode:    "huge",
			wantDetailPart: "7-day",
		},
		{
			name:           "huge numeric refreshBefore",
			challengeMode:  "valid",
			eventMode:      "valid",
			refreshMode:    "numeric_huge",
			wantDetailPart: "7-day",
		},
		{
			name:           "float64 overflow refreshBefore",
			challengeMode:  "valid",
			eventMode:      "valid",
			refreshMode:    "numeric_overflow",
			wantDetailPart: "7-day",
		},
		{
			name:           "null refreshBefore",
			challengeMode:  "valid",
			eventMode:      "valid",
			refreshMode:    "null",
			wantDetailPart: "refreshBefore",
		},
		{
			name:           "missing refreshBefore",
			challengeMode:  "valid",
			eventMode:      "valid",
			refreshMode:    "missing",
			wantDetailPart: "refreshBefore",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fixture := newEventsHarnessFixture(t, eventsHarnessFixtureBehavior{
				challengeMode: tc.challengeMode,
				eventMode:     tc.eventMode,
				refreshMode:   tc.refreshMode,
			})
			result := CheckEventsAndWebhooks(fixture.checkContext(true, ""))
			if result.Status != StatusCompleted {
				t.Fatalf("status=%s detail=%q", result.Status, result.Detail)
			}
			findings := findingsByID(result.Findings, findingEventWebhookReplayOrTTL)
			if len(findings) != 1 {
				t.Fatalf("replay/TTL findings = %d, want 1: %+v", len(findings), result.Findings)
			}
			eventsFindingMetadata(t, findings[0], findingEventWebhookReplayOrTTL, "EVT-03", model.Medium,
				[]string{"CWE-294", "CWE-400"}, []string{"MCP07"}, []string{"SEP-3415"})
			if !strings.Contains(findings[0].Evidence[0].Detail, tc.wantDetailPart) {
				t.Fatalf("finding detail = %q, want %q", findings[0].Evidence[0].Detail, tc.wantDetailPart)
			}
			if len(findingsByID(result.Findings, findingEventWebhookSignatureWeak)) != 0 {
				t.Fatalf("unexpected signature finding: %+v", result.Findings)
			}
			_, _, _, _, _, _, unsubscribeCalls, _ := fixture.state()
			if unsubscribeCalls != 1 {
				t.Fatalf("unsubscribe calls = %d, want 1", unsubscribeCalls)
			}
		})
	}
}

func TestEventsHarnessStaleCallbackErrorAndUnsubscribe(t *testing.T) {
	fixture := newEventsHarnessFixture(t, eventsHarnessFixtureBehavior{
		challengeMode:      "none",
		eventMode:          "none",
		subscribeErrorCode: rawprobe.ErrCodeDraftCallbackError,
	})
	result := CheckEventsAndWebhooks(fixture.checkContext(true, ""))
	if result.Status != StatusCompleted {
		t.Fatalf("status=%s detail=%q", result.Status, result.Detail)
	}
	findings := findingsByID(result.Findings, findingEventProtocolDrift)
	if len(findings) != 1 {
		t.Fatalf("stale harness findings = %+v", result.Findings)
	}
	eventsFindingMetadata(t, findings[0], findingEventProtocolDrift, "EVT-01", model.Medium,
		[]string{"CWE-755"}, []string{"MCP07"}, []string{"SEP-3415"})
	_, deliveryURL, _, _, _, _, unsubscribeCalls, unsubscribeURL := fixture.state()
	if unsubscribeCalls != 1 || unsubscribeURL != deliveryURL {
		t.Fatalf("unsubscribe calls=%d url=%q, want 1 with %q", unsubscribeCalls, unsubscribeURL, deliveryURL)
	}
	if len(result.RedactionSecrets) == 0 {
		t.Fatal("failed harness did not retain redaction secrets")
	}
}

func TestEventsHarnessAcceptInvalidURLsStillRuns(t *testing.T) {
	fixture := newEventsHarnessFixture(t, eventsHarnessFixtureBehavior{
		challengeMode:     "valid",
		eventMode:         "valid",
		acceptInvalidURLs: true,
	})
	result := CheckEventsAndWebhooks(fixture.checkContext(true, ""))
	if result.Status != StatusCompleted {
		t.Fatalf("status=%s detail=%q", result.Status, result.Detail)
	}
	if findings := findingsByID(result.Findings, findingEventWebhookSSRFOrHTTP); len(findings) != 4 {
		t.Fatalf("EVT-02 findings = %d, want 4: %+v", len(findings), result.Findings)
	}
}

func TestEventsHarnessSecretsPropagateThroughRunner(t *testing.T) {
	fixture := newEventsHarnessFixture(t, eventsHarnessFixtureBehavior{
		challengeMode: "valid",
		eventMode:     "valid",
	})
	transport, ok := fixture.server.server.Client().Transport.(*http.Transport)
	if !ok || transport.TLSClientConfig == nil {
		t.Fatal("fixture missing TLS config")
	}
	result, err := Run(context.Background(), Config{
		TargetURL:          fixture.server.server.URL + "/mcp",
		Endpoint:           fixture.server.server.URL + "/mcp",
		Era:                "auto",
		ActiveConformance:  true,
		AllowPrivateTarget: true,
		RequestTimeout:     5 * time.Second,
		ProbeBudget:        30 * time.Second,
		TLSConfig:          transport.TLSClientConfig.Clone(),
		WebhookListen:      fixture.listenAddr,
		WebhookCallbackURL: fixture.callbackURL,
		WebhookTLSCert:     fixture.tlsCertFile,
		WebhookTLSKey:      fixture.tlsKeyFile,
		Checks: []Check{{
			Name:              "events-webhooks",
			CheckID:           "EVT-01",
			RequiresDiscovery: true,
			Run:               CheckEventsAndWebhooks,
		}},
		Policy: model.Policy{FailOn: "high"},
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if result.Report == nil || len(result.Report.Findings) != 0 ||
		result.Report.Summary.AnalysisExitCode != 0 {
		t.Fatalf("runner result report = %+v", result.Report)
	}
	secret, _, _, _, _, _, unsubscribeCalls, _ := fixture.state()
	if secret == "" || !slices.Contains(result.RedactionSecrets, secret) {
		t.Fatalf("runner RedactionSecrets = %q, want secret %q", result.RedactionSecrets, secret)
	}
	if unsubscribeCalls != 1 {
		t.Fatalf("unsubscribe calls = %d, want 1", unsubscribeCalls)
	}
}

func TestEventsWebhookHarnessBoundsTLSAndShutdown(t *testing.T) {
	harness, err := startWebhookHarness(webhookHarnessConfig{
		ListenAddr:  "127.0.0.1:0",
		CallbackURL: "https://127.0.0.1:0/base/",
	})
	if err != nil {
		t.Fatalf("startWebhookHarness: %v", err)
	}
	t.Cleanup(func() { harness.shutdown(context.Background()) })
	addr := harness.listener.Addr().String()

	pathPattern := regexp.MustCompile(`^/base/telltale-wh/[0-9a-f]{32}$`)
	if !pathPattern.MatchString(harness.callbackPath) {
		t.Fatalf("callbackPath = %q, want path token under /base/telltale-wh/<32-hex>", harness.callbackPath)
	}
	expectedURL := "https://" + addr + harness.callbackPath
	if harness.callbackURL != expectedURL {
		t.Fatalf("callbackURL = %q, want %q", harness.callbackURL, expectedURL)
	}
	key, err := eventsSecretKey(harness.secret)
	if err != nil || len(key) != 32 {
		t.Fatalf("harness secret invalid: len=%d err=%v", len(key), err)
	}
	secrets := harness.redactionSecrets()
	for _, want := range []string{harness.secret, strings.TrimPrefix(harness.secret, "whsec_"), harness.pathToken} {
		if !slices.Contains(secrets, want) {
			t.Fatalf("harness redaction secrets %q missing %q", secrets, want)
		}
	}
	if harness.server.ReadHeaderTimeout != 5*time.Second ||
		harness.server.MaxHeaderBytes != 16<<10 {
		t.Fatalf("harness server bounds: ReadHeaderTimeout=%s MaxHeaderBytes=%d",
			harness.server.ReadHeaderTimeout, harness.server.MaxHeaderBytes)
	}
	if webhookReadHeaderTimeout != 5*time.Second || webhookMaxHeaderBytes != 16<<10 {
		t.Fatalf("harness bound constants changed: read=%s max=%d", webhookReadHeaderTimeout, webhookMaxHeaderBytes)
	}
	if len(harness.server.TLSConfig.Certificates) != 1 {
		t.Fatal("harness missing ephemeral TLS certificate")
	}
	der := harness.server.TLSConfig.Certificates[0].Certificate[0]
	pool := eventsCertPool(t, der)
	conn, err := tls.Dial("tcp", addr, &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12})
	if err != nil {
		t.Fatalf("tls.Dial: %v", err)
	}
	certs := conn.ConnectionState().PeerCertificates
	_ = conn.Close()
	if len(certs) == 0 {
		t.Fatal("harness presented no TLS certificate")
	}
	cert := certs[0]
	publicKey, ok := cert.PublicKey.(*ecdsa.PublicKey)
	if !ok || publicKey.Curve != elliptic.P256() {
		t.Fatalf("harness TLS public key = %T/%v, want ECDSA P-256", cert.PublicKey, publicKey)
	}
	validity := cert.NotAfter.Sub(cert.NotBefore)
	if validity < 9*time.Minute+50*time.Second || validity > 10*time.Minute+10*time.Second {
		t.Fatalf("ephemeral cert validity = %s, want ~10m", validity)
	}
	now := time.Now()
	if cert.NotAfter.Before(now.Add(9*time.Minute)) || cert.NotAfter.After(now.Add(11*time.Minute)) {
		t.Fatalf("cert NotAfter=%s not ~10m from now=%s", cert.NotAfter, now)
	}

	client := eventsTLSClient(pool)
	wrongPath := "https://" + addr + "/wrong"
	body := []byte(`{"type":"verification","challenge":"nonce"}`)
	timestamp := strconv.FormatInt(time.Now().Unix(), 10)
	status, _, err := eventsSendWebhook(client, wrongPath, "msg_wrong", timestamp,
		eventsStandardSignature(key, "msg_wrong", timestamp, body), true, body)
	if err != nil || status != http.StatusNotFound {
		t.Fatalf("wrong path status=%d err=%v, want 404", status, err)
	}
	if snapshot := harness.snapshot(); snapshot.challengeReceived || snapshot.challengeVerified {
		t.Fatalf("wrong path mutated harness state: %+v", snapshot)
	}

	getReq, err := http.NewRequest(http.MethodGet, harness.callbackURL, nil)
	if err != nil {
		t.Fatal(err)
	}
	getResp, err := client.Do(getReq)
	if err != nil {
		t.Fatalf("GET harness: %v", err)
	}
	_, _ = io.Copy(io.Discard, getResp.Body)
	_ = getResp.Body.Close()
	if getResp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("GET status = %d, want 405", getResp.StatusCode)
	}

	oversized := bytes.Repeat([]byte("a"), webhookMaxBodyBytes+1)
	status, _, err = eventsSendWebhook(client, harness.callbackURL, "msg_big", timestamp, "", false, oversized)
	if err != nil || status != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized status=%d err=%v, want 413", status, err)
	}

	status, _, err = eventsSendWebhook(client, harness.callbackURL, "msg_bad", timestamp, "", false, []byte("{"))
	if err != nil || status != http.StatusBadRequest {
		t.Fatalf("invalid JSON status=%d err=%v, want 400", status, err)
	}

	status, responseBody, err := eventsSendChallenge(client, harness.callbackURL, harness.secret, "valid")
	if err != nil || status != http.StatusOK {
		t.Fatalf("valid challenge status=%d body=%q err=%v", status, responseBody, err)
	}
	snapshot := harness.snapshot()
	if !snapshot.challengeReceived || !snapshot.challengeVerified {
		t.Fatalf("valid challenge not recorded: %+v", snapshot)
	}
}

func TestEventsWebhookHarnessRequestCap(t *testing.T) {
	harness, err := startWebhookHarness(webhookHarnessConfig{
		ListenAddr:  "127.0.0.1:0",
		CallbackURL: "https://127.0.0.1:0",
	})
	if err != nil {
		t.Fatalf("startWebhookHarness: %v", err)
	}
	t.Cleanup(func() { harness.shutdown(context.Background()) })
	der := harness.server.TLSConfig.Certificates[0].Certificate[0]
	client := eventsTLSClient(eventsCertPool(t, der))
	url := harness.callbackURL
	for i := 0; i < webhookMaxRequests; i++ {
		resp, err := client.Post(url, "application/json", strings.NewReader("{}"))
		if err != nil {
			t.Fatalf("request %d: %v", i+1, err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest && resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("request %d status = %d, want handled 400/401", i+1, resp.StatusCode)
		}
	}
	resp, err := client.Post(url, "application/json", strings.NewReader("{}"))
	if err != nil {
		t.Fatalf("request over cap: %v", err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("request over cap status = %d, want 429", resp.StatusCode)
	}
}

func TestEventsWebhookHarnessShutdownIgnoresCanceledContext(t *testing.T) {
	harness, err := startWebhookHarness(webhookHarnessConfig{
		ListenAddr:  "127.0.0.1:0",
		CallbackURL: "https://127.0.0.1:0",
	})
	if err != nil {
		t.Fatalf("startWebhookHarness: %v", err)
	}
	addr := harness.listener.Addr().String()
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	start := time.Now()
	harness.shutdown(canceled)
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("shutdown with canceled ctx took %s", elapsed)
	}
	harness.shutdown(context.Background())
	conn, err := net.DialTimeout("tcp", addr, 250*time.Millisecond)
	if err == nil {
		_ = conn.Close()
		t.Fatal("listener still accepting connections after shutdown")
	}
}

func TestEventsWebhookHarnessCertificateErrors(t *testing.T) {
	if _, err := startWebhookHarness(webhookHarnessConfig{
		ListenAddr:  "127.0.0.1:0",
		CallbackURL: "https://127.0.0.1:0",
		TLSCertFile: "missing-cert.pem",
		TLSKeyFile:  "missing-key.pem",
	}); err == nil || !strings.Contains(err.Error(), "load webhook TLS certificate") {
		t.Fatalf("missing cert error = %v", err)
	}
	if _, err := startWebhookHarness(webhookHarnessConfig{
		ListenAddr:  "127.0.0.1:0",
		CallbackURL: "http://127.0.0.1:0",
	}); err == nil || !strings.Contains(err.Error(), "https") {
		t.Fatalf("non-https callback error = %v", err)
	}
}

func TestEventsHarnessUnsignedChallengeAccepted(t *testing.T) {
	fixture := newEventsHarnessFixture(t, eventsHarnessFixtureBehavior{
		challengeMode: "unsigned",
		eventMode:     "valid",
	})
	result := CheckEventsAndWebhooks(fixture.checkContext(true, ""))
	if result.Status != StatusCompleted || len(result.Findings) != 0 {
		t.Fatalf("unsigned challenge result = %+v", result)
	}
	_, _, _, challengeStatus, eventStatus, challengeEcho, _, _ := fixture.state()
	if challengeStatus != http.StatusOK ||
		!bytes.Contains(challengeEcho, []byte("telltale-challenge-nonce")) {
		t.Fatalf("unsigned challenge status=%d echo=%q", challengeStatus, string(challengeEcho))
	}
	if eventStatus != http.StatusNoContent {
		t.Fatalf("event status = %d, want 204", eventStatus)
	}
}

func TestEventsCatalogAndDefaultSchedule(t *testing.T) {
	catalogCases := []struct {
		id       string
		checkID  string
		severity model.Severity
		cwe      []string
	}{
		{findingEventProtocolDrift, "EVT-01", model.Medium, []string{"CWE-755"}},
		{findingEventWebhookSSRFOrHTTP, "EVT-02", model.Critical, []string{"CWE-918", "CWE-319"}},
		{findingEventWebhookSignatureWeak, "EVT-03", model.High, []string{"CWE-345", "CWE-347"}},
		{findingEventWebhookReplayOrTTL, "EVT-03", model.Medium, []string{"CWE-294", "CWE-400"}},
	}
	for _, tc := range catalogCases {
		entry, ok := findingCatalog[tc.id]
		if !ok {
			t.Fatalf("catalog missing %s", tc.id)
		}
		if entry.CheckID != tc.checkID || entry.Severity != tc.severity ||
			entry.Family != model.FamilyExtensionSec ||
			!slices.Equal(entry.CWE, tc.cwe) ||
			!slices.Equal(entry.OWASP, []string{"MCP07"}) ||
			!slices.Equal(entry.SpecRefs, []string{"SEP-3415"}) ||
			entry.NormativeLevel != model.NormativeMUST ||
			entry.Title == "" || entry.Summary == "" || entry.Remediation == "" {
			t.Fatalf("unexpected catalog entry for %s: %+v", tc.id, entry)
		}
	}

	var eventChecks []Check
	for _, check := range DefaultChecks() {
		if check.CheckID == "EVT-01" {
			eventChecks = append(eventChecks, check)
		}
	}
	if len(eventChecks) != 1 {
		t.Fatalf("EVT-01 checks in default schedule = %d, want 1", len(eventChecks))
	}
	check := eventChecks[0]
	if check.Name != "events-webhooks" || !check.RequiresDiscovery || check.RequiresOptIn ||
		check.Run == nil {
		t.Fatalf("unexpected events check registration: %+v", check)
	}
}

func TestEventsHarnessUnsignedMissingWebhookIDFlagsBoth(t *testing.T) {
	fixture := newEventsHarnessFixture(t, eventsHarnessFixtureBehavior{
		challengeMode: "valid",
		eventMode:     "unsigned_no_id",
	})
	result := CheckEventsAndWebhooks(fixture.checkContext(true, ""))
	if result.Status != StatusCompleted {
		t.Fatalf("status=%s detail=%q", result.Status, result.Detail)
	}
	if sig := findingsByID(result.Findings, findingEventWebhookSignatureWeak); len(sig) != 1 {
		t.Fatalf("signature findings = %d, want 1: %+v", len(sig), result.Findings)
	}
	if replay := findingsByID(result.Findings, findingEventWebhookReplayOrTTL); len(replay) != 1 {
		t.Fatalf("replay findings = %d, want 1: %+v", len(replay), result.Findings)
	}
}

func TestEventsHarnessTimeoutAwaitsUnsubscribeAndPreservesSecrets(t *testing.T) {
	certDER, certFile, keyFile := eventsWriteTestCertFiles(t, "127.0.0.1")
	pool := eventsCertPool(t, certDER)
	var unsubscribed atomic.Bool
	var unsubscribeOnce sync.Once
	unsubscribeStarted := make(chan struct{})
	releaseUnsubscribe := make(chan struct{})
	var capturedSecret string
	var secretMu sync.Mutex
	server := newEventsTestServer(t, func(w http.ResponseWriter, req eventsTestRequest) {
		switch req.Method {
		case "server/discover":
			eventsWriteRPCResult(w, http.StatusOK, map[string]any{
				"protocolVersion": string(model.Era20260728),
				"capabilities": map[string]any{
					"extensions": map[string]any{eventsExtensionKey: map[string]any{}},
				},
			})
		case "events/list":
			eventsWriteRPCResult(w, http.StatusOK, map[string]any{
				"resultType": "complete",
				"events":     []any{map[string]any{"name": "incident.created", "delivery": []string{"webhook"}}},
			})
		case "events/subscribe":
			headerName := req.Header.Get("Mcp-Name")
			if headerName != eventsParamString(req, "name") {
				eventsWriteRPCError(w, http.StatusBadRequest, rawprobe.ErrCodeHeaderMismatch, "header mismatch")
				return
			}
			deliveryURL := eventsParamDelivery(req, "url")
			if !strings.Contains(deliveryURL, webhookPathPrefix) {
				eventsWriteRPCError(w, http.StatusBadRequest, -32602, "rejected")
				return
			}
			secret := eventsParamDelivery(req, "secret")
			secretMu.Lock()
			capturedSecret = secret
			secretMu.Unlock()
			_, _, _ = eventsSendChallenge(eventsTLSClient(pool), deliveryURL, secret, "valid")
			// Never deliver an event so harness.waitForEvent waits until budget expiration.
			eventsWriteRPCResult(w, http.StatusOK, map[string]any{
				"resultType":    "complete",
				"id":            "sub_timeout",
				"refreshBefore": time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
			})
		case "events/unsubscribe":
			unsubscribeOnce.Do(func() { close(unsubscribeStarted) })
			<-releaseUnsubscribe
			unsubscribed.Store(true)
			eventsWriteRPCResult(w, http.StatusOK, map[string]any{"resultType": "complete"})
		}
	})
	transport, ok := server.server.Client().Transport.(*http.Transport)
	if !ok || transport.TLSClientConfig == nil {
		t.Fatal("test server missing TLS config")
	}
	type runOutcome struct {
		result *Result
		err    error
	}
	runDone := make(chan runOutcome, 1)
	go func() {
		result, err := Run(context.Background(), Config{
			TargetURL:          server.server.URL + "/mcp",
			Endpoint:           server.server.URL + "/mcp",
			Era:                "auto",
			ActiveConformance:  true,
			AllowPrivateTarget: true,
			RequestTimeout:     2 * time.Second,
			ProbeBudget:        600 * time.Millisecond,
			TLSConfig:          transport.TLSClientConfig.Clone(),
			WebhookListen:      "127.0.0.1:0",
			WebhookCallbackURL: "https://127.0.0.1:0",
			WebhookTLSCert:     certFile,
			WebhookTLSKey:      keyFile,
			Checks: []Check{{
				Name:              "events-webhooks",
				CheckID:           "EVT-01",
				RequiresDiscovery: true,
				Run:               CheckEventsAndWebhooks,
			}},
			Policy: model.Policy{FailOn: "high", Strict: true},
		})
		runDone <- runOutcome{result: result, err: err}
	}()
	select {
	case <-unsubscribeStarted:
	case outcome := <-runDone:
		t.Fatalf("Run returned before deferred events/unsubscribe started: result=%+v err=%v", outcome.result, outcome.err)
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for deferred events/unsubscribe")
	}
	select {
	case outcome := <-runDone:
		t.Fatalf("Run returned before deferred events/unsubscribe completed: result=%+v err=%v", outcome.result, outcome.err)
	default:
	}
	close(releaseUnsubscribe)
	outcome := <-runDone
	if outcome.err != nil {
		t.Fatalf("Run: %v", outcome.err)
	}
	result := outcome.result
	if !unsubscribed.Load() {
		t.Fatal("Run returned before deferred events/unsubscribe completed")
	}
	secretMu.Lock()
	secret := capturedSecret
	secretMu.Unlock()
	if secret == "" || !slices.Contains(result.RedactionSecrets, secret) {
		t.Fatalf("budget timeout dropped webhook secret %q from %q", secret, result.RedactionSecrets)
	}
}
