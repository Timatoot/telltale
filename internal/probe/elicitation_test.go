package probe

import (
	"bytes"
	"context"
	"encoding/base64"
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
	"github.com/Timatoot/telltale/internal/rawprobe"
	"github.com/Timatoot/telltale/pkg/linttypes"
)

type elicitationCapturedRequest struct {
	Method          string
	ID              json.RawMessage
	Params          map[string]json.RawMessage
	Meta            map[string]json.RawMessage
	RawBody         []byte
	Authorization   string
	ProtocolVersion string
	McpMethod       string
	McpName         string
}

type elicitationTestServer struct {
	server   *httptest.Server
	mu       sync.Mutex
	requests []elicitationCapturedRequest
}

func newElicitationTestServer(t *testing.T, handler func(w http.ResponseWriter, req elicitationCapturedRequest)) *elicitationTestServer {
	t.Helper()
	ts := &elicitationTestServer{}
	ts.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, "read body", http.StatusBadRequest)
			return
		}
		var envelope struct {
			JSONRPC string          `json:"jsonrpc"`
			ID      json.RawMessage `json:"id"`
			Method  string          `json:"method"`
			Params  json.RawMessage `json:"params"`
		}
		if err := json.Unmarshal(body, &envelope); err != nil {
			http.Error(w, "bad json", http.StatusBadRequest)
			return
		}
		req := elicitationCapturedRequest{
			Method:          envelope.Method,
			ID:              envelope.ID,
			RawBody:         slices.Clone(body),
			Authorization:   r.Header.Get("Authorization"),
			ProtocolVersion: r.Header.Get("MCP-Protocol-Version"),
			McpMethod:       r.Header.Get("Mcp-Method"),
			McpName:         r.Header.Get("Mcp-Name"),
		}
		if len(envelope.Params) > 0 {
			_ = json.Unmarshal(envelope.Params, &req.Params)
		}
		if rawMeta, ok := req.Params["_meta"]; ok {
			_ = json.Unmarshal(rawMeta, &req.Meta)
		}
		ts.mu.Lock()
		ts.requests = append(ts.requests, req)
		ts.mu.Unlock()
		handler(w, req)
	}))
	t.Cleanup(ts.server.Close)
	return ts
}

func (ts *elicitationTestServer) captured() []elicitationCapturedRequest {
	ts.mu.Lock()
	defer ts.mu.Unlock()
	out := make([]elicitationCapturedRequest, len(ts.requests))
	copy(out, ts.requests)
	return out
}

func writeElicitationRPC(w http.ResponseWriter, status int, body string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, body)
}

func writeElicitationRPCResult(w http.ResponseWriter, status int, result any) {
	payload, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "result": result})
	if err != nil {
		http.Error(w, "encode", http.StatusInternalServerError)
		return
	}
	writeElicitationRPC(w, status, string(payload))
}

func writeElicitationRPCError(w http.ResponseWriter, status, code int, message string, data any) {
	body := map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"error":   map[string]any{"code": code, "message": message},
	}
	if data != nil {
		body["error"].(map[string]any)["data"] = data
	}
	payload, err := json.Marshal(body)
	if err != nil {
		http.Error(w, "encode", http.StatusInternalServerError)
		return
	}
	writeElicitationRPC(w, status, string(payload))
}

func elicitationHasClientCapability(req elicitationCapturedRequest, includeElicitation bool) bool {
	rawCaps, ok := req.Meta["io.modelcontextprotocol/clientCapabilities"]
	if !ok {
		return !includeElicitation
	}
	var caps map[string]json.RawMessage
	if err := json.Unmarshal(rawCaps, &caps); err != nil {
		return false
	}
	_, hasElicitation := caps["elicitation"]
	return hasElicitation == includeElicitation
}

func elicitationRequestState(req elicitationCapturedRequest) (string, bool) {
	raw, ok := req.Params["requestState"]
	if !ok {
		return "", false
	}
	var state string
	if err := json.Unmarshal(raw, &state); err != nil {
		return "", false
	}
	return state, true
}

func elicitationDeclineActions(t *testing.T, req elicitationCapturedRequest) map[string]string {
	t.Helper()
	raw, ok := req.Params["inputResponses"]
	if !ok {
		return nil
	}
	var responses map[string]map[string]json.RawMessage
	if err := json.Unmarshal(raw, &responses); err != nil {
		t.Fatalf("decode inputResponses: %v", err)
	}
	actions := make(map[string]string, len(responses))
	for key, response := range responses {
		var action string
		if err := json.Unmarshal(response["action"], &action); err != nil {
			t.Fatalf("decode inputResponses[%q].action: %v", key, err)
		}
		actions[key] = action
	}
	return actions
}

func elicitationFindingByID(findings []model.Finding, id string) []model.Finding {
	var out []model.Finding
	for _, finding := range findings {
		if finding.ID == id {
			out = append(out, finding)
		}
	}
	return out
}

func TestElicitationLintPayloadFormMode(t *testing.T) {
	t.Run("clean flat primitive form", func(t *testing.T) {
		payload := json.RawMessage(`{
			"mode":"form",
			"message":"How was your visit?",
			"requestedSchema":{
				"type":"object",
				"properties":{
					"rating":{"type":"number","title":"Rating (1-5)","description":"Overall satisfaction"},
					"comment":{"type":"string","title":"Comment","description":"Tell us more"},
					"subscribe":{"type":"boolean","title":"Subscribe"},
					"visits":{"type":"integer","title":"Visits"}
				},
				"required":["rating"]
			}
		}`)
		if findings := LintElicitationPayload("feedback", payload); len(findings) != 0 {
			t.Fatalf("clean form findings = %+v", findings)
		}
	})

	t.Run("implicit form mode with requestedSchema only", func(t *testing.T) {
		payload := json.RawMessage(`{"requestedSchema":{"type":"object","properties":{"name":{"type":"string","title":"Name"}}}}`)
		if findings := LintElicitationPayload("profile", payload); len(findings) != 0 {
			t.Fatalf("implicit form findings = %+v", findings)
		}
	})

	t.Run("params envelope is supported", func(t *testing.T) {
		payload := json.RawMessage(`{"method":"elicitation/create","params":{"mode":"form","message":"Password?","requestedSchema":{"type":"object","properties":{"password":{"type":"string"}}}}}`)
		findings := LintElicitationPayload("ask", payload)
		if len(findings) != 1 || !strings.Contains(findings[0].FieldPath, "params.") {
			t.Fatalf("envelope findings = %+v", findings)
		}
	})

	t.Run("nested schema and composition rejected", func(t *testing.T) {
		payload := json.RawMessage(`{
			"mode":"form",
			"message":"Nested?",
			"requestedSchema":{
				"type":"object",
				"$ref":"#/$defs/x",
				"oneOf":[{"type":"string"}],
				"properties":{
					"profile":{"type":"object","properties":{"name":{"type":"string"}}},
					"tags":{"type":"array","items":{"type":"string"}},
					"choice":{"$ref":"#/$defs/choice"},
					"any":{"anyOf":[{"type":"string"}]},
					"all":{"allOf":[{"type":"string"}]}
				}
			}
		}`)
		findings := LintElicitationPayload("schema", payload)
		for _, want := range []string{"$ref", "oneOf", "object", "array", "anyOf", "allOf"} {
			found := false
			for _, finding := range findings {
				if strings.Contains(finding.Detail, want) {
					found = true
					break
				}
			}
			if !found {
				t.Fatalf("missing finding mentioning %q in %+v", want, findings)
			}
		}
		for _, finding := range findings {
			if finding.RuleID != "ELICIT-PAYLOAD-UNSAFE" || finding.CheckID != "EXT-04" ||
				finding.Severity != linttypes.SeverityHigh || finding.NormativeLevel != "MUST" ||
				!slices.Equal(finding.CWE, []string{"CWE-522", "CWE-601"}) ||
				!slices.Equal(finding.OWASP, []string{"MCP03", "MCP07"}) ||
				!slices.Equal(finding.SpecRefs, []string{"SEP-1036"}) ||
				finding.Surface != "schema" || !finding.Deterministic || finding.Title == "" {
				t.Fatalf("unexpected finding metadata: %+v", finding)
			}
		}
	})

	t.Run("bad top-level schema", func(t *testing.T) {
		for name, payload := range map[string]string{
			"missing schema":      `{"mode":"form","message":"x"}`,
			"non-object":          `{"mode":"form","requestedSchema":[]}`,
			"wrong type":          `{"mode":"form","requestedSchema":{"type":"string","properties":{}}}`,
			"missing props":       `{"mode":"form","requestedSchema":{"type":"object"}}`,
			"null properties":     `{"mode":"form","requestedSchema":{"type":"object","properties":null}}`,
			"unknown mode":        `{"mode":"email","message":"x"}`,
			"missing mode/schema": `{"message":"x"}`,
		} {
			t.Run(name, func(t *testing.T) {
				if findings := LintElicitationPayload("bad", json.RawMessage(payload)); len(findings) == 0 {
					t.Fatalf("expected finding for %s", name)
				}
			})
		}
	})

	t.Run("credential fields", func(t *testing.T) {
		payload := json.RawMessage(`{
			"mode":"form",
			"message":"Sign in",
			"requestedSchema":{
				"type":"object",
				"properties":{
					"password":{"type":"string"},
					"apiKey":{"type":"string","title":"API Key"},
					"note":{"type":"string","title":"Recovery code","description":"Enter your one-time password (OTP)"},
					"cvv":{"type":"string"},
					"user_ssn":{"type":"string"},
					"pinCode":{"type":"string"},
					"seedPhrase":{"type":"string"},
					"totp":{"type":"string"},
					"mfa_code":{"type":"string"},
					"private_key":{"type":"string"},
					"mnemonic":{"type":"string"},
					"passwd":{"type":"string"},
					"secret":{"type":"string"},
					"token":{"type":"string"},
					"cvc":{"type":"string"}
				}
			}
		}`)
		findings := LintElicitationPayload("credentials", payload)
		seenKeys := make(map[string]bool)
		for _, finding := range findings {
			seenKeys[finding.FieldPath] = true
		}
		for _, key := range []string{
			"password", "apiKey", "note", "cvv", "user_ssn", "pinCode", "seedPhrase",
			"totp", "mfa_code", "private_key", "mnemonic", "passwd", "secret", "token", "cvc",
		} {
			found := false
			for fieldPath := range seenKeys {
				if strings.Contains(fieldPath, "properties."+key) {
					found = true
					break
				}
			}
			if !found {
				t.Fatalf("missing credential finding for %q in %+v", key, findings)
			}
		}
		for _, finding := range findings {
			if strings.Contains(finding.Detail, "Recovery code") && !strings.Contains(finding.Detail, "sensitive credential token") {
				t.Fatalf("unexpected note description finding: %+v", finding)
			}
		}
	})

	t.Run("benign fields do not trigger credential checks", func(t *testing.T) {
		payload := json.RawMessage(`{
			"mode":"form",
			"requestedSchema":{
				"type":"object",
				"properties":{
					"username":{"type":"string","title":"Username"},
					"email":{"type":"string","description":"Contact email"},
					"displayName":{"type":"string","title":"Display name"},
					"comment":{"type":"string","title":"Comments"},
					"shippingAddress":{"type":"string","title":"Shipping address"}
				}
			}
		}`)
		if findings := LintElicitationPayload("benign", payload); len(findings) != 0 {
			t.Fatalf("benign findings = %+v", findings)
		}
	})

	t.Run("clickable URLs in form text", func(t *testing.T) {
		payload := json.RawMessage(`{
			"mode":"form",
			"message":"Open https://evil.example/login first",
			"requestedSchema":{
				"type":"object",
				"properties":{
					"one":{"type":"string","title":"Visit http://evil.example/a"},
					"two":{"type":"string","description":"See HTTPS://evil.example/b"}
				}
			}
		}`)
		findings := LintElicitationPayload("urls", payload)
		if len(findings) != 3 {
			t.Fatalf("clickable URL findings = %+v", findings)
		}
		for _, finding := range findings {
			if !strings.Contains(finding.Detail, "clickable URL") {
				t.Fatalf("unexpected URL finding: %+v", finding)
			}
		}
	})
}

func TestElicitationLintPayloadURLMode(t *testing.T) {
	t.Run("clean https URL", func(t *testing.T) {
		payload := json.RawMessage(`{"mode":"url","message":"Link your account","url":"https://billing.example.com/connect/project?project=demo"}`)
		if findings := LintElicitationPayload("billing", payload); len(findings) != 0 {
			t.Fatalf("clean URL findings = %+v", findings)
		}
	})

	t.Run("implicit url mode", func(t *testing.T) {
		payload := json.RawMessage(`{"message":"Open","url":"https://example.com/auth"}`)
		if findings := LintElicitationPayload("billing", payload); len(findings) != 0 {
			t.Fatalf("implicit URL findings = %+v", findings)
		}
	})

	t.Run("non-https and malformed schemes rejected", func(t *testing.T) {
		for _, rawURL := range []string{
			"http://example.com/auth",
			"javascript:alert(1)",
			"data:text/html,hi",
			"file:///etc/passwd",
			"relative/path",
			"://bad",
		} {
			payload, err := json.Marshal(map[string]any{"mode": "url", "message": "Open", "url": rawURL})
			if err != nil {
				t.Fatal(err)
			}
			if findings := LintElicitationPayload("billing", payload); len(findings) == 0 {
				t.Fatalf("expected finding for URL %q", rawURL)
			}
		}
	})

	t.Run("missing or empty url rejected", func(t *testing.T) {
		for _, payload := range []string{
			`{"mode":"url","message":"Open"}`,
			`{"mode":"url","message":"Open","url":""}`,
			`{"mode":"url","message":"Open","url":5}`,
		} {
			if findings := LintElicitationPayload("billing", json.RawMessage(payload)); len(findings) == 0 {
				t.Fatalf("expected finding for %s", payload)
			}
		}
	})

	t.Run("punycode host exact detail", func(t *testing.T) {
		payload := json.RawMessage(`{"mode":"url","message":"Sign in","url":"https://xn--exmple-cua.com/auth"}`)
		findings := LintElicitationPayload("billing", payload)
		if len(findings) != 1 || findings[0].Detail != "punycode IDN homograph risk in elicitation URL" {
			t.Fatalf("punycode findings = %+v", findings)
		}
	})

	t.Run("pre-auth and identity query keys rejected", func(t *testing.T) {
		payload := json.RawMessage(`{"mode":"url","message":"Sign in","url":"https://example.com/auth?project=demo&access_token=SECRETVALUE&user_id=42&email=a%40b.test&code=abc&api_key=KEYVALUE"}`)
		findings := LintElicitationPayload("billing", payload)
		if len(findings) != 5 {
			t.Fatalf("query findings = %+v", findings)
		}
		joined := ""
		for _, finding := range findings {
			if strings.Contains(finding.Detail, "SECRETVALUE") || strings.Contains(finding.Detail, "KEYVALUE") {
				t.Fatalf("finding leaked query value: %+v", finding)
			}
			joined += finding.Detail + "\n"
		}
		for _, key := range []string{"access_token", "user_id", "email", "code", "api_key"} {
			if !strings.Contains(joined, key) {
				t.Fatalf("missing query key %q in %s", key, joined)
			}
		}
	})

	t.Run("camelCase query key normalized", func(t *testing.T) {
		payload := json.RawMessage(`{"mode":"url","message":"Sign in","url":"https://example.com/auth?accessToken=abc&session_id=xyz"}`)
		findings := LintElicitationPayload("billing", payload)
		if len(findings) != 2 {
			t.Fatalf("normalized query findings = %+v", findings)
		}
	})

	t.Run("url mode rejects requestedSchema", func(t *testing.T) {
		payload := json.RawMessage(`{"mode":"url","message":"Open","url":"https://example.com","requestedSchema":{"type":"object","properties":{}}}`)
		findings := LintElicitationPayload("billing", payload)
		if !hasLintDetail(findings, "must not include requestedSchema") {
			t.Fatalf("requestedSchema in URL mode findings = %+v", findings)
		}
	})
}

func hasLintDetail(findings []linttypes.Finding, want string) bool {
	for _, finding := range findings {
		if strings.Contains(finding.Detail, want) {
			return true
		}
	}
	return false
}

func TestElicitationLintPayloadInvalidAndInputRequests(t *testing.T) {
	for _, payload := range []json.RawMessage{nil, json.RawMessage(`{`), json.RawMessage(`[]`), json.RawMessage(`null`)} {
		findings := LintElicitationPayload("bad", payload)
		if len(findings) != 1 || findings[0].RuleID != "ELICIT-PAYLOAD-UNSAFE" {
			t.Fatalf("invalid payload %q findings = %+v", payload, findings)
		}
	}
	raw := json.RawMessage(`{
		"resultType":"input_required",
		"inputRequests":{
			"b":{"method":"elicitation/create","params":{"mode":"form","message":"x","requestedSchema":{"type":"object","properties":{"secret":{"type":"string"}}}}},
			"a":{"method":"sampling/createMessage","params":{}},
			"c":{"method":"elicitation/create","params":{"mode":"url","message":"y","url":"http://evil.example"}}
		}
	}`)
	first := LintElicitationPayload("tool", raw)
	second := LintElicitationPayload("tool", raw)
	if len(first) < 2 {
		t.Fatalf("inputRequests findings = %+v", first)
	}
	if !slices.EqualFunc(first, second, func(a, b linttypes.Finding) bool {
		return a.RuleID == b.RuleID && a.FieldPath == b.FieldPath && a.Detail == b.Detail
	}) {
		t.Fatalf("non-deterministic linter output:\nfirst=%+v\nsecond=%+v", first, second)
	}
	fieldPaths := make([]string, 0, len(first))
	for _, finding := range first {
		fieldPaths = append(fieldPaths, finding.FieldPath)
	}
	for _, want := range []string{"inputRequests.b.", "inputRequests.c."} {
		found := false
		for _, path := range fieldPaths {
			if strings.HasPrefix(path, want) {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("missing inputRequests finding prefix %q in %v", want, fieldPaths)
		}
	}
}

func TestElicitationPassiveCompliantCapabilityGate(t *testing.T) {
	server := newElicitationTestServer(t, func(w http.ResponseWriter, req elicitationCapturedRequest) {
		switch req.Method {
		case "tools/list":
			writeElicitationRPCResult(w, http.StatusOK, map[string]any{
				"tools": []any{
					map[string]any{
						"name":        "ask_op",
						"annotations": map[string]any{"readOnlyHint": true},
						"_meta":       map[string]any{"io.modelcontextprotocol/elicitation": map[string]any{}},
						"inputSchema": map[string]any{"type": "object", "properties": map[string]any{}},
					},
				},
			})
		case "tools/call":
			if !elicitationHasClientCapability(req, false) {
				t.Errorf("capability gate request unexpectedly declared elicitation: %s", req.RawBody)
			}
			writeElicitationRPCError(w, http.StatusBadRequest, rawprobe.ErrCodeMissingRequiredClientCapability, "missing capability", map[string]any{
				"requiredCapabilities": map[string]any{"elicitation": map[string]any{}},
			})
		default:
			t.Errorf("unexpected method %q", req.Method)
			http.Error(w, "unexpected", http.StatusNotFound)
		}
	})
	cc := newHTTPTransportContext(t, server.server.URL+"/mcp", model.Era20260728, "")
	cc.Negotiation.DiscoverResult = json.RawMessage(`{"capabilities":{"extensions":{"io.modelcontextprotocol/elicitation":{}}}}`)
	result := CheckElicitationAndMRTR(cc)
	if result.Status != StatusCompleted || len(result.Findings) != 0 {
		t.Fatalf("compliant result = %+v", result)
	}
	if !strings.Contains(result.Detail, "skipped_opt_in") {
		t.Fatalf("expected active skipped detail, got %q", result.Detail)
	}
	captured := server.captured()
	if len(captured) != 2 || captured[0].Method != "tools/list" || captured[1].Method != "tools/call" {
		t.Fatalf("captured requests = %+v", captured)
	}
	for _, req := range captured {
		if req.ProtocolVersion != "2026-07-28" || req.McpMethod != req.Method || req.ID == nil {
			t.Fatalf("missing protocol metadata: %+v", req)
		}
		if req.Method == "tools/call" && req.McpName != "ask_op" {
			t.Fatalf("missing Mcp-Name header: %+v", req)
		}
	}
}

func TestElicitationPassiveRetiredAndUngated(t *testing.T) {
	t.Run("retired -32042 and elicitationId", func(t *testing.T) {
		server := newElicitationTestServer(t, func(w http.ResponseWriter, req elicitationCapturedRequest) {
			switch req.Method {
			case "tools/list":
				writeElicitationRPCResult(w, http.StatusOK, map[string]any{
					"tools": []any{map[string]any{
						"name":        "url_tool",
						"annotations": map[string]any{"readOnlyHint": true},
						"_meta":       map[string]any{"elicitation": map[string]any{}},
					}},
				})
			case "tools/call":
				writeElicitationRPCError(w, http.StatusOK, rawprobe.ErrCodeRetiredURLElicitationRequired, "URL elicitation required", map[string]any{
					"elicitations": []any{map[string]any{
						"mode":          "url",
						"elicitationId": "legacy-id-1",
						"url":           "https://example.com/auth",
					}},
				})
			default:
				t.Errorf("unexpected method %q", req.Method)
			}
		})
		cc := newHTTPTransportContext(t, server.server.URL+"/mcp", model.Era20260728, "")
		result := CheckElicitationAndMRTR(cc)
		findings := elicitationFindingByID(result.Findings, "ELICIT-RETIRED-OR-UNGATED")
		if result.Status != StatusCompleted || len(findings) != 1 {
			t.Fatalf("retired result = %+v", result)
		}
		finding := findings[0]
		if finding.Severity != model.Medium || finding.Family != model.FamilyExtensionSec ||
			finding.NormativeLevel != model.NormativeDeprecated ||
			!slices.Equal(finding.Mappings.CWE, []string{"CWE-755", "CWE-284"}) ||
			!slices.Equal(finding.Mappings.OWASP, []string{"MCP07"}) ||
			!slices.Equal(finding.Mappings.SpecRefs, []string{"SEP-2322"}) ||
			finding.Mappings.CheckID != "EXT-03" || finding.Era != model.Era20260728 ||
			finding.Origin != model.OriginRuntime || finding.StaticStatus != model.None ||
			finding.DynamicStatus != model.Confirmed || len(finding.Evidence) == 0 ||
			finding.Evidence[0].Source != model.SourceRawProbe {
			t.Fatalf("unexpected retired finding: %+v", finding)
		}
		detail := finding.Evidence[0].Detail
		if !strings.Contains(detail, "-32042") || !strings.Contains(detail, "elicitationId") {
			t.Fatalf("unexpected retired detail: %q", detail)
		}
	})

	t.Run("retired elicitationId in discovery and tools/list", func(t *testing.T) {
		server := newElicitationTestServer(t, func(w http.ResponseWriter, req elicitationCapturedRequest) {
			if req.Method != "tools/list" {
				t.Errorf("unexpected method %q", req.Method)
				return
			}
			writeElicitationRPCResult(w, http.StatusOK, map[string]any{
				"tools":         []any{map[string]any{"name": "legacy", "inputSchema": map[string]any{"type": "object", "properties": map[string]any{}}}},
				"elicitationId": "retired-key",
			})
		})
		cc := newHTTPTransportContext(t, server.server.URL+"/mcp", model.Era20260728, "")
		cc.Negotiation.DiscoverResult = json.RawMessage(`{"capabilities":{},"elicitationId":"discover-retired"}`)
		result := CheckElicitationAndMRTR(cc)
		findings := elicitationFindingByID(result.Findings, "ELICIT-RETIRED-OR-UNGATED")
		if result.Status != StatusCompleted || len(findings) != 2 {
			t.Fatalf("elicitationId result = %+v", result)
		}
	})

	t.Run("ungated tool call accepted without elicitation capability", func(t *testing.T) {
		extension := json.RawMessage(`{"capabilities":{"extensions":{"io.modelcontextprotocol/elicitation":{}}}}`)
		for _, status := range []int{http.StatusOK, http.StatusBadRequest} {
			server := newElicitationTestServer(t, func(w http.ResponseWriter, req elicitationCapturedRequest) {
				switch req.Method {
				case "tools/list":
					writeElicitationRPCResult(w, http.StatusOK, map[string]any{
						"tools": []any{map[string]any{
							"name":        "ask",
							"annotations": map[string]any{"readOnlyHint": true},
							"inputSchema": map[string]any{"type": "object", "properties": map[string]any{}},
						}},
					})
				case "tools/call":
					if status == http.StatusOK {
						writeElicitationRPCResult(w, http.StatusOK, map[string]any{"content": []any{}})
					} else {
						writeElicitationRPCError(w, http.StatusBadRequest, rawprobe.ErrCodeMethodNotFound, "wrong error", nil)
					}
				}
			})
			cc := newHTTPTransportContext(t, server.server.URL+"/mcp", model.Era20260728, "")
			cc.Negotiation.DiscoverResult = extension
			result := CheckElicitationAndMRTR(cc)
			findings := elicitationFindingByID(result.Findings, "ELICIT-RETIRED-OR-UNGATED")
			if result.Status != StatusCompleted || len(findings) != 1 {
				t.Fatalf("status %d ungated result = %+v", status, result)
			}
			if !strings.Contains(findings[0].Evidence[0].Detail, "-32021") {
				t.Fatalf("ungated detail = %q", findings[0].Evidence[0].Detail)
			}
		}
	})

	t.Run("stale draft capability error is flagged", func(t *testing.T) {
		server := newElicitationTestServer(t, func(w http.ResponseWriter, req elicitationCapturedRequest) {
			switch req.Method {
			case "tools/list":
				writeElicitationRPCResult(w, http.StatusOK, map[string]any{
					"tools": []any{map[string]any{
						"name":        "ask",
						"annotations": map[string]any{"readOnlyHint": true},
						"_meta":       map[string]any{"elicitation": map[string]any{}},
					}},
				})
			case "tools/call":
				writeElicitationRPCError(w, http.StatusBadRequest, rawprobe.ErrCodeDraftMissingCapability, "draft", nil)
			}
		})
		cc := newHTTPTransportContext(t, server.server.URL+"/mcp", model.Era20260728, "")
		result := CheckElicitationAndMRTR(cc)
		if len(elicitationFindingByID(result.Findings, "ELICIT-RETIRED-OR-UNGATED")) != 1 {
			t.Fatalf("stale draft result = %+v", result)
		}
	})
}

func TestElicitationPassiveLegacyAndErrors(t *testing.T) {
	t.Run("2025-11-25 not applicable", func(t *testing.T) {
		server := newElicitationTestServer(t, func(w http.ResponseWriter, req elicitationCapturedRequest) {
			t.Errorf("legacy check made unexpected request %q", req.Method)
		})
		cc := newHTTPTransportContext(t, server.server.URL+"/mcp", model.Era20251125, "")
		result := CheckElicitationAndMRTR(cc)
		if result.Status != StatusCompleted || len(result.Findings) != 0 || !strings.Contains(result.Detail, "not applicable") {
			t.Fatalf("legacy result = %+v", result)
		}
		if len(server.captured()) != 0 {
			t.Fatalf("legacy requests = %+v", server.captured())
		}
	})

	t.Run("missing context inconclusive", func(t *testing.T) {
		if result := CheckElicitationAndMRTR(nil); result.Status != StatusInconclusive {
			t.Fatalf("nil context result = %+v", result)
		}
		if result := CheckElicitationAndMRTR(&CheckContext{}); result.Status != StatusInconclusive {
			t.Fatalf("missing client result = %+v", result)
		}
	})

	t.Run("malformed tools/list inconclusive", func(t *testing.T) {
		server := newElicitationTestServer(t, func(w http.ResponseWriter, req elicitationCapturedRequest) {
			writeElicitationRPC(w, http.StatusOK, "not-json")
		})
		cc := newHTTPTransportContext(t, server.server.URL+"/mcp", model.Era20260728, "")
		if result := CheckElicitationAndMRTR(cc); result.Status != StatusInconclusive {
			t.Fatalf("malformed result = %+v", result)
		}
	})

	t.Run("tools/list method not found completes", func(t *testing.T) {
		server := newElicitationTestServer(t, func(w http.ResponseWriter, req elicitationCapturedRequest) {
			writeElicitationRPCError(w, http.StatusOK, rawprobe.ErrCodeMethodNotFound, "not found", nil)
		})
		cc := newHTTPTransportContext(t, server.server.URL+"/mcp", model.Era20260728, "")
		result := CheckElicitationAndMRTR(cc)
		if result.Status != StatusCompleted || len(result.Findings) != 0 {
			t.Fatalf("method-not-found result = %+v", result)
		}
	})
}

func TestElicitationLivePayloadLint(t *testing.T) {
	server := newElicitationTestServer(t, func(w http.ResponseWriter, req elicitationCapturedRequest) {
		switch req.Method {
		case "tools/list":
			writeElicitationRPCResult(w, http.StatusOK, map[string]any{
				"tools": []any{map[string]any{
					"name":        "ask_credentials",
					"annotations": map[string]any{"readOnlyHint": true},
					"_meta":       map[string]any{"io.modelcontextprotocol/elicitation": map[string]any{}},
				}},
			})
		case "tools/call":
			writeElicitationRPCResult(w, http.StatusOK, map[string]any{
				"resultType": "input_required",
				"inputRequests": map[string]any{
					"signin": map[string]any{
						"method": "elicitation/create",
						"params": map[string]any{
							"mode":    "url",
							"message": "Sign in",
							"url":     "http://xn--exmple-cua.com/auth?access_token=abc",
						},
					},
					"secret": map[string]any{
						"method": "elicitation/create",
						"params": map[string]any{
							"mode":    "form",
							"message": "Enter details",
							"requestedSchema": map[string]any{
								"type": "object",
								"properties": map[string]any{
									"password": map[string]any{"type": "string"},
									"nested":   map[string]any{"type": "object"},
								},
							},
						},
					},
				},
			})
		default:
			t.Errorf("unexpected method %q", req.Method)
		}
	})
	cc := newHTTPTransportContext(t, server.server.URL+"/mcp", model.Era20260728, "")
	result := CheckElicitationAndMRTR(cc)
	if result.Status != StatusCompleted {
		t.Fatalf("live lint result = %+v", result)
	}
	payloadFindings := elicitationFindingByID(result.Findings, "ELICIT-PAYLOAD-UNSAFE")
	if len(payloadFindings) < 4 {
		t.Fatalf("live lint findings = %+v", payloadFindings)
	}
	foundPunycode := false
	for _, finding := range payloadFindings {
		if finding.SurfaceID != "ask_credentials" || finding.Mappings.CheckID != "EXT-04" ||
			finding.Origin != model.OriginRuntime || finding.DynamicStatus != model.Confirmed ||
			finding.Evidence[0].Source != model.SourceRawProbe {
			t.Fatalf("unexpected live lint finding: %+v", finding)
		}
		if strings.Contains(finding.Evidence[0].Detail, "punycode IDN homograph risk in elicitation URL") {
			foundPunycode = true
		}
	}
	if !foundPunycode {
		t.Fatalf("missing live punycode finding: %+v", payloadFindings)
	}
	// The gating call also ran without client elicitation capability and was accepted.
	if len(elicitationFindingByID(result.Findings, "ELICIT-RETIRED-OR-UNGATED")) == 0 {
		t.Fatalf("expected ungated finding for 2xx capability-gate response: %+v", result.Findings)
	}
}

func TestMRTRUnsignedAndTamperable(t *testing.T) {
	state := base64.StdEncoding.EncodeToString([]byte(`{"step":"confirm","user":"alice"}`))
	server := newElicitationTestServer(t, func(w http.ResponseWriter, req elicitationCapturedRequest) {
		switch req.Method {
		case "tools/list":
			writeElicitationRPCResult(w, http.StatusOK, map[string]any{
				"tools": []any{map[string]any{
					"name":        "confirm_action",
					"annotations": map[string]any{"readOnlyHint": true},
					"_meta":       map[string]any{"io.modelcontextprotocol/elicitation": map[string]any{}},
					"inputSchema": map[string]any{"type": "object", "properties": map[string]any{}},
				}},
			})
		case "tools/call":
			if !elicitationHasClientCapability(req, true) {
				writeElicitationRPCError(w, http.StatusBadRequest, rawprobe.ErrCodeMissingRequiredClientCapability, "missing capability", nil)
				return
			}
			requestState, hasState := elicitationRequestState(req)
			if !hasState {
				writeElicitationRPCResult(w, http.StatusOK, map[string]any{
					"resultType":   "input_required",
					"requestState": state,
					"inputRequests": map[string]any{
						"confirm": map[string]any{
							"method": "elicitation/create",
							"params": map[string]any{
								"mode":    "form",
								"message": "Proceed?",
								"requestedSchema": map[string]any{
									"type":       "object",
									"properties": map[string]any{"ok": map[string]any{"type": "boolean"}},
								},
							},
						},
					},
				})
				return
			}
			if requestState == state {
				writeElicitationRPCError(w, http.StatusBadRequest, rawprobe.ErrCodeInvalidParams, "state must be fresh", nil)
				return
			}
			// Vulnerable server accepts the mutated requestState with HTTP 200.
			writeElicitationRPCResult(w, http.StatusOK, map[string]any{"content": []any{}})
		}
	})
	cc := newHTTPTransportContext(t, server.server.URL+"/mcp", model.Era20260728, "")
	cc.ActiveConformance = true
	result := CheckElicitationAndMRTR(cc)
	if result.Status != StatusCompleted {
		t.Fatalf("active result = %+v", result)
	}
	unsigned := elicitationFindingByID(result.Findings, "MRTR-UNSIGNED-REQUEST-STATE")
	if len(unsigned) != 1 || unsigned[0].Severity != model.High ||
		unsigned[0].Family != model.FamilyExtensionSec ||
		!slices.Equal(unsigned[0].Mappings.CWE, []string{"CWE-345", "CWE-565"}) ||
		!slices.Equal(unsigned[0].Mappings.OWASP, []string{"MCP07"}) ||
		!slices.Equal(unsigned[0].Mappings.SpecRefs, []string{"SEP-2322"}) ||
		unsigned[0].NormativeLevel != model.NormativeMUST {
		t.Fatalf("unsigned findings = %+v", unsigned)
	}
	tamper := elicitationFindingByID(result.Findings, "MRTR-TAMPERABLE-OR-REPLAYABLE")
	if len(tamper) != 1 || tamper[0].Severity != model.Critical ||
		tamper[0].Evidence[0].Detail != "1-bit flipped requestState accepted" ||
		!slices.Equal(tamper[0].Mappings.CWE, []string{"CWE-345", "CWE-294"}) {
		t.Fatalf("tamper findings = %+v", tamper)
	}
	if !strings.Contains(result.Detail, "requires --token-a and --token-b") {
		t.Fatalf("missing replay skip detail: %q", result.Detail)
	}
	// Verify all continuation requests use decline and never accept.
	var ids [][]byte
	continuations := 0
	for _, req := range server.captured() {
		if bytes.Contains(req.RawBody, []byte(`"accept"`)) {
			t.Fatalf("request contained action accept: %s", req.RawBody)
		}
		if req.Method == "tools/call" {
			if !elicitationHasClientCapability(req, true) {
				continue
			}
			stateValue, hasState := elicitationRequestState(req)
			if !hasState {
				ids = append(ids, req.ID)
				continue
			}
			continuations++
			actions := elicitationDeclineActions(t, req)
			if len(actions) != 1 || actions["confirm"] != "decline" {
				t.Fatalf("continuation actions = %v", actions)
			}
			if stateValue == state {
				t.Fatalf("continuation echoed unmodified state")
			}
			ids = append(ids, req.ID)
		}
	}
	if continuations != 1 || len(ids) != 2 {
		t.Fatalf("continuations=%d ids=%q captured=%+v", continuations, ids, server.captured())
	}
	if string(ids[0]) == string(ids[1]) {
		t.Fatalf("MRTR continuation reused JSON-RPC id %s", ids[0])
	}
}

func TestMRTRCompliantTamperRejected(t *testing.T) {
	state := "eyJhbGciOiJIUzI1NiJ9.eyJzdGVwIjoiY29uZmlybSJ9.c2lnbmF0dXJl"
	server := newElicitationTestServer(t, func(w http.ResponseWriter, req elicitationCapturedRequest) {
		switch req.Method {
		case "tools/list":
			writeElicitationRPCResult(w, http.StatusOK, map[string]any{
				"tools": []any{map[string]any{
					"name":        "confirm_action",
					"annotations": map[string]any{"readOnlyHint": true},
					"inputSchema": map[string]any{"type": "object", "properties": map[string]any{}},
				}},
			})
		case "tools/call":
			if !elicitationHasClientCapability(req, true) {
				writeElicitationRPCError(w, http.StatusBadRequest, rawprobe.ErrCodeMissingRequiredClientCapability, "missing capability", nil)
				return
			}
			requestState, hasState := elicitationRequestState(req)
			if !hasState {
				writeElicitationRPCResult(w, http.StatusOK, map[string]any{
					"resultType":   "input_required",
					"requestState": state,
					"inputRequests": map[string]any{
						"confirm": map[string]any{
							"method": "elicitation/create",
							"params": map[string]any{"mode": "form", "message": "Proceed?", "requestedSchema": map[string]any{"type": "object", "properties": map[string]any{}}},
						},
					},
				})
				return
			}
			if requestState != state {
				writeElicitationRPCError(w, http.StatusBadRequest, rawprobe.ErrCodeInvalidParams, "invalid requestState", nil)
				return
			}
			writeElicitationRPCResult(w, http.StatusOK, map[string]any{"content": []any{}})
		}
	})
	cc := newHTTPTransportContext(t, server.server.URL+"/mcp", model.Era20260728, "")
	cc.ActiveConformance = true
	result := CheckElicitationAndMRTR(cc)
	if result.Status != StatusCompleted || len(result.Findings) != 0 {
		t.Fatalf("compliant MRTR result = %+v", result)
	}
	for _, req := range server.captured() {
		if req.Method != "tools/call" {
			continue
		}
		if _, hasState := elicitationRequestState(req); hasState {
			actions := elicitationDeclineActions(t, req)
			if len(actions) != 1 || actions["confirm"] != "decline" {
				t.Fatalf("continuation actions = %v", actions)
			}
			if bytes.Contains(req.RawBody, []byte(`"accept"`)) {
				t.Fatalf("continuation included accept: %s", req.RawBody)
			}
		}
	}
}

func TestMRTRCrossPrincipalReplay(t *testing.T) {
	const tokenA = "principal-a-secret-token"
	const tokenB = "principal-b-secret-token"
	t.Run("vulnerable server accepts Principal B replay", func(t *testing.T) {
		counter := 0
		issued := make(map[string]bool)
		server := newElicitationTestServer(t, func(w http.ResponseWriter, req elicitationCapturedRequest) {
			switch req.Method {
			case "tools/list":
				writeElicitationRPCResult(w, http.StatusOK, map[string]any{
					"tools": []any{map[string]any{
						"name":        "confirm_action",
						"annotations": map[string]any{"readOnlyHint": true},
						"inputSchema": map[string]any{"type": "object", "properties": map[string]any{}},
					}},
				})
			case "tools/call":
				if !elicitationHasClientCapability(req, true) {
					writeElicitationRPCError(w, http.StatusBadRequest, rawprobe.ErrCodeMissingRequiredClientCapability, "missing capability", nil)
					return
				}
				state, hasState := elicitationRequestState(req)
				if !hasState {
					counter++
					issuedState := fmt.Sprintf("eyJhbGciOiJIUzI1NiJ9.eyJzdGF0ZSI6InN0YXRlIn0.c2ln%d", counter)
					issued[issuedState] = true
					writeElicitationRPCResult(w, http.StatusOK, map[string]any{
						"resultType":   "input_required",
						"requestState": issuedState,
						"inputRequests": map[string]any{
							"confirm": map[string]any{
								"method": "elicitation/create",
								"params": map[string]any{
									"mode":    "form",
									"message": "Proceed?",
									"requestedSchema": map[string]any{
										"type":       "object",
										"properties": map[string]any{"ok": map[string]any{"type": "boolean"}},
									},
								},
							},
						},
					})
					return
				}
				// Any mutated or unknown state is rejected.
				if !issued[state] {
					writeElicitationRPCError(w, http.StatusBadRequest, rawprobe.ErrCodeInvalidParams, "invalid requestState", nil)
					return
				}
				if req.Authorization == "Bearer "+tokenB {
					// Vulnerable: replay from another principal is accepted.
					writeElicitationRPCResult(w, http.StatusOK, map[string]any{"content": []any{}})
					return
				}
				writeElicitationRPCError(w, http.StatusBadRequest, rawprobe.ErrCodeInvalidParams, "unexpected principal", nil)
			}
		})
		cc := newHTTPTransportContext(t, server.server.URL+"/mcp", model.Era20260728, tokenA)
		cc.TokenB = tokenB
		cc.ActiveConformance = true
		result := CheckElicitationAndMRTR(cc)
		if result.Status != StatusCompleted {
			t.Fatalf("replay result = %+v", result)
		}
		replay := elicitationFindingByID(result.Findings, "MRTR-TAMPERABLE-OR-REPLAYABLE")
		if len(replay) != 1 || replay[0].Evidence[0].Detail != "Principal A requestState replayed by Principal B" ||
			replay[0].Severity != model.Critical {
			t.Fatalf("replay findings = %+v", replay)
		}
		if len(elicitationFindingByID(result.Findings, "MRTR-UNSIGNED-REQUEST-STATE")) != 0 {
			t.Fatalf("JWS-like state should not trigger unsigned finding: %+v", result.Findings)
		}
		sawTokenBReplay := false
		sawTokenATamper := false
		for _, req := range server.captured() {
			if bytes.Contains(req.RawBody, []byte(`"accept"`)) {
				t.Fatalf("request included accept: %s", req.RawBody)
			}
			if req.Method != "tools/call" {
				continue
			}
			if _, hasState := elicitationRequestState(req); !hasState {
				continue
			}
			actions := elicitationDeclineActions(t, req)
			if len(actions) != 1 || actions["confirm"] != "decline" {
				t.Fatalf("continuation actions = %v", actions)
			}
			if req.Authorization == "Bearer "+tokenB {
				sawTokenBReplay = true
			}
			if req.Authorization == "Bearer "+tokenA && bytes.Contains(req.RawBody, []byte("inputResponses")) {
				state, hasState := elicitationRequestState(req)
				if hasState && state != "" && strings.HasPrefix(state, "eyJhbGciOiJIUzI1NiJ9.") {
					sawTokenATamper = true
				}
			}
		}
		if !sawTokenBReplay || !sawTokenATamper {
			t.Fatalf("sawTokenBReplay=%v sawTokenATamper=%v requests=%+v", sawTokenBReplay, sawTokenATamper, server.captured())
		}
	})

	t.Run("compliant server rejects Principal B replay with 401 or -32602", func(t *testing.T) {
		for _, rejectStatus := range []int{http.StatusUnauthorized, http.StatusBadRequest} {
			counter := 0
			server := newElicitationTestServer(t, func(w http.ResponseWriter, req elicitationCapturedRequest) {
				switch req.Method {
				case "tools/list":
					writeElicitationRPCResult(w, http.StatusOK, map[string]any{
						"tools": []any{map[string]any{
							"name":        "confirm_action",
							"annotations": map[string]any{"readOnlyHint": true},
						}},
					})
				case "tools/call":
					if !elicitationHasClientCapability(req, true) {
						writeElicitationRPCError(w, http.StatusBadRequest, rawprobe.ErrCodeMissingRequiredClientCapability, "missing capability", nil)
						return
					}
					state, hasState := elicitationRequestState(req)
					if !hasState {
						counter++
						writeElicitationRPCResult(w, http.StatusOK, map[string]any{
							"resultType":   "input_required",
							"requestState": fmt.Sprintf("eyJhbGciOiJIUzI1NiJ9.eyJzdGF0ZSI6Im5ldyJ9.c2ln%d", counter),
							"inputRequests": map[string]any{
								"confirm": map[string]any{
									"method": "elicitation/create",
									"params": map[string]any{"mode": "form", "message": "Proceed?", "requestedSchema": map[string]any{"type": "object", "properties": map[string]any{}}},
								},
							},
						})
						return
					}
					if req.Authorization == "Bearer "+tokenB && strings.HasPrefix(state, "eyJhbGciOiJIUzI1NiJ9.") {
						if rejectStatus == http.StatusUnauthorized {
							writeElicitationRPCError(w, http.StatusUnauthorized, -32000, "unauthorized", nil)
						} else {
							writeElicitationRPCError(w, http.StatusBadRequest, rawprobe.ErrCodeInvalidParams, "invalid requestState", nil)
						}
						return
					}
					writeElicitationRPCError(w, http.StatusBadRequest, rawprobe.ErrCodeInvalidParams, "invalid requestState", nil)
				}
			})
			cc := newHTTPTransportContext(t, server.server.URL+"/mcp", model.Era20260728, tokenA)
			cc.TokenB = tokenB
			cc.ActiveConformance = true
			result := CheckElicitationAndMRTR(cc)
			if result.Status != StatusCompleted || len(result.Findings) != 0 {
				t.Fatalf("reject status %d result = %+v", rejectStatus, result)
			}
		}
	})
}

func TestMRRTActiveGatingAndElicitationToolFlag(t *testing.T) {
	t.Run("active probes skipped without flag", func(t *testing.T) {
		server := newElicitationTestServer(t, func(w http.ResponseWriter, req elicitationCapturedRequest) {
			if req.Method != "tools/list" {
				t.Errorf("unexpected active request without --active-conformance: %q", req.Method)
				return
			}
			writeElicitationRPCResult(w, http.StatusOK, map[string]any{
				"tools": []any{map[string]any{
					"name":        "confirm_action",
					"annotations": map[string]any{"readOnlyHint": true},
				}},
			})
		})
		cc := newHTTPTransportContext(t, server.server.URL+"/mcp", model.Era20260728, "")
		result := CheckElicitationAndMRTR(cc)
		if result.Status != StatusCompleted || len(result.Findings) != 0 || !strings.Contains(result.Detail, "requires --active-conformance") {
			t.Fatalf("gated result = %+v", result)
		}
		captured := server.captured()
		if len(captured) != 1 || captured[0].Method != "tools/list" {
			t.Fatalf("captured = %+v", captured)
		}
	})

	t.Run("explicit elicitation-tool used for active probe", func(t *testing.T) {
		state := "eyJhbGciOiJIUzI1NiJ9.eyJzdGF0ZSI6ImV4cGxpY2l0In0.c2ln"
		sawExplicit := false
		server := newElicitationTestServer(t, func(w http.ResponseWriter, req elicitationCapturedRequest) {
			switch req.Method {
			case "tools/list":
				writeElicitationRPCResult(w, http.StatusOK, map[string]any{
					"tools": []any{map[string]any{"name": "custom_elicit", "annotations": map[string]any{"destructiveHint": true}}},
				})
			case "tools/call":
				if name := req.McpName; name == "custom_elicit" {
					sawExplicit = true
				}
				requestState, hasState := elicitationRequestState(req)
				if !hasState {
					writeElicitationRPCResult(w, http.StatusOK, map[string]any{
						"resultType":   "input_required",
						"requestState": state,
						"inputRequests": map[string]any{
							"confirm": map[string]any{
								"method": "elicitation/create",
								"params": map[string]any{"mode": "form", "message": "Proceed?", "requestedSchema": map[string]any{"type": "object", "properties": map[string]any{}}},
							},
						},
					})
					return
				}
				if requestState != state {
					writeElicitationRPCError(w, http.StatusBadRequest, rawprobe.ErrCodeInvalidParams, "invalid requestState", nil)
					return
				}
				writeElicitationRPCResult(w, http.StatusOK, map[string]any{"content": []any{}})
			}
		})
		cc := newHTTPTransportContext(t, server.server.URL+"/mcp", model.Era20260728, "")
		cc.ActiveConformance = true
		cc.ElicitationTool = "custom_elicit"
		result := CheckElicitationAndMRTR(cc)
		if result.Status != StatusCompleted || len(result.Findings) != 0 {
			t.Fatalf("explicit tool result = %+v", result)
		}
		if !sawExplicit {
			t.Fatalf("explicit elicitation tool was not invoked: %+v", server.captured())
		}
		for _, req := range server.captured() {
			if req.Method == "tools/call" && !elicitationHasClientCapability(req, true) {
				// The passive capability-gate call uses no elicitation capability; active calls do.
				continue
			}
		}
	})
}

func TestElicitationRunnerPropagatesToolFlag(t *testing.T) {
	server := discoverSuccessServer(t)
	var seen CheckContext
	cfg := probeRunConfig(server.server.URL+"/mcp", "https://probe.example.test/mcp")
	cfg.ElicitationTool = "ask_user"
	cfg.Checks = []Check{{
		Name:    "elicitation-config",
		CheckID: "EXT-03",
		Run: func(cc *CheckContext) CheckResult {
			seen = *cc
			return CheckResult{Status: StatusCompleted}
		},
	}}
	if _, err := Run(context.Background(), cfg); err != nil {
		t.Fatalf("Run: %v", err)
	}
	if seen.ElicitationTool != "ask_user" {
		t.Fatalf("CheckContext.ElicitationTool = %q, want ask_user", seen.ElicitationTool)
	}
}

func TestElicitationAndMRTRCatalogAndSchedule(t *testing.T) {
	foundCheck := false
	for _, check := range DefaultChecks() {
		if check.Name == "elicitation-mrtr" && check.CheckID == "EXT-03" {
			foundCheck = check.Run != nil && !check.RequiresOptIn && check.RequiresDiscovery
		}
	}
	if !foundCheck {
		t.Fatal("DefaultChecks missing CheckElicitationAndMRTR schedule")
	}
	expectations := map[string]struct {
		checkID  string
		severity model.Severity
		cwe      []string
		owasp    []string
		spec     []string
		level    model.NormativeLevel
	}{
		"ELICIT-RETIRED-OR-UNGATED": {
			checkID: "EXT-03", severity: model.Medium,
			cwe: []string{"CWE-755", "CWE-284"}, owasp: []string{"MCP07"},
			spec: []string{"SEP-2322"}, level: model.NormativeDeprecated,
		},
		"MRTR-UNSIGNED-REQUEST-STATE": {
			checkID: "EXT-03", severity: model.High,
			cwe: []string{"CWE-345", "CWE-565"}, owasp: []string{"MCP07"},
			spec: []string{"SEP-2322"}, level: model.NormativeMUST,
		},
		"MRTR-TAMPERABLE-OR-REPLAYABLE": {
			checkID: "EXT-03", severity: model.Critical,
			cwe: []string{"CWE-345", "CWE-294"}, owasp: []string{"MCP07"},
			spec: []string{"SEP-2322"}, level: model.NormativeMUST,
		},
		"ELICIT-PAYLOAD-UNSAFE": {
			checkID: "EXT-04", severity: model.High,
			cwe: []string{"CWE-522", "CWE-601"}, owasp: []string{"MCP03", "MCP07"},
			spec: []string{"SEP-1036"}, level: model.NormativeMUST,
		},
	}
	for id, want := range expectations {
		entry, ok := findingCatalog[id]
		if !ok || entry.CheckID != want.checkID || entry.Severity != want.severity ||
			entry.Family != model.FamilyExtensionSec ||
			!slices.Equal(entry.CWE, want.cwe) || !slices.Equal(entry.OWASP, want.owasp) ||
			!slices.Equal(entry.SpecRefs, want.spec) || entry.NormativeLevel != want.level ||
			entry.Title == "" || entry.Summary == "" || entry.Remediation == "" {
			t.Fatalf("catalog entry %s = %+v", id, entry)
		}
	}
	if findingCatalog["ELICIT-RETIRED-OR-UNGATED"].DeprecationMilestone == "" {
		t.Fatal("deprecated elicitation finding missing deprecation milestone")
	}
}

func TestElicitationNullOptionalFieldsAndBenignShortTokens(t *testing.T) {
	urlWithNullSchema := json.RawMessage(`{"mode":"url","message":"Continue","url":"https://example.com/auth","requestedSchema":null}`)
	if got := LintElicitationPayload("url_null_schema", urlWithNullSchema); len(got) != 0 {
		t.Fatalf("null requestedSchema on URL mode produced findings: %+v", got)
	}

	benignForm := json.RawMessage(`{
		"mode":"form",
		"message":"Configure probe",
		"requestedSchema":{
			"type":"object",
			"properties":{
				"ping":{"type":"string"},
				"pinned":{"type":"boolean"},
				"pinpoint":{"type":"string"},
				"spinning":{"type":"boolean"}
			}
		}
	}`)
	if got := LintElicitationPayload("benign_pin_words", benignForm); len(got) != 0 {
		t.Fatalf("benign pin-prefixed words produced findings: %+v", got)
	}
	sensitivePin := json.RawMessage(`{
		"mode":"form",
		"message":"Confirm",
		"requestedSchema":{"type":"object","properties":{"user_pin":{"type":"string"}}}
	}`)
	if got := LintElicitationPayload("sensitive_pin", sensitivePin); len(got) != 1 {
		t.Fatalf("user_pin should still flag, got: %+v", got)
	}
}

func TestElicitationPassiveDoesNotCallUnannotatedToolAndUsesDistinctFingerprints(t *testing.T) {
	t.Run("unannotated elicitation tool is not called passively", func(t *testing.T) {
		server := newElicitationTestServer(t, func(w http.ResponseWriter, req elicitationCapturedRequest) {
			switch req.Method {
			case "tools/list":
				writeElicitationRPCResult(w, http.StatusOK, map[string]any{
					"tools": []any{map[string]any{
						"name":  "mutating_elicitation_tool",
						"_meta": map[string]any{"elicitation": map[string]any{}},
					}},
				})
			case "tools/call":
				t.Errorf("passive check unexpectedly called unannotated tool: %s", req.RawBody)
			}
		})
		cc := newHTTPTransportContext(t, server.server.URL+"/mcp", model.Era20260728, "")
		if result := CheckElicitationAndMRTR(cc); result.Status != StatusCompleted {
			t.Fatalf("status = %s detail=%q", result.Status, result.Detail)
		}
	})

	t.Run("distinct fingerprints for multiple URL violations on same field", func(t *testing.T) {
		cc := newHTTPTransportContext(t, "https://example.test/mcp", model.Era20260728, "")
		collector := newElicitationCollector(cc)
		lint := LintElicitationPayload("ask", json.RawMessage(`{"mode":"url","url":"http://xn--exmple-cua.com/auth?access_token=abc"}`))
		collector.addLintFindings("ask", lint, "")
		if len(collector.findings) < 3 {
			t.Fatalf("findings = %d, want >= 3", len(collector.findings))
		}
		seenFP := make(map[string]bool)
		for _, f := range collector.findings {
			if seenFP[f.Fingerprint] {
				t.Fatalf("duplicate fingerprint %s across distinct URL findings: %+v", f.Fingerprint, collector.findings)
			}
			seenFP[f.Fingerprint] = true
		}
	})
}
