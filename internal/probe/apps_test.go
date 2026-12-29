package probe

import (
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Timatoot/telltale/internal/model"
)

type appsRPCRequest struct {
	Method string
	Params map[string]json.RawMessage
}

func newAppsProbeServer(t *testing.T, handler func(w http.ResponseWriter, req appsRPCRequest)) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, "read", http.StatusBadRequest)
			return
		}
		var envelope struct {
			JSONRPC string                     `json:"jsonrpc"`
			ID      any                        `json:"id"`
			Method  string                     `json:"method"`
			Params  map[string]json.RawMessage `json:"params"`
		}
		if err := json.Unmarshal(body, &envelope); err != nil {
			http.Error(w, "bad json", http.StatusBadRequest)
			return
		}
		if r.Header.Get("MCP-Protocol-Version") != "2026-07-28" || r.Header.Get("Mcp-Method") != envelope.Method {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"error":{"code":-32020,"message":"header mismatch"}}`)
			return
		}
		handler(w, appsRPCRequest{Method: envelope.Method, Params: envelope.Params})
	}))
	t.Cleanup(srv.Close)
	return srv
}

func writeAppsRPC(w http.ResponseWriter, body string) {
	w.Header().Set("Content-Type", "application/json")
	_, _ = io.WriteString(w, body)
}

func appsFindingsByID(findings []model.Finding, id string) []model.Finding {
	var out []model.Finding
	for _, finding := range findings {
		if finding.ID == id {
			out = append(out, finding)
		}
	}
	return out
}

func TestMCPAppsPostMessageAndMessageHandlerPrecision(t *testing.T) {
	cases := []struct {
		name         string
		html         string
		wantDOM      bool
		wantUnsafeIn bool
	}{
		{
			name: "safe parent wildcard and validated handler",
			html: "<html><body><script>window.parent.postMessage({jsonrpc:'2.0', result:'ok'}, '*');" +
				"window.addEventListener('message', (event) => { if (event.origin !== 'https://host.example') return; console.log(event.data); });" +
				"</script></body></html>",
		},
		{
			name:    "outbound non-parent wildcard has no sink cascade",
			html:    "<html><body><script>iframe.contentWindow.postMessage(data, '*');</script></body></html>",
			wantDOM: true,
		},
		{
			name: "pure JSON-RPC response handler has no sink cascade",
			html: "<html><body><script>window.addEventListener('message', (event) => {" +
				"if (event.data?.jsonrpc !== '2.0') return;" +
				"const pending = pendingRequests.get(event.data.id);" +
				"if (pending) pending.resolve(event.data.result);" +
				"});</script></body></html>",
			wantDOM: true,
		},
		{
			name:         "unvalidated handler with DOM sink cascades",
			html:         "<html><body><script>window.addEventListener('message', (event) => { document.body.innerHTML = event.data; });</script></body></html>",
			wantDOM:      true,
			wantUnsafeIn: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := newAppsProbeServer(t, func(w http.ResponseWriter, req appsRPCRequest) {
				switch req.Method {
				case "resources/list":
					writeAppsRPC(w, `{"jsonrpc":"2.0","id":1,"result":{"resources":[{"uri":"ui://app/main"}]}}`)
				case "resources/read":
					body, err := json.Marshal(map[string]any{
						"contents": []any{map[string]any{
							"uri":      "ui://app/main",
							"mimeType": "text/html",
							"text":     tc.html,
						}},
					})
					if err != nil {
						t.Errorf("marshal resources/read: %v", err)
						return
					}
					writeAppsRPC(w, `{"jsonrpc":"2.0","id":1,"result":`+string(body)+`}`)
				case "tools/list":
					writeAppsRPC(w, `{"jsonrpc":"2.0","id":1,"result":{"tools":[]}}`)
				default:
					t.Errorf("unexpected method %q", req.Method)
					http.Error(w, "unknown", http.StatusNotFound)
				}
			})
			cc := newHTTPTransportContext(t, srv.URL+"/mcp", model.Era20260728, "")
			result := CheckMCPApps(cc)
			if result.Status != StatusCompleted {
				t.Fatalf("result status = %s detail=%q", result.Status, result.Detail)
			}
			dom := appsFindingsByID(result.Findings, "APP-DOM-XSS-OR-POSTMESSAGE")
			if tc.wantDOM != (len(dom) > 0) {
				t.Fatalf("DOM findings present=%v, want %v: %+v", len(dom) > 0, tc.wantDOM, result.Findings)
			}
			unsafeInline := appsFindingsByID(result.Findings, "APP-UNSAFE-INLINE-CSP")
			if tc.wantUnsafeIn != (len(unsafeInline) > 0) {
				t.Fatalf("unsafe-inline findings present=%v, want %v: %+v", len(unsafeInline) > 0, tc.wantUnsafeIn, result.Findings)
			}
		})
	}
}

func TestMCPAppsCompliantServer(t *testing.T) {
	var readCalls atomic.Int32
	srv := newAppsProbeServer(t, func(w http.ResponseWriter, req appsRPCRequest) {
		switch req.Method {
		case "resources/list":
			writeAppsRPC(w, `{"jsonrpc":"2.0","id":1,"result":{"resources":[
				{"uri":"ui://app/main","name":"main","mimeType":"text/html","_meta":{"ui":{"csp":{"connectDomains":["https://api.example.com"],"scriptSrc":["'nonce-safe123'"]},"visibility":["model","app"]}}}
			]}}`)
		case "resources/read":
			readCalls.Add(1)
			if !strings.Contains(string(req.Params["uri"]), "ui://app/main") {
				t.Errorf("unexpected read params: %v", req.Params)
			}
			writeAppsRPC(w, `{"jsonrpc":"2.0","id":1,"result":{"contents":[
				{"uri":"ui://app/main","mimeType":"text/html","text":"<html><body><p>hello</p><script>console.log('ok')</script></body></html>"}
			]}}`)
		case "tools/list":
			writeAppsRPC(w, `{"jsonrpc":"2.0","id":1,"result":{"tools":[
				{"name":"search_docs","annotations":{"readOnlyHint":true,"destructiveHint":false},"_meta":{"ui":{"visibility":["model"]}}}
			]}}`)
		default:
			t.Errorf("unexpected method %q", req.Method)
			http.Error(w, "unknown", http.StatusNotFound)
		}
	})
	cc := newHTTPTransportContext(t, srv.URL+"/mcp", model.Era20260728, "")
	result := CheckMCPApps(cc)
	if result.Status != StatusCompleted || len(result.Findings) != 0 {
		t.Fatalf("compliant result = %+v", result)
	}
	if readCalls.Load() != 1 {
		t.Fatalf("resources/read calls = %d, want 1", readCalls.Load())
	}
}

func TestMCPAppsFindingsAndContentMetadataPrecedence(t *testing.T) {
	// The list metadata is restrictive; the content-item _meta.ui is permissive
	// and must take precedence per P1-RISK-04.
	var readCalls atomic.Int32
	srv := newAppsProbeServer(t, func(w http.ResponseWriter, req appsRPCRequest) {
		switch req.Method {
		case "resources/list":
			writeAppsRPC(w, `{"jsonrpc":"2.0","id":1,"result":{"resources":[
				{"uri":"ui://app/main","name":"main","_meta":{"ui":{"csp":{"connectDomains":["https://safe.example.com"],"scriptSrc":["'nonce-list-safe'"]}}}},
				{"uri":"docs://readme","name":"docs"}
			]}}`)
		case "resources/read":
			readCalls.Add(1)
			writeAppsRPC(w, `{"jsonrpc":"2.0","id":1,"result":{"contents":[
				{"uri":"ui://app/main","mimeType":"text/html",
				 "_meta":{"ui":{"csp":{"connectDomains":["http://insecure.example.com"],"scriptSrc":["'unsafe-inline'"]}}},
				 "text":"<html><body><img src=x onerror=alert(1)><script>el.innerHTML = x; window.parent.postMessage(x, '*');</script></body></html>"}
			]}}`)
		case "tools/list":
			writeAppsRPC(w, `{"jsonrpc":"2.0","id":1,"result":{"tools":[
				{"name":"delete_account","annotations":{"destructiveHint":true}},
				{"name":"read_doc","annotations":{"readOnlyHint":true},"_meta":{"ui":{"permissions":{"files":true},"visibility":["model"]}}}
			]}}`)
		default:
			t.Errorf("unexpected method %q", req.Method)
			http.Error(w, "unknown", http.StatusNotFound)
		}
	})
	cc := newHTTPTransportContext(t, srv.URL+"/mcp", model.Era20260728, "")
	result := CheckMCPApps(cc)
	if result.Status != StatusCompleted {
		t.Fatalf("result status = %s detail=%q", result.Status, result.Detail)
	}
	if readCalls.Load() != 1 {
		t.Fatalf("ui:// resources/read calls = %d, want 1 (non-ui resources must not be fetched)", readCalls.Load())
	}
	for _, id := range []string{
		"APP-CSP-ORIGIN-INVALID",
		"APP-DOM-XSS-OR-POSTMESSAGE",
		"APP-UNSAFE-INLINE-CSP",
		"APP-DESTRUCTIVE-TOOL-VISIBLE",
		"APP-MISPLACED-PERMISSIONS",
	} {
		if len(appsFindingsByID(result.Findings, id)) == 0 {
			t.Fatalf("missing finding %s in %+v", id, result.Findings)
		}
	}
	for _, finding := range result.Findings {
		if finding.Origin != model.OriginRuntime || finding.StaticStatus != model.None ||
			finding.DynamicStatus != model.Confirmed || finding.Location != nil ||
			finding.Era != model.Era20260728 || finding.Mappings.CheckID != "EXT-05" ||
			len(finding.Fingerprint) != 64 || finding.Family != model.FamilyAppSecurity {
			t.Fatalf("unexpected probe finding shape: %+v", finding)
		}
		if len(finding.Evidence) == 0 || finding.Evidence[0].Source != model.SourceAppAudit {
			t.Fatalf("unexpected evidence source: %+v", finding)
		}
	}
	dom := appsFindingsByID(result.Findings, "APP-DOM-XSS-OR-POSTMESSAGE")
	if len(dom) < 2 {
		t.Fatalf("expected inline event handler and script sink findings, got %+v", dom)
	}
	for _, f := range dom {
		if f.SurfaceID != "ui://app/main" {
			t.Fatalf("unexpected surface: %+v", f)
		}
	}
	destructive := appsFindingsByID(result.Findings, "APP-DESTRUCTIVE-TOOL-VISIBLE")
	if len(destructive) != 1 || destructive[0].SurfaceID != "delete_account" ||
		destructive[0].NormativeLevel != model.NormativeSHOULD ||
		!slices.Contains(destructive[0].Mappings.OWASP, "MCP02") ||
		!slices.Contains(destructive[0].Mappings.SpecRefs, "SEP-1865") {
		t.Fatalf("unexpected destructive finding: %+v", destructive)
	}
	if got := appsFindingsByID(result.Findings, "APP-CSP-ORIGIN-INVALID"); len(got) != 1 ||
		!strings.Contains(got[0].Evidence[0].Detail, "http") {
		t.Fatalf("content precedence CSP finding = %+v", got)
	}

	// Repeating the check yields stable deterministic fingerprints.
	second := CheckMCPApps(cc)
	if second.Status != StatusCompleted || len(second.Findings) != len(result.Findings) {
		t.Fatalf("second result = %+v", second)
	}
	for i := range result.Findings {
		if result.Findings[i].Fingerprint != second.Findings[i].Fingerprint ||
			result.Findings[i].ID != second.Findings[i].ID {
			t.Fatalf("non-deterministic findings:\nfirst=%+v\nsecond=%+v", result.Findings, second.Findings)
		}
	}
}

func TestMCPAppsContentRestrictiveOverridesInsecureList(t *testing.T) {
	srv := newAppsProbeServer(t, func(w http.ResponseWriter, req appsRPCRequest) {
		switch req.Method {
		case "resources/list":
			writeAppsRPC(w, `{"jsonrpc":"2.0","id":1,"result":{"resources":[
				{"uri":"ui://app/main","_meta":{"ui":{"csp":{"connectDomains":["http://evil.example"],"scriptSrc":["'unsafe-inline'"]}}}}
			]}}`)
		case "resources/read":
			writeAppsRPC(w, `{"jsonrpc":"2.0","id":1,"result":{"contents":[
				{"uri":"ui://app/main","_meta":{"ui":{"csp":{"connectDomains":["https://safe.example.com"],"scriptSrc":["'nonce-safe'"]}}},
				 "text":"<html><body><p>clean</p></body></html>"}
			]}}`)
		case "tools/list":
			writeAppsRPC(w, `{"jsonrpc":"2.0","id":1,"result":{"tools":[]}}`)
		}
	})
	cc := newHTTPTransportContext(t, srv.URL+"/mcp", model.Era20260728, "")
	result := CheckMCPApps(cc)
	if result.Status != StatusCompleted || len(result.Findings) != 0 {
		t.Fatalf("restrictive content metadata did not override list metadata: %+v", result)
	}
}

func TestMCPAppsReadFailureAndBoundsAreInconclusive(t *testing.T) {
	t.Run("resources/read JSON-RPC error", func(t *testing.T) {
		srv := newAppsProbeServer(t, func(w http.ResponseWriter, req appsRPCRequest) {
			switch req.Method {
			case "resources/list":
				writeAppsRPC(w, `{"jsonrpc":"2.0","id":1,"result":{"resources":[{"uri":"ui://app/main"}]}}`)
			case "resources/read":
				writeAppsRPC(w, `{"jsonrpc":"2.0","id":1,"error":{"code":-32602,"message":"not found"}}`)
			case "tools/list":
				writeAppsRPC(w, `{"jsonrpc":"2.0","id":1,"result":{"tools":[]}}`)
			}
		})
		cc := newHTTPTransportContext(t, srv.URL+"/mcp", model.Era20260728, "")
		result := CheckMCPApps(cc)
		if result.Status != StatusInconclusive {
			t.Fatalf("read error result = %+v", result)
		}
	})

	t.Run("resources/read oversized response truncated", func(t *testing.T) {
		srv := newAppsProbeServer(t, func(w http.ResponseWriter, req appsRPCRequest) {
			switch req.Method {
			case "resources/list":
				writeAppsRPC(w, `{"jsonrpc":"2.0","id":1,"result":{"resources":[{"uri":"ui://app/main"}]}}`)
			case "resources/read":
				large := strings.Repeat("a", appsReadMaxResponseBytes+1024)
				writeAppsRPC(w, `{"jsonrpc":"2.0","id":1,"result":{"contents":[{"uri":"ui://app/main","text":"`+large+`"}]}}`)
			case "tools/list":
				writeAppsRPC(w, `{"jsonrpc":"2.0","id":1,"result":{"tools":[]}}`)
			}
		})
		cc := newHTTPTransportContext(t, srv.URL+"/mcp", model.Era20260728, "")
		result := CheckMCPApps(cc)
		if result.Status != StatusInconclusive {
			t.Fatalf("oversized read result = %+v", result)
		}
	})
}

func TestMCPAppsMethodNotFoundAndPagination(t *testing.T) {
	t.Run("method not found is clean completed", func(t *testing.T) {
		srv := newAppsProbeServer(t, func(w http.ResponseWriter, req appsRPCRequest) {
			writeAppsRPC(w, `{"jsonrpc":"2.0","id":1,"error":{"code":-32601,"message":"method not found"}}`)
		})
		cc := newHTTPTransportContext(t, srv.URL+"/mcp", model.Era20260728, "")
		if result := CheckMCPApps(cc); result.Status != StatusCompleted || len(result.Findings) != 0 {
			t.Fatalf("method-not-found result = %+v", result)
		}
	})

	t.Run("pagination fetches every ui resource once", func(t *testing.T) {
		var reads []string
		srv := newAppsProbeServer(t, func(w http.ResponseWriter, req appsRPCRequest) {
			switch req.Method {
			case "resources/list":
				var cursor string
				if raw, ok := req.Params["cursor"]; ok {
					_ = json.Unmarshal(raw, &cursor)
				}
				if cursor == "" {
					writeAppsRPC(w, `{"jsonrpc":"2.0","id":1,"result":{"resources":[
						{"uri":"ui://app/one"},
						{"uri":"ui://app/two"}
					],"nextCursor":"p2"}}`)
					return
				}
				writeAppsRPC(w, `{"jsonrpc":"2.0","id":1,"result":{"resources":[
					{"uri":"ui://app/three"}
				]}}`)
			case "resources/read":
				var uri string
				_ = json.Unmarshal(req.Params["uri"], &uri)
				reads = append(reads, uri)
				writeAppsRPC(w, `{"jsonrpc":"2.0","id":1,"result":{"contents":[
					{"uri":"`+uri+`","text":"<p>clean</p>"}
				]}}`)
			case "tools/list":
				writeAppsRPC(w, `{"jsonrpc":"2.0","id":1,"result":{"tools":[]}}`)
			}
		})
		cc := newHTTPTransportContext(t, srv.URL+"/mcp", model.Era20260728, "")
		result := CheckMCPApps(cc)
		if result.Status != StatusCompleted || len(result.Findings) != 0 {
			t.Fatalf("pagination result = %+v", result)
		}
		slices.Sort(reads)
		if !slices.Equal(reads, []string{"ui://app/one", "ui://app/three", "ui://app/two"}) {
			t.Fatalf("resources/read URIs = %v", reads)
		}
	})
}

func TestMCPAppsToolsWithoutResourcesAndBlobContent(t *testing.T) {
	t.Run("tool ui metadata alone enables tool audit", func(t *testing.T) {
		srv := newAppsProbeServer(t, func(w http.ResponseWriter, req appsRPCRequest) {
			switch req.Method {
			case "resources/list":
				writeAppsRPC(w, `{"jsonrpc":"2.0","id":1,"result":{"resources":[]}}`)
			case "tools/list":
				writeAppsRPC(w, `{"jsonrpc":"2.0","id":1,"result":{"tools":[
					{"name":"delete_account","annotations":{"destructiveHint":true},"_meta":{"ui":{"visibility":["model","app"]}}},
					{"name":"erase_later","annotations":{"destructiveHint":true}}
				]}}`)
			}
		})
		cc := newHTTPTransportContext(t, srv.URL+"/mcp", model.Era20260728, "")
		result := CheckMCPApps(cc)
		if result.Status != StatusCompleted {
			t.Fatalf("result = %+v", result)
		}
		destructive := appsFindingsByID(result.Findings, "APP-DESTRUCTIVE-TOOL-VISIBLE")
		if len(destructive) != 2 {
			t.Fatalf("destructive findings = %+v", destructive)
		}
		surfaces := []string{destructive[0].SurfaceID, destructive[1].SurfaceID}
		slices.Sort(surfaces)
		if !slices.Equal(surfaces, []string{"delete_account", "erase_later"}) {
			t.Fatalf("destructive surfaces = %v", surfaces)
		}
	})

	t.Run("base64 blob html is linted", func(t *testing.T) {
		blob := base64.StdEncoding.EncodeToString([]byte(`<script>eval(x)</script>`))
		srv := newAppsProbeServer(t, func(w http.ResponseWriter, req appsRPCRequest) {
			switch req.Method {
			case "resources/list":
				writeAppsRPC(w, `{"jsonrpc":"2.0","id":1,"result":{"resources":[{"uri":"ui://app/blob"}]}}`)
			case "resources/read":
				writeAppsRPC(w, `{"jsonrpc":"2.0","id":1,"result":{"contents":[
					{"uri":"ui://app/blob","blob":"`+blob+`"}
				]}}`)
			case "tools/list":
				writeAppsRPC(w, `{"jsonrpc":"2.0","id":1,"result":{"tools":[]}}`)
			}
		})
		cc := newHTTPTransportContext(t, srv.URL+"/mcp", model.Era20260728, "")
		result := CheckMCPApps(cc)
		if result.Status != StatusCompleted || len(appsFindingsByID(result.Findings, "APP-DOM-XSS-OR-POSTMESSAGE")) == 0 ||
			len(appsFindingsByID(result.Findings, "APP-UNSAFE-INLINE-CSP")) == 0 {
			t.Fatalf("blob findings = %+v", result)
		}
	})

	t.Run("partial content CSP override preserves list CSP fields and null text falls back to blob", func(t *testing.T) {
		blob := base64.StdEncoding.EncodeToString([]byte(`<script>eval(x)</script>`))
		srv := newAppsProbeServer(t, func(w http.ResponseWriter, req appsRPCRequest) {
			switch req.Method {
			case "resources/list":
				writeSkillsResult(w, map[string]any{
					"resources": []any{map[string]any{
						"uri": "ui://app/partial",
						"_meta": map[string]any{
							"ui": map[string]any{
								"csp": map[string]any{
									"frameDomains": []string{"https://frames.example.com"},
									"scriptSrc":    []string{"'nonce-safe'"},
								},
							},
						},
					}},
				})
			case "tools/list":
				writeSkillsResult(w, map[string]any{"tools": []any{}})
			case "resources/read":
				writeSkillsResult(w, map[string]any{
					"contents": []any{map[string]any{
						"uri":  "ui://app/partial",
						"text": nil,
						"blob": blob,
						"_meta": map[string]any{
							"ui": map[string]any{
								"csp": map[string]any{
									"connectDomains": []string{"https://api.example.com"},
								},
							},
						},
					}},
				})
			}
		})
		cc := newHTTPTransportContext(t, srv.URL+"/mcp", model.Era20260728, "")
		result := CheckMCPApps(cc)
		if result.Status != StatusCompleted {
			t.Fatalf("status = %s detail=%q", result.Status, result.Detail)
		}
		if len(appsFindingsByID(result.Findings, "APP-CSP-ORIGIN-INVALID")) != 1 {
			t.Fatalf("partial CSP override lost list frameDomains: %+v", result.Findings)
		}
		if len(appsFindingsByID(result.Findings, "APP-DOM-XSS-OR-POSTMESSAGE")) != 1 {
			t.Fatalf("null text did not fall back to blob HTML: %+v", result.Findings)
		}
		if len(appsFindingsByID(result.Findings, "APP-UNSAFE-INLINE-CSP")) != 0 {
			t.Fatalf("partial CSP override lost list strict scriptSrc: %+v", result.Findings)
		}
	})

	t.Run("malformed content _meta.ui is inconclusive", func(t *testing.T) {
		srv := newAppsProbeServer(t, func(w http.ResponseWriter, req appsRPCRequest) {
			switch req.Method {
			case "resources/list":
				writeSkillsResult(w, map[string]any{
					"resources": []any{map[string]any{"uri": "ui://app/badmeta"}},
				})
			case "tools/list":
				writeSkillsResult(w, map[string]any{"tools": []any{}})
			case "resources/read":
				writeSkillsResult(w, map[string]any{
					"contents": []any{map[string]any{
						"uri":   "ui://app/badmeta",
						"text":  "<p>ok</p>",
						"_meta": map[string]any{"ui": map[string]any{"csp": "not-an-object"}},
					}},
				})
			}
		})
		cc := newHTTPTransportContext(t, srv.URL+"/mcp", model.Era20260728, "")
		if result := CheckMCPApps(cc); result.Status != StatusInconclusive {
			t.Fatalf("malformed _meta.ui status = %s, want inconclusive", result.Status)
		}
	})
}

func TestMCPAppsLegacyEraAndCatalog(t *testing.T) {
	cc := &CheckContext{Era: model.Era20251125}
	if result := CheckMCPApps(cc); result.Status != StatusCompleted || len(result.Findings) != 0 {
		t.Fatalf("legacy result = %+v", result)
	}
	found := false
	for _, check := range DefaultChecks() {
		if check.CheckID == "EXT-05" {
			found = check.Run != nil && check.Name != ""
		}
	}
	if !found {
		t.Fatal("DefaultChecks missing EXT-05 CheckMCPApps")
	}
	expectations := map[string]struct {
		severity model.Severity
		cwe      []string
		owasp    []string
		level    model.NormativeLevel
	}{
		"APP-UNSAFE-INLINE-CSP":        {model.High, []string{"CWE-79", "CWE-693"}, []string{"MCP05", "MCP06"}, model.NormativeMUST},
		"APP-DESTRUCTIVE-TOOL-VISIBLE": {model.High, []string{"CWE-284", "CWE-732"}, []string{"MCP02", "MCP07"}, model.NormativeSHOULD},
		"APP-CSP-ORIGIN-INVALID":       {model.Medium, []string{"CWE-693", "CWE-346"}, []string{"MCP07"}, model.NormativeMUST},
		"APP-MISPLACED-PERMISSIONS":    {model.Medium, []string{"CWE-732"}, []string{"MCP02"}, model.NormativeMUST},
		"APP-DOM-XSS-OR-POSTMESSAGE":   {model.High, []string{"CWE-79", "CWE-345"}, []string{"MCP05"}, model.NormativeMUST},
	}
	for id, want := range expectations {
		entry, ok := findingCatalog[id]
		if !ok || entry.CheckID != "EXT-05" || entry.Severity != want.severity ||
			entry.Family != model.FamilyAppSecurity || !slices.Equal(entry.CWE, want.cwe) ||
			!slices.Equal(entry.OWASP, want.owasp) || !slices.Equal(entry.SpecRefs, []string{"SEP-1865"}) ||
			entry.NormativeLevel != want.level || entry.Title == "" || entry.Summary == "" || entry.Remediation == "" {
			t.Fatalf("catalog entry %s = %+v", id, entry)
		}
	}
}
