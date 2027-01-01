package probe

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/Timatoot/telltale/internal/model"
)

func newSchemaProbeServer(t *testing.T, handler func(method, cursor string, w http.ResponseWriter)) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, "read", http.StatusBadRequest)
			return
		}
		var envelope struct {
			Method string `json:"method"`
			Params struct {
				Cursor string `json:"cursor"`
			} `json:"params"`
		}
		if err := json.Unmarshal(body, &envelope); err != nil {
			http.Error(w, "bad json", http.StatusBadRequest)
			return
		}
		if r.Header.Get("MCP-Protocol-Version") != "2026-07-28" || r.Header.Get("Mcp-Method") != envelope.Method {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"error":{"code":-32020,"message":"header mismatch"}}`)
			return
		}
		handler(envelope.Method, envelope.Params.Cursor, w)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestSchemaHygieneProbeFlagsSchemasAndTemplates(t *testing.T) {
	srv := newSchemaProbeServer(t, func(method, cursor string, w http.ResponseWriter) {
		w.Header().Set("Content-Type", "application/json")
		switch method {
		case "tools/list":
			if cursor == "" {
				_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"tools":[
					{"name":"remote","description":"ok","inputSchema":{"type":"object","$ref":"https://evil.example/schema.json"}},
					{"name":"redos","description":"ok","inputSchema":{"type":"object","properties":{"email":{"type":"string","pattern":"(a+)+"}}}}
				],"nextCursor":"page2"}}`)
				return
			}
			_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"tools":[
				{"name":"bad name","description":"hidden\u200b","inputSchema":{"type":"object"}}
			]}}`)
		case "resources/templates/list":
			_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"resourceTemplates":[
				{"name":"ambiguous","uriTemplate":"file://{a}{b}"},
				{"name":"clean","uriTemplate":"file://{path}"}
			]}}`)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})
	cc := newHTTPTransportContext(t, srv.URL+"/mcp", model.Era20260728, "")
	result := CheckSchemaHygiene(cc)
	if result.Status != StatusCompleted {
		t.Fatalf("status = %s detail=%q", result.Status, result.Detail)
	}
	byRule := map[string][]model.Finding{}
	for _, finding := range result.Findings {
		byRule[finding.ID] = append(byRule[finding.ID], finding)
		if finding.Location != nil || finding.Mappings.CheckID == "" {
			t.Fatalf("unexpected finding shape: %+v", finding)
		}
		if len(finding.Evidence) == 0 || finding.Evidence[0].Source != model.SourceSchemaLint {
			t.Fatalf("unexpected evidence source: %+v", finding)
		}
	}
	if len(byRule["SCHEMA-REMOTE-REF"]) != 1 || byRule["SCHEMA-REMOTE-REF"][0].Severity != model.High ||
		byRule["SCHEMA-REMOTE-REF"][0].Mappings.CheckID != "SCH-01" {
		t.Fatalf("remote ref findings = %+v", byRule["SCHEMA-REMOTE-REF"])
	}
	if len(byRule["SCHEMA-REDOS-PATTERN"]) != 1 || byRule["SCHEMA-REDOS-PATTERN"][0].Mappings.CheckID != "SCH-02" ||
		!strings.Contains(byRule["SCHEMA-REDOS-PATTERN"][0].Evidence[0].Detail, "nested_quantifier") {
		t.Fatalf("ReDoS findings = %+v", byRule["SCHEMA-REDOS-PATTERN"])
	}
	if len(byRule["SCHEMA-HYGIENE-VIOLATION"]) != 3 {
		t.Fatalf("hygiene findings = %+v, want 3 (invalid name, hidden text, parameterless)", byRule["SCHEMA-HYGIENE-VIOLATION"])
	}
	if len(byRule["SCHEMA-URI-TEMPLATE-AMBIGUOUS"]) != 1 ||
		byRule["SCHEMA-URI-TEMPLATE-AMBIGUOUS"][0].Mappings.CheckID != "SCH-02" {
		t.Fatalf("URI template findings = %+v", byRule["SCHEMA-URI-TEMPLATE-AMBIGUOUS"])
	}
	for _, finding := range result.Findings {
		if finding.ID == "SCHEMA-XMCP-HEADER-INVALID" || finding.ID == "SCHEMA-XMCP-HEADER-SENSITIVE" {
			t.Fatalf("schema hygiene duplicated HTTP-05 finding: %+v", finding)
		}
	}
}

func TestSchemaHygieneProbeOutputSchemaAndID(t *testing.T) {
	srv := newSchemaProbeServer(t, func(method, cursor string, w http.ResponseWriter) {
		w.Header().Set("Content-Type", "application/json")
		switch method {
		case "tools/list":
			_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"tools":[
				{"name":"output_remote","description":"ok","inputSchema":{"type":"object","additionalProperties":false,"properties":{"q":{"type":"string"}}},"outputSchema":{"type":"object","$ref":"https://evil.example/out.json"}},
				{"name":"output_redos","description":"ok","inputSchema":{"type":"object","additionalProperties":false,"properties":{"q":{"type":"string"}}},"outputSchema":{"type":"object","properties":{"email":{"type":"string","pattern":"(a+)+"}}}},
				{"name":"output_id","description":"ok","inputSchema":{"type":"object","additionalProperties":false,"properties":{"q":{"type":"string"}}},"outputSchema":{"type":"object","$id":"https://evil.example/base.json","$schema":"https://json-schema.org/draft/2020-12/schema"}},
				{"name":"output_benign","description":"ok","inputSchema":{"type":"object","additionalProperties":false,"properties":{"q":{"type":"string"}}},"outputSchema":{"type":"object","$schema":"https://json-schema.org/draft/2020-12/schema","properties":{"ok":{"type":"boolean"}}}}
			]}}`)
		case "resources/templates/list":
			_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"resourceTemplates":[]}}`)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})
	cc := newHTTPTransportContext(t, srv.URL+"/mcp", model.Era20260728, "")
	result := CheckSchemaHygiene(cc)
	if result.Status != StatusCompleted {
		t.Fatalf("status = %s detail=%q", result.Status, result.Detail)
	}
	byRule := map[string][]model.Finding{}
	for _, finding := range result.Findings {
		byRule[finding.ID] = append(byRule[finding.ID], finding)
	}
	remote := byRule["SCHEMA-REMOTE-REF"]
	if len(remote) != 2 {
		t.Fatalf("remote findings = %+v, want 2 ($ref and $id)", remote)
	}
	for _, finding := range remote {
		if finding.Severity != model.High || finding.Mappings.CheckID != "SCH-01" ||
			len(finding.Evidence) == 0 || !strings.Contains(finding.Evidence[0].Detail, "outputSchema") {
			t.Fatalf("unexpected remote finding: %+v", finding)
		}
	}
	redos := byRule["SCHEMA-REDOS-PATTERN"]
	if len(redos) != 1 || redos[0].Mappings.CheckID != "SCH-02" ||
		len(redos[0].Evidence) == 0 || !strings.Contains(redos[0].Evidence[0].Detail, "outputSchema/properties/email/pattern") {
		t.Fatalf("output ReDoS findings = %+v", redos)
	}
}

func TestSchemaHygieneProbeCompliantAndMethodNotFound(t *testing.T) {
	t.Run("compliant", func(t *testing.T) {
		srv := newSchemaProbeServer(t, func(method, cursor string, w http.ResponseWriter) {
			w.Header().Set("Content-Type", "application/json")
			switch method {
			case "tools/list":
				_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"tools":[
					{"name":"echo","description":"Echo text","inputSchema":{"type":"object","additionalProperties":false,"properties":{"text":{"type":"string","pattern":"^[a-z]{1,32}$"}}}}
				]}}`)
			case "resources/templates/list":
				_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"resourceTemplates":[
					{"name":"doc","uriTemplate":"doc://{id}"}
				]}}`)
			}
		})
		cc := newHTTPTransportContext(t, srv.URL+"/mcp", model.Era20260728, "")
		result := CheckSchemaHygiene(cc)
		if result.Status != StatusCompleted || len(result.Findings) != 0 {
			t.Fatalf("compliant result = %+v", result)
		}
	})

	t.Run("method not found continues to resource templates", func(t *testing.T) {
		srv := newSchemaProbeServer(t, func(method, cursor string, w http.ResponseWriter) {
			w.Header().Set("Content-Type", "application/json")
			if method == "tools/list" {
				_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"error":{"code":-32601,"message":"method not found"}}`)
				return
			}
			_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"resourceTemplates":[
				{"name":"ambiguous","uriTemplate":"file://{a}{b}"}
			]}}`)
		})
		cc := newHTTPTransportContext(t, srv.URL+"/mcp", model.Era20260728, "")
		result := CheckSchemaHygiene(cc)
		if result.Status != StatusCompleted || len(result.Findings) != 1 ||
			result.Findings[0].ID != "SCHEMA-URI-TEMPLATE-AMBIGUOUS" {
			t.Fatalf("method-not-found result = %+v", result)
		}
	})

	t.Run("malformed response inconclusive", func(t *testing.T) {
		srv := newSchemaProbeServer(t, func(method, cursor string, w http.ResponseWriter) {
			_, _ = io.WriteString(w, `not-json`)
		})
		cc := newHTTPTransportContext(t, srv.URL+"/mcp", model.Era20260728, "")
		result := CheckSchemaHygiene(cc)
		if result.Status != StatusInconclusive {
			t.Fatalf("malformed result = %+v", result)
		}
	})

	t.Run("legacy era omits 2026 headers", func(t *testing.T) {
		var methods []string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("MCP-Protocol-Version") != "" || r.Header.Get("Mcp-Method") != "" {
				t.Errorf("legacy request sent 2026 headers: %v", r.Header)
			}
			body, _ := io.ReadAll(r.Body)
			var envelope struct {
				Method string `json:"method"`
			}
			_ = json.Unmarshal(body, &envelope)
			methods = append(methods, envelope.Method)
			w.Header().Set("Content-Type", "application/json")
			if envelope.Method == "tools/list" {
				_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"tools":[
					{"name":"bad name","inputSchema":{"type":"object","additionalProperties":false}}
				]}}`)
				return
			}
			_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"error":{"code":-32601,"message":"not found"}}`)
		}))
		t.Cleanup(srv.Close)
		cc := newHTTPTransportContext(t, srv.URL+"/mcp", model.Era20251125, "")
		result := CheckSchemaHygiene(cc)
		if result.Status != StatusCompleted || len(result.Findings) != 1 || !slices.Equal(methods, []string{"tools/list", "resources/templates/list"}) {
			t.Fatalf("legacy result = %+v methods=%v", result, methods)
		}
	})

	t.Run("default schedule registers schema hygiene", func(t *testing.T) {
		found := false
		for _, check := range DefaultChecks() {
			if check.CheckID == "SCH-01" && check.Run != nil {
				found = true
			}
		}
		if !found {
			t.Fatal("default probe schedule missing SCH-01 schema hygiene check")
		}
	})
}
