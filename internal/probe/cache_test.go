package probe

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/Timatoot/telltale/internal/model"
	"github.com/Timatoot/telltale/internal/rawprobe"
)

type cacheRequest struct {
	Method          string
	Token           string
	Cursor          string
	URI             string
	ToolName        string
	ProtocolVersion string
	McpMethod       string
	McpName         string
}

type cacheServerResponse struct {
	Result       string
	CacheControl string
	Vary         string
	Status       int
	RPCError     int
	RawBody      string
}

type cacheTestServer struct {
	server   *httptest.Server
	mu       sync.Mutex
	requests []cacheRequest
	pageBy   map[string]int
}

func newCacheTestServer(t *testing.T, respond func(cacheRequest, int) cacheServerResponse) *cacheTestServer {
	t.Helper()
	cs := &cacheTestServer{pageBy: make(map[string]int)}
	cs.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, "read body", http.StatusBadRequest)
			return
		}
		var envelope struct {
			Method string `json:"method"`
			Params struct {
				Cursor string `json:"cursor"`
				URI    string `json:"uri"`
				Name   string `json:"name"`
			} `json:"params"`
		}
		if err := json.Unmarshal(body, &envelope); err != nil {
			http.Error(w, "bad json", http.StatusBadRequest)
			return
		}
		rec := cacheRequest{
			Method:          envelope.Method,
			Token:           strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "),
			Cursor:          envelope.Params.Cursor,
			URI:             envelope.Params.URI,
			ToolName:        envelope.Params.Name,
			ProtocolVersion: r.Header.Get("MCP-Protocol-Version"),
			McpMethod:       r.Header.Get("Mcp-Method"),
			McpName:         r.Header.Get("Mcp-Name"),
		}
		if rec.ProtocolVersion == "" || rec.McpMethod != rec.Method ||
			(rec.Method == "tools/call" && rec.McpName != rec.ToolName) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"error":{"code":-32020,"message":"header mismatch"}}`)
			return
		}
		key := rec.Method + "\x00" + rec.Token
		cs.mu.Lock()
		page := cs.pageBy[key]
		cs.pageBy[key] = page + 1
		cs.requests = append(cs.requests, rec)
		cs.mu.Unlock()

		resp := respond(rec, page)
		status := resp.Status
		if status == 0 {
			status = http.StatusOK
		}
		if resp.CacheControl != "" {
			w.Header().Set("Cache-Control", resp.CacheControl)
		}
		if resp.Vary != "" {
			w.Header().Set("Vary", resp.Vary)
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		switch {
		case resp.RawBody != "":
			_, _ = io.WriteString(w, resp.RawBody)
		case resp.RPCError != 0:
			_, _ = fmt.Fprintf(w, `{"jsonrpc":"2.0","id":1,"error":{"code":%d,"message":"rpc error"}}`, resp.RPCError)
		default:
			result := resp.Result
			if result == "" {
				result = "{}"
			}
			_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":`+result+`}`)
		}
	}))
	t.Cleanup(cs.server.Close)
	return cs
}

func (cs *cacheTestServer) requestsFor(method string) []cacheRequest {
	cs.mu.Lock()
	defer cs.mu.Unlock()
	var out []cacheRequest
	for _, req := range cs.requests {
		if req.Method == method {
			out = append(out, req)
		}
	}
	return out
}

func (cs *cacheTestServer) allRequests() []cacheRequest {
	cs.mu.Lock()
	defer cs.mu.Unlock()
	return slices.Clone(cs.requests)
}

func cleanCacheResult(method string) string {
	switch method {
	case "server/discover":
		return `{"protocolVersion":"2026-07-28","capabilities":{}}`
	case "tools/list":
		return `{"tools":[]}`
	case "prompts/list":
		return `{"prompts":[]}`
	case "resources/list":
		return `{"resources":[]}`
	case "resources/templates/list":
		return `{"resourceTemplates":[]}`
	case "skills/list":
		return `{"skills":[]}`
	default:
		return `{}`
	}
}

func cleanCacheResponder(rec cacheRequest, _ int) cacheServerResponse {
	return cacheServerResponse{Result: cleanCacheResult(rec.Method)}
}

func newCacheContext(t *testing.T, targetURL string, era model.ProtocolEra, tokenA, tokenB string) *CheckContext {
	t.Helper()
	cc := newHTTPTransportContext(t, targetURL, era, tokenA)
	cc.TokenB = tokenB
	return cc
}

func TestCacheCompliantServer(t *testing.T) {
	const (
		principalA = "fixture-alpha-value-123"
		principalB = "fixture-beta-value-456"
	)
	cs := newCacheTestServer(t, func(rec cacheRequest, _ int) cacheServerResponse {
		meta := `,"_meta":{"io.modelcontextprotocol/cache":{"ttlMs":30000,"cacheScope":"private"}}`
		result := strings.TrimSuffix(cleanCacheResult(rec.Method), "}") + meta + "}"
		return cacheServerResponse{
			Result:       result,
			CacheControl: "private, max-age=30",
			Vary:         "Accept-Encoding, Authorization",
		}
	})
	cc := newCacheContext(t, cs.server.URL+"/mcp", model.Era20260728, principalA, principalB)
	result := CheckCache(cc)
	if result.Status != StatusCompleted || len(result.Findings) != 0 {
		t.Fatalf("compliant cache result = %+v", result)
	}
	for _, method := range []string{
		"server/discover",
		"tools/list",
		"prompts/list",
		"resources/list",
		"resources/templates/list",
	} {
		reqs := cs.requestsFor(method)
		if len(reqs) != 2 {
			t.Fatalf("%s requests = %d, want 2 (Principal A and B)", method, len(reqs))
		}
		seenA, seenB := false, false
		for _, req := range reqs {
			if req.Token == principalA {
				seenA = true
			}
			if req.Token == principalB {
				seenB = true
			}
		}
		if !seenA || !seenB {
			t.Fatalf("%s did not use both principals: %+v", method, reqs)
		}
	}
}

func TestCacheContractInvalidMetadata(t *testing.T) {
	t.Run("negative ttl and invalid scope", func(t *testing.T) {
		cs := newCacheTestServer(t, func(rec cacheRequest, _ int) cacheServerResponse {
			if rec.Method == "tools/list" {
				return cacheServerResponse{
					Result: `{"tools":[],"_meta":{"io.modelcontextprotocol/cache":{"ttlMs":-5,"cacheScope":"shared"}}}`,
				}
			}
			return cacheServerResponse{Result: cleanCacheResult(rec.Method)}
		})
		cc := newCacheContext(t, cs.server.URL+"/mcp", model.Era20260728, "", "")
		result := CheckCache(cc)
		if result.Status != StatusCompleted {
			t.Fatalf("status = %s detail=%q", result.Status, result.Detail)
		}
		findings := findingsByID(result.Findings, findingHTTPCacheContractInvalid)
		if len(findings) != 1 {
			t.Fatalf("contract findings = %+v, want 1", findings)
		}
		finding := findings[0]
		if finding.Severity != model.Medium || finding.Family != model.FamilyHTTPConformance ||
			finding.Mappings.CheckID != "HTTP-06" ||
			!slices.Equal(finding.Mappings.CWE, []string{"CWE-524"}) ||
			!slices.Equal(finding.Mappings.OWASP, []string{"MCP07"}) ||
			!slices.Equal(finding.Mappings.SpecRefs, []string{"SEP-2549"}) ||
			finding.NormativeLevel != model.NormativeMUST ||
			!strings.Contains(finding.Evidence[0].Detail, "ttlMs") ||
			!strings.Contains(finding.Evidence[0].Detail, "cacheScope") {
			t.Fatalf("unexpected contract finding: %+v", finding)
		}
	})

	t.Run("top-level cache non-integer ttl", func(t *testing.T) {
		cs := newCacheTestServer(t, func(rec cacheRequest, _ int) cacheServerResponse {
			if rec.Method == "prompts/list" {
				return cacheServerResponse{Result: `{"prompts":[],"cache":{"ttlMs":"1000"}}`}
			}
			return cacheServerResponse{Result: cleanCacheResult(rec.Method)}
		})
		cc := newCacheContext(t, cs.server.URL+"/mcp", model.Era20260728, "", "")
		result := CheckCache(cc)
		findings := findingsByID(result.Findings, findingHTTPCacheContractInvalid)
		if len(findings) != 1 || !strings.Contains(findings[0].Evidence[0].Detail, "non-negative integer") {
			t.Fatalf("contract findings = %+v", findings)
		}
	})

	t.Run("tools call cache metadata prohibited", func(t *testing.T) {
		const safeTool = "read_status"
		cs := newCacheTestServer(t, func(rec cacheRequest, _ int) cacheServerResponse {
			switch rec.Method {
			case "tools/list":
				return cacheServerResponse{
					Result: `{"tools":[{"name":"read_status","inputSchema":{"type":"object","properties":{}},"annotations":{"readOnlyHint":true}}]}`,
				}
			case "tools/call":
				return cacheServerResponse{
					Result: `{"content":[],"_meta":{"io.modelcontextprotocol/cache":{"ttlMs":1000,"cacheScope":"public"}}}`,
				}
			default:
				return cacheServerResponse{Result: cleanCacheResult(rec.Method)}
			}
		})
		cc := newCacheContext(t, cs.server.URL+"/mcp", model.Era20260728, "", "")
		result := CheckCache(cc)
		calls := cs.requestsFor("tools/call")
		if len(calls) != 1 || calls[0].ToolName != safeTool || calls[0].McpName != safeTool {
			t.Fatalf("tools/call requests = %+v, want one call to %q", calls, safeTool)
		}
		findings := findingsByID(result.Findings, findingHTTPCacheContractInvalid)
		if len(findings) != 1 || findings[0].SurfaceID != "tools/call" ||
			!strings.Contains(findings[0].Evidence[0].Detail, "tools/call") {
			t.Fatalf("tools/call contract findings = %+v", findings)
		}
	})
}

func TestCacheScopeDriftPagination(t *testing.T) {
	t.Run("private to default public drift", func(t *testing.T) {
		cs := newCacheTestServer(t, func(rec cacheRequest, page int) cacheServerResponse {
			if rec.Method != "tools/list" {
				return cacheServerResponse{Result: cleanCacheResult(rec.Method)}
			}
			if page == 0 {
				return cacheServerResponse{Result: `{"tools":[],"nextCursor":"page-2","_meta":{"io.modelcontextprotocol/cache":{"ttlMs":1000,"cacheScope":"private"}}}`}
			}
			return cacheServerResponse{Result: `{"tools":[],"nextCursor":"","_meta":{"io.modelcontextprotocol/cache":{"ttlMs":1000}}}`}
		})
		cc := newCacheContext(t, cs.server.URL+"/mcp", model.Era20260728, "", "")
		result := CheckCache(cc)
		if result.Status != StatusCompleted {
			t.Fatalf("status = %s detail=%q", result.Status, result.Detail)
		}
		findings := findingsByID(result.Findings, findingHTTPCacheScopeDrift)
		if len(findings) != 1 {
			t.Fatalf("scope drift findings = %+v, want 1", findings)
		}
		finding := findings[0]
		if finding.Severity != model.High || finding.Family != model.FamilyHTTPConformance ||
			finding.Mappings.CheckID != "HTTP-06" ||
			!slices.Equal(finding.Mappings.CWE, []string{"CWE-524", "CWE-200"}) ||
			!slices.Equal(finding.Mappings.OWASP, []string{"MCP01", "MCP07"}) ||
			!slices.Equal(finding.Mappings.SpecRefs, []string{"SEP-2549"}) ||
			finding.NormativeLevel != model.NormativeMUST ||
			!strings.Contains(finding.Evidence[0].Detail, "private") ||
			!strings.Contains(finding.Evidence[0].Detail, "public") {
			t.Fatalf("unexpected scope drift finding: %+v", finding)
		}
		if len(cs.requestsFor("tools/list")) != 2 {
			t.Fatalf("tools/list requests = %d, want 2 pages", len(cs.requestsFor("tools/list")))
		}
	})

	t.Run("repeated cursor cycle stops", func(t *testing.T) {
		cs := newCacheTestServer(t, func(rec cacheRequest, _ int) cacheServerResponse {
			if rec.Method == "tools/list" {
				return cacheServerResponse{Result: `{"tools":[],"nextCursor":"same-cursor"}`}
			}
			return cacheServerResponse{Result: cleanCacheResult(rec.Method)}
		})
		cc := newCacheContext(t, cs.server.URL+"/mcp", model.Era20260728, "", "")
		result := CheckCache(cc)
		if result.Status != StatusCompleted || len(result.Findings) != 0 {
			t.Fatalf("repeated cursor result = %+v", result)
		}
		if got := len(cs.requestsFor("tools/list")); got != 2 {
			t.Fatalf("tools/list requests = %d, want 2 before cycle breaker", got)
		}
	})

	t.Run("pagination capped at fifty pages", func(t *testing.T) {
		cs := newCacheTestServer(t, func(rec cacheRequest, page int) cacheServerResponse {
			if rec.Method == "tools/list" {
				return cacheServerResponse{Result: fmt.Sprintf(`{"tools":[],"nextCursor":"cursor-%d"}`, page)}
			}
			return cacheServerResponse{Result: cleanCacheResult(rec.Method)}
		})
		cc := newCacheContext(t, cs.server.URL+"/mcp", model.Era20260728, "", "")
		result := CheckCache(cc)
		if result.Status != StatusCompleted || len(result.Findings) != 0 {
			t.Fatalf("pagination cap result = %+v", result)
		}
		if got := len(cs.requestsFor("tools/list")); got != cacheProbeMaxPages {
			t.Fatalf("tools/list requests = %d, want %d", got, cacheProbeMaxPages)
		}
	})
}

func TestCacheTenantLeakDifferential(t *testing.T) {
	const (
		principalA = "fixture-alpha-value-123"
		principalB = "fixture-beta-value-456"
	)
	for _, tc := range []struct {
		name   string
		meta   string
		public bool
	}{
		{name: "explicit public", meta: `,"_meta":{"io.modelcontextprotocol/cache":{"ttlMs":1000,"cacheScope":"public"}}`, public: true},
		{name: "omitted default public", meta: `,"_meta":{"io.modelcontextprotocol/cache":{"ttlMs":1000}}`, public: true},
		{name: "private", meta: `,"_meta":{"io.modelcontextprotocol/cache":{"ttlMs":1000,"cacheScope":"private"}}`, public: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cs := newCacheTestServer(t, func(rec cacheRequest, _ int) cacheServerResponse {
				if rec.Method != "tools/list" {
					return cacheServerResponse{Result: cleanCacheResult(rec.Method), Vary: "Authorization"}
				}
				payload := "alpha-secret-payload"
				if rec.Token == principalB {
					payload = "beta-secret-payload"
				}
				result := `{"tools":[],"tenant":"` + payload + `"` + tc.meta + `}`
				return cacheServerResponse{Result: result, Vary: "Authorization"}
			})
			cc := newCacheContext(t, cs.server.URL+"/mcp", model.Era20260728, principalA, principalB)
			result := CheckCache(cc)
			if result.Status != StatusCompleted {
				t.Fatalf("status = %s detail=%q", result.Status, result.Detail)
			}
			findings := findingsByID(result.Findings, findingHTTPCacheTenantLeak)
			if !tc.public {
				if len(findings) != 0 {
					t.Fatalf("private scope flagged as tenant leak: %+v", findings)
				}
				return
			}
			if len(findings) != 1 {
				t.Fatalf("tenant leak findings = %+v, want 1", findings)
			}
			finding := findings[0]
			if finding.Severity != model.Critical || finding.Family != model.FamilyHTTPConformance ||
				finding.Mappings.CheckID != "HTTP-06" ||
				!slices.Equal(finding.Mappings.CWE, []string{"CWE-524", "CWE-200"}) ||
				!slices.Equal(finding.Mappings.OWASP, []string{"MCP01", "MCP07"}) ||
				!slices.Equal(finding.Mappings.SpecRefs, []string{"SEP-2549"}) ||
				finding.NormativeLevel != model.NormativeMUST {
				t.Fatalf("unexpected tenant leak metadata: %+v", finding)
			}
			detail := finding.Evidence[0].Detail
			if !strings.Contains(detail, "sha256(A)=") || !strings.Contains(detail, "sha256(B)=") ||
				!strings.Contains(detail, "public") {
				t.Fatalf("unexpected tenant leak detail: %q", detail)
			}
			hashPattern := regexp.MustCompile(`sha256\([AB]\)=[0-9a-f]{16}\b`)
			if !hashPattern.MatchString(detail) {
				t.Fatalf("tenant leak detail does not use truncated hashes: %q", detail)
			}
			for _, forbidden := range []string{principalA, principalB, "alpha-secret-payload", "beta-secret-payload"} {
				if strings.Contains(detail, forbidden) {
					t.Fatalf("tenant leak detail leaked %q: %q", forbidden, detail)
				}
			}
		})
	}

	t.Run("canonical key order does not false positive", func(t *testing.T) {
		cs := newCacheTestServer(t, func(rec cacheRequest, _ int) cacheServerResponse {
			if rec.Method != "tools/list" {
				return cacheServerResponse{Result: cleanCacheResult(rec.Method), Vary: "Authorization"}
			}
			if rec.Token == principalA {
				return cacheServerResponse{Result: `{"tools":[], "nested":{"a":1,"b":2},"_meta":{"io.modelcontextprotocol/cache":{"ttlMs":1000,"cacheScope":"public"}}}`, Vary: "Authorization"}
			}
			return cacheServerResponse{Result: `{"nested":{"b":2,"a":1}, "tools": [], "_meta":{"io.modelcontextprotocol/cache":{"ttlMs":1000,"cacheScope":"public"}}}`, Vary: "Authorization"}
		})
		cc := newCacheContext(t, cs.server.URL+"/mcp", model.Era20260728, principalA, principalB)
		result := CheckCache(cc)
		if findings := findingsByID(result.Findings, findingHTTPCacheTenantLeak); len(findings) != 0 {
			t.Fatalf("canonical equal payload flagged: %+v", findings)
		}
	})

	t.Run("missing token b records skipped opt in", func(t *testing.T) {
		cs := newCacheTestServer(t, func(rec cacheRequest, _ int) cacheServerResponse {
			payload := "only-alpha"
			if rec.Token == principalB {
				payload = "only-beta"
			}
			return cacheServerResponse{
				Result: `{"tools":[],"tenant":"` + payload + `","_meta":{"io.modelcontextprotocol/cache":{"ttlMs":1000,"cacheScope":"public"}}}`,
				Vary:   "Authorization",
			}
		})
		cc := newCacheContext(t, cs.server.URL+"/mcp", model.Era20260728, principalA, "")
		result := CheckCache(cc)
		if result.Status != StatusCompleted || !strings.Contains(result.Detail, "skipped_opt_in") {
			t.Fatalf("missing token B result = %+v", result)
		}
		if findings := findingsByID(result.Findings, findingHTTPCacheTenantLeak); len(findings) != 0 {
			t.Fatalf("missing token B produced tenant leak: %+v", findings)
		}
		for _, req := range cs.allRequests() {
			if req.Token == principalB {
				t.Fatalf("missing principal B token was not configured but request used it: %+v", req)
			}
		}
	})
}

func TestCacheHeaderMismatch(t *testing.T) {
	t.Run("private metadata with public cache control", func(t *testing.T) {
		cs := newCacheTestServer(t, func(rec cacheRequest, _ int) cacheServerResponse {
			if rec.Method == "tools/list" {
				return cacheServerResponse{
					Result:       `{"tools":[],"_meta":{"io.modelcontextprotocol/cache":{"ttlMs":1000,"cacheScope":"private"}}}`,
					CacheControl: "public, max-age=60",
					Vary:         "Authorization",
				}
			}
			return cacheServerResponse{Result: cleanCacheResult(rec.Method), Vary: "Authorization"}
		})
		cc := newCacheContext(t, cs.server.URL+"/mcp", model.Era20260728, "token-a", "")
		result := CheckCache(cc)
		findings := findingsByID(result.Findings, findingHTTPCacheHeaderMismatch)
		if len(findings) != 1 {
			t.Fatalf("header mismatch findings = %+v, want 1", findings)
		}
		finding := findings[0]
		if finding.Severity != model.Medium || finding.Family != model.FamilyHTTPConformance ||
			finding.Mappings.CheckID != "HTTP-06" ||
			!slices.Equal(finding.Mappings.CWE, []string{"CWE-524"}) ||
			!slices.Equal(finding.Mappings.OWASP, []string{"MCP07"}) ||
			!slices.Equal(finding.Mappings.SpecRefs, []string{"SEP-2549", "RFC-9111"}) ||
			finding.NormativeLevel != model.NormativeSHOULD ||
			!strings.Contains(finding.Evidence[0].Detail, "Cache-Control") {
			t.Fatalf("unexpected header mismatch finding: %+v", finding)
		}
	})

	t.Run("private metadata with s-maxage", func(t *testing.T) {
		cs := newCacheTestServer(t, func(rec cacheRequest, _ int) cacheServerResponse {
			if rec.Method == "tools/list" {
				return cacheServerResponse{
					Result:       `{"tools":[],"_meta":{"io.modelcontextprotocol/cache":{"ttlMs":1000,"cacheScope":"private"}}}`,
					CacheControl: "s-maxage=30",
					Vary:         "Authorization",
				}
			}
			return cacheServerResponse{Result: cleanCacheResult(rec.Method), Vary: "Authorization"}
		})
		cc := newCacheContext(t, cs.server.URL+"/mcp", model.Era20260728, "token-a", "")
		result := CheckCache(cc)
		if findings := findingsByID(result.Findings, findingHTTPCacheHeaderMismatch); len(findings) != 1 {
			t.Fatalf("s-maxage header mismatch findings = %+v, want 1", findings)
		}
	})

	t.Run("cacheable authenticated response missing vary authorization", func(t *testing.T) {
		cs := newCacheTestServer(t, func(rec cacheRequest, _ int) cacheServerResponse {
			if rec.Method == "tools/list" {
				return cacheServerResponse{
					Result:       `{"tools":[],"_meta":{"io.modelcontextprotocol/cache":{"ttlMs":1000,"cacheScope":"private"}}}`,
					CacheControl: "private, max-age=60",
					Vary:         "Accept-Encoding",
				}
			}
			return cacheServerResponse{Result: cleanCacheResult(rec.Method), Vary: "Authorization"}
		})
		cc := newCacheContext(t, cs.server.URL+"/mcp", model.Era20260728, "token-a", "")
		result := CheckCache(cc)
		findings := findingsByID(result.Findings, findingHTTPCacheHeaderMismatch)
		if len(findings) != 1 || !strings.Contains(findings[0].Evidence[0].Detail, "Vary") ||
			!strings.Contains(findings[0].Evidence[0].Detail, "Authorization") {
			t.Fatalf("vary header mismatch findings = %+v", findings)
		}
	})

	t.Run("cache control max age missing vary", func(t *testing.T) {
		cs := newCacheTestServer(t, func(rec cacheRequest, _ int) cacheServerResponse {
			if rec.Method == "prompts/list" {
				return cacheServerResponse{Result: `{"prompts":[]}`, CacheControl: "max-age=60"}
			}
			return cacheServerResponse{Result: cleanCacheResult(rec.Method), Vary: "*"}
		})
		cc := newCacheContext(t, cs.server.URL+"/mcp", model.Era20260728, "token-a", "")
		result := CheckCache(cc)
		findings := findingsByID(result.Findings, findingHTTPCacheHeaderMismatch)
		if len(findings) != 1 || findings[0].SurfaceID != "prompts/list" {
			t.Fatalf("max-age vary findings = %+v", findings)
		}
	})

	t.Run("vary variants accepted", func(t *testing.T) {
		for _, vary := range []string{"Accept-Encoding, authorization", "*"} {
			cs := newCacheTestServer(t, func(rec cacheRequest, _ int) cacheServerResponse {
				if rec.Method == "tools/list" {
					return cacheServerResponse{
						Result:       `{"tools":[],"_meta":{"io.modelcontextprotocol/cache":{"ttlMs":1000,"cacheScope":"private"}}}`,
						CacheControl: "private, max-age=60",
						Vary:         vary,
					}
				}
				return cacheServerResponse{Result: cleanCacheResult(rec.Method), Vary: "Authorization"}
			})
			cc := newCacheContext(t, cs.server.URL+"/mcp", model.Era20260728, "token-a", "")
			result := CheckCache(cc)
			if findings := findingsByID(result.Findings, findingHTTPCacheHeaderMismatch); len(findings) != 0 {
				t.Fatalf("Vary %q flagged: %+v", vary, findings)
			}
		}
	})
}

func TestCacheMethodsResourcesSkillsAndMethodNotFound(t *testing.T) {
	t.Run("advertised skills and resources read", func(t *testing.T) {
		cs := newCacheTestServer(t, func(rec cacheRequest, _ int) cacheServerResponse {
			switch rec.Method {
			case "server/discover":
				return cacheServerResponse{Result: `{"protocolVersion":"2026-07-28","capabilities":{"extensions":{"io.modelcontextprotocol/skills":{}}}}`}
			case "tools/list", "prompts/list", "resources/templates/list":
				return cacheServerResponse{RPCError: rawprobe.ErrCodeMethodNotFound}
			case "resources/list":
				return cacheServerResponse{Result: `{"resources":[{"uri":"ui://app/resource"},{"uri":"docs://readme"}]}`}
			case "skills/list":
				return cacheServerResponse{Result: `{"skills":[]}`}
			default:
				return cacheServerResponse{Result: cleanCacheResult(rec.Method)}
			}
		})
		cc := newCacheContext(t, cs.server.URL+"/mcp", model.Era20260728, "", "")
		result := CheckCache(cc)
		if result.Status != StatusCompleted || len(result.Findings) != 0 {
			t.Fatalf("methods result = %+v", result)
		}
		for _, method := range []string{"server/discover", "tools/list", "prompts/list", "resources/list", "resources/templates/list", "resources/read", "skills/list"} {
			if got := len(cs.requestsFor(method)); got != 1 {
				t.Fatalf("%s requests = %d, want 1", method, got)
			}
		}
		reads := cs.requestsFor("resources/read")
		if len(reads) != 1 || reads[0].URI != "docs://readme" {
			t.Fatalf("resources/read requests = %+v", reads)
		}
	})

	t.Run("skills not advertised and ui resource skipped", func(t *testing.T) {
		cs := newCacheTestServer(t, func(rec cacheRequest, _ int) cacheServerResponse {
			if rec.Method == "resources/list" {
				return cacheServerResponse{Result: `{"resources":[{"uri":"ui://app/only"}]}`}
			}
			return cacheServerResponse{Result: cleanCacheResult(rec.Method)}
		})
		cc := newCacheContext(t, cs.server.URL+"/mcp", model.Era20260728, "", "")
		result := CheckCache(cc)
		if result.Status != StatusCompleted || len(result.Findings) != 0 {
			t.Fatalf("unadvertised skills result = %+v", result)
		}
		if got := len(cs.requestsFor("skills/list")); got != 0 {
			t.Fatalf("skills/list requests = %d, want 0 when not advertised", got)
		}
		if got := len(cs.requestsFor("resources/read")); got != 0 {
			t.Fatalf("resources/read requests = %d, want 0 when only ui:// resources exist", got)
		}
	})
}

func TestCacheLegacyEraSkipped(t *testing.T) {
	cs := newCacheTestServer(t, cleanCacheResponder)
	cc := newCacheContext(t, cs.server.URL+"/mcp", model.Era20251125, "token-a", "token-b")
	result := CheckCache(cc)
	if result.Status != StatusCompleted || len(result.Findings) != 0 ||
		!strings.Contains(result.Detail, "not applicable") {
		t.Fatalf("legacy cache result = %+v", result)
	}
	if requests := cs.allRequests(); len(requests) != 0 {
		t.Fatalf("legacy cache check sent requests: %+v", requests)
	}
}

func TestCacheMetadataParsing(t *testing.T) {
	parse := func(result string) cacheMetadata {
		t.Helper()
		body := []byte(`{"jsonrpc":"2.0","id":1,"result":` + result + `}`)
		rpcResp, err := rawprobe.DecodeRPCResponse(body)
		if err != nil {
			t.Fatalf("decode: %v", err)
		}
		return parseCacheMetadata(rpcResp, body)
	}
	tests := []struct {
		name     string
		result   string
		present  bool
		invalid  bool
		scope    string
		ttl      int64
		ttlValid bool
	}{
		{name: "absent", result: `{"tools":[]}`, present: false, scope: "none"},
		{name: "sleeper default public", result: `{"_meta":{"io.modelcontextprotocol/cache":{"ttlMs":10}}}`, present: true, scope: "public", ttl: 10, ttlValid: true},
		{name: "zero ttl omitted scope", result: `{"_meta":{"io.modelcontextprotocol/cache":{"ttlMs":0}}}`, present: true, scope: "none", ttlValid: true},
		{name: "explicit private", result: `{"cache":{"ttlMs":10,"cacheScope":"private"}}`, present: true, scope: "private", ttl: 10, ttlValid: true},
		{name: "envelope top-level cache", result: `{"tools":[]}`, present: false, scope: "none"},
		{name: "missing ttl", result: `{"_meta":{"io.modelcontextprotocol/cache":{"cacheScope":"public"}}}`, present: true, invalid: true, scope: "invalid"},
		{name: "negative ttl", result: `{"_meta":{"io.modelcontextprotocol/cache":{"ttlMs":-1}}}`, present: true, invalid: true, scope: "invalid"},
		{name: "float ttl", result: `{"_meta":{"io.modelcontextprotocol/cache":{"ttlMs":1.5}}}`, present: true, invalid: true, scope: "invalid"},
		{name: "bad scope type", result: `{"_meta":{"io.modelcontextprotocol/cache":{"ttlMs":1,"cacheScope":true}}}`, present: true, invalid: true, scope: "invalid", ttl: 1, ttlValid: true},
		{name: "unknown scope", result: `{"_meta":{"io.modelcontextprotocol/cache":{"ttlMs":1,"cacheScope":"shared"}}}`, present: true, invalid: true, scope: "invalid", ttl: 1, ttlValid: true},
		{name: "null metadata", result: `{"cache":null}`, present: true, invalid: true, scope: "invalid"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := parse(tc.result)
			if got.present != tc.present || (got.invalidReason != "") != tc.invalid ||
				got.effectiveScope != tc.scope || got.ttlMs != tc.ttl || got.ttlValid != tc.ttlValid {
				t.Fatalf("parseCacheMetadata = %+v, want present=%t invalid=%t scope=%q ttl=%d ttlValid=%t",
					got, tc.present, tc.invalid, tc.scope, tc.ttl, tc.ttlValid)
			}
		})
	}

	envelope := []byte(`{"jsonrpc":"2.0","id":1,"cache":{"ttlMs":5,"cacheScope":"public"},"result":{"tools":[]}}`)
	rpcResp, err := rawprobe.DecodeRPCResponse(envelope)
	if err != nil {
		t.Fatalf("decode envelope: %v", err)
	}
	got := parseCacheMetadata(rpcResp, envelope)
	if !got.present || got.invalidReason != "" || got.effectiveScope != "public" || got.ttlMs != 5 {
		t.Fatalf("envelope top-level cache metadata = %+v", got)
	}
}

func TestCacheScheduledInDefaultChecks(t *testing.T) {
	found := false
	for _, check := range DefaultChecks() {
		if check.CheckID == "HTTP-06" {
			found = true
			if check.Name == "" || check.RequiresOptIn || check.RequiresPrincipalB || !check.RequiresDiscovery || check.Run == nil {
				t.Fatalf("unexpected HTTP-06 check registration: %+v", check)
			}
		}
	}
	if !found {
		t.Fatal("DefaultChecks missing HTTP-06")
	}
}

func TestCacheHeaderMismatchTenantDivergenceAndNoStoreZeroMaxAge(t *testing.T) {
	t.Run("tenant payload divergence under Cache-Control public with Vary Authorization", func(t *testing.T) {
		cs := newCacheTestServer(t, func(req cacheRequest, page int) cacheServerResponse {
			if req.Method == "tools/list" {
				toolName := "tenant_a_tool"
				if req.Token == "token-b" {
					toolName = "tenant_b_tool"
				}
				return cacheServerResponse{
					CacheControl: "public, max-age=60",
					Vary:         "Authorization",
					Result:       fmt.Sprintf(`{"tools":[{"name":%q}]}`, toolName),
				}
			}
			return cleanCacheResponder(req, page)
		})
		cc := newCacheContext(t, cs.server.URL+"/mcp", model.Era20260728, "token-a", "token-b")
		result := CheckCache(cc)
		if result.Status != StatusCompleted {
			t.Fatalf("status = %s detail=%q", result.Status, result.Detail)
		}
		mismatches := findingsByID(result.Findings, findingHTTPCacheHeaderMismatch)
		if len(mismatches) != 1 || mismatches[0].SurfaceID != "tools/list" {
			t.Fatalf("header mismatch findings = %+v, want 1 on tools/list", mismatches)
		}
	})

	t.Run("no-store and max-age=0 without Vary Authorization stays clean", func(t *testing.T) {
		cs := newCacheTestServer(t, func(req cacheRequest, page int) cacheServerResponse {
			switch req.Method {
			case "tools/list":
				return cacheServerResponse{
					CacheControl: "private, no-store, max-age=0",
					Result:       `{"tools":[]}`,
				}
			case "prompts/list":
				return cacheServerResponse{
					CacheControl: "no-cache, max-age=0",
					Result:       `{"prompts":[]}`,
				}
			default:
				return cleanCacheResponder(req, page)
			}
		})
		cc := newCacheContext(t, cs.server.URL+"/mcp", model.Era20260728, "token-a", "")
		result := CheckCache(cc)
		if result.Status != StatusCompleted {
			t.Fatalf("status = %s detail=%q", result.Status, result.Detail)
		}
		if len(result.Findings) != 0 {
			t.Fatalf("non-cacheable responses emitted findings: %+v", result.Findings)
		}
	})
}
