package probe

import (
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/Timatoot/telltale/internal/model"
	"github.com/Timatoot/telltale/internal/rawprobe"
)

type headerSmugglingServerOptions struct {
	acceptAll      bool
	staleDraftCode bool
	authToken      string
	skipNameCheck  bool
	dispatcherMiss bool
	toolsJSON      string
	toolsResult    string
	toolsPages     int
}

func newHeaderSmugglingServer(t *testing.T, opts headerSmugglingServerOptions) (*httptest.Server, *int, *[]string) {
	t.Helper()
	var mu sync.Mutex
	requests := 0
	var calledTools []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		requests++
		mu.Unlock()
		if opts.authToken != "" && r.Header.Get("Authorization") != "Bearer "+opts.authToken {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, "read", http.StatusBadRequest)
			return
		}
		var envelope struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
			Params struct {
				Name   string `json:"name"`
				Cursor string `json:"cursor"`
			} `json:"params"`
		}
		if err := json.Unmarshal(body, &envelope); err != nil {
			http.Error(w, "bad json", http.StatusBadRequest)
			return
		}
		if opts.acceptAll {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"accepted":true}}`)
			return
		}
		rejectHeader := func() {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			if opts.staleDraftCode {
				_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"error":{"code":-32001,"message":"draft header mismatch"}}`)
				return
			}
			_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"error":{"code":-32020,"message":"header mismatch"}}`)
		}
		if opts.dispatcherMiss && envelope.Method == "tools/call" {
			mu.Lock()
			calledTools = append(calledTools, envelope.Params.Name)
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":4,"error":{"code":-32602,"message":"unknown tool"}}`)
			return
		}
		if r.Header.Get("MCP-Protocol-Version") != "2026-07-28" ||
			r.Header.Get("Mcp-Method") == "" || r.Header.Get("Mcp-Method") != envelope.Method {
			rejectHeader()
			return
		}
		if !opts.skipNameCheck && envelope.Method == "tools/call" && r.Header.Get("Mcp-Name") != envelope.Params.Name {
			rejectHeader()
			return
		}
		for key, values := range r.Header {
			if !strings.HasPrefix(strings.ToLower(key), "mcp-param-") {
				continue
			}
			valid := len(values) == 1 && strings.HasPrefix(values[0], "=?base64?") && strings.HasSuffix(values[0], "?=")
			if valid {
				payload := strings.TrimSuffix(strings.TrimPrefix(values[0], "=?base64?"), "?=")
				_, err := base64.StdEncoding.DecodeString(payload)
				valid = err == nil
			}
			if !valid {
				rejectHeader()
				return
			}
		}
		w.Header().Set("Content-Type", "application/json")
		switch envelope.Method {
		case "server/discover":
			_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2026-07-28","capabilities":{}}}`)
		case "tools/list":
			if opts.toolsResult != "" {
				_, _ = io.WriteString(w, opts.toolsResult)
				return
			}
			if opts.toolsPages > 0 {
				opts.toolsPages--
				next := ""
				if opts.toolsPages > 0 {
					next = "cursor-next"
				}
				pages, _ := json.Marshal(map[string]any{"tools": []any{}, "nextCursor": next})
				_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":`+string(pages)+`}`)
				return
			}
			tools := opts.toolsJSON
			if tools == "" {
				tools = `[]`
			}
			_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"tools":`+tools+`}}`)
		case "tools/call":
			mu.Lock()
			calledTools = append(calledTools, envelope.Params.Name)
			mu.Unlock()
			_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":4,"result":{"content":[]}}`)
		case "resources/read":
			_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":9,"error":{"code":-32602,"message":"resource not found"}}`)
		default:
			rejectHeader()
		}
	}))
	t.Cleanup(srv.Close)
	return srv, &requests, &calledTools
}

func TestHeaderSmugglingCompliantServer(t *testing.T) {
	srv, requests, calledTools := newHeaderSmugglingServer(t, headerSmugglingServerOptions{})
	cc := newHTTPTransportContext(t, srv.URL+"/mcp", model.Era20260728, "")
	result := CheckHeaderSmuggling(cc)
	if result.Status != StatusCompleted || len(result.Findings) != 0 {
		t.Fatalf("compliant server result = %+v", result)
	}
	if *requests != 9 {
		t.Fatalf("requests = %d, want 9 (7 negative probes + lowercase header-name check + nonexistent resource probe)", *requests)
	}
	if len(*calledTools) != 0 {
		t.Fatalf("compliant server executed tool calls: %v", *calledTools)
	}
}

func TestHeaderSmugglingAcceptedProbesFlagged(t *testing.T) {
	srv, _, _ := newHeaderSmugglingServer(t, headerSmugglingServerOptions{acceptAll: true})
	cc := newHTTPTransportContext(t, srv.URL+"/mcp", model.Era20260728, "")
	result := CheckHeaderSmuggling(cc)
	if result.Status != StatusCompleted {
		t.Fatalf("status = %s detail=%q", result.Status, result.Detail)
	}
	findings := findingsByID(result.Findings, findingHTTPHeaderBodySmuggling)
	if len(findings) != len(headerSmugglingProbes) {
		t.Fatalf("smuggling findings = %d, want %d: %+v", len(findings), len(headerSmugglingProbes), findings)
	}
	surfaces := make([]string, 0, len(findings))
	for _, finding := range findings {
		surfaces = append(surfaces, finding.SurfaceID)
		if finding.Severity != model.High || finding.Family != model.FamilyHTTPConformance ||
			finding.Mappings.CheckID != "HTTP-04" ||
			!slices.Equal(finding.Mappings.CWE, []string{"CWE-444", "CWE-290"}) ||
			!slices.Equal(finding.Mappings.OWASP, []string{"MCP07"}) ||
			!slices.Equal(finding.Mappings.SpecRefs, []string{"SEP-2243"}) ||
			finding.NormativeLevel != model.NormativeMUST ||
			len(finding.Evidence) != 1 || finding.Evidence[0].Source != model.SourceRawProbe {
			t.Fatalf("unexpected smuggling finding metadata: %+v", finding)
		}
	}
	slices.Sort(surfaces)
	wantSurfaces := make([]string, len(headerSmugglingProbes))
	for i, probe := range headerSmugglingProbes {
		wantSurfaces[i] = probe.name
	}
	slices.Sort(wantSurfaces)
	if !slices.Equal(surfaces, wantSurfaces) {
		t.Fatalf("surfaces = %v, want %v", surfaces, wantSurfaces)
	}
}

func TestHeaderSmugglingDispatcherErrorReachesSmuggling(t *testing.T) {
	srv, _, calledTools := newHeaderSmugglingServer(t, headerSmugglingServerOptions{
		dispatcherMiss: true,
		skipNameCheck:  true,
	})
	cc := newHTTPTransportContext(t, srv.URL+"/mcp", model.Era20260728, "")
	result := CheckHeaderSmuggling(cc)
	if result.Status != StatusCompleted {
		t.Fatalf("status = %s detail=%q", result.Status, result.Detail)
	}
	findings := findingsByID(result.Findings, findingHTTPHeaderBodySmuggling)
	if len(findings) != 1 || findings[0].SurfaceID != "mismatched_mcp_name" {
		t.Fatalf("smuggling findings = %+v, want mismatched_mcp_name", findings)
	}
	if !strings.Contains(findings[0].Evidence[0].Detail, "-32602") {
		t.Fatalf("detail missing dispatcher error code: %q", findings[0].Evidence[0].Detail)
	}
	if !slices.Equal(*calledTools, []string{"telltale_probe_nonexistent"}) {
		t.Fatalf("called tools = %v, want only nonexistent probe target", *calledTools)
	}
}

func TestHeaderSmugglingStaleDraftCode(t *testing.T) {
	srv, _, _ := newHeaderSmugglingServer(t, headerSmugglingServerOptions{staleDraftCode: true})
	cc := newHTTPTransportContext(t, srv.URL+"/mcp", model.Era20260728, "")
	result := CheckHeaderSmuggling(cc)
	if result.Status != StatusCompleted {
		t.Fatalf("status = %s detail=%q", result.Status, result.Detail)
	}
	if got := findingsByID(result.Findings, findingHTTPHeaderBodySmuggling); len(got) != 0 {
		t.Fatalf("stale draft server flagged as smuggling: %+v", got)
	}
	stale := findingsByID(result.Findings, findingHTTPStaleDraftErrorCode)
	if len(stale) != 1 {
		t.Fatalf("stale findings = %+v, want 1", stale)
	}
	finding := stale[0]
	if finding.Severity != model.Low || finding.Family != model.FamilyHTTPConformance ||
		finding.Mappings.CheckID != "HTTP-04" ||
		!slices.Equal(finding.Mappings.CWE, []string{"CWE-755"}) ||
		!slices.Equal(finding.Mappings.OWASP, []string{"MCP07"}) ||
		!slices.Equal(finding.Mappings.SpecRefs, []string{"2026-07-28"}) ||
		finding.NormativeLevel != model.NormativeMUST ||
		!strings.Contains(finding.Evidence[0].Detail, "-32001") ||
		!strings.Contains(finding.Evidence[0].Detail, "mismatched_mcp_method") {
		t.Fatalf("unexpected stale finding: %+v", finding)
	}
}

func TestHeaderSmugglingLowercaseHeaderNameRejected(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"error":{"code":-32020,"message":"header mismatch"}}`)
	}))
	t.Cleanup(srv.Close)
	cc := newHTTPTransportContext(t, srv.URL+"/mcp", model.Era20260728, "")
	result := CheckHeaderSmuggling(cc)
	if result.Status != StatusCompleted {
		t.Fatalf("status = %s detail=%q", result.Status, result.Detail)
	}
	lowercaseSeen := false
	for _, finding := range result.Findings {
		if strings.Contains(finding.Evidence[0].Detail, "lowercase header names") {
			lowercaseSeen = true
		}
	}
	if !lowercaseSeen {
		t.Fatalf("lowercase header-name rejection not flagged: %+v", result.Findings)
	}
}

func TestHeaderSmugglingLegacyEraSkipped(t *testing.T) {
	srv, requests, _ := newHeaderSmugglingServer(t, headerSmugglingServerOptions{})
	cc := newHTTPTransportContext(t, srv.URL+"/mcp", model.Era20251125, "")
	result := CheckHeaderSmuggling(cc)
	if result.Status != StatusCompleted || len(result.Findings) != 0 {
		t.Fatalf("legacy result = %+v", result)
	}
	if *requests != 0 {
		t.Fatalf("legacy era sent %d requests", *requests)
	}
}

func TestHeaderSmugglingAttachesPrincipalToken(t *testing.T) {
	const token = "token-alpha-123"
	srv, _, _ := newHeaderSmugglingServer(t, headerSmugglingServerOptions{authToken: token})
	cc := newHTTPTransportContext(t, srv.URL+"/mcp", model.Era20260728, token)
	result := CheckHeaderSmuggling(cc)
	if result.Status != StatusCompleted || len(result.Findings) != 0 {
		t.Fatalf("authenticated compliant server result = %+v", result)
	}
}

func TestXMCPHeaderLiveProbeFindings(t *testing.T) {
	tools := `[
		{"name":"write_file","inputSchema":{"type":"object","properties":{
			"password":{"type":"string","x-mcp-header":"X-Password"},
			"region":{"type":"number","x-mcp-header":"Region"}
		}}},
		{"name":"read_file","inputSchema":{"type":"object","properties":{
			"path":{"type":"string","x-mcp-header":"X-Path"}
		}}}
	]`
	srv, _, _ := newHeaderSmugglingServer(t, headerSmugglingServerOptions{toolsJSON: tools})
	cc := newHTTPTransportContext(t, srv.URL+"/mcp", model.Era20260728, "")
	result := CheckXMCPHeader(cc)
	if result.Status != StatusCompleted {
		t.Fatalf("status = %s detail=%q", result.Status, result.Detail)
	}
	invalid := findingsByID(result.Findings, findingSchemaXMCPHeaderInvalid)
	if len(invalid) != 1 || invalid[0].SurfaceID != "write_file" {
		t.Fatalf("invalid findings = %+v, want one for write_file", invalid)
	}
	if invalid[0].Severity != model.Medium || invalid[0].Family != model.FamilySchemaHygiene ||
		invalid[0].Mappings.CheckID != "HTTP-05" ||
		!slices.Equal(invalid[0].Mappings.CWE, []string{"CWE-113", "CWE-20"}) ||
		!slices.Equal(invalid[0].Mappings.OWASP, []string{"MCP05"}) ||
		!slices.Equal(invalid[0].Mappings.SpecRefs, []string{"SEP-2243", "RFC-9110"}) ||
		invalid[0].NormativeLevel != model.NormativeMUST {
		t.Fatalf("unexpected invalid live metadata: %+v", invalid[0])
	}
	sensitive := findingsByID(result.Findings, findingSchemaXMCPHeaderSensitive)
	if len(sensitive) != 1 || sensitive[0].SurfaceID != "write_file" ||
		sensitive[0].Severity != model.High || sensitive[0].Family != model.FamilySchemaHygiene ||
		!slices.Equal(sensitive[0].Mappings.CWE, []string{"CWE-532", "CWE-200"}) ||
		!slices.Equal(sensitive[0].Mappings.OWASP, []string{"MCP01"}) ||
		!slices.Equal(sensitive[0].Mappings.SpecRefs, []string{"SEP-2243"}) ||
		sensitive[0].NormativeLevel != model.NormativeSHOULD {
		t.Fatalf("unexpected sensitive live findings: %+v", sensitive)
	}
}

func TestXMCPHeaderLiveProbePaginationAndCycle(t *testing.T) {
	var pages int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		pages++
		if r.Header.Get("Mcp-Method") != "tools/list" || r.Header.Get("MCP-Protocol-Version") != "2026-07-28" {
			http.Error(w, "headers", http.StatusBadRequest)
			return
		}
		if pages == 1 {
			_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"tool_a","inputSchema":{"properties":{"p":{"type":"number","x-mcp-header":"P"}}}}],"nextCursor":"c1"}}`)
			return
		}
		// Repeating cursor must not loop forever.
		_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"tool_b","inputSchema":{"properties":{"q":{"type":"string","x-mcp-header":"bad header"}}}}],"nextCursor":"c2"}}`)
	}))
	t.Cleanup(srv.Close)
	cc := newHTTPTransportContext(t, srv.URL+"/mcp", model.Era20260728, "")
	result := CheckXMCPHeader(cc)
	if result.Status != StatusCompleted || len(findingsByID(result.Findings, findingSchemaXMCPHeaderInvalid)) != 2 {
		t.Fatalf("unexpected pagination result: status=%s findings=%+v", result.Status, result.Findings)
	}
	if pages != 3 {
		t.Fatalf("pages = %d, want 3 (stopped when repeated cursor c2 was offered)", pages)
	}
}

func TestXMCPHeaderLiveProbeEraAndErrors(t *testing.T) {
	t.Run("legacy era skipped", func(t *testing.T) {
		srv, requests, _ := newHeaderSmugglingServer(t, headerSmugglingServerOptions{})
		cc := newHTTPTransportContext(t, srv.URL+"/mcp", model.Era20251125, "")
		result := CheckXMCPHeader(cc)
		if result.Status != StatusCompleted || len(result.Findings) != 0 || *requests != 0 {
			t.Fatalf("legacy x-mcp-header result = %+v requests=%d", result, *requests)
		}
	})

	t.Run("malformed result inconclusive", func(t *testing.T) {
		srv, _, _ := newHeaderSmugglingServer(t, headerSmugglingServerOptions{toolsResult: `not-json`})
		cc := newHTTPTransportContext(t, srv.URL+"/mcp", model.Era20260728, "")
		result := CheckXMCPHeader(cc)
		if result.Status != StatusInconclusive {
			t.Fatalf("malformed result status = %s detail=%q", result.Status, result.Detail)
		}
	})

	t.Run("method not found clean", func(t *testing.T) {
		srv, _, _ := newHeaderSmugglingServer(t, headerSmugglingServerOptions{
			toolsResult: `{"jsonrpc":"2.0","id":1,"error":{"code":-32601,"message":"no tools"}}`,
		})
		cc := newHTTPTransportContext(t, srv.URL+"/mcp", model.Era20260728, "")
		result := CheckXMCPHeader(cc)
		if result.Status != StatusCompleted || len(result.Findings) != 0 {
			t.Fatalf("method-not-found result = %+v", result)
		}
	})

	t.Run("token attached", func(t *testing.T) {
		const token = "token-alpha-123"
		srv, _, _ := newHeaderSmugglingServer(t, headerSmugglingServerOptions{authToken: token})
		cc := newHTTPTransportContext(t, srv.URL+"/mcp", model.Era20260728, token)
		result := CheckXMCPHeader(cc)
		if result.Status != StatusCompleted || len(result.Findings) != 0 {
			t.Fatalf("authenticated x-mcp-header result = %+v", result)
		}
	})
}

func TestHeaderProbeClassifications(t *testing.T) {
	t.Parallel()
	response := func(status int, body string) *rawprobe.Response {
		return &rawprobe.Response{StatusCode: status, Body: []byte(body)}
	}
	tests := []struct {
		name string
		resp *rawprobe.Response
		want headerProbeVerdict
		code int
	}{
		{"finalized mismatch", response(400, `{"jsonrpc":"2.0","id":1,"error":{"code":-32020,"message":"mismatch"}}`), headerProbeRejected, -32020},
		{"stale draft", response(400, `{"jsonrpc":"2.0","id":1,"error":{"code":-32001,"message":"draft"}}`), headerProbeStaleDraft, -32001},
		{"dispatcher invalid params", response(200, `{"jsonrpc":"2.0","id":1,"error":{"code":-32602,"message":"unknown tool"}}`), headerProbeSmuggled, -32602},
		{"dispatcher method not found", response(400, `{"jsonrpc":"2.0","id":1,"error":{"code":-32601,"message":"no method"}}`), headerProbeSmuggled, -32601},
		{"accepted result", response(200, `{"jsonrpc":"2.0","id":1,"result":{}}`), headerProbeSmuggled, 0},
		{"unsupported version", response(400, `{"jsonrpc":"2.0","id":1,"error":{"code":-32022,"message":"version"}}`), headerProbeRejected, -32022},
		{"generic 400", response(400, `{"error":"rejected"}`), headerProbeRejected, 0},
		{"not found", response(404, `not found`), headerProbeOther, 0},
	}
	for _, tc := range tests {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, code := classifyHeaderProbe(tc.resp)
			if got != tc.want || code != tc.code {
				t.Fatalf("classify = (%v, %d), want (%v, %d)", got, code, tc.want, tc.code)
			}
		})
	}
}

func TestXMCPHeaderLiveProbeEvidenceVariesByTool(t *testing.T) {
	tools := `[
		{"name":"one","inputSchema":{"properties":{"p":{"type":"number","x-mcp-header":"P"}}}},
		{"name":"two","inputSchema":{"properties":{"p":{"type":"number","x-mcp-header":"P"}}}}
	]`
	srv, _, _ := newHeaderSmugglingServer(t, headerSmugglingServerOptions{toolsJSON: tools})
	cc := newHTTPTransportContext(t, srv.URL+"/mcp", model.Era20260728, "")
	result := CheckXMCPHeader(cc)
	invalid := findingsByID(result.Findings, findingSchemaXMCPHeaderInvalid)
	if len(invalid) != 2 || invalid[0].Fingerprint == invalid[1].Fingerprint {
		t.Fatalf("fingerprints did not distinguish tools: %+v", invalid)
	}
}

func TestHeaderSmugglingLowercaseRejectionVariantsAnd2027Era(t *testing.T) {
	for _, tc := range []struct {
		name      string
		status    int
		body      string
		wantFound bool
	}{
		{"stale_draft_32001", http.StatusBadRequest, `{"jsonrpc":"2.0","id":8,"error":{"code":-32001,"message":"header mismatch"}}`, true},
		{"plain_http_400", http.StatusBadRequest, `{"error":"bad header casing"}`, true},
		{"http_403_not_header_mismatch", http.StatusForbidden, `{"error":"forbidden"}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				body, _ := io.ReadAll(r.Body)
				var req struct {
					ID int `json:"id"`
				}
				_ = json.Unmarshal(body, &req)
				w.Header().Set("Content-Type", "application/json")
				if req.ID == 8 {
					w.WriteHeader(tc.status)
					_, _ = io.WriteString(w, tc.body)
					return
				}
				w.WriteHeader(http.StatusBadRequest)
				_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"error":{"code":-32020,"message":"header mismatch"}}`)
			}))
			t.Cleanup(srv.Close)

			cc := newHTTPTransportContext(t, srv.URL+"/mcp", model.Era20260728, "")
			result := CheckHeaderSmuggling(cc)
			if result.Status != StatusCompleted {
				t.Fatalf("status = %s detail=%q", result.Status, result.Detail)
			}
			findings := findingsByID(result.Findings, findingHTTPHeaderBodySmuggling)
			if tc.wantFound {
				if len(findings) != 1 || findings[0].SurfaceID != "lowercase_header_name" {
					t.Fatalf("findings = %+v, want 1 lowercase_header_name finding", findings)
				}
			} else if len(findings) != 0 {
				t.Fatalf("findings = %+v, want 0 findings for HTTP %d", findings, tc.status)
			}
		})
	}

	t.Run("2027-draft era forwards negotiated version header", func(t *testing.T) {
		var mu sync.Mutex
		var versions []string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			versions = append(versions, r.Header.Get("MCP-Protocol-Version"))
			mu.Unlock()
			body, _ := io.ReadAll(r.Body)
			var req struct {
				ID int `json:"id"`
			}
			_ = json.Unmarshal(body, &req)
			w.Header().Set("Content-Type", "application/json")
			if req.ID == 8 {
				w.WriteHeader(http.StatusOK)
				_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":8,"result":{"tools":[]}}`)
				return
			}
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"error":{"code":-32020,"message":"header mismatch"}}`)
		}))
		t.Cleanup(srv.Close)

		cc := newHTTPTransportContext(t, srv.URL+"/mcp", model.Era2027Draft, "")
		result := CheckHeaderSmuggling(cc)
		if result.Status != StatusCompleted || len(result.Findings) != 0 {
			t.Fatalf("2027-draft result = %+v", result)
		}
		if !slices.Contains(versions, "2027-draft") || !slices.Contains(versions, "2027-draft-INVALID") {
			t.Fatalf("observed MCP-Protocol-Version headers = %v, want 2027-draft and 2027-draft-INVALID", versions)
		}
	})
}

func TestHeaderSmugglingInconclusivePreservesFindings(t *testing.T) {
	newScriptedServer := func(t *testing.T, script func(index int, w http.ResponseWriter)) *httptest.Server {
		t.Helper()
		var mu sync.Mutex
		requests := 0
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			requests++
			index := requests
			mu.Unlock()
			script(index, w)
		}))
		t.Cleanup(srv.Close)
		return srv
	}
	hijackAndClose := func(t *testing.T, w http.ResponseWriter) {
		t.Helper()
		hijacker, ok := w.(http.Hijacker)
		if !ok {
			t.Errorf("response writer does not support hijacking")
			return
		}
		conn, _, err := hijacker.Hijack()
		if err != nil {
			t.Errorf("hijack: %v", err)
			return
		}
		_ = conn.Close()
	}

	t.Run("accepted probe then transport error", func(t *testing.T) {
		srv := newScriptedServer(t, func(index int, w http.ResponseWriter) {
			if index == 1 {
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"accepted":true}}`)
				return
			}
			hijackAndClose(t, w)
		})
		cc := newHTTPTransportContext(t, srv.URL+"/mcp", model.Era20260728, "")
		result := CheckHeaderSmuggling(cc)
		if result.Status != StatusInconclusive || !strings.Contains(result.Detail, "header smuggling probe failed") {
			t.Fatalf("result = %+v", result)
		}
		findings := findingsByID(result.Findings, findingHTTPHeaderBodySmuggling)
		if len(findings) != 1 || findings[0].SurfaceID != "missing_mcp_method" {
			t.Fatalf("findings = %+v, want preserved missing_mcp_method smuggling finding", result.Findings)
		}
		report := (&ProbeReportBuilder{
			Endpoint: cc.Endpoint, ProtocolEra: cc.Era, Results: []CheckResult{result},
		}).Build(model.Policy{FailOn: "high", Strict: true})
		if report.Summary.AnalysisExitCode != 1 || report.Summary.CoverageComplete || len(report.Findings) != 1 {
			t.Fatalf("report summary=%+v findings=%+v", report.Summary, report.Findings)
		}
	})

	t.Run("accepted probe then truncated response", func(t *testing.T) {
		srv := newScriptedServer(t, func(index int, w http.ResponseWriter) {
			w.Header().Set("Content-Type", "application/json")
			if index == 1 {
				_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"accepted":true}}`)
				return
			}
			_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":2,"result":{"padding":"`)
			_, _ = w.Write([]byte(strings.Repeat("a", headerProbeMaxResponse+128)))
			_, _ = io.WriteString(w, `"}}`)
		})
		cc := newHTTPTransportContext(t, srv.URL+"/mcp", model.Era20260728, "")
		result := CheckHeaderSmuggling(cc)
		if result.Status != StatusInconclusive || !strings.Contains(result.Detail, "truncated header smuggling probe response") {
			t.Fatalf("result = %+v", result)
		}
		findings := findingsByID(result.Findings, findingHTTPHeaderBodySmuggling)
		if len(findings) != 1 || findings[0].SurfaceID != "missing_mcp_method" {
			t.Fatalf("findings = %+v, want preserved missing_mcp_method smuggling finding", result.Findings)
		}
	})

	t.Run("stale draft probe then transport error", func(t *testing.T) {
		srv := newScriptedServer(t, func(index int, w http.ResponseWriter) {
			if index == 1 {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusBadRequest)
				_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"error":{"code":-32001,"message":"draft header mismatch"}}`)
				return
			}
			hijackAndClose(t, w)
		})
		cc := newHTTPTransportContext(t, srv.URL+"/mcp", model.Era20260728, "")
		result := CheckHeaderSmuggling(cc)
		if result.Status != StatusInconclusive || !strings.Contains(result.Detail, "header smuggling probe failed") {
			t.Fatalf("result = %+v", result)
		}
		stale := findingsByID(result.Findings, findingHTTPStaleDraftErrorCode)
		if len(stale) != 1 || !strings.Contains(stale[0].Evidence[0].Detail, "missing_mcp_method") {
			t.Fatalf("stale findings = %+v, want preserved missing_mcp_method stale-code finding", result.Findings)
		}
		report := (&ProbeReportBuilder{
			Endpoint: cc.Endpoint, ProtocolEra: cc.Era, Results: []CheckResult{result},
		}).Build(model.Policy{FailOn: "low", Strict: true})
		if report.Summary.AnalysisExitCode != 1 || report.Summary.CoverageComplete || len(report.Findings) != 1 {
			t.Fatalf("report summary=%+v findings=%+v", report.Summary, report.Findings)
		}
	})

	t.Run("stale draft probes then lowercase case transport error", func(t *testing.T) {
		srv := newScriptedServer(t, func(index int, w http.ResponseWriter) {
			if index <= len(headerSmugglingProbesForEra(model.Era20260728)) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusBadRequest)
				_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"error":{"code":-32001,"message":"draft header mismatch"}}`)
				return
			}
			hijackAndClose(t, w)
		})
		cc := newHTTPTransportContext(t, srv.URL+"/mcp", model.Era20260728, "")
		result := CheckHeaderSmuggling(cc)
		if result.Status != StatusInconclusive || !strings.Contains(result.Detail, "header name case probe failed") {
			t.Fatalf("result = %+v", result)
		}
		stale := findingsByID(result.Findings, findingHTTPStaleDraftErrorCode)
		if len(stale) != 1 ||
			!strings.Contains(stale[0].Evidence[0].Detail, "missing_mcp_method") ||
			!strings.Contains(stale[0].Evidence[0].Detail, "uppercase_base64_sentinel") {
			t.Fatalf("stale findings = %+v, want all stale probes preserved", result.Findings)
		}
	})
}

func TestHeaderSmugglingStaleDraftVersionAndResourceNotFound(t *testing.T) {
	t.Run("stale -32004 on protocol version probe and -32002 on nonexistent resource probe", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			body, _ := io.ReadAll(r.Body)
			var env struct {
				Method string `json:"method"`
			}
			_ = json.Unmarshal(body, &env)
			w.Header().Set("Content-Type", "application/json")
			if r.Header.Get("MCP-Protocol-Version") != "2026-07-28" {
				w.WriteHeader(http.StatusBadRequest)
				_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":5,"error":{"code":-32004,"message":"draft unsupported version"}}`)
				return
			}
			if r.Header.Get("Mcp-Method") != env.Method || (env.Method == "tools/call" && r.Header.Get("Mcp-Name") != "telltale_probe_nonexistent") {
				w.WriteHeader(http.StatusBadRequest)
				_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"error":{"code":-32020,"message":"header mismatch"}}`)
				return
			}
			if r.Header.Get("Mcp-Param-X") != "" {
				w.WriteHeader(http.StatusBadRequest)
				_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":6,"error":{"code":-32020,"message":"header mismatch"}}`)
				return
			}
			if env.Method == "resources/read" {
				_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":9,"error":{"code":-32002,"message":"draft resource not found"}}`)
				return
			}
			_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":8,"result":{"tools":[]}}`)
		}))
		t.Cleanup(srv.Close)

		cc := newHTTPTransportContext(t, srv.URL+"/mcp", model.Era20260728, "")
		result := CheckHeaderSmuggling(cc)
		if result.Status != StatusCompleted {
			t.Fatalf("status = %s detail=%q", result.Status, result.Detail)
		}
		stale := findingsByID(result.Findings, findingHTTPStaleDraftErrorCode)
		if len(stale) != 2 {
			t.Fatalf("stale findings = %d (%+v), want 2 (-32004 and -32002)", len(stale), stale)
		}
		var sawVersion, sawResource bool
		for _, f := range stale {
			if f.SurfaceID == "protocol_version_error_code" && strings.Contains(f.Evidence[0].Detail, "-32004") {
				sawVersion = true
			}
			if f.SurfaceID == "resource_not_found_error_code" && strings.Contains(f.Evidence[0].Detail, "-32002") {
				sawResource = true
			}
		}
		if !sawVersion || !sawResource {
			t.Fatalf("missing expected stale findings: sawVersion=%t sawResource=%t findings=%+v", sawVersion, sawResource, stale)
		}
	})

	t.Run("stale -32004 captured during negotiation fallback to 2025-11-25", func(t *testing.T) {
		srv, requests, _ := newHeaderSmugglingServer(t, headerSmugglingServerOptions{})
		cc := newHTTPTransportContext(t, srv.URL+"/mcp", model.Era20251125, "")
		cc.Negotiation.StaleErrorCode = rawprobe.ErrCodeDraftUnsupportedVersion
		result := CheckHeaderSmuggling(cc)
		if result.Status != StatusCompleted || *requests != 0 {
			t.Fatalf("result=%+v requests=%d", result, *requests)
		}
		stale := findingsByID(result.Findings, findingHTTPStaleDraftErrorCode)
		if len(stale) != 1 || stale[0].SurfaceID != "protocol_version_error_code" || !strings.Contains(stale[0].Evidence[0].Detail, "-32004") {
			t.Fatalf("stale findings = %+v", stale)
		}
	})

	t.Run("stale -32004 surfaced when forced 2026-07-28 negotiation fails", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"error":{"code":-32004,"message":"draft unsupported version","data":{"supported":["2025-11-25"]}}}`)
		}))
		t.Cleanup(srv.Close)

		res, err := Run(t.Context(), Config{
			TargetURL:          srv.URL + "/mcp",
			Era:                string(model.Era20260728),
			AllowPrivateTarget: true,
		})
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
		stale := findingsByID(res.Report.Findings, findingHTTPStaleDraftErrorCode)
		if len(stale) != 1 || stale[0].SurfaceID != "protocol_version_error_code" || !strings.Contains(stale[0].Evidence[0].Detail, "-32004") {
			t.Fatalf("forced negotiation stale findings = %+v", stale)
		}
	})
}
