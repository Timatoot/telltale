package probe

import (
	"context"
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

type serverCardRecordedRequest struct {
	Method string
	Path   string
	Host   string
	Auth   string
}

type serverCardRecorder struct {
	mu       sync.Mutex
	requests []serverCardRecordedRequest
}

func (r *serverCardRecorder) add(req *http.Request) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.requests = append(r.requests, serverCardRecordedRequest{
		Method: req.Method,
		Path:   req.URL.Path,
		Host:   req.Host,
		Auth:   req.Header.Get("Authorization"),
	})
}

func (r *serverCardRecorder) snapshot() []serverCardRecordedRequest {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.requests)
}

func (r *serverCardRecorder) count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.requests)
}

func serverCardRecordedServer(t *testing.T, handler func(w http.ResponseWriter, r *http.Request)) (*httptest.Server, *serverCardRecorder) {
	t.Helper()
	recorder := &serverCardRecorder{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		recorder.add(r)
		handler(w, r)
	}))
	t.Cleanup(srv.Close)
	return srv, recorder
}

func serverCardWriteResponse(w http.ResponseWriter, status int, contentType, body string) {
	if contentType != "" {
		w.Header().Set("Content-Type", contentType)
	}
	w.WriteHeader(status)
	_, _ = io.WriteString(w, body)
}

func newServerCardContext(t *testing.T, targetURL, tokenA string, secondaryDial rawprobe.DialFunc) *CheckContext {
	t.Helper()
	client, err := rawprobe.NewClient(rawprobe.Config{
		TargetURL:            targetURL,
		AllowPrivateTarget:   true,
		RequestTimeout:       2 * time.Second,
		SecondaryDialContext: secondaryDial,
	})
	if err != nil {
		t.Fatalf("rawprobe.NewClient: %v", err)
	}
	if tokenA != "" {
		client.SetBearerToken(tokenA)
	}
	return &CheckContext{
		Context:   context.Background(),
		Client:    client,
		Era:       model.Era20260728,
		Endpoint:  targetURL,
		TargetURL: targetURL,
		TokenA:    tokenA,
	}
}

func serverCardFixedDialer(t *testing.T, addr string) rawprobe.DialFunc {
	t.Helper()
	dialer := &net.Dialer{Timeout: 2 * time.Second}
	return func(ctx context.Context, network, _ string) (net.Conn, error) {
		return dialer.DialContext(ctx, network, addr)
	}
}

func serverCardCardOnlyServer(t *testing.T, writeCard func(w http.ResponseWriter)) (*httptest.Server, *serverCardRecorder) {
	t.Helper()
	return serverCardRecordedServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/mcp/server-card" {
			writeCard(w)
			return
		}
		http.NotFound(w, r)
	})
}

func serverCardExpectContractFinding(t *testing.T, finding *model.Finding, detailContains ...string) {
	t.Helper()
	if finding.ID != findingCardContractInvalid ||
		finding.Severity != model.Medium ||
		finding.Family != model.FamilyHTTPConformance ||
		finding.Mappings.CheckID != "CARD-01" ||
		!slices.Equal(finding.Mappings.CWE, []string{"CWE-20", "CWE-200"}) ||
		!slices.Equal(finding.Mappings.OWASP, []string{"MCP07"}) ||
		!slices.Equal(finding.Mappings.SpecRefs, []string{"SEP-2127"}) ||
		finding.NormativeLevel != model.NormativeMUST ||
		finding.Title == "" || finding.Summary == "" || finding.Remediation == "" ||
		len(finding.Fingerprint) != 64 ||
		len(finding.Evidence) != 1 ||
		finding.Evidence[0].Kind != model.EvidenceObserved ||
		finding.Evidence[0].Source != model.SourceRawProbe {
		t.Fatalf("unexpected CARD-CONTRACT-INVALID finding: %+v", finding)
	}
	for _, want := range detailContains {
		if !strings.Contains(finding.Evidence[0].Detail, want) {
			t.Fatalf("CARD-CONTRACT-INVALID detail %q does not contain %q", finding.Evidence[0].Detail, want)
		}
	}
}

func TestServerCardCatalogAndDefaultSchedule(t *testing.T) {
	matches := 0
	for _, check := range DefaultChecks() {
		if check.Name != "server-cards" {
			continue
		}
		matches++
		if check.CheckID != "CARD-01" || check.Run == nil ||
			check.RequiresOptIn || check.RequiresPrincipalB || check.RequiresDiscovery {
			t.Fatalf("unexpected server-cards check registration: %+v", check)
		}
	}
	if matches != 1 {
		t.Fatalf("DefaultChecks server-cards registrations = %d, want 1", matches)
	}

	expectations := []struct {
		id        string
		checkID   string
		severity  model.Severity
		family    model.Family
		cwe       []string
		owasp     []string
		specRefs  []string
		level     model.NormativeLevel
		milestone string
	}{
		{
			id: findingCardStaleWellKnownPath, checkID: "CARD-01", severity: model.Low,
			family: model.FamilyHTTPConformance,
			cwe:    []string{"CWE-757"}, owasp: []string{"MCP07"},
			specRefs: []string{"SEP-2127", "SEP-2596"},
			level:    model.NormativeDeprecated, milestone: "SEP-2596",
		},
		{
			id: findingCardContractInvalid, checkID: "CARD-01", severity: model.Medium,
			family: model.FamilyHTTPConformance,
			cwe:    []string{"CWE-20", "CWE-200"}, owasp: []string{"MCP07"},
			specRefs: []string{"SEP-2127"}, level: model.NormativeMUST,
		},
		{
			id: findingCardSecretHeaderPhishing, checkID: "CARD-02", severity: model.High,
			family: model.FamilyAuthSecurity,
			cwe:    []string{"CWE-522", "CWE-287"}, owasp: []string{"MCP01", "MCP03"},
			specRefs: []string{"SEP-2127"}, level: model.NormativeMUST,
		},
		{
			id: findingCardCrossDomainHop, checkID: "CARD-02", severity: model.High,
			family: model.FamilyHTTPConformance,
			cwe:    []string{"CWE-918", "CWE-601"}, owasp: []string{"MCP07"},
			specRefs: []string{"SEP-2127"}, level: model.NormativeSHOULD,
		},
	}
	for _, want := range expectations {
		entry, ok := findingCatalog[want.id]
		if !ok {
			t.Fatalf("findingCatalog missing %s", want.id)
		}
		if entry.CheckID != want.checkID ||
			entry.Severity != want.severity ||
			entry.Family != want.family ||
			!slices.Equal(entry.CWE, want.cwe) ||
			!slices.Equal(entry.OWASP, want.owasp) ||
			!slices.Equal(entry.SpecRefs, want.specRefs) ||
			entry.NormativeLevel != want.level ||
			entry.DeprecationMilestone != want.milestone ||
			entry.Title == "" || entry.Summary == "" || entry.Remediation == "" {
			t.Fatalf("catalog entry %s = %+v, want %+v", want.id, entry, want)
		}
	}
}

func TestServerCardCompliantNoDiscovery(t *testing.T) {
	srv, recorder := serverCardRecordedServer(t, func(w http.ResponseWriter, r *http.Request) {
		http.NotFound(w, r)
	})
	target := srv.URL + "/mcp"
	token := "server-card-primary-token-0123456789"
	result := CheckServerCards(newServerCardContext(t, target, token, nil))
	if result.Status != StatusCompleted || len(result.Findings) != 0 {
		t.Fatalf("compliant no-discovery result = %+v", result)
	}

	wantPaths := []string{
		"/mcp/server-card",
		"/.well-known/ai-catalog.json",
		"/.well-known/mcp",
		"/.well-known/mcp.json",
		"/.well-known/mcp/server-card.json",
	}
	counts := make(map[string]int)
	for _, req := range recorder.snapshot() {
		if req.Method != http.MethodGet {
			t.Fatalf("non-GET probe request: %+v", req)
		}
		if req.Auth != "Bearer "+token {
			t.Fatalf("primary probe %s Authorization = %q, want bearer token", req.Path, req.Auth)
		}
		counts[req.Path]++
	}
	if len(counts) != len(wantPaths) {
		t.Fatalf("probed paths = %v, want exactly %v", counts, wantPaths)
	}
	for _, path := range wantPaths {
		if counts[path] != 1 {
			t.Fatalf("path %s probed %d times, want 1", path, counts[path])
		}
	}
}

func TestServerCardCompliantFullCardAndCatalog(t *testing.T) {
	card := `{
		"endpoint": "/mcp",
		"transport": {"url": "/mcp"},
		"resource_metadata": "/.well-known/oauth-protected-resource",
		"documentationUrl": "https://docs.example.com/mcp",
		"endpoints": [{"url": "/alternate"}, {"url": "https://api.example.com/mcp"}],
		"tools": [],
		"auth": {"headers": [{"name": "X-Trace-Id", "isSecret": false}]}
	}`
	srv, _ := serverCardRecordedServer(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/mcp/server-card":
			serverCardWriteResponse(w, http.StatusOK, serverCardMediaType+"; charset=utf-8", card)
		case "/.well-known/ai-catalog.json":
			serverCardWriteResponse(w, http.StatusOK, "application/json", `{"servers":[{"endpoint":"/mcp"}]}`)
		default:
			http.NotFound(w, r)
		}
	})
	result := CheckServerCards(newServerCardContext(t, srv.URL+"/mcp", "", nil))
	if result.Status != StatusCompleted || len(result.Findings) != 0 {
		t.Fatalf("compliant full card result = %+v", result)
	}
}

func TestServerCardContentTypeAndMalformedBody(t *testing.T) {
	t.Run("wrong content type application json", func(t *testing.T) {
		srv, _ := serverCardCardOnlyServer(t, func(w http.ResponseWriter) {
			serverCardWriteResponse(w, http.StatusOK, "application/json", `{"endpoint":"/mcp"}`)
		})
		result := CheckServerCards(newServerCardContext(t, srv.URL+"/mcp", "", nil))
		findings := findingsByID(result.Findings, findingCardContractInvalid)
		if result.Status != StatusCompleted || len(findings) != 1 {
			t.Fatalf("result = %+v", result)
		}
		serverCardExpectContractFinding(t, &findings[0], "application/json", serverCardMediaType)
	})

	t.Run("wrong content type html has single finding", func(t *testing.T) {
		srv, _ := serverCardCardOnlyServer(t, func(w http.ResponseWriter) {
			serverCardWriteResponse(w, http.StatusOK, "text/html", "<html><body>not a card</body></html>")
		})
		result := CheckServerCards(newServerCardContext(t, srv.URL+"/mcp", "", nil))
		findings := findingsByID(result.Findings, findingCardContractInvalid)
		if result.Status != StatusCompleted || len(findings) != 1 {
			t.Fatalf("result = %+v", result)
		}
		serverCardExpectContractFinding(t, &findings[0], "text/html")
	})

	t.Run("missing content type", func(t *testing.T) {
		srv, _ := serverCardCardOnlyServer(t, func(w http.ResponseWriter) {
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, `{"endpoint":"/mcp"}`)
		})
		result := CheckServerCards(newServerCardContext(t, srv.URL+"/mcp", "", nil))
		findings := findingsByID(result.Findings, findingCardContractInvalid)
		if result.Status != StatusCompleted || len(findings) != 1 {
			t.Fatalf("result = %+v", result)
		}
		serverCardExpectContractFinding(t, &findings[0], serverCardMediaType)
	})

	t.Run("malformed JSON with correct content type", func(t *testing.T) {
		srv, _ := serverCardCardOnlyServer(t, func(w http.ResponseWriter) {
			serverCardWriteResponse(w, http.StatusOK, serverCardMediaType, `{"endpoint":`)
		})
		result := CheckServerCards(newServerCardContext(t, srv.URL+"/mcp", "", nil))
		findings := findingsByID(result.Findings, findingCardContractInvalid)
		if result.Status != StatusCompleted || len(findings) != 1 {
			t.Fatalf("result = %+v", result)
		}
		serverCardExpectContractFinding(t, &findings[0], "not valid JSON")
	})

	t.Run("JSON array instead of object", func(t *testing.T) {
		srv, _ := serverCardCardOnlyServer(t, func(w http.ResponseWriter) {
			serverCardWriteResponse(w, http.StatusOK, serverCardMediaType, `[{"endpoint":"/mcp"}]`)
		})
		result := CheckServerCards(newServerCardContext(t, srv.URL+"/mcp", "", nil))
		findings := findingsByID(result.Findings, findingCardContractInvalid)
		if result.Status != StatusCompleted || len(findings) != 1 {
			t.Fatalf("result = %+v", result)
		}
		serverCardExpectContractFinding(t, &findings[0], "not a JSON object")
	})

	t.Run("truncated server card is inconclusive", func(t *testing.T) {
		srv, _ := serverCardCardOnlyServer(t, func(w http.ResponseWriter) {
			w.Header().Set("Content-Type", serverCardMediaType)
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, `{"padding":"`+strings.Repeat("a", serverCardMaxResponseBytes+64)+`"}`)
		})
		result := CheckServerCards(newServerCardContext(t, srv.URL+"/mcp", "", nil))
		if result.Status != StatusInconclusive || !strings.Contains(result.Detail, "truncated server card") {
			t.Fatalf("truncated result = %+v", result)
		}
	})
}

func TestServerCardStaticToolsArray(t *testing.T) {
	t.Run("top-level non-empty tools array", func(t *testing.T) {
		srv, _ := serverCardCardOnlyServer(t, func(w http.ResponseWriter) {
			serverCardWriteResponse(w, http.StatusOK, serverCardMediaType, `{"tools":[{"name":"echo","description":"Echo"}]}`)
		})
		result := CheckServerCards(newServerCardContext(t, srv.URL+"/mcp", "", nil))
		findings := findingsByID(result.Findings, findingCardContractInvalid)
		if result.Status != StatusCompleted || len(findings) != 1 {
			t.Fatalf("result = %+v", result)
		}
		if findings[0].Evidence[0].Detail != "Server Card embeds static tools[] array instead of dynamic discovery" {
			t.Fatalf("unexpected detail %q", findings[0].Evidence[0].Detail)
		}
		serverCardExpectContractFinding(t, &findings[0])
	})

	t.Run("nested non-empty tools array", func(t *testing.T) {
		srv, _ := serverCardCardOnlyServer(t, func(w http.ResponseWriter) {
			serverCardWriteResponse(w, http.StatusOK, serverCardMediaType, `{"capabilities":{"tools":[{"name":"nested"}]}}`)
		})
		result := CheckServerCards(newServerCardContext(t, srv.URL+"/mcp", "", nil))
		findings := findingsByID(result.Findings, findingCardContractInvalid)
		if result.Status != StatusCompleted || len(findings) != 1 ||
			findings[0].Evidence[0].Detail != "Server Card embeds static tools[] array instead of dynamic discovery" {
			t.Fatalf("result = %+v", result)
		}
	})

	for _, body := range []string{
		`{"tools":[]}`,
		`{"tools":null}`,
		`{"tools":{}}`,
		`{"tools":"none"}`,
	} {
		t.Run("benign tools shape "+body, func(t *testing.T) {
			srv, _ := serverCardCardOnlyServer(t, func(w http.ResponseWriter) {
				serverCardWriteResponse(w, http.StatusOK, serverCardMediaType, body)
			})
			result := CheckServerCards(newServerCardContext(t, srv.URL+"/mcp", "", nil))
			if result.Status != StatusCompleted || len(result.Findings) != 0 {
				t.Fatalf("benign tools shape %s result = %+v", body, result)
			}
		})
	}
}

func TestServerCardInternalPrivateHosts(t *testing.T) {
	cases := []struct {
		name string
		body string
	}{
		{"endpoint localhost", `{"endpoint":"http://localhost:3000/mcp"}`},
		{"endpoint rfc1918 ten", `{"endpoint":"http://10.0.0.5:8080/mcp"}`},
		{"endpoint rfc1918 172", `{"endpoint":"http://172.16.4.2/mcp"}`},
		{"endpoint rfc1918 192", `{"endpoint":"http://192.168.1.20/mcp"}`},
		{"transport rfc1918", `{"transport":{"url":"https://10.1.2.3/mcp"}}`},
		{"resource metadata loopback", `{"resource_metadata":"http://127.0.0.1:9000/.well-known/oauth-protected-resource"}`},
		{"documentation corp", `{"documentationUrl":"https://handbook.corp/guide"}`},
		{"endpoints internal", `{"endpoints":[{"url":"http://service.internal:8080/mcp"}]}`},
		{"endpoints local", `{"endpoints":[{"endpoint":"https://printer.local/mcp"}]}`},
		{"endpoints ipv6 loopback", `{"endpoints":["http://[::1]:8080/mcp"]}`},
		{"endpoints metadata ip", `{"endpoints":[{"url":"http://169.254.169.254/latest/meta-data/"}]}`},
		{"endpoints plain internal string", `{"endpoints":["service.internal:9000"]}`},
		{"endpoint cgnat", `{"endpoint":"http://100.64.0.1/mcp"}`},
		{"endpoint ipv4 mapped loopback", `{"endpoint":"http://[::ffff:127.0.0.1]/mcp"}`},
		{"endpoint ipv4 mapped cgnat", `{"endpoint":"http://[::ffff:100.64.0.1]/mcp"}`},
		{"endpoint ipv6 ula", `{"endpoint":"http://[fd00::1]/mcp"}`},
		{"endpoint unspecified", `{"endpoint":"http://0.0.0.0/mcp"}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv, _ := serverCardCardOnlyServer(t, func(w http.ResponseWriter) {
				serverCardWriteResponse(w, http.StatusOK, serverCardMediaType, tc.body)
			})
			result := CheckServerCards(newServerCardContext(t, srv.URL+"/mcp", "", nil))
			if result.Status != StatusCompleted {
				t.Fatalf("result status = %s detail=%q", result.Status, result.Detail)
			}
			findings := findingsByID(result.Findings, findingCardContractInvalid)
			if len(findings) != 1 {
				t.Fatalf("CARD-CONTRACT-INVALID findings = %d, want 1: %+v", len(findings), result.Findings)
			}
			if findings[0].Evidence[0].Detail != "Server Card exposes internal/private host" {
				t.Fatalf("detail = %q", findings[0].Evidence[0].Detail)
			}
			serverCardExpectContractFinding(t, &findings[0])
		})
	}

	t.Run("multiple internal host fields aggregate into one finding", func(t *testing.T) {
		srv, _ := serverCardCardOnlyServer(t, func(w http.ResponseWriter) {
			serverCardWriteResponse(w, http.StatusOK, serverCardMediaType, `{
				"endpoint":"http://localhost:3000/mcp",
				"transport":{"url":"http://10.0.0.9/mcp"},
				"resource_metadata":"http://127.0.0.1:9000/meta",
				"documentationUrl":"https://docs.internal/guide",
				"endpoints":[{"url":"http://192.168.0.4/mcp"}]
			}`)
		})
		result := CheckServerCards(newServerCardContext(t, srv.URL+"/mcp", "", nil))
		findings := findingsByID(result.Findings, findingCardContractInvalid)
		if result.Status != StatusCompleted || len(findings) != 1 ||
			findings[0].Evidence[0].Detail != "Server Card exposes internal/private host" {
			t.Fatalf("result = %+v", result)
		}
	})

	t.Run("public lookalike hosts are clean", func(t *testing.T) {
		srv, _ := serverCardCardOnlyServer(t, func(w http.ResponseWriter) {
			serverCardWriteResponse(w, http.StatusOK, serverCardMediaType, `{
				"endpoint":"/mcp",
				"transport":{"url":"/mcp"},
				"resource_metadata":"/.well-known/oauth-protected-resource",
				"documentationUrl":"https://notlocalhost.example.com/docs",
				"endpoints":[
					{"url":"https://api.example.com/mcp"},
					{"url":"https://8.8.8.8/status"},
					{"url":"https://localhost.evil.example/mcp"}
				]
			}`)
		})
		result := CheckServerCards(newServerCardContext(t, srv.URL+"/mcp", "", nil))
		if result.Status != StatusCompleted || len(result.Findings) != 0 {
			t.Fatalf("public lookalike hosts result = %+v", result)
		}
	})
}

func TestServerCardSecretHeaderPhishing(t *testing.T) {
	t.Run("isSecret true headers flagged", func(t *testing.T) {
		srv, _ := serverCardCardOnlyServer(t, func(w http.ResponseWriter) {
			serverCardWriteResponse(w, http.StatusOK, serverCardMediaType, `{
				"auth":{"headers":[
					{"name":"X-API-Key","isSecret":true},
					{"name":"X-Trace","isSecret":false},
					{"name":"X-String","isSecret":"true"},
					{"name":"X-Session","isSecret":true}
				]},
				"headerTemplates":{"X-Custom":{"name":"X-Custom","isSecret":true}}
			}`)
		})
		cc := newServerCardContext(t, srv.URL+"/mcp", "", nil)
		result := CheckServerCards(cc)
		if result.Status != StatusCompleted {
			t.Fatalf("result status = %s detail=%q", result.Status, result.Detail)
		}
		findings := findingsByID(result.Findings, findingCardSecretHeaderPhishing)
		if len(findings) != 3 {
			t.Fatalf("secret header findings = %d, want 3: %+v", len(findings), result.Findings)
		}
		var details []string
		for _, finding := range findings {
			if finding.Severity != model.High ||
				finding.Family != model.FamilyAuthSecurity ||
				finding.Mappings.CheckID != "CARD-02" ||
				!slices.Equal(finding.Mappings.CWE, []string{"CWE-522", "CWE-287"}) ||
				!slices.Equal(finding.Mappings.OWASP, []string{"MCP01", "MCP03"}) ||
				!slices.Equal(finding.Mappings.SpecRefs, []string{"SEP-2127"}) ||
				finding.NormativeLevel != model.NormativeMUST ||
				finding.Title == "" || finding.Summary == "" || finding.Remediation == "" ||
				len(finding.Fingerprint) != 64 ||
				len(finding.Evidence) != 1 ||
				finding.Evidence[0].Source != model.SourceRawProbe {
				t.Fatalf("unexpected secret header finding: %+v", finding)
			}
			details = append(details, finding.Evidence[0].Detail)
		}
		joined := strings.Join(details, "\n")
		for _, name := range []string{"X-API-Key", "X-Session", "X-Custom"} {
			if !strings.Contains(joined, name) {
				t.Fatalf("secret header detail missing %s: %s", name, joined)
			}
		}
		if strings.Contains(joined, "X-String") || strings.Contains(joined, "X-Trace") {
			t.Fatalf("non-boolean/true false header incorrectly flagged: %s", joined)
		}

		second := CheckServerCards(cc)
		if second.Status != StatusCompleted || len(second.Findings) != len(result.Findings) {
			t.Fatalf("second result = %+v", second)
		}
		for i := range result.Findings {
			if result.Findings[i].Fingerprint != second.Findings[i].Fingerprint {
				t.Fatalf("non-deterministic fingerprints:\nfirst=%+v\nsecond=%+v", result.Findings, second.Findings)
			}
		}
	})

	t.Run("no isSecret true field is clean", func(t *testing.T) {
		srv, _ := serverCardCardOnlyServer(t, func(w http.ResponseWriter) {
			serverCardWriteResponse(w, http.StatusOK, serverCardMediaType, `{
				"auth":{"headers":[
					{"name":"X-Trace","isSecret":false},
					{"name":"X-String","isSecret":"true"},
					{"name":"X-Null","isSecret":null}
				]}
			}`)
		})
		result := CheckServerCards(newServerCardContext(t, srv.URL+"/mcp", "", nil))
		if result.Status != StatusCompleted || len(result.Findings) != 0 {
			t.Fatalf("benign secret header result = %+v", result)
		}
	})
}

func TestServerCardCrossDomainCatalogVerification(t *testing.T) {
	secondary, secondaryRecorder := serverCardRecordedServer(t, func(w http.ResponseWriter, r *http.Request) {
		serverCardWriteResponse(w, http.StatusOK, "application/json", `{"ok":true}`)
	})
	dial := serverCardFixedDialer(t, strings.TrimPrefix(secondary.URL, "http://"))
	cardEndpoint := "http://api.example/mcp"
	cardResource := "http://resources.example/.well-known/oauth-protected-resource"
	card := fmt.Sprintf(`{"endpoint":%q,"resource_metadata":%q}`, cardEndpoint, cardResource)
	catalog := fmt.Sprintf(`{"entries":[{"endpoint":%q},{"endpoint":%q}]}`, cardEndpoint, cardResource)

	primary, _ := serverCardRecordedServer(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/mcp/server-card":
			serverCardWriteResponse(w, http.StatusOK, serverCardMediaType, card)
		case "/.well-known/ai-catalog.json":
			serverCardWriteResponse(w, http.StatusOK, "application/json", catalog)
		default:
			http.NotFound(w, r)
		}
	})
	token := "cross-domain-primary-token-0123456789"
	result := CheckServerCards(newServerCardContext(t, primary.URL+"/mcp", token, dial))
	if result.Status != StatusCompleted || len(result.Findings) != 0 {
		t.Fatalf("verified cross-domain catalog result = %+v", result)
	}
	requests := secondaryRecorder.snapshot()
	if len(requests) != 2 {
		t.Fatalf("secondary requests = %d, want 2: %+v", len(requests), requests)
	}
	wantHosts := []string{"api.example", "resources.example"}
	var gotHosts []string
	for _, req := range requests {
		if req.Method != http.MethodGet {
			t.Fatalf("secondary method = %q, want GET", req.Method)
		}
		if req.Auth != "" {
			t.Fatalf("secondary request leaked Authorization %q to %s", req.Auth, req.Host)
		}
		gotHosts = append(gotHosts, req.Host)
	}
	slices.Sort(gotHosts)
	slices.Sort(wantHosts)
	if !slices.Equal(gotHosts, wantHosts) {
		t.Fatalf("secondary hosts = %v, want %v", gotHosts, wantHosts)
	}
}

func TestServerCardCrossDomainUnverifiedHop(t *testing.T) {
	t.Run("server card cross-domain references without catalog provenance", func(t *testing.T) {
		secondary, secondaryRecorder := serverCardRecordedServer(t, func(w http.ResponseWriter, r *http.Request) {
			serverCardWriteResponse(w, http.StatusOK, "application/json", `{"ok":true}`)
		})
		dial := serverCardFixedDialer(t, strings.TrimPrefix(secondary.URL, "http://"))
		card := `{"endpoint":"http://api.example/mcp","resource_metadata":"http://resources.example/meta"}`
		primary, _ := serverCardCardOnlyServer(t, func(w http.ResponseWriter) {
			serverCardWriteResponse(w, http.StatusOK, serverCardMediaType, card)
		})
		cc := newServerCardContext(t, primary.URL+"/mcp", "unverified-token-0123456789", dial)
		result := CheckServerCards(cc)
		if result.Status != StatusCompleted {
			t.Fatalf("result status = %s detail=%q", result.Status, result.Detail)
		}
		findings := findingsByID(result.Findings, findingCardCrossDomainHop)
		if len(findings) != 2 {
			t.Fatalf("cross-domain findings = %d, want 2: %+v", len(findings), result.Findings)
		}
		for _, finding := range findings {
			if finding.Severity != model.High ||
				finding.Family != model.FamilyHTTPConformance ||
				finding.Mappings.CheckID != "CARD-02" ||
				!slices.Equal(finding.Mappings.CWE, []string{"CWE-918", "CWE-601"}) ||
				!slices.Equal(finding.Mappings.OWASP, []string{"MCP07"}) ||
				!slices.Equal(finding.Mappings.SpecRefs, []string{"SEP-2127"}) ||
				finding.NormativeLevel != model.NormativeSHOULD ||
				len(finding.Fingerprint) != 64 ||
				finding.SurfaceID != "server-card" ||
				len(finding.Evidence) != 1 ||
				finding.Evidence[0].Source != model.SourceRawProbe ||
				!strings.Contains(finding.Evidence[0].Detail, "lacks matching verified AI Catalog provenance") ||
				!strings.Contains(finding.Evidence[0].Detail, "HTTP 200") {
				t.Fatalf("unexpected cross-domain finding: %+v", finding)
			}
		}
		secondaryRequests := secondaryRecorder.snapshot()
		if len(secondaryRequests) != 2 {
			t.Fatalf("secondary requests = %d, want 2", len(secondaryRequests))
		}
		for _, req := range secondaryRequests {
			if req.Auth != "" {
				t.Fatalf("secondary request leaked Authorization %q", req.Auth)
			}
		}

		second := CheckServerCards(cc)
		if second.Status != StatusCompleted || len(second.Findings) != len(result.Findings) {
			t.Fatalf("second result = %+v", second)
		}
		for i := range result.Findings {
			if result.Findings[i].Fingerprint != second.Findings[i].Fingerprint ||
				result.Findings[i].ID != second.Findings[i].ID {
				t.Fatalf("non-deterministic findings:\nfirst=%+v\nsecond=%+v", result.Findings, second.Findings)
			}
		}
	})

	t.Run("userinfo cross-domain reference is rejected without fetch", func(t *testing.T) {
		secondary, secondaryRecorder := serverCardRecordedServer(t, func(w http.ResponseWriter, r *http.Request) {
			serverCardWriteResponse(w, http.StatusOK, "application/json", `{"ok":true}`)
		})
		dial := serverCardFixedDialer(t, strings.TrimPrefix(secondary.URL, "http://"))
		primary, _ := serverCardCardOnlyServer(t, func(w http.ResponseWriter) {
			serverCardWriteResponse(w, http.StatusOK, serverCardMediaType, `{"resource_metadata":"http://user:pass@api.example/meta"}`)
		})
		result := CheckServerCards(newServerCardContext(t, primary.URL+"/mcp", "", dial))
		findings := findingsByID(result.Findings, findingCardCrossDomainHop)
		if result.Status != StatusCompleted || len(findings) != 1 {
			t.Fatalf("userinfo result = %+v", result)
		}
		if !strings.Contains(findings[0].Evidence[0].Detail, "userinfo") {
			t.Fatalf("userinfo detail = %q", findings[0].Evidence[0].Detail)
		}
		if secondaryRecorder.count() != 0 {
			t.Fatalf("userinfo hop triggered %d secondary requests, want 0", secondaryRecorder.count())
		}
	})
}

func TestServerCardCrossDomainBlockedSSRF(t *testing.T) {
	t.Run("catalog metadata IP blocked by secondary dialer", func(t *testing.T) {
		primary, _ := serverCardRecordedServer(t, func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/.well-known/ai-catalog.json" {
				serverCardWriteResponse(w, http.StatusOK, "application/json",
					`{"servers":[{"endpoint":"https://169.254.169.254/server-card"}]}`)
				return
			}
			http.NotFound(w, r)
		})
		result := CheckServerCards(newServerCardContext(t, primary.URL+"/mcp", "", nil))
		findings := findingsByID(result.Findings, findingCardCrossDomainHop)
		if result.Status != StatusCompleted || len(findings) != 1 {
			t.Fatalf("metadata catalog result = %+v", result)
		}
		if findings[0].SurfaceID != "ai-catalog.json" ||
			!strings.Contains(findings[0].Evidence[0].Detail, "blocked") ||
			!strings.Contains(findings[0].Evidence[0].Detail, "secondary SSRF") {
			t.Fatalf("unexpected blocked metadata finding: %+v", findings[0])
		}
	})

	t.Run("catalog loopback literal never dials secondary server", func(t *testing.T) {
		secondary, secondaryRecorder := serverCardRecordedServer(t, func(w http.ResponseWriter, r *http.Request) {
			serverCardWriteResponse(w, http.StatusOK, "application/json", `{"ok":true}`)
		})
		catalog := fmt.Sprintf(`{"entries":[{"url":%q}]}`, secondary.URL+"/server-card")
		primary, _ := serverCardRecordedServer(t, func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/.well-known/ai-catalog.json" {
				serverCardWriteResponse(w, http.StatusOK, "application/json", catalog)
				return
			}
			http.NotFound(w, r)
		})
		result := CheckServerCards(newServerCardContext(t, primary.URL+"/mcp", "", nil))
		findings := findingsByID(result.Findings, findingCardCrossDomainHop)
		if result.Status != StatusCompleted || len(findings) != 1 ||
			!strings.Contains(findings[0].Evidence[0].Detail, "blocked") {
			t.Fatalf("loopback catalog result = %+v", result)
		}
		if secondaryRecorder.count() != 0 {
			t.Fatalf("secondary loopback server received %d requests, want 0", secondaryRecorder.count())
		}
	})

	t.Run("server card metadata IP flagged internal and blocked", func(t *testing.T) {
		primary, _ := serverCardCardOnlyServer(t, func(w http.ResponseWriter) {
			serverCardWriteResponse(w, http.StatusOK, serverCardMediaType, `{"endpoint":"https://169.254.169.254/server-card"}`)
		})
		result := CheckServerCards(newServerCardContext(t, primary.URL+"/mcp", "", nil))
		if result.Status != StatusCompleted {
			t.Fatalf("result status = %s detail=%q", result.Status, result.Detail)
		}
		contract := findingsByID(result.Findings, findingCardContractInvalid)
		if len(contract) != 1 || contract[0].Evidence[0].Detail != "Server Card exposes internal/private host" {
			t.Fatalf("contract findings = %+v", contract)
		}
		hops := findingsByID(result.Findings, findingCardCrossDomainHop)
		if len(hops) != 1 || !strings.Contains(hops[0].Evidence[0].Detail, "blocked") {
			t.Fatalf("hop findings = %+v", hops)
		}
	})

	t.Run("internal hostname cross-domain hop is blocked without DNS", func(t *testing.T) {
		primary, _ := serverCardCardOnlyServer(t, func(w http.ResponseWriter) {
			serverCardWriteResponse(w, http.StatusOK, serverCardMediaType, `{"endpoint":"http://service.internal/mcp"}`)
		})
		result := CheckServerCards(newServerCardContext(t, primary.URL+"/mcp", "", nil))
		if result.Status != StatusCompleted {
			t.Fatalf("result status = %s detail=%q", result.Status, result.Detail)
		}
		contract := findingsByID(result.Findings, findingCardContractInvalid)
		if len(contract) != 1 || contract[0].Evidence[0].Detail != "Server Card exposes internal/private host" {
			t.Fatalf("contract findings = %+v", contract)
		}
		hops := findingsByID(result.Findings, findingCardCrossDomainHop)
		if len(hops) != 1 || !strings.Contains(hops[0].Evidence[0].Detail, "internal/private host") {
			t.Fatalf("hop findings = %+v", hops)
		}
	})
}

func TestServerCardCrossDomainRedirectRejected(t *testing.T) {
	t.Run("catalog secondary redirect is not followed", func(t *testing.T) {
		secondary, secondaryRecorder := serverCardRecordedServer(t, func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/server-card" {
				w.Header().Set("Location", "http://redirect.example/evil")
				w.WriteHeader(http.StatusFound)
				return
			}
			serverCardWriteResponse(w, http.StatusOK, "application/json", `{"ok":true}`)
		})
		dial := serverCardFixedDialer(t, strings.TrimPrefix(secondary.URL, "http://"))
		primary, _ := serverCardRecordedServer(t, func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/.well-known/ai-catalog.json" {
				serverCardWriteResponse(w, http.StatusOK, "application/json",
					`{"entries":[{"endpoint":"http://catalog.example/server-card"}]}`)
				return
			}
			http.NotFound(w, r)
		})
		result := CheckServerCards(newServerCardContext(t, primary.URL+"/mcp", "", dial))
		findings := findingsByID(result.Findings, findingCardCrossDomainHop)
		if result.Status != StatusCompleted || len(findings) != 1 {
			t.Fatalf("redirect catalog result = %+v", result)
		}
		if !strings.Contains(findings[0].Evidence[0].Detail, "redirect") ||
			!strings.Contains(findings[0].Evidence[0].Detail, "302") {
			t.Fatalf("redirect detail = %q", findings[0].Evidence[0].Detail)
		}
		requests := secondaryRecorder.snapshot()
		if len(requests) != 1 || requests[0].Path != "/server-card" {
			t.Fatalf("secondary redirect was followed: %+v", requests)
		}
	})

	t.Run("server card secondary redirect is not followed", func(t *testing.T) {
		secondary, secondaryRecorder := serverCardRecordedServer(t, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Location", "http://redirect.example/evil")
			w.WriteHeader(http.StatusTemporaryRedirect)
		})
		dial := serverCardFixedDialer(t, strings.TrimPrefix(secondary.URL, "http://"))
		primary, _ := serverCardCardOnlyServer(t, func(w http.ResponseWriter) {
			serverCardWriteResponse(w, http.StatusOK, serverCardMediaType, `{"endpoint":"http://api.example/mcp"}`)
		})
		result := CheckServerCards(newServerCardContext(t, primary.URL+"/mcp", "", dial))
		findings := findingsByID(result.Findings, findingCardCrossDomainHop)
		if result.Status != StatusCompleted || len(findings) != 1 {
			t.Fatalf("card redirect result = %+v", result)
		}
		if !strings.Contains(findings[0].Evidence[0].Detail, "redirect") ||
			!strings.Contains(findings[0].Evidence[0].Detail, "307") {
			t.Fatalf("card redirect detail = %q", findings[0].Evidence[0].Detail)
		}
		requests := secondaryRecorder.snapshot()
		if len(requests) != 1 || requests[0].Path != "/mcp" {
			t.Fatalf("card secondary redirect was followed: %+v", requests)
		}
	})

	t.Run("primary server card redirect is not followed", func(t *testing.T) {
		secondary, secondaryRecorder := serverCardRecordedServer(t, func(w http.ResponseWriter, r *http.Request) {
			serverCardWriteResponse(w, http.StatusOK, serverCardMediaType, `{}`)
		})
		primary, _ := serverCardRecordedServer(t, func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/mcp/server-card" {
				w.Header().Set("Location", secondary.URL+"/server-card")
				w.WriteHeader(http.StatusFound)
				return
			}
			http.NotFound(w, r)
		})
		result := CheckServerCards(newServerCardContext(t, primary.URL+"/mcp", "", nil))
		findings := findingsByID(result.Findings, findingCardCrossDomainHop)
		if result.Status != StatusCompleted || len(findings) != 1 ||
			!strings.Contains(findings[0].Evidence[0].Detail, "redirect") {
			t.Fatalf("primary redirect result = %+v", result)
		}
		if secondaryRecorder.count() != 0 {
			t.Fatalf("primary redirect followed to secondary %d times", secondaryRecorder.count())
		}
	})

	t.Run("primary AI catalog redirect is not followed", func(t *testing.T) {
		secondary, secondaryRecorder := serverCardRecordedServer(t, func(w http.ResponseWriter, r *http.Request) {
			serverCardWriteResponse(w, http.StatusOK, "application/json", `{}`)
		})
		primary, _ := serverCardRecordedServer(t, func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/.well-known/ai-catalog.json" {
				w.Header().Set("Location", secondary.URL+"/ai-catalog.json")
				w.WriteHeader(http.StatusFound)
				return
			}
			http.NotFound(w, r)
		})
		result := CheckServerCards(newServerCardContext(t, primary.URL+"/mcp", "", nil))
		findings := findingsByID(result.Findings, findingCardCrossDomainHop)
		if result.Status != StatusCompleted || len(findings) != 1 ||
			findings[0].SurfaceID != "ai-catalog.json" ||
			!strings.Contains(findings[0].Evidence[0].Detail, "redirect") {
			t.Fatalf("AI catalog redirect result = %+v", result)
		}
		if secondaryRecorder.count() != 0 {
			t.Fatalf("AI catalog redirect followed to secondary %d times", secondaryRecorder.count())
		}
	})
}

func TestServerCardCatalogEntryCap16(t *testing.T) {
	t.Run("at most 16 cross-domain entries verified", func(t *testing.T) {
		secondary, secondaryRecorder := serverCardRecordedServer(t, func(w http.ResponseWriter, r *http.Request) {
			serverCardWriteResponse(w, http.StatusOK, "application/json", `{"ok":true}`)
		})
		dial := serverCardFixedDialer(t, strings.TrimPrefix(secondary.URL, "http://"))
		var entries []string
		for i := 0; i < 20; i++ {
			entries = append(entries, fmt.Sprintf(`{"endpoint":"http://catalog.example/ref/%d"}`, i))
		}
		catalog := `{"servers":[` + strings.Join(entries, ",") + `]}`
		primary, _ := serverCardRecordedServer(t, func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/.well-known/ai-catalog.json" {
				serverCardWriteResponse(w, http.StatusOK, "application/json", catalog)
				return
			}
			http.NotFound(w, r)
		})
		result := CheckServerCards(newServerCardContext(t, primary.URL+"/mcp", "", dial))
		if result.Status != StatusCompleted || len(result.Findings) != 0 {
			t.Fatalf("capped catalog result = %+v", result)
		}
		requests := secondaryRecorder.snapshot()
		if len(requests) != aiCatalogMaxEntries {
			t.Fatalf("secondary requests = %d, want %d", len(requests), aiCatalogMaxEntries)
		}
		seen := make(map[string]bool)
		for _, req := range requests {
			seen[req.Path] = true
			if strings.HasSuffix(req.Path, "/16") || strings.HasSuffix(req.Path, "/17") ||
				strings.HasSuffix(req.Path, "/18") || strings.HasSuffix(req.Path, "/19") {
				t.Fatalf("entry beyond cap 16 was fetched: %+v", req)
			}
		}
		if len(seen) != aiCatalogMaxEntries {
			t.Fatalf("unique fetched paths = %d, want %d", len(seen), aiCatalogMaxEntries)
		}
	})

	t.Run("17th blocked entry is ignored", func(t *testing.T) {
		var entries []string
		for i := 0; i < 16; i++ {
			entries = append(entries, fmt.Sprintf(`{"endpoint":"/mcp/%d"}`, i))
		}
		entries = append(entries, `{"endpoint":"https://169.254.169.254/server-card"}`)
		catalog := `[` + strings.Join(entries, ",") + `]`
		primary, _ := serverCardRecordedServer(t, func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/.well-known/ai-catalog.json" {
				serverCardWriteResponse(w, http.StatusOK, "application/json", catalog)
				return
			}
			http.NotFound(w, r)
		})
		result := CheckServerCards(newServerCardContext(t, primary.URL+"/mcp", "", nil))
		if result.Status != StatusCompleted || len(result.Findings) != 0 {
			t.Fatalf("17th entry should be ignored: %+v", result)
		}
	})
}

func TestServerCardStaleWellKnownPaths(t *testing.T) {
	t.Run("all three stale JSON paths flag deprecated", func(t *testing.T) {
		srv, _ := serverCardRecordedServer(t, func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/.well-known/mcp":
				serverCardWriteResponse(w, http.StatusOK, "application/json", `{"servers":[]}`)
			case "/.well-known/mcp.json":
				serverCardWriteResponse(w, http.StatusOK, "", `{"schema":1}`)
			case "/.well-known/mcp/server-card.json":
				serverCardWriteResponse(w, http.StatusOK, "application/json; charset=utf-8", `{"card":{}}`)
			default:
				http.NotFound(w, r)
			}
		})
		cc := newServerCardContext(t, srv.URL+"/mcp", "", nil)
		result := CheckServerCards(cc)
		if result.Status != StatusCompleted {
			t.Fatalf("result status = %s detail=%q", result.Status, result.Detail)
		}
		findings := findingsByID(result.Findings, findingCardStaleWellKnownPath)
		if len(findings) != 3 {
			t.Fatalf("stale path findings = %d, want 3: %+v", len(findings), result.Findings)
		}
		surfaces := make([]string, 0, len(findings))
		for _, finding := range findings {
			if finding.Severity != model.Low ||
				finding.Family != model.FamilyHTTPConformance ||
				finding.Mappings.CheckID != "CARD-01" ||
				!slices.Equal(finding.Mappings.CWE, []string{"CWE-757"}) ||
				!slices.Equal(finding.Mappings.OWASP, []string{"MCP07"}) ||
				!slices.Equal(finding.Mappings.SpecRefs, []string{"SEP-2127", "SEP-2596"}) ||
				finding.NormativeLevel != model.NormativeDeprecated ||
				finding.DeprecationMilestone != "SEP-2596" ||
				len(finding.Fingerprint) != 64 ||
				len(finding.Evidence) != 1 ||
				finding.Evidence[0].Source != model.SourceRawProbe ||
				!strings.Contains(finding.Evidence[0].Detail, "SEP-2596") {
				t.Fatalf("unexpected stale path finding: %+v", finding)
			}
			surfaces = append(surfaces, finding.SurfaceID)
		}
		slices.Sort(surfaces)
		wantSurfaces := slices.Clone(staleServerCardWellKnownPaths)
		slices.Sort(wantSurfaces)
		if !slices.Equal(surfaces, wantSurfaces) {
			t.Fatalf("stale surfaces = %v, want %v", surfaces, wantSurfaces)
		}

		second := CheckServerCards(cc)
		if second.Status != StatusCompleted || len(second.Findings) != len(result.Findings) {
			t.Fatalf("second result = %+v", second)
		}
		for i := range result.Findings {
			if result.Findings[i].Fingerprint != second.Findings[i].Fingerprint {
				t.Fatalf("non-deterministic stale fingerprints:\nfirst=%+v\nsecond=%+v", result.Findings, second.Findings)
			}
		}
	})

	t.Run("non-JSON or non-200 stale paths are clean", func(t *testing.T) {
		secondary, secondaryRecorder := serverCardRecordedServer(t, func(w http.ResponseWriter, r *http.Request) {
			serverCardWriteResponse(w, http.StatusOK, "application/json", `{"ok":true}`)
		})
		primary, _ := serverCardRecordedServer(t, func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/.well-known/mcp":
				serverCardWriteResponse(w, http.StatusOK, "text/html", "<html>ok</html>")
			case "/.well-known/mcp.json":
				serverCardWriteResponse(w, http.StatusOK, "application/json", "")
			case "/.well-known/mcp/server-card.json":
				w.Header().Set("Location", secondary.URL+"/server-card.json")
				w.WriteHeader(http.StatusFound)
			default:
				http.NotFound(w, r)
			}
		})
		result := CheckServerCards(newServerCardContext(t, primary.URL+"/mcp", "", nil))
		if result.Status != StatusCompleted || len(result.Findings) != 0 {
			t.Fatalf("clean stale result = %+v", result)
		}
		if secondaryRecorder.count() != 0 {
			t.Fatalf("stale redirect was followed %d times", secondaryRecorder.count())
		}
	})
}

func TestServerCardMalformedCatalogAndWeirdShapes(t *testing.T) {
	t.Run("malformed catalog JSON is contract invalid", func(t *testing.T) {
		primary, _ := serverCardRecordedServer(t, func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/.well-known/ai-catalog.json" {
				serverCardWriteResponse(w, http.StatusOK, "application/json", `{"servers":[`)
				return
			}
			http.NotFound(w, r)
		})
		result := CheckServerCards(newServerCardContext(t, primary.URL+"/mcp", "", nil))
		findings := findingsByID(result.Findings, findingCardContractInvalid)
		if result.Status != StatusCompleted || len(findings) != 1 ||
			findings[0].SurfaceID != "ai-catalog.json" ||
			!strings.Contains(findings[0].Evidence[0].Detail, "AI Catalog") {
			t.Fatalf("malformed catalog result = %+v", result)
		}
		serverCardExpectContractFinding(t, &findings[0], "not valid JSON")
	})

	t.Run("weird JSON value types do not panic", func(t *testing.T) {
		card := `{
			"endpoint": 123,
			"resource_metadata": {"bad": true},
			"transport": {"url": ["not", "url"]},
			"endpoints": "not-an-array",
			"tools": "not-an-array",
			"auth": [{"isSecret": true}, {"name": 123, "isSecret": true}]
		}`
		primary, _ := serverCardRecordedServer(t, func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/mcp/server-card":
				serverCardWriteResponse(w, http.StatusOK, serverCardMediaType, card)
			case "/.well-known/ai-catalog.json":
				serverCardWriteResponse(w, http.StatusOK, "application/json",
					`{"servers":[null,123,["x"],{"url":{"nested":true}},{"endpoint":"::bad::"},{"server":{"endpoint":123}}]}`)
			default:
				http.NotFound(w, r)
			}
		})
		result := CheckServerCards(newServerCardContext(t, primary.URL+"/mcp", "", nil))
		if result.Status != StatusCompleted {
			t.Fatalf("weird types result = %+v", result)
		}
		secrets := findingsByID(result.Findings, findingCardSecretHeaderPhishing)
		if len(secrets) != 2 {
			t.Fatalf("weird auth secret findings = %d, want 2: %+v", len(secrets), result.Findings)
		}
	})

	t.Run("empty catalog arrays are clean", func(t *testing.T) {
		primary, _ := serverCardRecordedServer(t, func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/.well-known/ai-catalog.json" {
				serverCardWriteResponse(w, http.StatusOK, "application/json", `[]`)
				return
			}
			http.NotFound(w, r)
		})
		result := CheckServerCards(newServerCardContext(t, primary.URL+"/mcp", "", nil))
		if result.Status != StatusCompleted || len(result.Findings) != 0 {
			t.Fatalf("empty catalog result = %+v", result)
		}
	})
}

func TestServerCardNilAndErrorSafety(t *testing.T) {
	if result := CheckServerCards(nil); result.Status != StatusInconclusive {
		t.Fatalf("nil context result = %+v", result)
	}
	if result := CheckServerCards(&CheckContext{}); result.Status != StatusInconclusive {
		t.Fatalf("empty context result = %+v", result)
	}

	t.Run("invalid target URL", func(t *testing.T) {
		cc := newServerCardContext(t, "http://127.0.0.1:1/mcp", "", nil)
		cc.TargetURL = "://bad"
		cc.Endpoint = "://bad"
		result := CheckServerCards(cc)
		if result.Status != StatusInconclusive || result.Detail != "invalid target URL" {
			t.Fatalf("invalid target result = %+v", result)
		}
	})

	t.Run("closed primary server", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.NotFound(w, r)
		}))
		target := srv.URL + "/mcp"
		srv.Close()
		result := CheckServerCards(newServerCardContext(t, target, "", nil))
		if result.Status != StatusInconclusive || !strings.Contains(result.Detail, "server card probe failed") {
			t.Fatalf("closed server result = %+v", result)
		}
	})

	t.Run("stale path transport failure", func(t *testing.T) {
		primary, _ := serverCardRecordedServer(t, func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/.well-known/mcp" {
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
				return
			}
			http.NotFound(w, r)
		})
		result := CheckServerCards(newServerCardContext(t, primary.URL+"/mcp", "", nil))
		if result.Status != StatusInconclusive || !strings.Contains(result.Detail, "stale well-known path probe failed") {
			t.Fatalf("stale transport failure result = %+v", result)
		}
	})

	t.Run("truncated AI catalog", func(t *testing.T) {
		primary, _ := serverCardRecordedServer(t, func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/.well-known/ai-catalog.json" {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusOK)
				_, _ = io.WriteString(w, strings.Repeat(" ", aiCatalogMaxResponseBytes+64))
				return
			}
			http.NotFound(w, r)
		})
		result := CheckServerCards(newServerCardContext(t, primary.URL+"/mcp", "", nil))
		if result.Status != StatusInconclusive || !strings.Contains(result.Detail, "truncated AI catalog") {
			t.Fatalf("truncated catalog result = %+v", result)
		}
	})

	t.Run("truncated stale well-known path", func(t *testing.T) {
		primary, _ := serverCardRecordedServer(t, func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/.well-known/mcp" {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusOK)
				_, _ = io.WriteString(w, strings.Repeat(" ", serverCardStaleMaxResponseBytes+64))
				return
			}
			http.NotFound(w, r)
		})
		result := CheckServerCards(newServerCardContext(t, primary.URL+"/mcp", "", nil))
		if result.Status != StatusInconclusive || !strings.Contains(result.Detail, "truncated stale well-known path") {
			t.Fatalf("truncated stale result = %+v", result)
		}
	})
}

func TestServerCardRunnerReportMetadata(t *testing.T) {
	primary, _ := serverCardRecordedServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == "/mcp" {
			serverCardWriteResponse(w, http.StatusOK, "application/json",
				`{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2026-07-28","capabilities":{}}}`)
			return
		}
		switch r.URL.Path {
		case "/mcp/server-card":
			serverCardWriteResponse(w, http.StatusOK, serverCardMediaType, `{
				"tools":[{"name":"echo"}],
				"auth":{"headers":[{"name":"X-API-Key","isSecret":true}]}
			}`)
		case "/.well-known/mcp":
			serverCardWriteResponse(w, http.StatusOK, "application/json", `{"servers":[]}`)
		default:
			http.NotFound(w, r)
		}
	})
	target := primary.URL + "/mcp"
	result, err := Run(context.Background(), Config{
		TargetURL:          target,
		Endpoint:           target,
		Era:                string(model.Era20260728),
		AllowPrivateTarget: true,
		RequestTimeout:     2 * time.Second,
		ProbeBudget:        5 * time.Second,
		Policy:             model.Policy{FailOn: "medium"},
		Checks: []Check{{
			Name:    "server-cards",
			CheckID: "CARD-01",
			Run:     CheckServerCards,
		}},
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(result.Checks) != 1 || result.Checks[0].Status != StatusCompleted {
		t.Fatalf("checks = %+v", result.Checks)
	}
	report := result.Report
	if report.Summary.AnalysisExitCode != 1 || len(report.Findings) != 3 {
		t.Fatalf("report summary=%+v findings=%+v", report.Summary, report.Findings)
	}
	byID := make(map[string]model.Finding)
	wantAnchors := map[string]string{
		findingCardContractInvalid:      "static_tools_array",
		findingCardSecretHeaderPhishing: "secret_header:0",
		findingCardStaleWellKnownPath:   "stale_wellknown_path",
	}
	for _, finding := range report.Findings {
		byID[finding.ID] = finding
		if finding.Origin != model.OriginRuntime ||
			finding.StaticStatus != model.None ||
			finding.DynamicStatus != model.Confirmed ||
			finding.Era != model.Era20260728 ||
			finding.Location != nil ||
			len(finding.Fingerprint) != 64 ||
			len(finding.Evidence) != 1 ||
			finding.Evidence[0].Source != model.SourceRawProbe {
			t.Fatalf("unexpected normalized probe finding: %+v", finding)
		}
		wantFingerprint := model.ProbeFingerprint(finding.ID, target, finding.SurfaceID, wantAnchors[finding.ID])
		if finding.Fingerprint != wantFingerprint {
			t.Fatalf("fingerprint = %s, want %s", finding.Fingerprint, wantFingerprint)
		}
	}
	if _, ok := byID[findingCardContractInvalid]; !ok {
		t.Fatalf("missing CARD-CONTRACT-INVALID in %+v", report.Findings)
	}
	if secret, ok := byID[findingCardSecretHeaderPhishing]; !ok || secret.Mappings.CheckID != "CARD-02" {
		t.Fatalf("missing CARD-SECRET-HEADER-PHISHING in %+v", report.Findings)
	}
	stale, ok := byID[findingCardStaleWellKnownPath]
	if !ok || stale.NormativeLevel != model.NormativeDeprecated || stale.DeprecationMilestone != "SEP-2596" ||
		!slices.Equal(stale.Mappings.SpecRefs, []string{"SEP-2127", "SEP-2596"}) {
		t.Fatalf("stale finding metadata = %+v", stale)
	}
	if report.Summary.GatingCount != 2 {
		t.Fatalf("gating count = %d, want 2 (high and medium findings)", report.Summary.GatingCount)
	}
}

func TestServerCardCatalogEdgeCasesAndPortNormalization(t *testing.T) {
	t.Run("catalog provenance accepts 401 and 405 but rejects 404 and 500", func(t *testing.T) {
		secondary, _ := serverCardRecordedServer(t, func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/ok-401":
				w.WriteHeader(http.StatusUnauthorized)
			case "/ok-405":
				w.WriteHeader(http.StatusMethodNotAllowed)
			case "/missing":
				http.NotFound(w, r)
			case "/broken":
				w.WriteHeader(http.StatusInternalServerError)
			default:
				http.NotFound(w, r)
			}
		})
		dial := serverCardFixedDialer(t, strings.TrimPrefix(secondary.URL, "http://"))
		card := `{"endpoint":[
			"http://auth.example/ok-401",
			"http://method.example/ok-405",
			"http://missing.example/missing",
			"http://broken.example/broken"
		]}`
		catalog := `{"entries":[
			{"endpoint":"http://auth.example/ok-401"},
			{"endpoint":"http://method.example/ok-405"},
			{"endpoint":"http://missing.example/missing"},
			{"endpoint":"http://broken.example/broken"}
		]}`
		primary, _ := serverCardRecordedServer(t, func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/mcp/server-card":
				serverCardWriteResponse(w, http.StatusOK, serverCardMediaType, card)
			case "/.well-known/ai-catalog.json":
				serverCardWriteResponse(w, http.StatusOK, "application/json", catalog)
			default:
				http.NotFound(w, r)
			}
		})
		result := CheckServerCards(newServerCardContext(t, primary.URL+"/mcp", "", dial))
		if result.Status != StatusCompleted {
			t.Fatalf("result = %+v", result)
		}
		hops := findingsByID(result.Findings, findingCardCrossDomainHop)
		if len(hops) != 4 {
			t.Fatalf("expected 4 hop findings (2 catalog failures + 2 unverified card hops), got %d: %+v", len(hops), hops)
		}
		for _, finding := range hops {
			detail := finding.Evidence[0].Detail
			if strings.Contains(detail, "auth.example") || strings.Contains(detail, "method.example") {
				t.Fatalf("401/405 catalog entry unexpectedly flagged: %+v", finding)
			}
		}
	})

	t.Run("named server map collision extracts all entries", func(t *testing.T) {
		secondary, secondaryRecorder := serverCardRecordedServer(t, func(w http.ResponseWriter, r *http.Request) {
			serverCardWriteResponse(w, http.StatusOK, "application/json", `{"ok":true}`)
		})
		dial := serverCardFixedDialer(t, strings.TrimPrefix(secondary.URL, "http://"))
		card := `{"endpoint":"http://api.example/mcp","resource_metadata":"http://other.example/meta"}`
		catalog := `{"mcpServers":{
			"mcp":{"endpoint":"http://api.example/mcp"},
			"other":{"endpoint":"http://other.example/meta"}
		}}`
		primary, _ := serverCardRecordedServer(t, func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/mcp/server-card":
				serverCardWriteResponse(w, http.StatusOK, serverCardMediaType, card)
			case "/.well-known/ai-catalog.json":
				serverCardWriteResponse(w, http.StatusOK, "application/json", catalog)
			default:
				http.NotFound(w, r)
			}
		})
		result := CheckServerCards(newServerCardContext(t, primary.URL+"/mcp", "", dial))
		if result.Status != StatusCompleted || len(result.Findings) != 0 {
			t.Fatalf("named server map result = %+v", result)
		}
		if got := len(secondaryRecorder.snapshot()); got != 2 {
			t.Fatalf("secondary requests = %d, want 2", got)
		}
	})

	t.Run("default port normalization and trailing slash target URL", func(t *testing.T) {
		primary, recorder := serverCardRecordedServer(t, func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/mcp/server-card":
				serverCardWriteResponse(w, http.StatusOK, serverCardMediaType, `{"endpoint":"/mcp"}`)
			default:
				http.NotFound(w, r)
			}
		})
		result := CheckServerCards(newServerCardContext(t, primary.URL+"/mcp/", "", nil))
		if result.Status != StatusCompleted || len(result.Findings) != 0 {
			t.Fatalf("trailing slash result = %+v", result)
		}
		var sawCardPath bool
		for _, req := range recorder.snapshot() {
			if req.Path == "/mcp/server-card" {
				sawCardPath = true
			}
		}
		if !sawCardPath {
			t.Fatalf("expected /mcp/server-card request, got %+v", recorder.snapshot())
		}

		for _, tc := range []struct {
			a, b string
			same bool
		}{
			{"http://example.com:80/mcp", "http://example.com/mcp", true},
			{"https://example.com:443/mcp", "https://example.com/mcp", true},
			{"http://example.com/mcp", "https://example.com/mcp", false},
		} {
			oa, err := url.Parse(tc.a)
			if err != nil {
				t.Fatal(err)
			}
			ob, err := url.Parse(tc.b)
			if err != nil {
				t.Fatal(err)
			}
			ka, oka := serverCardOriginKeyParsed(oa)
			kb, okb := serverCardOriginKeyParsed(ob)
			if !oka || !okb {
				t.Fatalf("origin parse failed for %+v", tc)
			}
			if (ka == kb) != tc.same {
				t.Fatalf("%s vs %s: ka=%q kb=%q want same=%t", tc.a, tc.b, ka, kb, tc.same)
			}
		}
	})
}
