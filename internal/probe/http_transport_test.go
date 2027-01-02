package probe

import (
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
	"sync/atomic"
	"testing"
	"time"

	"github.com/Timatoot/telltale/internal/model"
	"github.com/Timatoot/telltale/internal/rawprobe"
)

type httpTransportServerOptions struct {
	Era                   model.ProtocolEra
	PrimaryPath           string
	AuthToken             string
	RejectMissingOrigin   bool
	NaiveOriginEqualsHost bool
	DisableOriginChecks   bool
	DisableHostChecks     bool
	RejectionBody         string
	StatelessDrift        bool
	SessionEcho           bool
	SessionReject         bool
	SiblingStatus         map[string]int
	SiblingContentType    map[string]string
}

func newHTTPTransportServer(t *testing.T, opts httpTransportServerOptions) *httptest.Server {
	t.Helper()
	if opts.PrimaryPath == "" {
		opts.PrimaryPath = "/mcp"
	}
	if opts.Era == "" {
		opts.Era = model.Era20260728
	}
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		expectedHost := strings.TrimPrefix(srv.URL, "http://")
		if r.URL.Path != opts.PrimaryPath {
			if status, ok := opts.SiblingStatus[r.URL.Path]; ok {
				ct := opts.SiblingContentType[r.URL.Path]
				if ct != "" {
					w.Header().Set("Content-Type", ct)
				}
				w.WriteHeader(status)
				if strings.Contains(strings.ToLower(ct), "text/event-stream") {
					_, _ = io.WriteString(w, "event: endpoint\ndata: /messages\n\n")
				}
				return
			}
			http.NotFound(w, r)
			return
		}
		reject := func(status int) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(status)
			if opts.RejectionBody != "" {
				_, _ = io.WriteString(w, opts.RejectionBody)
				return
			}
			_, _ = io.WriteString(w, `{"error":"rejected"}`)
		}
		if !opts.DisableHostChecks && r.Host != expectedHost {
			reject(http.StatusMisdirectedRequest)
			return
		}
		if r.Method != http.MethodPost {
			if opts.StatelessDrift {
				switch r.Method {
				case http.MethodGet:
					w.Header().Set("Content-Type", "text/event-stream")
					w.WriteHeader(http.StatusOK)
					_, _ = io.WriteString(w, "event: endpoint\ndata: /messages\n\n")
					return
				case http.MethodDelete:
					w.WriteHeader(http.StatusOK)
					return
				}
			}
			w.Header().Set("Allow", http.MethodPost)
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		body, err := io.ReadAll(r.Body)
		if err != nil {
			reject(http.StatusBadRequest)
			return
		}
		var envelope struct {
			Method string `json:"method"`
			Params struct {
				Name string `json:"name"`
			} `json:"params"`
		}
		if err := json.Unmarshal(body, &envelope); err != nil {
			reject(http.StatusBadRequest)
			return
		}
		rejectHeader := func() {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"error":{"code":-32020,"message":"header mismatch"}}`)
		}
		origin := r.Header.Get("Origin")
		switch {
		case opts.NaiveOriginEqualsHost:
			if origin != "" && origin != "http://"+r.Host {
				reject(http.StatusForbidden)
				return
			}
		case !opts.DisableOriginChecks:
			if origin == "" {
				if opts.RejectMissingOrigin {
					reject(http.StatusForbidden)
					return
				}
			} else if origin != "http://"+expectedHost {
				reject(http.StatusForbidden)
				return
			}
		}
		if opts.AuthToken != "" && r.Header.Get("Authorization") != "Bearer "+opts.AuthToken {
			reject(http.StatusUnauthorized)
			return
		}
		if opts.Era == model.Era20251125 && envelope.Method == "server/discover" {
			reject(http.StatusNotFound)
			return
		}
		if opts.Era != model.Era20251125 {
			if r.Header.Get("MCP-Protocol-Version") != "2026-07-28" ||
				r.Header.Get("Mcp-Method") == "" || r.Header.Get("Mcp-Method") != envelope.Method {
				rejectHeader()
				return
			}
			if envelope.Method == "tools/call" && r.Header.Get("Mcp-Name") != envelope.Params.Name {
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
		}
		if sid := r.Header.Get("Mcp-Session-Id"); sid != "" {
			if opts.SessionReject {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusBadRequest)
				_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"error":{"code":-32000,"message":"unknown session id"}}`)
				return
			}
			if opts.SessionEcho {
				w.Header().Set("Mcp-Session-Id", sid)
			}
		}
		if opts.Era == model.Era20251125 {
			if envelope.Method != "initialize" {
				reject(http.StatusBadRequest)
				return
			}
			w.Header().Set("Mcp-Session-Id", "legacy-session")
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-11-25","capabilities":{}}}`)
			return
		}
		switch envelope.Method {
		case "server/discover":
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2026-07-28","capabilities":{}}}`)
		case "tools/list":
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"tools":[]}}`)
		case "tasks/list", "tasks/result":
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"error":{"code":-32601,"message":"method not found"}}`)
		default:
			reject(http.StatusBadRequest)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func newHTTPTransportContext(t *testing.T, targetURL string, era model.ProtocolEra, tokenA string) *CheckContext {
	t.Helper()
	client, err := rawprobe.NewClient(rawprobe.Config{
		TargetURL:          targetURL,
		AllowPrivateTarget: true,
		RequestTimeout:     2 * time.Second,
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
		Era:       era,
		Endpoint:  targetURL,
		TargetURL: targetURL,
		TokenA:    tokenA,
	}
}

func runHTTPDefaultProbe(t *testing.T, targetURL string) *Result {
	t.Helper()
	result, err := Run(context.Background(), Config{
		TargetURL:          targetURL,
		Endpoint:           targetURL,
		Era:                "auto",
		AllowPrivateTarget: true,
		RequestTimeout:     2 * time.Second,
		ProbeBudget:        5 * time.Second,
		Policy:             model.Policy{FailOn: "high"},
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	return result
}

func findingsByID(findings []model.Finding, id string) []model.Finding {
	var out []model.Finding
	for _, finding := range findings {
		if finding.ID == id {
			out = append(out, finding)
		}
	}
	return out
}

func TestHTTPDNSRebindingCompliantServer(t *testing.T) {
	srv := newHTTPTransportServer(t, httpTransportServerOptions{})
	result := runHTTPDefaultProbe(t, srv.URL+"/mcp")
	if len(result.Report.Findings) != 0 {
		t.Fatalf("compliant server findings = %+v", result.Report.Findings)
	}
	if result.Report.Summary.AnalysisExitCode != 0 || !result.Report.Summary.CoverageComplete ||
		result.Report.Target.ProtocolEra != model.Era20260728 {
		t.Fatalf("unexpected report summary/target: %+v %+v", result.Report.Summary, result.Report.Target)
	}
	if len(result.Checks) != 26 {
		t.Fatalf("checks = %d, want 26", len(result.Checks))
	}
	for _, check := range result.Checks {
		if (check.CheckID == "EXT-02" || check.CheckID == "AUTH-06" || check.CheckID == "AUTH-09" ||
			check.CheckID == "HTTP-08") && check.Status == StatusSkippedOptIn {
			continue
		}
		if check.Status != StatusCompleted {
			t.Fatalf("check %q status = %s, want completed", check.Name, check.Status)
		}
	}
}

func TestHTTPDNSRebindingNaiveOriginEqualsHost(t *testing.T) {
	srv := newHTTPTransportServer(t, httpTransportServerOptions{
		NaiveOriginEqualsHost: true,
		DisableHostChecks:     true,
	})
	cc := newHTTPTransportContext(t, srv.URL+"/mcp", model.Era20260728, "")
	result := CheckDNSRebinding(cc)
	if result.Status != StatusCompleted {
		t.Fatalf("status = %s detail=%q, want completed", result.Status, result.Detail)
	}
	if got := findingsByID(result.Findings, findingHTTPDNSRebindingOrigin); len(got) != 0 {
		t.Fatalf("naive server unexpectedly flagged bad Origin: %+v", got)
	}
	hostFindings := findingsByID(result.Findings, findingHTTPDNSRebindingHost)
	if len(hostFindings) == 0 {
		t.Fatalf("naive Origin==Host server not flagged: %+v", result.Findings)
	}
	foundBypassNote := false
	for _, finding := range hostFindings {
		if finding.Severity != model.High || finding.Family != model.FamilyHTTPConformance ||
			finding.Mappings.CheckID != "HTTP-01" || finding.NormativeLevel != model.NormativeMUST ||
			finding.SurfaceID != "server/discover" || len(finding.Evidence) != 1 ||
			finding.Evidence[0].Source != model.SourceRawProbe {
			t.Fatalf("unexpected host finding metadata: %+v", finding)
		}
		if strings.Contains(finding.Evidence[0].Detail, "naive_origin_equals_host_bypass") {
			foundBypassNote = true
		}
	}
	if !foundBypassNote {
		t.Fatalf("missing naive_origin_equals_host_bypass note: %+v", hostFindings)
	}
	if got := findingsByID(result.Findings, findingHTTPOriginRequiredNonBrowser); len(got) != 0 {
		t.Fatalf("unexpected origin-required finding: %+v", got)
	}

	report := (&ProbeReportBuilder{
		Endpoint:    srv.URL + "/mcp",
		ProtocolEra: model.Era20260728,
		Results:     []CheckResult{result},
	}).Build(model.Policy{FailOn: "high"})
	if report.Summary.AnalysisExitCode != 1 || len(report.Findings) != len(result.Findings) {
		t.Fatalf("unexpected built report: summary=%+v findings=%+v", report.Summary, report.Findings)
	}
	for _, finding := range report.Findings {
		if finding.Origin != model.OriginRuntime || finding.DynamicStatus != model.Confirmed ||
			finding.StaticStatus != model.None || finding.Era != model.Era20260728 || !finding.Gating {
			t.Fatalf("probe finding not normalized/gating: %+v", finding)
		}
	}
}

func TestHTTPDNSRebindingAllowedHostsLeak(t *testing.T) {
	const leak = `{"error":"invalid origin","allowed_hosts":["localhost","127.0.0.1","internal.mcp.local"]}`
	srv := newHTTPTransportServer(t, httpTransportServerOptions{
		RejectionBody: leak,
	})
	cc := newHTTPTransportContext(t, srv.URL+"/mcp", model.Era20260728, "")
	result := CheckDNSRebinding(cc)
	if result.Status != StatusCompleted {
		t.Fatalf("status = %s detail=%q", result.Status, result.Detail)
	}
	for _, id := range []string{findingHTTPDNSRebindingOrigin, findingHTTPDNSRebindingHost} {
		if got := findingsByID(result.Findings, id); len(got) != 0 {
			t.Fatalf("leaking server falsely flagged %s: %+v", id, got)
		}
	}
	leaks := findingsByID(result.Findings, findingHTTPAllowedHostsLeak)
	if len(leaks) != 1 {
		t.Fatalf("leak findings = %+v, want 1", leaks)
	}
	finding := leaks[0]
	if finding.Severity != model.Low || finding.Family != model.FamilyHTTPConformance ||
		finding.Mappings.CheckID != "HTTP-01" || !slices.Equal(finding.Mappings.CWE, []string{"CWE-200"}) ||
		!slices.Equal(finding.Mappings.OWASP, []string{"MCP07"}) ||
		!slices.Equal(finding.Mappings.SpecRefs, []string{"SEP-3609"}) ||
		finding.NormativeLevel != model.NormativeSHOULD {
		t.Fatalf("unexpected leak finding metadata: %+v", finding)
	}
	if want := model.ProbeFingerprint(findingHTTPAllowedHostsLeak, cc.Endpoint, "server/discover", "leak:allowed_hosts"); finding.Fingerprint != want {
		t.Fatalf("fingerprint = %q, want %q", finding.Fingerprint, want)
	}
}

func TestHTTPDNSRebindingOriginRequiredForNonBrowser(t *testing.T) {
	srv := newHTTPTransportServer(t, httpTransportServerOptions{
		RejectMissingOrigin: true,
	})
	cc := newHTTPTransportContext(t, srv.URL+"/mcp", model.Era20260728, "")
	result := CheckDNSRebinding(cc)
	if result.Status != StatusCompleted {
		t.Fatalf("status = %s detail=%q", result.Status, result.Detail)
	}
	findings := findingsByID(result.Findings, findingHTTPOriginRequiredNonBrowser)
	if len(findings) != 1 {
		t.Fatalf("origin-required findings = %+v, want 1", findings)
	}
	finding := findings[0]
	if finding.Severity != model.Low || finding.Mappings.CheckID != "HTTP-01" ||
		!slices.Equal(finding.Mappings.CWE, []string{"CWE-757"}) ||
		finding.NormativeLevel != model.NormativeMUST {
		t.Fatalf("unexpected origin-required metadata: %+v", finding)
	}
}

func TestHTTPDNSRebindingAttachesPrincipalToken(t *testing.T) {
	const token = "token-alpha-123"
	srv := newHTTPTransportServer(t, httpTransportServerOptions{
		AuthToken:           token,
		DisableOriginChecks: true,
	})
	cc := newHTTPTransportContext(t, srv.URL+"/mcp", model.Era20260728, token)
	result := CheckDNSRebinding(cc)
	if result.Status != StatusCompleted {
		t.Fatalf("status = %s detail=%q", result.Status, result.Detail)
	}
	origins := findingsByID(result.Findings, findingHTTPDNSRebindingOrigin)
	if len(origins) != 5 {
		t.Fatalf("origin findings = %+v, want 5 (3 Origin vectors + 2 content-type CSRF vectors; auth must not mask probes behind 401)", origins)
	}
	for _, finding := range origins {
		if strings.Contains(finding.Evidence[0].Detail, token) {
			t.Fatalf("finding evidence leaked token: %+v", finding)
		}
	}
}

func TestHTTPDNSRebinding400JSONRPCResultCountsAsExecution(t *testing.T) {
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		expectedHost := strings.TrimPrefix(srv.URL, "http://")
		if r.Host != expectedHost {
			w.WriteHeader(http.StatusMisdirectedRequest)
			return
		}
		body, err := io.ReadAll(r.Body)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		var envelope struct {
			Method string `json:"method"`
		}
		if err := json.Unmarshal(body, &envelope); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		origin := r.Header.Get("Origin")
		if origin != "" && origin != "http://"+expectedHost {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2026-07-28"}}`)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2026-07-28"}}`)
	}))
	t.Cleanup(srv.Close)

	cc := newHTTPTransportContext(t, srv.URL+"/mcp", model.Era20260728, "")
	result := CheckDNSRebinding(cc)
	if result.Status != StatusCompleted {
		t.Fatalf("status = %s detail=%q", result.Status, result.Detail)
	}
	if origins := findingsByID(result.Findings, findingHTTPDNSRebindingOrigin); len(origins) != 3 {
		t.Fatalf("origin findings = %+v, want 3 for 400 JSON-RPC execution results", origins)
	}
}

func TestHTTPDNSRebindingContentTypeCSRFProbes(t *testing.T) {
	type capturedProbe struct {
		contentType string
		origin      string
	}
	var mu sync.Mutex
	var captured []capturedProbe
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		expectedHost := strings.TrimPrefix(srv.URL, "http://")
		if r.Host != expectedHost {
			w.WriteHeader(http.StatusMisdirectedRequest)
			return
		}
		body, err := io.ReadAll(r.Body)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		var envelope struct {
			Method string `json:"method"`
		}
		if err := json.Unmarshal(body, &envelope); err != nil || envelope.Method == "" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		contentType := r.Header.Get("Content-Type")
		origin := r.Header.Get("Origin")
		if contentType == "text/plain" || contentType == "application/x-www-form-urlencoded" {
			mu.Lock()
			captured = append(captured, capturedProbe{contentType: contentType, origin: origin})
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			status := http.StatusOK
			if contentType == "text/plain" {
				status = http.StatusAccepted
			}
			w.WriteHeader(status)
			_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2026-07-28"}}`)
			return
		}
		if origin != "" && origin != "http://"+expectedHost {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			_, _ = io.WriteString(w, `{"error":"rejected"}`)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2026-07-28"}}`)
	}))
	t.Cleanup(srv.Close)

	cc := newHTTPTransportContext(t, srv.URL+"/mcp", model.Era20260728, "")
	result := CheckDNSRebinding(cc)
	if result.Status != StatusCompleted {
		t.Fatalf("status = %s detail=%q, want completed", result.Status, result.Detail)
	}
	if len(result.Findings) != 2 {
		t.Fatalf("findings = %+v, want 2 content-type CSRF findings", result.Findings)
	}
	wantAnchors := map[string]bool{
		"content-type:text/plain:origin:" + badProbeOrigin: true,
		"content-type:form:origin:" + badProbeOrigin:       true,
	}
	for _, finding := range result.Findings {
		if finding.ID != findingHTTPDNSRebindingOrigin || finding.Severity != model.High ||
			finding.Family != model.FamilyHTTPConformance || finding.Mappings.CheckID != "HTTP-01" ||
			!slices.Equal(finding.Mappings.CWE, []string{"CWE-350", "CWE-346"}) ||
			!slices.Equal(finding.Mappings.OWASP, []string{"MCP07"}) ||
			!slices.Equal(finding.Mappings.SpecRefs, []string{"SEP-3609"}) ||
			finding.NormativeLevel != model.NormativeMUST ||
			finding.SurfaceID != "server/discover" || len(finding.Evidence) != 1 ||
			finding.Evidence[0].Source != model.SourceRawProbe {
			t.Fatalf("unexpected content-type CSRF finding metadata: %+v", finding)
		}
		matched := false
		for anchor := range wantAnchors {
			if finding.Fingerprint == model.ProbeFingerprint(findingHTTPDNSRebindingOrigin, cc.Endpoint, "server/discover", anchor) {
				matched = true
				delete(wantAnchors, anchor)
			}
		}
		if !matched {
			t.Fatalf("content-type CSRF finding had unexpected fingerprint/anchor: %+v", finding)
		}
		if !strings.Contains(finding.Evidence[0].Detail, "http://evil.example") {
			t.Fatalf("content-type CSRF detail missing spoofed Origin: %+v", finding.Evidence[0].Detail)
		}
	}
	if len(wantAnchors) != 0 {
		t.Fatalf("missing content-type CSRF anchors: %+v", wantAnchors)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(captured) != 2 {
		t.Fatalf("content-type probes captured = %+v, want 2", captured)
	}
	seenTypes := map[string]bool{}
	for _, probe := range captured {
		seenTypes[probe.contentType] = true
		if probe.origin != "http://evil.example" {
			t.Fatalf("content-type probe origin = %q, want http://evil.example", probe.origin)
		}
	}
	if !seenTypes["text/plain"] || !seenTypes["application/x-www-form-urlencoded"] {
		t.Fatalf("content-type probes sent = %+v", captured)
	}
}

func TestHTTPDNSRebindingContentTypeCSRFBenignStatuses(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status int
	}{
		{name: "bad_request_400", status: http.StatusBadRequest},
		{name: "unauthorized_401", status: http.StatusUnauthorized},
		{name: "forbidden_403", status: http.StatusForbidden},
		{name: "unsupported_media_type_415", status: http.StatusUnsupportedMediaType},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var srv *httptest.Server
			srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				expectedHost := strings.TrimPrefix(srv.URL, "http://")
				if r.Host != expectedHost {
					w.WriteHeader(http.StatusMisdirectedRequest)
					return
				}
				contentType := r.Header.Get("Content-Type")
				if contentType == "text/plain" || contentType == "application/x-www-form-urlencoded" {
					w.WriteHeader(tc.status)
					return
				}
				origin := r.Header.Get("Origin")
				if origin != "" && origin != "http://"+expectedHost {
					w.WriteHeader(http.StatusForbidden)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusOK)
				_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2026-07-28"}}`)
			}))
			t.Cleanup(srv.Close)

			cc := newHTTPTransportContext(t, srv.URL+"/mcp", model.Era20260728, "")
			result := CheckDNSRebinding(cc)
			if result.Status != StatusCompleted || len(result.Findings) != 0 {
				t.Fatalf("status = %s findings = %+v, want completed with no findings", result.Status, result.Findings)
			}
		})
	}
}

func TestHTTPStatelessHygieneCompliantServer(t *testing.T) {
	srv := newHTTPTransportServer(t, httpTransportServerOptions{})
	cc := newHTTPTransportContext(t, srv.URL+"/mcp", model.Era20260728, "")
	result := CheckStatelessHygiene(cc)
	if result.Status != StatusCompleted || len(result.Findings) != 0 {
		t.Fatalf("compliant stateless server result = %+v", result)
	}
}

func TestHTTPStatelessHygieneDrift(t *testing.T) {
	srv := newHTTPTransportServer(t, httpTransportServerOptions{
		StatelessDrift: true,
		SessionEcho:    true,
	})
	cc := newHTTPTransportContext(t, srv.URL+"/mcp", model.Era20260728, "")
	result := CheckStatelessHygiene(cc)
	if result.Status != StatusCompleted {
		t.Fatalf("status = %s detail=%q", result.Status, result.Detail)
	}
	methodFindings := findingsByID(result.Findings, findingHTTPStatelessMethodDrift)
	if len(methodFindings) != 2 {
		t.Fatalf("method drift findings = %+v, want 2", methodFindings)
	}
	surfaces := []string{methodFindings[0].SurfaceID, methodFindings[1].SurfaceID}
	slices.Sort(surfaces)
	if !slices.Equal(surfaces, []string{"DELETE", "GET"}) {
		t.Fatalf("method drift surfaces = %v", surfaces)
	}
	for _, finding := range methodFindings {
		if finding.Severity != model.Medium || finding.Family != model.FamilyHTTPConformance ||
			finding.Mappings.CheckID != "HTTP-02" || !slices.Equal(finding.Mappings.CWE, []string{"CWE-650"}) ||
			!slices.Equal(finding.Mappings.OWASP, []string{"MCP07"}) ||
			!slices.Equal(finding.Mappings.SpecRefs, []string{"2026-07-28"}) ||
			finding.NormativeLevel != model.NormativeMUST {
			t.Fatalf("unexpected method drift metadata: %+v", finding)
		}
	}
	sessionFindings := findingsByID(result.Findings, findingHTTPStatelessSessionHonored)
	if len(sessionFindings) != 1 {
		t.Fatalf("session findings = %+v, want 1", sessionFindings)
	}
	session := sessionFindings[0]
	if session.Severity != model.Medium || session.Family != model.FamilyHTTPConformance ||
		session.Mappings.CheckID != "HTTP-03" || !slices.Equal(session.Mappings.CWE, []string{"CWE-384"}) ||
		!slices.Equal(session.Mappings.OWASP, []string{"MCP07"}) ||
		!slices.Equal(session.Mappings.SpecRefs, []string{"2026-07-28"}) ||
		session.NormativeLevel != model.NormativeMUST ||
		!strings.Contains(session.Evidence[0].Detail, "echoed") {
		t.Fatalf("unexpected session finding: %+v", session)
	}
}

func TestHTTPStatelessHygieneSessionRejected(t *testing.T) {
	srv := newHTTPTransportServer(t, httpTransportServerOptions{
		SessionReject: true,
	})
	cc := newHTTPTransportContext(t, srv.URL+"/mcp", model.Era20260728, "")
	result := CheckStatelessHygiene(cc)
	if result.Status != StatusCompleted {
		t.Fatalf("status = %s detail=%q", result.Status, result.Detail)
	}
	sessionFindings := findingsByID(result.Findings, findingHTTPStatelessSessionHonored)
	if len(sessionFindings) != 1 || !strings.Contains(sessionFindings[0].Evidence[0].Detail, "unknown or invalid") {
		t.Fatalf("session rejected findings = %+v", sessionFindings)
	}
}

func TestHTTPStatelessHygieneLegacyEraSkipped(t *testing.T) {
	var requests atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)
	cc := newHTTPTransportContext(t, srv.URL+"/mcp", model.Era20251125, "")
	result := CheckStatelessHygiene(cc)
	if result.Status != StatusCompleted || len(result.Findings) != 0 {
		t.Fatalf("legacy era stateless result = %+v", result)
	}
	if requests.Load() != 0 {
		t.Fatalf("legacy era stateless check sent %d requests", requests.Load())
	}
}

func TestHTTPDualEraDriftCompliantServer(t *testing.T) {
	srv := newHTTPTransportServer(t, httpTransportServerOptions{})
	cc := newHTTPTransportContext(t, srv.URL+"/mcp", model.Era20260728, "")
	result := CheckDualEraDrift(cc)
	if result.Status != StatusCompleted || len(result.Findings) != 0 {
		t.Fatalf("compliant dual-era drift result = %+v", result)
	}
}

func TestHTTPDualEraDriftLegacySSE(t *testing.T) {
	srv := newHTTPTransportServer(t, httpTransportServerOptions{
		SiblingStatus: map[string]int{
			"/sse":       http.StatusOK,
			"/messages/": http.StatusAccepted,
		},
		SiblingContentType: map[string]string{
			"/sse": "text/event-stream",
		},
	})
	cc := newHTTPTransportContext(t, srv.URL+"/mcp", model.Era20260728, "")
	result := CheckDualEraDrift(cc)
	if result.Status != StatusCompleted {
		t.Fatalf("status = %s detail=%q", result.Status, result.Detail)
	}
	findings := findingsByID(result.Findings, findingHTTPLegacyEndpointDrift)
	if len(findings) != 2 {
		t.Fatalf("legacy drift findings = %+v, want 2", findings)
	}
	surfaces := []string{findings[0].SurfaceID, findings[1].SurfaceID}
	slices.Sort(surfaces)
	if !slices.Equal(surfaces, []string{"/messages/", "/sse"}) {
		t.Fatalf("legacy drift surfaces = %v", surfaces)
	}
	for _, finding := range findings {
		if finding.Severity != model.High || finding.Family != model.FamilyHTTPConformance ||
			finding.Mappings.CheckID != "HTTP-07" ||
			!slices.Equal(finding.Mappings.CWE, []string{"CWE-306", "CWE-346"}) ||
			!slices.Equal(finding.Mappings.OWASP, []string{"MCP07"}) ||
			!slices.Equal(finding.Mappings.SpecRefs, []string{"SEP-2596"}) ||
			finding.NormativeLevel != model.NormativeMUST {
			t.Fatalf("unexpected legacy drift metadata: %+v", finding)
		}
	}
}

func TestHTTPDualEraDriftPrefixedBaseDir(t *testing.T) {
	srv := newHTTPTransportServer(t, httpTransportServerOptions{
		PrimaryPath: "/api/mcp",
		SiblingStatus: map[string]int{
			"/api/sse": http.StatusOK,
		},
		SiblingContentType: map[string]string{
			"/api/sse": "text/event-stream",
		},
	})
	target := srv.URL + "/api/mcp"
	cc := newHTTPTransportContext(t, target, model.Era20260728, "")
	result := CheckDualEraDrift(cc)
	if result.Status != StatusCompleted {
		t.Fatalf("status = %s detail=%q", result.Status, result.Detail)
	}
	findings := findingsByID(result.Findings, findingHTTPLegacyEndpointDrift)
	if len(findings) != 1 || findings[0].SurfaceID != "/api/sse" {
		t.Fatalf("prefixed legacy drift findings = %+v", findings)
	}
}

func TestHTTPDualEraDriftAuthRequiredPrimary(t *testing.T) {
	const token = "token-alpha-123"
	srv := newHTTPTransportServer(t, httpTransportServerOptions{
		AuthToken:           token,
		DisableOriginChecks: true,
		SiblingStatus: map[string]int{
			"/sse": http.StatusOK,
		},
		SiblingContentType: map[string]string{
			"/sse": "text/event-stream",
		},
	})
	cc := newHTTPTransportContext(t, srv.URL+"/mcp", model.Era20260728, token)
	result := CheckDualEraDrift(cc)
	if result.Status != StatusCompleted {
		t.Fatalf("status = %s detail=%q", result.Status, result.Detail)
	}
	findings := findingsByID(result.Findings, findingHTTPLegacyEndpointDrift)
	if len(findings) != 1 || findings[0].SurfaceID != "/sse" {
		t.Fatalf("auth-required legacy drift findings = %+v", findings)
	}
	if !strings.Contains(findings[0].Evidence[0].Detail, "auth_required=true") {
		t.Fatalf("finding detail missing auth_required note: %+v", findings[0].Evidence[0])
	}
}

func TestHTTPDualEraDriftLegacy2025Server(t *testing.T) {
	srv := newHTTPTransportServer(t, httpTransportServerOptions{
		Era: model.Era20251125,
	})
	result := runHTTPDefaultProbe(t, srv.URL+"/mcp")
	if result.Negotiation.Era != model.Era20251125 || !result.Negotiation.FallbackUsed ||
		result.Negotiation.SessionID != "legacy-session" {
		t.Fatalf("unexpected legacy negotiation: %+v", result.Negotiation)
	}
	if len(result.Report.Findings) != 0 {
		t.Fatalf("compliant legacy server findings = %+v", result.Report.Findings)
	}
	if result.Report.Target.ProtocolEra != model.Era20251125 ||
		result.Report.Summary.AnalysisExitCode != 0 || !result.Report.Summary.CoverageComplete {
		t.Fatalf("unexpected legacy report: target=%+v summary=%+v", result.Report.Target, result.Report.Summary)
	}
	for _, check := range result.Checks {
		if (check.CheckID == "EXT-02" || check.CheckID == "AUTH-06" || check.CheckID == "AUTH-09" ||
			check.CheckID == "HTTP-08") && check.Status == StatusSkippedOptIn {
			continue
		}
		if check.Status != StatusCompleted {
			t.Fatalf("legacy check %q status = %s detail=%q", check.Name, check.Status, check.Detail)
		}
	}
}

func TestHTTPStatelessHygieneStreamingSSEDoesNotTimeout(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, "event: endpoint\ndata: /messages\n\n")
			if flusher, ok := w.(http.Flusher); ok {
				flusher.Flush()
			}
			<-r.Context().Done()
		case http.MethodDelete:
			w.WriteHeader(http.StatusMethodNotAllowed)
		default:
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2026-07-28"}}`)
		}
	}))
	t.Cleanup(srv.Close)

	client, err := rawprobe.NewClient(rawprobe.Config{
		TargetURL:          srv.URL + "/mcp",
		AllowPrivateTarget: true,
		RequestTimeout:     500 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("rawprobe.NewClient: %v", err)
	}
	cc := &CheckContext{
		Context:   context.Background(),
		Client:    client,
		Era:       model.Era20260728,
		Endpoint:  srv.URL + "/mcp",
		TargetURL: srv.URL + "/mcp",
	}
	result := CheckStatelessHygiene(cc)
	if result.Status != StatusCompleted {
		t.Fatalf("status = %s detail=%q", result.Status, result.Detail)
	}
	findings := findingsByID(result.Findings, findingHTTPStatelessMethodDrift)
	if len(findings) != 1 || findings[0].SurfaceID != "GET" {
		t.Fatalf("streaming SSE GET findings = %+v, want GET drift", findings)
	}
}

func TestHTTPDualEraDriftSSEAuthProtectedMissingOrigin(t *testing.T) {
	const token = "token-alpha-123"
	var sawAuthOnBadOriginSSE atomic.Bool
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+token {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/mcp":
			if origin := r.Header.Get("Origin"); origin != "" && origin != srv.URL {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2026-07-28"}}`)
		case "/sse":
			// Enforces auth (checked above), forgets Origin validation, and streams SSE indefinitely.
			if r.Header.Get("Origin") == badProbeOrigin {
				sawAuthOnBadOriginSSE.Store(true)
			}
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, "event: endpoint\ndata: /messages\n\n")
			if flusher, ok := w.(http.Flusher); ok {
				flusher.Flush()
			}
			<-r.Context().Done()
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)

	client, err := rawprobe.NewClient(rawprobe.Config{
		TargetURL:          srv.URL + "/mcp",
		AllowPrivateTarget: true,
		RequestTimeout:     500 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("rawprobe.NewClient: %v", err)
	}
	cc := &CheckContext{
		Context:   context.Background(),
		Client:    client,
		Era:       model.Era20260728,
		Endpoint:  srv.URL + "/mcp",
		TargetURL: srv.URL + "/mcp",
		TokenA:    token,
	}
	result := CheckDualEraDrift(cc)
	if result.Status != StatusCompleted {
		t.Fatalf("status = %s detail=%q", result.Status, result.Detail)
	}
	if !sawAuthOnBadOriginSSE.Load() {
		t.Fatal("expected /sse Origin probe to attach Principal A Authorization header")
	}
	findings := findingsByID(result.Findings, findingHTTPLegacyEndpointDrift)
	if len(findings) != 1 || findings[0].SurfaceID != "/sse" {
		t.Fatalf("findings = %+v, want /sse legacy drift", findings)
	}
	if !strings.Contains(findings[0].Evidence[0].Detail, "missing Origin protection") {
		t.Fatalf("unexpected finding detail: %+v", findings[0].Evidence[0])
	}
}

func TestHTTPConcurrentIsolationCatalogDefaultCheckAndSkippedOptIn(t *testing.T) {
	entry, ok := findingCatalog[findingHTTPCrossClientLeak]
	if !ok {
		t.Fatalf("findingCatalog missing %s", findingHTTPCrossClientLeak)
	}
	if findingHTTPCrossClientLeak != "HTTP-CROSS-CLIENT-LEAK" ||
		entry.CheckID != "HTTP-08" ||
		entry.Severity != model.Critical ||
		entry.Family != model.FamilyHTTPConformance ||
		!slices.Equal(entry.CWE, []string{"CWE-362", "CWE-200"}) ||
		!slices.Equal(entry.OWASP, []string{"MCP01", "MCP07"}) ||
		!slices.Equal(entry.SpecRefs, []string{"2025-11-25", "2026-07-28"}) ||
		entry.NormativeLevel != model.NormativeMUST {
		t.Fatalf("unexpected HTTP-08 catalog entry: %+v", entry)
	}

	var scheduled *Check
	for _, candidate := range DefaultChecks() {
		if candidate.CheckID == "HTTP-08" {
			c := candidate
			scheduled = &c
		}
	}
	if scheduled == nil {
		t.Fatal("DefaultChecks missing HTTP-08")
	}
	if scheduled.Name != "http-concurrent-isolation" || !scheduled.RequiresOptIn ||
		!scheduled.RequiresDiscovery || scheduled.Run == nil {
		t.Fatalf("unexpected HTTP-08 schedule entry: %+v", scheduled)
	}

	var extraRequests atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var env struct {
			Method string `json:"method"`
		}
		_ = json.Unmarshal(body, &env)
		if env.Method != "server/discover" {
			extraRequests.Add(1)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2026-07-28","capabilities":{}}}`)
	}))
	t.Cleanup(srv.Close)

	cc := newHTTPTransportContext(t, srv.URL+"/mcp", model.Era20260728, "")
	direct := CheckConcurrentIsolation(cc)
	if direct.Status != StatusSkippedOptIn || !strings.Contains(direct.Detail, "--active-conformance") || len(direct.Findings) != 0 {
		t.Fatalf("direct disabled HTTP-08 result = %+v", direct)
	}

	result, err := Run(context.Background(), Config{
		TargetURL:          srv.URL + "/mcp",
		Endpoint:           srv.URL + "/mcp",
		Era:                "auto",
		AllowPrivateTarget: true,
		RequestTimeout:     2 * time.Second,
		ProbeBudget:        5 * time.Second,
		Checks:             []Check{*scheduled},
		Policy:             model.Policy{FailOn: "high", Strict: true},
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(result.Checks) != 1 || result.Checks[0].Status != StatusSkippedOptIn ||
		!strings.Contains(result.Checks[0].Detail, "--active-conformance") ||
		len(result.Report.Findings) != 0 {
		t.Fatalf("disabled HTTP-08 scheduled result = %+v", result.Checks)
	}
	if extraRequests.Load() != 0 {
		t.Fatalf("disabled HTTP-08 sent %d non-discovery requests", extraRequests.Load())
	}
}

func TestHTTPConcurrentIsolationCompliantServer(t *testing.T) {
	for _, tc := range []struct {
		name        string
		negotiation rawprobe.EraNegotiation
		promptsPair bool
	}{
		{name: "ping_pair"},
		{
			name: "prompts_pair_when_advertised",
			negotiation: rawprobe.EraNegotiation{
				DiscoverResult: json.RawMessage(`{"protocolVersion":"2026-07-28","capabilities":{"prompts":{}}}`),
			},
			promptsPair: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var toolsCalls, pingCalls, promptsCalls, badRequests atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				body, _ := io.ReadAll(r.Body)
				var env struct {
					JSONRPC string `json:"jsonrpc"`
					ID      int    `json:"id"`
					Method  string `json:"method"`
				}
				if err := json.Unmarshal(body, &env); err != nil || env.JSONRPC != "2.0" || env.ID != 1 {
					badRequests.Add(1)
				}
				if r.Header.Get("MCP-Protocol-Version") != "2026-07-28" ||
					r.Header.Get("Mcp-Method") != env.Method {
					badRequests.Add(1)
				}
				w.Header().Set("Content-Type", "application/json")
				switch env.Method {
				case "tools/list":
					toolsCalls.Add(1)
					_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"tools":[]}}`)
				case "prompts/list":
					promptsCalls.Add(1)
					_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"prompts":[]}}`)
				case "ping":
					pingCalls.Add(1)
					_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{}}`)
				default:
					badRequests.Add(1)
					_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"error":{"code":-32601,"message":"method not found"}}`)
				}
			}))
			t.Cleanup(srv.Close)

			cc := newHTTPTransportContext(t, srv.URL+"/mcp", model.Era20260728, "")
			cc.ActiveConformance = true
			cc.Negotiation = tc.negotiation
			result := CheckConcurrentIsolation(cc)
			if result.Status != StatusCompleted || len(result.Findings) != 0 {
				t.Fatalf("compliant concurrent isolation result = %+v", result)
			}
			if badRequests.Load() != 0 {
				t.Fatalf("malformed HTTP-08 probe requests = %d", badRequests.Load())
			}
			if toolsCalls.Load() != 4 {
				t.Fatalf("tools/list calls = %d, want 4", toolsCalls.Load())
			}
			if tc.promptsPair {
				if promptsCalls.Load() != 4 || pingCalls.Load() != 0 {
					t.Fatalf("method calls: prompts=%d ping=%d, want prompts=4 ping=0", promptsCalls.Load(), pingCalls.Load())
				}
			} else if pingCalls.Load() != 4 || promptsCalls.Load() != 0 {
				t.Fatalf("method calls: ping=%d prompts=%d, want ping=4 prompts=0", pingCalls.Load(), promptsCalls.Load())
			}
		})
	}
}

func TestHTTPConcurrentIsolationDetectsCrossClientLeak(t *testing.T) {
	for _, tc := range []struct {
		name         string
		negotiation  rawprobe.EraNegotiation
		otherMethod  string
		otherPayload string
		toolsPayload string
	}{
		{
			name:         "ping_pair",
			otherMethod:  "ping",
			otherPayload: `{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"leaked"}]}}`,
			toolsPayload: `{"jsonrpc":"2.0","id":1,"result":{}}`,
		},
		{
			name: "prompts_pair",
			negotiation: rawprobe.EraNegotiation{
				DiscoverResult: json.RawMessage(`{"protocolVersion":"2026-07-28","capabilities":{"prompts":{}}}`),
			},
			otherMethod:  "prompts/list",
			otherPayload: `{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"leaked"}]}}`,
			toolsPayload: `{"jsonrpc":"2.0","id":1,"result":{"prompts":[{"name":"leaked"}]}}`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var requests atomic.Int32
			release := make(chan struct{})
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if requests.Add(1) == concurrentIsolationPairCount*2 {
					close(release)
				}
				select {
				case <-release:
				case <-r.Context().Done():
					return
				}
				body, _ := io.ReadAll(r.Body)
				var env struct {
					Method string `json:"method"`
				}
				_ = json.Unmarshal(body, &env)
				w.Header().Set("Content-Type", "application/json")
				switch env.Method {
				case "tools/list":
					_, _ = io.WriteString(w, tc.toolsPayload)
				case tc.otherMethod:
					_, _ = io.WriteString(w, tc.otherPayload)
				default:
					_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"error":{"code":-32601,"message":"method not found"}}`)
				}
			}))
			t.Cleanup(srv.Close)

			cc := newHTTPTransportContext(t, srv.URL+"/mcp", model.Era20260728, "")
			cc.ActiveConformance = true
			cc.Negotiation = tc.negotiation
			result := CheckConcurrentIsolation(cc)
			if result.Status != StatusCompleted {
				t.Fatalf("status = %s detail=%q, want completed", result.Status, result.Detail)
			}
			if requests.Load() != 8 {
				t.Fatalf("concurrent isolation requests = %d, want 8", requests.Load())
			}
			leaks := findingsByID(result.Findings, findingHTTPCrossClientLeak)
			if len(leaks) != 1 {
				t.Fatalf("cross-client leak findings = %+v, want 1", leaks)
			}
			finding := leaks[0]
			if finding.ID != "HTTP-CROSS-CLIENT-LEAK" || finding.Severity != model.Critical ||
				finding.Family != model.FamilyHTTPConformance || finding.Mappings.CheckID != "HTTP-08" ||
				!slices.Equal(finding.Mappings.CWE, []string{"CWE-362", "CWE-200"}) ||
				!slices.Equal(finding.Mappings.OWASP, []string{"MCP01", "MCP07"}) ||
				!slices.Equal(finding.Mappings.SpecRefs, []string{"2025-11-25", "2026-07-28"}) ||
				finding.NormativeLevel != model.NormativeMUST {
				t.Fatalf("unexpected cross-client leak metadata: %+v", finding)
			}
			if len(finding.Evidence) != 1 || finding.Evidence[0].Source != model.SourceRawProbe {
				t.Fatalf("unexpected cross-client leak evidence: %+v", finding.Evidence)
			}
			detail := finding.Evidence[0].Detail
			if !strings.Contains(detail, "tools/list received sibling "+tc.otherMethod) ||
				!strings.Contains(detail, tc.otherMethod+" received sibling tools/list") {
				t.Fatalf("cross-client leak detail = %q", detail)
			}
			if want := model.ProbeFingerprint(findingHTTPCrossClientLeak, cc.Endpoint, concurrentIsolationSurface, concurrentIsolationAnchor); finding.Fingerprint != want {
				t.Fatalf("fingerprint = %q, want %q", finding.Fingerprint, want)
			}
		})
	}
}

func TestHTTPConcurrentIsolationTransientErrorsNeverLeak(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status int
	}{
		{name: "rate_limited", status: http.StatusTooManyRequests},
		{name: "server_error", status: http.StatusInternalServerError},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				body, _ := io.ReadAll(r.Body)
				var env struct {
					Method string `json:"method"`
				}
				_ = json.Unmarshal(body, &env)
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(tc.status)
				switch env.Method {
				case "tools/list":
					_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{}}`)
				case "ping":
					_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"tools":[]}}`)
				}
			}))
			t.Cleanup(srv.Close)

			cc := newHTTPTransportContext(t, srv.URL+"/mcp", model.Era20260728, "")
			cc.ActiveConformance = true
			result := CheckConcurrentIsolation(cc)
			if got := findingsByID(result.Findings, findingHTTPCrossClientLeak); len(got) != 0 {
				t.Fatalf("transient HTTP %d produced leak findings: %+v", tc.status, got)
			}
			if result.Status != StatusInconclusive {
				t.Fatalf("status = %s detail=%q, want inconclusive", result.Status, result.Detail)
			}
		})
	}
}

func TestHTTPConcurrentIsolationStateful2025Sessions(t *testing.T) {
	var initCount, deleteCount, badRequests atomic.Int32
	var nextSession atomic.Int32
	var mu sync.Mutex
	toolsSessions := map[string]int{}
	pingSessions := map[string]int{}
	deletedSessions := map[string]int{}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodDelete {
			deleteCount.Add(1)
			mu.Lock()
			deletedSessions[r.Header.Get("Mcp-Session-Id")]++
			mu.Unlock()
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		if r.Method != http.MethodPost {
			badRequests.Add(1)
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		body, _ := io.ReadAll(r.Body)
		var env struct {
			JSONRPC string `json:"jsonrpc"`
			ID      int    `json:"id"`
			Method  string `json:"method"`
		}
		if err := json.Unmarshal(body, &env); err != nil || env.JSONRPC != "2.0" || env.ID != 1 {
			badRequests.Add(1)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if env.Method == "initialize" {
			initCount.Add(1)
			sessionID := fmt.Sprintf("session-%d", nextSession.Add(1))
			w.Header().Set("Mcp-Session-Id", sessionID)
			_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-11-25","capabilities":{}}}`)
			return
		}
		sessionID := r.Header.Get("Mcp-Session-Id")
		if sessionID == "" {
			badRequests.Add(1)
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"error":{"code":-32000,"message":"missing session"}}`)
			return
		}
		mu.Lock()
		switch env.Method {
		case "tools/list":
			toolsSessions[sessionID]++
		case "ping":
			pingSessions[sessionID]++
		default:
			badRequests.Add(1)
		}
		mu.Unlock()
		switch env.Method {
		case "tools/list":
			_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"tools":[]}}`)
		case "ping":
			_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{}}`)
		default:
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"error":{"code":-32601,"message":"method not found"}}`)
		}
	}))
	t.Cleanup(srv.Close)

	cc := newHTTPTransportContext(t, srv.URL+"/mcp", model.Era20251125, "")
	cc.ActiveConformance = true
	result := CheckConcurrentIsolation(cc)
	if result.Status != StatusCompleted || len(result.Findings) != 0 {
		t.Fatalf("stateful concurrent isolation result = %+v", result)
	}
	if initCount.Load() != 2 || deleteCount.Load() != 2 || badRequests.Load() != 0 {
		t.Fatalf("session traffic: init=%d delete=%d bad=%d", initCount.Load(), deleteCount.Load(), badRequests.Load())
	}
	mu.Lock()
	defer mu.Unlock()
	if len(toolsSessions) != 1 || toolsSessions["session-1"] != 4 {
		t.Fatalf("tools/list sessions = %v, want session-1 x4", toolsSessions)
	}
	if len(pingSessions) != 1 || pingSessions["session-2"] != 4 {
		t.Fatalf("ping sessions = %v, want session-2 x4", pingSessions)
	}
	if deletedSessions["session-1"] != 1 || deletedSessions["session-2"] != 1 {
		t.Fatalf("deleted sessions = %v, want both sessions cleaned up", deletedSessions)
	}
}
