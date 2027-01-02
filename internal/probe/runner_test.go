package probe

import (
	"bytes"
	"context"
	"encoding/json"
	"go/parser"
	"go/token"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Timatoot/telltale/internal/config"
	"github.com/Timatoot/telltale/internal/model"
	"github.com/Timatoot/telltale/internal/report"
)

type dispatchServer struct {
	server     *httptest.Server
	discover   int32
	initialize int32
	lastAuth   atomic.Value
}

func newDispatchServer(t *testing.T, handler func(w http.ResponseWriter, r *http.Request, method string)) *dispatchServer {
	t.Helper()
	d := &dispatchServer{}
	d.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, "read body", http.StatusBadRequest)
			return
		}
		var envelope struct {
			Method string `json:"method"`
		}
		if err := json.Unmarshal(body, &envelope); err != nil {
			http.Error(w, "bad json", http.StatusBadRequest)
			return
		}
		d.lastAuth.Store(r.Header.Get("Authorization"))
		switch envelope.Method {
		case "server/discover":
			atomic.AddInt32(&d.discover, 1)
		case "initialize":
			atomic.AddInt32(&d.initialize, 1)
		}
		handler(w, r, envelope.Method)
	}))
	t.Cleanup(d.server.Close)
	return d
}

func writeRPCJSON(w http.ResponseWriter, body string) {
	w.Header().Set("Content-Type", "application/json")
	_, _ = io.WriteString(w, body)
}

func discoverSuccessServer(t *testing.T) *dispatchServer {
	t.Helper()
	return newDispatchServer(t, func(w http.ResponseWriter, r *http.Request, method string) {
		if method != "server/discover" {
			t.Errorf("unexpected method %q", method)
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if r.Header.Get("MCP-Protocol-Version") != "2026-07-28" || r.Header.Get("Mcp-Method") != "server/discover" {
			t.Errorf("missing discovery headers: %v", r.Header)
		}
		writeRPCJSON(w, `{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2026-07-28","capabilities":{}}}`)
	})
}

func probeRunConfig(serverURL, endpoint string) Config {
	return Config{
		TargetURL:          serverURL,
		Endpoint:           endpoint,
		Era:                "auto",
		AllowPrivateTarget: true,
		RequestTimeout:     2 * time.Second,
		ProbeBudget:        5 * time.Second,
		Checks:             []Check{},
	}
}

func TestRunProbeNegotiatesAndBuildsCanonicalReport(t *testing.T) {
	server := discoverSuccessServer(t)
	var seen CheckContext
	checks := []Check{
		{
			Name:    "alpha",
			CheckID: "HTTP-99",
			Run: func(cc *CheckContext) CheckResult {
				seen = *cc
				return CheckResult{
					Status: StatusCompleted,
					Findings: []model.Finding{
						{ID: "TEST-MEDIUM", Title: "medium", Severity: model.Medium, Summary: "m", Remediation: "r"},
						{
							ID: "TEST-HIGH", Title: "high", Severity: model.High, Summary: "s", Remediation: "rem",
							Mappings: model.Mappings{
								CWE:      []string{"CWE-200", "CWE-100"},
								OWASP:    []string{"MCP07", "MCP01"},
								SpecRefs: []string{"SEP-2243", "RFC-9728"},
								CheckID:  "HTTP-99",
							},
							Evidence: []model.EvidenceItem{{
								Kind: model.EvidenceObserved, Source: model.SourceRawProbe, Detail: "discover response",
							}},
						},
					},
				}
			},
		},
		{
			Name:    "beta",
			CheckID: "HTTP-98",
			Run: func(*CheckContext) CheckResult {
				return CheckResult{Status: StatusCompleted}
			},
		},
	}
	cfg := probeRunConfig(server.server.URL+"/mcp", "https://probe.example.test/mcp")
	cfg.TokenA = "token-alpha-123"
	cfg.ActiveConformance = true
	cfg.Checks = checks
	cfg.Policy = model.Policy{FailOn: "high", Strict: true}

	result, err := Run(context.Background(), cfg)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if result.Negotiation.Era != model.Era20260728 || result.Negotiation.FallbackUsed ||
		!strings.Contains(string(result.Negotiation.DiscoverResult), "protocolVersion") {
		t.Fatalf("unexpected negotiation: %+v", result.Negotiation)
	}
	if seen.Era != model.Era20260728 || seen.Endpoint != "https://probe.example.test/mcp" ||
		seen.TargetURL != server.server.URL+"/mcp" || seen.Client == nil || !seen.HasTokenA() || seen.HasTokenB() ||
		!seen.ActiveConformance {
		t.Fatalf("unexpected CheckContext: %+v", seen)
	}
	auth, _ := server.lastAuth.Load().(string)
	if auth != "Bearer token-alpha-123" {
		t.Fatalf("discovery Authorization = %q", auth)
	}

	r := result.Report
	if r.SchemaVersion != model.SchemaVersion || r.Target.Mode != "probe" ||
		r.Target.Endpoint != "https://probe.example.test/mcp" || r.Target.ProtocolEra != model.Era20260728 ||
		r.Target.RepoName != "" || r.Target.Languages == nil || len(r.Target.Languages) != 0 ||
		r.Tool.Name != "telltale" || r.Tool.Version == "" || r.Tool.RuntimeBackend != "none" {
		t.Fatalf("unexpected report metadata: %+v", r)
	}
	if len(result.Checks) != 2 || result.Checks[0].Name != "alpha" || result.Checks[0].CheckID != "HTTP-99" ||
		result.Checks[1].Name != "beta" || result.Checks[1].Status != StatusCompleted {
		t.Fatalf("unexpected check results: %+v", result.Checks)
	}
	if len(r.Findings) != 2 {
		t.Fatalf("findings = %d, want 2", len(r.Findings))
	}
	if r.Findings[0].ID != "TEST-HIGH" || !r.Findings[0].Gating || r.Findings[1].ID != "TEST-MEDIUM" || r.Findings[1].Gating {
		t.Fatalf("findings not sorted/gated as expected: %+v", r.Findings)
	}
	high := r.Findings[0]
	if high.Origin != model.OriginRuntime || high.StaticStatus != model.None ||
		high.DynamicStatus != model.Confirmed || high.Era != model.Era20260728 ||
		high.Fingerprint != model.ProbeFingerprint("TEST-HIGH", r.Target.Endpoint, "", "") ||
		!slices.Equal(high.Mappings.CWE, []string{"CWE-100", "CWE-200"}) ||
		!slices.Equal(high.Mappings.OWASP, []string{"MCP01", "MCP07"}) ||
		!slices.Equal(high.Mappings.SpecRefs, []string{"RFC-9728", "SEP-2243"}) {
		t.Fatalf("unexpected normalized finding: %+v", high)
	}
	if r.Summary.PolicyPassed || r.Summary.AnalysisExitCode != 1 || r.Summary.GatingCount != 1 ||
		!r.Summary.CoverageComplete || r.Summary.CountsBySeverity[model.High] != 1 {
		t.Fatalf("unexpected summary: %+v", r.Summary)
	}
}

func TestRunProbeLegacyFallbackAndForcedEra(t *testing.T) {
	t.Run("auto falls back to initialize", func(t *testing.T) {
		server := newDispatchServer(t, func(w http.ResponseWriter, r *http.Request, method string) {
			switch method {
			case "server/discover":
				w.WriteHeader(http.StatusNotFound)
			case "initialize":
				w.Header().Set("Mcp-Session-Id", "session-legacy")
				writeRPCJSON(w, `{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-11-25"}}`)
			}
		})
		cfg := probeRunConfig(server.server.URL, "https://probe.example.test/mcp")
		cfg.Policy.Strict = true
		result, err := Run(context.Background(), cfg)
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
		if result.Negotiation.Era != model.Era20251125 || !result.Negotiation.FallbackUsed ||
			result.Negotiation.SessionID != "session-legacy" ||
			result.Report.Target.ProtocolEra != model.Era20251125 || result.Report.Summary.AnalysisExitCode != 0 {
			t.Fatalf("unexpected legacy result: %+v report=%+v", result.Negotiation, result.Report)
		}
		if atomic.LoadInt32(&server.discover) != 1 || atomic.LoadInt32(&server.initialize) != 1 {
			t.Fatalf("request counts discover=%d initialize=%d", server.discover, server.initialize)
		}
	})

	t.Run("forced 2026 does not fall back", func(t *testing.T) {
		server := newDispatchServer(t, func(w http.ResponseWriter, r *http.Request, method string) {
			switch method {
			case "server/discover":
				w.WriteHeader(http.StatusNotFound)
			case "initialize":
				t.Error("forced era fell back to initialize")
				writeRPCJSON(w, `{"jsonrpc":"2.0","id":1,"result":{}}`)
			}
		})
		cfg := probeRunConfig(server.server.URL, "https://probe.example.test/mcp")
		cfg.Era = string(model.Era20260728)
		cfg.Policy.Strict = true
		result, err := Run(context.Background(), cfg)
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
		if result.NegotiationError == nil || result.Report.Summary.AnalysisExitCode != 3 ||
			result.Report.Target.ProtocolEra != model.Era20260728 || result.Report.Summary.CoverageComplete {
			t.Fatalf("unexpected forced-era failure: %+v report=%+v", result, result.Report)
		}
		if atomic.LoadInt32(&server.initialize) != 0 {
			t.Fatal("initialize was called for forced era")
		}
	})
}

func TestRunProbeStrictSemantics(t *testing.T) {
	server := discoverSuccessServer(t)
	for _, tc := range []struct {
		name       string
		strict     bool
		active     bool
		tokenB     bool
		wantCode   int
		wantCalled int32
	}{
		{name: "skipped opt-in does not trigger strict", strict: true, wantCode: 0},
		{name: "active opt-in runs and completes", strict: true, active: true, wantCode: 0, wantCalled: 1},
		{name: "missing token B skips differential check", strict: true, wantCode: 0},
		{name: "token B runs differential check", strict: true, tokenB: true, wantCode: 0, wantCalled: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var called atomic.Int32
			check := Check{
				Name:    "opt-in",
				CheckID: "OPT-01",
				Run: func(*CheckContext) CheckResult {
					called.Add(1)
					return CheckResult{Status: StatusCompleted}
				},
			}
			if strings.Contains(tc.name, "token B") {
				check.RequiresPrincipalB = true
			} else {
				check.RequiresOptIn = true
			}
			cfg := probeRunConfig(server.server.URL, "https://probe.example.test/mcp")
			cfg.ActiveConformance = tc.active
			if tc.tokenB {
				cfg.TokenA = "token-a"
				cfg.TokenB = "token-b"
			}
			cfg.Checks = []Check{check}
			cfg.Policy = model.Policy{FailOn: "high", Strict: tc.strict}
			result, err := Run(context.Background(), cfg)
			if err != nil {
				t.Fatalf("Run: %v", err)
			}
			if result.Report.Summary.AnalysisExitCode != tc.wantCode {
				t.Fatalf("exit = %d, want %d", result.Report.Summary.AnalysisExitCode, tc.wantCode)
			}
			if called.Load() != tc.wantCalled {
				t.Fatalf("check calls = %d, want %d", called.Load(), tc.wantCalled)
			}
			status := result.Checks[0].Status
			if tc.wantCalled == 0 && status != StatusSkippedOptIn {
				t.Fatalf("status = %s, want skipped_opt_in", status)
			}
			if tc.wantCalled == 1 && status != StatusCompleted {
				t.Fatalf("status = %s, want completed", status)
			}
			if !result.Report.Summary.CoverageComplete {
				t.Fatal("skipped opt-in check marked coverage incomplete")
			}
		})
	}

	t.Run("inconclusive preserves earlier findings and strict precedence", func(t *testing.T) {
		check := Check{
			Name:    "inconclusive",
			CheckID: "INC-01",
			Run: func(*CheckContext) CheckResult {
				return CheckResult{
					Status: StatusInconclusive,
					Detail: "malformed response",
					Findings: []model.Finding{{
						ID: "PRESERVED", Severity: model.Critical, Title: "preserve", Summary: "preserve", Remediation: "preserve",
					}},
				}
			},
		}
		for _, strict := range []bool{false, true} {
			cfg := probeRunConfig(server.server.URL, "https://probe.example.test/mcp")
			cfg.Checks = []Check{check}
			cfg.Policy = model.Policy{FailOn: "high", Strict: strict}
			result, err := Run(context.Background(), cfg)
			if err != nil {
				t.Fatalf("Run(strict=%t): %v", strict, err)
			}
			if result.Report.Summary.AnalysisExitCode != 1 || len(result.Report.Findings) != 1 ||
				result.Report.Findings[0].ID != "PRESERVED" || result.Report.Summary.CoverageComplete {
				t.Fatalf("strict=%t: code=%d findings=%+v complete=%t", strict,
					result.Report.Summary.AnalysisExitCode, result.Report.Findings, result.Report.Summary.CoverageComplete)
			}
			if result.Checks[0].Status != StatusInconclusive || len(result.Checks[0].Findings) != 1 ||
				result.Checks[0].Findings[0].ID != "PRESERVED" {
				t.Fatalf("unexpected result: %+v", result.Checks[0])
			}
		}
	})

	t.Run("gating finding precedes strict inconclusive", func(t *testing.T) {
		checks := []Check{
			{
				Name: "gate",
				Run: func(*CheckContext) CheckResult {
					return CheckResult{Findings: []model.Finding{{
						ID: "GATING", Severity: model.High, Title: "t", Summary: "s", Remediation: "r",
					}}}
				},
			},
			{
				Name: "inconclusive",
				Run:  func(*CheckContext) CheckResult { return CheckResult{Status: StatusInconclusive} },
			},
		}
		cfg := probeRunConfig(server.server.URL, "https://probe.example.test/mcp")
		cfg.Checks = checks
		cfg.Policy = model.Policy{FailOn: "high", Strict: true}
		result, err := Run(context.Background(), cfg)
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
		if result.Report.Summary.AnalysisExitCode != 1 || !result.Report.Findings[0].Gating {
			t.Fatalf("exit=%d findings=%+v", result.Report.Summary.AnalysisExitCode, result.Report.Findings)
		}
	})
}

func TestRunProbeNegotiationInconclusiveIsNotFatal(t *testing.T) {
	server := newDispatchServer(t, func(w http.ResponseWriter, r *http.Request, method string) {
		writeRPCJSON(w, `not-json`)
	})
	for _, strict := range []bool{false, true} {
		cfg := probeRunConfig(server.server.URL, "https://probe.example.test/mcp")
		cfg.Policy = model.Policy{FailOn: "high", Strict: strict}
		result, err := Run(context.Background(), cfg)
		if err != nil {
			t.Fatalf("Run returned fatal error for target misbehavior: %v", err)
		}
		want := 0
		if strict {
			want = 3
		}
		if result.NegotiationError == nil || result.Report.Summary.AnalysisExitCode != want ||
			result.Report.Summary.CoverageComplete || len(result.Report.Findings) != 0 ||
			result.Report.Target.ProtocolEra != model.Era20260728 {
			t.Fatalf("strict=%t: result=%+v report=%+v", strict, result, result.Report)
		}
	}
}

func TestRunProbeBudgetEnforcedAndPanicsBecomeInconclusive(t *testing.T) {
	t.Run("budget exhaustion", func(t *testing.T) {
		server := discoverSuccessServer(t)
		var firstStarted atomic.Bool
		checks := []Check{
			{
				Name: "slow",
				Run: func(cc *CheckContext) CheckResult {
					firstStarted.Store(true)
					<-cc.Done()
					return CheckResult{Status: StatusCompleted}
				},
			},
			{
				Name: "after-budget",
				Run: func(*CheckContext) CheckResult {
					t.Error("check ran after budget exhaustion")
					return CheckResult{Status: StatusCompleted}
				},
			},
		}
		cfg := probeRunConfig(server.server.URL, "https://probe.example.test/mcp")
		cfg.ProbeBudget = 80 * time.Millisecond
		cfg.Checks = checks
		cfg.Policy = model.Policy{FailOn: "high", Strict: true}
		start := time.Now()
		result, err := Run(context.Background(), cfg)
		elapsed := time.Since(start)
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
		if elapsed > 2*time.Second {
			t.Fatalf("budget took %v", elapsed)
		}
		if !firstStarted.Load() || len(result.Checks) != 2 {
			t.Fatalf("started=%t checks=%+v", firstStarted.Load(), result.Checks)
		}
		for _, check := range result.Checks {
			if check.Status != StatusInconclusive || check.Detail != "probe budget exhausted" {
				t.Fatalf("check result = %+v", check)
			}
		}
		if result.Report.Summary.AnalysisExitCode != 3 || result.Report.Summary.CoverageComplete {
			t.Fatalf("unexpected report summary: %+v", result.Report.Summary)
		}
	})

	t.Run("panic nil runner and invalid status", func(t *testing.T) {
		server := discoverSuccessServer(t)
		checks := []Check{
			{Name: "panic", Run: func(*CheckContext) CheckResult { panic("boom") }},
			{Name: "nil-runner"},
			{Name: "invalid-status", Run: func(*CheckContext) CheckResult {
				return CheckResult{Status: Status("bogus")}
			}},
		}
		cfg := probeRunConfig(server.server.URL, "https://probe.example.test/mcp")
		cfg.Checks = checks
		cfg.Policy = model.Policy{FailOn: "high", Strict: true}
		result, err := Run(context.Background(), cfg)
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
		for i, check := range result.Checks {
			if check.Status != StatusInconclusive {
				t.Fatalf("check %d status = %s, want inconclusive", i, check.Status)
			}
		}
		if result.Report.Summary.AnalysisExitCode != 3 {
			t.Fatalf("exit = %d, want 3", result.Report.Summary.AnalysisExitCode)
		}
	})
}

func TestProbeReportBuilderDeterministic(t *testing.T) {
	results := []CheckResult{
		{
			Name:   "one",
			Status: StatusCompleted,
			Findings: []model.Finding{
				{ID: "B", Severity: model.Low, Title: "low", Summary: "s", Remediation: "r"},
				{
					ID: "A", Severity: model.Critical, Title: "critical", Summary: "s", Remediation: "r",
					Mappings: model.Mappings{
						CWE: []string{"CWE-2", "CWE-1"}, OWASP: []string{"MCP02", "MCP01"},
						SpecRefs: []string{"SEP-2", "SEP-1"},
					},
				},
			},
		},
		{
			Name:   "skipped",
			Status: StatusSkippedOptIn,
			Findings: []model.Finding{{
				ID: "SKIPPED-FINDING", Severity: model.Critical, Title: "drop", Summary: "drop", Remediation: "drop",
			}},
		},
	}
	policy := model.Policy{FailOn: "critical", Strict: true}
	b1 := &ProbeReportBuilder{Endpoint: "https://example.test/mcp", ProtocolEra: model.Era20260728, Results: results}
	r1 := b1.Build(policy)
	raw1, err := json.Marshal(r1)
	if err != nil {
		t.Fatal(err)
	}
	b2 := &ProbeReportBuilder{Endpoint: "https://example.test/mcp", ProtocolEra: model.Era20260728, Results: results}
	r2 := b2.Build(policy)
	raw2, err := json.Marshal(r2)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(raw1, raw2) {
		t.Fatalf("builder output differs:\n%s\n%s", raw1, raw2)
	}
	if len(r1.Findings) != 2 || r1.Findings[0].ID != "A" || r1.Findings[1].ID != "B" || !r1.Findings[0].Gating ||
		r1.Findings[1].Gating || r1.Summary.AnalysisExitCode != 1 {
		t.Fatalf("unexpected built report: %+v", r1.Findings)
	}
	if !slices.Equal(r1.Findings[0].Mappings.CWE, []string{"CWE-1", "CWE-2"}) ||
		!slices.Equal(r1.Findings[0].Mappings.OWASP, []string{"MCP01", "MCP02"}) ||
		!slices.Equal(r1.Findings[0].Mappings.SpecRefs, []string{"SEP-1", "SEP-2"}) {
		t.Fatalf("mappings not sorted: %+v", r1.Findings[0].Mappings)
	}
	if r1.Findings[0].Fingerprint != model.ProbeFingerprint("A", "https://example.test/mcp", "", "") {
		t.Fatalf("fingerprint = %q", r1.Findings[0].Fingerprint)
	}

	inconclusive := &ProbeReportBuilder{
		Endpoint: "https://example.test/mcp", ProtocolEra: model.Era20260728,
		Results: []CheckResult{{Status: StatusInconclusive}},
	}
	r3 := inconclusive.Build(model.Policy{FailOn: "high", Strict: false})
	if r3.Summary.AnalysisExitCode != 0 || r3.Summary.CoverageComplete {
		t.Fatalf("non-strict inconclusive summary = %+v", r3.Summary)
	}
	r4 := inconclusive.Build(model.Policy{FailOn: "high", Strict: true})
	if r4.Summary.AnalysisExitCode != 3 {
		t.Fatalf("strict inconclusive exit = %d", r4.Summary.AnalysisExitCode)
	}

	verified := &ProbeReportBuilder{
		Endpoint: "https://example.test/mcp", ProtocolEra: model.Era20260728,
		Results: []CheckResult{{Status: StatusCompleted, Findings: []model.Finding{{
			ID: "HIGH", Severity: model.High, Title: "t", Summary: "s", Remediation: "r",
		}}}},
	}
	r5 := verified.Build(model.Policy{FailOn: "high", VerifiedOnly: true})
	if r5.Summary.AnalysisExitCode != 1 || !r5.Findings[0].Gating {
		t.Fatalf("verified-only live finding did not gate: %+v", r5)
	}
}

func TestProbeTokenRedactionFailClosed(t *testing.T) {
	token := "tok-alpha-secret"
	jwtToken := strings.Join([]string{"headerPart", "payloadPart", "signaturePart12345"}, ".")
	cfg, err := config.Parse([]string{
		"probe", "https://example.test/mcp",
		"--token-a", token, "--token-b", jwtToken,
	})
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	secrets := report.RedactionSecrets{Extra: cfg.RedactedProbeSecrets()}
	variants := cfg.RedactedProbeSecrets()
	var excerpt strings.Builder
	for _, variant := range variants {
		excerpt.WriteString(variant)
		excerpt.WriteByte(' ')
	}
	builder := &ProbeReportBuilder{
		Endpoint: "https://example.test/mcp", ProtocolEra: model.Era20260728,
		Results: []CheckResult{{
			Status: StatusCompleted,
			Findings: []model.Finding{{
				ID: "LEAKY", Severity: model.High, Title: "leak " + token,
				Summary: "summary " + jwtToken, Remediation: "remove " + token,
				Evidence: []model.EvidenceItem{{
					Kind: model.EvidenceObserved, Source: model.SourceRawProbe,
					Detail: "observed " + token, RedactedExcerpt: excerpt.String(),
				}},
			}},
		}},
	}
	scan := builder.Build(model.Policy{FailOn: "high"})
	outputs := map[string][]byte{}
	outputs["terminal"], err = report.RenderTerminalWithSecrets(scan, secrets, true)
	if err != nil {
		t.Fatalf("render terminal: %v", err)
	}
	outputs["json"], err = report.RenderJSONWithSecrets(scan, secrets)
	if err != nil {
		t.Fatalf("render json: %v", err)
	}
	outputs["sarif"], err = report.RenderSARIFWithSecrets(scan, secrets, nil)
	if err != nil {
		t.Fatalf("render sarif: %v", err)
	}
	outputs["html"], err = report.RenderHTMLWithSecrets(scan, secrets)
	if err != nil {
		t.Fatalf("render html: %v", err)
	}
	for format, data := range outputs {
		for _, variant := range variants {
			if bytes.Contains(data, []byte(variant)) {
				t.Fatalf("%s leaked token variant %q", format, variant)
			}
		}
		if !bytes.Contains(data, []byte("[REDACTED]")) {
			t.Fatalf("%s did not scrub token content", format)
		}
	}

	// A secret that collides with a generated JSON key must abort fail-closed.
	failClosedCfg, err := config.Parse([]string{"probe", "https://example.test", "--token-a", "schema_version"})
	if err != nil {
		t.Fatalf("Parse colliding token: %v", err)
	}
	failClosedSecrets := report.RedactionSecrets{Extra: failClosedCfg.RedactedProbeSecrets()}
	failReport := (&ProbeReportBuilder{Endpoint: "https://example.test", ProtocolEra: model.Era20260728}).Build(model.Policy{})
	data, err := report.RenderJSONWithSecrets(failReport, failClosedSecrets)
	if err == nil || data != nil || !strings.Contains(err.Error(), "sensitive value present in report") {
		t.Fatalf("RenderJSONWithSecrets did not fail closed: data=%q err=%v", data, err)
	}
}

func TestOfflinePackagesDoNotImportRawProbe(t *testing.T) {
	root := filepath.Join("..", "..")
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		t.Fatalf("locate repository root: %v", err)
	}
	forbidden := map[string]bool{
		"github.com/Timatoot/telltale/internal/rawprobe": true,
		"github.com/Timatoot/telltale/internal/probe":    true,
		"github.com/Timatoot/telltale/internal/eval":     true,
	}
	for _, dir := range []string{"internal/audit", "cmd/telltale-sweep"} {
		scanned := 0
		err := filepath.WalkDir(filepath.Join(root, dir), func(path string, entry os.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if entry.IsDir() || !strings.HasSuffix(path, ".go") {
				return nil
			}
			scanned++
			file, parseErr := parser.ParseFile(token.NewFileSet(), path, nil, parser.ImportsOnly)
			if parseErr != nil {
				return parseErr
			}
			for _, spec := range file.Imports {
				importPath, unquoteErr := strconv.Unquote(spec.Path.Value)
				if unquoteErr != nil {
					return unquoteErr
				}
				if forbidden[importPath] {
					t.Errorf("%s imports forbidden networked package %s", path, importPath)
				}
			}
			return nil
		})
		if err != nil {
			t.Fatalf("scan %s: %v", dir, err)
		}
		if scanned == 0 {
			t.Fatalf("no Go files scanned in %s", dir)
		}
	}
}

func TestRunProbeAuthRequiredExecutesChecks(t *testing.T) {
	const challenge = `Bearer resource_metadata="https://mcp.example.test/.well-known/oauth-protected-resource"`
	server := newDispatchServer(t, func(w http.ResponseWriter, r *http.Request, method string) {
		w.Header().Set("WWW-Authenticate", challenge)
		w.WriteHeader(http.StatusUnauthorized)
	})

	t.Run("unauthenticated 401 runs auth checks and skips discovery checks", func(t *testing.T) {
		var authCheckRan atomic.Bool
		var discCheckRan atomic.Bool
		checks := []Check{
			{
				Name:    "oauth-prm",
				CheckID: "AUTH-01",
				Run: func(cc *CheckContext) CheckResult {
					authCheckRan.Store(true)
					if !cc.Negotiation.AuthRequired || cc.Negotiation.AuthChallengeHeaders.Get("WWW-Authenticate") != challenge ||
						cc.Era != model.Era20260728 {
						t.Errorf("unexpected auth-required context: era=%s neg=%+v", cc.Era, cc.Negotiation)
					}
					return CheckResult{
						Status: StatusCompleted,
						Findings: []model.Finding{{
							ID: "AUTH-PRM-INVALID", Severity: model.High,
							Title: "Invalid PRM", Summary: "s", Remediation: "r",
						}},
					}
				},
			},
			{
				Name:              "schema-lint",
				CheckID:           "SCH-01",
				RequiresDiscovery: true,
				Run: func(*CheckContext) CheckResult {
					discCheckRan.Store(true)
					return CheckResult{Status: StatusCompleted}
				},
			},
		}
		cfg := probeRunConfig(server.server.URL, "https://mcp.example.test/mcp")
		cfg.Checks = checks
		cfg.Policy = model.Policy{FailOn: "high", Strict: true}

		res, err := Run(context.Background(), cfg)
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
		if !authCheckRan.Load() || discCheckRan.Load() {
			t.Fatalf("authCheckRan=%t discCheckRan=%t", authCheckRan.Load(), discCheckRan.Load())
		}
		if res.NegotiationError == nil || !res.Negotiation.AuthRequired || res.Report.Target.ProtocolEra != model.Era20260728 {
			t.Fatalf("unexpected negotiation state: %+v", res)
		}
		if len(res.Checks) != 2 || res.Checks[0].Status != StatusCompleted || res.Checks[1].Status != StatusSkippedOptIn {
			t.Fatalf("checks = %+v", res.Checks)
		}
		if res.Report.Summary.AnalysisExitCode != 1 || len(res.Report.Findings) != 1 || !res.Report.Summary.CoverageComplete {
			t.Fatalf("unexpected summary/findings: summary=%+v findings=%+v", res.Report.Summary, res.Report.Findings)
		}
	})

	t.Run("unauthenticated 401 with clean auth check passes under strict", func(t *testing.T) {
		cfg := probeRunConfig(server.server.URL, "https://mcp.example.test/mcp")
		cfg.Checks = []Check{
			{Name: "oauth-prm", CheckID: "AUTH-01", Run: func(*CheckContext) CheckResult { return CheckResult{Status: StatusCompleted} }},
			{Name: "schema-lint", CheckID: "SCH-01", RequiresDiscovery: true, Run: func(*CheckContext) CheckResult { return CheckResult{Status: StatusCompleted} }},
		}
		cfg.Policy = model.Policy{FailOn: "high", Strict: true}
		res, err := Run(context.Background(), cfg)
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
		if res.Report.Summary.AnalysisExitCode != 0 || !res.Report.Summary.CoverageComplete {
			t.Fatalf("unexpected strict clean summary: %+v", res.Report.Summary)
		}
	})

	t.Run("rejected token A marks discovery check and report inconclusive", func(t *testing.T) {
		var authCheckRan atomic.Bool
		cfg := probeRunConfig(server.server.URL, "https://mcp.example.test/mcp")
		cfg.TokenA = "rejected-token-123"
		cfg.Checks = []Check{
			{Name: "oauth-prm", CheckID: "AUTH-01", Run: func(*CheckContext) CheckResult {
				authCheckRan.Store(true)
				return CheckResult{Status: StatusCompleted}
			}},
			{Name: "schema-lint", CheckID: "SCH-01", RequiresDiscovery: true, Run: func(*CheckContext) CheckResult {
				t.Error("discovery check ran after 401")
				return CheckResult{Status: StatusCompleted}
			}},
		}
		cfg.Policy = model.Policy{FailOn: "high", Strict: true}
		res, err := Run(context.Background(), cfg)
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
		if !authCheckRan.Load() || res.Checks[1].Status != StatusInconclusive ||
			res.Report.Summary.AnalysisExitCode != 3 || res.Report.Summary.CoverageComplete {
			t.Fatalf("unexpected rejected-token result: checks=%+v summary=%+v", res.Checks, res.Report.Summary)
		}
	})
}

func TestRunProbeTimeoutPreservesGraceFindings(t *testing.T) {
	server := discoverSuccessServer(t)
	high := model.Finding{ID: "GRACE-HIGH", Severity: model.High, Title: "grace", Summary: "s", Remediation: "r"}
	low := model.Finding{ID: "GRACE-LOW", Severity: model.Low, Title: "low", Summary: "s", Remediation: "r"}
	graceEntered := make(chan struct{})
	releaseGrace := make(chan struct{})
	check := Check{
		Name:    "grace-findings",
		CheckID: "GRC-01",
		Run: func(cc *CheckContext) CheckResult {
			<-cc.Done()
			close(graceEntered)
			<-releaseGrace
			return CheckResult{
				Status:           StatusCompleted,
				Detail:           "partial probe detail",
				Findings:         []model.Finding{low, high, low},
				RedactionSecrets: []string{"grace-secret"},
			}
		},
	}
	cfg := probeRunConfig(server.server.URL, "https://probe.example.test/mcp")
	cfg.ProbeBudget = 80 * time.Millisecond
	cfg.Checks = []Check{check}
	cfg.Policy = model.Policy{FailOn: "high", Strict: true}
	type runOutcome struct {
		result *Result
		err    error
	}
	runDone := make(chan runOutcome, 1)
	go func() {
		result, err := Run(context.Background(), cfg)
		runDone <- runOutcome{result: result, err: err}
	}()
	select {
	case <-graceEntered:
	case outcome := <-runDone:
		t.Fatalf("Run returned before grace check entered: result=%+v err=%v", outcome.result, outcome.err)
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for probe budget timeout")
	}
	select {
	case outcome := <-runDone:
		t.Fatalf("Run returned before grace check completed: result=%+v err=%v", outcome.result, outcome.err)
	default:
	}
	close(releaseGrace)
	outcome := <-runDone
	if outcome.err != nil {
		t.Fatalf("Run: %v", outcome.err)
	}
	result := outcome.result
	if len(result.Checks) != 1 {
		t.Fatalf("checks = %+v", result.Checks)
	}
	got := result.Checks[0]
	if got.Name != "grace-findings" || got.CheckID != "GRC-01" ||
		got.Status != StatusInconclusive ||
		!strings.Contains(got.Detail, "probe budget exhausted") ||
		!strings.Contains(got.Detail, "partial probe detail") {
		t.Fatalf("timed-out check result = %+v", got)
	}
	if len(got.Findings) != 2 || got.Findings[0].ID != "GRACE-HIGH" || got.Findings[1].ID != "GRACE-LOW" {
		t.Fatalf("timed-out findings = %+v, want sorted/deduped preserved findings", got.Findings)
	}
	if !slices.Contains(got.RedactionSecrets, "grace-secret") ||
		!slices.Contains(result.RedactionSecrets, "grace-secret") {
		t.Fatalf("timed-out redaction secrets = %+v / %+v", got.RedactionSecrets, result.RedactionSecrets)
	}
	if result.Report.Summary.AnalysisExitCode != 1 || result.Report.Summary.CoverageComplete ||
		len(result.Report.Findings) != 2 {
		t.Fatalf("report summary=%+v findings=%+v", result.Report.Summary, result.Report.Findings)
	}
}

func TestTimedOutCheckResultClearsSkippedAndInvalidFindings(t *testing.T) {
	finding := model.Finding{ID: "DROPPED", Severity: model.High, Title: "t", Summary: "s", Remediation: "r"}
	for _, tc := range []struct {
		name   string
		status Status
	}{
		{name: "skipped opt-in", status: StatusSkippedOptIn},
		{name: "invalid status", status: Status("bogus")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := timedOutCheckResult(checkOutcome{
				timedOut: true,
				result: CheckResult{
					Status:           tc.status,
					Detail:           "unused detail",
					Findings:         []model.Finding{finding},
					RedactionSecrets: []string{"secret"},
				},
			}, Check{Name: "check", CheckID: "CHK-01"})
			if got.Name != "check" || got.CheckID != "CHK-01" ||
				got.Status != StatusInconclusive || got.Detail != "probe budget exhausted" ||
				len(got.Findings) != 0 {
				t.Fatalf("timed-out result = %+v", got)
			}
			if !slices.Contains(got.RedactionSecrets, "secret") {
				t.Fatalf("redaction secrets = %+v", got.RedactionSecrets)
			}
		})
	}
}

func TestAllOfflinePackagesDoNotImportRawProbe(t *testing.T) {
	root := filepath.Join("..", "..")
	forbidden := map[string]bool{
		"github.com/Timatoot/telltale/internal/rawprobe": true,
		"github.com/Timatoot/telltale/internal/probe":    true,
		"github.com/Timatoot/telltale/internal/eval":     true,
	}
	offlineDirs := []string{
		"internal/ingest",
		"internal/extract",
		"internal/opengrep",
		"internal/rules",
		"internal/model",
		"internal/report",
		"internal/sandbox",
		"internal/verify",
		"pkg",
	}
	for _, dir := range offlineDirs {
		scanned := 0
		err := filepath.WalkDir(filepath.Join(root, dir), func(path string, entry os.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if entry.IsDir() || !strings.HasSuffix(path, ".go") {
				return nil
			}
			scanned++
			file, parseErr := parser.ParseFile(token.NewFileSet(), path, nil, parser.ImportsOnly)
			if parseErr != nil {
				return parseErr
			}
			for _, spec := range file.Imports {
				importPath, unquoteErr := strconv.Unquote(spec.Path.Value)
				if unquoteErr != nil {
					return unquoteErr
				}
				if forbidden[importPath] {
					t.Errorf("%s imports forbidden networked package %s", path, importPath)
				}
			}
			return nil
		})
		if err != nil {
			t.Fatalf("scan %s: %v", dir, err)
		}
		if scanned == 0 {
			t.Fatalf("no Go files scanned in %s", dir)
		}
	}
}
