package probe

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/http2"

	"github.com/Timatoot/telltale/internal/config"
	"github.com/Timatoot/telltale/internal/h2stdio"
	"github.com/Timatoot/telltale/internal/model"
	"github.com/Timatoot/telltale/internal/rawprobe"
)

func TestH2StdioCatalogMetadata(t *testing.T) {
	t.Parallel()
	pollution := findingCatalog[findingH2StdioStdoutPollution]
	if pollution.CheckID != "H2-01" || pollution.Severity != model.High ||
		pollution.Family != model.FamilyHTTPConformance ||
		!slices.Equal(pollution.CWE, []string{"CWE-20", "CWE-444"}) ||
		!slices.Equal(pollution.OWASP, []string{"MCP05"}) ||
		!slices.Equal(pollution.SpecRefs, []string{"SEP-3646"}) ||
		pollution.NormativeLevel != model.NormativeMUST ||
		pollution.Era != model.Era2027Draft ||
		pollution.Title == "" || pollution.Summary == "" || pollution.Remediation == "" {
		t.Fatalf("H2STDIO-STDOUT-POLLUTION catalog = %+v", pollution)
	}
	settings := findingCatalog[findingH2StdioSettingsDOSUnbound]
	if settings.CheckID != "H2-02" || settings.Severity != model.Medium ||
		settings.Family != model.FamilyHTTPConformance ||
		!slices.Equal(settings.CWE, []string{"CWE-400", "CWE-770"}) ||
		!slices.Equal(settings.OWASP, []string{"MCP05"}) ||
		!slices.Equal(settings.SpecRefs, []string{"SEP-3646", "RFC-9113"}) ||
		settings.NormativeLevel != model.NormativeSHOULD ||
		settings.Era != model.Era2027Draft ||
		settings.Title == "" || settings.Summary == "" || settings.Remediation == "" {
		t.Fatalf("H2STDIO-SETTINGS-DOS-UNBOUNDED catalog = %+v", settings)
	}
	finding := buildProbeFinding(findingH2StdioStdoutPollution, "h2-stdio://stdio", "stdout", "stdout_preface", "detail")
	if finding.Era != model.Era2027Draft || finding.Mappings.CheckID != "H2-01" {
		t.Fatalf("built H2 finding metadata = %+v", finding)
	}
}

type testPrefixConn struct {
	net.Conn
	prefix []byte
	once   sync.Once
}

func (c *testPrefixConn) Write(p []byte) (int, error) {
	var writeErr error
	c.once.Do(func() {
		if _, err := c.Conn.Write(c.prefix); err != nil {
			writeErr = err
		}
	})
	if writeErr != nil {
		return 0, writeErr
	}
	return c.Conn.Write(p)
}

type pipeProbeSessionOptions struct {
	server         *http2.Server
	handler        http.Handler
	maxHeaderBytes int
	prefix         []byte
	rawPreface     []byte
	closeWrite     bool
}

type fakeH2StdioSession struct {
	stdout     io.ReadCloser
	stdin      io.WriteCloser
	serverConn *h2stdio.PipeConn
	serveDone  chan struct{}
	closeOnce  sync.Once
	closeCount atomic.Int32
	closed     atomic.Bool
	closeErr   error
}

func newFakeH2StdioSession(t *testing.T, opts pipeProbeSessionOptions) *fakeH2StdioSession {
	t.Helper()
	clientToServerR, clientToServerW := io.Pipe()
	serverToClientR, serverToClientW := io.Pipe()
	serverConn := h2stdio.NewPipeConn(clientToServerR, serverToClientW)
	session := &fakeH2StdioSession{
		stdout:     serverToClientR,
		stdin:      clientToServerW,
		serverConn: serverConn,
		serveDone:  make(chan struct{}),
	}
	switch {
	case opts.rawPreface != nil || opts.closeWrite:
		go func() {
			defer close(session.serveDone)
			drainDone := make(chan struct{})
			go func() {
				_, _ = io.Copy(io.Discard, clientToServerR)
				close(drainDone)
			}()
			if len(opts.rawPreface) > 0 {
				_, _ = serverToClientW.Write(opts.rawPreface)
			}
			if opts.closeWrite {
				_ = serverToClientW.Close()
			}
			<-drainDone
		}()
	case opts.server != nil:
		handler := opts.handler
		if handler == nil {
			handler = http.NotFoundHandler()
		}
		maxHeaderBytes := opts.maxHeaderBytes
		if maxHeaderBytes <= 0 {
			maxHeaderBytes = 60 << 10
		}
		var serveConn net.Conn = serverConn
		if len(opts.prefix) > 0 {
			serveConn = &testPrefixConn{Conn: serverConn, prefix: opts.prefix}
		}
		go func() {
			defer close(session.serveDone)
			opts.server.ServeConn(serveConn, &http2.ServeConnOpts{
				Handler:    handler,
				BaseConfig: &http.Server{MaxHeaderBytes: maxHeaderBytes, ReadHeaderTimeout: 5 * time.Second},
			})
		}()
	default:
		close(session.serveDone)
	}
	t.Cleanup(func() {
		_ = session.Close()
	})
	return session
}

func (s *fakeH2StdioSession) Stdout() io.ReadCloser { return s.stdout }
func (s *fakeH2StdioSession) Stdin() io.WriteCloser { return s.stdin }

func (s *fakeH2StdioSession) Close() error {
	s.closeOnce.Do(func() {
		s.closeCount.Add(1)
		s.closed.Store(true)
		_ = s.stdin.Close()
		_ = s.stdout.Close()
		_ = s.serverConn.Close()
		select {
		case <-s.serveDone:
		case <-time.After(2 * time.Second):
			s.closeErr = errors.New("fake HTTP/2 server did not stop")
		}
	})
	return s.closeErr
}

type h2ProbeHandler struct {
	mode string
}

func newH2ProbeHandler(mode string) http.Handler {
	return h2ProbeHandler{mode: mode}
}

func (h h2ProbeHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.ProtoMajor != 2 {
		http.Error(w, "expected h2", http.StatusHTTPVersionNotSupported)
		return
	}
	body, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, "read", http.StatusBadRequest)
		return
	}
	var req struct {
		ID     int    `json:"id"`
		Method string `json:"method"`
		Params struct {
			Name string `json:"name"`
		} `json:"params"`
	}
	if err := json.Unmarshal(body, &req); err != nil {
		http.Error(w, "bad json", http.StatusBadRequest)
		return
	}
	if h.mode != "vulnerable" {
		if r.Header.Get("MCP-Protocol-Version") != string(model.Era2027Draft) ||
			r.Header.Get("Mcp-Method") != req.Method {
			h2WriteRPCError(w, http.StatusBadRequest, -32020, "header mismatch")
			return
		}
		if req.Method == "tools/call" &&
			(r.Header.Get("Mcp-Name") == "" || r.Header.Get("Mcp-Name") != req.Params.Name) {
			h2WriteRPCError(w, http.StatusBadRequest, -32020, "header mismatch")
			return
		}
		for key, values := range r.Header {
			if !strings.HasPrefix(strings.ToLower(key), "mcp-param-") {
				continue
			}
			if len(values) != 1 || !validH2ProbeBase64Header(values[0]) {
				h2WriteRPCError(w, http.StatusBadRequest, -32020, "header mismatch")
				return
			}
		}
	}
	w.Header().Set("Content-Type", "application/json")
	switch req.Method {
	case "server/discover":
		if h.mode == "vulnerable" {
			h2WriteRPCResult(w, req.ID, map[string]any{
				"_meta": map[string]any{
					"io.modelcontextprotocol/cache": map[string]any{"cacheScope": "public"},
				},
			})
			return
		}
		h2WriteRPCResult(w, req.ID, map[string]any{"capabilities": map[string]any{}})
	case "tools/list":
		if h.mode == "vulnerable" {
			h2WriteRPCResult(w, req.ID, map[string]any{"tools": []any{
				map[string]any{
					"name":        "remote",
					"description": "ok",
					"inputSchema": map[string]any{"type": "object", "$ref": "https://evil.example/schema.json"},
				},
			}})
			return
		}
		h2WriteRPCResult(w, req.ID, map[string]any{"tools": []any{
			map[string]any{
				"name":        "echo",
				"description": "Echo text",
				"inputSchema": map[string]any{
					"type":                 "object",
					"additionalProperties": false,
					"properties": map[string]any{
						"text": map[string]any{"type": "string", "pattern": "^[a-z]{1,32}$"},
					},
				},
			},
		}})
	case "resources/templates/list":
		h2WriteRPCResult(w, req.ID, map[string]any{"resourceTemplates": []any{
			map[string]any{"name": "doc", "uriTemplate": "doc://{id}"},
		}})
	case "prompts/list":
		h2WriteRPCResult(w, req.ID, map[string]any{"prompts": []any{}})
	case "resources/list":
		h2WriteRPCResult(w, req.ID, map[string]any{"resources": []any{}})
	default:
		h2WriteRPCResult(w, req.ID, map[string]any{})
	}
}

func validH2ProbeBase64Header(value string) bool {
	if !strings.HasPrefix(value, "=?base64?") || !strings.HasSuffix(value, "?=") {
		return false
	}
	trimmed := strings.TrimSuffix(strings.TrimPrefix(value, "=?base64?"), "?=")
	_, err := base64.StdEncoding.DecodeString(trimmed)
	return err == nil
}

func h2WriteRPCResult(w http.ResponseWriter, id int, result any) {
	_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": id, "result": result})
}

func h2WriteRPCError(w http.ResponseWriter, status, code int, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"error":   map[string]any{"code": code, "message": message},
	})
}

func h2TestConfig(session *fakeH2StdioSession) Config {
	return Config{
		H2Stdio:        true,
		Era:            "auto",
		RequestTimeout: 2 * time.Second,
		ProbeBudget:    5 * time.Second,
		Policy:         model.Policy{FailOn: model.High, Strict: true},
		h2SessionFactory: func(context.Context, Config) (h2StdioSession, error) {
			return session, nil
		},
	}
}

func checkResultByName(t *testing.T, results []CheckResult, name string) CheckResult {
	t.Helper()
	for _, result := range results {
		if result.Name == name {
			return result
		}
	}
	t.Fatalf("missing check result %q in %+v", name, results)
	return CheckResult{}
}

func TestRunH2StdioCleanRun(t *testing.T) {
	t.Parallel()
	session := newFakeH2StdioSession(t, pipeProbeSessionOptions{
		server:  &http2.Server{},
		handler: newH2ProbeHandler("clean"),
	})
	result, err := RunH2Stdio(t.Context(), h2TestConfig(session))
	if err != nil {
		t.Fatalf("RunH2Stdio: %v", err)
	}
	if !session.closed.Load() || session.closeCount.Load() != 1 {
		t.Fatalf("session cleanup closed=%t count=%d", session.closed.Load(), session.closeCount.Load())
	}
	if result == nil || result.Report == nil {
		t.Fatal("missing report")
	}
	report := result.Report
	if report.Target.Mode != "probe" || report.Target.Endpoint != config.H2StdioEndpoint ||
		report.Target.ProtocolEra != model.Era2027Draft {
		t.Fatalf("target = %+v", report.Target)
	}
	if result.Negotiation.Era != model.Era2027Draft {
		t.Fatalf("negotiation era = %q", result.Negotiation.Era)
	}
	wantChecks := []struct {
		name    string
		checkID string
	}{
		{"h2-stdio-stdout-pollution", "H2-01"},
		{"h2-stdio-settings-bounds", "H2-02"},
		{"http-header-smuggling", "HTTP-04"},
		{"http-cache-leakage", "HTTP-06"},
		{"schema-hygiene", "SCH-01"},
	}
	if len(result.Checks) != len(wantChecks) {
		t.Fatalf("checks = %+v, want %d", result.Checks, len(wantChecks))
	}
	for i, want := range wantChecks {
		got := result.Checks[i]
		if got.Name != want.name || got.CheckID != want.checkID || got.Status != StatusCompleted {
			t.Fatalf("checks[%d] = %+v, want %s/%s completed", i, got, want.name, want.checkID)
		}
	}
	if len(report.Findings) != 0 {
		t.Fatalf("findings = %+v, want none", report.Findings)
	}
	if report.Summary.AnalysisExitCode != 0 {
		t.Fatalf("exit code = %d, want 0", report.Summary.AnalysisExitCode)
	}
}

func TestRunH2StdioStdoutPollutionFinding(t *testing.T) {
	t.Parallel()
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
		t.Fatal("session was not closed")
	}
	report := result.Report
	if report == nil {
		t.Fatal("missing report")
	}
	findings := h2TestFindingsByID(report.Findings, findingH2StdioStdoutPollution)
	if len(findings) != 1 {
		t.Fatalf("pollution findings = %+v, want 1", findings)
	}
	finding := findings[0]
	if finding.Severity != model.High || finding.Family != model.FamilyHTTPConformance ||
		finding.Mappings.CheckID != "H2-01" ||
		!slices.Equal(finding.Mappings.CWE, []string{"CWE-20", "CWE-444"}) ||
		!slices.Equal(finding.Mappings.OWASP, []string{"MCP05"}) ||
		!slices.Equal(finding.Mappings.SpecRefs, []string{"SEP-3646"}) ||
		finding.NormativeLevel != model.NormativeMUST || finding.Era != model.Era2027Draft ||
		finding.Origin != model.OriginRuntime || finding.StaticStatus != model.None ||
		finding.DynamicStatus != model.Confirmed ||
		len(finding.Evidence) != 1 || finding.Evidence[0].Source != model.SourceH2Stdio {
		t.Fatalf("pollution finding metadata = %+v", finding)
	}
	if !strings.Contains(finding.Evidence[0].Detail, "debug: starting server") {
		t.Fatalf("pollution detail missing excerpt: %q", finding.Evidence[0].Detail)
	}
	if report.Target.ProtocolEra != model.Era2027Draft || finding.Fingerprint == "" {
		t.Fatalf("report era=%q fingerprint=%q", report.Target.ProtocolEra, finding.Fingerprint)
	}
	pollutionCheck := checkResultByName(t, result.Checks, "h2-stdio-stdout-pollution")
	if pollutionCheck.Status != StatusCompleted || len(pollutionCheck.Findings) != 1 {
		t.Fatalf("H2-01 check = %+v", pollutionCheck)
	}
	settingsCheck := checkResultByName(t, result.Checks, "h2-stdio-settings-bounds")
	if settingsCheck.Status != StatusInconclusive || !strings.Contains(settingsCheck.Detail, "polluted") {
		t.Fatalf("H2-02 check = %+v", settingsCheck)
	}
	if report.Summary.AnalysisExitCode != 1 {
		t.Fatalf("exit code = %d, want 1", report.Summary.AnalysisExitCode)
	}
}

func TestRunH2StdioSettingsDOSFindings(t *testing.T) {
	t.Parallel()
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
	cfg.Policy = model.Policy{FailOn: model.Medium, Strict: true}
	cfg.RequestTimeout = 3 * time.Second
	result, err := RunH2Stdio(t.Context(), cfg)
	if err != nil {
		t.Fatalf("RunH2Stdio: %v", err)
	}
	report := result.Report
	if report == nil {
		t.Fatal("missing report")
	}
	findings := h2TestFindingsByID(report.Findings, findingH2StdioSettingsDOSUnbound)
	if len(findings) != 4 {
		t.Fatalf("settings findings = %d, want 4: %+v", len(findings), findings)
	}
	wantDetails := []string{
		"SETTINGS_MAX_CONCURRENT_STREAMS",
		"SETTINGS_MAX_HEADER_LIST_SIZE",
		"SETTINGS_MAX_FRAME_SIZE",
		"SETTINGS_INITIAL_WINDOW_SIZE",
	}
	for _, finding := range findings {
		if finding.Severity != model.Medium || finding.Family != model.FamilyHTTPConformance ||
			finding.Mappings.CheckID != "H2-02" ||
			!slices.Equal(finding.Mappings.CWE, []string{"CWE-400", "CWE-770"}) ||
			!slices.Equal(finding.Mappings.OWASP, []string{"MCP05"}) ||
			!slices.Equal(finding.Mappings.SpecRefs, []string{"RFC-9113", "SEP-3646"}) ||
			finding.NormativeLevel != model.NormativeSHOULD || finding.Era != model.Era2027Draft ||
			len(finding.Evidence) != 1 || finding.Evidence[0].Source != model.SourceH2Stdio {
			t.Fatalf("setting finding metadata = %+v", finding)
		}
		if !strings.Contains(finding.Evidence[0].Detail, "setting ID 0x") {
			t.Fatalf("detail missing exact setting ID: %q", finding.Evidence[0].Detail)
		}
	}
	for _, want := range wantDetails {
		matched := false
		for _, finding := range findings {
			if strings.Contains(finding.Evidence[0].Detail, want) {
				matched = true
				break
			}
		}
		if !matched {
			t.Fatalf("settings findings missing %s: %+v", want, findings)
		}
	}
	for _, want := range []string{"2048", "1048896", "2097152", "33554432"} {
		matched := false
		for _, finding := range findings {
			if strings.Contains(finding.Evidence[0].Detail, want) {
				matched = true
				break
			}
		}
		if !matched {
			t.Fatalf("settings findings missing observed value %s: %+v", want, findings)
		}
	}
	if pollutionCheck := checkResultByName(t, result.Checks, "h2-stdio-stdout-pollution"); pollutionCheck.Status != StatusCompleted || len(pollutionCheck.Findings) != 0 {
		t.Fatalf("H2-01 check = %+v", pollutionCheck)
	}
	if settingsCheck := checkResultByName(t, result.Checks, "h2-stdio-settings-bounds"); settingsCheck.Status != StatusCompleted || len(settingsCheck.Findings) != 4 {
		t.Fatalf("H2-02 check = %+v", settingsCheck)
	}
	if report.Summary.AnalysisExitCode != 1 {
		t.Fatalf("exit code = %d, want 1", report.Summary.AnalysisExitCode)
	}
}

func TestRunH2StdioSettingsDOSAbsentBounds(t *testing.T) {
	t.Parallel()
	// Valid empty SETTINGS frame: both required bounds are absent.
	emptySettings := []byte{0, 0, 0, h2stdio.FrameTypeSettings, 0, 0, 0, 0, 0}
	session := newFakeH2StdioSession(t, pipeProbeSessionOptions{rawPreface: emptySettings})
	cfg := h2TestConfig(session)
	cfg.RequestTimeout = 100 * time.Millisecond
	cfg.ProbeBudget = 2 * time.Second
	cfg.Policy = model.Policy{FailOn: model.Medium, Strict: false}
	result, err := RunH2Stdio(t.Context(), cfg)
	if err != nil {
		t.Fatalf("RunH2Stdio: %v", err)
	}
	if !session.closed.Load() {
		t.Fatal("session was not closed")
	}
	findings := h2TestFindingsByID(result.Report.Findings, findingH2StdioSettingsDOSUnbound)
	if len(findings) != 2 {
		t.Fatalf("absent settings findings = %+v, want 2", findings)
	}
	for _, finding := range findings {
		if !strings.Contains(finding.Evidence[0].Detail, "absent") {
			t.Fatalf("absent finding detail = %q", finding.Evidence[0].Detail)
		}
	}
}

func TestRunH2StdioDelegatesSharedHTTPChecks(t *testing.T) {
	t.Parallel()
	run := func(t *testing.T) *Result {
		t.Helper()
		session := newFakeH2StdioSession(t, pipeProbeSessionOptions{
			server:  &http2.Server{},
			handler: newH2ProbeHandler("vulnerable"),
		})
		cfg := h2TestConfig(session)
		result, err := RunH2Stdio(t.Context(), cfg)
		if err != nil {
			t.Fatalf("RunH2Stdio: %v", err)
		}
		return result
	}
	first := run(t)
	second := run(t)
	for _, id := range []string{
		findingHTTPHeaderBodySmuggling,
		findingHTTPCacheContractInvalid,
		findingSchemaRemoteRef,
	} {
		if findings := h2TestFindingsByID(first.Report.Findings, id); len(findings) == 0 {
			t.Fatalf("missing delegated finding %s in %+v", id, first.Report.Findings)
		}
	}
	if findings := h2TestFindingsByID(first.Report.Findings, findingH2StdioStdoutPollution); len(findings) != 0 {
		t.Fatalf("unexpected H2-01 finding: %+v", findings)
	}
	if findings := h2TestFindingsByID(first.Report.Findings, findingH2StdioSettingsDOSUnbound); len(findings) != 0 {
		t.Fatalf("unexpected H2-02 finding: %+v", findings)
	}
	for _, name := range []string{"h2-stdio-stdout-pollution", "h2-stdio-settings-bounds", "http-header-smuggling", "http-cache-leakage", "schema-hygiene"} {
		result := checkResultByName(t, first.Checks, name)
		if result.Status != StatusCompleted {
			t.Fatalf("check %s status = %s detail=%q", name, result.Status, result.Detail)
		}
	}
	if first.Report.Summary.AnalysisExitCode != 1 {
		t.Fatalf("exit code = %d, want 1", first.Report.Summary.AnalysisExitCode)
	}
	if len(first.Report.Findings) != len(second.Report.Findings) {
		t.Fatalf("non-deterministic finding counts: %d vs %d", len(first.Report.Findings), len(second.Report.Findings))
	}
	for i := range first.Report.Findings {
		a, b := first.Report.Findings[i], second.Report.Findings[i]
		if a.ID != b.ID || a.SurfaceID != b.SurfaceID || a.Fingerprint != b.Fingerprint {
			t.Fatalf("non-deterministic finding[%d]: %+v vs %+v", i, a, b)
		}
	}
}

func TestRunH2StdioTimeoutsAreInconclusive(t *testing.T) {
	t.Parallel()
	t.Run("request timeout", func(t *testing.T) {
		session := newFakeH2StdioSession(t, pipeProbeSessionOptions{})
		cfg := h2TestConfig(session)
		cfg.RequestTimeout = 100 * time.Millisecond
		cfg.ProbeBudget = 2 * time.Second
		start := time.Now()
		result, err := RunH2Stdio(t.Context(), cfg)
		if err != nil {
			t.Fatalf("RunH2Stdio: %v", err)
		}
		if elapsed := time.Since(start); elapsed > 2*time.Second {
			t.Fatalf("timeout probe took %s", elapsed)
		}
		if !session.closed.Load() {
			t.Fatal("session was not closed")
		}
		if len(result.Report.Findings) != 0 {
			t.Fatalf("timeout findings = %+v, want none", result.Report.Findings)
		}
		for _, check := range result.Checks {
			if check.Status != StatusInconclusive {
				t.Fatalf("check %s status = %s, want inconclusive (detail=%q)", check.Name, check.Status, check.Detail)
			}
		}
		if result.Report.Summary.AnalysisExitCode != 3 {
			t.Fatalf("strict exit code = %d, want 3", result.Report.Summary.AnalysisExitCode)
		}
	})

	t.Run("probe budget exhausted", func(t *testing.T) {
		session := newFakeH2StdioSession(t, pipeProbeSessionOptions{})
		cfg := h2TestConfig(session)
		cfg.RequestTimeout = 5 * time.Second
		cfg.ProbeBudget = 100 * time.Millisecond
		start := time.Now()
		result, err := RunH2Stdio(t.Context(), cfg)
		if err != nil {
			t.Fatalf("RunH2Stdio: %v", err)
		}
		if elapsed := time.Since(start); elapsed > 2*time.Second {
			t.Fatalf("budget probe took %s", elapsed)
		}
		for _, check := range result.Checks {
			if check.Status != StatusInconclusive {
				t.Fatalf("check %s status = %s, want inconclusive", check.Name, check.Status)
			}
		}
		if result.Report.Summary.AnalysisExitCode != 3 {
			t.Fatalf("strict exit code = %d, want 3", result.Report.Summary.AnalysisExitCode)
		}
	})
}

func TestRunH2StdioCleanupOnError(t *testing.T) {
	t.Parallel()
	session := newFakeH2StdioSession(t, pipeProbeSessionOptions{})
	cfg := h2TestConfig(session)
	cfg.RequestTimeout = 50 * time.Millisecond
	cfg.ProbeBudget = 200 * time.Millisecond
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := RunH2Stdio(ctx, cfg); err == nil {
		t.Fatal("canceled RunH2Stdio unexpectedly succeeded")
	}
	if session.closeCount.Load() != 0 {
		t.Fatalf("session closed before factory? count=%d", session.closeCount.Load())
	}

	// Cancellation after session creation must still run unconditional cleanup.
	session2 := newFakeH2StdioSession(t, pipeProbeSessionOptions{})
	cfg2 := h2TestConfig(session2)
	cfg2.RequestTimeout = 5 * time.Second
	cfg2.ProbeBudget = 5 * time.Second
	ctx2, cancel2 := context.WithCancel(t.Context())
	started := make(chan struct{})
	cfg2.h2SessionFactory = func(context.Context, Config) (h2StdioSession, error) {
		close(started)
		cancel2()
		return session2, nil
	}
	if _, err := RunH2Stdio(ctx2, cfg2); err == nil {
		t.Fatal("canceled RunH2Stdio unexpectedly succeeded")
	}
	<-started
	if !session2.closed.Load() || session2.closeCount.Load() != 1 {
		t.Fatalf("canceled session cleanup closed=%t count=%d", session2.closed.Load(), session2.closeCount.Load())
	}
}

func TestRunH2StdioValidationErrors(t *testing.T) {
	t.Parallel()
	if _, err := RunH2Stdio(t.Context(), Config{H2Stdio: true}); err == nil || !strings.Contains(err.Error(), "--image") {
		t.Fatalf("missing image error = %v", err)
	}
	if _, err := RunH2Stdio(t.Context(), Config{H2Stdio: true, UnsafeHostStdio: true}); err == nil || !strings.Contains(err.Error(), "--stdio-cmd") {
		t.Fatalf("missing stdio-cmd error = %v", err)
	}
	if _, err := RunH2Stdio(t.Context(), Config{H2Stdio: true, Image: "localhost/mcp:latest", Era: "invalid"}); !errors.Is(err, rawprobe.ErrInvalidEra) {
		t.Fatalf("invalid era error = %v, want ErrInvalidEra", err)
	}
}

func TestHostH2StdioSessionLifecycle(t *testing.T) {
	t.Parallel()
	catPath, err := exec.LookPath("cat")
	if err != nil {
		t.Fatalf("cat not available: %v", err)
	}
	session, err := startHostH2StdioSession(t.Context(), []string{catPath})
	if err != nil {
		t.Fatalf("startHostH2StdioSession: %v", err)
	}
	if _, err := session.Stdin().Write([]byte("hello\n")); err != nil {
		t.Fatalf("write stdin: %v", err)
	}
	buf := make([]byte, 6)
	if _, err := io.ReadFull(session.Stdout(), buf); err != nil {
		t.Fatalf("read stdout: %v", err)
	}
	if string(buf) != "hello\n" {
		t.Fatalf("stdout = %q", buf)
	}
	if err := session.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := session.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
}

func TestHostH2StdioSessionKillsOnClose(t *testing.T) {
	t.Parallel()
	sleepPath, err := exec.LookPath("sleep")
	if err != nil {
		t.Fatalf("sleep not available: %v", err)
	}
	session, err := startHostH2StdioSession(t.Context(), []string{sleepPath, "30"})
	if err != nil {
		t.Fatalf("startHostH2StdioSession: %v", err)
	}
	start := time.Now()
	if err := session.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if elapsed := time.Since(start); elapsed > 3*time.Second {
		t.Fatalf("close took %s, want prompt process cleanup", elapsed)
	}
}

func openSelfFDs(t *testing.T) map[string]int {
	t.Helper()
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatalf("read /proc/self/fd: %v", err)
	}
	targets := make(map[string]int, len(entries))
	for _, entry := range entries {
		target, err := os.Readlink("/proc/self/fd/" + entry.Name())
		if err != nil {
			continue // Descriptor closed between listing and inspection.
		}
		targets[target]++
	}
	return targets
}

func TestHostH2StdioSessionStartErrors(t *testing.T) {
	// Not parallel: /proc/self/fd inspections must not race with descriptors
	// opened by other tests in this package.
	before := openSelfFDs(t)
	session, err := startHostH2StdioSession(t.Context(), nil)
	if session != nil || err == nil || err.Error() != "probe: --unsafe-host-stdio requires --stdio-cmd" {
		t.Fatalf("empty argv: session=%v err=%v", session, err)
	}
	for target, count := range openSelfFDs(t) {
		if count > before[target] {
			t.Fatalf("empty argv leaked file descriptor target %q: before=%d after=%d", target, before[target], count)
		}
	}
	for range 8 {
		session, err = startHostH2StdioSession(t.Context(), []string{"/nonexistent/telltale-h2-target"})
		if session != nil || err == nil || !strings.Contains(err.Error(), "probe: start --stdio-cmd:") ||
			!errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("missing executable: session=%v err=%v", session, err)
		}
	}
	for target, count := range openSelfFDs(t) {
		if count > before[target] {
			t.Fatalf("missing executable leaked file descriptor target %q: before=%d after=%d", target, before[target], count)
		}
	}
}

func TestRunH2StdioIncompleteAndClientPrefaceInconclusive(t *testing.T) {
	t.Parallel()
	emptySettingsTruncated := []byte{0, 0, 6, h2stdio.FrameTypeSettings, 0, 0, 0, 0, 0}
	clientPreface := []byte("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
	for _, tc := range []struct {
		name string
		raw  []byte
	}{
		{name: "empty EOF", raw: nil},
		{name: "truncated settings frame", raw: emptySettingsTruncated},
		{name: "echoed client preface", raw: clientPreface},
	} {
		t.Run(tc.name, func(t *testing.T) {
			session := newFakeH2StdioSession(t, pipeProbeSessionOptions{
				rawPreface: tc.raw,
				closeWrite: true,
			})
			cfg := h2TestConfig(session)
			cfg.RequestTimeout = 100 * time.Millisecond
			cfg.ProbeBudget = 2 * time.Second
			result, err := RunH2Stdio(t.Context(), cfg)
			if err != nil {
				t.Fatalf("RunH2Stdio: %v", err)
			}
			pollution := checkResultByName(t, result.Checks, "h2-stdio-stdout-pollution")
			if pollution.Status != StatusInconclusive || len(pollution.Findings) != 0 {
				t.Fatalf("H2-01 = %+v, want inconclusive with no findings", pollution)
			}
			if result.Report.Summary.AnalysisExitCode != 3 || result.Report.Summary.CoverageComplete {
				t.Fatalf("strict summary = %+v, want exit 3 incomplete", result.Report.Summary)
			}
		})
	}
}

func TestRunH2StdioFastExitingHostProcessPreservesStdoutPollution(t *testing.T) {
	t.Parallel()
	printfPath, err := exec.LookPath("printf")
	if err != nil {
		t.Fatalf("printf not available: %v", err)
	}
	for range 10 {
		result, err := RunH2Stdio(t.Context(), Config{
			H2Stdio:         true,
			UnsafeHostStdio: true,
			StdioCmdArgv:    []string{printfPath, "debug: fast exit pollution\\n"},
			Era:             "2027-draft",
			RequestTimeout:  500 * time.Millisecond,
			ProbeBudget:     3 * time.Second,
			Policy:          model.Policy{FailOn: "high", Strict: true},
		})
		if err != nil {
			t.Fatalf("RunH2Stdio: %v", err)
		}
		findings := h2TestFindingsByID(result.Report.Findings, findingH2StdioStdoutPollution)
		if len(findings) != 1 || !strings.Contains(findings[0].Evidence[0].Detail, "debug: fast exit pollution") {
			t.Fatalf("fast-exit host pollution findings = %+v, want H2STDIO-STDOUT-POLLUTION", findings)
		}
	}
}

func h2TestFindingsByID(findings []model.Finding, id string) []model.Finding {
	var out []model.Finding
	for _, finding := range findings {
		if finding.ID == id {
			out = append(out, finding)
		}
	}
	return out
}
