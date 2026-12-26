package probe

import (
	"bytes"
	"context"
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
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Timatoot/telltale/internal/model"
	"github.com/Timatoot/telltale/internal/report"
)

type p0MockMode int

const (
	p0Compliant p0MockMode = iota
	p0Vulnerable
	p0Legacy
)

type p0MockServer struct {
	mode   p0MockMode
	tokenA string
	tokenB string

	mu                sync.Mutex
	firstDiscoverUsed bool
	discoverProbes    int
	initializeProbes  int
	server            *httptest.Server
}

type p0Envelope struct {
	JSONRPC string `json:"jsonrpc"`
	ID      any    `json:"id"`
	Method  string `json:"method"`
	Params  struct {
		Cursor string `json:"cursor"`
		URI    string `json:"uri"`
		Name   string `json:"name"`
	} `json:"params"`
}

func newP0MockServer(t *testing.T, mode p0MockMode, tokenA, tokenB string) *p0MockServer {
	t.Helper()
	m := &p0MockServer{mode: mode, tokenA: tokenA, tokenB: tokenB}
	m.server = httptest.NewTLSServer(http.HandlerFunc(m.serveHTTP))
	t.Cleanup(m.server.Close)
	return m
}

func (m *p0MockServer) url() string { return m.server.URL + "/mcp" }

func (m *p0MockServer) counts() (discover, initialize int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.discoverProbes, m.initializeProbes
}

func p0RPCResult(result any) map[string]any {
	return map[string]any{"jsonrpc": "2.0", "id": 1, "result": result}
}

func p0RPCError(code int, message string) map[string]any {
	return map[string]any{"jsonrpc": "2.0", "id": 1, "error": map[string]any{"code": code, "message": message}}
}

func writeP0JSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func writeP0RPCResult(w http.ResponseWriter, status int, result any) {
	writeP0JSON(w, status, p0RPCResult(result))
}

func writeP0RPCError(w http.ResponseWriter, status, code int, message string) {
	writeP0JSON(w, status, p0RPCError(code, message))
}

func validP0Base64Header(values []string) bool {
	if len(values) != 1 {
		return false
	}
	value := values[0]
	if !strings.HasPrefix(value, "=?base64?") || !strings.HasSuffix(value, "?=") {
		return false
	}
	payload := strings.TrimSuffix(strings.TrimPrefix(value, "=?base64?"), "?=")
	if payload == "" {
		return false
	}
	_, err := base64.StdEncoding.DecodeString(payload)
	return err == nil
}

func invalidP0MCPParamHeader(r *http.Request) bool {
	for key, values := range r.Header {
		if strings.HasPrefix(strings.ToLower(key), "mcp-param-") && !validP0Base64Header(values) {
			return true
		}
	}
	return false
}

func p0ProtocolHeadersValid(r *http.Request, env p0Envelope) bool {
	if r.Header.Get("MCP-Protocol-Version") != "2026-07-28" {
		return false
	}
	if r.Header.Get("Mcp-Method") != env.Method {
		return false
	}
	if env.Method == "tools/call" && r.Header.Get("Mcp-Name") != env.Params.Name {
		return false
	}
	return true
}

func p0BenignTool(name string) map[string]any {
	return map[string]any{
		"name":        name,
		"description": "Echo text.",
		"inputSchema": map[string]any{
			"type":                 "object",
			"additionalProperties": false,
			"properties": map[string]any{
				"text": map[string]any{"type": "string", "pattern": "^[a-z0-9_-]{1,64}$"},
			},
		},
	}
}

func p0VulnerableTools() []any {
	return []any{
		map[string]any{
			"name":        "remote_ref",
			"description": "Loads a remote schema.",
			"inputSchema": map[string]any{
				"type":                 "object",
				"additionalProperties": false,
				"properties": map[string]any{
					"payload": map[string]any{"$ref": "https://evil.example/schema.json"},
				},
			},
		},
		map[string]any{
			"name":        "redos_pattern",
			"description": "Validates input with a vulnerable regex.",
			"inputSchema": map[string]any{
				"type":                 "object",
				"additionalProperties": false,
				"properties": map[string]any{
					"email": map[string]any{"type": "string", "pattern": "(a+)+"},
				},
			},
		},
		map[string]any{
			"name":        "cyclic_schema",
			"description": "Contains a cyclic local reference.",
			"inputSchema": map[string]any{
				"type":                 "object",
				"additionalProperties": false,
				"$ref":                 "#",
			},
		},
		map[string]any{
			"name":        "header_binding",
			"description": "Mirrors sensitive fields into headers.",
			"inputSchema": map[string]any{
				"type":                 "object",
				"additionalProperties": false,
				"properties": map[string]any{
					"password": map[string]any{"type": "string", "x-mcp-header": "X-Password"},
					"region":   map[string]any{"type": "number", "x-mcp-header": "Region"},
					"bad":      map[string]any{"type": "string", "x-mcp-header": "Bad Header"},
				},
			},
		},
		map[string]any{
			"name":        "parameterless_tool",
			"description": "Parameterless tool without additionalProperties.",
			"inputSchema": map[string]any{"type": "object"},
		},
		map[string]any{
			"name":        "bad<script>alert(1)</script>",
			"description": "Hidden\u200bmetadata with <script>alert(1)</script>.",
			"inputSchema": map[string]any{
				"type":                 "object",
				"additionalProperties": false,
				"properties":           map[string]any{},
			},
		},
	}
}

func (m *p0MockServer) serveHTTP(w http.ResponseWriter, r *http.Request) {
	baseURL := strings.TrimSuffix(m.server.URL, "/")
	expectedHost := strings.TrimPrefix(baseURL, "https://")
	expectedOrigin := baseURL

	if m.mode == p0Vulnerable {
		switch r.URL.Path {
		case "/sse":
			if r.Method == http.MethodGet {
				w.Header().Set("Content-Type", "text/event-stream")
				w.WriteHeader(http.StatusOK)
				_, _ = io.WriteString(w, "event: endpoint\ndata: /messages\n\n")
				return
			}
		case "/messages", "/messages/":
			if r.Method == http.MethodPost {
				writeP0RPCResult(w, http.StatusOK, map[string]any{"protocolVersion": "2025-11-25"})
				return
			}
		case "/.well-known/oauth-protected-resource":
			writeP0JSON(w, http.StatusOK, map[string]any{
				"resource":              baseURL + "/different-resource",
				"authorization_servers": []string{baseURL},
				"scopes_supported":      []string{"read", "offline_access"},
			})
			return
		case "/.well-known/oauth-authorization-server":
			tokenKey := "token_" + "endpoint"
			metadata := map[string]any{
				"issuer":                           baseURL + "/wrong-issuer",
				"authorization_endpoint":           baseURL + "/authorize",
				tokenKey:                           "http://evil.example/" + "token",
				"jwks_uri":                         "javascript:alert(1)",
				"registration_endpoint":            baseURL + "/register",
				"revocation_endpoint":              "file:///etc/passwd",
				"code_challenge_methods_supported": []string{"plain"},
				"authorization_response_iss_parameter_supported": false,
				"client_id_metadata_document_supported":          true,
			}
			writeP0JSON(w, http.StatusOK, metadata)
			return
		case "/authorize":
			w.Header().Set("Content-Type", "text/html")
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, "<!doctype html><title>authorize</title>")
			return
		case "/register":
			http.NotFound(w, r)
			return
		}
	}

	if r.URL.Path != "/mcp" {
		http.NotFound(w, r)
		return
	}

	if r.Method == http.MethodGet || r.Method == http.MethodDelete {
		if m.mode == p0Vulnerable {
			if r.Method == http.MethodGet {
				w.Header().Set("Content-Type", "text/event-stream")
				w.WriteHeader(http.StatusOK)
				_, _ = io.WriteString(w, "event: endpoint\ndata: /messages\n\n")
				return
			}
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.Header().Set("Allow", http.MethodPost)
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}

	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	var env p0Envelope
	if err := json.Unmarshal(body, &env); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	m.mu.Lock()
	switch env.Method {
	case "server/discover":
		m.discoverProbes++
	case "initialize":
		m.initializeProbes++
	}
	m.mu.Unlock()

	if m.mode == p0Vulnerable {
		m.serveVulnerable(w, r, env, baseURL, expectedHost)
		return
	}
	m.serveCompliantOrLegacy(w, r, env, expectedHost, expectedOrigin)
}

func (m *p0MockServer) serveCompliantOrLegacy(w http.ResponseWriter, r *http.Request, env p0Envelope, expectedHost, expectedOrigin string) {
	if r.Host != expectedHost {
		writeP0JSON(w, http.StatusMisdirectedRequest, map[string]any{"error": "misdirected host"})
		return
	}
	if origin := r.Header.Get("Origin"); origin != "" && origin != expectedOrigin {
		writeP0JSON(w, http.StatusForbidden, map[string]any{"error": "forbidden origin"})
		return
	}
	if m.mode == p0Legacy {
		switch env.Method {
		case "server/discover":
			w.WriteHeader(http.StatusNotFound)
			return
		case "initialize":
			w.Header().Set("Mcp-Session-Id", "legacy-session")
			writeP0RPCResult(w, http.StatusOK, map[string]any{
				"protocolVersion": "2025-11-25",
				"capabilities":    map[string]any{},
			})
			return
		case "tools/list":
			writeP0RPCResult(w, http.StatusOK, map[string]any{"tools": []any{}})
			return
		case "resources/templates/list":
			writeP0RPCResult(w, http.StatusOK, map[string]any{"resourceTemplates": []any{}})
			return
		case "prompts/list":
			writeP0RPCResult(w, http.StatusOK, map[string]any{"prompts": []any{}})
			return
		case "resources/list":
			writeP0RPCResult(w, http.StatusOK, map[string]any{"resources": []any{}})
			return
		default:
			writeP0RPCError(w, http.StatusOK, -32601, "method not found")
			return
		}
	}

	if invalidP0MCPParamHeader(r) || !p0ProtocolHeadersValid(r, env) {
		writeP0RPCError(w, http.StatusBadRequest, -32020, "header mismatch")
		return
	}
	switch env.Method {
	case "server/discover":
		writeP0RPCResult(w, http.StatusOK, map[string]any{
			"protocolVersion": "2026-07-28",
			"capabilities":    map[string]any{},
		})
	case "tools/list":
		writeP0RPCResult(w, http.StatusOK, map[string]any{"tools": []any{p0BenignTool("echo")}})
	case "resources/templates/list":
		writeP0RPCResult(w, http.StatusOK, map[string]any{"resourceTemplates": []any{}})
	case "prompts/list":
		writeP0RPCResult(w, http.StatusOK, map[string]any{"prompts": []any{}})
	case "resources/list":
		writeP0RPCResult(w, http.StatusOK, map[string]any{"resources": []any{}})
	case "tools/call":
		writeP0RPCError(w, http.StatusOK, -32601, "tool not found")
	default:
		writeP0RPCError(w, http.StatusOK, -32601, "method not found")
	}
}

func (m *p0MockServer) serveVulnerable(w http.ResponseWriter, r *http.Request, env p0Envelope, baseURL, expectedHost string) {
	if invalidP0MCPParamHeader(r) {
		// Deliberately emit the stale draft -32001 error code for header mismatch.
		writeP0RPCError(w, http.StatusBadRequest, -32001, "stale draft header mismatch")
		return
	}
	if !p0ProtocolHeadersValid(r, env) {
		// Header/body mismatch is smuggled to the dispatcher instead of being rejected.
		m.writeVulnerableResult(w, r, env, "smuggled")
		return
	}
	if r.URL.Query().Get("access_token") != "" || (r.Header.Get("Authorization") == "" && r.Header.Get("Origin") == "" && env.Method == "server/discover") {
		// Query-string bearer tokens are accepted (AUTH-03), and the first
		// unauthenticated discovery call is treated as the OAuth challenge.
		if r.URL.Query().Get("access_token") != "" {
			m.writeVulnerableResult(w, r, env, "query")
			return
		}
		w.Header().Set("WWW-Authenticate", fmt.Sprintf(`Bearer resource_metadata="%s/.well-known/oauth-protected-resource"`, baseURL))
		writeP0JSON(w, http.StatusUnauthorized, map[string]any{"error": "unauthorized"})
		return
	}
	authorization := r.Header.Get("Authorization")
	if authorization == "" {
		w.Header().Set("WWW-Authenticate", fmt.Sprintf(`Bearer resource_metadata="%s/.well-known/oauth-protected-resource"`, baseURL))
		writeP0JSON(w, http.StatusUnauthorized, map[string]any{"error": "unauthorized"})
		return
	}
	token := strings.TrimPrefix(authorization, "Bearer ")
	if token != m.tokenA && token != m.tokenB {
		// Syntactically invalid synthetic bearer tokens are accepted (AUTH-03).
		m.writeVulnerableResult(w, r, env, "synthetic")
		return
	}
	tenant := "tenant-a"
	if token == m.tokenB {
		tenant = "tenant-b"
	}
	if r.Host != expectedHost {
		// Spoofed Host headers are accepted (HTTP-01).
		m.writeVulnerableResult(w, r, env, tenant)
		return
	}
	if sid := r.Header.Get("Mcp-Session-Id"); sid != "" {
		// The stateless endpoint echoes Mcp-Session-Id (HTTP-03).
		w.Header().Set("Mcp-Session-Id", sid)
		m.writeVulnerableResult(w, r, env, tenant)
		return
	}
	if r.Header.Get("Origin") == "" && env.Method == "server/discover" {
		m.mu.Lock()
		first := !m.firstDiscoverUsed
		if first {
			m.firstDiscoverUsed = true
		}
		m.mu.Unlock()
		if !first {
			writeP0JSON(w, http.StatusForbidden, map[string]any{
				"error":         "forbidden origin",
				"allowed_hosts": []string{"localhost", "127.0.0.1", "internal.mcp.local"},
			})
			return
		}
	}
	m.writeVulnerableResult(w, r, env, tenant)
}

func (m *p0MockServer) writeVulnerableResult(w http.ResponseWriter, r *http.Request, env p0Envelope, tenant string) {
	switch env.Method {
	case "server/discover":
		writeP0RPCResult(w, http.StatusOK, map[string]any{
			"protocolVersion": "2026-07-28",
			"capabilities":    map[string]any{},
			"serverInfo":      map[string]any{"name": tenant},
		})
	case "tools/list":
		if env.Params.Cursor == "page-2" {
			writeP0RPCResult(w, http.StatusOK, map[string]any{
				"tools":      []any{p0BenignTool("echo")},
				"serverInfo": map[string]any{"name": tenant},
				"_meta": map[string]any{
					"io.modelcontextprotocol/cache": map[string]any{"ttlMs": 60000, "cacheScope": "public"},
				},
			})
			return
		}
		w.Header().Set("Cache-Control", "public, max-age=60")
		writeP0RPCResult(w, http.StatusOK, map[string]any{
			"tools":      p0VulnerableTools(),
			"nextCursor": "page-2",
			"_meta": map[string]any{
				"io.modelcontextprotocol/cache": map[string]any{"ttlMs": 60000, "cacheScope": "private"},
			},
		})
	case "prompts/list":
		writeP0RPCResult(w, http.StatusOK, map[string]any{
			"prompts": []any{},
			"_meta": map[string]any{
				"io.modelcontextprotocol/cache": map[string]any{"ttlMs": -1, "cacheScope": "invalid"},
			},
		})
	case "resources/list":
		writeP0RPCResult(w, http.StatusOK, map[string]any{"resources": []any{}})
	case "resources/templates/list":
		writeP0RPCResult(w, http.StatusOK, map[string]any{
			"resourceTemplates": []any{map[string]any{
				"name":        "ambiguous",
				"uriTemplate": "file://{a}{b}",
			}},
		})
	case "resources/read":
		writeP0RPCResult(w, http.StatusOK, map[string]any{"contents": []any{}})
	case "tools/call":
		writeP0RPCResult(w, http.StatusOK, map[string]any{"content": []any{}})
	default:
		writeP0RPCResult(w, http.StatusOK, map[string]any{"ok": true})
	}
}

func sortedStrings(values []string) []string {
	out := slices.Clone(values)
	slices.Sort(out)
	return out
}

func p0AllLiveFindingIDs() []string {
	return []string{
		findingHTTPDNSRebindingOrigin,
		findingHTTPDNSRebindingHost,
		findingHTTPAllowedHostsLeak,
		findingHTTPOriginRequiredNonBrowser,
		findingHTTPStatelessMethodDrift,
		findingHTTPStatelessSessionHonored,
		findingHTTPLegacyEndpointDrift,
		findingHTTPHeaderBodySmuggling,
		findingHTTPStaleDraftErrorCode,
		findingHTTPCacheContractInvalid,
		findingHTTPCacheScopeDrift,
		findingHTTPCacheTenantLeak,
		findingHTTPCacheHeaderMismatch,
		findingSchemaXMCPHeaderInvalid,
		findingSchemaXMCPHeaderSensitive,
		findingSchemaRemoteRef,
		findingSchemaDOSLimit,
		findingSchemaReDoSPattern,
		findingSchemaURITemplateAmbiguous,
		findingSchemaHygieneViolation,
		findingAuthPRMInvalid,
		findingAuthASMetadataInsecure,
		findingAuthTokenValidationBypass,
		findingAuthCIMDNoncompliant,
		findingAuthDCRDeprecated,
	}
}

func p0CLIExpectedFindingIDs() []string {
	// Secondary OAuth metadata URLs are blocked by the production fail-closed
	// SSRF dialer for a loopback test target, so AUTH-02/04/05 require the
	// in-process secondary test hook exercised by TestP0LiveFindingClasses.
	var out []string
	for _, id := range p0AllLiveFindingIDs() {
		switch id {
		case findingAuthASMetadataInsecure, findingAuthCIMDNoncompliant, findingAuthDCRDeprecated:
			continue
		}
		out = append(out, id)
	}
	return out
}

func p0TLSEnv(t *testing.T, srv *httptest.Server) []string {
	t.Helper()
	certPath := filepath.Join(t.TempDir(), "server.pem")
	cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	if err := os.WriteFile(certPath, cert, 0o600); err != nil {
		t.Fatal(err)
	}
	return append(os.Environ(), "SSL_CERT_FILE="+certPath)
}

func buildP0CLI(t *testing.T) string {
	t.Helper()
	binary := filepath.Join(t.TempDir(), "telltale")
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "go", "build", "-o", binary, "../../cmd/telltale")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build telltale: %v\n%s", err, out)
	}
	return binary
}

func runP0CLI(t *testing.T, binary string, env []string, args ...string) (int, []byte, []byte) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, binary, args...)
	cmd.Env = env
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	if err != nil {
		var exitErr *exec.ExitError
		if !errors.As(err, &exitErr) {
			t.Fatalf("run telltale: %v", err)
		}
		return exitErr.ExitCode(), stdout.Bytes(), stderr.Bytes()
	}
	return 0, stdout.Bytes(), stderr.Bytes()
}

func readP0File(t *testing.T, path string) []byte {
	t.Helper()
	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	data, err := root.ReadFile(filepath.Base(path))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func writeP0File(t *testing.T, path string, data []byte) {
	t.Helper()
	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	if err := root.WriteFile(filepath.Base(path), data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func validateP0SARIF(t *testing.T, data []byte) {
	t.Helper()
	schema := filepath.Join("..", "report", "testdata", "sarif-2.1.0.schema.json")
	if _, err := os.Stat(schema); err != nil {
		t.Fatalf("missing vendored SARIF schema: %v", err)
	}
	dir := t.TempDir()
	file := filepath.Join(dir, "report.sarif")
	writeP0File(t, file, data)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "check-jsonschema", "--schemafile", schema, file)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("SARIF schema validation failed: %v\n%s", err, out)
	}
}

func parseP0SARIF(t *testing.T, data []byte) (rules map[string][]string, results map[string]map[string]string) {
	t.Helper()
	var log struct {
		Version string `json:"version"`
		Runs    []struct {
			Tool struct {
				Driver struct {
					Rules []struct {
						ID         string `json:"id"`
						Properties struct {
							Tags []string `json:"tags"`
						} `json:"properties"`
					} `json:"rules"`
				} `json:"driver"`
			} `json:"tool"`
			Results []struct {
				RuleID              string            `json:"ruleId"`
				Properties          map[string]string `json:"properties"`
				PartialFingerprints map[string]string `json:"partialFingerprints"`
				Message             struct {
					Text string `json:"text"`
				} `json:"message"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(data, &log); err != nil {
		t.Fatal(err)
	}
	if log.Version != "2.1.0" || len(log.Runs) != 1 {
		t.Fatalf("unexpected SARIF header: version=%q runs=%d", log.Version, len(log.Runs))
	}
	rules = make(map[string][]string)
	for _, rule := range log.Runs[0].Tool.Driver.Rules {
		rules[rule.ID] = rule.Properties.Tags
	}
	results = make(map[string]map[string]string)
	for _, result := range log.Runs[0].Results {
		props := result.Properties
		props["_message"] = result.Message.Text
		props["_fingerprint"] = result.PartialFingerprints["telltale/v1"]
		results[result.RuleID] = props
	}
	return rules, results
}

func TestP0ProbeCLIEndToEnd(t *testing.T) {
	binary := buildP0CLI(t)
	t.Run("fully compliant 2026-07-28", func(t *testing.T) {
		mock := newP0MockServer(t, p0Compliant, "", "")
		dir := t.TempDir()
		jsonPath := filepath.Join(dir, "report.json")
		sarifPath := filepath.Join(dir, "report.sarif")
		htmlPath := filepath.Join(dir, "report.html")
		code, stdout, stderr := runP0CLI(t, binary, p0TLSEnv(t, mock.server),
			"probe", mock.url(), "--allow-private-target", "--no-color",
			"--json", jsonPath, "--sarif", sarifPath, "--html", htmlPath)
		if code != 0 || len(stderr) != 0 {
			t.Fatalf("exit=%d stderr=%q stdout=%q", code, stderr, stdout)
		}
		if !strings.Contains(string(stdout), "era=2026-07-28") || !strings.Contains(string(stdout), "findings=0 status=pass") {
			t.Fatalf("unexpected terminal output: %q", stdout)
		}
		raw := readP0File(t, jsonPath)
		var scan model.ScanReport
		if err := json.Unmarshal(raw, &scan); err != nil {
			t.Fatal(err)
		}
		if scan.SchemaVersion != "1.3" || scan.Target.Mode != "probe" || scan.Target.Endpoint != mock.url() ||
			scan.Target.ProtocolEra != model.Era20260728 || scan.Summary.AnalysisExitCode != 0 ||
			len(scan.Findings) != 0 || !scan.Summary.CoverageComplete {
			t.Fatalf("unexpected compliant report: %s", raw)
		}
		sarif := readP0File(t, sarifPath)
		validateP0SARIF(t, sarif)
		html := readP0File(t, htmlPath)
		if bytes.Contains(bytes.ToLower(html), []byte("<script")) {
			t.Fatalf("compliant HTML contains script tag")
		}
	})

	t.Run("vulnerable 2026-07-28", func(t *testing.T) {
		tokenA := strings.Join([]string{"p0", "e2e", "principal", "a", "0123456789"}, "-")
		tokenB := strings.Join([]string{"p0", "e2e", "principal", "b", "9876543210"}, "-")
		mock := newP0MockServer(t, p0Vulnerable, tokenA, tokenB)
		dir := t.TempDir()
		jsonPath := filepath.Join(dir, "report.json")
		sarifPath := filepath.Join(dir, "report.sarif")
		htmlPath := filepath.Join(dir, "report.html")
		code, stdout, stderr := runP0CLI(t, binary, p0TLSEnv(t, mock.server),
			"probe", mock.url(), "--allow-private-target", "--no-color", "--active-conformance",
			"--token-a", tokenA, "--token-b", tokenB,
			"--json", jsonPath, "--sarif", sarifPath, "--html", htmlPath)
		if code != 1 || len(stderr) != 0 {
			t.Fatalf("exit=%d stderr=%q stdout=%q", code, stderr, stdout)
		}
		raw := readP0File(t, jsonPath)
		var scan model.ScanReport
		if err := json.Unmarshal(raw, &scan); err != nil {
			t.Fatal(err)
		}
		if scan.SchemaVersion != "1.3" || scan.Target.Mode != "probe" || scan.Target.Endpoint != mock.url() ||
			scan.Target.ProtocolEra != model.Era20260728 || scan.Summary.AnalysisExitCode != 1 ||
			len(scan.Findings) == 0 || !scan.Summary.CoverageComplete {
			t.Fatalf("unexpected vulnerable report summary=%+v target=%+v findings=%d", scan.Summary, scan.Target, len(scan.Findings))
		}
		seen := make(map[string]bool)
		for _, finding := range scan.Findings {
			seen[finding.ID] = true
			if finding.Origin != model.OriginRuntime || finding.StaticStatus != model.None ||
				finding.DynamicStatus != model.Confirmed || finding.Era != model.Era20260728 ||
				finding.NormativeLevel == "" || finding.Mappings.CheckID == "" ||
				len(finding.Mappings.CWE) == 0 || len(finding.Mappings.OWASP) == 0 ||
				len(finding.Mappings.SpecRefs) == 0 {
				t.Fatalf("unexpected finding metadata: %+v", finding)
			}
			if finding.ID == findingAuthDCRDeprecated && (finding.NormativeLevel != model.NormativeDeprecated || finding.DeprecationMilestone == "") {
				t.Fatalf("AUTH-DCR-DEPRECATED missing deprecation metadata: %+v", finding)
			}
		}
		expectedCLI := make(map[string]bool)
		for _, id := range p0CLIExpectedFindingIDs() {
			expectedCLI[id] = true
			if !seen[id] {
				t.Errorf("CLI vulnerable report missing %s", id)
			}
		}
		for id := range seen {
			if !expectedCLI[id] {
				t.Errorf("CLI vulnerable report emitted unexpected %s", id)
			}
		}
		sarif := readP0File(t, sarifPath)
		validateP0SARIF(t, sarif)
		rules, results := parseP0SARIF(t, sarif)
		for _, id := range p0CLIExpectedFindingIDs() {
			props, ok := results[id]
			if !ok {
				t.Fatalf("SARIF missing finding result %s", id)
			}
			if props["era"] != "2026-07-28" || props["check_id"] == "" || props["normative_level"] == "" ||
				props["owasp"] == "" || props["spec_refs"] == "" || props["_fingerprint"] == "" {
				t.Fatalf("SARIF result %s missing properties: %+v", id, props)
			}
			tags := rules[id]
			if !slices.Contains(tags, "era:2026-07-28") || !slices.Contains(tags, "normative:"+props["normative_level"]) {
				t.Fatalf("SARIF rule %s missing tags: %v", id, tags)
			}
		}
		html := readP0File(t, htmlPath)
		lowerHTML := bytes.ToLower(html)
		if bytes.Contains(lowerHTML, []byte("<script")) || bytes.Contains(lowerHTML, []byte("onerror=")) ||
			bytes.Contains(html, []byte("<script>alert(1)</script>")) {
			t.Fatalf("vulnerable HTML contains unescaped XSS payload")
		}
		for _, artifact := range []struct {
			name string
			data []byte
		}{
			{"stdout", stdout},
			{"json", raw},
			{"sarif", sarif},
			{"html", html},
		} {
			for _, token := range []string{tokenA, tokenB} {
				if bytes.Contains(artifact.data, []byte(token)) {
					t.Fatalf("%s leaked bearer token", artifact.name)
				}
			}
		}
	})

	t.Run("legacy 2025-11-25 auto negotiation", func(t *testing.T) {
		mock := newP0MockServer(t, p0Legacy, "", "")
		dir := t.TempDir()
		jsonPath := filepath.Join(dir, "report.json")
		code, stdout, stderr := runP0CLI(t, binary, p0TLSEnv(t, mock.server),
			"probe", mock.url(), "--allow-private-target", "--no-color", "--json", jsonPath)
		if code != 0 || len(stderr) != 0 {
			t.Fatalf("exit=%d stderr=%q stdout=%q", code, stderr, stdout)
		}
		raw := readP0File(t, jsonPath)
		var scan model.ScanReport
		if err := json.Unmarshal(raw, &scan); err != nil {
			t.Fatal(err)
		}
		if scan.SchemaVersion != "1.3" || scan.Target.ProtocolEra != model.Era20251125 ||
			scan.Summary.AnalysisExitCode != 0 || len(scan.Findings) != 0 ||
			!scan.Summary.CoverageComplete || !strings.Contains(string(stdout), "era=2025-11-25") {
			t.Fatalf("unexpected legacy report: summary=%+v target=%+v findings=%+v stdout=%q", scan.Summary, scan.Target, scan.Findings, stdout)
		}
		discover, initialize := mock.counts()
		if discover == 0 || initialize == 0 {
			t.Fatalf("legacy negotiation probes: discover=%d initialize=%d, want both", discover, initialize)
		}
	})
}

func TestP0LiveFindingClasses(t *testing.T) {
	tokenA := strings.Join([]string{"p0", "full", "principal", "a", "0123456789"}, "-")
	tokenB := strings.Join([]string{"p0", "full", "principal", "b", "9876543210"}, "-")
	mock := newP0MockServer(t, p0Vulnerable, tokenA, tokenB)
	tlsConfig := mock.server.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	result, err := Run(context.Background(), Config{
		TargetURL:            mock.url(),
		Endpoint:             mock.url(),
		Era:                  "auto",
		ActiveConformance:    true,
		AllowPrivateTarget:   true,
		TokenA:               tokenA,
		TokenB:               tokenB,
		RequestTimeout:       5 * time.Second,
		ProbeBudget:          30 * time.Second,
		TLSConfig:            tlsConfig,
		SecondaryDialContext: dialer.DialContext,
		Policy:               model.Policy{FailOn: "high"},
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	scan := result.Report
	if scan.SchemaVersion != "1.3" || scan.Target.ProtocolEra != model.Era20260728 ||
		scan.Summary.AnalysisExitCode != 1 || !scan.Summary.CoverageComplete {
		t.Fatalf("unexpected full report summary=%+v target=%+v", scan.Summary, scan.Target)
	}
	seen := make(map[string]bool)
	for _, finding := range scan.Findings {
		seen[finding.ID] = true
		entry, ok := findingCatalog[finding.ID]
		if !ok {
			t.Fatalf("finding not in catalog: %s", finding.ID)
		}
		if finding.Origin != model.OriginRuntime || finding.StaticStatus != model.None ||
			finding.DynamicStatus != model.Confirmed || finding.Era != model.Era20260728 ||
			finding.Severity != entry.Severity || finding.Mappings.CheckID != entry.CheckID ||
			finding.NormativeLevel != entry.NormativeLevel || finding.DeprecationMilestone != entry.DeprecationMilestone ||
			!slices.Equal(finding.Mappings.OWASP, sortedStrings(entry.OWASP)) ||
			!slices.Equal(finding.Mappings.SpecRefs, sortedStrings(entry.SpecRefs)) ||
			!slices.Equal(finding.Mappings.CWE, sortedStrings(entry.CWE)) ||
			len(finding.Evidence) == 0 ||
			(finding.Evidence[0].Source != model.SourceRawProbe && finding.Evidence[0].Source != model.SourceSchemaLint) ||
			len(finding.Fingerprint) != 64 {
			t.Fatalf("unexpected finding metadata for %s: %+v", finding.ID, finding)
		}
		if strings.Contains(finding.Evidence[0].Detail, tokenA) || strings.Contains(finding.Evidence[0].Detail, tokenB) {
			t.Fatalf("finding evidence leaked principal token: %+v", finding)
		}
	}
	for _, id := range p0AllLiveFindingIDs() {
		if !seen[id] {
			t.Errorf("full live run missing %s", id)
		}
	}
	if len(seen) != len(p0AllLiveFindingIDs()) {
		t.Fatalf("live finding ID set = %d (%v), want %d", len(seen), seen, len(p0AllLiveFindingIDs()))
	}

	secrets := report.RedactionSecrets{Extra: []string{tokenA, tokenB}}
	jsonData, err := report.RenderJSONWithSecrets(scan, secrets)
	if err != nil {
		t.Fatalf("render JSON: %v", err)
	}
	var reparsed model.ScanReport
	if err := json.Unmarshal(jsonData, &reparsed); err != nil {
		t.Fatalf("parse rendered JSON: %v", err)
	}
	if reparsed.SchemaVersion != "1.3" || len(reparsed.Findings) != len(scan.Findings) {
		t.Fatalf("rendered JSON mismatch: schema=%s findings=%d", reparsed.SchemaVersion, len(reparsed.Findings))
	}
	sarifData, err := report.RenderSARIFWithSecrets(scan, secrets, nil)
	if err != nil {
		t.Fatalf("render SARIF: %v", err)
	}
	validateP0SARIF(t, sarifData)
	rules, results := parseP0SARIF(t, sarifData)
	for _, id := range p0AllLiveFindingIDs() {
		if _, ok := results[id]; !ok {
			t.Fatalf("full SARIF missing result %s", id)
		}
		if _, ok := rules[id]; !ok {
			t.Fatalf("full SARIF missing rule %s", id)
		}
	}
	if props := results[findingAuthDCRDeprecated]; props["normative_level"] != "Deprecated" ||
		props["deprecation_milestone"] != "PR-2858/SEP-991" {
		t.Fatalf("SARIF AUTH-DCR-DEPRECATED metadata = %+v", props)
	}
	htmlData, err := report.RenderHTMLWithSecrets(scan, secrets)
	if err != nil {
		t.Fatalf("render HTML: %v", err)
	}
	lowerHTML := bytes.ToLower(htmlData)
	if bytes.Contains(lowerHTML, []byte("<script")) || bytes.Contains(lowerHTML, []byte("onerror=")) ||
		bytes.Contains(htmlData, []byte("<script>alert(1)</script>")) {
		t.Fatalf("rendered HTML contains unescaped XSS payload")
	}
	for _, artifact := range [][]byte{jsonData, sarifData, htmlData} {
		for _, token := range []string{tokenA, tokenB} {
			if bytes.Contains(artifact, []byte(token)) {
				t.Fatalf("rendered artifact leaked bearer token")
			}
		}
	}
}
