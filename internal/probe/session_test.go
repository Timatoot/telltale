package probe

import (
	"context"
	"crypto/sha256"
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

func sessionTestDecodeRPC(t *testing.T, w http.ResponseWriter, r *http.Request) (string, bool) {
	t.Helper()
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		t.Errorf("read session test request body: %v", err)
		w.WriteHeader(http.StatusBadRequest)
		return "", false
	}
	var envelope struct {
		JSONRPC string `json:"jsonrpc"`
		ID      int    `json:"id"`
		Method  string `json:"method"`
	}
	if err := json.Unmarshal(body, &envelope); err != nil {
		t.Errorf("decode session test request: %v", err)
		w.WriteHeader(http.StatusBadRequest)
		return "", false
	}
	if envelope.JSONRPC != "2.0" || envelope.ID != 1 {
		t.Errorf("malformed JSON-RPC session test envelope: %+v", envelope)
		w.WriteHeader(http.StatusBadRequest)
		return "", false
	}
	return envelope.Method, true
}

func sessionTestWriteRPCResult(t *testing.T, w http.ResponseWriter, status int, result any) {
	t.Helper()
	body, err := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"result":  result,
	})
	if err != nil {
		t.Errorf("marshal session test result: %v", err)
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(body)
}

func sessionTestCredential(parts ...string) string {
	return strings.Join(parts, "-")
}

func sessionTestUUIDv4(seed string, index int) string {
	sum := sha256.Sum256([]byte(fmt.Sprintf("%s-%d", seed, index)))
	b := sum[:16]
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func TestSessionSecurityCatalogAndSchedule(t *testing.T) {
	if findingAuthSessionAsAuth != "AUTH-SESSION-AS-AUTH" ||
		findingAuthSessionCrossPrincipalHijack != "AUTH-SESSION-CROSS-PRINCIPAL-HIJACK" ||
		findingAuthSessionIDPredictable != "AUTH-SESSION-ID-PREDICTABLE" {
		t.Fatalf("unexpected AUTH-09 finding ID constants: %q %q %q",
			findingAuthSessionAsAuth, findingAuthSessionCrossPrincipalHijack, findingAuthSessionIDPredictable)
	}

	expectations := map[string]struct {
		severity model.Severity
		cwe      []string
		owasp    []string
	}{
		findingAuthSessionAsAuth: {
			severity: model.Critical,
			cwe:      []string{"CWE-287"},
			owasp:    []string{"MCP07"},
		},
		findingAuthSessionCrossPrincipalHijack: {
			severity: model.High,
			cwe:      []string{"CWE-639", "CWE-863"},
			owasp:    []string{"MCP01", "MCP07"},
		},
		findingAuthSessionIDPredictable: {
			severity: model.High,
			cwe:      []string{"CWE-330"},
			owasp:    []string{"MCP07"},
		},
	}
	for id, want := range expectations {
		entry, ok := findingCatalog[id]
		if !ok {
			t.Fatalf("findingCatalog missing %s", id)
		}
		if entry.CheckID != "AUTH-09" || entry.Severity != want.severity ||
			entry.Family != model.FamilyAuthSecurity ||
			!slices.Equal(entry.CWE, want.cwe) || !slices.Equal(entry.OWASP, want.owasp) ||
			!slices.Equal(entry.SpecRefs, []string{"2025-11-25"}) ||
			entry.NormativeLevel != model.NormativeMUST || entry.Era != model.Era20251125 ||
			entry.Title == "" || entry.Summary == "" || entry.Remediation == "" {
			t.Fatalf("unexpected AUTH-09 catalog entry for %s: %+v", id, entry)
		}
	}

	var scheduled *Check
	for _, candidate := range DefaultChecks() {
		if candidate.CheckID == "AUTH-09" {
			c := candidate
			scheduled = &c
		}
	}
	if scheduled == nil {
		t.Fatal("DefaultChecks missing AUTH-09")
	}
	if scheduled.Name != "oauth-session-security" || !scheduled.RequiresOptIn ||
		!scheduled.RequiresDiscovery || scheduled.Run == nil {
		t.Fatalf("unexpected AUTH-09 schedule entry: %+v", scheduled)
	}
}

func TestSessionSecurityAsAuthFinding(t *testing.T) {
	tokenA := sessionTestCredential("session", "as", "auth", "principal", "a")
	const sessionA = "session-a-stateful-0001"
	for _, tc := range []struct {
		name              string
		authRequired      bool
		wantBaselineCalls int32
	}{
		{name: "negotiation_auth_required", authRequired: true, wantBaselineCalls: 0},
		{name: "unauthenticated_baseline_401", authRequired: false, wantBaselineCalls: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var mu sync.Mutex
			sampleIndex := 0
			var baselineCalls, initCalls, deleteCalls atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodDelete {
					deleteCalls.Add(1)
					w.WriteHeader(http.StatusMethodNotAllowed)
					return
				}
				method, ok := sessionTestDecodeRPC(t, w, r)
				if !ok {
					return
				}
				auth := r.Header.Get("Authorization")
				switch method {
				case "initialize":
					initCalls.Add(1)
					if auth != "Bearer "+tokenA {
						w.WriteHeader(http.StatusUnauthorized)
						return
					}
					mu.Lock()
					index := sampleIndex
					sampleIndex++
					mu.Unlock()
					w.Header().Set("Mcp-Session-Id", sessionTestUUIDv4("as-auth-samples", index))
					sessionTestWriteRPCResult(t, w, http.StatusOK, map[string]any{
						"protocolVersion": "2025-11-25",
						"capabilities":    map[string]any{},
					})
				case "tools/list":
					if auth == "" {
						if r.Header.Get("Mcp-Session-Id") == sessionA {
							sessionTestWriteRPCResult(t, w, http.StatusOK, map[string]any{"tools": []any{}})
							return
						}
						if !tc.authRequired {
							baselineCalls.Add(1)
						}
						w.WriteHeader(http.StatusUnauthorized)
						return
					}
					if auth == "Bearer "+tokenA {
						sessionTestWriteRPCResult(t, w, http.StatusOK, map[string]any{"tools": []any{}})
						return
					}
					w.WriteHeader(http.StatusUnauthorized)
				default:
					t.Errorf("unexpected session as-auth method %q", method)
					w.WriteHeader(http.StatusNotFound)
				}
			}))
			t.Cleanup(srv.Close)

			cc := newHTTPTransportContext(t, srv.URL+"/mcp", model.Era20251125, tokenA)
			cc.ActiveConformance = true
			cc.Negotiation = rawprobe.EraNegotiation{
				Era:          model.Era20251125,
				SessionID:    sessionA,
				AuthRequired: tc.authRequired,
			}
			result := CheckSessionSecurity(cc)
			if result.Status != StatusCompleted {
				t.Fatalf("status = %s detail=%q, want completed", result.Status, result.Detail)
			}
			if len(result.Findings) != 1 {
				t.Fatalf("findings = %+v, want 1", result.Findings)
			}
			finding := result.Findings[0]
			if finding.ID != findingAuthSessionAsAuth || finding.Severity != model.Critical ||
				finding.Family != model.FamilyAuthSecurity || finding.Mappings.CheckID != "AUTH-09" ||
				!slices.Equal(finding.Mappings.CWE, []string{"CWE-287"}) ||
				!slices.Equal(finding.Mappings.OWASP, []string{"MCP07"}) ||
				!slices.Equal(finding.Mappings.SpecRefs, []string{"2025-11-25"}) ||
				finding.NormativeLevel != model.NormativeMUST ||
				finding.Era != model.Era20251125 ||
				finding.SurfaceID != sessionReadSurface || len(finding.Evidence) != 1 ||
				finding.Evidence[0].Source != model.SourceRawProbe {
				t.Fatalf("unexpected AUTH-SESSION-AS-AUTH finding metadata: %+v", finding)
			}
			detail := finding.Evidence[0].Detail
			if !strings.Contains(detail, sessionReadProbeMethod) ||
				strings.Contains(detail, tokenA) || strings.Contains(detail, sessionA) {
				t.Fatalf("unexpected AUTH-SESSION-AS-AUTH detail: %q", detail)
			}
			if want := model.ProbeFingerprint(findingAuthSessionAsAuth, cc.Endpoint, sessionReadSurface, sessionAsAuthAnchor); finding.Fingerprint != want {
				t.Fatalf("fingerprint = %q, want %q", finding.Fingerprint, want)
			}
			if baselineCalls.Load() != tc.wantBaselineCalls {
				t.Fatalf("baseline calls = %d, want %d", baselineCalls.Load(), tc.wantBaselineCalls)
			}
			if initCalls.Load() != sessionSampleCount || deleteCalls.Load() != sessionSampleCount {
				t.Fatalf("sampling traffic: init=%d delete=%d, want %d each",
					initCalls.Load(), deleteCalls.Load(), sessionSampleCount)
			}
		})
	}
}

func TestSessionSecurityCrossPrincipalHijackFinding(t *testing.T) {
	tokenA := sessionTestCredential("session", "cross", "principal", "a")
	tokenB := sessionTestCredential("session", "cross", "principal", "b")
	const (
		sessionA = "session-a-owner"
		sessionB = "session-b-independent"
	)
	var mu sync.Mutex
	deleted := map[string]int{}
	sampleIndex := 0
	var bInitCalls, hijackCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete {
			mu.Lock()
			deleted[r.Header.Get("Mcp-Session-Id")]++
			mu.Unlock()
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		method, ok := sessionTestDecodeRPC(t, w, r)
		if !ok {
			return
		}
		auth := r.Header.Get("Authorization")
		sessionID := r.Header.Get("Mcp-Session-Id")
		switch method {
		case "initialize":
			switch auth {
			case "Bearer " + tokenB:
				bInitCalls.Add(1)
				w.Header().Set("Mcp-Session-Id", sessionB)
				sessionTestWriteRPCResult(t, w, http.StatusOK, map[string]any{
					"protocolVersion": "2025-11-25",
					"capabilities":    map[string]any{},
				})
			case "Bearer " + tokenA:
				mu.Lock()
				index := sampleIndex
				sampleIndex++
				mu.Unlock()
				w.Header().Set("Mcp-Session-Id", sessionTestUUIDv4("cross-samples", index))
				sessionTestWriteRPCResult(t, w, http.StatusOK, map[string]any{
					"protocolVersion": "2025-11-25",
					"capabilities":    map[string]any{},
				})
			default:
				w.WriteHeader(http.StatusUnauthorized)
			}
		case "tools/list":
			switch auth {
			case "":
				w.WriteHeader(http.StatusUnauthorized)
			case "Bearer " + tokenA:
				sessionTestWriteRPCResult(t, w, http.StatusOK, map[string]any{"tools": []any{}})
			case "Bearer " + tokenB:
				if sessionID == sessionA {
					hijackCalls.Add(1)
					sessionTestWriteRPCResult(t, w, http.StatusOK, map[string]any{"tools": []any{}})
					return
				}
				w.WriteHeader(http.StatusForbidden)
			default:
				w.WriteHeader(http.StatusUnauthorized)
			}
		default:
			t.Errorf("unexpected cross-principal session method %q", method)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)

	cc := newHTTPTransportContext(t, srv.URL+"/mcp", model.Era20251125, tokenA)
	cc.TokenB = tokenB
	cc.ActiveConformance = true
	cc.Negotiation = rawprobe.EraNegotiation{
		Era:       model.Era20251125,
		SessionID: sessionA,
	}
	result := CheckSessionSecurity(cc)
	if result.Status != StatusCompleted {
		t.Fatalf("status = %s detail=%q, want completed", result.Status, result.Detail)
	}
	if len(result.Findings) != 1 {
		t.Fatalf("findings = %+v, want 1", result.Findings)
	}
	finding := result.Findings[0]
	if finding.ID != findingAuthSessionCrossPrincipalHijack || finding.Severity != model.High ||
		finding.Family != model.FamilyAuthSecurity || finding.Mappings.CheckID != "AUTH-09" ||
		!slices.Equal(finding.Mappings.CWE, []string{"CWE-639", "CWE-863"}) ||
		!slices.Equal(finding.Mappings.OWASP, []string{"MCP01", "MCP07"}) ||
		!slices.Equal(finding.Mappings.SpecRefs, []string{"2025-11-25"}) ||
		finding.NormativeLevel != model.NormativeMUST ||
		finding.Era != model.Era20251125 ||
		finding.SurfaceID != sessionReadSurface || len(finding.Evidence) != 1 ||
		finding.Evidence[0].Source != model.SourceRawProbe {
		t.Fatalf("unexpected AUTH-SESSION-CROSS-PRINCIPAL-HIJACK finding: %+v", finding)
	}
	detail := finding.Evidence[0].Detail
	if !strings.Contains(detail, "Principal B") || !strings.Contains(detail, "Principal A") ||
		strings.Contains(detail, tokenA) || strings.Contains(detail, tokenB) ||
		strings.Contains(detail, sessionA) || strings.Contains(detail, sessionB) {
		t.Fatalf("unexpected cross-principal detail: %q", detail)
	}
	if bInitCalls.Load() != 1 || hijackCalls.Load() != 1 {
		t.Fatalf("cross-principal traffic: b_init=%d hijack_replay=%d, want 1 each",
			bInitCalls.Load(), hijackCalls.Load())
	}
	mu.Lock()
	defer mu.Unlock()
	if deleted[sessionB] != 1 || len(deleted) != sessionSampleCount+1 {
		t.Fatalf("deleted sessions = %v, want Principal B plus %d samples", deleted, sessionSampleCount)
	}
}

func TestSessionSecurityPredictableIDAndDelete405(t *testing.T) {
	tokenA := sessionTestCredential("session", "predictable", "principal", "a")
	const sessionA = "session-initial-0000"
	var mu sync.Mutex
	sequence := 0
	var initCalls, deleteCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete {
			deleteCalls.Add(1)
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		method, ok := sessionTestDecodeRPC(t, w, r)
		if !ok {
			return
		}
		switch method {
		case "initialize":
			if r.Header.Get("Authorization") != "Bearer "+tokenA {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			initCalls.Add(1)
			mu.Lock()
			index := sequence
			sequence++
			mu.Unlock()
			w.Header().Set("Mcp-Session-Id", fmt.Sprintf("sess-%04d", index))
			sessionTestWriteRPCResult(t, w, http.StatusOK, map[string]any{
				"protocolVersion": "2025-11-25",
				"capabilities":    map[string]any{},
			})
		case "tools/list":
			w.WriteHeader(http.StatusUnauthorized)
		default:
			t.Errorf("unexpected predictable session method %q", method)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)

	cc := newHTTPTransportContext(t, srv.URL+"/mcp", model.Era20251125, tokenA)
	cc.ActiveConformance = true
	cc.Negotiation = rawprobe.EraNegotiation{
		Era:          model.Era20251125,
		SessionID:    sessionA,
		AuthRequired: true,
	}
	result := CheckSessionSecurity(cc)
	if result.Status != StatusCompleted {
		t.Fatalf("status = %s detail=%q, want completed", result.Status, result.Detail)
	}
	if len(result.Findings) != 1 {
		t.Fatalf("findings = %+v, want 1", result.Findings)
	}
	finding := result.Findings[0]
	if finding.ID != findingAuthSessionIDPredictable || finding.Severity != model.High ||
		finding.Family != model.FamilyAuthSecurity || finding.Mappings.CheckID != "AUTH-09" ||
		!slices.Equal(finding.Mappings.CWE, []string{"CWE-330"}) ||
		!slices.Equal(finding.Mappings.OWASP, []string{"MCP07"}) ||
		!slices.Equal(finding.Mappings.SpecRefs, []string{"2025-11-25"}) ||
		finding.NormativeLevel != model.NormativeMUST ||
		finding.Era != model.Era20251125 ||
		finding.SurfaceID != sessionInitializeSurface || len(finding.Evidence) != 1 ||
		finding.Evidence[0].Source != model.SourceRawProbe {
		t.Fatalf("unexpected AUTH-SESSION-ID-PREDICTABLE finding: %+v", finding)
	}
	detail := finding.Evidence[0].Detail
	if !strings.Contains(detail, "sequential counter sessionId") || strings.Contains(detail, "taskId") ||
		strings.Contains(detail, "sess-") || strings.Contains(detail, tokenA) || strings.Contains(detail, sessionA) {
		t.Fatalf("unexpected predictable session detail: %q", detail)
	}
	if initCalls.Load() != sessionSampleCount || deleteCalls.Load() != sessionSampleCount {
		t.Fatalf("session sampling traffic: init=%d delete=%d, want %d each",
			initCalls.Load(), deleteCalls.Load(), sessionSampleCount)
	}
}

func TestSessionSecurityBenignBoundPrincipalAndUUIDv4(t *testing.T) {
	tokenA := sessionTestCredential("session", "benign", "principal", "a")
	tokenB := sessionTestCredential("session", "benign", "principal", "b")
	const sessionA = "session-a-benign-owner"
	var mu sync.Mutex
	owners := map[string]string{sessionA: "a"}
	sampleIndex := 0
	var deleteCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete {
			deleteCalls.Add(1)
			mu.Lock()
			delete(owners, r.Header.Get("Mcp-Session-Id"))
			mu.Unlock()
			w.WriteHeader(http.StatusNoContent)
			return
		}
		method, ok := sessionTestDecodeRPC(t, w, r)
		if !ok {
			return
		}
		principal := ""
		switch r.Header.Get("Authorization") {
		case "Bearer " + tokenA:
			principal = "a"
		case "Bearer " + tokenB:
			principal = "b"
		}
		switch method {
		case "initialize":
			if principal == "" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			mu.Lock()
			sessionID := sessionTestUUIDv4("benign-session-samples", sampleIndex)
			sampleIndex++
			owners[sessionID] = principal
			mu.Unlock()
			w.Header().Set("Mcp-Session-Id", sessionID)
			sessionTestWriteRPCResult(t, w, http.StatusOK, map[string]any{
				"protocolVersion": "2025-11-25",
				"capabilities":    map[string]any{},
			})
		case "tools/list":
			if principal == "" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			sessionID := r.Header.Get("Mcp-Session-Id")
			mu.Lock()
			owner, exists := owners[sessionID]
			mu.Unlock()
			if !exists || owner != principal {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			sessionTestWriteRPCResult(t, w, http.StatusOK, map[string]any{"tools": []any{}})
		default:
			t.Errorf("unexpected benign session method %q", method)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)

	cc := newHTTPTransportContext(t, srv.URL+"/mcp", model.Era20251125, tokenA)
	cc.TokenB = tokenB
	cc.ActiveConformance = true
	cc.Negotiation = rawprobe.EraNegotiation{
		Era:       model.Era20251125,
		SessionID: sessionA,
	}
	result := CheckSessionSecurity(cc)
	if result.Status != StatusCompleted || len(result.Findings) != 0 {
		t.Fatalf("benign session security result = %+v, want completed without findings", result)
	}
	if deleteCalls.Load() != sessionSampleCount+1 {
		t.Fatalf("delete calls = %d, want %d", deleteCalls.Load(), sessionSampleCount+1)
	}
}

func TestSessionSecurityCrossPrincipalRequiresIndependentPrincipalB(t *testing.T) {
	t.Run("invalid_principal_b_skips_replay", func(t *testing.T) {
		tokenA := sessionTestCredential("session", "independent", "principal", "a")
		tokenB := sessionTestCredential("session", "independent", "principal", "b")
		const sessionA = "session-independent-a"
		var mu sync.Mutex
		sampleIndex := 0
		var hijackCalls atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodDelete {
				w.WriteHeader(http.StatusMethodNotAllowed)
				return
			}
			method, ok := sessionTestDecodeRPC(t, w, r)
			if !ok {
				return
			}
			auth := r.Header.Get("Authorization")
			switch method {
			case "initialize":
				if auth != "Bearer "+tokenA {
					w.WriteHeader(http.StatusUnauthorized)
					return
				}
				mu.Lock()
				index := sampleIndex
				sampleIndex++
				mu.Unlock()
				w.Header().Set("Mcp-Session-Id", sessionTestUUIDv4("independent-samples", index))
				sessionTestWriteRPCResult(t, w, http.StatusOK, map[string]any{
					"protocolVersion": "2025-11-25",
					"capabilities":    map[string]any{},
				})
			case "tools/list":
				if auth == "Bearer "+tokenB && r.Header.Get("Mcp-Session-Id") == sessionA {
					hijackCalls.Add(1)
					sessionTestWriteRPCResult(t, w, http.StatusOK, map[string]any{"tools": []any{}})
					return
				}
				w.WriteHeader(http.StatusUnauthorized)
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		t.Cleanup(srv.Close)

		cc := newHTTPTransportContext(t, srv.URL+"/mcp", model.Era20251125, tokenA)
		cc.TokenB = tokenB
		cc.ActiveConformance = true
		cc.Negotiation = rawprobe.EraNegotiation{
			Era:          model.Era20251125,
			SessionID:    sessionA,
			AuthRequired: true,
		}
		result := CheckSessionSecurity(cc)
		if result.Status != StatusCompleted || len(result.Findings) != 0 {
			t.Fatalf("unverified Principal B result = %+v, want completed without findings", result)
		}
		if hijackCalls.Load() != 0 {
			t.Fatalf("cross-principal replay ran without independent Principal B verification: %d calls", hijackCalls.Load())
		}
	})

	t.Run("identical_tokens_skip_cross_principal_replay", func(t *testing.T) {
		token := sessionTestCredential("session", "identical", "bearer")
		const sessionA = "session-identical-a"
		var mu sync.Mutex
		sampleIndex := 0
		var hijackCalls atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodDelete {
				w.WriteHeader(http.StatusMethodNotAllowed)
				return
			}
			method, ok := sessionTestDecodeRPC(t, w, r)
			if !ok {
				return
			}
			auth := r.Header.Get("Authorization")
			switch method {
			case "initialize":
				if auth != "Bearer "+token {
					w.WriteHeader(http.StatusUnauthorized)
					return
				}
				mu.Lock()
				index := sampleIndex
				sampleIndex++
				mu.Unlock()
				w.Header().Set("Mcp-Session-Id", sessionTestUUIDv4("identical-samples", index))
				sessionTestWriteRPCResult(t, w, http.StatusOK, map[string]any{
					"protocolVersion": "2025-11-25",
					"capabilities":    map[string]any{},
				})
			case "tools/list":
				if auth == "Bearer "+token && r.Header.Get("Mcp-Session-Id") == sessionA {
					hijackCalls.Add(1)
					sessionTestWriteRPCResult(t, w, http.StatusOK, map[string]any{"tools": []any{}})
					return
				}
				w.WriteHeader(http.StatusUnauthorized)
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		t.Cleanup(srv.Close)

		cc := newHTTPTransportContext(t, srv.URL+"/mcp", model.Era20251125, token)
		cc.TokenB = token
		cc.ActiveConformance = true
		cc.Negotiation = rawprobe.EraNegotiation{
			Era:          model.Era20251125,
			SessionID:    sessionA,
			AuthRequired: true,
		}
		result := CheckSessionSecurity(cc)
		if result.Status != StatusCompleted || len(result.Findings) != 0 {
			t.Fatalf("identical-token result = %+v, want completed without findings", result)
		}
		if hijackCalls.Load() != 0 {
			t.Fatalf("cross-principal replay ran with identical tokens: %d calls", hijackCalls.Load())
		}
	})
}

func TestSessionSecurityInconclusivePreservesEarlierFindings(t *testing.T) {
	tokenA := sessionTestCredential("session", "preserve", "principal", "a")
	tokenB := sessionTestCredential("session", "preserve", "principal", "b")
	const sessionA = "session-preserve-owner"

	t.Run("later predictability failure preserves as-auth finding", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodDelete {
				w.WriteHeader(http.StatusMethodNotAllowed)
				return
			}
			method, ok := sessionTestDecodeRPC(t, w, r)
			if !ok {
				return
			}
			switch method {
			case "initialize":
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, "not-json")
			case "tools/list":
				if r.Header.Get("Authorization") == "" && r.Header.Get("Mcp-Session-Id") == sessionA {
					sessionTestWriteRPCResult(t, w, http.StatusOK, map[string]any{"tools": []any{}})
					return
				}
				w.WriteHeader(http.StatusUnauthorized)
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		t.Cleanup(srv.Close)

		cc := newHTTPTransportContext(t, srv.URL+"/mcp", model.Era20251125, tokenA)
		cc.ActiveConformance = true
		cc.Negotiation = rawprobe.EraNegotiation{
			Era:          model.Era20251125,
			SessionID:    sessionA,
			AuthRequired: true,
		}
		result := CheckSessionSecurity(cc)
		if result.Status != StatusInconclusive ||
			!strings.Contains(result.Detail, "predictability") ||
			len(result.Findings) != 1 || result.Findings[0].ID != findingAuthSessionAsAuth {
			t.Fatalf("later predictability failure result = %+v", result)
		}
	})

	t.Run("later cross-principal truncation preserves as-auth finding", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodDelete {
				w.WriteHeader(http.StatusMethodNotAllowed)
				return
			}
			method, ok := sessionTestDecodeRPC(t, w, r)
			if !ok {
				return
			}
			auth := r.Header.Get("Authorization")
			switch method {
			case "initialize":
				if auth != "Bearer "+tokenB {
					w.WriteHeader(http.StatusUnauthorized)
					return
				}
				sessionTestWriteRPCResult(t, w, http.StatusOK, map[string]any{
					"protocolVersion": "2025-11-25",
					"capabilities":    map[string]any{},
				})
			case "tools/list":
				if auth == "" && r.Header.Get("Mcp-Session-Id") == sessionA {
					sessionTestWriteRPCResult(t, w, http.StatusOK, map[string]any{"tools": []any{}})
					return
				}
				if auth == "Bearer "+tokenB && r.Header.Get("Mcp-Session-Id") == sessionA {
					w.Header().Set("Content-Type", "application/json")
					_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"tools":[`)
					_, _ = w.Write([]byte(strings.Repeat("a", sessionCheckMaxResponseBytes+128)))
					_, _ = io.WriteString(w, `]}}`)
					return
				}
				w.WriteHeader(http.StatusUnauthorized)
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		t.Cleanup(srv.Close)

		cc := newHTTPTransportContext(t, srv.URL+"/mcp", model.Era20251125, tokenA)
		cc.TokenB = tokenB
		cc.ActiveConformance = true
		cc.Negotiation = rawprobe.EraNegotiation{
			Era:          model.Era20251125,
			SessionID:    sessionA,
			AuthRequired: true,
		}
		result := CheckSessionSecurity(cc)
		if result.Status != StatusInconclusive ||
			!strings.Contains(result.Detail, "truncated session cross-principal") ||
			len(result.Findings) != 1 || result.Findings[0].ID != findingAuthSessionAsAuth {
			t.Fatalf("later cross-principal truncation result = %+v", result)
		}
	})
}

func TestSessionSecurityNotApplicable(t *testing.T) {
	var requests atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	t.Cleanup(srv.Close)

	cases := []struct {
		name      string
		era       model.ProtocolEra
		sessionID string
	}{
		{name: "stateless_2026_07_28", era: model.Era20260728, sessionID: "session-ignored"},
		{name: "draft_2027", era: model.Era2027Draft, sessionID: "session-ignored"},
		{name: "missing_session_id", era: model.Era20251125, sessionID: ""},
		{name: "blank_session_id", era: model.Era20251125, sessionID: "   "},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			before := requests.Load()
			cc := newHTTPTransportContext(t, srv.URL+"/mcp", tc.era, "session-not-applicable-token")
			cc.ActiveConformance = true
			cc.Negotiation = rawprobe.EraNegotiation{
				Era:       tc.era,
				SessionID: tc.sessionID,
			}
			result := CheckSessionSecurity(cc)
			if result.Status != StatusCompleted || result.Detail != sessionNotApplicableDetail ||
				len(result.Findings) != 0 {
				t.Fatalf("not-applicable result = %+v", result)
			}
			if requests.Load() != before {
				t.Fatalf("not-applicable check sent %d requests", requests.Load()-before)
			}
		})
	}
}

func TestSessionSecurityRequiresOptIn(t *testing.T) {
	var mu sync.Mutex
	initializeCalls := 0
	totalRequests := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete {
			mu.Lock()
			totalRequests++
			mu.Unlock()
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		method, ok := sessionTestDecodeRPC(t, w, r)
		if !ok {
			return
		}
		mu.Lock()
		totalRequests++
		if method == "initialize" {
			initializeCalls++
		}
		index := initializeCalls
		mu.Unlock()
		if method != "initialize" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Mcp-Session-Id", sessionTestUUIDv4("opt-in-samples", index))
		sessionTestWriteRPCResult(t, w, http.StatusOK, map[string]any{
			"protocolVersion": "2025-11-25",
			"capabilities":    map[string]any{},
		})
	}))
	t.Cleanup(srv.Close)

	cc := newHTTPTransportContext(t, srv.URL+"/mcp", model.Era20251125, "session-opt-in-token")
	cc.Negotiation = rawprobe.EraNegotiation{
		Era:          model.Era20251125,
		SessionID:    "session-opt-in-a",
		AuthRequired: true,
	}
	direct := CheckSessionSecurity(cc)
	if direct.Status != StatusSkippedOptIn || !strings.Contains(direct.Detail, "--active-conformance") ||
		len(direct.Findings) != 0 {
		t.Fatalf("direct disabled AUTH-09 result = %+v", direct)
	}
	mu.Lock()
	if totalRequests != 0 {
		t.Fatalf("direct disabled AUTH-09 sent %d requests", totalRequests)
	}
	mu.Unlock()

	var scheduled []Check
	for _, check := range DefaultChecks() {
		if check.CheckID == "AUTH-09" {
			scheduled = append(scheduled, check)
		}
	}
	if len(scheduled) != 1 {
		t.Fatalf("DefaultChecks AUTH-09 entries = %+v, want 1", scheduled)
	}
	result, err := Run(context.Background(), Config{
		TargetURL:          srv.URL + "/mcp",
		Endpoint:           srv.URL + "/mcp",
		Era:                "2025-11-25",
		AllowPrivateTarget: true,
		RequestTimeout:     2 * time.Second,
		ProbeBudget:        5 * time.Second,
		Checks:             scheduled,
		Policy:             model.Policy{FailOn: "high", Strict: true},
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(result.Checks) != 1 || result.Checks[0].Status != StatusSkippedOptIn ||
		!strings.Contains(result.Checks[0].Detail, "--active-conformance") ||
		len(result.Report.Findings) != 0 {
		t.Fatalf("scheduled disabled AUTH-09 result = %+v", result.Checks)
	}
	if result.Report.Summary.AnalysisExitCode != 0 || !result.Report.Summary.CoverageComplete {
		t.Fatalf("unscheduled opted-in check failed strict policy: %+v", result.Report.Summary)
	}
	mu.Lock()
	defer mu.Unlock()
	if initializeCalls != 1 || totalRequests != 1 {
		t.Fatalf("scheduled disabled AUTH-09 traffic: initialize=%d total=%d, want negotiation only", initializeCalls, totalRequests)
	}
}
