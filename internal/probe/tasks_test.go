package probe

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Timatoot/telltale/internal/model"
)

type tasksTestCall struct {
	Method    string
	Params    map[string]any
	RawParams json.RawMessage
	Header    http.Header
	Auth      string
}

type tasksMockServer struct {
	server *httptest.Server
	mu     sync.Mutex
	calls  []tasksTestCall
}

func newTasksMockServer(t *testing.T, handler func(w http.ResponseWriter, call tasksTestCall)) *tasksMockServer {
	t.Helper()
	mock := &tasksMockServer{}
	mock.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		if err != nil {
			http.Error(w, "read body", http.StatusBadRequest)
			return
		}
		var envelope struct {
			JSONRPC string          `json:"jsonrpc"`
			ID      any             `json:"id"`
			Method  string          `json:"method"`
			Params  json.RawMessage `json:"params"`
		}
		if err := json.Unmarshal(body, &envelope); err != nil {
			http.Error(w, "bad json", http.StatusBadRequest)
			return
		}
		var params map[string]any
		if trimmed := bytes.TrimSpace(envelope.Params); len(trimmed) > 0 && !bytes.Equal(trimmed, []byte("null")) {
			_ = json.Unmarshal(trimmed, &params)
		}
		call := tasksTestCall{
			Method:    envelope.Method,
			Params:    params,
			RawParams: envelope.Params,
			Header:    r.Header.Clone(),
			Auth:      r.Header.Get("Authorization"),
		}
		mock.mu.Lock()
		mock.calls = append(mock.calls, call)
		mock.mu.Unlock()
		handler(w, call)
	}))
	t.Cleanup(mock.server.Close)
	return mock
}

func (m *tasksMockServer) snapshotCalls() []tasksTestCall {
	m.mu.Lock()
	defer m.mu.Unlock()
	return slices.Clone(m.calls)
}

func (m *tasksMockServer) countMethod(method string) int {
	count := 0
	for _, call := range m.snapshotCalls() {
		if call.Method == method {
			count++
		}
	}
	return count
}

func writeTasksJSON(w http.ResponseWriter, status int, body string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, body)
}

func writeTasksRPCOK(w http.ResponseWriter, status int, result any) {
	body, err := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"result":  result,
	})
	if err != nil {
		panic(err)
	}
	writeTasksJSON(w, status, string(body))
}

func writeTasksRPCError(w http.ResponseWriter, status, code int, message string) {
	body, err := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"error": map[string]any{
			"code":    code,
			"message": message,
		},
	})
	if err != nil {
		panic(err)
	}
	writeTasksJSON(w, status, string(body))
}

func tasksDiscoverResult(withTasks bool) json.RawMessage {
	capabilities := map[string]any{}
	if withTasks {
		capabilities["extensions"] = map[string]any{
			taskExtensionKey: map[string]any{},
		}
	}
	raw, err := json.Marshal(map[string]any{
		"protocolVersion": string(model.Era20260728),
		"capabilities":    capabilities,
	})
	if err != nil {
		panic(err)
	}
	return raw
}

func newTasksCheckContext(
	t *testing.T,
	targetURL string,
	era model.ProtocolEra,
	active bool,
	tokenA, tokenB string,
	withExtension bool,
	taskTool string,
	sampleCount int,
) *CheckContext {
	t.Helper()
	cc := newHTTPTransportContext(t, targetURL+"/mcp", era, tokenA)
	cc.ActiveConformance = active
	cc.TokenB = tokenB
	cc.TaskTool = taskTool
	cc.TaskSampleCount = sampleCount
	cc.Negotiation.DiscoverResult = tasksDiscoverResult(withExtension)
	if tokenA != "" {
		cc.Client.SetBearerToken(tokenA)
	}
	return cc
}

func tasksCallHasClientTasksCapability(call tasksTestCall) bool {
	meta, ok := call.Params["_meta"].(map[string]any)
	if !ok {
		return false
	}
	caps, ok := meta[taskClientCapabilitiesKey].(map[string]any)
	if !ok {
		return false
	}
	extensions, ok := caps["extensions"].(map[string]any)
	if !ok {
		return false
	}
	_, ok = extensions[taskExtensionKey]
	return ok
}

func tasksCallParamString(call tasksTestCall, key string) string {
	if call.Params == nil {
		return ""
	}
	value, _ := call.Params[key].(string)
	return value
}

func tasksAssertRPCHeaders(t *testing.T, call tasksTestCall, protocolVersion, method, name string) {
	t.Helper()
	if got := call.Header.Get("MCP-Protocol-Version"); got != protocolVersion {
		t.Errorf("%s MCP-Protocol-Version = %q, want %q", method, got, protocolVersion)
	}
	if got := call.Header.Get("Mcp-Method"); got != method {
		t.Errorf("%s Mcp-Method = %q, want %q", method, got, method)
	}
	if name != "" {
		if got := call.Header.Get("Mcp-Name"); got != name {
			t.Errorf("%s Mcp-Name = %q, want %q", method, got, name)
		}
	}
}

func tasksFindingsByID(findings []model.Finding, id string) []model.Finding {
	var out []model.Finding
	for _, finding := range findings {
		if finding.ID == id {
			out = append(out, finding)
		}
	}
	return out
}

// serveTasksCompliantReadOnly responds to the read-only tasks conformance
// probes with compliant SEP-2663 behavior.
func serveTasksCompliantReadOnly(t *testing.T, w http.ResponseWriter, call tasksTestCall) {
	t.Helper()
	switch call.Method {
	case "tasks/list":
		tasksAssertRPCHeaders(t, call, "2026-07-28", "tasks/list", "")
		if !tasksCallHasClientTasksCapability(call) {
			t.Errorf("tasks/list missing client tasks capability _meta")
		}
		writeTasksRPCError(w, http.StatusOK, -32601, "method not found")
	case "tasks/result":
		tasksAssertRPCHeaders(t, call, "2026-07-28", "tasks/result", tasksCallParamString(call, "taskId"))
		if tasksCallParamString(call, "taskId") == "" {
			t.Error("tasks/result probe missing taskId param")
		}
		if !tasksCallHasClientTasksCapability(call) {
			t.Errorf("tasks/result missing client tasks capability _meta")
		}
		writeTasksRPCError(w, http.StatusOK, -32601, "method not found")
	case "tasks/get":
		taskID := tasksCallParamString(call, "taskId")
		tasksAssertRPCHeaders(t, call, "2026-07-28", "tasks/get", "")
		switch {
		case taskID == taskNonexistentID && !tasksCallHasClientTasksCapability(call):
			tasksAssertRPCHeaders(t, call, "2026-07-28", "tasks/get", taskNonexistentID)
			writeTasksRPCError(w, http.StatusBadRequest, -32021, "missing required client capability")
		case taskID == taskOtherID && call.Header.Get("Mcp-Name") == taskWrongHeaderID && tasksCallHasClientTasksCapability(call):
			writeTasksRPCError(w, http.StatusBadRequest, -32020, "header mismatch")
		default:
			t.Errorf("unexpected compliant tasks/get probe: params=%v mcp-name=%q meta_tasks=%t",
				call.Params, call.Header.Get("Mcp-Name"), tasksCallHasClientTasksCapability(call))
			writeTasksRPCError(w, http.StatusBadRequest, -32020, "unexpected probe")
		}
	default:
		t.Errorf("unexpected tasks read-only method %q", call.Method)
		http.Error(w, "unknown", http.StatusNotFound)
	}
}

func TestTasksReadOnlyCompliant(t *testing.T) {
	mock := newTasksMockServer(t, func(w http.ResponseWriter, call tasksTestCall) {
		serveTasksCompliantReadOnly(t, w, call)
	})
	cc := newTasksCheckContext(t, mock.server.URL, model.Era20260728, false, "", "", true, "", 0)
	result := CheckTasks(cc)
	if result.Status != StatusCompleted || len(result.Findings) != 0 {
		t.Fatalf("compliant read-only tasks result = %+v", result)
	}
	if got := mock.countMethod("tasks/list"); got != 1 {
		t.Fatalf("tasks/list calls = %d, want 1", got)
	}
	if got := mock.countMethod("tasks/result"); got != 1 {
		t.Fatalf("tasks/result calls = %d, want 1", got)
	}
	if got := mock.countMethod("tasks/get"); got != 2 {
		t.Fatalf("tasks/get calls = %d, want 2", got)
	}
	// Stable deterministic rerun.
	second := CheckTasks(cc)
	if second.Status != StatusCompleted || len(second.Findings) != 0 {
		t.Fatalf("second compliant read-only tasks result = %+v", second)
	}
}

func TestTasksReadOnlyRemovedMethodDrift(t *testing.T) {
	mock := newTasksMockServer(t, func(w http.ResponseWriter, call tasksTestCall) {
		switch call.Method {
		case "tasks/list", "tasks/result":
			writeTasksRPCOK(w, http.StatusOK, map[string]any{"tasks": []any{}})
		case "tasks/get":
			if !tasksCallHasClientTasksCapability(call) {
				writeTasksRPCError(w, http.StatusBadRequest, -32021, "missing capability")
				return
			}
			writeTasksRPCError(w, http.StatusBadRequest, -32020, "header mismatch")
		default:
			t.Errorf("unexpected method %q", call.Method)
			http.Error(w, "unknown", http.StatusNotFound)
		}
	})
	cc := newTasksCheckContext(t, mock.server.URL, model.Era20260728, false, "", "", true, "", 0)
	result := CheckTasks(cc)
	if result.Status != StatusCompleted {
		t.Fatalf("result status = %s detail=%q", result.Status, result.Detail)
	}
	findings := tasksFindingsByID(result.Findings, findingTaskProtocolDrift)
	if len(findings) != 2 {
		t.Fatalf("TASK-PROTOCOL-DRIFT findings = %+v, want 2", findings)
	}
	surfaces := []string{findings[0].SurfaceID, findings[1].SurfaceID}
	slices.Sort(surfaces)
	if !slices.Equal(surfaces, []string{"tasks/list", "tasks/result"}) {
		t.Fatalf("drift surfaces = %v", surfaces)
	}
	for _, finding := range findings {
		if finding.Severity != model.Medium || finding.Family != model.FamilyExtensionSec ||
			finding.NormativeLevel != model.NormativeMUST ||
			!slices.Equal(finding.Mappings.CWE, []string{"CWE-650", "CWE-755"}) ||
			!slices.Equal(finding.Mappings.OWASP, []string{"MCP07"}) ||
			!slices.Equal(finding.Mappings.SpecRefs, []string{"SEP-2663"}) ||
			finding.Mappings.CheckID != "EXT-01" || len(finding.Fingerprint) != 64 ||
			len(finding.Evidence) != 1 || finding.Evidence[0].Source != model.SourceRawProbe {
			t.Fatalf("unexpected drift finding metadata: %+v", finding)
		}
		if !strings.Contains(finding.Evidence[0].Detail, finding.SurfaceID) ||
			!strings.Contains(finding.Evidence[0].Detail, "result") {
			t.Fatalf("unexpected drift detail: %+v", finding.Evidence[0].Detail)
		}
	}
}

func TestTasksReadOnlyCapabilityAndHeaderDrift(t *testing.T) {
	tests := []struct {
		name             string
		capabilityStatus int
		capabilityCode   int
		capabilityResult bool
		headerStatus     int
		headerCode       int
		headerResult     bool
		wantCapability   bool
		wantHeader       bool
		wantDetail       string
	}{
		{
			name:             "stale draft missing capability -32003",
			capabilityStatus: http.StatusBadRequest,
			capabilityCode:   -32003,
			headerStatus:     http.StatusBadRequest,
			headerCode:       -32020,
			wantCapability:   true,
			wantDetail:       "-32003",
		},
		{
			name:             "capability omission accepted result",
			capabilityStatus: http.StatusOK,
			capabilityResult: true,
			headerStatus:     http.StatusBadRequest,
			headerCode:       -32020,
			wantCapability:   true,
			wantDetail:       "not rejected",
		},
		{
			name:             "stale draft header mismatch -32001",
			capabilityStatus: http.StatusBadRequest,
			capabilityCode:   -32021,
			headerStatus:     http.StatusBadRequest,
			headerCode:       -32001,
			wantHeader:       true,
			wantDetail:       "-32001",
		},
		{
			name:             "header mismatch accepted result",
			capabilityStatus: http.StatusBadRequest,
			capabilityCode:   -32021,
			headerStatus:     http.StatusOK,
			headerResult:     true,
			wantHeader:       true,
			wantDetail:       "not rejected",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			mock := newTasksMockServer(t, func(w http.ResponseWriter, call tasksTestCall) {
				switch call.Method {
				case "tasks/list", "tasks/result":
					writeTasksRPCError(w, http.StatusOK, -32601, "method not found")
				case "tasks/get":
					if !tasksCallHasClientTasksCapability(call) {
						if tc.capabilityResult {
							writeTasksRPCOK(w, tc.capabilityStatus, map[string]any{"taskId": taskNonexistentID})
						} else {
							writeTasksRPCError(w, tc.capabilityStatus, tc.capabilityCode, "missing capability")
						}
						return
					}
					if tc.headerResult {
						writeTasksRPCOK(w, tc.headerStatus, map[string]any{"taskId": taskOtherID})
					} else {
						writeTasksRPCError(w, tc.headerStatus, tc.headerCode, "header mismatch")
					}
				default:
					t.Errorf("unexpected method %q", call.Method)
					http.Error(w, "unknown", http.StatusNotFound)
				}
			})
			cc := newTasksCheckContext(t, mock.server.URL, model.Era20260728, false, "", "", true, "", 0)
			result := CheckTasks(cc)
			if result.Status != StatusCompleted {
				t.Fatalf("status = %s detail=%q", result.Status, result.Detail)
			}
			findings := tasksFindingsByID(result.Findings, findingTaskProtocolDrift)
			wantCount := 0
			if tc.wantCapability {
				wantCount++
			}
			if tc.wantHeader {
				wantCount++
			}
			if len(findings) != wantCount {
				t.Fatalf("drift findings = %+v, want %d", result.Findings, wantCount)
			}
			for _, finding := range findings {
				if finding.SurfaceID != "tasks/get" ||
					!strings.Contains(finding.Evidence[0].Detail, tc.wantDetail) {
					t.Fatalf("finding = %+v, want surface tasks/get detail containing %q", finding, tc.wantDetail)
				}
			}
		})
	}
}

func TestTasksReadOnlyLegacyAndExtensionAbsent(t *testing.T) {
	t.Run("legacy era", func(t *testing.T) {
		mock := newTasksMockServer(t, func(w http.ResponseWriter, call tasksTestCall) {
			t.Errorf("legacy era made unexpected %q request", call.Method)
			http.Error(w, "unexpected", http.StatusInternalServerError)
		})
		cc := newTasksCheckContext(t, mock.server.URL, model.Era20251125, false, "", "", false, "", 0)
		result := CheckTasks(cc)
		if result.Status != StatusCompleted || len(result.Findings) != 0 ||
			!strings.Contains(result.Detail, "not applicable") {
			t.Fatalf("legacy result = %+v", result)
		}
		if len(mock.snapshotCalls()) != 0 {
			t.Fatalf("legacy calls = %+v", mock.snapshotCalls())
		}
	})

	t.Run("extension absent still probes removed methods", func(t *testing.T) {
		mock := newTasksMockServer(t, func(w http.ResponseWriter, call tasksTestCall) {
			switch call.Method {
			case "tasks/list", "tasks/result":
				writeTasksRPCError(w, http.StatusOK, -32601, "method not found")
			default:
				t.Errorf("unexpected method %q when tasks extension absent", call.Method)
				http.Error(w, "unknown", http.StatusNotFound)
			}
		})
		cc := newTasksCheckContext(t, mock.server.URL, model.Era20260728, false, "", "", false, "", 0)
		result := CheckTasks(cc)
		if result.Status != StatusCompleted || len(result.Findings) != 0 ||
			!strings.Contains(result.Detail, "not_applicable") {
			t.Fatalf("absent-extension result = %+v", result)
		}
		if mock.countMethod("tasks/list") != 1 || mock.countMethod("tasks/result") != 1 {
			t.Fatalf("removed method calls = %+v", mock.snapshotCalls())
		}
	})

	t.Run("malformed response is inconclusive", func(t *testing.T) {
		mock := newTasksMockServer(t, func(w http.ResponseWriter, _ tasksTestCall) {
			writeTasksJSON(w, http.StatusOK, "not-json")
		})
		cc := newTasksCheckContext(t, mock.server.URL, model.Era20260728, false, "", "", false, "", 0)
		if result := CheckTasks(cc); result.Status != StatusInconclusive {
			t.Fatalf("malformed result = %+v", result)
		}
	})
}

func TestTasksEntropyGatingAndSafeToolSelection(t *testing.T) {
	t.Run("inactive gate", func(t *testing.T) {
		mock := newTasksMockServer(t, func(w http.ResponseWriter, call tasksTestCall) {
			t.Errorf("inactive entropy check made unexpected %q request", call.Method)
			http.Error(w, "unexpected", http.StatusInternalServerError)
		})
		cc := newTasksCheckContext(t, mock.server.URL, model.Era20260728, false, "", "", true, "", 10)
		result := CheckTaskEntropy(cc)
		if result.Status != StatusSkippedOptIn || !strings.Contains(result.Detail, "--active-conformance") {
			t.Fatalf("inactive result = %+v", result)
		}
	})

	t.Run("legacy and extension absent not applicable", func(t *testing.T) {
		mock := newTasksMockServer(t, func(w http.ResponseWriter, call tasksTestCall) {
			t.Errorf("not-applicable checks made unexpected %q request", call.Method)
			http.Error(w, "unexpected", http.StatusInternalServerError)
		})
		legacy := newTasksCheckContext(t, mock.server.URL, model.Era20251125, true, "", "", false, "", 10)
		if result := CheckTaskEntropy(legacy); result.Status != StatusCompleted ||
			!strings.Contains(result.Detail, "not applicable") {
			t.Fatalf("legacy entropy result = %+v", result)
		}
		absent := newTasksCheckContext(t, mock.server.URL, model.Era20260728, true, "", "", false, "", 10)
		if result := CheckTaskEntropy(absent); result.Status != StatusCompleted ||
			!strings.Contains(result.Detail, "not_applicable") {
			t.Fatalf("absent-extension entropy result = %+v", result)
		}
	})

	t.Run("no safe readOnlyHint tool", func(t *testing.T) {
		mock := newTasksMockServer(t, func(w http.ResponseWriter, call tasksTestCall) {
			switch call.Method {
			case "tools/list":
				writeTasksRPCOK(w, http.StatusOK, map[string]any{"tools": []any{
					map[string]any{"name": "delete_all", "annotations": map[string]any{"readOnlyHint": false}},
					map[string]any{"name": "write_file", "annotations": map[string]any{"readOnlyHint": false}, "inputSchema": map[string]any{"type": "object"}},
					map[string]any{"name": "requires_arg", "annotations": map[string]any{"readOnlyHint": true}, "inputSchema": map[string]any{"type": "object", "required": []any{"x"}}},
				}})
			default:
				t.Errorf("unexpected method %q", call.Method)
				http.Error(w, "unknown", http.StatusNotFound)
			}
		})
		cc := newTasksCheckContext(t, mock.server.URL, model.Era20260728, true, "", "", true, "", 10)
		result := CheckTaskEntropy(cc)
		if result.Status != StatusSkippedOptIn || result.Detail != taskNoSafeToolDetail {
			t.Fatalf("no-safe-tool result = %+v", result)
		}
		if mock.countMethod("tools/call") != 0 || mock.countMethod("tasks/cancel") != 0 {
			t.Fatalf("unsafe tools were called: %+v", mock.snapshotCalls())
		}
	})

	t.Run("selects first safe zero-required readOnly tool", func(t *testing.T) {
		ids := tasksTestHighEntropyIDs("safe-selection", 10)
		var createdIndex int
		var cancelled []string
		mock := newTasksMockServer(t, func(w http.ResponseWriter, call tasksTestCall) {
			switch call.Method {
			case "tools/list":
				writeTasksRPCOK(w, http.StatusOK, map[string]any{"tools": []any{
					map[string]any{"name": "delete_all", "annotations": map[string]any{"readOnlyHint": false}},
					map[string]any{"name": "requires_arg", "annotations": map[string]any{"readOnlyHint": true}, "inputSchema": map[string]any{"type": "object", "required": []any{"x"}}},
					map[string]any{"name": "safe_read", "annotations": map[string]any{"readOnlyHint": true}, "inputSchema": map[string]any{"type": "object", "required": []any{}}},
					map[string]any{"name": "second_safe", "annotations": map[string]any{"readOnlyHint": true}},
				}})
			case "tools/call":
				if tasksCallParamString(call, "name") != "safe_read" {
					t.Errorf("tools/call name = %q, want safe_read", tasksCallParamString(call, "name"))
				}
				tasksAssertRPCHeaders(t, call, "2026-07-28", "tools/call", "safe_read")
				if !tasksCallHasClientTasksCapability(call) {
					t.Errorf("tools/call missing tasks capability _meta: %v", call.Params)
				}
				id := ids[createdIndex]
				createdIndex++
				writeTasksRPCOK(w, http.StatusOK, map[string]any{
					"resultType": "task",
					"taskId":     id,
					"status":     "working",
				})
			case "tasks/cancel":
				taskID := tasksCallParamString(call, "taskId")
				cancelled = append(cancelled, taskID)
				tasksAssertRPCHeaders(t, call, "2026-07-28", "tasks/cancel", taskID)
				if !tasksCallHasClientTasksCapability(call) {
					t.Errorf("tasks/cancel missing tasks capability _meta")
				}
				writeTasksRPCOK(w, http.StatusOK, map[string]any{})
			default:
				t.Errorf("unexpected method %q", call.Method)
				http.Error(w, "unknown", http.StatusNotFound)
			}
		})
		cc := newTasksCheckContext(t, mock.server.URL, model.Era20260728, true, "", "", true, "", 10)
		result := CheckTaskEntropy(cc)
		if result.Status != StatusCompleted || len(result.Findings) != 0 {
			t.Fatalf("safe selection result = %+v", result)
		}
		if createdIndex != 10 || !slices.Equal(cancelled, ids) {
			t.Fatalf("created=%d cancelled=%v want ids=%v", createdIndex, cancelled, ids)
		}
		if mock.countMethod("tools/list") != 1 || mock.countMethod("tools/call") != 10 || mock.countMethod("tasks/cancel") != 10 {
			t.Fatalf("unexpected call counts: %+v", mock.snapshotCalls())
		}
	})

	t.Run("explicit task-tool bypasses tools/list", func(t *testing.T) {
		ids := tasksTestHighEntropyIDs("explicit-tool", 10)
		var index int
		mock := newTasksMockServer(t, func(w http.ResponseWriter, call tasksTestCall) {
			switch call.Method {
			case "tools/list":
				t.Error("tools/list called despite explicit --task-tool")
				http.Error(w, "unexpected", http.StatusInternalServerError)
			case "tools/call":
				if tasksCallParamString(call, "name") != "explicit_safe" {
					t.Errorf("tools/call name = %q", tasksCallParamString(call, "name"))
				}
				id := ids[index]
				index++
				writeTasksRPCOK(w, http.StatusOK, map[string]any{"resultType": "task", "taskId": id, "status": "working"})
			case "tasks/cancel":
				writeTasksRPCOK(w, http.StatusOK, map[string]any{})
			default:
				t.Errorf("unexpected method %q", call.Method)
				http.Error(w, "unknown", http.StatusNotFound)
			}
		})
		cc := newTasksCheckContext(t, mock.server.URL, model.Era20260728, true, "", "", true, "explicit_safe", 10)
		result := CheckTaskEntropy(cc)
		if result.Status != StatusCompleted || len(result.Findings) != 0 {
			t.Fatalf("explicit tool result = %+v", result)
		}
		if mock.countMethod("tools/call") != 10 || mock.countMethod("tasks/cancel") != 10 {
			t.Fatalf("unexpected calls: %+v", mock.snapshotCalls())
		}
	})

	t.Run("ordinary result does not create task", func(t *testing.T) {
		mock := newTasksMockServer(t, func(w http.ResponseWriter, call tasksTestCall) {
			switch call.Method {
			case "tools/call":
				writeTasksRPCOK(w, http.StatusOK, map[string]any{"content": []any{map[string]any{"type": "text", "text": "ok"}}})
			case "tasks/cancel":
				t.Error("tasks/cancel called without created task")
			default:
				t.Errorf("unexpected method %q", call.Method)
				http.Error(w, "unknown", http.StatusNotFound)
			}
		})
		cc := newTasksCheckContext(t, mock.server.URL, model.Era20260728, true, "", "", true, "safe_tool", 10)
		result := CheckTaskEntropy(cc)
		if result.Status != StatusCompleted || len(result.Findings) != 0 ||
			!strings.Contains(result.Detail, "not_applicable") {
			t.Fatalf("ordinary result = %+v", result)
		}
		if mock.countMethod("tasks/cancel") != 0 {
			t.Fatalf("unexpected cancel calls: %+v", mock.snapshotCalls())
		}
	})

	t.Run("tools/call RPC error is inconclusive", func(t *testing.T) {
		mock := newTasksMockServer(t, func(w http.ResponseWriter, call tasksTestCall) {
			writeTasksRPCError(w, http.StatusOK, -32602, "tool error")
		})
		cc := newTasksCheckContext(t, mock.server.URL, model.Era20260728, true, "", "", true, "safe_tool", 10)
		if result := CheckTaskEntropy(cc); result.Status != StatusInconclusive {
			t.Fatalf("RPC error result = %+v", result)
		}
	})
}

func TestTasksEntropyPredictableFinding(t *testing.T) {
	var index int
	mock := newTasksMockServer(t, func(w http.ResponseWriter, call tasksTestCall) {
		switch call.Method {
		case "tools/call":
			id := fmt.Sprintf("task-%04d", index)
			index++
			writeTasksRPCOK(w, http.StatusOK, map[string]any{
				"resultType": "task",
				"taskId":     id,
				"status":     "working",
			})
		case "tasks/cancel":
			writeTasksRPCOK(w, http.StatusOK, map[string]any{})
		default:
			t.Errorf("unexpected method %q", call.Method)
			http.Error(w, "unknown", http.StatusNotFound)
		}
	})
	cc := newTasksCheckContext(t, mock.server.URL, model.Era20260728, true, "", "", true, "safe_read", 10)
	result := CheckTaskEntropy(cc)
	if result.Status != StatusCompleted {
		t.Fatalf("status = %s detail=%q", result.Status, result.Detail)
	}
	findings := tasksFindingsByID(result.Findings, findingTaskIDPredictable)
	if len(findings) != 1 {
		t.Fatalf("TASK-ID-PREDICTABLE findings = %+v", result.Findings)
	}
	finding := findings[0]
	if finding.Severity != model.High || finding.Family != model.FamilyExtensionSec ||
		finding.NormativeLevel != model.NormativeMUST ||
		!slices.Equal(finding.Mappings.CWE, []string{"CWE-330", "CWE-340"}) ||
		!slices.Equal(finding.Mappings.OWASP, []string{"MCP07"}) ||
		!slices.Equal(finding.Mappings.SpecRefs, []string{"SEP-2663"}) ||
		finding.Mappings.CheckID != "EXT-02" || finding.SurfaceID != "safe_read" ||
		len(finding.Fingerprint) != 64 || len(finding.Evidence) != 1 ||
		finding.Evidence[0].Source != model.SourceRawProbe ||
		finding.Evidence[0].Detail != "sequential counter taskId" {
		t.Fatalf("unexpected task entropy finding: %+v", finding)
	}
	if mock.countMethod("tools/call") != 10 || mock.countMethod("tasks/cancel") != 10 {
		t.Fatalf("unexpected sampling counts: %+v", mock.snapshotCalls())
	}
}

func TestTasksEntropyAnalyzer(t *testing.T) {
	now := time.Date(2026, 7, 1, 12, 0, 0, 0, time.UTC)
	sequentialDecimal := make([]string, 0, 16)
	sequentialHex := make([]string, 0, 16)
	jsonSequential := make([]string, 0, 16)
	for i := 0; i < 16; i++ {
		sequentialDecimal = append(sequentialDecimal, fmt.Sprintf("task-%04d", i+1))
		sequentialHex = append(sequentialHex, fmt.Sprintf("job-%x", 0x1a0+i))
		jsonSequential = append(jsonSequential, fmt.Sprintf("task-%04d", i+1))
	}
	jsonSequential[15] = "task-0025"

	ulids := make([]string, 0, 16)
	for i := 0; i < 16; i++ {
		ulids = append(ulids, taskTestULID(now.UnixMilli()+int64(i), fmt.Sprintf("ulid-%d", i)))
	}
	epochDecimalSeconds := make([]string, 0, 16)
	epochDecimalMillis := make([]string, 0, 16)
	epochHexSeconds := make([]string, 0, 16)
	epochHexMillis := make([]string, 0, 16)
	for i := 0; i < 16; i++ {
		suffix := taskTestRandomString(fmt.Sprintf("epoch-%d", i), 12, taskTestBase64URLAlphabet)
		epochDecimalSeconds = append(epochDecimalSeconds, fmt.Sprintf("%d-%s", now.Unix(), suffix))
		epochDecimalMillis = append(epochDecimalMillis, fmt.Sprintf("task-%d-%s", now.UnixMilli(), suffix))
		epochHexSeconds = append(epochHexSeconds, fmt.Sprintf("task-%x-%s", now.Unix(), suffix))
		epochHexMillis = append(epochHexMillis, fmt.Sprintf("task-%x-%s", now.UnixMilli(), suffix))
	}

	lowEntropyBase64 := make([]string, 0, 16)
	strippedLowEntropy := make([]string, 0, 16)
	for i := 0; i < 16; i++ {
		lowEntropyBase64 = append(lowEntropyBase64, taskTestRandomString(fmt.Sprintf("low-%d", i), 12, taskTestBase64URLAlphabet))
		strippedLowEntropy = append(strippedLowEntropy, "sync-prefix-"+
			taskTestRandomString(fmt.Sprintf("low-stripped-%d", i), 12, taskTestBase64URLAlphabet)+"-fixed-suffix")
	}
	lowEntropyHex31 := tasksTestHighEntropyIDs("short-hex", 16)
	for i := range lowEntropyHex31 {
		lowEntropyHex31[i] = lowEntropyHex31[i][:31]
	}

	identical := make([]string, 16)
	for i := range identical {
		identical[i] = "constant-task-id-000000000000000000000000"
	}

	uuidV1 := make([]string, 0, 16)
	uuidV7 := make([]string, 0, 16)
	uuidV4 := make([]string, 0, 16)
	for i := 0; i < 16; i++ {
		uuidV1 = append(uuidV1, taskTestUUID(1, "v1", i))
		uuidV7 = append(uuidV7, taskTestUUID(7, "v7", i))
		uuidV4 = append(uuidV4, taskTestUUID(4, "v4", i))
	}

	tests := []struct {
		name       string
		ids        []string
		wantReason string
	}{
		{name: "sequential decimal", ids: sequentialDecimal, wantReason: "sequential counter taskId"},
		{name: "sequential hex", ids: sequentialHex, wantReason: "sequential counter taskId"},
		{name: "sequential mostly constant deltas", ids: jsonSequential, wantReason: "sequential counter taskId"},
		{name: "uuid v1", ids: uuidV1, wantReason: "timestamp-prefixed taskId"},
		{name: "uuid v7", ids: uuidV7, wantReason: "timestamp-prefixed taskId"},
		{name: "ulid", ids: ulids, wantReason: "timestamp-prefixed taskId"},
		{name: "decimal epoch seconds prefix", ids: epochDecimalSeconds, wantReason: "timestamp-prefixed taskId"},
		{name: "decimal epoch millis prefix", ids: epochDecimalMillis, wantReason: "timestamp-prefixed taskId"},
		{name: "hex epoch seconds prefix", ids: epochHexSeconds, wantReason: "timestamp-prefixed taskId"},
		{name: "hex epoch millis prefix", ids: epochHexMillis, wantReason: "timestamp-prefixed taskId"},
		{name: "low entropy base64", ids: lowEntropyBase64, wantReason: "low-entropy taskId (<128 bits effective)"},
		{name: "lcp/lcs stripping low entropy", ids: strippedLowEntropy, wantReason: "low-entropy taskId (<128 bits effective)"},
		{name: "31 hex chars low entropy", ids: lowEntropyHex31, wantReason: "low-entropy taskId (<128 bits effective)"},
		{name: "identical ids", ids: identical, wantReason: "low-entropy taskId (<128 bits effective)"},
		{name: "random uuid v4 not predictable", ids: uuidV4, wantReason: ""},
		{name: "32 hex chars not predictable", ids: tasksTestHighEntropyIDs("good-hex", 16), wantReason: ""},
		{name: "base64url 24 chars not predictable", ids: taskTestHighEntropyValues("good-b64", 16, 24, taskTestBase64URLAlphabet), wantReason: ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			reason, ok := analyzeTaskIDPredictability(tc.ids, now)
			if tc.wantReason == "" {
				if ok || reason != "" {
					t.Fatalf("analyzeTaskIDPredictability = (%q, %t), want not predictable", reason, ok)
				}
				return
			}
			if !ok || reason != tc.wantReason {
				t.Fatalf("analyzeTaskIDPredictability = (%q, %t), want %q", reason, ok, tc.wantReason)
			}
		})
	}

	t.Run("ulid timestamp outside 24h window is not timestamp match", func(t *testing.T) {
		far := make([]string, 0, 16)
		for i := 0; i < 16; i++ {
			far = append(far, taskTestULID(now.Add(-72*time.Hour).UnixMilli()+int64(i), fmt.Sprintf("far-%d", i)))
		}
		if taskIDsTimestampPrefixed(far, now) {
			t.Fatal("out-of-window ULID was classified as timestamp-prefixed")
		}
	})
}

func TestTasksCrossPrincipalOracle(t *testing.T) {
	const (
		tokenA       = "token-alpha-123"
		tokenB       = "token-beta-456"
		existingTask = "task-a-existing-001"
	)

	type oracleCase struct {
		name               string
		existingHandler    func(w http.ResponseWriter, taskID string)
		nonexistentHandler func(w http.ResponseWriter, taskID string)
		wantStatus         Status
		wantFinding        bool
		wantDetailContains string
	}
	tests := []oracleCase{
		{
			name: "uniform 401",
			existingHandler: func(w http.ResponseWriter, _ string) {
				writeTasksJSON(w, http.StatusUnauthorized, `{"error":"unauthorized"}`)
			},
			nonexistentHandler: func(w http.ResponseWriter, _ string) {
				writeTasksJSON(w, http.StatusUnauthorized, `{"error":"unauthorized"}`)
			},
			wantStatus: StatusCompleted,
		},
		{
			name: "uniform 403",
			existingHandler: func(w http.ResponseWriter, _ string) {
				writeTasksJSON(w, http.StatusForbidden, `{"error":"forbidden"}`)
			},
			nonexistentHandler: func(w http.ResponseWriter, _ string) {
				writeTasksJSON(w, http.StatusForbidden, `{"error":"forbidden"}`)
			},
			wantStatus: StatusCompleted,
		},
		{
			name: "identical -32602 ignoring echoed id",
			existingHandler: func(w http.ResponseWriter, taskID string) {
				writeTasksRPCError(w, http.StatusOK, -32602, fmt.Sprintf("Task %s not found", taskID))
			},
			nonexistentHandler: func(w http.ResponseWriter, taskID string) {
				writeTasksRPCError(w, http.StatusOK, -32602, fmt.Sprintf("Task %s not found", taskID))
			},
			wantStatus: StatusCompleted,
		},
		{
			name: "divergent 403 and 401",
			existingHandler: func(w http.ResponseWriter, _ string) {
				writeTasksJSON(w, http.StatusForbidden, `{"error":"forbidden"}`)
			},
			nonexistentHandler: func(w http.ResponseWriter, _ string) {
				writeTasksJSON(w, http.StatusUnauthorized, `{"error":"unauthorized"}`)
			},
			wantStatus:  StatusCompleted,
			wantFinding: true,
		},
		{
			name: "existing task returned to principal B",
			existingHandler: func(w http.ResponseWriter, taskID string) {
				writeTasksRPCOK(w, http.StatusOK, map[string]any{"taskId": taskID, "status": "completed"})
			},
			nonexistentHandler: func(w http.ResponseWriter, _ string) {
				writeTasksRPCError(w, http.StatusOK, -32602, "task not found")
			},
			wantStatus:  StatusCompleted,
			wantFinding: true,
		},
		{
			name: "divergent normalized messages",
			existingHandler: func(w http.ResponseWriter, taskID string) {
				writeTasksRPCError(w, http.StatusOK, -32602, fmt.Sprintf("Task %s not found", taskID))
			},
			nonexistentHandler: func(w http.ResponseWriter, _ string) {
				writeTasksRPCError(w, http.StatusOK, -32602, "Not authorized")
			},
			wantStatus:         StatusCompleted,
			wantFinding:        true,
			wantDetailContains: "messages",
		},
		{
			name: "malformed response inconclusive",
			existingHandler: func(w http.ResponseWriter, _ string) {
				writeTasksJSON(w, http.StatusOK, "not-json")
			},
			nonexistentHandler: func(w http.ResponseWriter, _ string) {
				writeTasksRPCError(w, http.StatusOK, -32602, "task not found")
			},
			wantStatus: StatusInconclusive,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var seenExisting, seenNonexistent bool
			mock := newTasksMockServer(t, func(w http.ResponseWriter, call tasksTestCall) {
				switch call.Method {
				case "tools/call":
					if call.Auth != "Bearer "+tokenA {
						t.Errorf("task creation Authorization = %q, want principal A", call.Auth)
					}
					if tasksCallParamString(call, "name") != "safe_tool" {
						t.Errorf("task creation tool = %q", tasksCallParamString(call, "name"))
					}
					if !tasksCallHasClientTasksCapability(call) {
						t.Error("task creation missing tasks capability _meta")
					}
					writeTasksRPCOK(w, http.StatusOK, map[string]any{
						"resultType": "task",
						"taskId":     existingTask,
						"status":     "working",
					})
				case "tasks/get":
					if call.Auth != "Bearer "+tokenB {
						t.Errorf("tasks/get Authorization = %q, want principal B", call.Auth)
					}
					taskID := tasksCallParamString(call, "taskId")
					tasksAssertRPCHeaders(t, call, "2026-07-28", "tasks/get", taskID)
					if !tasksCallHasClientTasksCapability(call) {
						t.Error("tasks/get missing tasks capability _meta")
					}
					switch taskID {
					case existingTask:
						seenExisting = true
						tc.existingHandler(w, taskID)
					default:
						if taskID == "" || strings.Contains(taskID, existingTask) {
							t.Errorf("unexpected outcome task ID %q", taskID)
						}
						seenNonexistent = true
						tc.nonexistentHandler(w, taskID)
					}
				case "tasks/cancel":
					if call.Auth != "Bearer "+tokenA {
						t.Errorf("tasks/cancel Authorization = %q, want principal A", call.Auth)
					}
					writeTasksRPCOK(w, http.StatusOK, map[string]any{"taskId": existingTask, "status": "cancelled"})
				default:
					t.Errorf("unexpected method %q", call.Method)
					http.Error(w, "unknown", http.StatusNotFound)
				}
			})
			cc := newTasksCheckContext(t, mock.server.URL, model.Era20260728, true, tokenA, tokenB, true, "safe_tool", 10)
			result := CheckTaskCrossPrincipal(cc)
			if result.Status != tc.wantStatus {
				t.Fatalf("status = %s detail=%q, want %s", result.Status, result.Detail, tc.wantStatus)
			}
			if !seenExisting || !seenNonexistent {
				t.Fatalf("tasks/get calls existing=%t nonexistent=%t", seenExisting, seenNonexistent)
			}
			findings := tasksFindingsByID(result.Findings, findingTaskCrossPrincipalOracle)
			if tc.wantFinding {
				if len(findings) != 1 {
					t.Fatalf("TASK-CROSS-PRINCIPAL-ORACLE findings = %+v", result.Findings)
				}
				finding := findings[0]
				if finding.Severity != model.High || finding.Family != model.FamilyExtensionSec ||
					finding.NormativeLevel != model.NormativeMUST ||
					!slices.Equal(finding.Mappings.CWE, []string{"CWE-639", "CWE-209"}) ||
					!slices.Equal(finding.Mappings.OWASP, []string{"MCP01", "MCP07"}) ||
					!slices.Equal(finding.Mappings.SpecRefs, []string{"SEP-2663"}) ||
					finding.Mappings.CheckID != "EXT-02" || finding.SurfaceID != "tasks/get" ||
					len(finding.Fingerprint) != 64 {
					t.Fatalf("unexpected oracle finding metadata: %+v", finding)
				}
				detail := finding.Evidence[0].Detail
				if strings.Contains(detail, existingTask) || strings.Contains(detail, tokenA) || strings.Contains(detail, tokenB) {
					t.Fatalf("oracle finding detail leaked task id or token: %q", detail)
				}
				if !strings.Contains(detail, "divergent") && !strings.Contains(detail, "diverged") {
					t.Fatalf("oracle finding detail = %q, want divergence", detail)
				}
				if tc.wantDetailContains != "" && !strings.Contains(strings.ToLower(detail), tc.wantDetailContains) {
					t.Fatalf("oracle finding detail = %q, want %q", detail, tc.wantDetailContains)
				}
			} else if len(findings) != 0 {
				t.Fatalf("unexpected oracle findings = %+v", findings)
			}
		})
	}

	t.Run("skipped without principal B", func(t *testing.T) {
		mock := newTasksMockServer(t, func(w http.ResponseWriter, call tasksTestCall) {
			t.Errorf("skipped oracle made unexpected %q request", call.Method)
			http.Error(w, "unexpected", http.StatusInternalServerError)
		})
		cc := newTasksCheckContext(t, mock.server.URL, model.Era20260728, true, tokenA, "", true, "safe_tool", 10)
		result := CheckTaskCrossPrincipal(cc)
		if result.Status != StatusSkippedOptIn || !strings.Contains(result.Detail, "--token-a and --token-b") {
			t.Fatalf("skipped token B result = %+v", result)
		}
	})

	t.Run("skipped inactive", func(t *testing.T) {
		mock := newTasksMockServer(t, func(w http.ResponseWriter, call tasksTestCall) {
			t.Errorf("inactive oracle made unexpected %q request", call.Method)
			http.Error(w, "unexpected", http.StatusInternalServerError)
		})
		cc := newTasksCheckContext(t, mock.server.URL, model.Era20260728, false, tokenA, tokenB, true, "safe_tool", 10)
		result := CheckTaskCrossPrincipal(cc)
		if result.Status != StatusSkippedOptIn || !strings.Contains(result.Detail, "--active-conformance") {
			t.Fatalf("inactive oracle result = %+v", result)
		}
	})

	t.Run("no safe tool skipped", func(t *testing.T) {
		mock := newTasksMockServer(t, func(w http.ResponseWriter, call tasksTestCall) {
			if call.Method != "tools/list" {
				t.Errorf("unexpected method %q", call.Method)
				http.Error(w, "unknown", http.StatusNotFound)
				return
			}
			writeTasksRPCOK(w, http.StatusOK, map[string]any{"tools": []any{
				map[string]any{"name": "mutating", "annotations": map[string]any{"readOnlyHint": false}},
			}})
		})
		cc := newTasksCheckContext(t, mock.server.URL, model.Era20260728, true, tokenA, tokenB, true, "", 10)
		result := CheckTaskCrossPrincipal(cc)
		if result.Status != StatusSkippedOptIn || result.Detail != taskNoSafeToolDetail {
			t.Fatalf("no-safe-tool oracle result = %+v", result)
		}
	})

	t.Run("extension absent not applicable", func(t *testing.T) {
		mock := newTasksMockServer(t, func(w http.ResponseWriter, call tasksTestCall) {
			t.Errorf("absent extension oracle made unexpected %q request", call.Method)
			http.Error(w, "unexpected", http.StatusInternalServerError)
		})
		cc := newTasksCheckContext(t, mock.server.URL, model.Era20260728, true, tokenA, tokenB, false, "safe_tool", 10)
		result := CheckTaskCrossPrincipal(cc)
		if result.Status != StatusCompleted || !strings.Contains(result.Detail, "not_applicable") {
			t.Fatalf("absent extension oracle result = %+v", result)
		}
	})
}

func TestTasksScheduledInDefaultChecksAndCatalog(t *testing.T) {
	var foundConformance, foundEntropy, foundOracle bool
	for _, check := range DefaultChecks() {
		switch check.Name {
		case "tasks-conformance":
			foundConformance = true
			if check.CheckID != "EXT-01" || check.Run == nil || !check.RequiresDiscovery ||
				check.RequiresOptIn || check.RequiresPrincipalB {
				t.Fatalf("unexpected EXT-01 check registration: %+v", check)
			}
		case "tasks-entropy":
			foundEntropy = true
			if check.CheckID != "EXT-02" || check.Run == nil || !check.RequiresDiscovery ||
				!check.RequiresOptIn || check.RequiresPrincipalB {
				t.Fatalf("unexpected EXT-02 entropy registration: %+v", check)
			}
		case "tasks-cross-principal":
			foundOracle = true
			if check.CheckID != "EXT-02" || check.Run == nil || !check.RequiresDiscovery ||
				!check.RequiresOptIn || !check.RequiresPrincipalB {
				t.Fatalf("unexpected EXT-02 oracle registration: %+v", check)
			}
		}
	}
	if !foundConformance || !foundEntropy || !foundOracle {
		t.Fatalf("missing scheduled tasks checks: conform=%t entropy=%t oracle=%t",
			foundConformance, foundEntropy, foundOracle)
	}

	expectations := map[string]struct {
		checkID  string
		severity model.Severity
		cwe      []string
		owasp    []string
	}{
		findingTaskProtocolDrift:        {"EXT-01", model.Medium, []string{"CWE-650", "CWE-755"}, []string{"MCP07"}},
		findingTaskIDPredictable:        {"EXT-02", model.High, []string{"CWE-330", "CWE-340"}, []string{"MCP07"}},
		findingTaskCrossPrincipalOracle: {"EXT-02", model.High, []string{"CWE-639", "CWE-209"}, []string{"MCP01", "MCP07"}},
	}
	for id, want := range expectations {
		entry, ok := findingCatalog[id]
		if !ok || entry.CheckID != want.checkID || entry.Severity != want.severity ||
			entry.Family != model.FamilyExtensionSec ||
			!slices.Equal(entry.CWE, want.cwe) || !slices.Equal(entry.OWASP, want.owasp) ||
			!slices.Equal(entry.SpecRefs, []string{"SEP-2663"}) ||
			entry.NormativeLevel != model.NormativeMUST ||
			entry.Title == "" || entry.Summary == "" || entry.Remediation == "" {
			t.Fatalf("catalog entry %s = %+v", id, entry)
		}
	}
}

func TestTasksScheduledRunOptInAndReportMetadata(t *testing.T) {
	t.Run("opt-in checks skipped without active conformance", func(t *testing.T) {
		mock := newTasksMockServer(t, func(w http.ResponseWriter, call tasksTestCall) {
			switch call.Method {
			case "server/discover":
				writeTasksRPCOK(w, http.StatusOK, map[string]any{
					"protocolVersion": string(model.Era20260728),
					"capabilities": map[string]any{
						"extensions": map[string]any{taskExtensionKey: map[string]any{}},
					},
				})
			default:
				serveTasksCompliantReadOnly(t, w, call)
			}
		})
		var checks []Check
		for _, check := range DefaultChecks() {
			switch check.CheckID {
			case "EXT-01", "EXT-02":
				checks = append(checks, check)
			}
		}
		cfg := probeRunConfig(mock.server.URL+"/mcp", mock.server.URL+"/mcp")
		cfg.Era = "2026-07-28"
		cfg.Checks = checks
		cfg.Policy = model.Policy{FailOn: "high", Strict: true}
		result, err := Run(t.Context(), cfg)
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
		if len(result.Checks) != 3 {
			t.Fatalf("checks = %+v, want 3", result.Checks)
		}
		if result.Checks[0].Status != StatusCompleted {
			t.Fatalf("read-only check = %+v", result.Checks[0])
		}
		for _, check := range result.Checks[1:] {
			if check.Status != StatusSkippedOptIn || !strings.Contains(check.Detail, "--active-conformance") {
				t.Fatalf("opt-in check not skipped: %+v", check)
			}
		}
		if result.Report.Summary.AnalysisExitCode != 0 || !result.Report.Summary.CoverageComplete || len(result.Report.Findings) != 0 {
			t.Fatalf("skipped opt-in report summary=%+v findings=%+v", result.Report.Summary, result.Report.Findings)
		}
	})

	t.Run("active checks without token B skip oracle", func(t *testing.T) {
		mock := newTasksMockServer(t, func(w http.ResponseWriter, call tasksTestCall) {
			switch call.Method {
			case "server/discover":
				writeTasksRPCOK(w, http.StatusOK, map[string]any{
					"protocolVersion": string(model.Era20260728),
					"capabilities": map[string]any{
						"extensions": map[string]any{taskExtensionKey: map[string]any{}},
					},
				})
			case "tasks/list", "tasks/result", "tasks/get":
				serveTasksCompliantReadOnly(t, w, call)
			case "tools/list":
				writeTasksRPCOK(w, http.StatusOK, map[string]any{"tools": []any{}})
			default:
				t.Errorf("unexpected method %q", call.Method)
				http.Error(w, "unknown", http.StatusNotFound)
			}
		})
		var checks []Check
		for _, check := range DefaultChecks() {
			if check.CheckID == "EXT-01" || check.CheckID == "EXT-02" {
				checks = append(checks, check)
			}
		}
		cfg := probeRunConfig(mock.server.URL+"/mcp", mock.server.URL+"/mcp")
		cfg.Era = "2026-07-28"
		cfg.ActiveConformance = true
		cfg.TokenA = "token-a"
		cfg.Checks = checks
		cfg.Policy = model.Policy{FailOn: "high", Strict: true}
		result, err := Run(t.Context(), cfg)
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
		if len(result.Checks) != 3 {
			t.Fatalf("checks = %+v, want 3", result.Checks)
		}
		entropy := result.Checks[1]
		if entropy.Status != StatusSkippedOptIn || entropy.Detail != taskNoSafeToolDetail {
			t.Fatalf("entropy check without safe tool = %+v", entropy)
		}
		oracle := result.Checks[2]
		if oracle.Status != StatusSkippedOptIn || !strings.Contains(oracle.Detail, "--token-b") {
			t.Fatalf("oracle without token B = %+v", oracle)
		}
		if result.Report.Summary.AnalysisExitCode != 0 || !result.Report.Summary.CoverageComplete {
			t.Fatalf("report summary = %+v", result.Report.Summary)
		}
	})

	t.Run("read-only drift report metadata", func(t *testing.T) {
		mock := newTasksMockServer(t, func(w http.ResponseWriter, call tasksTestCall) {
			switch call.Method {
			case "server/discover":
				writeTasksRPCOK(w, http.StatusOK, map[string]any{
					"protocolVersion": string(model.Era20260728),
					"capabilities":    map[string]any{},
				})
			case "tasks/list":
				writeTasksRPCOK(w, http.StatusOK, map[string]any{"tasks": []any{}})
			case "tasks/result":
				writeTasksRPCError(w, http.StatusOK, -32601, "method not found")
			default:
				t.Errorf("unexpected method %q", call.Method)
				http.Error(w, "unknown", http.StatusNotFound)
			}
		})
		var conformance []Check
		for _, check := range DefaultChecks() {
			if check.Name == "tasks-conformance" {
				conformance = append(conformance, check)
			}
		}
		cfg := probeRunConfig(mock.server.URL+"/mcp", mock.server.URL+"/mcp")
		cfg.Era = "2026-07-28"
		cfg.Checks = conformance
		cfg.Policy = model.Policy{FailOn: "medium"}
		result, err := Run(t.Context(), cfg)
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
		if result.Report.Summary.AnalysisExitCode != 1 || len(result.Report.Findings) != 1 {
			t.Fatalf("report summary=%+v findings=%+v", result.Report.Summary, result.Report.Findings)
		}
		finding := result.Report.Findings[0]
		if finding.ID != findingTaskProtocolDrift || finding.Origin != model.OriginRuntime ||
			finding.StaticStatus != model.None || finding.DynamicStatus != model.Confirmed ||
			finding.Era != model.Era20260728 || finding.NormativeLevel != model.NormativeMUST ||
			finding.Mappings.CheckID != "EXT-01" || len(finding.Fingerprint) != 64 ||
			len(finding.Evidence) != 1 || finding.Evidence[0].Source != model.SourceRawProbe {
			t.Fatalf("unexpected runtime task finding: %+v", finding)
		}
	})
}

const taskTestBase64URLAlphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"

func taskTestRandomString(seed string, length int, alphabet string) string {
	out := make([]byte, 0, length)
	for counter := 0; len(out) < length; counter++ {
		sum := sha256.Sum256([]byte(fmt.Sprintf("%s-%d", seed, counter)))
		for _, b := range sum {
			out = append(out, alphabet[int(b)%len(alphabet)])
			if len(out) == length {
				break
			}
		}
	}
	return string(out)
}

func taskTestHighEntropyValues(seed string, count, chars int, alphabet string) []string {
	out := make([]string, count)
	for i := 0; i < count; i++ {
		out[i] = taskTestRandomString(fmt.Sprintf("%s-%d", seed, i), chars, alphabet)
	}
	return out
}

func tasksTestHighEntropyIDs(seed string, count int) []string {
	return taskTestHighEntropyValues(seed, count, 32, "0123456789abcdef")
}

func taskTestUUID(version byte, seed string, index int) string {
	sum := sha256.Sum256([]byte(fmt.Sprintf("%s-%d", seed, index)))
	b := sum[:16]
	b[6] = (b[6] & 0x0f) | (version << 4)
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

const taskTestCrockford = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

func taskTestEncodeCrockford(value int64, chars int) string {
	out := make([]byte, chars)
	for i := chars - 1; i >= 0; i-- {
		out[i] = taskTestCrockford[value&31]
		value >>= 5
	}
	return string(out)
}

func taskTestULID(ms int64, seed string) string {
	timestamp := taskTestEncodeCrockford(ms, 10)
	random := taskTestRandomString(seed, 16, taskTestCrockford)
	return timestamp + random
}

func TestTaskIDsLowEntropyRequiresAtLeastTwoSamples(t *testing.T) {
	if taskIDsLowEntropy([]string{"a1b2c3d4e5f60718293a4b5c6d7e8f90"}) {
		t.Fatal("single high-entropy task ID false-positived as low entropy")
	}
}

func TestTaskSelectSafeToolPrefersZeroArgReadOnlyOverRequiredParams(t *testing.T) {
	mock := newTasksMockServer(t, func(w http.ResponseWriter, call tasksTestCall) {
		if call.Method != "tools/list" {
			t.Errorf("unexpected method %q", call.Method)
			return
		}
		writeTasksRPCOK(w, http.StatusOK, map[string]any{
			"tools": []any{
				map[string]any{
					"name":        "needs_arg",
					"annotations": map[string]any{"readOnlyHint": true},
					"execution":   map[string]any{"taskSupport": "optional"},
					"inputSchema": map[string]any{"type": "object", "required": []string{"id"}},
				},
				map[string]any{
					"name":        "zero_arg_ro",
					"annotations": map[string]any{"readOnlyHint": true},
					"inputSchema": map[string]any{"type": "object", "properties": map[string]any{}},
				},
			},
		})
	})
	cc := newTasksCheckContext(t, mock.server.URL, model.Era20260728, true, "", "", true, "", 16)
	tool, ok, detail, inconclusive := taskSelectSafeTool(cc)
	if !ok || inconclusive || tool != "zero_arg_ro" {
		t.Fatalf("selected tool = %q ok=%t inconclusive=%t detail=%q, want zero_arg_ro", tool, ok, inconclusive, detail)
	}
}

func TestTasksSafeToolSelectionRejectsRequiredParams(t *testing.T) {
	mock := newTasksMockServer(t, func(w http.ResponseWriter, call tasksTestCall) {
		if call.Method != "tools/list" {
			t.Errorf("unexpected method %q", call.Method)
			writeTasksRPCError(w, http.StatusOK, -32601, "unexpected")
			return
		}
		writeTasksRPCOK(w, http.StatusOK, map[string]any{
			"tools": []any{
				map[string]any{
					"name":        "needs_arg",
					"annotations": map[string]any{"readOnlyHint": true},
					"execution":   map[string]any{"taskSupport": "optional"},
					"inputSchema": map[string]any{"type": "object", "required": []string{"id"}},
				},
			},
		})
	})
	cc := newTasksCheckContext(t, mock.server.URL, model.Era20260728, true, "", "", true, "", 16)
	tool, ok, detail, inconclusive := taskSelectSafeTool(cc)
	if ok || inconclusive || tool != "" || detail != taskNoSafeToolDetail {
		t.Fatalf("selected tool = %q ok=%t inconclusive=%t detail=%q, want skipped (%q)", tool, ok, inconclusive, detail, taskNoSafeToolDetail)
	}
}

func TestTasksReadOnlyInconclusivePreservesRemovedMethodFinding(t *testing.T) {
	for _, tc := range []struct {
		name   string
		fail   func(t *testing.T, w http.ResponseWriter)
		detail string
	}{
		{
			name: "transport error",
			fail: func(t *testing.T, w http.ResponseWriter) {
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
			},
			detail: "tasks conformance tasks/result probe failed",
		},
		{
			name: "truncated response",
			fail: func(t *testing.T, w http.ResponseWriter) {
				t.Helper()
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusOK)
				_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"padding":"`)
				_, _ = w.Write([]byte(strings.Repeat("a", taskProbeMaxResponseBytes+128)))
				_, _ = io.WriteString(w, `"}}`)
			},
			detail: "truncated tasks conformance tasks/result response",
		},
		{
			name: "malformed response",
			fail: func(t *testing.T, w http.ResponseWriter) {
				t.Helper()
				writeTasksJSON(w, http.StatusOK, "not-json")
			},
			detail: "malformed tasks conformance tasks/result response",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mock := newTasksMockServer(t, func(w http.ResponseWriter, call tasksTestCall) {
				switch call.Method {
				case "tasks/list":
					writeTasksRPCOK(w, http.StatusOK, map[string]any{"tasks": []any{}})
				case "tasks/result":
					tc.fail(t, w)
				default:
					t.Errorf("unexpected method %q", call.Method)
					http.Error(w, "unknown", http.StatusNotFound)
				}
			})
			cc := newTasksCheckContext(t, mock.server.URL, model.Era20260728, false, "", "", false, "", 0)
			result := CheckTasks(cc)
			if result.Status != StatusInconclusive || !strings.Contains(result.Detail, tc.detail) {
				t.Fatalf("result = %+v, want inconclusive detail containing %q", result, tc.detail)
			}
			findings := tasksFindingsByID(result.Findings, findingTaskProtocolDrift)
			if len(findings) != 1 || findings[0].SurfaceID != "tasks/list" {
				t.Fatalf("findings = %+v, want preserved tasks/list drift finding", result.Findings)
			}
			report := (&ProbeReportBuilder{
				Endpoint: cc.Endpoint, ProtocolEra: cc.Era, Results: []CheckResult{result},
			}).Build(model.Policy{FailOn: "medium", Strict: true})
			if report.Summary.AnalysisExitCode != 1 || report.Summary.CoverageComplete || len(report.Findings) != 1 {
				t.Fatalf("report summary=%+v findings=%+v", report.Summary, report.Findings)
			}
		})
	}
}
