package probe

import (
	"bytes"
	"cmp"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/Timatoot/telltale/internal/model"
	"github.com/Timatoot/telltale/internal/rawprobe"
)

const (
	taskExtensionKey          = "io.modelcontextprotocol/tasks"
	taskClientCapabilitiesKey = "io.modelcontextprotocol/clientCapabilities"
	taskProbeMaxResponseBytes = 1 << 20
	taskMaxToolsPages         = 50
	taskNonexistentID         = "telltale-nonexistent-0000"
	taskOtherID               = "telltale-other-task-id"
	taskWrongHeaderID         = "telltale-wrong-task-id"
	taskNoSafeToolDetail      = "no safe readOnlyHint=true tool available; pass --task-tool <name>"
	taskSampleAnchor          = "tasks/sample_predictability"
	taskOracleAnchor          = "tasks/get:cross_principal_oracle"
)

var taskUUIDPattern = regexp.MustCompile(`(?i)^[0-9a-f]{8}-[0-9a-f]{4}-([17])[0-9a-f]{3}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// CheckTasks implements the read-only EXT-01 Tasks extension conformance
// checks. On 2026-07-28+ eras it probes removed 2025-11-25 methods, the
// required client capability gate, and Mcp-Name/taskId header correspondence.
func CheckTasks(cc *CheckContext) CheckResult {
	if cc == nil || cc.Client == nil {
		return CheckResult{Status: StatusInconclusive, Detail: "missing probe context"}
	}
	if cc.Era == model.Era20251125 {
		return CheckResult{Status: StatusCompleted, Detail: "tasks extension checks not applicable to 2025-11-25"}
	}

	protocolVersion := taskProtocolVersion(cc.Era)
	headers := func(method, name string) [][2]string {
		out := [][2]string{
			{"MCP-Protocol-Version", protocolVersion},
			{"Mcp-Method", method},
		}
		if name != "" {
			out = append(out, [][2]string{{"Mcp-Name", name}}...)
		}
		return out
	}

	var findings []model.Finding
	tasksAdvertised := taskExtensionAdvertised(cc)

	for _, removed := range []struct {
		method string
		params any
		name   string
	}{
		{
			method: "tasks/list",
			params: map[string]any{"_meta": taskClientMeta()},
		},
		{
			method: "tasks/result",
			params: map[string]any{"taskId": taskNonexistentID, "_meta": taskClientMeta()},
			name:   taskNonexistentID,
		},
	} {
		resp, err := taskProbeRPC(cc, cc.TokenA, removed.method, removed.params,
			headers(removed.method, removed.name), taskProbeMaxResponseBytes)
		if err != nil {
			return CheckResult{Status: StatusInconclusive, Detail: fmt.Sprintf("tasks conformance %s probe failed", removed.method)}
		}
		if resp.Truncated {
			return CheckResult{Status: StatusInconclusive, Detail: fmt.Sprintf("truncated tasks conformance %s response", removed.method)}
		}
		rpcResp, err := rawprobe.DecodeRPCResponse(resp.Body)
		if err != nil {
			return CheckResult{Status: StatusInconclusive, Detail: fmt.Sprintf("malformed tasks conformance %s response", removed.method)}
		}
		switch {
		case rpcResp.IsSuccess():
			findings = append(findings, cc.probeFinding(
				findingTaskProtocolDrift,
				removed.method,
				"removed_method",
				fmt.Sprintf("Removed 2025-11-25 method %s returned a JSON-RPC result on %s instead of JSON-RPC error %d (MethodNotFound).",
					removed.method, taskEraLabel(cc.Era), rawprobe.ErrCodeMethodNotFound),
			))
		case rpcResp.Error != nil && rpcResp.Error.Code != rawprobe.ErrCodeMethodNotFound:
			if resp.StatusCode >= 200 && resp.StatusCode < 300 {
				findings = append(findings, cc.probeFinding(
					findingTaskProtocolDrift,
					removed.method,
					"removed_method_error_code",
					fmt.Sprintf("Removed 2025-11-25 method %s returned JSON-RPC error code %d instead of %d (MethodNotFound).",
						removed.method, rpcResp.Error.Code, rawprobe.ErrCodeMethodNotFound),
				))
			}
		}
	}

	if tasksAdvertised {
		capabilityResult := taskCheckTasksGetCapability(cc, headers)
		if capabilityResult.Status != "" {
			if capabilityResult.Status == StatusInconclusive {
				return inconclusiveProbeResult(capabilityResult.Detail, append(findings, capabilityResult.Findings...))
			}
			return capabilityResult
		}
		findings = append(findings, capabilityResult.Findings...)

		headerResult := taskCheckTasksGetHeaderMismatch(cc, headers)
		if headerResult.Status != "" {
			if headerResult.Status == StatusInconclusive {
				return inconclusiveProbeResult(headerResult.Detail, append(findings, headerResult.Findings...))
			}
			return headerResult
		}
		findings = append(findings, headerResult.Findings...)
	}

	sortProbeFindings(findings)
	result := CheckResult{Status: StatusCompleted, Findings: findings}
	if !tasksAdvertised {
		result.Detail = "tasks extension not advertised; tasks/get capability and header checks not_applicable"
	}
	return result
}

func taskCheckTasksGetCapability(cc *CheckContext, headers func(string, string) [][2]string) CheckResult {
	resp, err := taskProbeRPC(cc, cc.TokenA, "tasks/get",
		map[string]any{"taskId": taskNonexistentID},
		headers("tasks/get", taskNonexistentID), taskProbeMaxResponseBytes)
	if err != nil {
		return CheckResult{Status: StatusInconclusive, Detail: "tasks/get missing-capability probe failed"}
	}
	if resp.Truncated {
		return CheckResult{Status: StatusInconclusive, Detail: "truncated tasks/get missing-capability response"}
	}
	rpcResp, err := rawprobe.DecodeRPCResponse(resp.Body)
	if err != nil {
		return CheckResult{Status: StatusInconclusive, Detail: "malformed tasks/get missing-capability response"}
	}
	if resp.StatusCode == http.StatusBadRequest && rpcResp.Error != nil &&
		rpcResp.Error.Code == rawprobe.ErrCodeMissingRequiredClientCapability {
		return CheckResult{}
	}
	detail := fmt.Sprintf("tasks/get without the client %s capability was not rejected with HTTP 400 and error %d (got HTTP %d, error code %s).",
		taskExtensionKey, rawprobe.ErrCodeMissingRequiredClientCapability, resp.StatusCode, taskErrorCodeLabel(rpcResp))
	if rpcResp.Error != nil && rpcResp.Error.Code == rawprobe.ErrCodeDraftMissingCapability {
		detail = fmt.Sprintf("tasks/get without the client %s capability returned stale draft error code %d instead of finalized error code %d.",
			taskExtensionKey, rawprobe.ErrCodeDraftMissingCapability, rawprobe.ErrCodeMissingRequiredClientCapability)
	}
	return CheckResult{Findings: []model.Finding{cc.probeFinding(
		findingTaskProtocolDrift,
		"tasks/get",
		"missing_client_capability",
		detail,
	)}}
}

func taskCheckTasksGetHeaderMismatch(cc *CheckContext, headers func(string, string) [][2]string) CheckResult {
	resp, err := taskProbeRPC(cc, cc.TokenA, "tasks/get",
		map[string]any{"taskId": taskOtherID, "_meta": taskClientMeta()},
		headers("tasks/get", taskWrongHeaderID), taskProbeMaxResponseBytes)
	if err != nil {
		return CheckResult{Status: StatusInconclusive, Detail: "tasks/get Mcp-Name mismatch probe failed"}
	}
	if resp.Truncated {
		return CheckResult{Status: StatusInconclusive, Detail: "truncated tasks/get Mcp-Name mismatch response"}
	}
	rpcResp, err := rawprobe.DecodeRPCResponse(resp.Body)
	if err != nil {
		return CheckResult{Status: StatusInconclusive, Detail: "malformed tasks/get Mcp-Name mismatch response"}
	}
	if resp.StatusCode == http.StatusBadRequest && rpcResp.Error != nil &&
		rpcResp.Error.Code == rawprobe.ErrCodeHeaderMismatch {
		return CheckResult{}
	}
	detail := fmt.Sprintf("tasks/get with Mcp-Name / taskId mismatch was not rejected with HTTP 400 and error %d (got HTTP %d, error code %s).",
		rawprobe.ErrCodeHeaderMismatch, resp.StatusCode, taskErrorCodeLabel(rpcResp))
	if rpcResp.Error != nil && rpcResp.Error.Code == rawprobe.ErrCodeDraftHeaderMismatch {
		detail = fmt.Sprintf("tasks/get with Mcp-Name / taskId mismatch returned stale draft error code %d instead of finalized error code %d.",
			rawprobe.ErrCodeDraftHeaderMismatch, rawprobe.ErrCodeHeaderMismatch)
	}
	return CheckResult{Findings: []model.Finding{cc.probeFinding(
		findingTaskProtocolDrift,
		"tasks/get",
		"header_mismatch",
		detail,
	)}}
}

// CheckTaskEntropy implements the active EXT-02 task ID entropy sampling check.
// It is strictly gated behind --active-conformance and only calls explicitly
// named or readOnlyHint=true zero-required-parameter tools (P1-RISK-05).
func CheckTaskEntropy(cc *CheckContext) CheckResult {
	if cc == nil || cc.Client == nil {
		return CheckResult{Status: StatusInconclusive, Detail: "missing probe context"}
	}
	if !cc.ActiveConformance {
		return CheckResult{Status: StatusSkippedOptIn, Detail: "requires --active-conformance"}
	}
	if cc.Era == model.Era20251125 {
		return CheckResult{Status: StatusCompleted, Detail: "tasks extension not applicable to 2025-11-25"}
	}
	if !taskExtensionAdvertised(cc) {
		return CheckResult{Status: StatusCompleted, Detail: "tasks extension not advertised; task sampling not_applicable"}
	}

	tool, ok, detail, inconclusive := taskSelectSafeTool(cc)
	if inconclusive {
		return CheckResult{Status: StatusInconclusive, Detail: detail}
	}
	if !ok {
		return CheckResult{Status: StatusSkippedOptIn, Detail: detail}
	}

	ids, failure := taskCollectTaskIDs(cc, cc.TokenA, tool, taskSampleCount(cc))
	if failure != nil {
		return *failure
	}
	if len(ids) == 0 {
		return CheckResult{Status: StatusCompleted, Detail: "server did not create tasks during sampling (not_applicable)"}
	}
	reason, predictable := analyzeIDPredictability(ids, time.Now())
	if !predictable {
		return CheckResult{Status: StatusCompleted, Detail: fmt.Sprintf("sampled %d task IDs; no predictability indicators found", len(ids))}
	}
	finding := cc.probeFinding(findingTaskIDPredictable, tool, taskSampleAnchor, reason)
	return CheckResult{Status: StatusCompleted, Findings: []model.Finding{finding}}
}

// CheckTaskCrossPrincipal implements the active EXT-02 cross-principal task
// existence-oracle check. It requires --active-conformance plus both
// --token-a and --token-b.
func CheckTaskCrossPrincipal(cc *CheckContext) CheckResult {
	if cc == nil || cc.Client == nil {
		return CheckResult{Status: StatusInconclusive, Detail: "missing probe context"}
	}
	if !cc.ActiveConformance {
		return CheckResult{Status: StatusSkippedOptIn, Detail: "requires --active-conformance"}
	}
	if cc.TokenA == "" || cc.TokenB == "" {
		return CheckResult{Status: StatusSkippedOptIn, Detail: "requires --token-a and --token-b"}
	}
	if cc.Era == model.Era20251125 {
		return CheckResult{Status: StatusCompleted, Detail: "tasks extension not applicable to 2025-11-25"}
	}
	if !taskExtensionAdvertised(cc) {
		return CheckResult{Status: StatusCompleted, Detail: "tasks extension not advertised; cross-principal oracle not_applicable"}
	}

	tool, ok, detail, inconclusive := taskSelectSafeTool(cc)
	if inconclusive {
		return CheckResult{Status: StatusInconclusive, Detail: detail}
	}
	if !ok {
		return CheckResult{Status: StatusSkippedOptIn, Detail: detail}
	}

	taskA, failure := taskCreateSingle(cc, cc.TokenA, tool)
	if failure != nil {
		return *failure
	}
	if taskA == "" {
		return CheckResult{Status: StatusCompleted, Detail: "server did not create a task for cross-principal probe (not_applicable)"}
	}
	defer taskCancelBestEffort(cc, cc.TokenA, taskA)
	taskNonexistent, err := taskRandomNonexistentID(taskA)
	if err != nil {
		return CheckResult{Status: StatusInconclusive, Detail: "cross-principal probe could not generate nonexistent task ID"}
	}

	respExisting, err := taskGetAsPrincipal(cc, cc.TokenB, taskA)
	if err != nil {
		return CheckResult{Status: StatusInconclusive, Detail: "cross-principal tasks/get probe for existing task failed"}
	}
	respNonexistent, err := taskGetAsPrincipal(cc, cc.TokenB, taskNonexistent)
	if err != nil {
		return CheckResult{Status: StatusInconclusive, Detail: "cross-principal tasks/get probe for nonexistent task failed"}
	}
	compliant, detail, inconclusive := taskEvaluateCrossPrincipal(
		respExisting, respNonexistent, taskA, taskNonexistent)
	if inconclusive {
		return CheckResult{Status: StatusInconclusive, Detail: detail}
	}
	if compliant {
		return CheckResult{Status: StatusCompleted, Detail: "Principal B received uniform tasks/get responses for existing and nonexistent task IDs"}
	}
	finding := cc.probeFinding(findingTaskCrossPrincipalOracle, "tasks/get", taskOracleAnchor, detail)
	return CheckResult{Status: StatusCompleted, Findings: []model.Finding{finding}}
}

func taskProtocolVersion(era model.ProtocolEra) string {
	if era == model.Era2027Draft {
		return string(era)
	}
	return string(model.Era20260728)
}

func taskEraLabel(era model.ProtocolEra) string {
	if era == "" {
		return string(model.Era20260728)
	}
	return string(era)
}

func taskClientMeta() map[string]any {
	return map[string]any{
		taskClientCapabilitiesKey: map[string]any{
			"extensions": map[string]any{
				taskExtensionKey: map[string]any{},
			},
		},
	}
}

func taskExtensionAdvertised(cc *CheckContext) bool {
	if cc == nil {
		return false
	}
	raw := bytes.TrimSpace(cc.Negotiation.DiscoverResult)
	if len(raw) == 0 {
		return false
	}
	type capabilities struct {
		Extensions map[string]json.RawMessage `json:"extensions"`
	}
	var parsed struct {
		Capabilities *capabilities `json:"capabilities"`
		Result       *struct {
			Capabilities *capabilities `json:"capabilities"`
		} `json:"result"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return false
	}
	caps := parsed.Capabilities
	if caps == nil && parsed.Result != nil {
		caps = parsed.Result.Capabilities
	}
	if caps == nil || caps.Extensions == nil {
		return false
	}
	extension, ok := caps.Extensions[taskExtensionKey]
	if !ok {
		return false
	}
	trimmed := bytes.TrimSpace(extension)
	return len(trimmed) > 0 && !bytes.Equal(trimmed, []byte("null"))
}

func taskProbeRPC(cc *CheckContext, token, method string, params any, rawHeaders [][2]string, maxBytes int64) (*rawprobe.Response, error) {
	if cc == nil || cc.Client == nil {
		return nil, errors.New("missing probe context")
	}
	rpcReq := rawprobe.RPCRequest{JSONRPC: "2.0", ID: 1, Method: method, Params: params}
	body, err := json.Marshal(rpcReq)
	if err != nil {
		return nil, fmt.Errorf("encode task probe request: %w", err)
	}
	headers := http.Header{
		"Content-Type": []string{"application/json"},
		"Accept":       []string{"application/json"},
	}
	if token != "" {
		headers.Set("Authorization", "Bearer "+token)
	}
	return cc.Client.Do(checkContext(cc), rawprobe.Request{
		Method:           http.MethodPost,
		Headers:          headers,
		RawHeaders:       rawHeaders,
		Body:             body,
		MaxResponseBytes: maxBytes,
	})
}

func taskErrorCodeLabel(rpcResp *rawprobe.RPCResponse) string {
	if rpcResp == nil || rpcResp.Error == nil {
		if rpcResp != nil && rpcResp.IsSuccess() {
			return "result"
		}
		return "none"
	}
	return strconv.Itoa(rpcResp.Error.Code)
}

func taskSampleCount(cc *CheckContext) int {
	if cc == nil || cc.TaskSampleCount <= 0 {
		return 16
	}
	if cc.TaskSampleCount < 10 {
		return 10
	}
	if cc.TaskSampleCount > 30 {
		return 30
	}
	return cc.TaskSampleCount
}

func taskSelectSafeTool(cc *CheckContext) (string, bool, string, bool) {
	if cc == nil {
		return "", false, "missing probe context", true
	}
	if strings.TrimSpace(cc.TaskTool) != "" {
		return cc.TaskTool, true, "", false
	}
	seenCursors := make(map[string]bool)
	cursor := ""
	var preferredTaskZeroArg, fallbackZeroArg, fallbackTaskSupport string
	for page := 0; page < taskMaxToolsPages; page++ {
		var params any
		if cursor != "" {
			params = map[string]any{"cursor": cursor}
		}
		resp, err := taskProbeRPC(cc, cc.TokenA, "tools/list", params,
			taskRPCHeaders(cc, "tools/list", ""), taskProbeMaxResponseBytes)
		if err != nil {
			return "", false, "tasks safe-tool selection tools/list probe failed", true
		}
		if resp.Truncated {
			return "", false, "truncated tasks safe-tool selection tools/list response", true
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			break
		}
		rpcResp, err := rawprobe.DecodeRPCResponse(resp.Body)
		if err != nil {
			return "", false, "malformed tasks safe-tool selection tools/list response", true
		}
		if rpcResp.Error != nil {
			break
		}
		var result struct {
			Tools []struct {
				Name        string `json:"name"`
				Annotations struct {
					ReadOnlyHint *bool `json:"readOnlyHint"`
				} `json:"annotations"`
				InputSchema json.RawMessage `json:"inputSchema"`
				Execution   struct {
					TaskSupport string `json:"taskSupport"`
				} `json:"execution"`
				TaskSupport string `json:"taskSupport"`
			} `json:"tools"`
			NextCursor string `json:"nextCursor"`
		}
		if err := json.Unmarshal(rpcResp.Result, &result); err != nil {
			return "", false, "malformed tasks safe-tool selection tools/list result", true
		}
		for _, tool := range result.Tools {
			if tool.Annotations.ReadOnlyHint == nil || !*tool.Annotations.ReadOnlyHint {
				continue
			}
			if strings.TrimSpace(tool.Name) == "" {
				continue
			}
			taskSupport := cmp.Or(tool.Execution.TaskSupport, tool.TaskSupport)
			declaredTaskSupport := taskSupport == "optional" || taskSupport == "required"
			zeroArgs := taskZeroRequiredParams(tool.InputSchema)
			switch {
			case declaredTaskSupport && zeroArgs && preferredTaskZeroArg == "":
				preferredTaskZeroArg = tool.Name
			case zeroArgs && fallbackZeroArg == "":
				fallbackZeroArg = tool.Name
			case declaredTaskSupport && fallbackTaskSupport == "":
				fallbackTaskSupport = tool.Name
			}
		}
		if preferredTaskZeroArg != "" {
			return preferredTaskZeroArg, true, "", false
		}
		if result.NextCursor == "" || seenCursors[result.NextCursor] {
			break
		}
		seenCursors[result.NextCursor] = true
		cursor = result.NextCursor
	}
	if chosen := cmp.Or(preferredTaskZeroArg, fallbackZeroArg, fallbackTaskSupport); chosen != "" {
		return chosen, true, "", false
	}
	return "", false, taskNoSafeToolDetail, false
}

func taskZeroRequiredParams(raw json.RawMessage) bool {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return true
	}
	var schema map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &schema); err != nil {
		return false
	}
	requiredRaw, ok := schema["required"]
	if !ok {
		return true
	}
	trimmedRequired := bytes.TrimSpace(requiredRaw)
	if len(trimmedRequired) == 0 || bytes.Equal(trimmedRequired, []byte("null")) {
		return true
	}
	var required []string
	if err := json.Unmarshal(trimmedRequired, &required); err != nil {
		return false
	}
	return len(required) == 0
}

func taskRPCHeaders(cc *CheckContext, method, name string) [][2]string {
	version := taskProtocolVersion(model.Era20260728)
	if cc != nil {
		version = taskProtocolVersion(cc.Era)
	}
	out := [][2]string{
		{"MCP-Protocol-Version", version},
		{"Mcp-Method", method},
	}
	if name != "" {
		out = append(out, [][2]string{{"Mcp-Name", name}}...)
	}
	return out
}

func taskCollectTaskIDs(cc *CheckContext, token, tool string, count int) ([]string, *CheckResult) {
	ids := make([]string, 0, count)
	for sample := 0; sample < count; sample++ {
		params := map[string]any{
			"name":      tool,
			"arguments": map[string]any{},
			"_meta":     taskClientMeta(),
		}
		resp, err := taskProbeRPC(cc, token, "tools/call", params,
			taskRPCHeaders(cc, "tools/call", tool), taskProbeMaxResponseBytes)
		if err != nil {
			return nil, &CheckResult{Status: StatusInconclusive, Detail: "tasks tools/call sampling probe failed"}
		}
		if resp.Truncated {
			return nil, &CheckResult{Status: StatusInconclusive, Detail: "truncated tasks tools/call sampling response"}
		}
		rpcResp, err := rawprobe.DecodeRPCResponse(resp.Body)
		if err != nil {
			return nil, &CheckResult{Status: StatusInconclusive, Detail: "malformed tasks tools/call sampling response"}
		}
		if rpcResp.Error != nil {
			return nil, &CheckResult{Status: StatusInconclusive, Detail: fmt.Sprintf("tasks tools/call sampling returned JSON-RPC error code %d", rpcResp.Error.Code)}
		}
		taskID, err := taskIDFromResult(rpcResp.Result)
		if err != nil {
			return nil, &CheckResult{Status: StatusInconclusive, Detail: "malformed tasks tools/call sampling result"}
		}
		if taskID == "" {
			break
		}
		ids = append(ids, taskID)
		taskCancelBestEffort(cc, token, taskID)
	}
	return ids, nil
}

func taskCreateSingle(cc *CheckContext, token, tool string) (string, *CheckResult) {
	params := map[string]any{
		"name":      tool,
		"arguments": map[string]any{},
		"_meta":     taskClientMeta(),
	}
	resp, err := taskProbeRPC(cc, token, "tools/call", params,
		taskRPCHeaders(cc, "tools/call", tool), taskProbeMaxResponseBytes)
	if err != nil {
		return "", &CheckResult{Status: StatusInconclusive, Detail: "tasks tools/call task creation probe failed"}
	}
	if resp.Truncated {
		return "", &CheckResult{Status: StatusInconclusive, Detail: "truncated tasks tools/call task creation response"}
	}
	rpcResp, err := rawprobe.DecodeRPCResponse(resp.Body)
	if err != nil {
		return "", &CheckResult{Status: StatusInconclusive, Detail: "malformed tasks tools/call task creation response"}
	}
	if rpcResp.Error != nil {
		return "", &CheckResult{Status: StatusInconclusive, Detail: fmt.Sprintf("tasks tools/call task creation returned JSON-RPC error code %d", rpcResp.Error.Code)}
	}
	taskID, err := taskIDFromResult(rpcResp.Result)
	if err != nil {
		return "", &CheckResult{Status: StatusInconclusive, Detail: "malformed tasks tools/call task creation result"}
	}
	return taskID, nil
}

func taskIDFromResult(raw json.RawMessage) (string, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return "", nil
	}
	var result struct {
		ResultType string `json:"resultType"`
		TaskID     string `json:"taskId"`
		Task       *struct {
			TaskID string `json:"taskId"`
		} `json:"task"`
	}
	if err := json.Unmarshal(raw, &result); err != nil {
		return "", err
	}
	if result.TaskID != "" {
		return result.TaskID, nil
	}
	if result.Task != nil && result.Task.TaskID != "" {
		return result.Task.TaskID, nil
	}
	return "", nil
}

func taskCancelBestEffort(cc *CheckContext, token, taskID string) {
	params := map[string]any{
		"taskId": taskID,
		"_meta":  taskClientMeta(),
	}
	resp, err := taskProbeRPC(cc, token, "tasks/cancel", params,
		taskRPCHeaders(cc, "tasks/cancel", taskID), taskProbeMaxResponseBytes)
	if err != nil || resp == nil {
		return
	}
}

func taskGetAsPrincipal(cc *CheckContext, token, taskID string) (*rawprobe.Response, error) {
	params := map[string]any{
		"taskId": taskID,
		"_meta":  taskClientMeta(),
	}
	return taskProbeRPC(cc, token, "tasks/get", params,
		taskRPCHeaders(cc, "tasks/get", taskID), taskProbeMaxResponseBytes)
}

func taskRandomNonexistentID(existing string) (string, error) {
	for attempt := 0; attempt < 4; attempt++ {
		var buf [16]byte
		if _, err := rand.Read(buf[:]); err != nil {
			return "", fmt.Errorf("generate random task ID: %w", err)
		}
		candidate := "telltale-nonexistent-" + hex.EncodeToString(buf[:])
		if candidate != existing {
			return candidate, nil
		}
	}
	return "", errors.New("could not generate distinct random task ID")
}

func taskEvaluateCrossPrincipal(existing, nonexistent *rawprobe.Response, existingID, nonexistentID string) (compliant bool, detail string, inconclusive bool) {
	if existing == nil || nonexistent == nil {
		return false, "missing cross-principal tasks/get response", true
	}
	if existing.Truncated || nonexistent.Truncated {
		return false, "truncated cross-principal tasks/get response", true
	}
	existingAuth := existing.StatusCode == http.StatusUnauthorized || existing.StatusCode == http.StatusForbidden
	nonexistentAuth := nonexistent.StatusCode == http.StatusUnauthorized || nonexistent.StatusCode == http.StatusForbidden
	if existingAuth && nonexistentAuth {
		if existing.StatusCode == nonexistent.StatusCode {
			return true, "", false
		}
		return false, fmt.Sprintf("Principal B received divergent tasks/get HTTP statuses for an existing task versus a nonexistent task (existing: HTTP %d; nonexistent: HTTP %d).",
			existing.StatusCode, nonexistent.StatusCode), false
	}
	if existingAuth != nonexistentAuth {
		return false, fmt.Sprintf("Principal B received divergent tasks/get HTTP statuses for an existing task versus a nonexistent task (existing: HTTP %d; nonexistent: HTTP %d).",
			existing.StatusCode, nonexistent.StatusCode), false
	}

	existingRPC, err := rawprobe.DecodeRPCResponse(existing.Body)
	if err != nil {
		return false, "malformed cross-principal tasks/get response for existing task", true
	}
	nonexistentRPC, err := rawprobe.DecodeRPCResponse(nonexistent.Body)
	if err != nil {
		return false, "malformed cross-principal tasks/get response for nonexistent task", true
	}
	if existing.StatusCode == nonexistent.StatusCode &&
		existingRPC.Error != nil && nonexistentRPC.Error != nil &&
		existingRPC.Error.Code == rawprobe.ErrCodeInvalidParams &&
		nonexistentRPC.Error.Code == rawprobe.ErrCodeInvalidParams {
		existingMessage := taskNormalizeOracleMessage(existingRPC.Error.Message, existingID, nonexistentID)
		nonexistentMessage := taskNormalizeOracleMessage(nonexistentRPC.Error.Message, existingID, nonexistentID)
		if existingMessage == nonexistentMessage {
			return true, "", false
		}
		return false, fmt.Sprintf("Principal B received divergent normalized tasks/get error messages for an existing task versus a nonexistent task (existing: HTTP %d, error %d; nonexistent: HTTP %d, error %d).",
			existing.StatusCode, existingRPC.Error.Code, nonexistent.StatusCode, nonexistentRPC.Error.Code), false
	}

	return false, fmt.Sprintf("Principal B received divergent tasks/get responses for an existing task versus a nonexistent task (existing: HTTP %d, error %s; nonexistent: HTTP %d, error %s).",
		existing.StatusCode, taskErrorCodeLabel(existingRPC),
		nonexistent.StatusCode, taskErrorCodeLabel(nonexistentRPC)), false
}

func taskNormalizeOracleMessage(message, existingID, nonexistentID string) string {
	normalized := message
	if existingID != "" {
		normalized = strings.ReplaceAll(normalized, existingID, "<taskId>")
	}
	if nonexistentID != "" {
		normalized = strings.ReplaceAll(normalized, nonexistentID, "<taskId>")
	}
	return strings.Join(strings.Fields(normalized), " ")
}

// analyzeIDPredictability evaluates sampled task identifiers for sequential
// counters, timestamp-prefixed formats, and low effective entropy for EXT-02.
func analyzeIDPredictability(ids []string, now time.Time) (string, bool) {
	return analyzeIDPredictabilityFor(ids, now, "taskId")
}

func analyzeIDPredictabilityFor(ids []string, now time.Time, label string) (string, bool) {
	if len(ids) == 0 {
		return "", false
	}
	if taskIDsSequentialCounter(ids) {
		return "sequential counter " + label, true
	}
	if taskIDsTimestampPrefixed(ids, now) {
		return "timestamp-prefixed " + label, true
	}
	if taskIDsLowEntropy(ids) {
		return "low-entropy " + label + " (<128 bits effective)", true
	}
	return "", false
}

func analyzeTaskIDPredictability(ids []string, now time.Time) (string, bool) {
	return analyzeIDPredictability(ids, now)
}

func taskIDsSequentialCounter(ids []string) bool {
	if len(ids) < 2 {
		return false
	}
	values := make([]int64, 0, len(ids))
	for _, id := range ids {
		value, ok := taskCounterSuffix(id)
		if !ok {
			return false
		}
		values = append(values, value)
	}
	deltas := make([]int64, 0, len(values)-1)
	for index := 1; index < len(values); index++ {
		deltas = append(deltas, values[index]-values[index-1])
	}
	counts := make(map[int64]int)
	maxCount := 0
	for _, delta := range deltas {
		if delta < 1 || delta > 16 {
			continue
		}
		counts[delta]++
		if counts[delta] > maxCount {
			maxCount = counts[delta]
		}
	}
	return maxCount > 0 && maxCount*5 >= len(deltas)*4
}

func taskCounterSuffix(id string) (int64, bool) {
	trimmed := strings.TrimSpace(id)
	if trimmed == "" {
		return 0, false
	}
	end := len(trimmed)
	start := end
	for start > 0 && isASCIIHexDigit(trimmed[start-1]) {
		start--
	}
	if start == end {
		return 0, false
	}
	suffix := trimmed[start:end]
	if len(suffix) > 18 {
		return 0, false
	}
	base := 10
	for _, ch := range suffix {
		if !isASCIIDigitRune(ch) {
			base = 16
			break
		}
	}
	value, err := strconv.ParseInt(suffix, base, 64)
	if err != nil {
		return 0, false
	}
	return value, true
}

func isASCIIDigit(ch byte) bool {
	return ch >= '0' && ch <= '9'
}

func isASCIIDigitRune(ch rune) bool {
	return ch >= '0' && ch <= '9'
}

func isASCIIHexDigit(ch byte) bool {
	return isASCIIDigit(ch) || (ch >= 'a' && ch <= 'f') || (ch >= 'A' && ch <= 'F')
}

func isASCIIHexRune(ch rune) bool {
	return isASCIIDigitRune(ch) || (ch >= 'a' && ch <= 'f') || (ch >= 'A' && ch <= 'F')
}

func taskIDsTimestampPrefixed(ids []string, now time.Time) bool {
	nowMillis := now.UnixMilli()
	const dayMillis = int64(24 * time.Hour / time.Millisecond)

	var ulidPrefixes []int64
	for _, id := range ids {
		trimmed := strings.TrimSpace(id)
		if match := taskUUIDPattern.FindStringSubmatch(trimmed); len(match) == 2 {
			if match[1] == "1" || match[1] == "7" {
				return true
			}
		}
		if ms, ok := taskULIDTimestampMillis(trimmed); ok {
			if ms > nowMillis+dayMillis || ms < nowMillis-dayMillis {
				return false
			}
			if len(ulidPrefixes) > 0 && ms < ulidPrefixes[len(ulidPrefixes)-1] {
				return false
			}
			ulidPrefixes = append(ulidPrefixes, ms)
			continue
		}
		if taskEpochPrefixMatches(trimmed, now) {
			return true
		}
	}
	return len(ulidPrefixes) > 0
}

func taskULIDTimestampMillis(id string) (int64, bool) {
	if len(id) != 26 {
		return 0, false
	}
	const crockford = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
	var value int64
	for index := 0; index < 10; index++ {
		ch := id[index]
		if ch >= 'a' && ch <= 'z' {
			ch -= 'a' - 'A'
		}
		digit := strings.IndexByte(crockford, ch)
		if digit < 0 {
			return 0, false
		}
		value = (value << 5) | int64(digit)
	}
	for index := 10; index < 26; index++ {
		ch := id[index]
		if ch >= 'a' && ch <= 'z' {
			ch -= 'a' - 'A'
		}
		if strings.IndexByte(crockford, ch) < 0 {
			return 0, false
		}
	}
	return value, true
}

func taskEpochPrefixMatches(id string, now time.Time) bool {
	// Canonical UUIDs and ULIDs are handled by their own timestamp checks.
	if taskUUIDPattern.MatchString(id) {
		return false
	}
	if len(id) == 26 {
		if _, ok := taskULIDTimestampMillis(id); ok {
			return false
		}
	}
	firstDigit := -1
	for index := 0; index < len(id); index++ {
		if isASCIIDigit(id[index]) {
			firstDigit = index
			break
		}
	}
	if firstDigit < 0 {
		return false
	}
	remaining := id[firstDigit:]
	if len(remaining) >= 2 && remaining[0] == '0' && (remaining[1] == 'x' || remaining[1] == 'X') {
		remaining = remaining[2:]
	}
	nowSeconds := now.Unix()
	nowMillis := now.UnixMilli()
	const daySeconds = int64(24 * 60 * 60)
	const dayMillis = int64(24 * 60 * 60 * 1000)

	digitEnd := 0
	for digitEnd < len(remaining) && isASCIIDigit(remaining[digitEnd]) {
		digitEnd++
	}
	if digitEnd == 10 || digitEnd == 13 {
		run := remaining[:digitEnd]
		value, err := strconv.ParseInt(run, 10, 64)
		if err == nil {
			if digitEnd == 10 && value >= nowSeconds-daySeconds && value <= nowSeconds+daySeconds {
				return true
			}
			if digitEnd == 13 && value >= nowMillis-dayMillis && value <= nowMillis+dayMillis {
				return true
			}
		}
	}

	hexEnd := 0
	for hexEnd < len(remaining) && isASCIIHexDigit(remaining[hexEnd]) {
		hexEnd++
	}
	hexRun := remaining[:hexEnd]
	// Require a non-decimal hex character or the 0x prefix so plain decimal
	// strings are only interpreted as decimal epochs.
	hasHexLetter := false
	for index := 0; index < len(hexRun); index++ {
		if !isASCIIDigit(hexRun[index]) {
			hasHexLetter = true
			break
		}
	}
	hexPrefixed := len(remaining) >= 2 && remaining[0] == '0' && (remaining[1] == 'x' || remaining[1] == 'X')
	if !hasHexLetter && !hexPrefixed {
		return false
	}
	if len(hexRun) >= 8 {
		if value, err := strconv.ParseInt(hexRun[:8], 16, 64); err == nil &&
			value >= nowSeconds-daySeconds && value <= nowSeconds+daySeconds {
			return true
		}
	}
	if len(hexRun) >= 11 {
		if value, err := strconv.ParseInt(hexRun[:11], 16, 64); err == nil &&
			value >= nowMillis-dayMillis && value <= nowMillis+dayMillis {
			return true
		}
	}
	return false
}

func taskIDsLowEntropy(ids []string) bool {
	if len(ids) < 2 {
		return false
	}
	runes := make([][]rune, len(ids))
	minLen := -1
	for index, id := range ids {
		runes[index] = []rune(id)
		if minLen < 0 || len(runes[index]) < minLen {
			minLen = len(runes[index])
		}
	}
	if minLen <= 0 {
		return true
	}
	lcp := 0
	for lcp < minLen {
		ch := runes[0][lcp]
		same := true
		for index := 1; index < len(runes); index++ {
			if runes[index][lcp] != ch {
				same = false
				break
			}
		}
		if !same {
			break
		}
		lcp++
	}
	lcs := 0
	for lcs < minLen-lcp {
		ch := runes[0][len(runes[0])-1-lcs]
		same := true
		for index := 1; index < len(runes); index++ {
			if runes[index][len(runes[index])-1-lcs] != ch {
				same = false
				break
			}
		}
		if !same {
			break
		}
		lcs++
	}

	frequencies := make(map[rune]int)
	total := 0
	for _, chars := range runes {
		end := len(chars) - lcs
		if end < lcp {
			end = lcp
		}
		for _, ch := range chars[lcp:end] {
			frequencies[ch]++
			total++
		}
	}
	if total == 0 {
		return true
	}
	alphabetSize := len(frequencies)
	if alphabetSize < 2 {
		return true
	}
	entropy := 0.0
	for _, count := range frequencies {
		p := float64(count) / float64(total)
		entropy -= p * math.Log2(p)
	}
	nominalBitsPerChar := taskNominalBitsPerChar(frequencies)
	corrected := entropy + float64(alphabetSize-1)/(2*float64(total)*math.Ln2)
	if corrected > nominalBitsPerChar {
		corrected = nominalBitsPerChar
	}
	effectiveLen := float64(total) / float64(len(ids))
	effectiveBits := math.Ceil(corrected * effectiveLen)
	return effectiveBits < 128
}

func taskNominalBitsPerChar(frequencies map[rune]int) float64 {
	digitsOnly := true
	hexOnly := true
	base64URLOnly := true
	for ch := range frequencies {
		if ch < '0' || ch > '9' {
			digitsOnly = false
		}
		if !isASCIIHexRune(ch) {
			hexOnly = false
		}
		if !isTaskBase64URLRune(ch) {
			base64URLOnly = false
		}
	}
	switch {
	case digitsOnly:
		return math.Log2(10)
	case hexOnly:
		return 4
	case base64URLOnly:
		return 6
	default:
		if len(frequencies) <= 1 {
			return 0
		}
		return math.Log2(float64(len(frequencies)))
	}
}

func isTaskBase64URLRune(ch rune) bool {
	return ch >= 'A' && ch <= 'Z' || ch >= 'a' && ch <= 'z' ||
		ch >= '0' && ch <= '9' || ch == '-' || ch == '_' || ch == '+' || ch == '/' || ch == '='
}
