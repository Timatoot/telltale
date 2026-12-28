package llm

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/Timatoot/telltale/internal/rawprobe"
)

type capturedRequest struct {
	method   string
	path     string
	rawQuery string
	header   http.Header
	body     []byte
}

func newCapturingTLSServer(t *testing.T, status int, response string) (*httptest.Server, <-chan capturedRequest) {
	t.Helper()
	ch := make(chan capturedRequest, 16)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, "read error", http.StatusInternalServerError)
			return
		}
		ch <- capturedRequest{
			method:   r.Method,
			path:     r.URL.Path,
			rawQuery: r.URL.RawQuery,
			header:   r.Header.Clone(),
			body:     body,
		}
		w.Header().Set("Content-Type", "application/json")
		if status != 0 {
			w.WriteHeader(status)
		}
		_, _ = io.WriteString(w, response)
	}))
	t.Cleanup(srv.Close)
	return srv, ch
}

func tlsConfigFor(t *testing.T, srv *httptest.Server) *tls.Config {
	t.Helper()
	transport, ok := srv.Client().Transport.(*http.Transport)
	if !ok {
		t.Fatalf("unexpected httptest TLS transport %T", srv.Client().Transport)
	}
	if transport.TLSClientConfig == nil {
		t.Fatal("httptest TLS transport missing TLSClientConfig")
	}
	return transport.TLSClientConfig.Clone()
}

func newTestProvider(t *testing.T, providerName string, srv *httptest.Server, apiKey string, budget *TokenBudget) Provider {
	t.Helper()
	p, err := NewProvider(ProviderConfig{
		Provider:      providerName,
		BaseURL:       srv.URL,
		Model:         "test-model",
		APIKey:        apiKey,
		AllowLocalLLM: true,
		Budget:        budget,
		Timeout:       5 * time.Second,
		TLSConfig:     tlsConfigFor(t, srv),
	})
	if err != nil {
		t.Fatalf("NewProvider(%s): %v", providerName, err)
	}
	return p
}

func decodeBodyMap(t *testing.T, body []byte) map[string]any {
	t.Helper()
	var out map[string]any
	if err := json.Unmarshal(body, &out); err != nil {
		t.Fatalf("decode captured request body: %v (body=%s)", err, body)
	}
	return out
}

func mustMapField(t *testing.T, m map[string]any, key string) map[string]any {
	t.Helper()
	value, ok := m[key]
	if !ok {
		t.Fatalf("missing %q in %v", key, m)
	}
	out, ok := value.(map[string]any)
	if !ok {
		t.Fatalf("%q = %T, want object", key, value)
	}
	return out
}

func mustSliceField(t *testing.T, m map[string]any, key string) []any {
	t.Helper()
	value, ok := m[key]
	if !ok {
		t.Fatalf("missing %q in %v", key, m)
	}
	out, ok := value.([]any)
	if !ok {
		t.Fatalf("%q = %T, want array", key, value)
	}
	return out
}

func mustObject(t *testing.T, value any) map[string]any {
	t.Helper()
	out, ok := value.(map[string]any)
	if !ok {
		t.Fatalf("value = %T, want object", value)
	}
	return out
}

func assertJSONEqual(t *testing.T, got json.RawMessage, want string) {
	t.Helper()
	var gotValue, wantValue any
	if err := json.Unmarshal(got, &gotValue); err != nil {
		t.Fatalf("decode got JSON %s: %v", got, err)
	}
	if err := json.Unmarshal([]byte(want), &wantValue); err != nil {
		t.Fatalf("decode want JSON %s: %v", want, err)
	}
	if !reflect.DeepEqual(gotValue, wantValue) {
		t.Fatalf("JSON arguments = %s, want %s", got, want)
	}
}

func TestOpenAICompleteRoundTrip(t *testing.T) {
	response := `{
		"choices": [{
			"message": {
				"role": "assistant",
				"content": "answer",
				"tool_calls": [
					{"id": "call_a", "type": "function", "function": {"name": "lookup", "arguments": "{\"q\":\"one\"}"}},
					{"id": "call_b", "type": "function", "function": {"name": "fetch", "arguments": "{}"}}
				]
			}
		}],
		"usage": {"prompt_tokens": 11, "completion_tokens": 7, "total_tokens": 18}
	}`
	srv, captured := newCapturingTLSServer(t, http.StatusOK, response)
	budget := NewTokenBudget(1000)
	p := newTestProvider(t, "openai", srv, "sk-openai-secret", budget)

	resp, err := p.Complete(context.Background(), CompletionRequest{
		System: "system prompt",
		Messages: []Message{
			{Role: RoleUser, Content: "hello"},
			{
				Role:      RoleAssistant,
				Content:   "thinking",
				ToolCalls: []ToolCall{{ID: "call_1", Name: "lookup", Arguments: json.RawMessage(`{"q":"x"}`)}},
			},
			{Role: RoleTool, ToolCallID: "call_1", ToolName: "lookup", Content: `{"ok":true}`},
		},
		Tools: []ToolSpec{{
			Name:        "lookup",
			Description: "Look things up",
			InputSchema: json.RawMessage(`{"type":"object","properties":{"q":{"type":"string"}}}`),
		}},
		MaxTokens:   256,
		Temperature: 0.2,
	})
	if err != nil {
		t.Fatalf("Complete: %v", err)
	}
	if resp.Content != "answer" {
		t.Fatalf("Content = %q", resp.Content)
	}
	if len(resp.ToolCalls) != 2 {
		t.Fatalf("ToolCalls len = %d, want 2", len(resp.ToolCalls))
	}
	if resp.ToolCalls[0].ID != "call_a" || resp.ToolCalls[0].Name != "lookup" {
		t.Fatalf("ToolCalls[0] = %+v", resp.ToolCalls[0])
	}
	assertJSONEqual(t, resp.ToolCalls[0].Arguments, `{"q":"one"}`)
	if resp.ToolCalls[1].ID != "call_b" || resp.ToolCalls[1].Name != "fetch" {
		t.Fatalf("ToolCalls[1] = %+v", resp.ToolCalls[1])
	}
	assertJSONEqual(t, resp.ToolCalls[1].Arguments, `{}`)
	if resp.Usage != (Usage{PromptTokens: 11, CompletionTokens: 7, TotalTokens: 18}) {
		t.Fatalf("Usage = %+v", resp.Usage)
	}
	if budget.Used() != 18 || budget.Remaining() != 982 {
		t.Fatalf("budget used=%d remaining=%d", budget.Used(), budget.Remaining())
	}

	req := <-captured
	if req.method != http.MethodPost || req.path != "/v1/chat/completions" || req.rawQuery != "" {
		t.Fatalf("request = %s %s?%s", req.method, req.path, req.rawQuery)
	}
	if got := req.header.Get("Authorization"); got != "Bearer sk-openai-secret" {
		t.Fatalf("Authorization = %q", got)
	}
	if got := req.header.Get("Content-Type"); got != "application/json" {
		t.Fatalf("Content-Type = %q", got)
	}
	body := decodeBodyMap(t, req.body)
	if body["model"] != "test-model" || body["max_tokens"] != float64(256) || body["temperature"] != 0.2 {
		t.Fatalf("request fields = %v", body)
	}
	messages := mustSliceField(t, body, "messages")
	if len(messages) != 4 {
		t.Fatalf("messages len = %d", len(messages))
	}
	sys := mustObject(t, messages[0])
	if sys["role"] != "system" || sys["content"] != "system prompt" {
		t.Fatalf("system message = %v", sys)
	}
	user := mustObject(t, messages[1])
	if user["role"] != "user" || user["content"] != "hello" {
		t.Fatalf("user message = %v", user)
	}
	assistant := mustObject(t, messages[2])
	if assistant["role"] != "assistant" || assistant["content"] != "thinking" {
		t.Fatalf("assistant message = %v", assistant)
	}
	toolCalls := mustSliceField(t, assistant, "tool_calls")
	if len(toolCalls) != 1 {
		t.Fatalf("assistant tool_calls len = %d", len(toolCalls))
	}
	call := mustObject(t, toolCalls[0])
	if call["id"] != "call_1" || call["type"] != "function" {
		t.Fatalf("tool call = %v", call)
	}
	fn := mustMapField(t, call, "function")
	if fn["name"] != "lookup" {
		t.Fatalf("tool call function = %v", fn)
	}
	argsString, ok := fn["arguments"].(string)
	if !ok {
		t.Fatalf("arguments = %T, want string", fn["arguments"])
	}
	var argsMap map[string]any
	if err := json.Unmarshal([]byte(argsString), &argsMap); err != nil || argsMap["q"] != "x" {
		t.Fatalf("arguments = %q err=%v", argsString, err)
	}
	toolMsg := mustObject(t, messages[3])
	if toolMsg["role"] != "tool" || toolMsg["tool_call_id"] != "call_1" || toolMsg["content"] != `{"ok":true}` {
		t.Fatalf("tool message = %v", toolMsg)
	}
	tools := mustSliceField(t, body, "tools")
	if len(tools) != 1 {
		t.Fatalf("tools len = %d", len(tools))
	}
	tool := mustObject(t, tools[0])
	if tool["type"] != "function" {
		t.Fatalf("tool = %v", tool)
	}
	toolFn := mustMapField(t, tool, "function")
	if toolFn["name"] != "lookup" || toolFn["description"] != "Look things up" {
		t.Fatalf("tool function = %v", toolFn)
	}
	params := mustMapField(t, toolFn, "parameters")
	if params["type"] != "object" {
		t.Fatalf("tool parameters = %v", params)
	}
}

func TestAnthropicCompleteRoundTrip(t *testing.T) {
	response := `{
		"content": [
			{"type": "text", "text": "answer"},
			{"type": "tool_use", "id": "toolu_1", "name": "lookup", "input": {"q": "one"}},
			{"type": "tool_use", "id": "toolu_2", "name": "fetch", "input": {}}
		],
		"usage": {"input_tokens": 13, "output_tokens": 8},
		"stop_reason": "tool_use"
	}`
	srv, captured := newCapturingTLSServer(t, http.StatusOK, response)
	budget := NewTokenBudget(1000)
	p := newTestProvider(t, "anthropic", srv, "sk-anthropic-secret", budget)

	resp, err := p.Complete(context.Background(), CompletionRequest{
		System: "system prompt",
		Messages: []Message{
			{Role: RoleUser, Content: "hello"},
			{
				Role:      RoleAssistant,
				Content:   "thinking",
				ToolCalls: []ToolCall{{ID: "call_1", Name: "lookup", Arguments: json.RawMessage(`{"q":"x"}`)}},
			},
			{Role: RoleTool, ToolCallID: "call_1", ToolName: "lookup", Content: `{"ok":true}`},
		},
		Tools: []ToolSpec{{
			Name:        "lookup",
			Description: "Look things up",
			InputSchema: json.RawMessage(`{"type":"object","properties":{"q":{"type":"string"}}}`),
		}},
		MaxTokens:   512,
		Temperature: 0.3,
	})
	if err != nil {
		t.Fatalf("Complete: %v", err)
	}
	if resp.Content != "answer" || len(resp.ToolCalls) != 2 {
		t.Fatalf("response = %+v", resp)
	}
	if resp.ToolCalls[0].ID != "toolu_1" || resp.ToolCalls[0].Name != "lookup" {
		t.Fatalf("ToolCalls[0] = %+v", resp.ToolCalls[0])
	}
	assertJSONEqual(t, resp.ToolCalls[0].Arguments, `{"q":"one"}`)
	assertJSONEqual(t, resp.ToolCalls[1].Arguments, `{}`)
	if resp.Usage != (Usage{PromptTokens: 13, CompletionTokens: 8, TotalTokens: 21}) {
		t.Fatalf("Usage = %+v", resp.Usage)
	}
	if budget.Used() != 21 || budget.Remaining() != 979 {
		t.Fatalf("budget used=%d remaining=%d", budget.Used(), budget.Remaining())
	}

	req := <-captured
	if req.method != http.MethodPost || req.path != "/v1/messages" || req.rawQuery != "" {
		t.Fatalf("request = %s %s?%s", req.method, req.path, req.rawQuery)
	}
	if got := req.header.Get("x-api-key"); got != "sk-anthropic-secret" {
		t.Fatalf("x-api-key = %q", got)
	}
	if got := req.header.Get("anthropic-version"); got != "2023-06-01" {
		t.Fatalf("anthropic-version = %q", got)
	}
	if got := req.header.Get("Authorization"); got != "" {
		t.Fatalf("unexpected Authorization header %q", got)
	}
	body := decodeBodyMap(t, req.body)
	if body["model"] != "test-model" || body["max_tokens"] != float64(512) ||
		body["temperature"] != 0.3 || body["system"] != "system prompt" {
		t.Fatalf("request fields = %v", body)
	}
	messages := mustSliceField(t, body, "messages")
	if len(messages) != 3 {
		t.Fatalf("messages len = %d, want 3", len(messages))
	}
	user := mustObject(t, messages[0])
	if user["role"] != "user" {
		t.Fatalf("user role = %v", user["role"])
	}
	userBlocks := mustSliceField(t, user, "content")
	if len(userBlocks) != 1 || mustObject(t, userBlocks[0])["type"] != "text" || mustObject(t, userBlocks[0])["text"] != "hello" {
		t.Fatalf("user content = %v", userBlocks)
	}
	assistant := mustObject(t, messages[1])
	if assistant["role"] != "assistant" {
		t.Fatalf("assistant role = %v", assistant["role"])
	}
	assistantBlocks := mustSliceField(t, assistant, "content")
	if len(assistantBlocks) != 2 {
		t.Fatalf("assistant blocks len = %d", len(assistantBlocks))
	}
	textBlock := mustObject(t, assistantBlocks[0])
	if textBlock["type"] != "text" || textBlock["text"] != "thinking" {
		t.Fatalf("assistant text block = %v", textBlock)
	}
	useBlock := mustObject(t, assistantBlocks[1])
	if useBlock["type"] != "tool_use" || useBlock["id"] != "call_1" || useBlock["name"] != "lookup" {
		t.Fatalf("assistant tool_use block = %v", useBlock)
	}
	if input := mustMapField(t, useBlock, "input"); input["q"] != "x" {
		t.Fatalf("tool_use input = %v", input)
	}
	toolUser := mustObject(t, messages[2])
	if toolUser["role"] != "user" {
		t.Fatalf("tool result role = %v", toolUser["role"])
	}
	toolBlocks := mustSliceField(t, toolUser, "content")
	if len(toolBlocks) != 1 {
		t.Fatalf("tool result blocks len = %d", len(toolBlocks))
	}
	toolResult := mustObject(t, toolBlocks[0])
	if toolResult["type"] != "tool_result" || toolResult["tool_use_id"] != "call_1" || toolResult["content"] != `{"ok":true}` {
		t.Fatalf("tool_result block = %v", toolResult)
	}
	tools := mustSliceField(t, body, "tools")
	if len(tools) != 1 {
		t.Fatalf("tools len = %d", len(tools))
	}
	tool := mustObject(t, tools[0])
	if tool["name"] != "lookup" || tool["description"] != "Look things up" {
		t.Fatalf("tool = %v", tool)
	}
	if schema := mustMapField(t, tool, "input_schema"); schema["type"] != "object" {
		t.Fatalf("input_schema = %v", schema)
	}
}

func TestGeminiCompleteRoundTrip(t *testing.T) {
	response := `{
		"candidates": [{
			"content": {
				"role": "model",
				"parts": [
					{"text": "answer"},
					{"functionCall": {"name": "lookup", "args": {"q": "one"}}},
					{"functionCall": {"id": "fc_explicit", "name": "fetch", "args": {}}}
				]
			}
		}],
		"usageMetadata": {"promptTokenCount": 9, "candidatesTokenCount": 6}
	}`
	srv, captured := newCapturingTLSServer(t, http.StatusOK, response)
	budget := NewTokenBudget(1000)
	p := newTestProvider(t, "gemini", srv, "sk-gemini-secret", budget)

	resp, err := p.Complete(context.Background(), CompletionRequest{
		System: "system prompt",
		Messages: []Message{
			{Role: RoleUser, Content: "hello"},
			{
				Role:      RoleAssistant,
				Content:   "thinking",
				ToolCalls: []ToolCall{{ID: "call_1", Name: "lookup", Arguments: json.RawMessage(`{"q":"x"}`)}},
			},
			{Role: RoleTool, ToolCallID: "call_1", ToolName: "lookup", Content: `{"ok":true}`},
		},
		Tools: []ToolSpec{{
			Name:        "lookup",
			Description: "Look things up",
			InputSchema: json.RawMessage(`{"type":"object","properties":{"q":{"type":"string"}}}`),
		}},
		MaxTokens:   256,
		Temperature: 0.2,
	})
	if err != nil {
		t.Fatalf("Complete: %v", err)
	}
	if resp.Content != "answer" || len(resp.ToolCalls) != 2 {
		t.Fatalf("response = %+v", resp)
	}
	if resp.ToolCalls[0].ID == "" || resp.ToolCalls[0].Name != "lookup" {
		t.Fatalf("ToolCalls[0] = %+v", resp.ToolCalls[0])
	}
	assertJSONEqual(t, resp.ToolCalls[0].Arguments, `{"q":"one"}`)
	if resp.ToolCalls[1].ID != "fc_explicit" || resp.ToolCalls[1].Name != "fetch" {
		t.Fatalf("ToolCalls[1] = %+v", resp.ToolCalls[1])
	}
	assertJSONEqual(t, resp.ToolCalls[1].Arguments, `{}`)
	if resp.Usage != (Usage{PromptTokens: 9, CompletionTokens: 6, TotalTokens: 15}) {
		t.Fatalf("Usage = %+v", resp.Usage)
	}
	if budget.Used() != 15 || budget.Remaining() != 985 {
		t.Fatalf("budget used=%d remaining=%d", budget.Used(), budget.Remaining())
	}

	req := <-captured
	if req.method != http.MethodPost || req.path != "/v1beta/models/test-model:generateContent" || req.rawQuery != "" {
		t.Fatalf("request = %s %s?%s", req.method, req.path, req.rawQuery)
	}
	if got := req.header.Get("x-goog-api-key"); got != "sk-gemini-secret" {
		t.Fatalf("x-goog-api-key = %q", got)
	}
	if got := req.header.Get("Authorization"); got != "" {
		t.Fatalf("unexpected Authorization header %q", got)
	}
	if strings.Contains(req.rawQuery, "key") {
		t.Fatalf("API key leaked into query string %q", req.rawQuery)
	}
	body := decodeBodyMap(t, req.body)
	system := mustMapField(t, body, "systemInstruction")
	systemParts := mustSliceField(t, system, "parts")
	if len(systemParts) != 1 || mustObject(t, systemParts[0])["text"] != "system prompt" {
		t.Fatalf("systemInstruction = %v", system)
	}
	contents := mustSliceField(t, body, "contents")
	if len(contents) != 3 {
		t.Fatalf("contents len = %d, want 3", len(contents))
	}
	user := mustObject(t, contents[0])
	if user["role"] != "user" {
		t.Fatalf("content[0] role = %v", user["role"])
	}
	userParts := mustSliceField(t, user, "parts")
	if len(userParts) != 1 || mustObject(t, userParts[0])["text"] != "hello" {
		t.Fatalf("user parts = %v", userParts)
	}
	modelContent := mustObject(t, contents[1])
	if modelContent["role"] != "model" {
		t.Fatalf("content[1] role = %v", modelContent["role"])
	}
	modelParts := mustSliceField(t, modelContent, "parts")
	if len(modelParts) != 2 {
		t.Fatalf("model parts len = %d, want 2", len(modelParts))
	}
	if mustObject(t, modelParts[0])["text"] != "thinking" {
		t.Fatalf("model text part = %v", modelParts[0])
	}
	fnCallPart := mustObject(t, modelParts[1])
	fnCall := mustMapField(t, fnCallPart, "functionCall")
	if fnCall["name"] != "lookup" {
		t.Fatalf("functionCall = %v", fnCall)
	}
	if args := mustMapField(t, fnCall, "args"); args["q"] != "x" {
		t.Fatalf("functionCall args = %v", args)
	}
	fnRespContent := mustObject(t, contents[2])
	if fnRespContent["role"] != "user" {
		t.Fatalf("content[2] role = %v", fnRespContent["role"])
	}
	fnRespParts := mustSliceField(t, fnRespContent, "parts")
	if len(fnRespParts) != 1 {
		t.Fatalf("function response parts len = %d", len(fnRespParts))
	}
	fnRespPart := mustObject(t, fnRespParts[0])
	fnResp := mustMapField(t, fnRespPart, "functionResponse")
	if fnResp["name"] != "lookup" {
		t.Fatalf("functionResponse = %v", fnResp)
	}
	if responseObj := mustMapField(t, fnResp, "response"); responseObj["ok"] != true {
		t.Fatalf("functionResponse response = %v", responseObj)
	}
	genConfig := mustMapField(t, body, "generationConfig")
	if genConfig["maxOutputTokens"] != float64(256) || genConfig["temperature"] != 0.2 {
		t.Fatalf("generationConfig = %v", genConfig)
	}
	tools := mustSliceField(t, body, "tools")
	if len(tools) != 1 {
		t.Fatalf("tools len = %d", len(tools))
	}
	declarations := mustSliceField(t, mustObject(t, tools[0]), "functionDeclarations")
	if len(declarations) != 1 {
		t.Fatalf("functionDeclarations len = %d", len(declarations))
	}
	declaration := mustObject(t, declarations[0])
	if declaration["name"] != "lookup" || declaration["description"] != "Look things up" {
		t.Fatalf("declaration = %v", declaration)
	}
	if params := mustMapField(t, declaration, "parameters"); params["type"] != "object" {
		t.Fatalf("declaration parameters = %v", params)
	}
}

func TestProviderTextOnlyResponses(t *testing.T) {
	responses := map[string]string{
		"openai":    `{"choices":[{"message":{"role":"assistant","content":"plain answer"}}],"usage":{"prompt_tokens":4,"completion_tokens":2,"total_tokens":6}}`,
		"anthropic": `{"content":[{"type":"text","text":"plain answer"}],"usage":{"input_tokens":4,"output_tokens":2}}`,
		"gemini":    `{"candidates":[{"content":{"role":"model","parts":[{"text":"plain answer"}]}}],"usageMetadata":{"promptTokenCount":4,"candidatesTokenCount":2}}`,
	}
	for providerName, response := range responses {
		t.Run(providerName, func(t *testing.T) {
			srv, _ := newCapturingTLSServer(t, http.StatusOK, response)
			budget := NewTokenBudget(1000)
			p := newTestProvider(t, providerName, srv, "sk-test-secret", budget)
			resp, err := p.Complete(context.Background(), CompletionRequest{
				Messages: []Message{{Role: RoleUser, Content: "hi"}},
			})
			if err != nil {
				t.Fatalf("Complete: %v", err)
			}
			if resp.Content != "plain answer" {
				t.Fatalf("Content = %q", resp.Content)
			}
			if len(resp.ToolCalls) != 0 {
				t.Fatalf("ToolCalls = %+v, want none", resp.ToolCalls)
			}
			if resp.Usage != (Usage{PromptTokens: 4, CompletionTokens: 2, TotalTokens: 6}) {
				t.Fatalf("Usage = %+v", resp.Usage)
			}
			if budget.Used() != 6 || budget.Remaining() != 994 {
				t.Fatalf("budget used=%d remaining=%d", budget.Used(), budget.Remaining())
			}
		})
	}
}

func TestProviderErrorResponsesAndRedaction(t *testing.T) {
	providers := []string{"openai", "anthropic", "gemini"}
	statuses := []int{http.StatusTooManyRequests, http.StatusInternalServerError}
	for _, providerName := range providers {
		for _, status := range statuses {
			t.Run(fmt.Sprintf("%s_%d", providerName, status), func(t *testing.T) {
				echoed := "sk-" + "fixture-key-123"
				response := fmt.Sprintf(`{"error":{"type":"rate_limit","message":"%s quota exceeded"}}`, echoed)
				srv, _ := newCapturingTLSServer(t, status, response)
				budget := NewTokenBudget(1000)
				p := newTestProvider(t, providerName, srv, echoed, budget)
				_, err := p.Complete(context.Background(), CompletionRequest{
					Messages: []Message{{Role: RoleUser, Content: "hi"}},
				})
				if err == nil {
					t.Fatal("Complete succeeded, want error")
				}
				var statusErr *HTTPStatusError
				if !errors.As(err, &statusErr) {
					t.Fatalf("error = %v (%T), want *HTTPStatusError", err, err)
				}
				if statusErr.StatusCode != status {
					t.Fatalf("StatusCode = %d, want %d", statusErr.StatusCode, status)
				}
				if strings.Contains(err.Error(), echoed) {
					t.Fatalf("error leaked API key: %v", err)
				}
				if !strings.Contains(err.Error(), "[REDACTED]") {
					t.Fatalf("error missing redaction marker: %v", err)
				}
				if budget.Used() != 0 || budget.Remaining() != 1000 {
					t.Fatalf("budget leaked reservation: used=%d remaining=%d", budget.Used(), budget.Remaining())
				}
			})
		}
	}
}

func TestProviderMalformedJSONResponses(t *testing.T) {
	for _, providerName := range []string{"openai", "anthropic", "gemini"} {
		t.Run(providerName, func(t *testing.T) {
			srv, _ := newCapturingTLSServer(t, http.StatusOK, `{"unexpected": [`)
			budget := NewTokenBudget(1000)
			p := newTestProvider(t, providerName, srv, "sk-test-secret", budget)
			_, err := p.Complete(context.Background(), CompletionRequest{
				Messages: []Message{{Role: RoleUser, Content: "hi"}},
			})
			if err == nil {
				t.Fatal("Complete succeeded on malformed JSON")
			}
			if budget.Used() != 0 || budget.Remaining() != 1000 {
				t.Fatalf("budget not restored: used=%d remaining=%d", budget.Used(), budget.Remaining())
			}
		})
	}

	t.Run("openai malformed tool arguments", func(t *testing.T) {
		response := `{"choices":[{"message":{"content":"","tool_calls":[{"id":"call_1","type":"function","function":{"name":"lookup","arguments":"not-json"}}]}}],"usage":{"prompt_tokens":1,"completion_tokens":1,"total_tokens":2}}`
		srv, _ := newCapturingTLSServer(t, http.StatusOK, response)
		budget := NewTokenBudget(1000)
		p := newTestProvider(t, "openai", srv, "sk-test-secret", budget)
		_, err := p.Complete(context.Background(), CompletionRequest{
			Messages: []Message{{Role: RoleUser, Content: "hi"}},
		})
		if err == nil {
			t.Fatal("Complete succeeded on malformed tool arguments")
		}
		if budget.Used() != 0 || budget.Remaining() != 1000 {
			t.Fatalf("budget not restored: used=%d remaining=%d", budget.Used(), budget.Remaining())
		}
	})
}

func TestProviderRedirectsAreNeverFollowed(t *testing.T) {
	for _, providerName := range []string{"openai", "anthropic", "gemini"} {
		t.Run(providerName, func(t *testing.T) {
			var targetHits atomic.Int32
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/target" {
					targetHits.Add(1)
					_, _ = io.WriteString(w, "followed")
					return
				}
				http.Redirect(w, r, "/target", http.StatusFound)
			}))
			t.Cleanup(srv.Close)
			budget := NewTokenBudget(1000)
			p := newTestProvider(t, providerName, srv, "sk-redirect-secret", budget)
			_, err := p.Complete(context.Background(), CompletionRequest{
				Messages: []Message{{Role: RoleUser, Content: "hi"}},
			})
			if err == nil {
				t.Fatal("Complete succeeded, want redirect status error")
			}
			var statusErr *HTTPStatusError
			if !errors.As(err, &statusErr) || statusErr.StatusCode != http.StatusFound {
				t.Fatalf("error = %v (%T), want HTTP 302 status error", err, err)
			}
			if targetHits.Load() != 0 {
				t.Fatalf("redirect target was followed %d times", targetHits.Load())
			}
			if budget.Used() != 0 || budget.Remaining() != 1000 {
				t.Fatalf("budget not restored: used=%d remaining=%d", budget.Used(), budget.Remaining())
			}
		})
	}
}

func TestProviderBaseURLPolicy(t *testing.T) {
	cases := []struct {
		name       string
		baseURL    string
		allowLocal bool
		wantErr    bool
	}{
		{name: "remote http rejected", baseURL: "http://api.openai.com", wantErr: true},
		{name: "loopback http needs allow", baseURL: "http://127.0.0.1:1234", wantErr: true},
		{name: "loopback https needs allow", baseURL: "https://127.0.0.1:1234", wantErr: true},
		{name: "localhost needs allow", baseURL: "https://localhost:1234", wantErr: true},
		{name: "ipv6 loopback needs allow", baseURL: "https://[::1]:1234", wantErr: true},
		{name: "remote http rejected even with allow local", baseURL: "http://api.openai.com", allowLocal: true, wantErr: true},
		{name: "loopback http allowed with allow local", baseURL: "http://127.0.0.1:1234", allowLocal: true},
		{name: "localhost http allowed with allow local", baseURL: "http://localhost:1234", allowLocal: true},
		{name: "ipv6 loopback http allowed with allow local", baseURL: "http://[::1]:1234", allowLocal: true},
		{name: "remote https allowed", baseURL: "https://api.openai.com"},
		{name: "remote https allowed with allow local", baseURL: "https://api.openai.com", allowLocal: true},
		{name: "userinfo rejected", baseURL: "https://" + "user" + ":" + "pass" + "@api.openai.com", allowLocal: true, wantErr: true},
		{name: "query rejected", baseURL: "https://api.openai.com?x=1", wantErr: true},
		{name: "fragment rejected", baseURL: "https://api.openai.com#x", wantErr: true},
		{name: "ftp rejected", baseURL: "ftp://api.openai.com", wantErr: true},
		{name: "empty rejected", baseURL: "", wantErr: true},
		{name: "space rejected", baseURL: "https://api.openai.com/a b", wantErr: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := NewProvider(ProviderConfig{
				Provider:      "openai",
				BaseURL:       tc.baseURL,
				Model:         "test-model",
				AllowLocalLLM: tc.allowLocal,
				Budget:        NewTokenBudget(1000),
			})
			if tc.wantErr && err == nil {
				t.Fatalf("NewProvider(%q) succeeded, want error", tc.baseURL)
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("NewProvider(%q): %v", tc.baseURL, err)
			}
		})
	}
}

func TestNewProviderValidation(t *testing.T) {
	cases := []struct {
		name string
		cfg  ProviderConfig
	}{
		{
			name: "unsupported provider",
			cfg:  ProviderConfig{Provider: "bogus", BaseURL: "https://api.openai.com", Model: "m", Budget: NewTokenBudget(1000)},
		},
		{
			name: "nil budget",
			cfg:  ProviderConfig{Provider: "openai", BaseURL: "https://api.openai.com", Model: "m"},
		},
		{
			name: "empty model",
			cfg:  ProviderConfig{Provider: "openai", BaseURL: "https://api.openai.com", Model: " ", Budget: NewTokenBudget(1000)},
		},
		{
			name: "model with whitespace",
			cfg:  ProviderConfig{Provider: "openai", BaseURL: "https://api.openai.com", Model: "bad model", Budget: NewTokenBudget(1000)},
		},
		{
			name: "negative timeout",
			cfg: ProviderConfig{
				Provider: "openai", BaseURL: "https://api.openai.com", Model: "m",
				Budget: NewTokenBudget(1000), Timeout: -time.Second,
			},
		},
		{
			name: "negative max response bytes",
			cfg: ProviderConfig{
				Provider: "openai", BaseURL: "https://api.openai.com", Model: "m",
				Budget: NewTokenBudget(1000), MaxResponseBytes: -1,
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := NewProvider(tc.cfg); err == nil {
				t.Fatal("NewProvider succeeded, want error")
			}
		})
	}
}

func TestProviderDialTimeSSRFBlocksMetadataAndPrivateRanges(t *testing.T) {
	blocked := []string{
		"https://169.254.169.254",
		"https://10.0.0.1:8443",
		"https://172.16.0.1",
		"https://192.168.1.1",
		"https://224.0.0.1",
		"https://0.0.0.0",
		"https://[fe80::1]",
		"https://[fc00::1]",
		"https://[::ffff:169.254.169.254]",
	}
	for _, baseURL := range blocked {
		t.Run(baseURL, func(t *testing.T) {
			budget := NewTokenBudget(1000)
			p, err := NewProvider(ProviderConfig{
				Provider: "openai",
				BaseURL:  baseURL,
				Model:    "test-model",
				Budget:   budget,
				Timeout:  2 * time.Second,
			})
			if err != nil {
				t.Fatalf("NewProvider(%q): %v", baseURL, err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			_, err = p.Complete(ctx, CompletionRequest{
				Messages: []Message{{Role: RoleUser, Content: "hi"}},
			})
			if err == nil {
				t.Fatal("Complete succeeded, want blocked address error")
			}
			var blockedErr *rawprobe.BlockedAddressError
			if !errors.As(err, &blockedErr) {
				t.Fatalf("error = %v (%T), want *rawprobe.BlockedAddressError", err, err)
			}
			if budget.Used() != 0 || budget.Remaining() != 1000 {
				t.Fatalf("budget not restored: used=%d remaining=%d", budget.Used(), budget.Remaining())
			}
		})
	}

	t.Run("allow local still blocks metadata", func(t *testing.T) {
		budget := NewTokenBudget(1000)
		p, err := NewProvider(ProviderConfig{
			Provider:      "openai",
			BaseURL:       "https://169.254.169.254",
			Model:         "test-model",
			AllowLocalLLM: true,
			Budget:        budget,
			Timeout:       2 * time.Second,
		})
		if err != nil {
			t.Fatalf("NewProvider: %v", err)
		}
		_, err = p.Complete(context.Background(), CompletionRequest{
			Messages: []Message{{Role: RoleUser, Content: "hi"}},
		})
		var blockedErr *rawprobe.BlockedAddressError
		if !errors.As(err, &blockedErr) {
			t.Fatalf("error = %v (%T), want *rawprobe.BlockedAddressError", err, err)
		}
	})
}

func TestProviderAllowsLocalLoopbackHTTP(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/chat/completions" {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"choices":[{"message":{"role":"assistant","content":"local ok"}}],"usage":{"prompt_tokens":2,"completion_tokens":3,"total_tokens":5}}`)
	}))
	t.Cleanup(srv.Close)
	budget := NewTokenBudget(1000)
	p, err := NewProvider(ProviderConfig{
		Provider:      "openai",
		BaseURL:       srv.URL + "/",
		Model:         "test-model",
		AllowLocalLLM: true,
		Budget:        budget,
		Timeout:       5 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewProvider: %v", err)
	}
	resp, err := p.Complete(context.Background(), CompletionRequest{
		Messages: []Message{{Role: RoleUser, Content: "hi"}},
	})
	if err != nil {
		t.Fatalf("Complete: %v", err)
	}
	if resp.Content != "local ok" || resp.Usage.TotalTokens != 5 {
		t.Fatalf("response = %+v", resp)
	}
	if budget.Used() != 5 {
		t.Fatalf("budget used = %d, want 5", budget.Used())
	}
}

func TestTokenBudget(t *testing.T) {
	budget := NewTokenBudget(100)
	if budget.Limit() != 100 || budget.Used() != 0 || budget.Remaining() != 100 {
		t.Fatalf("initial budget limit=%d used=%d remaining=%d", budget.Limit(), budget.Used(), budget.Remaining())
	}
	if err := budget.Reserve(60); err != nil {
		t.Fatalf("Reserve(60): %v", err)
	}
	if budget.Remaining() != 40 {
		t.Fatalf("Remaining after reserve = %d, want 40", budget.Remaining())
	}
	if err := budget.Reserve(41); !errors.Is(err, ErrTokenBudgetExhausted) {
		t.Fatalf("Reserve(41) error = %v, want ErrTokenBudgetExhausted", err)
	}
	if budget.Remaining() != 40 {
		t.Fatalf("failed reserve mutated state: remaining=%d", budget.Remaining())
	}
	if err := budget.Reserve(-1); err == nil {
		t.Fatal("Reserve(-1) succeeded")
	}
	budget.Record(Usage{PromptTokens: 20, CompletionTokens: 30})
	if budget.Used() != 50 || budget.Remaining() != 50 {
		t.Fatalf("after Record used=%d remaining=%d", budget.Used(), budget.Remaining())
	}
	if err := budget.Reserve(50); err != nil {
		t.Fatalf("Reserve(50): %v", err)
	}
	if err := budget.Reserve(1); !errors.Is(err, ErrTokenBudgetExhausted) {
		t.Fatalf("Reserve(1) error = %v, want ErrTokenBudgetExhausted", err)
	}
	budget.Release()
	if budget.Remaining() != 50 || budget.Used() != 50 {
		t.Fatalf("after Release used=%d remaining=%d", budget.Used(), budget.Remaining())
	}
	// TotalTokens, when larger than prompt+completion, wins.
	budget.Record(Usage{PromptTokens: 1, CompletionTokens: 2, TotalTokens: 10})
	if budget.Used() != 60 {
		t.Fatalf("Used = %d, want 60", budget.Used())
	}

	t.Run("exhausted rejects zero token reserve", func(t *testing.T) {
		exhausted := NewTokenBudget(0)
		if err := exhausted.Reserve(1); !errors.Is(err, ErrTokenBudgetExhausted) {
			t.Fatalf("Reserve(1) error = %v", err)
		}
		if err := exhausted.Reserve(0); !errors.Is(err, ErrTokenBudgetExhausted) {
			t.Fatalf("Reserve(0) error = %v", err)
		}
	})

	t.Run("nil budget is safe for read methods", func(t *testing.T) {
		var nilBudget *TokenBudget
		if nilBudget.Used() != 0 || nilBudget.Remaining() != 0 || nilBudget.Limit() != 0 {
			t.Fatal("nil budget returned non-zero values")
		}
		nilBudget.Record(Usage{TotalTokens: 5})
		nilBudget.Release()
	})
}

func TestTokenBudgetConcurrency(t *testing.T) {
	const workers = 50
	budget := NewTokenBudget(workers * 10)
	var wg sync.WaitGroup
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := budget.Reserve(10); err != nil {
				t.Errorf("Reserve: %v", err)
				return
			}
			budget.Record(Usage{PromptTokens: 5, CompletionTokens: 5, TotalTokens: 10})
		}()
	}
	wg.Wait()
	if budget.Used() != workers*10 || budget.Remaining() != 0 {
		t.Fatalf("used=%d remaining=%d", budget.Used(), budget.Remaining())
	}

	contended := NewTokenBudget(1000)
	var successes atomic.Int32
	for range 200 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := contended.Reserve(10); err == nil {
				successes.Add(1)
			} else if !errors.Is(err, ErrTokenBudgetExhausted) {
				t.Errorf("unexpected Reserve error: %v", err)
			}
		}()
	}
	wg.Wait()
	if successes.Load() != 100 {
		t.Fatalf("successful reservations = %d, want 100", successes.Load())
	}
	if contended.Remaining() != 0 {
		t.Fatalf("remaining = %d, want 0", contended.Remaining())
	}
}

func TestProviderBudgetExhaustionBeforeSend(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"choices":[{"message":{"role":"assistant","content":"ok"}}],"usage":{"prompt_tokens":60,"completion_tokens":40,"total_tokens":100}}`)
	}))
	t.Cleanup(srv.Close)
	budget := NewTokenBudget(100)
	p := newTestProvider(t, "openai", srv, "sk-secret", budget)
	req := CompletionRequest{Messages: []Message{{Role: RoleUser, Content: "hi"}}}
	if _, err := p.Complete(context.Background(), req); err != nil {
		t.Fatalf("first Complete: %v", err)
	}
	if budget.Used() != 100 || budget.Remaining() != 0 {
		t.Fatalf("used=%d remaining=%d", budget.Used(), budget.Remaining())
	}
	_, err := p.Complete(context.Background(), req)
	if !errors.Is(err, ErrTokenBudgetExhausted) {
		t.Fatalf("second Complete error = %v, want ErrTokenBudgetExhausted", err)
	}
	if hits.Load() != 1 {
		t.Fatalf("HTTP requests = %d, want 1 (exhausted request must not be sent)", hits.Load())
	}

	t.Run("estimate rejects oversized prompt before send", func(t *testing.T) {
		var localHits atomic.Int32
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			localHits.Add(1)
			_, _ = io.WriteString(w, `{"choices":[{"message":{"content":"ok"}}],"usage":{"total_tokens":1}}`)
		}))
		t.Cleanup(srv.Close)
		tiny := NewTokenBudget(1)
		lp := newTestProvider(t, "openai", srv, "sk-secret", tiny)
		_, err := lp.Complete(context.Background(), CompletionRequest{
			Messages: []Message{{Role: RoleUser, Content: strings.Repeat("x", 200)}},
		})
		if !errors.Is(err, ErrTokenBudgetExhausted) {
			t.Fatalf("error = %v, want ErrTokenBudgetExhausted", err)
		}
		if localHits.Load() != 0 {
			t.Fatalf("oversized prompt was sent (%d hits)", localHits.Load())
		}
	})
}

func TestProviderResponseSizeCapAndTimeout(t *testing.T) {
	t.Run("response body cap", func(t *testing.T) {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.WriteString(w, strings.Repeat("A", 200))
		}))
		t.Cleanup(srv.Close)
		budget := NewTokenBudget(1000)
		p, err := NewProvider(ProviderConfig{
			Provider:         "openai",
			BaseURL:          srv.URL,
			Model:            "test-model",
			AllowLocalLLM:    true,
			Budget:           budget,
			Timeout:          5 * time.Second,
			MaxResponseBytes: 64,
			TLSConfig:        tlsConfigFor(t, srv),
		})
		if err != nil {
			t.Fatalf("NewProvider: %v", err)
		}
		_, err = p.Complete(context.Background(), CompletionRequest{
			Messages: []Message{{Role: RoleUser, Content: "hi"}},
		})
		if err == nil || !strings.Contains(err.Error(), "exceeds 64 byte limit") {
			t.Fatalf("error = %v, want size limit error", err)
		}
		if budget.Used() != 0 || budget.Remaining() != 1000 {
			t.Fatalf("budget not restored: used=%d remaining=%d", budget.Used(), budget.Remaining())
		}
	})

	t.Run("per-request timeout", func(t *testing.T) {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			select {
			case <-r.Context().Done():
			case <-time.After(2 * time.Second):
			}
		}))
		t.Cleanup(srv.Close)
		budget := NewTokenBudget(1000)
		p, err := NewProvider(ProviderConfig{
			Provider:      "openai",
			BaseURL:       srv.URL,
			Model:         "test-model",
			AllowLocalLLM: true,
			Budget:        budget,
			Timeout:       100 * time.Millisecond,
			TLSConfig:     tlsConfigFor(t, srv),
		})
		if err != nil {
			t.Fatalf("NewProvider: %v", err)
		}
		start := time.Now()
		_, err = p.Complete(context.Background(), CompletionRequest{
			Messages: []Message{{Role: RoleUser, Content: "hi"}},
		})
		if err == nil {
			t.Fatal("Complete succeeded, want timeout error")
		}
		if elapsed := time.Since(start); elapsed > 2*time.Second {
			t.Fatalf("timeout took %v", elapsed)
		}
		if budget.Used() != 0 || budget.Remaining() != 1000 {
			t.Fatalf("budget not restored: used=%d remaining=%d", budget.Used(), budget.Remaining())
		}
	})
}

func TestTokenBudgetOmittedUsageOverflowAndOutOfOrderConcurrency(t *testing.T) {
	t.Run("omitted or zero provider usage still debits budget", func(t *testing.T) {
		var hits atomic.Int32
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"choices":[{"message":{"role":"assistant","content":"`+strings.Repeat("a", 80)+`"}}]}`)
		}))
		t.Cleanup(srv.Close)
		budget := NewTokenBudget(80)
		p := newTestProvider(t, "openai", srv, "sk-secret", budget)
		req := CompletionRequest{Messages: []Message{{Role: RoleUser, Content: "hello world"}}}
		resp, err := p.Complete(context.Background(), req)
		if err != nil {
			t.Fatalf("first Complete: %v", err)
		}
		if resp.Usage.TotalTokens <= 0 || budget.Used() <= 0 {
			t.Fatalf("expected positive fallback token accounting, got resp=%+v used=%d", resp.Usage, budget.Used())
		}
		// Subsequent calls must eventually exhaust the budget rather than running forever.
		exhausted := false
		for range 10 {
			if _, err := p.Complete(context.Background(), req); errors.Is(err, ErrTokenBudgetExhausted) {
				exhausted = true
				break
			}
		}
		if !exhausted {
			t.Fatalf("omitted provider usage bypassed TokenBudget (hits=%d used=%d remaining=%d)", hits.Load(), budget.Used(), budget.Remaining())
		}
	})

	t.Run("overflow usage saturates instead of wrapping to zero", func(t *testing.T) {
		maxInt := int(^uint(0) >> 1)
		u := normalizeUsage(maxInt, 1, 0)
		if u.TotalTokens != maxInt {
			t.Fatalf("normalizeUsage overflow = %+v, want TotalTokens=%d", u, maxInt)
		}
		budget := NewTokenBudget(1000)
		res, err := budget.ReserveExact(10)
		if err != nil {
			t.Fatalf("ReserveExact: %v", err)
		}
		res.Record(Usage{PromptTokens: maxInt, CompletionTokens: 1})
		if budget.Remaining() != 0 || budget.Used() != maxInt {
			t.Fatalf("overflow usage failed to exhaust budget: used=%d remaining=%d", budget.Used(), budget.Remaining())
		}
	})

	t.Run("out-of-order varying-size reservations preserve exact accounting", func(t *testing.T) {
		budget := NewTokenBudget(1000)
		resA, err := budget.ReserveExact(500)
		if err != nil {
			t.Fatalf("ReserveExact(500): %v", err)
		}
		resB, err := budget.ReserveExact(10)
		if err != nil {
			t.Fatalf("ReserveExact(10): %v", err)
		}
		if budget.Remaining() != 490 {
			t.Fatalf("Remaining = %d, want 490", budget.Remaining())
		}
		// B completes before A: A's 500-token hold must remain reserved.
		resB.Release()
		if budget.Remaining() != 500 {
			t.Fatalf("after releasing B, Remaining = %d, want 500", budget.Remaining())
		}
		if _, err := budget.ReserveExact(501); !errors.Is(err, ErrTokenBudgetExhausted) {
			t.Fatalf("ReserveExact(501) error = %v, want ErrTokenBudgetExhausted", err)
		}
		resA.Record(Usage{TotalTokens: 100})
		if budget.Used() != 100 || budget.Remaining() != 900 {
			t.Fatalf("after recording A: used=%d remaining=%d", budget.Used(), budget.Remaining())
		}
	})
}

func TestGeminiIncrementalToolCallIDResolution(t *testing.T) {
	var captured []byte
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var err error
		captured, err = io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, "read", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"candidates":[{"content":{"role":"model","parts":[{"text":"ok"}]}}],"usageMetadata":{"promptTokenCount":5,"candidatesTokenCount":3,"totalTokenCount":8}}`)
	}))
	t.Cleanup(srv.Close)
	p := newTestProvider(t, "gemini", srv, "AIza-test-key", NewTokenBudget(1000))
	_, err := p.Complete(context.Background(), CompletionRequest{
		Messages: []Message{
			{Role: RoleUser, Content: "step 1"},
			{Role: RoleAssistant, ToolCalls: []ToolCall{{ID: "gemini_call_0", Name: "tool_alpha", Arguments: json.RawMessage(`{}`)}}},
			{Role: RoleTool, ToolCallID: "gemini_call_0", Content: `{"ok":1}`},
			{Role: RoleAssistant, ToolCalls: []ToolCall{{ID: "gemini_call_0", Name: "tool_beta", Arguments: json.RawMessage(`{}`)}}},
			{Role: RoleTool, ToolCallID: "gemini_call_0", Content: `{"ok":2}`},
		},
	})
	if err != nil {
		t.Fatalf("Complete: %v", err)
	}
	var sent geminiRequest
	if err := json.Unmarshal(captured, &sent); err != nil {
		t.Fatalf("unmarshal sent request: %v", err)
	}
	var respNames []string
	for _, c := range sent.Contents {
		for _, part := range c.Parts {
			if part.FunctionResponse != nil {
				respNames = append(respNames, part.FunctionResponse.Name)
			}
		}
	}
	if len(respNames) != 2 || respNames[0] != "tool_alpha" || respNames[1] != "tool_beta" {
		t.Fatalf("functionResponse names = %v, want [tool_alpha tool_beta]", respNames)
	}
}

func TestScrubTextUTF8ControlAndKeyVariants(t *testing.T) {
	key := "sk-key+with/special=chars"
	c := &client{apiKey: key}
	raw := "err \x1b[31m" + key + " " + url.QueryEscape(key) + "\u202e " + strings.Repeat("é", 150)
	scrubbed := c.scrubText(raw)
	if strings.Contains(scrubbed, key) || strings.Contains(scrubbed, url.QueryEscape(key)) {
		t.Fatalf("scrubText leaked key: %q", scrubbed)
	}
	if strings.ContainsAny(scrubbed, "\x1b\u202e") {
		t.Fatalf("scrubText kept control/bidi characters: %q", scrubbed)
	}
	if !utf8.ValidString(scrubbed) || strings.Contains(scrubbed, "?") {
		t.Fatalf("scrubText corrupted UTF-8 boundary: %q", scrubbed)
	}
}
