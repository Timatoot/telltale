package escalate

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/Timatoot/telltale/internal/eval/llm"
	"github.com/Timatoot/telltale/internal/mcpclient"
	"github.com/Timatoot/telltale/internal/model"
)

type providerFunc func(context.Context, llm.CompletionRequest) (llm.CompletionResponse, error)

type scriptedProvider struct {
	mu       sync.Mutex
	calls    int
	requests []llm.CompletionRequest
	fn       providerFunc
}

func (p *scriptedProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.CompletionResponse, error) {
	p.mu.Lock()
	p.calls++
	p.requests = append(p.requests, req)
	fn := p.fn
	p.mu.Unlock()
	if fn == nil {
		return llm.CompletionResponse{}, nil
	}
	return fn(ctx, req)
}

func (p *scriptedProvider) callCount() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.calls
}

func (p *scriptedProvider) captured() []llm.CompletionRequest {
	p.mu.Lock()
	defer p.mu.Unlock()
	return slices.Clone(p.requests)
}

func decodeInventoryFromPrompt(t *testing.T, prompt string) []dependencyCatalogEntry {
	t.Helper()
	const open = "<untrusted_inventory>\n"
	const close = "\n</untrusted_inventory>"
	start := strings.Index(prompt, open)
	end := strings.Index(prompt, close)
	if start < 0 || end < 0 || end < start {
		t.Fatalf("inventory delimiters missing from prompt: %q", prompt)
	}
	var entries []dependencyCatalogEntry
	if err := json.Unmarshal([]byte(prompt[start+len(open):end]), &entries); err != nil {
		t.Fatalf("decode inventory: %v", err)
	}
	return entries
}

func TestBuildDependencyMapParsesEdges(t *testing.T) {
	provider := &scriptedProvider{fn: func(context.Context, llm.CompletionRequest) (llm.CompletionResponse, error) {
		return llm.CompletionResponse{Content: `{"edges":[{"producer_tool":"create_session","output_hint":"session_id","consumer_tool":"run_with_session","input_param":"session_id"}]}`}, nil
	}}
	scan := &model.ScanReport{
		Inventory: []model.ToolFact{{
			ToolID: "tool-create", Name: "create_session", DeclaredDescription: new("Creates a session"),
			Parameters: []model.Parameter{{Name: "label", DeclaredType: "string"}},
		}},
		Resources: []model.ResourceFact{{
			ResourceID: "res:session", Name: "sessions", URITemplate: "fixture://sessions/{id}",
			Parameters: []string{"id"}, ParameterTypes: map[string]string{"id": "string"},
		}},
	}
	tools := []mcpclient.LiveTool{{
		Name:        "create_session",
		Description: new("Create a session id"),
		InputSchema: json.RawMessage(`{"type":"object","properties":{"label":{"type":"string"}}}`),
	}}
	resources := []mcpclient.LiveResource{{URI: "fixture://sessions/{id}", Name: "sessions", Description: new("Stored sessions")}}
	budget := llm.NewTokenBudget(10000)

	got, err := BuildDependencyMap(t.Context(), provider, budget, scan, tools, resources)
	if err != nil {
		t.Fatalf("BuildDependencyMap: %v", err)
	}
	want := DependencyMap{Edges: []DependencyEdge{{
		ProducerTool: "create_session",
		OutputHint:   "session_id",
		ConsumerTool: "run_with_session",
		InputParam:   "session_id",
	}}}
	if !slices.Equal(got.Edges, want.Edges) {
		t.Fatalf("edges = %+v, want %+v", got.Edges, want.Edges)
	}
	requests := provider.captured()
	if len(requests) != 1 {
		t.Fatalf("provider calls = %d, want 1", len(requests))
	}
	if !strings.Contains(requests[0].System, "producer-to-consumer") {
		t.Fatalf("system prompt missing dependency instructions: %q", requests[0].System)
	}
	if len(requests[0].Messages) != 1 || requests[0].Messages[0].Role != llm.RoleUser {
		t.Fatalf("messages = %+v", requests[0].Messages)
	}
	entries := decodeInventoryFromPrompt(t, requests[0].Messages[0].Content)
	if len(entries) != 2 {
		t.Fatalf("inventory entries = %d, want 2: %+v", len(entries), entries)
	}
	if entries[0].Kind != "tool" || entries[0].Name != "create_session" || entries[0].Description != "Create a session id" {
		t.Fatalf("tool entry = %+v", entries[0])
	}
	if len(entries[0].Parameters) != 1 || entries[0].Parameters[0] != (dependencyParameter{Name: "label", Type: "string"}) {
		t.Fatalf("tool parameters = %+v", entries[0].Parameters)
	}
	if entries[1].Kind != "resource" || entries[1].Name != "sessions" || entries[1].URI != "fixture://sessions/{id}" {
		t.Fatalf("resource entry = %+v", entries[1])
	}
	if len(entries[1].Parameters) != 1 || entries[1].Parameters[0] != (dependencyParameter{Name: "id", Type: "string"}) {
		t.Fatalf("resource parameters = %+v", entries[1].Parameters)
	}
}

func TestBuildDependencyMapDegradesOnInvalidJSON(t *testing.T) {
	for _, tc := range []struct {
		name    string
		content string
	}{
		{"prose", "This is not JSON"},
		{"truncated", `{"edges":[`},
		{"wrong type", `{"edges":"nope"}`},
		{"oversized", `{"edges":[]}` + strings.Repeat(" ", maxDependencyResponseBytes+1)},
		{"trailing garbage", `{"edges":[]} trailing`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			provider := &scriptedProvider{fn: func(context.Context, llm.CompletionRequest) (llm.CompletionResponse, error) {
				return llm.CompletionResponse{Content: tc.content}, nil
			}}
			got, err := BuildDependencyMap(t.Context(), provider, llm.NewTokenBudget(10000), &model.ScanReport{}, nil, nil)
			if err != nil {
				t.Fatalf("BuildDependencyMap returned error: %v", err)
			}
			if len(got.Edges) != 0 {
				t.Fatalf("edges = %+v, want empty", got.Edges)
			}
		})
	}
}

func TestBuildDependencyMapCapsInventoryAndDescriptions(t *testing.T) {
	provider := &scriptedProvider{fn: func(context.Context, llm.CompletionRequest) (llm.CompletionResponse, error) {
		return llm.CompletionResponse{Content: `{"edges":[]}`}, nil
	}}
	var tools []mcpclient.LiveTool
	for i := range 45 {
		description := fmt.Sprintf("tool-%02d %s\u202e", i, strings.Repeat("a", 1000))
		tools = append(tools, mcpclient.LiveTool{
			Name:        fmt.Sprintf("tool-%02d", i),
			Description: &description,
			InputSchema: json.RawMessage(`{"type":"object","properties":{"value":{"type":"string"},"count":{"type":["integer","null"]}}}`),
		})
	}
	var resources []mcpclient.LiveResource
	for i := range 45 {
		resources = append(resources, mcpclient.LiveResource{
			URI:         fmt.Sprintf("fixture://r/%02d", i),
			Name:        fmt.Sprintf("resource-%02d", i),
			Description: new(strings.Repeat("b", 1000)),
		})
	}
	got, err := BuildDependencyMap(t.Context(), provider, nil, &model.ScanReport{}, tools, resources)
	if err != nil || len(got.Edges) != 0 {
		t.Fatalf("BuildDependencyMap = %+v, %v", got, err)
	}
	requests := provider.captured()
	if len(requests) != 1 {
		t.Fatalf("provider calls = %d", len(requests))
	}
	prompt := requests[0].Messages[0].Content
	if strings.Contains(prompt, "\u202e") {
		t.Fatal("raw bidi character leaked into dependency prompt")
	}
	entries := decodeInventoryFromPrompt(t, prompt)
	if len(entries) != maxDependencyEntries {
		t.Fatalf("inventory entries = %d, want %d", len(entries), maxDependencyEntries)
	}
	if len(entries[0].Description) != maxDependencyDescriptionSize {
		t.Fatalf("description length = %d, want %d", len(entries[0].Description), maxDependencyDescriptionSize)
	}
	if len(entries[0].Parameters) != 2 ||
		entries[0].Parameters[0] != (dependencyParameter{Name: "count", Type: "integer|null"}) ||
		entries[0].Parameters[1] != (dependencyParameter{Name: "value", Type: "string"}) {
		t.Fatalf("parameters = %+v", entries[0].Parameters)
	}
}

func TestBuildDependencyMapCapsEdges(t *testing.T) {
	var edges []DependencyEdge
	for i := range 70 {
		edges = append(edges, DependencyEdge{
			ProducerTool: fmt.Sprintf("producer-%02d", i),
			OutputHint:   "id",
			ConsumerTool: fmt.Sprintf("consumer-%02d", i),
			InputParam:   "id",
		})
	}
	content, err := json.Marshal(DependencyMap{Edges: edges})
	if err != nil {
		t.Fatal(err)
	}
	provider := &scriptedProvider{fn: func(context.Context, llm.CompletionRequest) (llm.CompletionResponse, error) {
		return llm.CompletionResponse{Content: string(content)}, nil
	}}
	got, err := BuildDependencyMap(t.Context(), provider, nil, &model.ScanReport{}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Edges) != maxDependencyEdges {
		t.Fatalf("edges = %d, want %d", len(got.Edges), maxDependencyEdges)
	}
	if got.Edges[0].ProducerTool != "producer-00" || got.Edges[len(got.Edges)-1].ProducerTool != "producer-63" {
		t.Fatalf("unexpected capped edges: first=%+v last=%+v", got.Edges[0], got.Edges[len(got.Edges)-1])
	}
}

func TestBuildDependencyMapErrorsAndBudget(t *testing.T) {
	providerErr := errors.New("provider unavailable")
	provider := &scriptedProvider{fn: func(context.Context, llm.CompletionRequest) (llm.CompletionResponse, error) {
		return llm.CompletionResponse{}, providerErr
	}}
	_, err := BuildDependencyMap(t.Context(), provider, nil, &model.ScanReport{}, nil, nil)
	if !errors.Is(err, providerErr) {
		t.Fatalf("error = %v, want provider error", err)
	}

	okProvider := &scriptedProvider{fn: func(context.Context, llm.CompletionRequest) (llm.CompletionResponse, error) {
		return llm.CompletionResponse{Content: `{"edges":[]}`}, nil
	}}
	_, err = BuildDependencyMap(t.Context(), okProvider, llm.NewTokenBudget(0), &model.ScanReport{}, nil, nil)
	if !errors.Is(err, llm.ErrTokenBudgetExhausted) {
		t.Fatalf("error = %v, want ErrTokenBudgetExhausted", err)
	}
	if okProvider.callCount() != 0 {
		t.Fatalf("provider called %d times with exhausted budget", okProvider.callCount())
	}
}

func TestBuildDependencyMapStaticFallback(t *testing.T) {
	provider := &scriptedProvider{fn: func(context.Context, llm.CompletionRequest) (llm.CompletionResponse, error) {
		return llm.CompletionResponse{Content: `{"edges":[]}`}, nil
	}}
	scan := &model.ScanReport{
		Inventory: []model.ToolFact{{
			ToolID: "py:s.py:read", Name: "read", DeclaredDescription: new("Read a file"),
			Parameters: []model.Parameter{{Name: "path", DeclaredType: "string"}},
		}},
		Resources: []model.ResourceFact{{
			ResourceID: "res:1", Name: "notes", URITemplate: "file://notes/{id}", Parameters: []string{"id"},
		}},
	}
	got, err := BuildDependencyMap(t.Context(), provider, nil, scan, nil, nil)
	if err != nil || len(got.Edges) != 0 {
		t.Fatalf("BuildDependencyMap = %+v, %v", got, err)
	}
	entries := decodeInventoryFromPrompt(t, provider.captured()[0].Messages[0].Content)
	if len(entries) != 2 || entries[0].Name != "read" || entries[0].Description != "Read a file" ||
		entries[1].Name != "notes" || entries[1].URI != "file://notes/{id}" {
		t.Fatalf("static fallback entries = %+v", entries)
	}
}
