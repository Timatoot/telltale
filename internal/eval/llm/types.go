// Package llm implements the pure-Go multi-dialect LLM provider client used by
// the Stage 2 evaluation harness. It speaks the OpenAI-compatible, Anthropic,
// and Gemini wire protocols directly over net/http with hardened SSRF
// protections, strict token-budget accounting, and fail-closed API-key
// redaction.
package llm

import (
	"context"
	"encoding/json"
	"errors"
)

// ErrTokenBudgetExhausted is returned before sending a request whose estimated
// token cost exceeds the remaining cumulative token budget.
var ErrTokenBudgetExhausted = errors.New("llm: token budget exhausted")

const (
	// RoleSystem identifies a system instruction message.
	RoleSystem = "system"
	// RoleUser identifies a user message.
	RoleUser = "user"
	// RoleAssistant identifies an assistant message.
	RoleAssistant = "assistant"
	// RoleTool identifies a tool result message.
	RoleTool = "tool"

	// DefaultMaxOutputTokens is the per-turn output cap when
	// CompletionRequest.MaxTokens is unset.
	DefaultMaxOutputTokens = 1024
)

// ToolSpec is a provider-agnostic tool definition exposed to the LLM.
type ToolSpec struct {
	Name        string // Unique tool name exposed to the LLM
	Description string
	InputSchema json.RawMessage // Valid JSON Schema object
}

// ToolCall is a tool invocation proposed by the model.
type ToolCall struct {
	ID        string
	Name      string
	Arguments json.RawMessage
}

// Message is one provider-agnostic chat turn.
type Message struct {
	Role       string // "system" | "user" | "assistant" | "tool"
	Content    string
	ToolCalls  []ToolCall
	ToolCallID string // Set when Role == "tool"
	ToolName   string // Set when Role == "tool" (needed by Gemini functionResponse)
}

// CompletionRequest is a single chat completion request.
type CompletionRequest struct {
	System      string
	Messages    []Message
	Tools       []ToolSpec
	MaxTokens   int // Per-turn output cap (default 1024)
	Temperature float64
}

// Usage reports token consumption for one completion.
type Usage struct {
	PromptTokens     int
	CompletionTokens int
	TotalTokens      int
}

// CompletionResponse is a normalized completion result.
type CompletionResponse struct {
	Content   string
	ToolCalls []ToolCall
	Usage     Usage
}

// Provider is the common interface implemented by each wire dialect.
type Provider interface {
	Complete(ctx context.Context, req CompletionRequest) (CompletionResponse, error)
}
