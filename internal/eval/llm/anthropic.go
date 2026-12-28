package llm

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

const anthropicVersion = "2023-06-01"

type anthropicProvider struct {
	client *client
}

type anthropicRequest struct {
	Model       string             `json:"model"`
	MaxTokens   int                `json:"max_tokens"`
	System      string             `json:"system,omitempty"`
	Messages    []anthropicMessage `json:"messages"`
	Tools       []anthropicTool    `json:"tools,omitempty"`
	Temperature *float64           `json:"temperature,omitempty"`
}

type anthropicMessage struct {
	Role    string           `json:"role"`
	Content []anthropicBlock `json:"content"`
}

type anthropicBlock struct {
	Type      string          `json:"type"`
	Text      string          `json:"text,omitempty"`
	ID        string          `json:"id,omitempty"`
	Name      string          `json:"name,omitempty"`
	Input     json.RawMessage `json:"input,omitempty"`
	ToolUseID string          `json:"tool_use_id,omitempty"`
	Content   *string         `json:"content,omitempty"`
}

type anthropicTool struct {
	Name        string          `json:"name"`
	Description string          `json:"description,omitempty"`
	InputSchema json.RawMessage `json:"input_schema"`
}

type anthropicResponse struct {
	Type    string `json:"type"`
	Content []struct {
		Type  string          `json:"type"`
		Text  string          `json:"text"`
		ID    string          `json:"id"`
		Name  string          `json:"name"`
		Input json.RawMessage `json:"input"`
	} `json:"content"`
	Usage struct {
		InputTokens  int `json:"input_tokens"`
		OutputTokens int `json:"output_tokens"`
	} `json:"usage"`
	Error *struct {
		Type    string `json:"type"`
		Message string `json:"message"`
	} `json:"error"`
}

func (p *anthropicProvider) Complete(ctx context.Context, req CompletionRequest) (CompletionResponse, error) {
	payload, err := p.buildRequest(req)
	if err != nil {
		return CompletionResponse{}, err
	}
	headers := map[string]string{"anthropic-version": anthropicVersion}
	if p.client.apiKey != "" {
		headers["x-api-key"] = p.client.apiKey
	}
	data, res, err := p.client.postJSON(ctx, "/v1/messages", headers, payload)
	if err != nil {
		return CompletionResponse{}, err
	}
	resp, err := p.parseResponse(data)
	if err != nil {
		res.Release()
		return CompletionResponse{}, err
	}
	resp.Usage = p.client.recordUsage(res, resp.Usage, len(data))
	return resp, nil
}

func (p *anthropicProvider) buildRequest(req CompletionRequest) (*anthropicRequest, error) {
	var systems []string
	if req.System != "" {
		systems = append(systems, req.System)
	}
	var messages []anthropicMessage
	appendMessage := func(role string, blocks []anthropicBlock) {
		if len(blocks) == 0 {
			return
		}
		if len(messages) > 0 && messages[len(messages)-1].Role == role {
			messages[len(messages)-1].Content = append(messages[len(messages)-1].Content, blocks...)
			return
		}
		messages = append(messages, anthropicMessage{Role: role, Content: blocks})
	}
	var pendingToolResults []anthropicBlock
	flushToolResults := func() {
		if len(pendingToolResults) == 0 {
			return
		}
		appendMessage(RoleUser, pendingToolResults)
		pendingToolResults = nil
	}

	for _, msg := range req.Messages {
		switch msg.Role {
		case RoleSystem:
			if msg.Content != "" {
				systems = append(systems, msg.Content)
			}
		case RoleUser:
			flushToolResults()
			var blocks []anthropicBlock
			if msg.Content != "" {
				blocks = append(blocks, anthropicBlock{Type: "text", Text: msg.Content})
			}
			appendMessage(RoleUser, blocks)
		case RoleAssistant:
			flushToolResults()
			var blocks []anthropicBlock
			if msg.Content != "" {
				blocks = append(blocks, anthropicBlock{Type: "text", Text: msg.Content})
			}
			for i, call := range msg.ToolCalls {
				if call.Name == "" {
					return nil, fmt.Errorf("llm: anthropic tool call %d missing name", i)
				}
				args, err := normalizeToolCallArguments(call.Arguments)
				if err != nil {
					return nil, fmt.Errorf("llm: anthropic tool call %q: %w", call.Name, err)
				}
				id := call.ID
				if id == "" {
					id = fmt.Sprintf("anthropic_call_%d", i)
				}
				blocks = append(blocks, anthropicBlock{
					Type:  "tool_use",
					ID:    id,
					Name:  call.Name,
					Input: args,
				})
			}
			appendMessage(RoleAssistant, blocks)
		case RoleTool:
			if msg.ToolCallID == "" {
				return nil, errors.New("llm: anthropic tool result missing tool_use_id")
			}
			content := msg.Content
			pendingToolResults = append(pendingToolResults, anthropicBlock{
				Type:      "tool_result",
				ToolUseID: msg.ToolCallID,
				Content:   &content,
			})
		default:
			return nil, fmt.Errorf("llm: unsupported message role %q", msg.Role)
		}
	}
	flushToolResults()
	if len(messages) == 0 {
		return nil, errors.New("llm: anthropic request requires at least one message")
	}

	tools := make([]anthropicTool, 0, len(req.Tools))
	for _, spec := range req.Tools {
		schema, err := validateToolSpec(spec)
		if err != nil {
			return nil, err
		}
		tools = append(tools, anthropicTool{
			Name:        spec.Name,
			Description: spec.Description,
			InputSchema: schema,
		})
	}
	return &anthropicRequest{
		Model:       p.client.model,
		MaxTokens:   outputTokenLimit(req),
		System:      strings.Join(systems, "\n\n"),
		Messages:    messages,
		Tools:       tools,
		Temperature: optionalTemperature(req.Temperature),
	}, nil
}

func (p *anthropicProvider) parseResponse(data []byte) (CompletionResponse, error) {
	var parsed anthropicResponse
	if err := json.Unmarshal(data, &parsed); err != nil {
		return CompletionResponse{}, fmt.Errorf("llm: decode anthropic response: %w", err)
	}
	if parsed.Error != nil || parsed.Type == "error" {
		message := ""
		if parsed.Error != nil {
			message = p.client.scrubText(parsed.Error.Message)
			if message == "" {
				message = p.client.scrubText(parsed.Error.Type)
			}
		}
		return CompletionResponse{}, fmt.Errorf("llm: anthropic error response: %s", message)
	}
	if len(parsed.Content) == 0 {
		return CompletionResponse{}, errors.New("llm: anthropic response missing content")
	}
	var out CompletionResponse
	var texts []string
	for i, block := range parsed.Content {
		switch block.Type {
		case "text":
			texts = append(texts, block.Text)
		case "tool_use":
			if block.Name == "" {
				return CompletionResponse{}, fmt.Errorf("llm: anthropic tool_use block %d missing name", i)
			}
			args, err := normalizeToolCallArguments(block.Input)
			if err != nil {
				return CompletionResponse{}, fmt.Errorf("llm: anthropic tool_use %q arguments: %w", block.Name, err)
			}
			id := block.ID
			if id == "" {
				id = fmt.Sprintf("anthropic_call_%d", i)
			}
			out.ToolCalls = append(out.ToolCalls, ToolCall{ID: id, Name: block.Name, Arguments: args})
		}
	}
	out.Content = strings.Join(texts, "")
	out.Usage = normalizeUsage(parsed.Usage.InputTokens, parsed.Usage.OutputTokens, 0)
	return out, nil
}
