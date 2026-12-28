package llm

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
)

type openAIProvider struct {
	client *client
}

type openAIRequest struct {
	Model       string          `json:"model"`
	Messages    []openAIMessage `json:"messages"`
	Tools       []openAITool    `json:"tools,omitempty"`
	MaxTokens   int             `json:"max_tokens"`
	Temperature *float64        `json:"temperature,omitempty"`
}

type openAIMessage struct {
	Role       string           `json:"role"`
	Content    string           `json:"content"`
	ToolCalls  []openAIToolCall `json:"tool_calls,omitempty"`
	ToolCallID string           `json:"tool_call_id,omitempty"`
}

type openAITool struct {
	Type     string         `json:"type"`
	Function openAIFunction `json:"function"`
}

type openAIFunction struct {
	Name        string          `json:"name"`
	Description string          `json:"description,omitempty"`
	Parameters  json.RawMessage `json:"parameters,omitempty"`
}

type openAIToolCall struct {
	ID       string             `json:"id"`
	Type     string             `json:"type,omitempty"`
	Function openAIFunctionCall `json:"function"`
}

type openAIFunctionCall struct {
	Name      string `json:"name"`
	Arguments string `json:"arguments"`
}

type openAIResponse struct {
	Choices []struct {
		Message struct {
			Content   string           `json:"content"`
			ToolCalls []openAIToolCall `json:"tool_calls"`
		} `json:"message"`
	} `json:"choices"`
	Usage struct {
		PromptTokens     int `json:"prompt_tokens"`
		CompletionTokens int `json:"completion_tokens"`
		TotalTokens      int `json:"total_tokens"`
	} `json:"usage"`
	Error *struct {
		Message string `json:"message"`
		Type    string `json:"type"`
	} `json:"error"`
}

func (p *openAIProvider) Complete(ctx context.Context, req CompletionRequest) (CompletionResponse, error) {
	payload, err := p.buildRequest(req)
	if err != nil {
		return CompletionResponse{}, err
	}
	headers := map[string]string{}
	if p.client.apiKey != "" {
		headers["Authorization"] = "Bearer " + p.client.apiKey
	}
	data, res, err := p.client.postJSON(ctx, "/v1/chat/completions", headers, payload)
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

func (p *openAIProvider) buildRequest(req CompletionRequest) (*openAIRequest, error) {
	messages := make([]openAIMessage, 0, len(req.Messages)+1)
	if req.System != "" {
		messages = append(messages, openAIMessage{Role: RoleSystem, Content: req.System})
	}
	for _, msg := range req.Messages {
		switch msg.Role {
		case RoleSystem, RoleUser:
			messages = append(messages, openAIMessage{Role: msg.Role, Content: msg.Content})
		case RoleAssistant:
			calls := make([]openAIToolCall, 0, len(msg.ToolCalls))
			for i, call := range msg.ToolCalls {
				if call.Name == "" {
					return nil, fmt.Errorf("llm: openai tool call %d missing name", i)
				}
				args, err := normalizeToolCallArguments(call.Arguments)
				if err != nil {
					return nil, fmt.Errorf("llm: openai tool call %q: %w", call.Name, err)
				}
				id := call.ID
				if id == "" {
					id = fmt.Sprintf("openai_call_%d", i)
				}
				calls = append(calls, openAIToolCall{
					ID:       id,
					Type:     "function",
					Function: openAIFunctionCall{Name: call.Name, Arguments: string(args)},
				})
			}
			messages = append(messages, openAIMessage{
				Role:      RoleAssistant,
				Content:   msg.Content,
				ToolCalls: calls,
			})
		case RoleTool:
			if msg.ToolCallID == "" {
				return nil, errors.New("llm: openai tool result missing tool_call_id")
			}
			messages = append(messages, openAIMessage{
				Role:       RoleTool,
				Content:    msg.Content,
				ToolCallID: msg.ToolCallID,
			})
		default:
			return nil, fmt.Errorf("llm: unsupported message role %q", msg.Role)
		}
	}

	tools := make([]openAITool, 0, len(req.Tools))
	for _, spec := range req.Tools {
		schema, err := validateToolSpec(spec)
		if err != nil {
			return nil, err
		}
		tools = append(tools, openAITool{
			Type: "function",
			Function: openAIFunction{
				Name:        spec.Name,
				Description: spec.Description,
				Parameters:  schema,
			},
		})
	}
	return &openAIRequest{
		Model:       p.client.model,
		Messages:    messages,
		Tools:       tools,
		MaxTokens:   outputTokenLimit(req),
		Temperature: optionalTemperature(req.Temperature),
	}, nil
}

func (p *openAIProvider) parseResponse(data []byte) (CompletionResponse, error) {
	var parsed openAIResponse
	if err := json.Unmarshal(data, &parsed); err != nil {
		return CompletionResponse{}, fmt.Errorf("llm: decode openai response: %w", err)
	}
	if parsed.Error != nil {
		message := p.client.scrubText(parsed.Error.Message)
		if message == "" {
			return CompletionResponse{}, fmt.Errorf("llm: openai error response: %s", p.client.scrubText(parsed.Error.Type))
		}
		return CompletionResponse{}, fmt.Errorf("llm: openai error response: %s", message)
	}
	if len(parsed.Choices) == 0 {
		return CompletionResponse{}, errors.New("llm: openai response missing choices")
	}
	out := CompletionResponse{Content: parsed.Choices[0].Message.Content}
	for i, call := range parsed.Choices[0].Message.ToolCalls {
		name := call.Function.Name
		if name == "" {
			return CompletionResponse{}, fmt.Errorf("llm: openai tool call %d missing function name", i)
		}
		rawArgs := []byte(call.Function.Arguments)
		args, err := normalizeToolCallArguments(rawArgs)
		if err != nil {
			return CompletionResponse{}, fmt.Errorf("llm: openai tool call %q arguments: %w", name, err)
		}
		id := call.ID
		if id == "" {
			id = fmt.Sprintf("openai_call_%d", i)
		}
		out.ToolCalls = append(out.ToolCalls, ToolCall{ID: id, Name: name, Arguments: args})
	}
	out.Usage = normalizeUsage(
		parsed.Usage.PromptTokens,
		parsed.Usage.CompletionTokens,
		parsed.Usage.TotalTokens,
	)
	return out, nil
}
