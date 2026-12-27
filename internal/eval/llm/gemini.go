package llm

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
)

type geminiProvider struct {
	client *client
}

type geminiRequest struct {
	SystemInstruction *geminiContent          `json:"systemInstruction,omitempty"`
	Contents          []geminiContent         `json:"contents"`
	Tools             []geminiTool            `json:"tools,omitempty"`
	GenerationConfig  *geminiGenerationConfig `json:"generationConfig,omitempty"`
}

type geminiContent struct {
	Role  string       `json:"role,omitempty"`
	Parts []geminiPart `json:"parts"`
}

type geminiPart struct {
	Text             string                  `json:"text,omitempty"`
	FunctionCall     *geminiFunctionCall     `json:"functionCall,omitempty"`
	FunctionResponse *geminiFunctionResponse `json:"functionResponse,omitempty"`
}

type geminiFunctionCall struct {
	Name string          `json:"name"`
	Args json.RawMessage `json:"args,omitempty"`
}

type geminiFunctionResponse struct {
	Name     string          `json:"name"`
	Response json.RawMessage `json:"response"`
}

type geminiTool struct {
	FunctionDeclarations []geminiFunctionDeclaration `json:"functionDeclarations"`
}

type geminiFunctionDeclaration struct {
	Name        string          `json:"name"`
	Description string          `json:"description,omitempty"`
	Parameters  json.RawMessage `json:"parameters,omitempty"`
}

type geminiGenerationConfig struct {
	MaxOutputTokens int      `json:"maxOutputTokens"`
	Temperature     *float64 `json:"temperature,omitempty"`
}

type geminiResponse struct {
	Candidates []struct {
		Content struct {
			Role  string `json:"role"`
			Parts []struct {
				Text         string `json:"text"`
				FunctionCall *struct {
					ID   string          `json:"id"`
					Name string          `json:"name"`
					Args json.RawMessage `json:"args"`
				} `json:"functionCall"`
			} `json:"parts"`
		} `json:"content"`
		FinishReason string `json:"finishReason"`
	} `json:"candidates"`
	PromptFeedback *struct {
		BlockReason string `json:"blockReason"`
	} `json:"promptFeedback"`
	UsageMetadata struct {
		PromptTokenCount     int `json:"promptTokenCount"`
		CandidatesTokenCount int `json:"candidatesTokenCount"`
		TotalTokenCount      int `json:"totalTokenCount"`
	} `json:"usageMetadata"`
	Error *struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
		Status  string `json:"status"`
	} `json:"error"`
}

func (p *geminiProvider) Complete(ctx context.Context, req CompletionRequest) (CompletionResponse, error) {
	payload, err := p.buildRequest(req)
	if err != nil {
		return CompletionResponse{}, err
	}
	headers := map[string]string{}
	if p.client.apiKey != "" {
		headers["x-goog-api-key"] = p.client.apiKey
	}
	path := "/v1beta/models/" + url.PathEscape(p.client.model) + ":generateContent"
	data, err := p.client.postJSON(ctx, path, headers, payload)
	if err != nil {
		return CompletionResponse{}, err
	}
	resp, err := p.parseResponse(data)
	if err != nil {
		p.client.budget.Release()
		return CompletionResponse{}, err
	}
	resp.Usage = p.client.recordUsage(resp.Usage)
	return resp, nil
}

func (p *geminiProvider) buildRequest(req CompletionRequest) (*geminiRequest, error) {
	var systems []string
	if req.System != "" {
		systems = append(systems, req.System)
	}
	toolNamesByID := make(map[string]string)
	for _, msg := range req.Messages {
		if msg.Role == RoleAssistant {
			for _, call := range msg.ToolCalls {
				if call.ID != "" && call.Name != "" {
					toolNamesByID[call.ID] = call.Name
				}
			}
		}
	}

	var contents []geminiContent
	appendContent := func(role string, parts []geminiPart) {
		if len(parts) == 0 {
			return
		}
		if len(contents) > 0 && contents[len(contents)-1].Role == role {
			contents[len(contents)-1].Parts = append(contents[len(contents)-1].Parts, parts...)
			return
		}
		contents = append(contents, geminiContent{Role: role, Parts: parts})
	}
	var pendingResponses []geminiPart
	flushResponses := func() {
		if len(pendingResponses) == 0 {
			return
		}
		appendContent(RoleUser, pendingResponses)
		pendingResponses = nil
	}

	for _, msg := range req.Messages {
		switch msg.Role {
		case RoleSystem:
			if msg.Content != "" {
				systems = append(systems, msg.Content)
			}
		case RoleUser:
			flushResponses()
			var parts []geminiPart
			if msg.Content != "" {
				parts = append(parts, geminiPart{Text: msg.Content})
			}
			appendContent(RoleUser, parts)
		case RoleAssistant:
			flushResponses()
			var parts []geminiPart
			if msg.Content != "" {
				parts = append(parts, geminiPart{Text: msg.Content})
			}
			for i, call := range msg.ToolCalls {
				if call.Name == "" {
					return nil, fmt.Errorf("llm: gemini tool call %d missing name", i)
				}
				args, err := normalizeToolCallArguments(call.Arguments)
				if err != nil {
					return nil, fmt.Errorf("llm: gemini tool call %q: %w", call.Name, err)
				}
				parts = append(parts, geminiPart{FunctionCall: &geminiFunctionCall{Name: call.Name, Args: args}})
			}
			appendContent("model", parts)
		case RoleTool:
			name := msg.ToolName
			if name == "" {
				name = toolNamesByID[msg.ToolCallID]
			}
			if name == "" {
				return nil, errors.New("llm: gemini function response missing tool name")
			}
			response, err := geminiResponsePayload(msg.Content)
			if err != nil {
				return nil, err
			}
			pendingResponses = append(pendingResponses, geminiPart{
				FunctionResponse: &geminiFunctionResponse{Name: name, Response: response},
			})
		default:
			return nil, fmt.Errorf("llm: unsupported message role %q", msg.Role)
		}
	}
	flushResponses()
	if len(contents) == 0 {
		return nil, errors.New("llm: gemini request requires at least one content entry")
	}

	tools := make([]geminiTool, 0, len(req.Tools))
	if len(req.Tools) > 0 {
		declarations := make([]geminiFunctionDeclaration, 0, len(req.Tools))
		for _, spec := range req.Tools {
			schema, err := validateToolSpec(spec)
			if err != nil {
				return nil, err
			}
			declarations = append(declarations, geminiFunctionDeclaration{
				Name:        spec.Name,
				Description: spec.Description,
				Parameters:  schema,
			})
		}
		tools = append(tools, geminiTool{FunctionDeclarations: declarations})
	}

	var systemInstruction *geminiContent
	if len(systems) > 0 {
		systemInstruction = &geminiContent{
			Parts: []geminiPart{{Text: strings.Join(systems, "\n\n")}},
		}
	}
	return &geminiRequest{
		SystemInstruction: systemInstruction,
		Contents:          contents,
		Tools:             tools,
		GenerationConfig: &geminiGenerationConfig{
			MaxOutputTokens: outputTokenLimit(req),
			Temperature:     optionalTemperature(req.Temperature),
		},
	}, nil
}

func geminiResponsePayload(content string) (json.RawMessage, error) {
	trimmed := strings.TrimSpace(content)
	if trimmed != "" && strings.HasPrefix(trimmed, "{") && json.Valid([]byte(trimmed)) {
		var obj map[string]any
		if err := json.Unmarshal([]byte(trimmed), &obj); err == nil {
			return compactJSON(json.RawMessage(trimmed))
		}
	}
	wrapped, err := json.Marshal(map[string]string{"result": content})
	if err != nil {
		return nil, fmt.Errorf("llm: encode gemini function response: %w", err)
	}
	return json.RawMessage(wrapped), nil
}

func (p *geminiProvider) parseResponse(data []byte) (CompletionResponse, error) {
	var parsed geminiResponse
	if err := json.Unmarshal(data, &parsed); err != nil {
		return CompletionResponse{}, fmt.Errorf("llm: decode gemini response: %w", err)
	}
	if parsed.Error != nil {
		message := p.client.scrubText(parsed.Error.Message)
		if message == "" {
			message = p.client.scrubText(parsed.Error.Status)
		}
		return CompletionResponse{}, fmt.Errorf("llm: gemini error response: %s", message)
	}
	if len(parsed.Candidates) == 0 {
		if parsed.PromptFeedback != nil && parsed.PromptFeedback.BlockReason != "" {
			return CompletionResponse{}, fmt.Errorf("llm: gemini prompt blocked: %s", p.client.scrubText(parsed.PromptFeedback.BlockReason))
		}
		return CompletionResponse{}, errors.New("llm: gemini response missing candidates")
	}
	parts := parsed.Candidates[0].Content.Parts
	if len(parts) == 0 {
		return CompletionResponse{}, errors.New("llm: gemini response missing content parts")
	}

	var out CompletionResponse
	var texts []string
	for i, part := range parts {
		if part.Text != "" {
			texts = append(texts, part.Text)
		}
		if part.FunctionCall == nil {
			continue
		}
		name := part.FunctionCall.Name
		if name == "" {
			return CompletionResponse{}, fmt.Errorf("llm: gemini functionCall %d missing name", i)
		}
		args, err := normalizeToolCallArguments(part.FunctionCall.Args)
		if err != nil {
			return CompletionResponse{}, fmt.Errorf("llm: gemini functionCall %q arguments: %w", name, err)
		}
		id := part.FunctionCall.ID
		if id == "" {
			id = fmt.Sprintf("gemini_call_%d", i)
		}
		out.ToolCalls = append(out.ToolCalls, ToolCall{ID: id, Name: name, Arguments: args})
	}
	out.Content = strings.Join(texts, "")
	out.Usage = normalizeUsage(
		parsed.UsageMetadata.PromptTokenCount,
		parsed.UsageMetadata.CandidatesTokenCount,
		parsed.UsageMetadata.TotalTokenCount,
	)
	return out, nil
}
