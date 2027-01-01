// Package mcpclient speaks MCP JSON-RPC over an already isolated stdio session.
package mcpclient

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
)

var (
	ErrHandshakeFailed    = errors.New("MCP handshake failed")
	ErrProtocolViolation  = errors.New("MCP protocol violation")
	ErrResponseTruncated  = errors.New("MCP response exceeded frame limit")
	ErrTimeout            = errors.New("MCP deadline exceeded")
	ErrServerCrash        = errors.New("MCP peer disconnected")
	ErrMethodNotSupported = errors.New("MCP method not supported")
)

// Raw IDs preserve the distinction between a peer's string and numeric IDs.
type envelope struct {
	Version string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method,omitempty"`
	Params  json.RawMessage `json:"params,omitempty"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   json.RawMessage `json:"error,omitempty"`
}

type initializeParams struct {
	ProtocolVersion string         `json:"protocolVersion"`
	Capabilities    struct{}       `json:"capabilities"`
	ClientInfo      implementation `json:"clientInfo"`
}

type implementation struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

type initializeResult struct {
	ProtocolVersion string  `json:"protocolVersion"`
	Instructions    *string `json:"instructions,omitempty"`
	Capabilities    struct {
		Prompts json.RawMessage `json:"prompts,omitempty"`
	} `json:"capabilities,omitempty"`
}

type listParams struct {
	Cursor *string        `json:"cursor,omitempty"`
	Meta   map[string]any `json:"_meta,omitempty"`
}

type listResult struct {
	Tools             json.RawMessage `json:"tools"`
	Resources         json.RawMessage `json:"resources"`
	ResourceTemplates json.RawMessage `json:"resourceTemplates"`
	Prompts           json.RawMessage `json:"prompts"`
	NextCursor        *string         `json:"nextCursor"`
}

// LivePromptArgument is one argument entry returned by prompts/list.
type LivePromptArgument struct {
	Name        string  `json:"name"`
	Description *string `json:"description,omitempty"`
	Type        string  `json:"type,omitempty"`
	Required    bool    `json:"required,omitempty"`
}

// LivePrompt is one prompt entry returned by prompts/list.
type LivePrompt struct {
	Name        string               `json:"name"`
	Title       *string              `json:"title,omitempty"`
	Description *string              `json:"description,omitempty"`
	Arguments   []LivePromptArgument `json:"arguments,omitempty"`
}

// PromptMessage is one message returned by prompts/get. Content retains the
// verbatim MCP content block for consumers that inspect non-text variants.
type PromptMessage struct {
	Role    string          `json:"role"`
	Content json.RawMessage `json:"content"`
}

// Text returns the text value when this message carries a text content block.
func (m PromptMessage) Text() (string, bool) {
	var block struct {
		Type string `json:"type"`
		Text string `json:"text"`
	}
	if json.Unmarshal(m.Content, &block) != nil || block.Type != "text" {
		return "", false
	}
	return block.Text, true
}

// GetPromptResult retains the matching response frame (without its delimiter),
// even for JSON-RPC error replies.
type GetPromptResult struct {
	RawFrame    []byte          `json:"-"`
	Description *string         `json:"description,omitempty"`
	Messages    []PromptMessage `json:"messages"`
}

func (r *GetPromptResult) decode(raw json.RawMessage) bool {
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil {
		return false
	}
	messagesRaw, ok := fields["messages"]
	if !ok || len(messagesRaw) == 0 || messagesRaw[0] != '[' {
		return false
	}
	messages, err := appendPage(nil, messagesRaw, validPromptMessage)
	if err != nil {
		return false
	}
	if messages == nil {
		messages = []PromptMessage{}
	}
	var description *string
	if rawDescription := fields["description"]; len(rawDescription) > 0 && string(rawDescription) != "null" {
		if !isJSONString(rawDescription) {
			return false
		}
		var value string
		if json.Unmarshal(rawDescription, &value) != nil {
			return false
		}
		description = &value
	}
	r.Description, r.Messages = description, messages
	return true
}

func validPromptMessage(message PromptMessage) bool {
	if message.Role != "user" && message.Role != "assistant" {
		return false
	}
	return validBlock(message.Content)
}

// ToolAnnotations mirrors optional MCP tool annotation hints from tools/list.
type ToolAnnotations struct {
	Title           *string `json:"title,omitempty"`
	ReadOnlyHint    *bool   `json:"readOnlyHint"`
	DestructiveHint *bool   `json:"destructiveHint"`
	OpenWorldHint   *bool   `json:"openWorldHint"`
}

// LiveTool keeps the peer's schema intact for the inventory consumer.
type LiveTool struct {
	Name        string          `json:"name"`
	Title       *string         `json:"title,omitempty"`
	Description *string         `json:"description"`
	InputSchema json.RawMessage `json:"inputSchema"`
	Annotations ToolAnnotations `json:"annotations"`
}

// LiveResource is an entry returned by resources/list.
type LiveResource struct {
	URI         string  `json:"uri"`
	Name        string  `json:"name"`
	Title       *string `json:"title,omitempty"`
	Description *string `json:"description,omitempty"`
	MimeType    *string `json:"mimeType,omitempty"`
}

// LiveResourceTemplate is an entry returned by resources/templates/list.
type LiveResourceTemplate struct {
	URITemplate string  `json:"uriTemplate"`
	Name        string  `json:"name"`
	Title       *string `json:"title,omitempty"`
	Description *string `json:"description,omitempty"`
	MimeType    *string `json:"mimeType,omitempty"`
}

// ResourceContent holds one resource read block. Blob retains the base64 wire
// value, and pointers distinguish absent fields from empty text or blobs.
type ResourceContent struct {
	URI      string  `json:"uri"`
	MimeType *string `json:"mimeType,omitempty"`
	Text     *string `json:"text,omitempty"`
	Blob     *string `json:"blob,omitempty"`
}

func (r *ResourceContent) UnmarshalJSON(raw []byte) error {
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil {
		return ErrProtocolViolation
	}
	present := func(name string) json.RawMessage {
		value := fields[name]
		if len(value) == 0 || string(value) == "null" {
			return nil
		}
		return value
	}
	uri, mime := fields["uri"], present("mimeType")
	text, blob := present("text"), present("blob")
	var content ResourceContent
	if !isJSONString(uri) || json.Unmarshal(uri, &content.URI) != nil ||
		mime != nil && (!isJSONString(mime) || json.Unmarshal(mime, &content.MimeType) != nil) ||
		(text == nil) == (blob == nil) ||
		text != nil && (!isJSONString(text) || json.Unmarshal(text, &content.Text) != nil) ||
		blob != nil && (!isJSONString(blob) || json.Unmarshal(blob, &content.Blob) != nil) {
		return ErrProtocolViolation
	}
	if content.Blob != nil {
		encoded := *content.Blob
		// Validate the entire bounded string so padding ends the value,
		// including when it falls at a streaming decoder's buffer boundary.
		if _, err := base64Encoding(encoded).Strict().DecodeString(encoded); err != nil {
			return ErrProtocolViolation
		}
	}
	*r = content
	return nil
}

// ReadResourceResult retains the matching frame without its delimiter, even
// for JSON-RPC error replies.
type ReadResourceResult struct {
	RawFrame []byte            `json:"-"`
	Contents []ResourceContent `json:"contents"`
}

func (r *ReadResourceResult) decode(raw json.RawMessage) bool {
	var fields map[string]json.RawMessage
	return json.Unmarshal(raw, &fields) == nil &&
		json.Unmarshal(fields["contents"], &r.Contents) == nil && r.Contents != nil
}

type callParams struct {
	Name      string         `json:"name"`
	Arguments map[string]any `json:"arguments"`
}

// CallResult includes the original response frame (without the delimiter),
// even when CallTool returns an RPCError. Content items are kept verbatim so
// consumers can interpret every MCP content type without losing fields.
type CallResult struct {
	RawFrame          []byte            `json:"-"`
	Content           []json.RawMessage `json:"content"`
	StructuredContent json.RawMessage   `json:"structuredContent"`
	IsError           bool              `json:"isError"`
}

// Validate the required fields of the negotiated MCP content variants before
// a verifier interprets an otherwise successful response.
func (r *CallResult) decode(raw json.RawMessage) bool {
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil || json.Unmarshal(fields["content"], &r.Content) != nil || r.Content == nil {
		return false
	}
	if flag := fields["isError"]; flag != nil && string(flag) != "null" {
		switch string(flag) {
		case "true":
			r.IsError = true
		case "false":
		default:
			return false
		}
	}
	if sc := fields["structuredContent"]; len(sc) > 0 && string(sc) != "null" {
		if sc[0] != '{' {
			return false
		}
		r.StructuredContent = sc
	}
	for _, block := range r.Content {
		if !validBlock(block) {
			return false
		}
	}
	return true
}

func validBlock(raw json.RawMessage) bool {
	var block map[string]json.RawMessage
	var kind string
	if json.Unmarshal(raw, &block) != nil || json.Unmarshal(block["type"], &kind) != nil {
		return false
	}
	isBase64 := func(value json.RawMessage) bool {
		var s string
		if !isJSONString(value) || json.Unmarshal(value, &s) != nil {
			return false
		}
		_, err := base64Encoding(s).Strict().DecodeString(s)
		return err == nil
	}
	switch kind {
	case "text":
		return isJSONString(block["text"])
	case "image", "audio":
		return isJSONString(block["mimeType"]) && isBase64(block["data"])
	case "resource_link":
		return isJSONString(block["uri"]) && isJSONString(block["name"])
	case "resource":
		var resource map[string]json.RawMessage
		return json.Unmarshal(block["resource"], &resource) == nil && isJSONString(resource["uri"]) &&
			(isJSONString(resource["text"]) || isBase64(resource["blob"]))
	default:
		return false
	}
}

func isJSONString(value json.RawMessage) bool { return len(value) != 0 && value[0] == '"' }

func base64Encoding(s string) *base64.Encoding {
	urlSafe := strings.ContainsAny(s, "-_")
	padded := strings.ContainsRune(s, '=')
	switch {
	case urlSafe && padded:
		return base64.URLEncoding
	case urlSafe && !padded:
		return base64.RawURLEncoding
	case !padded:
		return base64.RawStdEncoding
	default:
		return base64.StdEncoding
	}
}

// RPCError identifies a valid error response. Error() excludes peer text.
type RPCError struct {
	Code    int             `json:"code"`
	Message string          `json:"message"`
	Data    json.RawMessage `json:"data,omitempty"`
}

func (*RPCError) Error() string { return "MCP peer returned a JSON-RPC error" }
