// Package mcpclient speaks MCP JSON-RPC over an already isolated stdio session.
package mcpclient

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"strings"
)

var (
	ErrHandshakeFailed   = errors.New("MCP handshake failed")
	ErrProtocolViolation = errors.New("MCP protocol violation")
	ErrResponseTruncated = errors.New("MCP response exceeded frame limit")
	ErrTimeout           = errors.New("MCP deadline exceeded")
	ErrServerCrash       = errors.New("MCP peer disconnected")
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
	ProtocolVersion string `json:"protocolVersion"`
}

type listParams struct {
	Cursor *string `json:"cursor,omitempty"`
}

type listResult struct {
	Tools      json.RawMessage `json:"tools"`
	NextCursor *string         `json:"nextCursor"`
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
	isString := func(value json.RawMessage) bool { return len(value) != 0 && value[0] == '"' }
	isBase64 := func(value json.RawMessage) bool {
		var s string
		if !isString(value) || json.Unmarshal(value, &s) != nil {
			return false
		}
		enc := base64.StdEncoding
		urlSafe := strings.ContainsAny(s, "-_")
		padded := strings.ContainsRune(s, '=')
		switch {
		case urlSafe && padded:
			enc = base64.URLEncoding
		case urlSafe && !padded:
			enc = base64.RawURLEncoding
		case !urlSafe && !padded:
			enc = base64.RawStdEncoding
		}
		_, err := io.Copy(io.Discard, base64.NewDecoder(enc, strings.NewReader(s)))
		return err == nil
	}
	switch kind {
	case "text":
		return isString(block["text"])
	case "image", "audio":
		return isString(block["mimeType"]) && isBase64(block["data"])
	case "resource_link":
		return isString(block["uri"]) && isString(block["name"])
	case "resource":
		var resource map[string]json.RawMessage
		return json.Unmarshal(block["resource"], &resource) == nil && isString(resource["uri"]) &&
			(isString(resource["text"]) || isBase64(resource["blob"]))
	default:
		return false
	}
}

// RPCError identifies a valid error response. Error() excludes peer text.
type RPCError struct {
	Code    int             `json:"code"`
	Message string          `json:"message"`
	Data    json.RawMessage `json:"data,omitempty"`
}

func (*RPCError) Error() string { return "MCP peer returned a JSON-RPC error" }
