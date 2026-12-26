package python

import (
	"encoding/json"
	"strings"

	sitter "github.com/tree-sitter/go-tree-sitter"
)

const (
	maxRawSchemaBytes = 256 << 10
	maxRawSchemaDepth = 32
	maxRawSchemaNodes = 512
)

type rawSchemaLimits struct {
	nodes int
}

// captureRawJSONSchema serializes an explicitly declared Python dict/JSON
// Schema literal inputSchema into bounded JSON bytes for static schema
// hygiene checks. It never charges the extraction metadata budget.
func (f *sourceFile) captureRawJSONSchema(node *sitter.Node) json.RawMessage {
	if node == nil {
		return nil
	}
	for depth := 0; node != nil && node.Kind() == "parenthesized_expression" && depth < maxRawSchemaDepth; depth++ {
		node = firstChild(node)
	}
	if node == nil || node.Kind() != "dictionary" {
		return nil
	}
	span := f.data[node.StartByte():node.EndByte()]
	if len(span) > maxRawSchemaBytes {
		return nil
	}
	limits := rawSchemaLimits{}
	value, ok := f.rawJSONSchemaValue(node, 0, &limits)
	if !ok {
		return nil
	}
	if m, ok := value.(map[string]any); ok && len(m) == 0 {
		return nil
	}
	encoded, err := json.Marshal(value)
	if err != nil || len(encoded) > maxRawSchemaBytes {
		return nil
	}
	return encoded
}

func (f *sourceFile) rawJSONSchemaValue(node *sitter.Node, depth int, limits *rawSchemaLimits) (any, bool) {
	if node == nil || depth > maxRawSchemaDepth {
		return nil, false
	}
	for node != nil && node.Kind() == "parenthesized_expression" {
		node = firstChild(node)
	}
	if node == nil {
		return nil, false
	}
	limits.nodes++
	if limits.nodes > maxRawSchemaNodes {
		return nil, false
	}
	switch node.Kind() {
	case "dictionary":
		out := make(map[string]any)
		for item := range children(node) {
			if item.Kind() != "pair" {
				return nil, false
			}
			keyNode := item.ChildByFieldName("key")
			if keyNode == nil || keyNode.Kind() != "string" {
				return nil, false
			}
			key := f.literal(keyNode)
			if key == nil {
				return nil, false
			}
			value, ok := f.rawJSONSchemaValue(item.ChildByFieldName("value"), depth+1, limits)
			if !ok {
				return nil, false
			}
			out[*key] = value
		}
		return out, true
	case "list":
		out := make([]any, 0, node.NamedChildCount())
		for item := range children(node) {
			value, ok := f.rawJSONSchemaValue(item, depth+1, limits)
			if !ok {
				return nil, false
			}
			out = append(out, value)
		}
		return out, true
	case "string":
		value := f.literal(node)
		if value == nil {
			return nil, false
		}
		return *value, true
	case "integer", "float":
		return parseRawJSONNumber(f.text(node))
	case "true":
		return true, true
	case "false":
		return false, true
	case "none":
		return nil, true
	case "unary_operator":
		return parseRawJSONNumber(strings.TrimSpace(f.text(node)))
	default:
		return nil, false
	}
}

func parseRawJSONNumber(raw string) (any, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" || !json.Valid([]byte(raw)) {
		return nil, false
	}
	if raw[0] != '-' && (raw[0] < '0' || raw[0] > '9') {
		return nil, false
	}
	return json.Number(raw), true
}
