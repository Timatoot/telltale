package typescript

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

// captureRawJSONSchema serializes an explicitly declared JS/TS JSON Schema
// object literal (including a local const reference) into bounded JSON bytes
// for static schema hygiene checks. It never charges the extraction metadata budget.
func (f *sourceFile) captureRawJSONSchema(node *sitter.Node) json.RawMessage {
	resolved := f.resolveConstForCapture(node)
	if resolved == nil || kind(resolved) != "object" {
		return nil
	}
	span := f.data[resolved.StartByte():resolved.EndByte()]
	if len(span) > maxRawSchemaBytes {
		return nil
	}
	limits := rawSchemaLimits{}
	value, ok := f.rawJSONSchemaValue(resolved, 0, &limits)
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

func (f *sourceFile) resolveConstForCapture(node *sitter.Node) *sitter.Node {
	visited := make(map[uintptr]bool)
	for depth := 0; node != nil && depth < maxConstDepth; depth++ {
		node = unwrapExpr(node)
		if node == nil {
			return nil
		}
		if kind(node) == "call_expression" && f.fromJsonSchemaCalls[node.Id()] {
			arg := first(node.ChildByFieldName("arguments"))
			if arg == nil || kind(arg) == "spread_element" {
				return nil
			}
			node = arg
			continue
		}
		if kind(node) != "identifier" {
			return node
		}
		if visited[node.Id()] || f.mutated[node.Id()] {
			return nil
		}
		visited[node.Id()] = true
		value := f.constRefs[node.Id()]
		if value == nil {
			return nil
		}
		node = value
	}
	return nil
}

func (f *sourceFile) rawJSONSchemaValue(node *sitter.Node, depth int, limits *rawSchemaLimits) (any, bool) {
	if node == nil || depth > maxRawSchemaDepth {
		return nil, false
	}
	node = unwrapExpr(node)
	if node == nil {
		return nil, false
	}
	limits.nodes++
	if limits.nodes > maxRawSchemaNodes {
		return nil, false
	}
	switch kind(node) {
	case "object":
		out := make(map[string]any)
		for item := range children(node) {
			if item.Kind() != "pair" {
				return nil, false
			}
			keyNode := item.ChildByFieldName("key")
			if keyNode == nil {
				return nil, false
			}
			var key string
			switch kind(keyNode) {
			case "property_identifier", "shorthand_property_identifier":
				key = f.text(keyNode)
			case "string":
				value := f.literal(keyNode)
				if value == nil {
					return nil, false
				}
				key = *value
			default:
				return nil, false
			}
			value, ok := f.rawJSONSchemaValue(item.ChildByFieldName("value"), depth+1, limits)
			if !ok {
				return nil, false
			}
			out[key] = value
		}
		return out, true
	case "array":
		out := make([]any, 0, node.NamedChildCount())
		for item := range children(node) {
			value, ok := f.rawJSONSchemaValue(item, depth+1, limits)
			if !ok {
				return nil, false
			}
			out = append(out, value)
		}
		return out, true
	case "string", "template_string":
		value := f.literal(node)
		if value == nil {
			return nil, false
		}
		return *value, true
	case "number", "unary_expression":
		return parseRawJSONNumber(f.text(node))
	case "true":
		return true, true
	case "false":
		return false, true
	case "null":
		return nil, true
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
