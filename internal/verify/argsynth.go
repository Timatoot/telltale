// Package verify reconciles static observations with live MCP metadata.
package verify

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/url"
	"slices"
	"strconv"
	"strings"
)

// ErrUnsupportedSchema maps to the unsupported_schema verification reason.
var ErrUnsupportedSchema = errors.New("unsupported_schema")

const (
	maxSchemaBytes = 2 << 20 // A schema must fit in one MCP frame.
	maxObjectDepth = 3       // The arguments object is depth zero.
	maxSchemaDepth = 32      // Includes property, union, and reference edges.
)

// SynthesizeArgs returns only required arguments. No schema or an empty
// object describes a tool that can be called with an empty arguments object.
// A nonempty taintedParameter selects a top-level string argument for the
// caller-supplied FS payload. Enums retain their first value. Pass empty strings
// for taintedParameter and payload when synthesizing a regular tool call.
func SynthesizeArgs(raw json.RawMessage, taintedParameter, payload string) (map[string]any, error) {
	if len(raw) == 0 {
		return map[string]any{}, nil
	}
	if len(raw) > maxSchemaBytes || !json.Valid(raw) {
		return nil, ErrUnsupportedSchema
	}
	var root map[string]any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber() // Preserve exact numeric enum values.
	if err := dec.Decode(&root); err != nil || root == nil {
		return nil, ErrUnsupportedSchema
	}
	s := argumentSynthesizer{
		document: root, active: make(map[string]bool), remaining: maxSchemaBytes,
		taintedParameter: taintedParameter, payload: payload,
	}
	value, err := s.synthesize(root, "", 0, 0)
	if err != nil {
		return nil, err
	}
	args, ok := value.(map[string]any)
	if !ok {
		return nil, ErrUnsupportedSchema
	}
	return args, nil
}

type argumentSynthesizer struct {
	document                  map[string]any
	active                    map[string]bool
	remaining                 int // Cumulative budget for expanding local references.
	taintedParameter, payload string
}

func (s *argumentSynthesizer) synthesize(raw any, name string, objectDepth, schemaDepth int) (any, error) {
	if schemaDepth > maxSchemaDepth {
		return nil, ErrUnsupportedSchema
	}
	schema, ok := raw.(map[string]any)
	if !ok {
		return nil, ErrUnsupportedSchema
	}
	if _, exists := schema["allOf"]; exists {
		return nil, ErrUnsupportedSchema
	}
	for _, key := range []string{"$ref", "anyOf", "oneOf"} {
		value, exists := schema[key]
		if !exists {
			continue
		}
		// Sibling assertions would require intersecting multiple schemas.
		for _, sibling := range []string{"$ref", "anyOf", "oneOf", "type", "enum", "required", "properties"} {
			if _, present := schema[sibling]; sibling != key && present {
				return nil, ErrUnsupportedSchema
			}
		}
		if key == "$ref" {
			return s.reference(value, name, objectDepth, schemaDepth)
		}
		branches, ok := value.([]any)
		if !ok {
			return nil, ErrUnsupportedSchema
		}
		var first, firstString any
		for _, branch := range branches {
			v, err := s.synthesize(branch, name, objectDepth, schemaDepth+1)
			if s.remaining < 0 {
				return nil, ErrUnsupportedSchema
			}
			// The complete arguments value must be an object.
			obj, object := v.(map[string]any)
			if err != nil || v == nil || (objectDepth == 0 && !object) {
				continue
			}
			switch {
			case objectDepth == 0 && s.taintedParameter != "":
				if payloadVal, ok := obj[s.taintedParameter]; ok && payloadVal == s.payload {
					return v, nil
				}
				if first == nil {
					first = v
				}
			case s.preferString(name, objectDepth):
				if str, ok := v.(string); ok {
					if str == s.payload {
						return v, nil
					}
					if firstString == nil {
						firstString = v
					}
				} else if first == nil {
					first = v
				}
			default:
				return v, nil
			}
		}
		if firstString != nil {
			return firstString, nil
		}
		if first != nil {
			return first, nil
		}
		return nil, ErrUnsupportedSchema
	}

	typ, hasType := schema["type"]
	if types, ok := typ.([]any); ok {
		typ = firstSupportedType(types, objectDepth)
		if s.preferString(name, objectDepth) && slices.ContainsFunc(types, func(v any) bool { return v == "string" }) {
			typ = "string"
		}
		if typ == "" {
			return nil, ErrUnsupportedSchema
		}
	}
	if typ == "null" {
		return nil, ErrUnsupportedSchema
	}
	if values, ok := schema["enum"]; ok {
		items, ok := values.([]any)
		if !ok || len(items) == 0 || !enumValueFits(items[0], objectDepth, schemaDepth) {
			return nil, ErrUnsupportedSchema
		}
		return items[0], nil
	}
	if !hasType && (objectDepth == 0 || schema["properties"] != nil) {
		typ = "object"
	}
	switch typ {
	case "object":
		if objectDepth > maxObjectDepth {
			return nil, ErrUnsupportedSchema
		}
		args := map[string]any{}
		rawNames, ok := schema["required"]
		if !ok {
			return args, nil
		}
		names, ok := rawNames.([]any)
		if !ok {
			return nil, ErrUnsupportedSchema
		}
		properties, _ := schema["properties"].(map[string]any)
		for _, rawName := range names {
			key, ok := rawName.(string)
			if !ok {
				return nil, ErrUnsupportedSchema
			}
			if _, duplicate := args[key]; duplicate {
				return nil, ErrUnsupportedSchema
			}
			v, err := s.synthesize(properties[key], key, objectDepth+1, schemaDepth+1)
			if err != nil {
				return nil, err
			}
			args[key] = v
		}
		return args, nil
	case "string":
		if s.preferString(name, objectDepth) {
			return s.payload, nil
		}
		lower := strings.ToLower(name)
		for _, suffix := range []string{"path", "file", "dir", "name"} {
			if strings.HasSuffix(lower, suffix) {
				return "/workspace/seed/notes.txt", nil
			}
		}
		return "telltale", nil
	case "integer", "number":
		return 0, nil
	case "boolean":
		return false, nil
	case "array":
		return []any{}, nil
	default:
		return nil, ErrUnsupportedSchema
	}
}

// Enum members are literal JSON, including nested arrays and objects.
func enumValueFits(value any, objectDepth, depth int) bool {
	if depth > maxSchemaDepth {
		return false
	}
	switch v := value.(type) {
	case map[string]any:
		if objectDepth > maxObjectDepth {
			return false
		}
		for _, item := range v {
			if !enumValueFits(item, objectDepth+1, depth+1) {
				return false
			}
		}
	case []any:
		for _, item := range v {
			if !enumValueFits(item, objectDepth, depth+1) {
				return false
			}
		}
	}
	return true
}

func (s *argumentSynthesizer) preferString(name string, objectDepth int) bool {
	return objectDepth == 1 && s.taintedParameter != "" && name == s.taintedParameter
}

func firstSupportedType(types []any, objectDepth int) string {
	for _, value := range types {
		typ, _ := value.(string)
		switch typ {
		case "object":
			return typ
		case "string", "array", "integer", "number", "boolean":
			if objectDepth != 0 {
				return typ
			}
		}
	}
	return ""
}

func resolveLocalRef(document map[string]any, ref string) (string, any, bool) {
	if !strings.HasPrefix(ref, "#/$defs/") && !strings.HasPrefix(ref, "#/definitions/") {
		return "", nil, false
	}
	pointer, err := url.PathUnescape(ref[1:])
	if err != nil {
		return "", nil, false
	}
	var target any = document
	for token := range strings.SplitSeq(pointer[1:], "/") {
		key, ok := pointerKey(token)
		if !ok {
			return "", nil, false
		}
		switch node := target.(type) {
		case map[string]any:
			target = node[key]
		case []any:
			i, err := strconv.Atoi(key)
			if err != nil || i < 0 || i >= len(node) || strconv.Itoa(i) != key {
				return "", nil, false
			}
			target = node[i]
		default:
			return "", nil, false
		}
	}
	return pointer, target, true
}

func (s *argumentSynthesizer) reference(value any, name string, objectDepth, schemaDepth int) (any, error) {
	ref, ok := value.(string)
	if !ok {
		return nil, ErrUnsupportedSchema
	}
	pointer, target, ok := resolveLocalRef(s.document, ref)
	if !ok || s.active[pointer] {
		return nil, ErrUnsupportedSchema
	}

	// Depth alone cannot bound a branching graph of shared definitions. Charge
	// each expansion, including failed union alternatives, to one shared budget.
	encoded, err := json.Marshal(target)
	if err != nil {
		return nil, ErrUnsupportedSchema
	}
	s.remaining -= len(encoded)
	if s.remaining < 0 {
		return nil, ErrUnsupportedSchema
	}
	s.active[pointer] = true
	defer delete(s.active, pointer)
	return s.synthesize(target, name, objectDepth, schemaDepth+1)
}

func pointerKey(token string) (string, bool) {
	if !strings.ContainsRune(token, '~') {
		return token, true
	}
	var key strings.Builder
	for i := 0; i < len(token); i++ {
		if token[i] != '~' {
			key.WriteByte(token[i])
			continue
		}
		i++
		if i == len(token) {
			return "", false
		}
		switch token[i] {
		case '0':
			key.WriteByte('~')
		case '1':
			key.WriteByte('/')
		default:
			return "", false
		}
	}
	return key.String(), true
}
