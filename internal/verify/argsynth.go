// Package verify reconciles static observations with live MCP metadata.
package verify

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/url"
	"reflect"
	"regexp"
	"regexp/syntax"
	"slices"
	"strconv"
	"strings"
)

// ErrUnsupportedSchema maps to the unsupported_schema verification reason.
var ErrUnsupportedSchema = errors.New("unsupported_schema")

const (
	maxSchemaBytes             = 2 << 20 // A schema must fit in one MCP frame.
	maxObjectDepth             = 3       // The arguments object is depth zero.
	maxSchemaDepth             = 32      // Includes property, union, and reference edges.
	maxAllOfBranches           = 16
	maxPatternBytes            = 256
	maxSynthesizedPatternBytes = 64
	maxRegexpSynthOps          = 4096
	maxTargetSearchNodes       = 4096
)

// SynthHints carries optional deterministic retry overrides.
type SynthHints struct {
	ExtraFields   map[string]any // Missing sibling keys discovered from -32602 errors
	TaintedPrefix string         // Optional scheme/path prefix adapter for retry
	TaintedSuffix string         // Optional extension suffix adapter for retry (e.g. ".json")
}

// SynthesizeArgs returns required arguments, plus an optional tainted parameter
// when selected. No schema or an empty object describes a tool that can be
// called with an empty arguments object. A nonempty taintedParameter selects a
// string argument for the caller-supplied payload while never overriding that
// payload with benign synthesis. Enums retain their first value. Pass empty
// strings for taintedParameter and payload when synthesizing a regular tool
// call.
func SynthesizeArgs(raw json.RawMessage, taintedParameter, payload string) (map[string]any, error) {
	return SynthesizeArgsWithHints(raw, taintedParameter, payload, SynthHints{})
}

// SynthesizeArgsWithHints synthesizes arguments with optional deterministic
// retry overrides (extra sibling properties or tainted value wrapper) while
// preserving SynthesizeArgs(...) as a zero-overhead default wrapper.
func SynthesizeArgsWithHints(raw json.RawMessage, taintedParameter, payload string, hints SynthHints) (map[string]any, error) {
	if len(raw) == 0 {
		args := map[string]any{}
		applyExtraFields(args, taintedParameter, hints.ExtraFields)
		return args, nil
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
		taintedParameter: taintedParameter, payload: payload, hints: hints,
	}
	value, err := s.synthesize(root, "", 0, 0, synthState{})
	if err != nil {
		return nil, err
	}
	args, ok := value.(map[string]any)
	if !ok {
		return nil, ErrUnsupportedSchema
	}
	applyExtraFields(args, taintedParameter, hints.ExtraFields)
	return args, nil
}

func applyExtraFields(args map[string]any, taintedParameter string, extra map[string]any) {
	if len(extra) == 0 {
		return
	}
	for key, value := range extra {
		if retryTargetsTainted(key, taintedParameter, args) {
			continue
		}
		args[key] = value
	}
}

type argumentSynthesizer struct {
	document                  map[string]any
	active                    map[string]bool
	remaining                 int // Cumulative budget for expanding local references.
	taintedParameter, payload string
	hints                     SynthHints
}

type synthState struct {
	path   []string
	target []string
}

func (st synthState) withPath(name string) synthState {
	path := make([]string, len(st.path)+1)
	copy(path, st.path)
	path[len(st.path)] = name
	st.path = path
	return st
}

func (st synthState) matchesTargetPath() bool {
	if len(st.target) == 0 || len(st.path) != len(st.target) {
		return false
	}
	for i := range st.target {
		if st.path[i] != st.target[i] {
			return false
		}
	}
	return true
}

func (st synthState) isTargetPrefix() bool {
	if len(st.target) <= len(st.path) {
		return false
	}
	for i := range st.path {
		if st.path[i] != st.target[i] {
			return false
		}
	}
	return true
}

func (s *argumentSynthesizer) taintedValue() string {
	return applyRetryPayload(s.payload, s.hints)
}

func (s *argumentSynthesizer) synthesize(raw any, name string, objectDepth, schemaDepth int, state synthState) (any, error) {
	if schemaDepth > maxSchemaDepth {
		return nil, ErrUnsupportedSchema
	}
	schema, ok := raw.(map[string]any)
	if !ok {
		return nil, ErrUnsupportedSchema
	}
	if rawAllOf, exists := schema["allOf"]; exists {
		for _, sibling := range []string{"$ref", "anyOf", "oneOf"} {
			if _, present := schema[sibling]; present {
				return nil, ErrUnsupportedSchema
			}
		}
		merged, err := s.mergeAllOfSchema(rawAllOf, schema, schemaDepth+1)
		if err != nil {
			return nil, err
		}
		return s.synthesize(merged, name, objectDepth, schemaDepth+1, state)
	}
	for _, key := range []string{"$ref", "anyOf", "oneOf"} {
		value, exists := schema[key]
		if !exists {
			continue
		}
		// Sibling assertions would require intersecting multiple schemas.
		for _, sibling := range []string{"$ref", "anyOf", "oneOf", "allOf", "type", "enum", "required", "properties", "format", "pattern", "const", "items", "additionalProperties"} {
			if _, present := schema[sibling]; sibling != key && present {
				return nil, ErrUnsupportedSchema
			}
		}
		if key == "$ref" {
			return s.reference(value, name, objectDepth, schemaDepth, state)
		}
		branches, ok := value.([]any)
		if !ok {
			return nil, ErrUnsupportedSchema
		}
		var first, firstString any
		for _, branch := range branches {
			v, err := s.synthesize(branch, name, objectDepth, schemaDepth+1, state)
			if s.remaining < 0 {
				return nil, ErrUnsupportedSchema
			}
			// The complete arguments value must be an object.
			_, object := v.(map[string]any)
			if err != nil || v == nil || (objectDepth == 0 && !object) {
				continue
			}
			switch {
			case objectDepth == 0 && s.taintedParameter != "":
				if containsStringValue(v, s.taintedValue()) {
					return v, nil
				}
				if first == nil {
					first = v
				}
			case state.matchesTargetPath():
				if str, ok := v.(string); ok {
					if str == s.taintedValue() {
						return v, nil
					}
					if firstString == nil {
						firstString = v
					}
				} else if first == nil {
					first = v
				}
			case state.isTargetPrefix():
				if containsStringValue(v, s.taintedValue()) {
					return v, nil
				}
				if first == nil {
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
		if state.matchesTargetPath() && slices.ContainsFunc(types, func(v any) bool { return v == "string" }) {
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
		target := state.target
		if objectDepth == 0 && s.taintedParameter != "" && len(target) == 0 {
			target = s.resolveRootTarget(schema)
		}
		childState := state
		childState.target = target
		properties, hasProperties := schemaProperties(schema)
		args := map[string]any{}
		if rawNames, hasRequired := schema["required"]; hasRequired {
			names, ok := rawNames.([]any)
			if !ok {
				return nil, ErrUnsupportedSchema
			}
			seen := make(map[string]bool, len(names))
			for _, rawName := range names {
				key, ok := rawName.(string)
				if !ok {
					return nil, ErrUnsupportedSchema
				}
				if seen[key] {
					return nil, ErrUnsupportedSchema
				}
				seen[key] = true
				var propSchema any
				if properties != nil {
					propSchema = properties[key]
				}
				v, err := s.synthesize(propSchema, key, objectDepth+1, schemaDepth+1, childState.withPath(key))
				if err != nil {
					return nil, err
				}
				args[key] = v
			}
		}
		if err := s.injectOptionalTainted(args, schema, properties, hasProperties, target, objectDepth, schemaDepth, childState); err != nil {
			return nil, err
		}
		return args, nil
	case "string":
		if state.matchesTargetPath() {
			return s.taintedValue(), nil
		}
		if value, ok := synthesizeStringValue(schema); ok {
			return value, nil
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

func (s *argumentSynthesizer) injectOptionalTainted(
	args map[string]any, schema map[string]any, properties map[string]any, hasProperties bool,
	target []string, objectDepth, schemaDepth int, state synthState,
) error {
	switch len(target) {
	case 1:
		if objectDepth != 0 {
			return nil
		}
		key := target[0]
		if _, exists := args[key]; exists {
			return nil
		}
		propSchema, ok := optionalPropertySchema(schema, properties, hasProperties, key)
		if !ok {
			return nil
		}
		v, err := s.synthesize(propSchema, key, objectDepth+1, schemaDepth+1, state.withPath(key))
		if err != nil {
			return err
		}
		args[key] = v
	case 2:
		parent, child := target[0], target[1]
		switch {
		case objectDepth == 0:
			if _, exists := args[parent]; exists {
				return nil
			}
			propSchema, ok := optionalPropertySchema(schema, properties, hasProperties, parent)
			if !ok {
				return nil
			}
			v, err := s.synthesize(propSchema, parent, objectDepth+1, schemaDepth+1, state.withPath(parent))
			if err != nil {
				return err
			}
			args[parent] = v
		case objectDepth == 1 && len(state.path) == 1 && state.path[0] == parent:
			if _, exists := args[child]; exists {
				return nil
			}
			propSchema, ok := optionalPropertySchema(schema, properties, hasProperties, child)
			if !ok {
				return nil
			}
			v, err := s.synthesize(propSchema, child, objectDepth+1, schemaDepth+1, state.withPath(child))
			if err != nil {
				return err
			}
			args[child] = v
		}
	}
	return nil
}

func schemaProperties(schema map[string]any) (map[string]any, bool) {
	raw, exists := schema["properties"]
	if !exists || raw == nil {
		return nil, false
	}
	properties, ok := raw.(map[string]any)
	if !ok {
		return nil, true
	}
	return properties, true
}

func optionalPropertySchema(schema map[string]any, properties map[string]any, hasProperties bool, key string) (any, bool) {
	if properties != nil {
		if property, ok := properties[key]; ok {
			return property, true
		}
	}
	if hasProperties {
		return nil, false
	}
	raw, exists := schema["additionalProperties"]
	if !exists || raw == nil {
		return map[string]any{"type": "string"}, true
	}
	switch value := raw.(type) {
	case bool:
		if !value {
			return nil, false
		}
		return map[string]any{"type": "string"}, true
	case map[string]any:
		return value, true
	default:
		return nil, false
	}
}

func additionalPropertyAllowed(schema map[string]any) bool {
	raw, exists := schema["additionalProperties"]
	if !exists || raw == nil {
		return true
	}
	switch value := raw.(type) {
	case bool:
		return value
	case map[string]any:
		return true
	default:
		return false
	}
}

func (s *argumentSynthesizer) resolveRootTarget(schema map[string]any) []string {
	param := s.taintedParameter
	if param == "" {
		return nil
	}
	properties, hasProperties := schemaProperties(schema)
	if properties != nil {
		if _, exists := properties[param]; exists {
			return []string{param}
		}
	}
	if parent, child, ok := strings.Cut(param, "."); ok {
		if parent == "" || child == "" || strings.Contains(child, ".") {
			return nil
		}
		if properties == nil {
			return nil
		}
		nested, exists := properties[parent]
		if !exists {
			return nil
		}
		if s.nestedAcceptsProperty(nested, child) {
			return []string{parent, child}
		}
		return nil
	}
	if !hasProperties {
		if additionalPropertyAllowed(schema) {
			return []string{param}
		}
		return nil
	}
	if properties == nil {
		return nil
	}
	parents := make([]string, 0, len(properties))
	for name := range properties {
		parents = append(parents, name)
	}
	slices.Sort(parents)
	search := newTargetSearchState()
	for _, parent := range parents {
		if s.nestedHasDeclaredProperty(properties[parent], param, 0, search) {
			return []string{parent, param}
		}
	}
	return nil
}

type targetSearchState struct {
	steps  int
	active map[string]bool
	memo   map[string]bool
}

func newTargetSearchState() *targetSearchState {
	return &targetSearchState{
		active: make(map[string]bool),
		memo:   make(map[string]bool),
	}
}

func (s *argumentSynthesizer) nestedHasDeclaredProperty(raw any, property string, depth int, search *targetSearchState) bool {
	if depth > maxSchemaDepth || search.steps >= maxTargetSearchNodes {
		return false
	}
	search.steps++
	schema, ok := raw.(map[string]any)
	if !ok {
		return false
	}
	if ref, ok := schema["$ref"].(string); ok {
		pointer, target, ok := resolveLocalRef(s.document, ref)
		if !ok || search.active[pointer] {
			return false
		}
		if cached, ok := search.memo[pointer]; ok {
			return cached
		}
		search.active[pointer] = true
		found := s.nestedHasDeclaredProperty(target, property, depth+1, search)
		delete(search.active, pointer)
		if found || (depth < maxSchemaDepth && search.steps < maxTargetSearchNodes) {
			search.memo[pointer] = found
		}
		return found
	}
	if properties, ok := schema["properties"].(map[string]any); ok {
		if _, exists := properties[property]; exists {
			return true
		}
	}
	if branches, ok := schema["allOf"].([]any); ok {
		for _, branch := range branches {
			if s.nestedHasDeclaredProperty(branch, property, depth+1, search) {
				return true
			}
		}
	}
	for _, key := range []string{"anyOf", "oneOf"} {
		if branches, ok := schema[key].([]any); ok {
			for _, branch := range branches {
				if s.nestedHasDeclaredProperty(branch, property, depth+1, search) {
					return true
				}
			}
		}
	}
	return false
}

func (s *argumentSynthesizer) nestedAcceptsProperty(raw any, property string) bool {
	if s.nestedHasDeclaredProperty(raw, property, 0, newTargetSearchState()) {
		return true
	}
	return s.nestedAllowsAdditional(raw, 0, newTargetSearchState())
}

func (s *argumentSynthesizer) nestedAllowsAdditional(raw any, depth int, search *targetSearchState) bool {
	if depth > maxSchemaDepth || search.steps >= maxTargetSearchNodes {
		return false
	}
	search.steps++
	schema, ok := raw.(map[string]any)
	if !ok {
		return false
	}
	if ref, ok := schema["$ref"].(string); ok {
		pointer, target, ok := resolveLocalRef(s.document, ref)
		if !ok || search.active[pointer] {
			return false
		}
		if cached, ok := search.memo[pointer]; ok {
			return cached
		}
		search.active[pointer] = true
		allowed := s.nestedAllowsAdditional(target, depth+1, search)
		delete(search.active, pointer)
		if allowed || (depth < maxSchemaDepth && search.steps < maxTargetSearchNodes) {
			search.memo[pointer] = allowed
		}
		return allowed
	}
	if branches, ok := schema["allOf"].([]any); ok {
		for _, branch := range branches {
			if s.nestedAllowsAdditional(branch, depth+1, search) {
				return true
			}
		}
	}
	if _, hasProperties := schema["properties"]; hasProperties {
		return false
	}
	objectLike := false
	switch typ := schema["type"].(type) {
	case string:
		objectLike = typ == "object"
	case []any:
		for _, item := range typ {
			if name, ok := item.(string); ok && name == "object" {
				objectLike = true
			}
		}
	}
	if !objectLike {
		return false
	}
	return additionalPropertyAllowed(schema)
}

func (s *argumentSynthesizer) mergeAllOfSchema(rawAllOf any, schema map[string]any, schemaDepth int) (map[string]any, error) {
	branches, ok := rawAllOf.([]any)
	if !ok || len(branches) > maxAllOfBranches {
		return nil, ErrUnsupportedSchema
	}
	merged, err := s.mergeAllOf(branches, schemaDepth)
	if err != nil {
		return nil, err
	}
	if wrapper := allOfWrapperAssertions(schema); wrapper != nil {
		merged, err = s.mergeSchemaMaps(merged, wrapper, schemaDepth)
		if err != nil {
			return nil, err
		}
	}
	return merged, nil
}

func (s *argumentSynthesizer) mergeAllOf(branches []any, schemaDepth int) (map[string]any, error) {
	if schemaDepth > maxSchemaDepth || len(branches) > maxAllOfBranches {
		return nil, ErrUnsupportedSchema
	}
	merged := map[string]any{}
	for _, branch := range branches {
		encoded, err := json.Marshal(branch)
		if err != nil {
			return nil, ErrUnsupportedSchema
		}
		s.remaining -= len(encoded)
		if s.remaining < 0 {
			return nil, ErrUnsupportedSchema
		}
		expanded, err := s.expandSchemaForMerge(branch, schemaDepth)
		if err != nil {
			return nil, err
		}
		merged, err = s.mergeSchemaMaps(merged, expanded, schemaDepth)
		if err != nil {
			return nil, err
		}
	}
	return merged, nil
}

func allOfWrapperAssertions(schema map[string]any) map[string]any {
	var wrapper map[string]any
	for key, value := range schema {
		switch key {
		case "allOf", "description", "title", "$comment", "$schema", "$id", "examples", "deprecated", "readOnly", "writeOnly", "$defs", "definitions":
			continue
		}
		if wrapper == nil {
			wrapper = map[string]any{}
		}
		wrapper[key] = value
	}
	return wrapper
}

func (s *argumentSynthesizer) expandSchemaForMerge(raw any, schemaDepth int) (map[string]any, error) {
	if schemaDepth > maxSchemaDepth {
		return nil, ErrUnsupportedSchema
	}
	schema, ok := raw.(map[string]any)
	if !ok {
		return nil, ErrUnsupportedSchema
	}
	for _, key := range []string{"anyOf", "oneOf"} {
		if _, exists := schema[key]; exists {
			return nil, ErrUnsupportedSchema
		}
	}
	if rawRef, exists := schema["$ref"]; exists {
		for _, sibling := range []string{"anyOf", "oneOf", "allOf", "type", "enum", "required", "properties", "format", "pattern", "const", "items", "additionalProperties"} {
			if _, present := schema[sibling]; present {
				return nil, ErrUnsupportedSchema
			}
		}
		ref, ok := rawRef.(string)
		if !ok {
			return nil, ErrUnsupportedSchema
		}
		pointer, target, ok := resolveLocalRef(s.document, ref)
		if !ok || s.active[pointer] {
			return nil, ErrUnsupportedSchema
		}
		if err := s.chargeReference(target); err != nil {
			return nil, err
		}
		s.active[pointer] = true
		defer delete(s.active, pointer)
		return s.expandSchemaForMerge(target, schemaDepth+1)
	}
	if rawAllOf, exists := schema["allOf"]; exists {
		return s.mergeAllOfSchema(rawAllOf, schema, schemaDepth+1)
	}
	return schema, nil
}

func (s *argumentSynthesizer) mergeSchemaMaps(a, b map[string]any, schemaDepth int) (map[string]any, error) {
	out := map[string]any{}
	typeA, hasTypeA := a["type"]
	typeB, hasTypeB := b["type"]
	switch {
	case hasTypeA && hasTypeB:
		merged, err := intersectSchemaTypes(typeA, typeB)
		if err != nil {
			return nil, err
		}
		out["type"] = merged
	case hasTypeA:
		if err := validateSchemaType(typeA); err != nil {
			return nil, err
		}
		out["type"] = typeA
	case hasTypeB:
		if err := validateSchemaType(typeB); err != nil {
			return nil, err
		}
		out["type"] = typeB
	}
	enumA, hasEnumA := a["enum"]
	enumB, hasEnumB := b["enum"]
	if hasEnumA || hasEnumB {
		merged, err := mergeEnumValues(enumA, enumB, hasEnumA, hasEnumB)
		if err != nil {
			return nil, err
		}
		out["enum"] = merged
	}
	requiredA, hasRequiredA := a["required"]
	requiredB, hasRequiredB := b["required"]
	if hasRequiredA || hasRequiredB {
		merged, err := mergeRequiredValues(requiredA, requiredB, hasRequiredA, hasRequiredB)
		if err != nil {
			return nil, err
		}
		out["required"] = merged
	}
	propertiesA, hasPropertiesA := a["properties"]
	propertiesB, hasPropertiesB := b["properties"]
	if hasPropertiesA || hasPropertiesB {
		merged, err := s.mergeProperties(propertiesA, propertiesB, hasPropertiesA, hasPropertiesB, schemaDepth+1)
		if err != nil {
			return nil, err
		}
		out["properties"] = merged
	}
	for _, key := range []string{"format", "pattern", "const"} {
		valueA, okA := a[key]
		valueB, okB := b[key]
		switch {
		case okA && okB:
			if !reflect.DeepEqual(valueA, valueB) {
				return nil, ErrUnsupportedSchema
			}
			out[key] = valueA
		case okA:
			out[key] = valueA
		case okB:
			out[key] = valueB
		}
	}
	if value, ok := a["default"]; ok {
		out["default"] = value
	} else if value, ok := b["default"]; ok {
		out["default"] = value
	}
	if err := s.mergeAdditionalProperties(out, a, b, schemaDepth+1); err != nil {
		return nil, err
	}
	return out, nil
}

func (s *argumentSynthesizer) mergeProperties(rawA, rawB any, hasA, hasB bool, schemaDepth int) (map[string]any, error) {
	parse := func(raw any) (map[string]any, error) {
		properties, ok := raw.(map[string]any)
		if !ok || properties == nil {
			return nil, ErrUnsupportedSchema
		}
		return properties, nil
	}
	if !hasA {
		properties, err := parse(rawB)
		if err != nil {
			return nil, err
		}
		return cloneStringMap(properties), nil
	}
	if !hasB {
		properties, err := parse(rawA)
		if err != nil {
			return nil, err
		}
		return cloneStringMap(properties), nil
	}
	propertiesA, err := parse(rawA)
	if err != nil {
		return nil, err
	}
	propertiesB, err := parse(rawB)
	if err != nil {
		return nil, err
	}
	out := cloneStringMap(propertiesA)
	keys := make([]string, 0, len(propertiesB))
	for key := range propertiesB {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	for _, key := range keys {
		incoming := propertiesB[key]
		existing, duplicate := out[key]
		if !duplicate {
			out[key] = incoming
			continue
		}
		left, err := s.expandSchemaForMerge(existing, schemaDepth)
		if err != nil {
			return nil, err
		}
		right, err := s.expandSchemaForMerge(incoming, schemaDepth)
		if err != nil {
			return nil, err
		}
		merged, err := s.mergeSchemaMaps(left, right, schemaDepth)
		if err != nil {
			return nil, err
		}
		out[key] = merged
	}
	return out, nil
}

func cloneStringMap(in map[string]any) map[string]any {
	if in == nil {
		return nil
	}
	out := make(map[string]any, len(in))
	for key, value := range in {
		out[key] = value
	}
	return out
}

func schemaTypeList(raw any) ([]string, error) {
	switch value := raw.(type) {
	case string:
		if value == "" {
			return nil, ErrUnsupportedSchema
		}
		return []string{value}, nil
	case []any:
		if len(value) == 0 {
			return nil, ErrUnsupportedSchema
		}
		out := make([]string, 0, len(value))
		for _, item := range value {
			name, ok := item.(string)
			if !ok {
				return nil, ErrUnsupportedSchema
			}
			out = append(out, name)
		}
		return out, nil
	default:
		return nil, ErrUnsupportedSchema
	}
}

func validateSchemaType(raw any) error {
	_, err := schemaTypeList(raw)
	return err
}

func intersectSchemaTypes(a, b any) (any, error) {
	listA, err := schemaTypeList(a)
	if err != nil {
		return nil, err
	}
	listB, err := schemaTypeList(b)
	if err != nil {
		return nil, err
	}
	result := make([]string, 0, len(listA))
	for _, typ := range listA {
		if slices.Contains(listB, typ) && !slices.Contains(result, typ) {
			result = append(result, typ)
		}
	}
	if len(result) == 0 {
		return nil, ErrUnsupportedSchema
	}
	if len(result) == 1 {
		return result[0], nil
	}
	out := make([]any, len(result))
	for i, typ := range result {
		out[i] = typ
	}
	return out, nil
}

func mergeEnumValues(a, b any, hasA, hasB bool) (any, error) {
	parse := func(raw any) ([]any, error) {
		items, ok := raw.([]any)
		if !ok || len(items) == 0 {
			return nil, ErrUnsupportedSchema
		}
		return items, nil
	}
	if !hasA {
		return parse(b)
	}
	if !hasB {
		return parse(a)
	}
	itemsA, err := parse(a)
	if err != nil {
		return nil, err
	}
	itemsB, err := parse(b)
	if err != nil {
		return nil, err
	}
	result := []any{}
	for _, value := range itemsA {
		if containsJSONValue(itemsB, value) && !containsJSONValue(result, value) {
			result = append(result, value)
		}
	}
	if len(result) == 0 {
		return nil, ErrUnsupportedSchema
	}
	return result, nil
}

func mergeRequiredValues(a, b any, hasA, hasB bool) (any, error) {
	result := []any{}
	seen := map[string]bool{}
	appendList := func(raw any) error {
		items, ok := raw.([]any)
		if !ok {
			return ErrUnsupportedSchema
		}
		local := map[string]bool{}
		for _, item := range items {
			name, ok := item.(string)
			if !ok {
				return ErrUnsupportedSchema
			}
			if local[name] {
				return ErrUnsupportedSchema
			}
			local[name] = true
			if !seen[name] {
				seen[name] = true
				result = append(result, name)
			}
		}
		return nil
	}
	if hasA {
		if err := appendList(a); err != nil {
			return nil, err
		}
	}
	if hasB {
		if err := appendList(b); err != nil {
			return nil, err
		}
	}
	return result, nil
}

func containsJSONValue(items []any, target any) bool {
	for _, item := range items {
		if reflect.DeepEqual(item, target) {
			return true
		}
	}
	return false
}

func (s *argumentSynthesizer) mergeAdditionalProperties(out, a, b map[string]any, schemaDepth int) error {
	valueA, hasA := a["additionalProperties"]
	valueB, hasB := b["additionalProperties"]
	switch {
	case hasA && hasB:
		if boolA, ok := valueA.(bool); ok && !boolA {
			out["additionalProperties"] = false
			return nil
		}
		if boolB, ok := valueB.(bool); ok && !boolB {
			out["additionalProperties"] = false
			return nil
		}
		mapA, okA := valueA.(map[string]any)
		mapB, okB := valueB.(map[string]any)
		switch {
		case okA && okB:
			left, err := s.expandSchemaForMerge(mapA, schemaDepth)
			if err != nil {
				return err
			}
			right, err := s.expandSchemaForMerge(mapB, schemaDepth)
			if err != nil {
				return err
			}
			merged, err := s.mergeSchemaMaps(left, right, schemaDepth)
			if err != nil {
				return err
			}
			out["additionalProperties"] = merged
		case okA:
			out["additionalProperties"] = mapA
		case okB:
			out["additionalProperties"] = mapB
		default:
			out["additionalProperties"] = valueA
		}
	case hasA:
		out["additionalProperties"] = valueA
	case hasB:
		out["additionalProperties"] = valueB
	}
	return nil
}

func containsStringValue(value any, want string) bool {
	switch typed := value.(type) {
	case string:
		return typed == want
	case map[string]any:
		for _, item := range typed {
			if containsStringValue(item, want) {
				return true
			}
		}
	case []any:
		for _, item := range typed {
			if containsStringValue(item, want) {
				return true
			}
		}
	}
	return false
}

func synthesizeStringValue(schema map[string]any) (string, bool) {
	for _, key := range []string{"const", "default"} {
		raw, exists := schema[key]
		if !exists {
			continue
		}
		value, ok := raw.(string)
		if !ok || !stringMatchesPattern(schema, value) {
			continue
		}
		return value, true
	}
	if rawFormat, exists := schema["format"]; exists {
		if format, ok := rawFormat.(string); ok {
			if value, ok := formatSynthValue(format); ok && stringMatchesPattern(schema, value) {
				return value, true
			}
		}
	}
	if rawPattern, exists := schema["pattern"]; exists {
		if pattern, ok := rawPattern.(string); ok {
			if value, ok := synthesizeFromPattern(pattern); ok {
				return value, true
			}
		}
	}
	return "", false
}

func stringMatchesPattern(schema map[string]any, value string) bool {
	raw, exists := schema["pattern"]
	if !exists {
		return true
	}
	pattern, ok := raw.(string)
	if !ok || len(pattern) > maxPatternBytes {
		return true
	}
	re, err := regexp.Compile(pattern)
	if err != nil {
		return true
	}
	return re.MatchString(value)
}

func formatSynthValue(format string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(format)) {
	case "uri", "url":
		return "http://example.invalid/telltale", true
	case "hostname":
		return "example.invalid", true
	case "uuid":
		return "00000000-0000-4000-8000-000000000000", true
	case "email":
		return "telltale@example.invalid", true
	case "date":
		return "2026-01-01", true
	case "date-time":
		return "2026-01-01T00:00:00Z", true
	case "ipv4":
		return "198.51.100.2", true
	default:
		return "", false
	}
}

func synthesizeFromPattern(pattern string) (string, bool) {
	if len(pattern) == 0 || len(pattern) > maxPatternBytes {
		return "", false
	}
	parsed, err := syntax.Parse(pattern, syntax.Perl)
	if err != nil {
		return "", false
	}
	value, ok := synthesizeFromRegexpAST(parsed)
	if !ok || len(value) > maxSynthesizedPatternBytes {
		return "", false
	}
	re, err := regexp.Compile(pattern)
	if err != nil || !re.MatchString(value) {
		return "", false
	}
	return value, true
}

func synthesizeFromRegexpAST(re *syntax.Regexp) (string, bool) {
	if re == nil {
		return "", false
	}
	synth := regexpStringSynth{}
	var out strings.Builder
	if !synth.synthesize(&out, re, false) || out.Len() > maxSynthesizedPatternBytes {
		return "", false
	}
	return out.String(), true
}

type regexpStringSynth struct {
	ops int
}

func (r *regexpStringSynth) synthesize(out *strings.Builder, re *syntax.Regexp, repeated bool) bool {
	if re == nil || r.ops >= maxRegexpSynthOps || out.Len() > maxSynthesizedPatternBytes {
		return false
	}
	r.ops++
	switch re.Op {
	case syntax.OpNoMatch:
		return false
	case syntax.OpEmptyMatch,
		syntax.OpBeginLine, syntax.OpEndLine,
		syntax.OpBeginText, syntax.OpEndText,
		syntax.OpWordBoundary, syntax.OpNoWordBoundary:
		return true
	case syntax.OpLiteral:
		for _, runeValue := range re.Rune {
			out.WriteRune(runeValue)
			if out.Len() > maxSynthesizedPatternBytes {
				return false
			}
		}
		return true
	case syntax.OpCharClass:
		runeValue, ok := firstPrintableASCII(re.Rune)
		if !ok {
			return false
		}
		out.WriteRune(runeValue)
		return out.Len() <= maxSynthesizedPatternBytes
	case syntax.OpAnyCharNotNL, syntax.OpAnyChar:
		out.WriteByte('a')
		return out.Len() <= maxSynthesizedPatternBytes
	case syntax.OpCapture:
		if len(re.Sub) != 1 {
			return false
		}
		return r.synthesize(out, re.Sub[0], repeated)
	case syntax.OpConcat:
		for _, sub := range re.Sub {
			if !r.synthesize(out, sub, repeated) {
				return false
			}
		}
		return true
	case syntax.OpAlternate:
		if len(re.Sub) == 0 || repeated {
			return false
		}
		return r.synthesize(out, re.Sub[0], repeated)
	case syntax.OpStar, syntax.OpPlus, syntax.OpQuest, syntax.OpRepeat:
		if repeated || len(re.Sub) != 1 {
			return false
		}
		repeat := 0
		switch re.Op {
		case syntax.OpPlus:
			repeat = 1
		case syntax.OpRepeat:
			repeat = re.Min
		}
		if repeat < 0 {
			repeat = 0
		}
		if repeat > 8 {
			repeat = 8
		}
		var sub strings.Builder
		if !r.synthesize(&sub, re.Sub[0], true) {
			return false
		}
		piece := sub.String()
		if len(piece)*repeat > maxSynthesizedPatternBytes {
			return false
		}
		for range repeat {
			out.WriteString(piece)
			if out.Len() > maxSynthesizedPatternBytes {
				return false
			}
		}
		return true
	default:
		return false
	}
}

func firstPrintableASCII(runes []rune) (rune, bool) {
	for i := 0; i+1 < len(runes); i += 2 {
		low, high := runes[i], runes[i+1]
		if low > high {
			continue
		}
		if low < 0x20 {
			low = 0x20
		}
		if high > 0x7e {
			high = 0x7e
		}
		if low <= high {
			return low, true
		}
	}
	return 0, false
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

func (s *argumentSynthesizer) reference(value any, name string, objectDepth, schemaDepth int, state synthState) (any, error) {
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
	if err := s.chargeReference(target); err != nil {
		return nil, err
	}
	s.active[pointer] = true
	defer delete(s.active, pointer)
	return s.synthesize(target, name, objectDepth, schemaDepth+1, state)
}

func (s *argumentSynthesizer) chargeReference(target any) error {
	encoded, err := json.Marshal(target)
	if err != nil {
		return ErrUnsupportedSchema
	}
	s.remaining -= len(encoded)
	if s.remaining < 0 {
		return ErrUnsupportedSchema
	}
	return nil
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
