package facts

import (
	"bytes"
	"encoding/json"
	"maps"
	"slices"
	"strings"

	"github.com/Timatoot/telltale/internal/model"
)

const (
	MaxToolManifestBytes = 512 << 10
	maxManifestTools     = 256
	maxManifestResources = 256
	maxManifestDepth     = 32
)

// ParseToolManifestJSON decodes a static tools.json manifest as untrusted data.
// It accepts either a top-level tool array or an object with "tools" and/or
// "resources" arrays, enforces strict size/count/depth bounds, and rejects
// malformed or non-tool JSON so callers can ignore it without failing a scan.
func ParseToolManifestJSON(raw []byte, relPath string) ([]model.ToolFact, []model.ResourceFact, bool) {
	if len(raw) == 0 || len(raw) > MaxToolManifestBytes || !validManifestJSONDepth(raw) {
		return nil, nil, false
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, nil, false
	}
	var toolsRaw, resourcesRaw json.RawMessage
	switch trimmed[0] {
	case '[':
		toolsRaw = json.RawMessage(trimmed)
	case '{':
		var object map[string]json.RawMessage
		if err := json.Unmarshal(trimmed, &object); err != nil {
			return nil, nil, false
		}
		toolsRaw = object["tools"]
		resourcesRaw = object["resources"]
		if toolsRaw == nil && resourcesRaw == nil {
			return nil, nil, false
		}
	default:
		return nil, nil, false
	}
	var toolEntries []json.RawMessage
	if toolsRaw != nil {
		if !isJSONArray(toolsRaw) {
			return nil, nil, false
		}
		if err := json.Unmarshal(toolsRaw, &toolEntries); err != nil || len(toolEntries) > maxManifestTools {
			return nil, nil, false
		}
	}
	var resourceEntries []json.RawMessage
	if resourcesRaw != nil {
		if !isJSONArray(resourcesRaw) {
			return nil, nil, false
		}
		if err := json.Unmarshal(resourcesRaw, &resourceEntries); err != nil || len(resourceEntries) > maxManifestResources {
			return nil, nil, false
		}
	}
	loc := model.Location{Path: relPath, StartLine: 1, StartColumn: 1, EndLine: 1, EndColumn: 1}
	var tools []model.ToolFact
	for _, entry := range toolEntries {
		tool, ok := parseManifestTool(entry, loc)
		if !ok {
			return nil, nil, false
		}
		tools = append(tools, tool)
	}
	var resources []model.ResourceFact
	for _, entry := range resourceEntries {
		resource, ok := parseManifestResource(entry)
		if !ok {
			return nil, nil, false
		}
		resources = append(resources, resource)
	}
	if len(tools) == 0 && len(resources) == 0 {
		return nil, nil, false
	}
	return tools, resources, true
}

func validManifestJSONDepth(raw []byte) bool {
	depth := 0
	inString := false
	escaped := false
	for _, b := range raw {
		if inString {
			if escaped {
				escaped = false
				continue
			}
			switch b {
			case '\\':
				escaped = true
			case '"':
				inString = false
			}
			continue
		}
		switch b {
		case '"':
			inString = true
		case '{', '[':
			depth++
			if depth > maxManifestDepth {
				return false
			}
		case '}', ']':
			depth--
			if depth < 0 {
				return false
			}
		}
	}
	return depth == 0 && !inString
}

func trimmedRaw(raw json.RawMessage) []byte {
	return bytes.TrimSpace([]byte(raw))
}

func isJSONObject(raw json.RawMessage) bool {
	t := trimmedRaw(raw)
	return len(t) > 0 && t[0] == '{'
}

func isJSONArray(raw json.RawMessage) bool {
	t := trimmedRaw(raw)
	return len(t) > 0 && t[0] == '['
}

func decodeOptionalString(raw json.RawMessage) (value *string, present bool, ok bool) {
	if raw == nil {
		return nil, false, true
	}
	t := trimmedRaw(raw)
	if bytes.Equal(t, []byte("null")) {
		return nil, false, true
	}
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return nil, false, false
	}
	return &s, true, true
}

func decodeOptionalBool(raw json.RawMessage) (*bool, bool) {
	if raw == nil || bytes.Equal(trimmedRaw(raw), []byte("null")) {
		return nil, true
	}
	var b bool
	if err := json.Unmarshal(raw, &b); err != nil {
		return nil, false
	}
	return &b, true
}

func parseManifestTool(raw json.RawMessage, loc model.Location) (model.ToolFact, bool) {
	var object map[string]json.RawMessage
	if !isJSONObject(raw) || json.Unmarshal(raw, &object) != nil {
		return model.ToolFact{}, false
	}
	nameRaw, hasName := object["name"]
	if !hasName {
		return model.ToolFact{}, false
	}
	var name string
	if err := json.Unmarshal(nameRaw, &name); err != nil || name == "" {
		return model.ToolFact{}, false
	}
	desc, hasDesc, ok := decodeOptionalString(object["description"])
	if !ok {
		return model.ToolFact{}, false
	}
	title, _, ok := decodeOptionalString(object["title"])
	if !ok {
		return model.ToolFact{}, false
	}
	var schema []byte
	hasSchema := false
	if rawSchema, exists := object["inputSchema"]; exists {
		t := trimmedRaw(rawSchema)
		if len(t) > 0 && !bytes.Equal(t, []byte("null")) {
			if t[0] != '{' || !json.Valid(t) {
				return model.ToolFact{}, false
			}
			schema = slices.Clone(t)
			hasSchema = true
		}
	}
	var outputSchema []byte
	if rawOutputSchema, exists := object["outputSchema"]; exists {
		t := trimmedRaw(rawOutputSchema)
		if len(t) > 0 && !bytes.Equal(t, []byte("null")) {
			if t[0] != '{' || !json.Valid(t) {
				return model.ToolFact{}, false
			}
			outputSchema = slices.Clone(t)
		}
	}
	if !hasSchema && !hasDesc {
		return model.ToolFact{}, false
	}
	annotations := model.Annotations{}
	if annRaw, exists := object["annotations"]; exists {
		t := trimmedRaw(annRaw)
		if len(t) > 0 && !bytes.Equal(t, []byte("null")) {
			if t[0] != '{' {
				return model.ToolFact{}, false
			}
			var fields map[string]json.RawMessage
			if err := json.Unmarshal(annRaw, &fields); err != nil {
				return model.ToolFact{}, false
			}
			if titleRaw, ok := fields["title"]; ok {
				annTitle, _, valid := decodeOptionalString(titleRaw)
				if !valid {
					return model.ToolFact{}, false
				}
				annotations.Title = annTitle
			}
			for _, hint := range []struct {
				key string
				dst **bool
			}{
				{"readOnlyHint", &annotations.ReadOnlyHint},
				{"destructiveHint", &annotations.DestructiveHint},
				{"openWorldHint", &annotations.OpenWorldHint},
				{"idempotentHint", &annotations.IdempotentHint},
			} {
				if value, exists := fields[hint.key]; exists {
					decoded, valid := decodeOptionalBool(value)
					if !valid {
						return model.ToolFact{}, false
					}
					*hint.dst = decoded
				}
			}
		}
	}
	var parameters []model.Parameter
	if hasSchema {
		var schemaObject map[string]json.RawMessage
		if err := json.Unmarshal(schema, &schemaObject); err != nil {
			return model.ToolFact{}, false
		}
		if propsRaw, ok := schemaObject["properties"]; ok {
			t := trimmedRaw(propsRaw)
			if len(t) > 0 && !bytes.Equal(t, []byte("null")) {
				if t[0] != '{' {
					return model.ToolFact{}, false
				}
				var props map[string]json.RawMessage
				if err := json.Unmarshal(propsRaw, &props); err != nil || len(props) > 512 {
					return model.ToolFact{}, false
				}
				for _, propName := range slices.Sorted(maps.Keys(props)) {
					param := model.Parameter{Name: propName, DescriptionResolved: true}
					propRaw := props[propName]
					var spec map[string]json.RawMessage
					if isJSONObject(propRaw) && json.Unmarshal(propRaw, &spec) == nil {
						if typeRaw, ok := spec["type"]; ok {
							typ, uncertain, valid := decodeSchemaType(typeRaw)
							if !valid {
								return model.ToolFact{}, false
							}
							param.DeclaredType = typ
							param.TypeUncertain = uncertain
						}
						if descRaw, ok := spec["description"]; ok {
							var descText string
							t := trimmedRaw(descRaw)
							if len(t) > 0 && !bytes.Equal(t, []byte("null")) {
								if err := json.Unmarshal(descRaw, &descText); err != nil {
									return model.ToolFact{}, false
								}
								param.Description = &descText
							}
						}
					}
					parameters = append(parameters, param)
				}
			}
		}
	}
	locCopy := loc
	tool := model.ToolFact{
		Name:                name,
		DeclaredDescription: desc,
		DescriptionResolved: true,
		DeclaredTitle:       title,
		Parameters:          parameters,
		Annotations:         annotations,
		RawInputSchema:      schema,
		RawOutputSchema:     outputSchema,
		DeclarationLocation: &locCopy,
	}
	return tool, true
}

func parseManifestResource(raw json.RawMessage) (model.ResourceFact, bool) {
	var object map[string]json.RawMessage
	if !isJSONObject(raw) || json.Unmarshal(raw, &object) != nil {
		return model.ResourceFact{}, false
	}
	uri, _, ok := decodeOptionalString(firstRaw(object, "uri", "uriTemplate"))
	if !ok {
		return model.ResourceFact{}, false
	}
	namePtr, _, nameOK := decodeOptionalString(object["name"])
	if !nameOK {
		return model.ResourceFact{}, false
	}
	name := ""
	if namePtr != nil {
		name = *namePtr
	}
	if uri == nil || *uri == "" {
		return model.ResourceFact{}, false
	}
	params := make(map[string]bool)
	rest := *uri
	for {
		_, after, found := strings.Cut(rest, "{")
		if !found {
			break
		}
		var expr string
		expr, rest, found = strings.Cut(after, "}")
		if !found {
			break
		}
		if templateVariable.MatchString(expr) {
			params[strings.TrimPrefix(expr, "+")] = true
		}
	}
	var parameters []string
	for p := range params {
		parameters = append(parameters, p)
	}
	slices.Sort(parameters)
	return model.ResourceFact{
		Name:        name,
		URITemplate: *uri,
		Parameters:  parameters,
	}, true
}

func firstRaw(object map[string]json.RawMessage, keys ...string) json.RawMessage {
	for _, key := range keys {
		if value, ok := object[key]; ok {
			return value
		}
	}
	return nil
}

func decodeSchemaType(raw json.RawMessage) (string, bool, bool) {
	t := trimmedRaw(raw)
	if len(t) == 0 || bytes.Equal(t, []byte("null")) {
		return "", false, true
	}
	switch t[0] {
	case '"':
		var typ string
		if err := json.Unmarshal(t, &typ); err != nil {
			return "", false, false
		}
		return typ, false, true
	case '[':
		var types []string
		if err := json.Unmarshal(t, &types); err != nil || len(types) == 0 {
			return "", false, false
		}
		var nonNull []string
		for _, typ := range types {
			if typ == "" {
				return "", false, false
			}
			if typ == "null" {
				continue
			}
			if !slices.Contains(nonNull, typ) {
				nonNull = append(nonNull, typ)
			}
		}
		switch len(nonNull) {
		case 0:
			return "", false, true
		case 1:
			return nonNull[0], false, true
		default:
			return "", true, true
		}
	default:
		return "", false, false
	}
}
