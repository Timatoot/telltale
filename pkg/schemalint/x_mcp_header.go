// Package schemalint provides pure-Go, deterministic JSON Schema 2020-12
// hygiene checks shared by telltale's offline audit and live probe surfaces.
package schemalint

import (
	"cmp"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"github.com/Timatoot/telltale/pkg/linttypes"
)

const (
	// RuleXMCPHeaderInvalid flags malformed, duplicate, unreachable, or
	// non-scalar x-mcp-header schema annotations.
	RuleXMCPHeaderInvalid = "SCHEMA-XMCP-HEADER-INVALID"
	// RuleXMCPHeaderSensitive flags x-mcp-header bindings that expose
	// credentials, secrets, or PII in HTTP header names.
	RuleXMCPHeaderSensitive = "SCHEMA-XMCP-HEADER-SENSITIVE"
	checkXMCPHeader         = "HTTP-05"

	maxXMCPHeaderNameBytes = 128
	maxXMCPHeaderSchema    = 256 << 10
	maxXMCPHeaderDepth     = 64
)

var xmcpHeaderTchar = regexp.MustCompile("^[-!#$%&'*+.^_`|~0-9A-Za-z]+$")

var sensitiveHeaderTokens = [][]string{
	{"password"},
	{"passwd"},
	{"secret"},
	{"token"},
	{"api", "key"},
	{"apikey"},
	{"auth"},
	{"authorization"},
	{"cookie"},
	{"set", "cookie"},
	{"session"},
	{"ssn"},
	{"credit", "card"},
	{"card", "number"},
	{"cvv"},
	{"private", "key"},
	{"bearer"},
	{"jwt"},
}

type xmcpHeaderAnnotation struct {
	propertyName string
	headerRaw    any
	annotation   string // JSON pointer to the x-mcp-header location.
	reachable    bool
	propSchema   map[string]any
	reachReasons []string
}

// LintXMCPHeader validates every x-mcp-header annotation in one tool's
// inputSchema. It returns deterministic linttypes findings with HTTP-05
// metadata and never panics on malformed or hostile schema bytes.
func LintXMCPHeader(toolName string, inputSchema json.RawMessage) []linttypes.Finding {
	if len(inputSchema) == 0 || len(inputSchema) > maxXMCPHeaderSchema {
		return nil
	}
	var decoded any
	if err := json.Unmarshal(inputSchema, &decoded); err != nil {
		return nil
	}
	root, ok := decoded.(map[string]any)
	if !ok {
		return nil
	}
	surface := toolName
	if surface == "" {
		surface = "inputSchema"
	}

	annotations := collectXMCPHeaderAnnotations(root)
	slices.SortFunc(annotations, func(a, b xmcpHeaderAnnotation) int {
		return cmp.Compare(a.annotation, b.annotation)
	})

	seenHeaders := make(map[string]string)
	var findings []linttypes.Finding
	for _, ann := range annotations {
		headerName, isString := ann.headerRaw.(string)
		var invalidReasons []string
		invalidReasons = append(invalidReasons, ann.reachReasons...)

		if !isString {
			invalidReasons = append(invalidReasons, "x-mcp-header value must be a string")
		} else {
			invalidReasons = append(invalidReasons, xmcpHeaderNameIssues(headerName)...)
			lower := strings.ToLower(headerName)
			if previous, duplicate := seenHeaders[lower]; duplicate {
				invalidReasons = append(invalidReasons, fmt.Sprintf("duplicate x-mcp-header name (case-insensitive) also at %s", previous))
			} else if lower != "" {
				seenHeaders[lower] = ann.annotation
			}
		}

		if ann.reachable && ann.propSchema != nil {
			if reason := xmcpHeaderTypeIssue(ann.propSchema); reason != "" {
				invalidReasons = append(invalidReasons, reason)
			}
		}

		invalidReasons = compactStrings(invalidReasons)
		if len(invalidReasons) > 0 {
			findings = append(findings, linttypes.Finding{
				RuleID:         RuleXMCPHeaderInvalid,
				CheckID:        checkXMCPHeader,
				Severity:       linttypes.SeverityMedium,
				Deterministic:  true,
				Title:          "Invalid x-mcp-header schema annotation",
				Summary:        "A tool inputSchema declares an x-mcp-header annotation that violates SEP-2243 or RFC 9110 header-name, uniqueness, reachability, or scalar-type constraints.",
				Remediation:    "Use a unique RFC 9110 tchar header name (max 128 bytes) on a directly reachable top-level property whose type is string, boolean, or integer.",
				Surface:        surface,
				FieldPath:      ann.annotation,
				Detail:         strings.Join(invalidReasons, "; "),
				Excerpt:        xmcpHeaderExcerpt(ann.headerRaw),
				CWE:            []string{"CWE-113", "CWE-20"},
				OWASP:          []string{"MCP05"},
				SpecRefs:       []string{"SEP-2243", "RFC-9110"},
				NormativeLevel: "MUST",
			})
		}

		matches := sensitiveHeaderMatches(ann.propertyName, headerName, isString)
		if len(matches) > 0 {
			findings = append(findings, linttypes.Finding{
				RuleID:         RuleXMCPHeaderSensitive,
				CheckID:        checkXMCPHeader,
				Severity:       linttypes.SeverityHigh,
				Deterministic:  false,
				Title:          "Sensitive data bound to an HTTP header via x-mcp-header",
				Summary:        "A tool parameter whose name or x-mcp-header annotation indicates credentials, secrets, or PII is mirrored into an HTTP request header.",
				Remediation:    "Do not mirror credentials, secrets, or PII into HTTP headers; pass them only in the authorized request body or omit the x-mcp-header annotation.",
				Surface:        surface,
				FieldPath:      ann.annotation,
				Detail:         "x-mcp-header binds sensitive data (" + strings.Join(matches, ", ") + ")",
				Excerpt:        xmcpHeaderExcerpt(ann.headerRaw),
				CWE:            []string{"CWE-532", "CWE-200"},
				OWASP:          []string{"MCP01"},
				SpecRefs:       []string{"SEP-2243"},
				NormativeLevel: "SHOULD",
			})
		}
	}

	slices.SortFunc(findings, func(a, b linttypes.Finding) int {
		return cmp.Or(
			cmp.Compare(a.RuleID, b.RuleID),
			cmp.Compare(a.Surface, b.Surface),
			cmp.Compare(a.FieldPath, b.FieldPath),
			cmp.Compare(a.Detail, b.Detail),
		)
	})
	return findings
}

// LintXMCPHeaders is an alias for LintXMCPHeader.
func LintXMCPHeaders(toolName string, inputSchema json.RawMessage) []linttypes.Finding {
	return LintXMCPHeader(toolName, inputSchema)
}

func collectXMCPHeaderAnnotations(root map[string]any) []xmcpHeaderAnnotation {
	topProps, _ := root["properties"].(map[string]any)
	var annotations []xmcpHeaderAnnotation

	var walkValue func(value any, path []string, depth int)
	var walkSchema func(node map[string]any, path []string, depth int)
	walkValue = func(value any, path []string, depth int) {
		if depth > maxXMCPHeaderDepth {
			return
		}
		switch node := value.(type) {
		case map[string]any:
			if raw, ok := node["x-mcp-header"]; ok {
				annotations = append(annotations, schemaPropertyAnnotation(node, path, raw))
			}
			for _, key := range sortedMapKeys(node) {
				walkValue(node[key], appendPath(path, key), depth+1)
			}
		case []any:
			for i, item := range node {
				walkValue(item, appendPath(path, strconv.Itoa(i)), depth+1)
			}
		}
	}
	walkSchemaItem := func(value any, path []string, depth int) {
		if sub, ok := value.(map[string]any); ok {
			walkSchema(sub, path, depth)
			return
		}
		walkValue(value, path, depth)
	}
	walkSchema = func(node map[string]any, path []string, depth int) {
		if depth > maxXMCPHeaderDepth {
			return
		}
		if raw, ok := node["x-mcp-header"]; ok {
			if len(path) == 0 {
				annotations = append(annotations, topLevelXMCPHeaderAnnotations(raw, topProps)...)
			} else {
				annotations = append(annotations, schemaPropertyAnnotation(node, path, raw))
			}
		}
		for _, key := range sortedMapKeys(node) {
			if len(path) == 0 && key == "x-mcp-header" {
				continue
			}
			childPath := appendPath(path, key)
			switch key {
			case "properties", "patternProperties", "$defs", "definitions", "dependentSchemas":
				if named, ok := node[key].(map[string]any); ok {
					for _, name := range sortedMapKeys(named) {
						walkSchemaItem(named[name], appendPath(childPath, name), depth+1)
					}
				} else {
					walkValue(node[key], childPath, depth+1)
				}
			case "allOf", "anyOf", "oneOf", "prefixItems":
				if items, ok := node[key].([]any); ok {
					for i, item := range items {
						walkSchemaItem(item, appendPath(childPath, strconv.Itoa(i)), depth+1)
					}
				} else {
					walkValue(node[key], childPath, depth+1)
				}
			case "items":
				switch items := node[key].(type) {
				case []any:
					for i, item := range items {
						walkSchemaItem(item, appendPath(childPath, strconv.Itoa(i)), depth+1)
					}
				default:
					walkSchemaItem(node[key], childPath, depth+1)
				}
			case "additionalProperties", "additionalItems", "unevaluatedProperties", "unevaluatedItems",
				"contains", "propertyNames", "contentSchema", "if", "then", "else", "not":
				walkSchemaItem(node[key], childPath, depth+1)
			default:
				walkValue(node[key], childPath, depth+1)
			}
		}
	}
	walkSchema(root, nil, 0)
	return annotations
}

func schemaPropertyAnnotation(schema map[string]any, path []string, raw any) xmcpHeaderAnnotation {
	annotationPath := jsonPointer(appendPath(path, "x-mcp-header"))
	ann := xmcpHeaderAnnotation{
		headerRaw:  raw,
		annotation: annotationPath,
	}
	if len(path) == 2 && path[0] == "properties" {
		ann.propertyName = path[1]
		ann.propSchema = schema
		ann.reachable = true
		for _, blocked := range []string{"$ref", "$dynamicRef", "oneOf", "anyOf", "allOf"} {
			if _, found := schema[blocked]; found {
				ann.reachable = false
				ann.reachReasons = append(ann.reachReasons, "annotated property is behind "+blocked+" and is not statically reachable")
			}
		}
		return ann
	}
	ann.propertyName = nearestPropertyName(path)
	ann.reachReasons = append(ann.reachReasons, "x-mcp-header must annotate a property directly under top-level properties")
	return ann
}

func topLevelXMCPHeaderAnnotations(raw any, topProps map[string]any) []xmcpHeaderAnnotation {
	mapping, ok := raw.(map[string]any)
	if !ok {
		ann := xmcpHeaderAnnotation{
			headerRaw:    raw,
			annotation:   "/x-mcp-header",
			reachReasons: []string{"top-level x-mcp-header must map property names to header names"},
		}
		if _, isString := raw.(string); isString {
			ann.headerRaw = raw
		}
		return []xmcpHeaderAnnotation{ann}
	}
	keys := sortedMapKeys(mapping)
	var annotations []xmcpHeaderAnnotation
	for _, key := range keys {
		entry := mapping[key]
		ann := xmcpHeaderAnnotation{
			headerRaw:  entry,
			annotation: "/x-mcp-header/" + jsonPointerSegment(key),
		}
		headerName, entryIsString := entry.(string)
		propertyName := key
		if entryIsString {
			if _, keyIsProp := topProps[key]; keyIsProp {
				propertyName = key
			} else if _, valueIsProp := topProps[headerName]; valueIsProp {
				propertyName = headerName
				ann.headerRaw = key
			}
		} else {
			ann.reachReasons = append(ann.reachReasons, "top-level x-mcp-header mapping values must be strings")
		}
		ann.propertyName = propertyName
		schemaValue, hasProperty := topProps[propertyName]
		propSchema, schemaOK := schemaValue.(map[string]any)
		if !hasProperty || !schemaOK {
			ann.reachReasons = append(ann.reachReasons, "annotated property is not declared under top-level properties")
			annotations = append(annotations, ann)
			continue
		}
		ann.propSchema = propSchema
		ann.reachable = true
		for _, blocked := range []string{"$ref", "$dynamicRef", "oneOf", "anyOf", "allOf"} {
			if _, found := propSchema[blocked]; found {
				ann.reachable = false
				ann.reachReasons = append(ann.reachReasons, "annotated property is behind "+blocked+" and is not statically reachable")
			}
		}
		annotations = append(annotations, ann)
	}
	return annotations
}

func nearestPropertyName(path []string) string {
	for i := len(path) - 2; i >= 0; i-- {
		if path[i] == "properties" {
			return path[i+1]
		}
	}
	return ""
}

func xmcpHeaderNameIssues(name string) []string {
	var reasons []string
	if name == "" {
		reasons = append(reasons, "x-mcp-header name must not be empty")
		return reasons
	}
	if len(name) > maxXMCPHeaderNameBytes {
		reasons = append(reasons, fmt.Sprintf("x-mcp-header name exceeds %d bytes", maxXMCPHeaderNameBytes))
	}
	if !xmcpHeaderTchar.MatchString(name) {
		reasons = append(reasons, "x-mcp-header name does not match RFC 9110 tchar syntax")
	}
	return reasons
}

func xmcpHeaderTypeIssue(schema map[string]any) string {
	rawType, found := schema["type"]
	if !found {
		return "annotated property must declare type string, boolean, or integer"
	}
	typ, ok := rawType.(string)
	if !ok {
		return "annotated property type must be a single string, boolean, or integer (unions are not allowed)"
	}
	switch typ {
	case "string", "boolean", "integer":
		return ""
	case "number":
		return "type number is not permitted for x-mcp-header properties"
	default:
		return "type " + sanitizeTypeName(typ) + " is not permitted for x-mcp-header properties"
	}
}

func sanitizeTypeName(value string) string {
	var out strings.Builder
	for _, r := range value {
		if out.Len() >= 32 {
			break
		}
		if unicode.IsLetter(r) || unicode.IsDigit(r) || r == '_' || r == '-' {
			out.WriteRune(r)
		} else {
			fmt.Fprintf(&out, "<U+%04X>", r)
		}
	}
	if out.Len() == 0 {
		return "<empty>"
	}
	return out.String()
}

func sensitiveHeaderMatches(propertyName, headerName string, haveHeaderName bool) []string {
	var matches []string
	seen := make(map[string]bool)
	check := func(source, candidate string) {
		if candidate == "" {
			return
		}
		segments := normalizeHeaderSegments(candidate)
		for _, token := range sensitiveHeaderTokens {
			if !containsSegmentSequence(segments, token) {
				continue
			}
			tokenLabel := strings.Join(token, "_")
			key := source + ":" + tokenLabel
			if seen[key] {
				continue
			}
			seen[key] = true
			matches = append(matches, source+"="+tokenLabel)
		}
	}
	check("property", propertyName)
	if haveHeaderName {
		check("header", headerName)
	}
	slices.Sort(matches)
	return matches
}

func normalizeHeaderSegments(value string) []string {
	runes := []rune(value)
	var segments []string
	var current []rune
	flush := func() {
		if len(current) == 0 {
			return
		}
		segments = append(segments, strings.ToLower(string(current)))
		current = current[:0]
	}
	for i, r := range runes {
		if !unicode.IsLetter(r) && !unicode.IsDigit(r) {
			flush()
			continue
		}
		if i > 0 && unicode.IsUpper(r) {
			prev := runes[i-1]
			if unicode.IsLower(prev) || unicode.IsDigit(prev) {
				flush()
			} else if unicode.IsUpper(prev) && i+1 < len(runes) && unicode.IsLower(runes[i+1]) {
				flush()
			}
		}
		current = append(current, r)
	}
	flush()
	return segments
}

func containsSegmentSequence(haystack, needle []string) bool {
	if len(needle) == 0 || len(haystack) < len(needle) {
		return false
	}
	for i := 0; i+len(needle) <= len(haystack); i++ {
		if slices.Equal(haystack[i:i+len(needle)], needle) {
			return true
		}
	}
	return false
}

func xmcpHeaderExcerpt(raw any) string {
	text, ok := raw.(string)
	if !ok {
		return ""
	}
	if len(text) > maxXMCPHeaderNameBytes {
		text = text[:maxXMCPHeaderNameBytes]
	}
	return text
}

func compactStrings(values []string) []string {
	if len(values) == 0 {
		return nil
	}
	out := make([]string, 0, len(values))
	for _, value := range values {
		if value == "" || slices.Contains(out, value) {
			continue
		}
		out = append(out, value)
	}
	return out
}

func sortedMapKeys(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for key := range m {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	return keys
}

func appendPath(path []string, segment string) []string {
	next := make([]string, len(path)+1)
	copy(next, path)
	next[len(path)] = segment
	return next
}

func jsonPointer(segments []string) string {
	if len(segments) == 0 {
		return ""
	}
	var b strings.Builder
	for _, segment := range segments {
		b.WriteByte('/')
		b.WriteString(jsonPointerSegment(segment))
	}
	return b.String()
}

func jsonPointerSegment(segment string) string {
	segment = strings.ReplaceAll(segment, "~", "~0")
	return strings.ReplaceAll(segment, "/", "~1")
}
