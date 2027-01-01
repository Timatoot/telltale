package schemalint

import (
	"cmp"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/Timatoot/telltale/pkg/linttypes"
)

const (
	// RuleRemoteRef flags a non-local $ref or $dynamicRef in a tool schema.
	RuleRemoteRef = "SCHEMA-REMOTE-REF"
	// RuleDOSLimit flags schema size, depth, composition, subschema, or cycle
	// resource-limit violations.
	RuleDOSLimit = "SCHEMA-DOS-LIMIT"
	// RuleReDoSPattern flags a regular expression in a schema that is
	// vulnerable to catastrophic backtracking.
	RuleReDoSPattern = "SCHEMA-REDOS-PATTERN"
	// RuleURITemplateAmbiguous flags adjacent unconstrained RFC 6570
	// expressions without a literal separator.
	RuleURITemplateAmbiguous = "SCHEMA-URI-TEMPLATE-AMBIGUOUS"
	// RuleHygieneViolation flags static JSON Schema and tool metadata hygiene
	// violations such as non-conforming tool names, missing parameterless
	// additionalProperties constraints, and hidden Unicode.
	RuleHygieneViolation = "SCHEMA-HYGIENE-VIOLATION"

	checkSchemaRefs     = "SCH-01"
	checkSchemaReDoS    = "SCH-02"
	checkSchemaHygiene  = "SCH-03"
	defaultMaxSchema    = 256 << 10
	defaultMaxDepth     = 32
	defaultMaxCompose   = 64
	defaultMaxSubschema = 512
)

// Options bounds the work performed by LintTool. Zero or negative values use
// the defaults shown on each field.
type Options struct {
	MaxSchemaBytes int // Default 256 * 1024
	MaxDepth       int // Default 32
	MaxComposition int // Default 64 (sum of anyOf/oneOf/allOf branches)
	MaxSubschemas  int // Default 512
}

func (o Options) normalized() Options {
	if o.MaxSchemaBytes <= 0 {
		o.MaxSchemaBytes = defaultMaxSchema
	}
	if o.MaxDepth <= 0 {
		o.MaxDepth = defaultMaxDepth
	}
	if o.MaxComposition <= 0 {
		o.MaxComposition = defaultMaxCompose
	}
	if o.MaxSubschemas <= 0 {
		o.MaxSubschemas = defaultMaxSubschema
	}
	return o
}

// LintTool runs the JSON Schema 2020-12 static hygiene checks (SCH-01,
// SCH-02, SCH-03) and x-mcp-header validation (HTTP-05) on one tool
// definition. The input is treated as untrusted bytes; findings are
// deterministically ordered and never contain raw tokens or host state.
func LintTool(name, description string, inputSchema json.RawMessage, opts Options) []linttypes.Finding {
	return LintToolWithOutputSchema(name, description, inputSchema, nil, opts)
}

// LintToolWithOutputSchema runs the JSON Schema 2020-12 static hygiene checks
// on a tool's inputSchema and optional outputSchema. Input schema findings keep
// their existing field-path anchors; outputSchema findings are anchored under
// "outputSchema" so callers can distinguish both documents.
func LintToolWithOutputSchema(name, description string, inputSchema, outputSchema json.RawMessage, opts Options) []linttypes.Finding {
	opts = opts.normalized()
	surface := name
	if surface == "" {
		surface = "tool"
	}
	var findings []linttypes.Finding

	if name != "" {
		findings = append(findings, LintMetadataText(surface, "name", name)...)
	}
	if description != "" {
		findings = append(findings, LintMetadataText(surface, "description", description)...)
	}
	findings = append(findings, lintToolName(surface, name)...)
	findings = append(findings, lintSchemaDocument(surface, "inputSchema", inputSchema, opts, true)...)
	findings = append(findings, lintSchemaDocument(surface, "outputSchema", outputSchema, opts, false)...)
	return sortFindings(findings)
}

// LintOutputSchema lints one explicitly declared output JSON Schema document.
// It applies the same bounded reference, ReDoS, hygiene, and text checks as
// input schema linting without running parameterless input constraints or
// x-mcp-header validation, and anchors every finding under "outputSchema".
func LintOutputSchema(surface string, raw json.RawMessage, opts Options) []linttypes.Finding {
	opts = opts.normalized()
	if surface == "" {
		surface = "tool"
	}
	return sortFindings(lintSchemaDocument(surface, "outputSchema", raw, opts, false))
}

func lintSchemaDocument(surface, fieldName string, raw json.RawMessage, opts Options, validateXMCPHeader bool) []linttypes.Finding {
	if len(raw) == 0 {
		return nil
	}
	var findings []linttypes.Finding
	prefixPaths := func(items []linttypes.Finding) []linttypes.Finding {
		if fieldName != "outputSchema" {
			return items
		}
		for i := range items {
			items[i].FieldPath = outputSchemaFieldPath(items[i].FieldPath)
		}
		return items
	}
	if len(raw) > opts.MaxSchemaBytes {
		findings = append(findings, dosLimitFinding(surface, "", fieldName+" size exceeds max schema bytes", len(raw), opts.MaxSchemaBytes))
		return prefixPaths(findings)
	}
	if !json.Valid(raw) {
		findings = append(findings, hygieneFinding(surface, "", fieldName+" is not valid JSON", excerptBytes(string(raw), 128)))
		return prefixPaths(findings)
	}

	var decoded any
	if err := json.Unmarshal(raw, &decoded); err != nil {
		findings = append(findings, hygieneFinding(surface, "", fieldName+" could not be decoded", excerptBytes(string(raw), 128)))
		return prefixPaths(findings)
	}
	root, ok := decoded.(map[string]any)
	if !ok {
		findings = append(findings, hygieneFinding(surface, "", fieldName+" root must be a JSON object", excerptBytes(string(raw), 128)))
		return prefixPaths(findings)
	}

	findings = append(findings, lintSchemaRefs(surface, root, opts)...)
	findings = append(findings, lintSchemaPatterns(surface, root, opts)...)
	findings = append(findings, lintSchemaHygiene(surface, fieldName, root, opts, fieldName == "inputSchema")...)
	findings = append(findings, lintSchemaText(surface, root, opts)...)
	if validateXMCPHeader {
		findings = append(findings, LintXMCPHeader(surface, raw)...)
	}
	return prefixPaths(findings)
}

func outputSchemaFieldPath(fieldPath string) string {
	switch {
	case fieldPath == "":
		return "outputSchema"
	case strings.HasPrefix(fieldPath, "/"):
		return "outputSchema" + fieldPath
	default:
		return "outputSchema." + fieldPath
	}
}

// LintURITemplate checks RFC 6570 URI templates for adjacent unconstrained
// expressions with no literal delimiter between them (CVE-2026-0621).
func LintURITemplate(surface, uriTemplate string) []linttypes.Finding {
	if uriTemplate == "" {
		return nil
	}
	pairs := adjacentTemplateExpressions(uriTemplate)
	if len(pairs) == 0 {
		return nil
	}
	parts := make([]string, 0, len(pairs))
	for _, pair := range pairs {
		parts = append(parts, "expressions at offsets "+strconv.Itoa(pair[0])+" and "+strconv.Itoa(pair[1]))
	}
	detail := "Adjacent RFC 6570 template expressions without a literal separator (" + strings.Join(parts, ", ") + ") can expand ambiguously (CVE-2026-0621)."
	return []linttypes.Finding{{
		RuleID:         RuleURITemplateAmbiguous,
		CheckID:        checkSchemaReDoS,
		Severity:       linttypes.SeverityMedium,
		Deterministic:  true,
		Title:          "Ambiguous RFC 6570 URI template",
		Summary:        "A URI template contains adjacent unconstrained expressions with no literal delimiter, allowing ambiguous expansion (CVE-2026-0621).",
		Remediation:    "Separate RFC 6570 expressions with a literal delimiter or combine the variables with explicit anchoring.",
		Surface:        surface,
		FieldPath:      "uriTemplate",
		Detail:         detail,
		Excerpt:        excerptBytes(uriTemplate, 160),
		CWE:            []string{"CWE-1333", "CWE-20"},
		OWASP:          []string{"MCP05"},
		SpecRefs:       []string{"RFC-6570"},
		NormativeLevel: "SHOULD",
	}}
}

// LintMetadataText scans one tool or schema text field for invisible format
// characters, BiDi override controls, and Unicode Tag smuggling characters.
func LintMetadataText(surface, fieldPath, text string) []linttypes.Finding {
	if text == "" {
		return nil
	}
	var invisible, bidi, tags []string
	seen := make(map[rune]bool)
	for _, r := range text {
		if seen[r] {
			continue
		}
		label := codepointLabel(r)
		switch {
		case r >= 0xE0000 && r <= 0xE007F:
			if !seen[r] {
				tags = append(tags, label)
			}
		case isBidiControl(r):
			if !seen[r] {
				bidi = append(bidi, label)
			}
		case isInvisibleFormat(r):
			if !seen[r] {
				invisible = append(invisible, label)
			}
		default:
			continue
		}
		seen[r] = true
	}
	if len(invisible)+len(bidi)+len(tags) == 0 {
		return nil
	}
	var reasons []string
	if len(invisible) > 0 {
		reasons = append(reasons, "invisible Unicode "+strings.Join(invisible, " "))
	}
	if len(bidi) > 0 {
		reasons = append(reasons, "BiDi override "+strings.Join(bidi, " "))
	}
	if len(tags) > 0 {
		reasons = append(reasons, "Unicode Tag smuggling "+strings.Join(tags, " "))
	}
	detail := strings.Join(reasons, "; ")
	return []linttypes.Finding{{
		RuleID:         RuleHygieneViolation,
		CheckID:        checkSchemaHygiene,
		Severity:       linttypes.SeverityMedium,
		Deterministic:  true,
		Title:          "Hidden or confusing Unicode in metadata",
		Summary:        "A tool metadata or schema text field contains invisible format characters, BiDi overrides, or Unicode Tag characters that can conceal prompt injection or spoof text.",
		Remediation:    "Remove invisible format characters, BiDi override controls, and Unicode Tag characters from tool names, descriptions, and schema text.",
		Surface:        surface,
		FieldPath:      fieldPath,
		Detail:         detail,
		Excerpt:        strings.Join(append(append(invisible, bidi...), tags...), " "),
		CWE:            []string{"CWE-20", "CWE-116"},
		OWASP:          []string{"MCP03", "MCP05"},
		SpecRefs:       []string{"SEP-986", "SEP-2106"},
		NormativeLevel: "MUST",
	}}
}

func hygieneFinding(surface, fieldPath, detail, excerpt string) linttypes.Finding {
	return linttypes.Finding{
		RuleID:         RuleHygieneViolation,
		CheckID:        checkSchemaHygiene,
		Severity:       linttypes.SeverityMedium,
		Deterministic:  true,
		Title:          "JSON Schema hygiene violation",
		Summary:        "A tool definition violates JSON Schema 2020-12 or MCP tool metadata hygiene requirements.",
		Remediation:    "Use SEP-986 tool names, explicit parameterless tool schemas with additionalProperties: false, valid local JSON Pointers, and clean visible metadata text.",
		Surface:        surface,
		FieldPath:      fieldPath,
		Detail:         detail,
		Excerpt:        excerpt,
		CWE:            []string{"CWE-20", "CWE-116"},
		OWASP:          []string{"MCP03", "MCP05"},
		SpecRefs:       []string{"SEP-986", "SEP-2106"},
		NormativeLevel: "MUST",
	}
}

func remoteRefFinding(surface, fieldPath, detail, excerpt string) linttypes.Finding {
	return linttypes.Finding{
		RuleID:         RuleRemoteRef,
		CheckID:        checkSchemaRefs,
		Severity:       linttypes.SeverityHigh,
		Deterministic:  true,
		Title:          "Remote JSON Schema reference",
		Summary:        "A tool inputSchema uses a remote $ref or $dynamicRef, allowing schema loading from an external URI instead of a local reference.",
		Remediation:    "Use only local #/$defs or #/properties JSON Pointer references; inline or vendor external schemas into the tool inputSchema.",
		Surface:        surface,
		FieldPath:      fieldPath,
		Detail:         detail,
		Excerpt:        excerpt,
		CWE:            []string{"CWE-918", "CWE-611"},
		OWASP:          []string{"MCP05"},
		SpecRefs:       []string{"SEP-2106"},
		NormativeLevel: "MUST",
	}
}

func dosLimitFinding(surface, fieldPath, detail string, actual, limit int) linttypes.Finding {
	return linttypes.Finding{
		RuleID:         RuleDOSLimit,
		CheckID:        checkSchemaRefs,
		Severity:       linttypes.SeverityMedium,
		Deterministic:  true,
		Title:          "JSON Schema resource limit exceeded",
		Summary:        "A tool inputSchema exceeds schema size, nesting depth, composition, or subschema limits or contains a cyclic local reference.",
		Remediation:    "Reduce JSON Schema size, nesting depth, composition branches, or subschema count and remove cyclic $ref chains.",
		Surface:        surface,
		FieldPath:      fieldPath,
		Detail:         detail + " (" + strconv.Itoa(actual) + " > " + strconv.Itoa(limit) + ")",
		Excerpt:        "",
		CWE:            []string{"CWE-674", "CWE-400"},
		OWASP:          []string{"MCP05"},
		SpecRefs:       []string{"SEP-2106"},
		NormativeLevel: "MUST",
	}
}

func redoSFinding(surface, fieldPath, reason, excerpt string) linttypes.Finding {
	return linttypes.Finding{
		RuleID:         RuleReDoSPattern,
		CheckID:        checkSchemaReDoS,
		Severity:       linttypes.SeverityHigh,
		Deterministic:  true,
		Title:          "Regular expression vulnerable to ReDoS",
		Summary:        "A JSON Schema pattern contains a backreference, lookaround, nested quantifier, or overlapping alternation that can cause catastrophic backtracking.",
		Remediation:    "Replace the pattern with a linear-time regex without backreferences, lookarounds, nested unbounded quantifiers, or overlapping alternations.",
		Surface:        surface,
		FieldPath:      fieldPath,
		Detail:         reason,
		Excerpt:        excerpt,
		CWE:            []string{"CWE-1333"},
		OWASP:          []string{"MCP05"},
		SpecRefs:       []string{"SEP-2106"},
		NormativeLevel: "MUST",
	}
}

func lintToolName(surface, name string) []linttypes.Finding {
	if name == "" {
		return []linttypes.Finding{hygieneFinding(surface, "name", "tool name must be 1-128 characters", "")}
	}
	if utf8.RuneCountInString(name) > 128 {
		return []linttypes.Finding{hygieneFinding(surface, "name", "tool name exceeds 128 characters (SEP-986)", excerptBytes(name, 64))}
	}
	valid := true
	for _, r := range name {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' || r == '-' || r == '.' {
			continue
		}
		valid = false
		break
	}
	if valid {
		return nil
	}
	return []linttypes.Finding{hygieneFinding(surface, "name", "tool name contains characters outside [A-Za-z0-9._-] (SEP-986)", excerptBytes(name, 64))}
}

func lintSchemaHygiene(surface, fieldName string, root map[string]any, opts Options, requireParameterless bool) []linttypes.Finding {
	var findings []linttypes.Finding
	if requireParameterless && isParameterlessSchema(root) && !isFalseValue(root["additionalProperties"]) {
		findings = append(findings, hygieneFinding(surface, "/additionalProperties", "parameterless tool inputSchema must set additionalProperties: false", ""))
	}
	subschemas, composition, maxDepth := countSchemaNodes(root, opts)
	if maxDepth > opts.MaxDepth {
		findings = append(findings, dosLimitFinding(surface, "/", fieldName+" nesting depth exceeds max depth", maxDepth, opts.MaxDepth))
	}
	if composition > opts.MaxComposition {
		findings = append(findings, dosLimitFinding(surface, "/", fieldName+" composition branch count exceeds max composition", composition, opts.MaxComposition))
	}
	if subschemas > opts.MaxSubschemas {
		findings = append(findings, dosLimitFinding(surface, "/", fieldName+" subschema count exceeds max subschemas", subschemas, opts.MaxSubschemas))
	}
	return findings
}

func isParameterlessSchema(root map[string]any) bool {
	if len(root) == 0 {
		return true
	}
	if rawType, hasType := root["type"]; hasType {
		typ, ok := rawType.(string)
		if !ok || typ != "object" {
			return false
		}
	}
	if _, hasRef := root["$ref"]; hasRef {
		return false
	}
	for _, key := range []string{"allOf", "anyOf", "oneOf", "not", "if", "patternProperties"} {
		if value, ok := root[key]; ok {
			switch typed := value.(type) {
			case []any:
				if len(typed) > 0 {
					return false
				}
			case map[string]any:
				if len(typed) > 0 {
					return false
				}
			}
		}
	}
	props, hasProps := root["properties"]
	if !hasProps {
		return true
	}
	propsMap, ok := props.(map[string]any)
	if !ok {
		return false
	}
	return len(propsMap) == 0
}

func isFalseValue(value any) bool {
	b, ok := value.(bool)
	return ok && !b
}

func countSchemaNodes(root map[string]any, opts Options) (subschemas, composition, maxDepth int) {
	type item struct {
		schema map[string]any
		depth  int
	}
	stack := []item{{schema: root, depth: 1}}
	maxNodes := opts.MaxSubschemas + opts.MaxComposition + 16
	visited := 0
	for len(stack) > 0 {
		cur := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if cur.depth > maxDepth {
			maxDepth = cur.depth
		}
		if cur.schema == nil {
			continue
		}
		subschemas++
		visited++
		if subschemas > opts.MaxSubschemas || composition > opts.MaxComposition || visited > maxNodes || cur.depth > opts.MaxDepth+8 {
			// Continue counting just the observed values for deterministic
			// detail text while bounding traversal work.
			if subschemas > opts.MaxSubschemas && composition > opts.MaxComposition {
				break
			}
		}
		if cur.depth > 4096 || subschemas > opts.MaxSubschemas+maxNodes {
			break
		}
		pushSchema := func(value any, depth int) {
			if m, ok := value.(map[string]any); ok {
				stack = append(stack, item{schema: m, depth: depth})
			}
		}
		for _, key := range []string{"allOf", "anyOf", "oneOf"} {
			if raw, ok := cur.schema[key]; ok {
				if list, ok := raw.([]any); ok {
					composition += len(list)
					for _, entry := range list {
						pushSchema(entry, cur.depth+1)
					}
				}
			}
		}
		if raw, ok := cur.schema["prefixItems"]; ok {
			if list, ok := raw.([]any); ok {
				for _, entry := range list {
					pushSchema(entry, cur.depth+1)
				}
			}
		}
		for _, key := range []string{"properties", "patternProperties", "$defs", "definitions", "dependentSchemas"} {
			if raw, ok := cur.schema[key]; ok {
				if mapping, ok := raw.(map[string]any); ok {
					for _, name := range sortedMapKeys(mapping) {
						pushSchema(mapping[name], cur.depth+1)
					}
				}
			}
		}
		for _, key := range []string{"additionalProperties", "additionalItems", "unevaluatedProperties", "unevaluatedItems", "contains", "propertyNames", "contentSchema", "if", "then", "else", "not"} {
			if raw, ok := cur.schema[key]; ok {
				pushSchema(raw, cur.depth+1)
			}
		}
		if raw, ok := cur.schema["items"]; ok {
			switch typed := raw.(type) {
			case []any:
				for _, entry := range typed {
					pushSchema(entry, cur.depth+1)
				}
			default:
				pushSchema(typed, cur.depth+1)
			}
		}
	}
	return subschemas, composition, maxDepth
}

func lintSchemaText(surface string, root map[string]any, opts Options) []linttypes.Finding {
	var findings []linttypes.Finding
	var walk func(value any, path []string, depth int)
	walk = func(value any, path []string, depth int) {
		if depth > opts.MaxDepth+8 {
			return
		}
		switch node := value.(type) {
		case map[string]any:
			for _, key := range sortedMapKeys(node) {
				childPath := appendPath(path, key)
				findings = append(findings, LintMetadataText(surface, jsonPointer(childPath), key)...)
				switch child := node[key].(type) {
				case string:
					findings = append(findings, LintMetadataText(surface, jsonPointer(childPath), child)...)
				default:
					walk(child, childPath, depth+1)
				}
			}
		case []any:
			for i, child := range node {
				childPath := appendPath(path, strconv.Itoa(i))
				if text, ok := child.(string); ok {
					findings = append(findings, LintMetadataText(surface, jsonPointer(childPath), text)...)
					continue
				}
				walk(child, childPath, depth+1)
			}
		}
	}
	walk(root, nil, 0)
	return findings
}

func lintSchemaPatterns(surface string, root map[string]any, opts Options) []linttypes.Finding {
	var findings []linttypes.Finding
	var walk func(value any, path []string, depth int)
	walk = func(value any, path []string, depth int) {
		if depth > opts.MaxDepth+8 {
			return
		}
		switch node := value.(type) {
		case map[string]any:
			for _, key := range sortedMapKeys(node) {
				childPath := appendPath(path, key)
				if key == "pattern" {
					if pattern, ok := node[key].(string); ok {
						if vulnerable, reason := CheckPatternReDoS(pattern); vulnerable {
							findings = append(findings, redoSFinding(surface, jsonPointer(childPath), reason, excerptBytes(pattern, 160)))
						}
					}
					continue
				}
				if key == "patternProperties" {
					if patterns, ok := node[key].(map[string]any); ok {
						for _, pattern := range sortedMapKeys(patterns) {
							if vulnerable, reason := CheckPatternReDoS(pattern); vulnerable {
								findings = append(findings, redoSFinding(surface, jsonPointer(appendPath(childPath, pattern)), reason, excerptBytes(pattern, 160)))
							}
							walk(patterns[pattern], appendPath(childPath, pattern), depth+1)
						}
					}
					continue
				}
				walk(node[key], childPath, depth+1)
			}
		case []any:
			for i, child := range node {
				walk(child, appendPath(path, strconv.Itoa(i)), depth+1)
			}
		}
	}
	walk(root, nil, 0)
	return findings
}

func adjacentTemplateExpressions(template string) [][2]int {
	var pairs [][2]int
	prevStart, prevEnd := -1, -1
	for i := 0; i < len(template); i++ {
		if template[i] != '{' {
			continue
		}
		// RFC 6570 literals may escape braces by doubling them.
		if i+1 < len(template) && template[i+1] == '{' {
			i++
			prevStart, prevEnd = -1, -1
			continue
		}
		end := -1
		for j := i + 1; j < len(template); j++ {
			if template[j] == '}' {
				end = j
				break
			}
			if template[j] == '{' {
				break
			}
		}
		if end < 0 || end == i+1 {
			prevStart, prevEnd = -1, -1
			continue
		}
		if prevEnd == i {
			pairs = append(pairs, [2]int{prevStart, i})
		}
		prevStart, prevEnd = i, end+1
		i = end
	}
	return pairs
}

func sortFindings(findings []linttypes.Finding) []linttypes.Finding {
	if findings == nil {
		return nil
	}
	slices.SortFunc(findings, func(a, b linttypes.Finding) int {
		return cmp.Or(
			cmp.Compare(a.RuleID, b.RuleID),
			cmp.Compare(a.CheckID, b.CheckID),
			cmp.Compare(a.Surface, b.Surface),
			cmp.Compare(a.FieldPath, b.FieldPath),
			cmp.Compare(a.Detail, b.Detail),
			cmp.Compare(a.Excerpt, b.Excerpt),
		)
	})
	out := findings[:0]
	for _, finding := range findings {
		if len(out) > 0 {
			prev := out[len(out)-1]
			if prev.RuleID == finding.RuleID && prev.CheckID == finding.CheckID &&
				prev.Surface == finding.Surface && prev.FieldPath == finding.FieldPath &&
				prev.Detail == finding.Detail && prev.Excerpt == finding.Excerpt {
				continue
			}
		}
		out = append(out, finding)
	}
	return out
}

func excerptBytes(value string, limit int) string {
	if limit <= 0 {
		return ""
	}
	if len(value) <= limit {
		return redactExcerpt(value)
	}
	cut := limit
	for cut > 0 && !utf8.RuneStart(value[cut]) {
		cut--
	}
	return redactExcerpt(value[:cut])
}

func redactExcerpt(value string) string {
	var out strings.Builder
	for _, r := range value {
		switch {
		case r == '\n' || r == '\t':
			out.WriteByte(' ')
		case r < 0x20 || r == 0x7F || isInvisibleFormat(r) || isBidiControl(r) || (r >= 0xE0000 && r <= 0xE007F):
			out.WriteString(codepointLabel(r))
		default:
			out.WriteRune(r)
		}
	}
	return out.String()
}

func codepointLabel(r rune) string {
	return fmt.Sprintf("U+%04X", r)
}

func isBidiControl(r rune) bool {
	return (r >= 0x202A && r <= 0x202E) || (r >= 0x2066 && r <= 0x2069)
}
