package schemalint

import (
	"reflect"
	"regexp/syntax"
	"slices"
	"strings"
	"testing"

	"github.com/Timatoot/telltale/pkg/linttypes"
)

func TestSchemalintDefaultsAndSurfaceBoundaries(t *testing.T) {
	t.Parallel()

	t.Run("empty surface falls back to tool for all entrypoints", func(t *testing.T) {
		t.Parallel()
		schema := schemaMessages(t, `{"type":"object","additionalProperties":false}`)
		remote := schemaMessages(t, `{"type":"object","$ref":"https://evil.example/base.json"}`)
		cases := []struct {
			name     string
			findings []linttypes.Finding
		}{
			{"LintTool", LintTool("", "", schema, Options{})},
			{"LintToolWithOutputSchema", LintToolWithOutputSchema("", "", schema, nil, Options{})},
			{"LintOutputSchema", LintOutputSchema("", remote, Options{})},
		}
		for _, tc := range cases {
			if len(tc.findings) == 0 {
				t.Fatalf("%s: empty surface produced no findings", tc.name)
			}
			for _, finding := range tc.findings {
				if finding.Surface != "tool" {
					t.Fatalf("%s: surface = %q, want tool: %+v", tc.name, finding.Surface, finding)
				}
			}
		}
	})

	t.Run("metadata name field is scanned only when present", func(t *testing.T) {
		t.Parallel()
		schema := schemaMessages(t, `{"type":"object","additionalProperties":false}`)
		got := LintTool("bad\u200bname", "", schema, Options{})
		found := false
		for _, finding := range got {
			if finding.FieldPath == "name" && strings.Contains(finding.Detail, "U+200B") {
				found = true
			}
		}
		if !found {
			t.Fatalf("hidden name metadata not scanned: %+v", got)
		}
		clean := LintTool("", "", schema, Options{})
		for _, finding := range clean {
			if strings.Contains(finding.Detail, "U+200B") {
				t.Fatalf("empty name scanned as metadata text: %+v", finding)
			}
		}
	})

	t.Run("schema byte limit exact boundary", func(t *testing.T) {
		t.Parallel()
		base := `{"type":"object","additionalProperties":false,"description":""}`
		pad := 37
		schema := schemaMessages(t, strings.Replace(base, `""`, `"`+strings.Repeat("a", pad)+`"`, 1))
		limit := len(schema)
		if got := findingsByRule(LintTool("tool", "", schema, Options{MaxSchemaBytes: limit}), RuleDOSLimit); len(got) != 0 {
			t.Fatalf("exact max schema bytes flagged: %+v", got)
		}
		if got := findingsByRule(LintTool("tool", "", schema, Options{MaxSchemaBytes: limit - 1}), RuleDOSLimit); len(got) != 1 || !strings.Contains(got[0].Detail, "size") {
			t.Fatalf("limit-1 size findings = %+v", got)
		}
	})

	t.Run("zero MaxComposition uses default boundary", func(t *testing.T) {
		t.Parallel()
		mk := func(branches int) string {
			parts := make([]string, branches)
			for i := range parts {
				parts[i] = `{"type":"object"}`
			}
			return `{"type":"object","additionalProperties":false,"anyOf":[` + strings.Join(parts, ",") + `]}`
		}
		if got := findingsByRule(LintTool("tool", "", schemaMessages(t, mk(64)), Options{}), RuleDOSLimit); len(got) != 0 {
			t.Fatalf("default composition limit rejected 64 branches: %+v", got)
		}
		if got := findingsByRule(LintTool("tool", "", schemaMessages(t, mk(65)), Options{}), RuleDOSLimit); len(got) == 0 || !strings.Contains(got[0].Detail, "composition") {
			t.Fatalf("default composition limit missed 65 branches: %+v", got)
		}
	})
}

func TestSchemalintOptionExactBoundaries(t *testing.T) {
	t.Parallel()

	t.Run("depth composition and subschema exact boundaries", func(t *testing.T) {
		t.Parallel()
		nested := schemaMessages(t, `{"type":"object","additionalProperties":false,"properties":{"a":{"type":"string"}}}`)
		if got := findingsByRule(LintTool("tool", "", nested, Options{MaxDepth: 2, MaxSubschemas: 2}), RuleDOSLimit); len(got) != 0 {
			t.Fatalf("exact depth/subschema limits flagged: %+v", got)
		}
		depth := findingsByRule(LintTool("tool", "", nested, Options{MaxDepth: 1}), RuleDOSLimit)
		if len(depth) != 1 || !strings.Contains(depth[0].Detail, "depth") {
			t.Fatalf("depth limit-1 findings = %+v", depth)
		}
		subschema := findingsByRule(LintTool("tool", "", nested, Options{MaxSubschemas: 1}), RuleDOSLimit)
		if len(subschema) != 1 || !strings.Contains(subschema[0].Detail, "subschema") {
			t.Fatalf("subschema limit-1 findings = %+v", subschema)
		}

		composite := schemaMessages(t, `{"type":"object","additionalProperties":false,"anyOf":[{"type":"object"},{"type":"object"}]}`)
		if got := findingsByRule(LintTool("tool", "", composite, Options{MaxComposition: 2}), RuleDOSLimit); len(got) != 0 {
			t.Fatalf("exact composition limit flagged: %+v", got)
		}
		if got := findingsByRule(LintTool("tool", "", composite, Options{MaxComposition: 1}), RuleDOSLimit); len(got) != 1 || !strings.Contains(got[0].Detail, "composition") {
			t.Fatalf("composition limit-1 findings = %+v", got)
		}
	})

	t.Run("isParameterlessSchema keyword and type branches", func(t *testing.T) {
		t.Parallel()
		cases := []struct {
			name string
			root map[string]any
			want bool
		}{
			{"empty", map[string]any{}, true},
			{"object", map[string]any{"type": "object"}, true},
			{"non-object type", map[string]any{"type": "string"}, false},
			{"non-string type", map[string]any{"type": 42}, false},
			{"ref", map[string]any{"$ref": "#/$defs/x"}, false},
			{"empty properties", map[string]any{"properties": map[string]any{}}, true},
			{"nonempty properties", map[string]any{"properties": map[string]any{"p": map[string]any{}}}, false},
			{"bad properties", map[string]any{"properties": "nope"}, false},
			{"nonempty allOf", map[string]any{"allOf": []any{map[string]any{}}}, false},
			{"empty allOf", map[string]any{"allOf": []any{}}, true},
			{"empty anyOf map", map[string]any{"anyOf": map[string]any{}}, true},
			{"nonempty anyOf map", map[string]any{"anyOf": map[string]any{"a": 1}}, false},
			{"empty oneOf", map[string]any{"oneOf": []any{}}, true},
			{"nonempty oneOf", map[string]any{"oneOf": []any{map[string]any{}}}, false},
			{"empty not map", map[string]any{"not": map[string]any{}}, true},
			{"nonempty not", map[string]any{"not": map[string]any{"type": "string"}}, false},
			{"empty if list", map[string]any{"if": []any{}}, true},
			{"nonempty if list", map[string]any{"if": []any{map[string]any{}}}, false},
			{"empty patternProperties", map[string]any{"patternProperties": map[string]any{}}, true},
			{"nonempty patternProperties", map[string]any{"patternProperties": map[string]any{"^a": map[string]any{}}}, false},
		}
		for _, tc := range cases {
			tc := tc
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				if got := isParameterlessSchema(tc.root); got != tc.want {
					t.Fatalf("isParameterlessSchema = %v, want %v", got, tc.want)
				}
			})
		}
	})
}

func TestCountSchemaNodesAllKeywords(t *testing.T) {
	t.Parallel()
	root := map[string]any{
		"allOf":                 []any{map[string]any{"type": "string"}},
		"anyOf":                 []any{map[string]any{"type": "object"}, map[string]any{"type": "object"}},
		"prefixItems":           []any{map[string]any{"type": "string"}},
		"properties":            map[string]any{"a": map[string]any{"type": "string"}},
		"patternProperties":     map[string]any{"^x": map[string]any{"type": "string"}},
		"$defs":                 map[string]any{"d": map[string]any{"type": "string"}},
		"definitions":           map[string]any{"e": map[string]any{"type": "string"}},
		"dependentSchemas":      map[string]any{"f": map[string]any{"type": "string"}},
		"additionalProperties":  map[string]any{"type": "string"},
		"additionalItems":       map[string]any{"type": "string"},
		"unevaluatedProperties": map[string]any{"type": "string"},
		"unevaluatedItems":      map[string]any{"type": "string"},
		"contains":              map[string]any{"type": "string"},
		"propertyNames":         map[string]any{"type": "string"},
		"contentSchema":         map[string]any{"type": "string"},
		"if":                    map[string]any{"type": "string"},
		"then":                  map[string]any{"type": "string"},
		"else":                  map[string]any{"type": "string"},
		"not":                   map[string]any{"type": "string"},
		"items":                 []any{map[string]any{"type": "string"}},
	}
	subschemas, composition, maxDepth := countSchemaNodes(root, Options{}.normalized())
	if subschemas != 22 || composition != 3 || maxDepth != 2 {
		t.Fatalf("countSchemaNodes = (%d,%d,%d), want (22,3,2)", subschemas, composition, maxDepth)
	}

	objectItems := map[string]any{"items": map[string]any{"type": "string"}}
	subschemas, composition, maxDepth = countSchemaNodes(objectItems, Options{}.normalized())
	if subschemas != 2 || composition != 0 || maxDepth != 2 {
		t.Fatalf("object items count = (%d,%d,%d), want (2,0,2)", subschemas, composition, maxDepth)
	}

	deep := map[string]any{"properties": map[string]any{"a": map[string]any{"properties": map[string]any{"b": map[string]any{"properties": map[string]any{"c": map[string]any{"type": "string"}}}}}}}
	subschemas, _, maxDepth = countSchemaNodes(deep, Options{}.normalized())
	if subschemas != 4 || maxDepth != 4 {
		t.Fatalf("deep count = (%d,%d), want (4,4)", subschemas, maxDepth)
	}
	leaf := map[string]any{"properties": map[string]any{"b": map[string]any{"type": "string"}}}
	for _, tc := range []struct {
		name string
		root map[string]any
	}{
		{"composition", map[string]any{"allOf": []any{leaf}}},
		{"prefixItems", map[string]any{"prefixItems": []any{leaf}}},
		{"additionalProperties", map[string]any{"additionalProperties": leaf}},
		{"itemsArray", map[string]any{"items": []any{leaf}}},
	} {
		if _, _, depth := countSchemaNodes(tc.root, Options{}.normalized()); depth != 3 {
			t.Errorf("%s branch max depth = %d, want 3", tc.name, depth)
		}
	}

	accumulated := map[string]any{
		"allOf": []any{map[string]any{}},
		"anyOf": []any{map[string]any{}, map[string]any{}},
		"oneOf": []any{map[string]any{}, map[string]any{}, map[string]any{}},
	}
	_, composition, _ = countSchemaNodes(accumulated, Options{}.normalized())
	if composition != 6 {
		t.Fatalf("accumulated composition = %d, want 6", composition)
	}
}

func TestSchemaTextAndPatternDepthBoundaries(t *testing.T) {
	t.Parallel()
	opts := Options{}.normalized()
	buildMap := func(depth int, leaf map[string]any) map[string]any {
		cur := leaf
		for i := 0; i < depth; i++ {
			cur = map[string]any{"k": cur}
		}
		return cur
	}
	buildSlice := func(depth int, leaf any) []any {
		cur := leaf
		for i := 0; i < depth; i++ {
			cur = []any{cur}
		}
		return cur.([]any)
	}

	t.Run("text scan exact depth and beyond", func(t *testing.T) {
		leaf := map[string]any{"value": "hidden\u200b"}
		if got := lintSchemaText("tool", buildMap(40, leaf), opts); len(got) != 1 {
			t.Fatalf("hidden text at depth 40 findings = %+v, want 1", got)
		}
		if got := lintSchemaText("tool", buildMap(41, leaf), opts); len(got) != 0 {
			t.Fatalf("hidden text beyond depth 40 findings = %+v, want 0", got)
		}
		sliced := buildSlice(39, []any{"hidden\u200b"})
		if got := lintSchemaText("tool", map[string]any{"a": sliced}, opts); len(got) != 1 {
			t.Fatalf("hidden text in slice at limit findings = %+v, want 1", got)
		}
		deepSlice := buildSlice(40, []any{"hidden\u200b"})
		if got := lintSchemaText("tool", map[string]any{"a": deepSlice}, opts); len(got) != 0 {
			t.Fatalf("hidden text beyond slice limit findings = %+v, want 0", got)
		}
	})

	t.Run("pattern scan exact depth and beyond", func(t *testing.T) {
		leaf := map[string]any{"pattern": "(a+)+"}
		if got := lintSchemaPatterns("tool", buildMap(40, leaf), opts); len(got) != 1 {
			t.Fatalf("pattern at depth 40 findings = %+v, want 1", got)
		}
		if got := lintSchemaPatterns("tool", buildMap(41, leaf), opts); len(got) != 0 {
			t.Fatalf("pattern beyond depth 40 findings = %+v, want 0", got)
		}
		deepSlice := map[string]any{"a": buildSlice(41, map[string]any{"pattern": "(a+)+"})}
		if got := lintSchemaPatterns("tool", deepSlice, opts); len(got) != 0 {
			t.Fatalf("pattern beyond slice depth findings = %+v, want 0", got)
		}
		patternProps := leaf
		for i := 0; i < 41; i++ {
			patternProps = map[string]any{"patternProperties": map[string]any{"^x": patternProps}}
		}
		if got := lintSchemaPatterns("tool", patternProps, opts); len(got) != 0 {
			t.Fatalf("pattern beyond patternProperties depth findings = %+v, want 0", got)
		}
	})
}

func TestAdjacentTemplateExpressionsEdges(t *testing.T) {
	t.Parallel()
	cases := []struct {
		template string
		want     [][2]int
	}{
		{"a{x}", nil},
		{"a{x}{y}", [][2]int{{1, 4}}},
		{"{a}{b}", [][2]int{{0, 3}}},
		{"{a}{b}{c}", [][2]int{{0, 3}, {3, 6}}},
		{"{}{a}", nil},
		{"{a}{}", nil},
		{"literal", nil},
		{"{abc}", nil},
	}
	for _, tc := range cases {
		got := adjacentTemplateExpressions(tc.template)
		if !reflect.DeepEqual(got, tc.want) {
			t.Errorf("adjacentTemplateExpressions(%q) = %v, want %v", tc.template, got, tc.want)
		}
	}
}

func TestExcerptAndMetadataTextEdges(t *testing.T) {
	t.Parallel()

	t.Run("excerptBytes boundaries and UTF-8", func(t *testing.T) {
		if got := excerptBytes("abc", 5); got != "abc" {
			t.Fatalf("short excerpt = %q", got)
		}
		if got := excerptBytes("abcde", 5); got != "abcde" {
			t.Fatalf("exact-limit excerpt = %q", got)
		}
		if got := excerptBytes("éé", 3); got != "é" {
			t.Fatalf("UTF-8 excerpt = %q, want é", got)
		}
		if got := excerptBytes("abc", 0); got != "" {
			t.Fatalf("zero-limit excerpt = %q", got)
		}
		if got := excerptBytes("abc", -1); got != "" {
			t.Fatalf("negative-limit excerpt = %q", got)
		}
		if got := excerptBytes(string([]byte{0x80, 0x80}), 1); got != "" {
			t.Fatalf("invalid UTF-8 excerpt = %q, want empty", got)
		}
	})

	t.Run("redactExcerpt characters", func(t *testing.T) {
		cases := []struct {
			input string
			want  string
		}{
			{"a\nb\tc", "a b c"},
			{"\x00\x1f\x7f", "U+0000U+001FU+007F"},
			{"~ space", "~ space"},
			{"\u200b\u202e\U000E0000\U000E007F", "U+200BU+202EU+E0000U+E007F"},
			{"é日", "é日"},
		}
		for _, tc := range cases {
			if got := redactExcerpt(tc.input); got != tc.want {
				t.Errorf("redactExcerpt(%q) = %q, want %q", tc.input, got, tc.want)
			}
		}
	})

	t.Run("isBidiControl endpoints", func(t *testing.T) {
		cases := map[rune]bool{
			0x2029: false, 0x202A: true, 0x202E: true, 0x202F: false,
			0x2065: false, 0x2066: true, 0x2069: true, 0x206A: false,
		}
		for r, want := range cases {
			if got := isBidiControl(r); got != want {
				t.Errorf("isBidiControl(U+%04X) = %v, want %v", r, got, want)
			}
		}
	})

	t.Run("isInvisibleFormat endpoints", func(t *testing.T) {
		cases := map[rune]bool{
			0xE0000: false, 0xE0001: false, 0xE0020: false, 0xE007F: false,
			0x200B: true, 0x202E: false,
		}
		for r, want := range cases {
			if got := isInvisibleFormat(r); got != want {
				t.Errorf("isInvisibleFormat(U+%04X) = %v, want %v", r, got, want)
			}
		}
	})

	t.Run("LintMetadataText category combinations", func(t *testing.T) {
		cases := []struct {
			name      string
			text      string
			wantParts []string
			notParts  []string
		}{
			{"invisible only", "\u200b", []string{"invisible Unicode U+200B"}, []string{"BiDi", "Tag"}},
			{"bidi only", "\u202e", []string{"BiDi override U+202E"}, []string{"invisible", "Tag"}},
			{"tags only", "\U000E0000\U000E007F", []string{"Unicode Tag smuggling", "U+E0000", "U+E007F"}, []string{"invisible", "BiDi"}},
			{"invisible and bidi", "\u200b\u202e", []string{"invisible Unicode U+200B", "BiDi override U+202E"}, nil},
			{"invisible and tag", "\u200b\U000E0041", []string{"invisible Unicode U+200B", "Unicode Tag smuggling U+E0041"}, nil},
			{"bidi and tag", "\u2066\U000E0041", []string{"BiDi override U+2066", "Unicode Tag smuggling U+E0041"}, nil},
		}
		for _, tc := range cases {
			tc := tc
			t.Run(tc.name, func(t *testing.T) {
				got := LintMetadataText("surface", "description", tc.text)
				if len(got) != 1 {
					t.Fatalf("LintMetadataText(%q) = %+v, want 1", tc.text, got)
				}
				for _, part := range tc.wantParts {
					if !strings.Contains(got[0].Detail, part) {
						t.Fatalf("detail %q missing %q", got[0].Detail, part)
					}
				}
				for _, part := range tc.notParts {
					if strings.Contains(got[0].Detail, part) {
						t.Fatalf("detail %q unexpectedly contains %q", got[0].Detail, part)
					}
				}
			})
		}
		if got := LintMetadataText("s", "f", "\u200b\u200b"); len(got) != 1 || strings.Count(got[0].Detail, "U+200B") != 1 {
			t.Fatalf("duplicate invisible rune reporting = %+v", got)
		}
	})
}

func TestToolNameBoundaryCharacters(t *testing.T) {
	t.Parallel()
	schema := schemaMessages(t, `{"type":"object","additionalProperties":false}`)
	valid := []string{"z", "Z", "0", "9", "A", "a", strings.Repeat("a", 128)}
	for _, name := range valid {
		if got := LintTool(name, "", schema, Options{}); len(got) != 0 {
			t.Errorf("valid name %q flagged: %+v", name, got)
		}
	}
	invalid := []string{"`", "@", "[", "{", strings.Repeat("a", 129)}
	for _, name := range invalid {
		got := findingsByRule(LintTool(name, "", schema, Options{}), RuleHygieneViolation)
		if len(got) == 0 {
			t.Errorf("invalid name %q not flagged", name)
		}
	}
}

func TestCheckPatternReDoSAdditionalEdges(t *testing.T) {
	t.Parallel()
	vulnerable := []struct {
		pattern string
		reason  string
	}{
		{`(?:a{2})+`, "nested_quantifier_star_height_ge_2"},
		{`(?:a{2,3})+`, "nested_quantifier_star_height_ge_2"},
		{`\9`, "backreference_redos"},
		{`\k<a\>b>`, "backreference_redos"},
		{`(?i)(a|ab)+`, "overlapping_alternation_in_quantifier"},
	}
	for _, tc := range vulnerable {
		got, reason := CheckPatternReDoS(tc.pattern)
		if !got || reason != tc.reason {
			t.Errorf("CheckPatternReDoS(%q) = (%v,%q), want (true,%q)", tc.pattern, got, reason, tc.reason)
		}
	}
	clean := []string{
		`(?:aa)+`,
		`(?:a??a)+`,
		`(?:a{0,1})+`,
		`\`,
		`\k`,
		`\k<`,
		`\k<abc`,
		`\k<>`,
		`(?`,
		`(?<`,
	}
	for _, pattern := range clean {
		got, reason := CheckPatternReDoS(pattern)
		if got || reason != "" {
			t.Errorf("CheckPatternReDoS(%q) = (%v,%q), want clean", pattern, got, reason)
		}
	}
}

func TestReDoSASTHelpers(t *testing.T) {
	t.Parallel()

	t.Run("leadingRunes branches", func(t *testing.T) {
		lit := func(r rune, fl syntax.Flags) *syntax.Regexp {
			return &syntax.Regexp{Op: syntax.OpLiteral, Rune: []rune{r}, Flags: fl}
		}
		emptyLit := &syntax.Regexp{Op: syntax.OpLiteral}
		star := func(sub *syntax.Regexp, op syntax.Op) *syntax.Regexp {
			return &syntax.Regexp{Op: op, Sub: []*syntax.Regexp{sub}}
		}
		cases := []struct {
			name string
			re   *syntax.Regexp
			want leadingInfo
		}{
			{"nil", nil, leadingInfo{nullable: true}},
			{"no match", &syntax.Regexp{Op: syntax.OpNoMatch}, leadingInfo{}},
			{"empty match", &syntax.Regexp{Op: syntax.OpEmptyMatch}, leadingInfo{nullable: true}},
			{"begin line", &syntax.Regexp{Op: syntax.OpBeginLine}, leadingInfo{nullable: true}},
			{"end line", &syntax.Regexp{Op: syntax.OpEndLine}, leadingInfo{nullable: true}},
			{"begin text", &syntax.Regexp{Op: syntax.OpBeginText}, leadingInfo{nullable: true}},
			{"end text", &syntax.Regexp{Op: syntax.OpEndText}, leadingInfo{nullable: true}},
			{"word boundary", &syntax.Regexp{Op: syntax.OpWordBoundary}, leadingInfo{nullable: true}},
			{"no word boundary", &syntax.Regexp{Op: syntax.OpNoWordBoundary}, leadingInfo{nullable: true}},
			{"empty literal", emptyLit, leadingInfo{nullable: true}},
			{"fold lower", lit('a', syntax.FoldCase), leadingInfo{intervals: []runeInterval{{'a', 'a'}, {'A', 'A'}}}},
			{"fold upper", lit('Z', syntax.FoldCase), leadingInfo{intervals: []runeInterval{{'Z', 'Z'}, {'z', 'z'}}}},
			{"plain literal", lit('m', 0), leadingInfo{intervals: []runeInterval{{'m', 'm'}}}},
			{"char class", &syntax.Regexp{Op: syntax.OpCharClass, Rune: []rune{'a', 'z', 0}}, leadingInfo{intervals: []runeInterval{{'a', 'z'}}}},
			{"any char not nl", &syntax.Regexp{Op: syntax.OpAnyCharNotNL}, leadingInfo{intervals: []runeInterval{{0, 0x10FFFF}}}},
			{"any char", &syntax.Regexp{Op: syntax.OpAnyChar}, leadingInfo{intervals: []runeInterval{{0, 0x10FFFF}}}},
			{"empty capture", &syntax.Regexp{Op: syntax.OpCapture}, leadingInfo{nullable: true}},
			{"capture literal", star(lit('a', 0), syntax.OpCapture), leadingInfo{intervals: []runeInterval{{'a', 'a'}}}},
			{"concat nonnullable return", &syntax.Regexp{Op: syntax.OpConcat, Sub: []*syntax.Regexp{lit('a', 0), lit('b', 0)}}, leadingInfo{intervals: []runeInterval{{'a', 'a'}}}},
			{"concat nullable", &syntax.Regexp{Op: syntax.OpConcat, Sub: []*syntax.Regexp{star(lit('a', 0), syntax.OpQuest), {Op: syntax.OpEmptyMatch}}}, leadingInfo{intervals: []runeInterval{{'a', 'a'}}, nullable: true}},
			{"concat nullable prefix", &syntax.Regexp{Op: syntax.OpConcat, Sub: []*syntax.Regexp{{Op: syntax.OpEmptyMatch}, lit('a', 0)}}, leadingInfo{intervals: []runeInterval{{'a', 'a'}}}},
			{"alternate nullable", &syntax.Regexp{Op: syntax.OpAlternate, Sub: []*syntax.Regexp{lit('a', 0), {Op: syntax.OpEmptyMatch}}}, leadingInfo{intervals: []runeInterval{{'a', 'a'}}, nullable: true}},
			{"alternate nonnullable", &syntax.Regexp{Op: syntax.OpAlternate, Sub: []*syntax.Regexp{lit('a', 0), lit('b', 0)}}, leadingInfo{intervals: []runeInterval{{'a', 'a'}, {'b', 'b'}}}},
			{"alternate no match", &syntax.Regexp{Op: syntax.OpAlternate, Sub: []*syntax.Regexp{lit('a', 0), {Op: syntax.OpNoMatch}}}, leadingInfo{intervals: []runeInterval{{'a', 'a'}}}},
			{"empty quest", &syntax.Regexp{Op: syntax.OpQuest}, leadingInfo{nullable: true}},
			{"quest", star(lit('a', 0), syntax.OpQuest), leadingInfo{intervals: []runeInterval{{'a', 'a'}}, nullable: true}},
			{"empty star", &syntax.Regexp{Op: syntax.OpStar}, leadingInfo{nullable: true}},
			{"star", star(lit('a', 0), syntax.OpStar), leadingInfo{intervals: []runeInterval{{'a', 'a'}}, nullable: true}},
			{"empty plus", &syntax.Regexp{Op: syntax.OpPlus}, leadingInfo{nullable: true}},
			{"plus", star(lit('a', 0), syntax.OpPlus), leadingInfo{intervals: []runeInterval{{'a', 'a'}}}},
			{"empty repeat", &syntax.Regexp{Op: syntax.OpRepeat, Min: 1, Max: 2}, leadingInfo{nullable: true}},
			{"repeat min zero", &syntax.Regexp{Op: syntax.OpRepeat, Min: 0, Max: 2, Sub: []*syntax.Regexp{lit('a', 0)}}, leadingInfo{intervals: []runeInterval{{'a', 'a'}}, nullable: true}},
			{"repeat min one", &syntax.Regexp{Op: syntax.OpRepeat, Min: 1, Max: 2, Sub: []*syntax.Regexp{lit('a', 0)}}, leadingInfo{intervals: []runeInterval{{'a', 'a'}}}},
			{"unknown op", &syntax.Regexp{Op: syntax.Op(255)}, leadingInfo{nullable: true}},
		}
		for _, tc := range cases {
			tc := tc
			t.Run(tc.name, func(t *testing.T) {
				got := leadingRunes(tc.re)
				if got.nullable != tc.want.nullable || !slices.Equal(got.intervals, tc.want.intervals) {
					t.Fatalf("leadingRunes = (%v,%v), want (%v,%v)", got.intervals, got.nullable, tc.want.intervals, tc.want.nullable)
				}
			})
		}
	})

	t.Run("foldCaseIntervals boundaries", func(t *testing.T) {
		cases := []struct {
			r    rune
			want []runeInterval
		}{
			{'a', []runeInterval{{'a', 'a'}, {'A', 'A'}}},
			{'z', []runeInterval{{'z', 'z'}, {'Z', 'Z'}}},
			{'A', []runeInterval{{'A', 'A'}, {'a', 'a'}}},
			{'Z', []runeInterval{{'Z', 'Z'}, {'z', 'z'}}},
			{'0', []runeInterval{{'0', '0'}}},
		}
		for _, tc := range cases {
			if got := foldCaseIntervals(tc.r); !slices.Equal(got, tc.want) {
				t.Errorf("foldCaseIntervals(%q) = %v, want %v", tc.r, got, tc.want)
			}
		}
	})

	t.Run("overlappingAlternation branches", func(t *testing.T) {
		lit := func(r rune) *syntax.Regexp { return &syntax.Regexp{Op: syntax.OpLiteral, Rune: []rune{r}} }
		noMatch := &syntax.Regexp{Op: syntax.OpNoMatch}
		empty := &syntax.Regexp{Op: syntax.OpEmptyMatch}
		cases := []struct {
			name string
			re   *syntax.Regexp
			want bool
		}{
			{"overlap", &syntax.Regexp{Op: syntax.OpAlternate, Sub: []*syntax.Regexp{lit('a'), lit('a')}}, true},
			{"skip no match then overlap", &syntax.Regexp{Op: syntax.OpAlternate, Sub: []*syntax.Regexp{noMatch, lit('a'), lit('a')}}, true},
			{"disjoint", &syntax.Regexp{Op: syntax.OpAlternate, Sub: []*syntax.Regexp{lit('a'), lit('b')}}, false},
			{"nullable branch", &syntax.Regexp{Op: syntax.OpAlternate, Sub: []*syntax.Regexp{empty, lit('a')}}, true},
		}
		for _, tc := range cases {
			if got := overlappingAlternation(tc.re); got != tc.want {
				t.Errorf("overlappingAlternation(%s) = %v, want %v", tc.name, got, tc.want)
			}
		}
	})

	t.Run("intervalsOverlap endpoints", func(t *testing.T) {
		a := []runeInterval{{'a', 'm'}}
		if !intervalsOverlap(a, []runeInterval{{'m', 'z'}}) {
			t.Fatal("touching endpoint intervals did not overlap")
		}
		if intervalsOverlap(a, []runeInterval{{'n', 'z'}}) {
			t.Fatal("disjoint intervals overlapped")
		}
		if !intervalsOverlap([]runeInterval{{'a', 'b'}, {'m', 'n'}}, []runeInterval{{'n', 'o'}}) {
			t.Fatal("second interval endpoint overlap not detected")
		}
	})

	t.Run("findClosingAngle", func(t *testing.T) {
		cases := []struct {
			pattern string
			start   int
			want    int
		}{
			{"abc>def", 0, 3},
			{"a\\>b>", 0, 4},
			{"abc", 0, -1},
			{"\\k<a\\>b>", 3, 7},
		}
		for _, tc := range cases {
			if got := findClosingAngle(tc.pattern, tc.start); got != tc.want {
				t.Errorf("findClosingAngle(%q,%d) = %d, want %d", tc.pattern, tc.start, got, tc.want)
			}
		}
	})

	t.Run("isRepeatingQuantifier", func(t *testing.T) {
		cases := []struct {
			re   *syntax.Regexp
			want bool
		}{
			{nil, false},
			{&syntax.Regexp{Op: syntax.OpLiteral}, false},
			{&syntax.Regexp{Op: syntax.OpStar}, true},
			{&syntax.Regexp{Op: syntax.OpPlus}, true},
			{&syntax.Regexp{Op: syntax.OpRepeat, Min: 0, Max: -1}, true},
			{&syntax.Regexp{Op: syntax.OpRepeat, Min: 2, Max: 2}, true},
			{&syntax.Regexp{Op: syntax.OpRepeat, Min: 0, Max: 1}, false},
		}
		for _, tc := range cases {
			if got := isRepeatingQuantifier(tc.re); got != tc.want {
				t.Errorf("isRepeatingQuantifier(%+v) = %v, want %v", tc.re, got, tc.want)
			}
		}
	})
}

func TestSchemaRefOccurrenceHelpers(t *testing.T) {
	t.Parallel()

	t.Run("parsePointerArrayIndex", func(t *testing.T) {
		cases := []struct {
			segment string
			want    int
			ok      bool
		}{
			{"0", 0, true},
			{"9", 9, true},
			{"10", 10, true},
			{"", 0, false},
			{"01", 0, false},
			{"00", 0, false},
			{"-1", 0, false},
			{"+1", 0, false},
			{"a", 0, false},
			{"1a", 0, false},
			{"999999999999999999999999", 0, false},
		}
		for _, tc := range cases {
			got, ok := parsePointerArrayIndex(tc.segment)
			if got != tc.want || ok != tc.ok {
				t.Errorf("parsePointerArrayIndex(%q) = (%d,%v), want (%d,%v)", tc.segment, got, ok, tc.want, tc.ok)
			}
		}
	})

	t.Run("unescapeJSONPointerSegment", func(t *testing.T) {
		cases := []struct {
			segment string
			want    string
			ok      bool
		}{
			{"plain", "plain", true},
			{"a~0b", "a~b", true},
			{"a~1b", "a/b", true},
			{"~01", "~1", true},
			{"~", "", false},
			{"~2", "", false},
			{"a~", "", false},
		}
		for _, tc := range cases {
			got, ok := unescapeJSONPointerSegment(tc.segment)
			if got != tc.want || ok != tc.ok {
				t.Errorf("unescapeJSONPointerSegment(%q) = (%q,%v), want (%q,%v)", tc.segment, got, ok, tc.want, tc.ok)
			}
		}
	})

	t.Run("resolveLocalReference pointers and anchors", func(t *testing.T) {
		root := map[string]any{
			"arr":     []any{"zero", map[string]any{"x": "one"}},
			"a/b":     "slash",
			"c~d":     "tilde",
			"$anchor": nil,
		}
		anchors := map[string]schemaAnchor{
			"here": {value: root["arr"], path: "/arr"},
		}
		cases := []struct {
			ref           string
			wantOK        bool
			wantMalform   bool
			wantCanonical string
		}{
			{"#", true, false, ""},
			{"#here", true, false, "/arr"},
			{"#missing", false, false, ""},
			{"#/arr/0", true, false, "/arr/0"},
			{"#/arr/1/x", true, false, "/arr/1/x"},
			{"#/arr/2", false, false, ""},
			{"#/arr/01", false, false, ""},
			{"#/arr/x", false, false, ""},
			{"#/arr/-1", false, false, ""},
			{"#/arr/", false, false, ""},
			{"#/a~1b", true, false, "/a~1b"},
			{"#/c~0d", true, false, "/c~0d"},
			{"#/a~2b", false, true, ""},
			{"#/~", false, true, ""},
			{"#/arr/0/child", false, false, ""},
		}
		for _, tc := range cases {
			_, canonical, ok, malformed := resolveLocalReference(root, tc.ref, anchors)
			if ok != tc.wantOK || malformed != tc.wantMalform || (ok && canonical != tc.wantCanonical) {
				t.Errorf("resolveLocalReference(%q) = (canonical=%q, ok=%v, malformed=%v), want (%q,%v,%v)", tc.ref, canonical, ok, malformed, tc.wantCanonical, tc.wantOK, tc.wantMalform)
			}
		}
	})

	t.Run("refs through array pointer resolve cleanly", func(t *testing.T) {
		t.Parallel()
		schema := schemaMessages(t, `{"type":"object","$defs":{"arr":[{"type":"string"}]},"properties":{"ok":{"$ref":"#/$defs/arr/0"},"bad":{"$ref":"#/$defs/arr/1"}}}`)
		got := LintTool("tool", "", schema, Options{})
		if remote := findingsByRule(got, RuleRemoteRef); len(remote) != 0 {
			t.Fatalf("local array ref flagged remote: %+v", remote)
		}
		unresolved := 0
		for _, finding := range findingsByRule(got, RuleHygieneViolation) {
			if strings.Contains(finding.Detail, "unresolved") {
				unresolved++
			}
		}
		if unresolved != 1 {
			t.Fatalf("unresolved local array refs = %d, want 1: %+v", unresolved, got)
		}
	})

	t.Run("collectSchemaAnchors anchors dynamic arrays duplicates and depth", func(t *testing.T) {
		root := map[string]any{
			"$anchor": "a",
			"$defs": map[string]any{
				"dyn": map[string]any{"$dynamicAnchor": "b"},
				"dup": map[string]any{"$anchor": "a"},
				"bad": map[string]any{"$anchor": 7, "$dynamicAnchor": ""},
			},
			"list": []any{map[string]any{"$anchor": "c"}},
		}
		anchors := collectSchemaAnchors(root, nil, 0, 10)
		if len(anchors) != 3 {
			t.Fatalf("anchors = %+v, want 3", anchors)
		}
		if anchors["a"].path != "" || anchors["b"].path != "/$defs/dyn" || anchors["c"].path != "/list/0" {
			t.Fatalf("anchor paths = %+v", anchors)
		}

		deep := map[string]any{"$anchor": "root"}
		cur := deep
		for i := 0; i < 2; i++ {
			child := map[string]any{}
			cur["child"] = child
			cur = child
		}
		cur["$anchor"] = "deep"
		if got := collectSchemaAnchors(deep, nil, 0, 1); func() bool {
			if _, ok := got["root"]; !ok {
				return false
			}
			_, exists := got["deep"]
			return !exists
		}() == false {
			t.Fatalf("depth-limited anchors = %+v, want root only", got)
		}
		if got := collectSchemaAnchors(deep, nil, 0, 2); got["deep"].path != "/child/child" {
			t.Fatalf("exact-depth anchor missing: %+v", got)
		}
		if got := collectSchemaAnchors(deep, nil, 1, 0); len(got) != 0 {
			t.Fatalf("caller depth boundary anchors = %+v, want none", got)
		}
		if got := collectSchemaAnchors(map[string]any{"$anchor": "root"}, nil, 0, 0); len(got) != 1 {
			t.Fatalf("outer exact-depth anchor = %+v, want 1", got)
		}
		var nested any = map[string]any{"$anchor": "deep"}
		for i := 0; i < 3; i++ {
			nested = []any{nested}
		}
		if got := collectSchemaAnchors(map[string]any{"list": nested}, nil, 0, 2); len(got) != 0 {
			t.Fatalf("deep array anchors bypassed maxDepth: %+v", got)
		}
	})

	t.Run("collectSchemaRefOccurrences keys arrays and depth", func(t *testing.T) {
		root := map[string]any{
			"$ref":        "https://evil.example/a",
			"$dynamicRef": "#/$defs/x",
			"list":        []any{map[string]any{"$ref": "#other"}},
			"nested":      map[string]any{"$ref": map[string]any{"$ref": "https://ignored.example"}},
		}
		got := collectSchemaRefOccurrences(root, nil, 0, 10)
		if len(got) != 3 {
			t.Fatalf("occurrences = %+v, want 3", got)
		}
		if got := collectSchemaRefOccurrences(root, nil, 0, 1); len(got) != 2 {
			t.Fatalf("depth-1 occurrences = %+v, want root keys only", got)
		}
		deep := map[string]any{}
		cur := deep
		for i := 0; i < 2; i++ {
			child := map[string]any{}
			cur["child"] = child
			cur = child
		}
		cur["$ref"] = "#"
		if got := collectSchemaRefOccurrences(deep, nil, 0, 1); len(got) != 0 {
			t.Fatalf("depth-limited refs = %+v", got)
		}
		if got := collectSchemaRefOccurrences(deep, nil, 0, 2); len(got) != 1 {
			t.Fatalf("exact-depth ref missing: %+v", got)
		}
		arrayDeep := []any{[]any{map[string]any{"$ref": "#"}}}
		if got := collectSchemaRefOccurrences(arrayDeep, nil, 0, 2); len(got) != 1 {
			t.Fatalf("array ref depth occurrence = %+v", got)
		}
		if got := collectSchemaRefOccurrences(arrayDeep, nil, 0, 1); len(got) != 0 {
			t.Fatalf("array ref over depth = %+v", got)
		}
	})

	t.Run("collectContainmentEdges limits", func(t *testing.T) {
		root := map[string]any{
			"child": map[string]any{
				"grand": map[string]any{"leaf": "x"},
			},
		}
		adj := map[string][]schemaRefEdge{}
		nodes := map[string]bool{}
		collectContainmentEdges(root, nil, adj, nodes, 0, 0)
		if len(adj[""]) != 1 || adj[""][0].target != "/child" {
			t.Fatalf("maxDepth0 root edges = %+v", adj[""])
		}
		if len(adj["/child"]) != 0 {
			t.Fatalf("maxDepth0 recursed into child: %+v", adj["/child"])
		}
		adj = map[string][]schemaRefEdge{}
		nodes = map[string]bool{}
		collectContainmentEdges(root, nil, adj, nodes, 0, 1)
		if len(adj[""]) != 1 || len(adj["/child"]) != 1 || adj["/child"][0].target != "/child/grand" {
			t.Fatalf("maxDepth1 edges = %+v", adj)
		}
		if len(adj["/child/grand"]) != 0 {
			t.Fatalf("scalar leaf produced containment edges: %+v", adj["/child/grand"])
		}
	})
}

func TestSchemaRefsDepthAndContainmentCycle(t *testing.T) {
	t.Parallel()

	t.Run("small MaxDepth still scans local refs anchors cycles", func(t *testing.T) {
		t.Parallel()
		remote := schemaMessages(t, `{"type":"object","properties":{"x":{"$ref":"https://evil.example/x"}}}`)
		if got := findingsByRule(LintTool("tool", "", remote, Options{MaxDepth: 2}), RuleRemoteRef); len(got) != 1 {
			t.Fatalf("small MaxDepth remote refs = %+v, want 1", got)
		}
		anchor := schemaMessages(t, `{"type":"object","$defs":{"x":{"$anchor":"a","type":"string"}},"properties":{"p":{"$ref":"#a"}}}`)
		got := LintTool("tool", "", anchor, Options{MaxDepth: 1})
		for _, finding := range got {
			if finding.RuleID == RuleHygieneViolation && strings.Contains(finding.Detail, "unresolved") {
				t.Fatalf("small MaxDepth broke anchor resolution: %+v", finding)
			}
		}
	})

	t.Run("containment edge cycle detected", func(t *testing.T) {
		t.Parallel()
		schema := schemaMessages(t, `{"type":"object","properties":{"x":{"$ref":"#"}}}`)
		got := findingsByRule(LintTool("tool", "", schema, Options{MaxDepth: 1}), RuleDOSLimit)
		found := false
		for _, finding := range got {
			if finding.Detail == "cyclic $ref detected" && strings.Contains(finding.FieldPath, "/properties/x") {
				found = true
			}
		}
		if !found {
			t.Fatalf("containment cycle not detected: %+v", got)
		}
	})

	t.Run("lintSchemaIDs depth exact and beyond", func(t *testing.T) {
		t.Parallel()
		deepID := func(depth int) map[string]any {
			leaf := map[string]any{"$id": "https://evil.example/base.json"}
			cur := leaf
			for i := 0; i < depth; i++ {
				cur = map[string]any{"child": cur}
			}
			return cur
		}
		opts := Options{MaxDepth: 2}
		if got := lintSchemaIDs("tool", deepID(10), opts); len(got) != 1 {
			t.Fatalf("$id at exact depth 10 findings = %+v, want 1", got)
		}
		if got := lintSchemaIDs("tool", deepID(11), opts); len(got) != 0 {
			t.Fatalf("$id beyond depth 10 findings = %+v, want 0", got)
		}
		if got := lintSchemaIDs("tool", map[string]any{"child": map[string]any{"$id": "https://evil.example/base.json"}}, Options{MaxDepth: 1}); len(got) != 1 {
			t.Fatalf("shallow $id with MaxDepth=1 findings = %+v, want 1", got)
		}
		var nested any = map[string]any{"$id": "https://evil.example/base.json"}
		for i := 0; i < 10; i++ {
			nested = []any{nested}
		}
		if got := lintSchemaIDs("tool", map[string]any{"list": nested}, opts); len(got) != 0 {
			t.Fatalf("deep slice $id findings = %+v, want 0", got)
		}
	})
}

func TestXMCPHeaderBoundariesAndTypeIssues(t *testing.T) {
	t.Parallel()

	t.Run("exact and oversized schema limits", func(t *testing.T) {
		t.Parallel()
		prefix := `{"type":"object","description":"`
		suffix := `","properties":{"p":{"type":"string","x-mcp-header":"bad header"}}}`
		padLen := maxXMCPHeaderSchema - len(prefix) - len(suffix)
		exact := []byte(prefix + strings.Repeat("a", padLen) + suffix)
		if len(exact) != maxXMCPHeaderSchema {
			t.Fatalf("exact schema length = %d, want %d", len(exact), maxXMCPHeaderSchema)
		}
		if got := findingsForRule(LintXMCPHeader("tool", exact), RuleXMCPHeaderInvalid); len(got) != 1 {
			t.Fatalf("exact max schema findings = %+v, want 1", got)
		}
		over := append([]byte(nil), exact...)
		over = append(over, ' ')
		if got := LintXMCPHeader("tool", over); len(got) != 0 {
			t.Fatalf("oversized schema produced findings: %+v", got)
		}
	})

	t.Run("unreachable property skips type restriction", func(t *testing.T) {
		t.Parallel()
		schema := schemaJSON(t, `{"properties":{"p":{"$ref":"#/$defs/p","type":"number","x-mcp-header":"P"}},"$defs":{"p":{"type":"string"}}}`)
		got := findingsForRule(LintXMCPHeader("tool", schema), RuleXMCPHeaderInvalid)
		if len(got) != 1 {
			t.Fatalf("unreachable findings = %+v, want 1", got)
		}
		if strings.Contains(got[0].Detail, "number is not permitted") {
			t.Fatalf("unreachable property type issue leaked: %+v", got[0])
		}
	})

	t.Run("top-level mapping property not object", func(t *testing.T) {
		t.Parallel()
		schema := schemaJSON(t, `{"properties":{"p":"not-a-schema"},"x-mcp-header":{"p":"P"}}`)
		got := findingsForRule(LintXMCPHeader("tool", schema), RuleXMCPHeaderInvalid)
		if len(got) != 1 || !strings.Contains(got[0].Detail, "not declared") {
			t.Fatalf("non-object property findings = %+v", got)
		}
	})

	t.Run("name and excerpt exact limits", func(t *testing.T) {
		t.Parallel()
		name128 := strings.Repeat("A", 128)
		schema := schemaJSON(t, `{"properties":{"p":{"type":"string","x-mcp-header":"`+name128+`"}}}`)
		if got := LintXMCPHeader("tool", schema); len(got) != 0 {
			t.Fatalf("128-byte header flagged: %+v", got)
		}
		sensitive := schemaJSON(t, `{"properties":{"password":{"type":"string","x-mcp-header":"`+name128+`"}}}`)
		got := findingsForRule(LintXMCPHeader("tool", sensitive), RuleXMCPHeaderSensitive)
		if len(got) != 1 || got[0].Excerpt != name128 {
			t.Fatalf("exact-limit sensitive excerpt = %+v", got)
		}
	})

	t.Run("sanitizeTypeName boundaries and allowed punctuation", func(t *testing.T) {
		t.Parallel()
		if got := sanitizeTypeName("a_b-c"); got != "a_b-c" {
			t.Fatalf("sanitizeTypeName punctuation = %q", got)
		}
		if got := sanitizeTypeName("a b"); got != "a<U+0020>b" {
			t.Fatalf("sanitizeTypeName escape = %q", got)
		}
		long := strings.Repeat("a", 32) + "Z"
		if got := sanitizeTypeName(long); got != strings.Repeat("a", 32) {
			t.Fatalf("sanitizeTypeName cap = %q", got)
		}
		if got := sanitizeTypeName(""); got != "<empty>" {
			t.Fatalf("sanitizeTypeName empty = %q", got)
		}
	})

	t.Run("normalizeHeaderSegments acronym split", func(t *testing.T) {
		t.Parallel()
		if got := normalizeHeaderSegments("APIKey"); !slices.Equal(got, []string{"api", "key"}) {
			t.Fatalf("segments APIKey = %v", got)
		}
		schema := schemaJSON(t, `{"properties":{"APIKey":{"type":"string","x-mcp-header":"X-Route"}}}`)
		got := findingsForRule(LintXMCPHeader("tool", schema), RuleXMCPHeaderSensitive)
		if len(got) != 1 || !strings.Contains(got[0].Detail, "property=api_key") {
			t.Fatalf("APIKey sensitive finding = %+v", got)
		}
	})

	t.Run("compactStrings drops empties and duplicates", func(t *testing.T) {
		t.Parallel()
		if got := compactStrings(nil); got != nil {
			t.Fatalf("compactStrings(nil) = %v", got)
		}
		if got := compactStrings([]string{"", "a", "a", "b", ""}); !slices.Equal(got, []string{"a", "b"}) {
			t.Fatalf("compactStrings = %v", got)
		}
	})

	t.Run("containsSegmentSequence empty needle", func(t *testing.T) {
		t.Parallel()
		if containsSegmentSequence([]string{"a"}, nil) {
			t.Fatal("empty needle matched non-empty haystack")
		}
		if containsSegmentSequence([]string{"a", "b"}, []string{"b"}) != true {
			t.Fatal("existing segment sequence not found")
		}
	})

	t.Run("nearestPropertyName", func(t *testing.T) {
		t.Parallel()
		cases := []struct {
			path []string
			want string
		}{
			{[]string{"properties", "p"}, "p"},
			{[]string{"properties", "p", "custom"}, "p"},
			{[]string{"a", "properties", "q"}, "q"},
			{[]string{"properties"}, ""},
			{[]string{"x"}, ""},
		}
		for _, tc := range cases {
			if got := nearestPropertyName(tc.path); got != tc.want {
				t.Errorf("nearestPropertyName(%v) = %q, want %q", tc.path, got, tc.want)
			}
		}
	})

	t.Run("nested annotation attributes nearest property for sensitivity", func(t *testing.T) {
		t.Parallel()
		schema := schemaJSON(t, `{"properties":{"password":{"type":"object","custom":{"x-mcp-header":"X-Route"}}}}`)
		got := findingsForRule(LintXMCPHeader("tool", schema), RuleXMCPHeaderSensitive)
		if len(got) != 1 || !strings.Contains(got[0].Detail, "property=password") {
			t.Fatalf("nested sensitive finding = %+v", got)
		}
	})
}

func TestXMCPHeaderCollectorDepthAndShapes(t *testing.T) {
	t.Parallel()

	nestedUnknown := func(depth int, bottom map[string]any) map[string]any {
		cur := bottom
		for i := 0; i < depth; i++ {
			cur = map[string]any{"x": cur}
		}
		return cur
	}
	annotation := map[string]any{"x-mcp-header": "bad header"}

	if got := collectXMCPHeaderAnnotations(nestedUnknown(64, annotation)); len(got) != 1 {
		t.Fatalf("annotation at walkValue depth 64 = %d, want 1", len(got))
	}
	propertyAt64 := func(bottom map[string]any) map[string]any {
		cur := bottom
		for i := 0; i < 64; i++ {
			cur = map[string]any{"properties": map[string]any{"a": cur}}
		}
		return cur
	}
	if got := collectXMCPHeaderAnnotations(propertyAt64(annotation)); len(got) != 1 {
		t.Fatalf("annotation at walkSchema depth 64 = %d, want 1", len(got))
	}
	if got := collectXMCPHeaderAnnotations(map[string]any{"properties": map[string]any{"p": map[string]any{"type": "object", "x-mcp-header": map[string]any{"nested": map[string]any{"x-mcp-header": "bad header"}}}}}); len(got) != 2 {
		t.Fatalf("nested x-mcp-header child traversal = %d annotations, want 2: %+v", len(got), got)
	}
	if got := collectXMCPHeaderAnnotations(nestedUnknown(65, annotation)); len(got) != 0 {
		t.Fatalf("annotation beyond walkValue depth 64 = %+v, want none", got)
	}
	if got := collectXMCPHeaderAnnotations(nestedUnknown(66, annotation)); len(got) != 0 {
		t.Fatalf("deep unknown chain annotations = %+v, want none", got)
	}

	arrayNested := func(wraps int, bottom map[string]any) []any {
		var cur any = bottom
		for i := 0; i < wraps; i++ {
			cur = []any{cur}
		}
		return cur.([]any)
	}
	if got := collectXMCPHeaderAnnotations(map[string]any{"custom": arrayNested(66, annotation)}); len(got) != 0 {
		t.Fatalf("deep array item annotations = %+v, want none", got)
	}
	if got := collectXMCPHeaderAnnotations(map[string]any{"properties": arrayNested(64, annotation)}); len(got) != 0 {
		t.Fatalf("invalid properties array annotations = %+v, want none", got)
	}
	if got := collectXMCPHeaderAnnotations(map[string]any{"allOf": map[string]any{"x": arrayNested(64, annotation)}}); len(got) != 0 {
		t.Fatalf("invalid allOf object annotations = %+v, want none", got)
	}

	propertyChain := func(levels int, bottom map[string]any) map[string]any {
		cur := bottom
		for i := 0; i < levels; i++ {
			cur = map[string]any{"properties": map[string]any{"a": cur}}
		}
		return cur
	}
	if got := collectXMCPHeaderAnnotations(propertyChain(66, annotation)); len(got) != 0 {
		t.Fatalf("deep properties chain annotations = %+v, want none", got)
	}

	arrayKeyword := func(key string, levels int, bottom map[string]any) map[string]any {
		cur := bottom
		for i := 0; i < levels; i++ {
			cur = map[string]any{key: []any{cur}}
		}
		return cur
	}
	if got := collectXMCPHeaderAnnotations(arrayKeyword("allOf", 66, annotation)); len(got) != 0 {
		t.Fatalf("deep allOf chain annotations = %+v, want none", got)
	}
	if got := collectXMCPHeaderAnnotations(arrayKeyword("items", 66, annotation)); len(got) != 0 {
		t.Fatalf("deep items array chain annotations = %+v, want none", got)
	}

	scalarKeyword := func(key string, levels int, bottom map[string]any) map[string]any {
		cur := bottom
		for i := 0; i < levels; i++ {
			cur = map[string]any{key: cur}
		}
		return cur
	}
	for _, key := range []string{"items", "additionalProperties", "additionalItems", "unevaluatedProperties", "unevaluatedItems", "contains", "propertyNames", "contentSchema", "if", "then", "else", "not"} {
		key := key
		t.Run("scalar-keyword/"+key, func(t *testing.T) {
			t.Parallel()
			if got := collectXMCPHeaderAnnotations(scalarKeyword(key, 66, annotation)); len(got) != 0 {
				t.Fatalf("deep %s chain annotations = %+v, want none", key, got)
			}
		})
	}

	shallow := map[string]any{
		"properties": map[string]any{
			"p": map[string]any{"type": "string", "x-mcp-header": "X-P"},
		},
		"patternProperties": map[string]any{
			"^x": map[string]any{"type": "string", "x-mcp-header": "X-Pattern"},
		},
		"$defs": map[string]any{
			"d": map[string]any{"type": "string", "x-mcp-header": "X-Def"},
		},
		"allOf": []any{map[string]any{"type": "string", "x-mcp-header": "X-All"}},
		"items": []any{map[string]any{"type": "string", "x-mcp-header": "X-Item"}},
		"itemsObj": map[string]any{
			"type": "string", "x-mcp-header": "X-ItemsObj",
		},
	}
	if got := collectXMCPHeaderAnnotations(shallow); len(got) != 6 {
		t.Fatalf("shallow collector annotations = %d, want 6: %+v", len(got), got)
	}

	topLevel := map[string]any{
		"x-mcp-header": map[string]any{"p": "X-P"},
		"properties":   map[string]any{"p": map[string]any{"type": "string"}},
	}
	if got := collectXMCPHeaderAnnotations(topLevel); len(got) != 1 {
		t.Fatalf("top-level mapping annotations = %d, want 1", len(got))
	}

	walkValueArray := map[string]any{"custom": []any{map[string]any{"x-mcp-header": "bad header"}}}
	if got := collectXMCPHeaderAnnotations(walkValueArray); len(got) != 1 || got[0].annotation != "/custom/0/x-mcp-header" {
		t.Fatalf("walkValue array annotation = %+v", got)
	}
	walkValueMap := map[string]any{"custom": map[string]any{"x-mcp-header": "bad header"}}
	if got := collectXMCPHeaderAnnotations(walkValueMap); len(got) != 1 || got[0].annotation != "/custom/x-mcp-header" {
		t.Fatalf("walkValue map annotation = %+v", got)
	}
}

func TestSchemaFindingsSortAndDedupeBoundaries(t *testing.T) {
	t.Parallel()
	base := linttypes.Finding{
		RuleID:        RuleHygieneViolation,
		CheckID:       checkSchemaHygiene,
		Severity:      linttypes.SeverityMedium,
		Deterministic: true,
		Title:         "t",
		Summary:       "s",
		Remediation:   "r",
		Surface:       "surface",
		FieldPath:     "/a",
		Detail:        "d",
		Excerpt:       "e",
	}
	if got := sortFindings([]linttypes.Finding{base, base}); len(got) != 1 {
		t.Fatalf("exact duplicates = %d, want 1", len(got))
	}
	mutations := []struct {
		name   string
		mutate func(*linttypes.Finding)
	}{
		{"rule", func(f *linttypes.Finding) { f.RuleID = RuleRemoteRef }},
		{"check", func(f *linttypes.Finding) { f.CheckID = checkSchemaRefs }},
		{"surface", func(f *linttypes.Finding) { f.Surface = "other" }},
		{"field", func(f *linttypes.Finding) { f.FieldPath = "/b" }},
		{"detail", func(f *linttypes.Finding) { f.Detail = "other" }},
		{"excerpt", func(f *linttypes.Finding) { f.Excerpt = "other" }},
	}
	for _, tc := range mutations {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			other := base
			tc.mutate(&other)
			got := sortFindings([]linttypes.Finding{other, base})
			if len(got) != 2 {
				t.Fatalf("findings differing in %s collapsed to %d: %+v", tc.name, len(got), got)
			}
		})
	}
	if got := sortFindings(nil); got != nil {
		t.Fatalf("nil findings = %#v, want nil", got)
	}
}
