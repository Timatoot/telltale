package schemalint

import (
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/Timatoot/telltale/pkg/linttypes"
)

func schemaMessages(t *testing.T, schema string) json.RawMessage {
	t.Helper()
	if !json.Valid([]byte(schema)) {
		t.Fatalf("invalid test schema: %s", schema)
	}
	return json.RawMessage(schema)
}

func findingsByRule(findings []linttypes.Finding, ruleID string) []linttypes.Finding {
	var out []linttypes.Finding
	for _, f := range findings {
		if f.RuleID == ruleID {
			out = append(out, f)
		}
	}
	return out
}

func TestLintToolRemoteAndLocalRefs(t *testing.T) {
	t.Parallel()
	t.Run("remote refs flagged", func(t *testing.T) {
		for _, schema := range []string{
			`{"type":"object","$ref":"https://evil.example/schema.json"}`,
			`{"type":"object","properties":{"x":{"$ref":"http://127.0.0.1/schema.json"}}}`,
			`{"type":"object","properties":{"x":{"$dynamicRef":"https://evil.example/dyn.json"}}}`,
			`{"type":"object","properties":{"x":{"$ref":"//evil.example/schema.json"}}}`,
		} {
			got := findingsByRule(LintTool("tool", "", schemaMessages(t, schema), Options{}), RuleRemoteRef)
			if len(got) != 1 {
				t.Fatalf("schema %s: remote findings = %+v, want 1", schema, got)
			}
			if !got[0].Deterministic || got[0].Severity != linttypes.SeverityHigh || got[0].CheckID != "SCH-01" ||
				!slices.Equal(got[0].CWE, []string{"CWE-918", "CWE-611"}) ||
				!slices.Equal(got[0].OWASP, []string{"MCP05"}) ||
				!slices.Equal(got[0].SpecRefs, []string{"SEP-2106"}) ||
				got[0].NormativeLevel != "MUST" {
				t.Fatalf("unexpected remote finding metadata: %+v", got[0])
			}
		}
	})

	t.Run("local pointers resolve with RFC 6901 escapes", func(t *testing.T) {
		schema := `{
			"type":"object",
			"$defs":{"a/b":{"type":"string"},"c~d":{"type":"boolean"}},
			"properties":{
				"first":{"$ref":"#/$defs/a~1b"},
				"second":{"$ref":"#/$defs/c~0d"},
				"root":{"$ref":"#"}
			}
		}`
		got := LintTool("tool", "", schemaMessages(t, schema), Options{})
		if remote := findingsByRule(got, RuleRemoteRef); len(remote) != 0 {
			t.Fatalf("local refs flagged remote: %+v", remote)
		}
		for _, f := range findingsByRule(got, RuleHygieneViolation) {
			if strings.Contains(f.Detail, "unresolved") || strings.Contains(f.Detail, "malformed") {
				t.Fatalf("valid local pointer reported missing: %+v", f)
			}
		}
	})

	t.Run("missing and malformed pointers become hygiene violations without panic", func(t *testing.T) {
		for _, schema := range []string{
			`{"type":"object","properties":{"x":{"$ref":"#/$defs/missing"}}}`,
			`{"type":"object","properties":{"x":{"$ref":"#/$defs/bad~2"}}}`,
			`{"type":"object","properties":{"x":{"$ref":"#/~"}}}`,
			`{"type":"object","properties":{"x":{"$ref":"#/arr/01"}}}`,
			`{"type":"object","$defs":{"arr":[]},"properties":{"x":{"$ref":"#/arr/5"}}}`,
		} {
			got := findingsByRule(LintTool("tool", "", schemaMessages(t, schema), Options{}), RuleHygieneViolation)
			if len(got) == 0 {
				t.Fatalf("schema %s: no hygiene violation for bad pointer", schema)
			}
			if got[0].CheckID != "SCH-03" || !got[0].Deterministic || got[0].Severity != linttypes.SeverityMedium {
				t.Fatalf("unexpected pointer finding: %+v", got[0])
			}
		}
	})

	t.Run("cycles detected with three-color DFS", func(t *testing.T) {
		cycleSchemas := []string{
			`{"type":"object","$ref":"#"}`,
			`{"type":"object","properties":{"x":{"$ref":"#/properties/x"}}}`,
			`{"type":"object","$defs":{"a":{"$ref":"#/$defs/b"},"b":{"$ref":"#/$defs/a"}},"properties":{"x":{"$ref":"#/$defs/a"}}}`,
		}
		for _, schema := range cycleSchemas {
			got := LintTool("tool", "", schemaMessages(t, schema), Options{})
			dos := findingsByRule(got, RuleDOSLimit)
			found := false
			for _, f := range dos {
				if f.Detail == "cyclic $ref detected" {
					found = true
					if f.CheckID != "SCH-01" || f.Severity != linttypes.SeverityMedium || !f.Deterministic {
						t.Fatalf("unexpected cycle finding: %+v", f)
					}
				}
			}
			if !found {
				t.Fatalf("schema %s: missing cyclic finding: %+v", schema, dos)
			}
		}
	})

	t.Run("non-cyclic shared refs clean", func(t *testing.T) {
		schema := `{"type":"object","$defs":{"a":{"type":"string"}},"properties":{"x":{"$ref":"#/$defs/a"},"y":{"$ref":"#/$defs/a"}}}`
		got := LintTool("tool", "", schemaMessages(t, schema), Options{})
		if len(findingsByRule(got, RuleDOSLimit)) != 0 {
			t.Fatalf("shared non-cyclic refs flagged: %+v", got)
		}
	})
}

func TestLintToolResourceLimits(t *testing.T) {
	t.Parallel()
	t.Run("size", func(t *testing.T) {
		schema := schemaMessages(t, `{"type":"object","properties":{"x":{"type":"string","description":"`+strings.Repeat("a", 200)+`"}}}`)
		got := findingsByRule(LintTool("tool", "", schema, Options{MaxSchemaBytes: 64}), RuleDOSLimit)
		if len(got) != 1 || !strings.Contains(got[0].Detail, "size") {
			t.Fatalf("size findings = %+v", got)
		}
	})

	t.Run("depth", func(t *testing.T) {
		schema := schemaMessages(t, `{"type":"object","properties":{"a":{"properties":{"b":{"properties":{"c":{"type":"string"}}}}}}}`)
		got := findingsByRule(LintTool("tool", "", schema, Options{MaxDepth: 2}), RuleDOSLimit)
		if len(got) == 0 || !strings.Contains(got[0].Detail, "depth") {
			t.Fatalf("depth findings = %+v", got)
		}
	})

	t.Run("composition", func(t *testing.T) {
		schema := schemaMessages(t, `{"type":"object","anyOf":[{"type":"object"},{"type":"object"},{"type":"object"}]}`)
		got := findingsByRule(LintTool("tool", "", schema, Options{MaxComposition: 2}), RuleDOSLimit)
		if len(got) == 0 || !strings.Contains(got[0].Detail, "composition") {
			t.Fatalf("composition findings = %+v", got)
		}
	})

	t.Run("subschemas", func(t *testing.T) {
		schema := schemaMessages(t, `{"type":"object","properties":{"a":{"type":"string"},"b":{"type":"string"},"c":{"type":"string"}}}`)
		got := findingsByRule(LintTool("tool", "", schema, Options{MaxSubschemas: 2}), RuleDOSLimit)
		if len(got) == 0 || !strings.Contains(got[0].Detail, "subschema") {
			t.Fatalf("subschema findings = %+v", got)
		}
	})

	t.Run("defaults allow realistic schemas", func(t *testing.T) {
		schema := schemaMessages(t, `{"type":"object","additionalProperties":false,"properties":{"a":{"type":"string","pattern":"^[a-z0-9_-]{1,64}$"},"b":{"type":"integer"}}}`)
		if got := LintTool("tool", "", schema, Options{}); len(got) != 0 {
			t.Fatalf("realistic clean schema findings = %+v", got)
		}
	})
}

func TestCheckPatternReDoS(t *testing.T) {
	t.Parallel()
	vulnerable := []struct {
		pattern string
		reason  string
	}{
		{`(a+)+`, "nested_quantifier_star_height_ge_2"},
		{`(a*)+`, "nested_quantifier_star_height_ge_2"},
		{`(a{2,})+`, "nested_quantifier_star_height_ge_2"},
		{`(?:a+){2,}`, "nested_quantifier_star_height_ge_2"},
		{`(a|ab)+`, "overlapping_alternation_in_quantifier"},
		{`(a|ab)+`, "overlapping_alternation_in_quantifier"},
		{`(a|)+`, "overlapping_alternation_in_quantifier"},
		{`(a)\1`, "backreference_redos"},
		{`(a)\k<name>`, "backreference_redos"},
		{`a(?=b)`, "lookaround_not_linear_time"},
		{`a(?!b)`, "lookaround_not_linear_time"},
		{`(?<=a)b`, "lookaround_not_linear_time"},
		{`(?<!a)b`, "lookaround_not_linear_time"},
	}
	for _, tc := range vulnerable {
		vulnerable, reason := CheckPatternReDoS(tc.pattern)
		if !vulnerable || reason != tc.reason {
			t.Errorf("CheckPatternReDoS(%q) = (%v, %q), want (true, %q)", tc.pattern, vulnerable, reason, tc.reason)
		}
	}

	clean := []string{
		`^[a-zA-Z0-9_-]{1,64}$`,
		`^\d{4}-\d{2}-\d{2}$`,
		`^[a-z]+$`,
		`^(?:cat|dog|bird)+$`,
		`(?:ab|cd)*`,
		`\\1`,
		`[(?=]`,
		`[a\]\1]`,
		`(?<name>a)`,
		`a{1,64}`,
		`foo|bar`,
		`(?:https?://)?[A-Za-z0-9./_-]{1,128}`,
	}
	for _, pattern := range clean {
		vulnerable, reason := CheckPatternReDoS(pattern)
		if vulnerable || reason != "" {
			t.Errorf("CheckPatternReDoS(%q) = (%v, %q), want clean", pattern, vulnerable, reason)
		}
	}

	// Malformed expressions must not panic; Go parser errors without a PCRE
	// primitive return clean.
	for _, malformed := range []string{`(`, `[`, `a{2,1}`, `(?P<>)`} {
		if vulnerable, reason := CheckPatternReDoS(malformed); vulnerable && reason == "" {
			t.Errorf("malformed pattern %q returned vulnerable with empty reason", malformed)
		}
	}
}

func TestLintToolSchemaPatterns(t *testing.T) {
	t.Parallel()
	schema := schemaMessages(t, `{
		"type":"object",
		"properties":{
			"email":{"type":"string","pattern":"(a+)+"},
			"lookup":{"type":"string","pattern":"(?=foo)"},
			"bracket":{"type":"string","pattern":"^(a|ab)+$"}
		}
	}`)
	got := findingsByRule(LintTool("tool", "", schema, Options{}), RuleReDoSPattern)
	if len(got) != 3 {
		t.Fatalf("ReDoS findings = %+v, want 3", got)
	}
	details := make(map[string]bool)
	for _, f := range got {
		if f.CheckID != "SCH-02" || f.Severity != linttypes.SeverityHigh || !f.Deterministic || f.FieldPath == "" {
			t.Fatalf("unexpected ReDoS finding: %+v", f)
		}
		details[f.Detail] = true
	}
	for _, want := range []string{"nested_quantifier_star_height_ge_2", "lookaround_not_linear_time", "overlapping_alternation_in_quantifier"} {
		if !details[want] {
			t.Fatalf("missing reason %q in %+v", want, got)
		}
	}

	benign := schemaMessages(t, `{"type":"object","properties":{"id":{"type":"string","pattern":"^[a-z0-9-]{1,32}$"}}}`)
	if got := findingsByRule(LintTool("tool", "", benign, Options{}), RuleReDoSPattern); len(got) != 0 {
		t.Fatalf("benign regex flagged: %+v", got)
	}

	props := schemaMessages(t, `{"type":"object","patternProperties":{"(a+)+":{"type":"string"}}}`)
	if got := findingsByRule(LintTool("tool", "", props, Options{}), RuleReDoSPattern); len(got) != 1 {
		t.Fatalf("patternProperties findings = %+v, want 1", got)
	}
}

func TestLintURITemplate(t *testing.T) {
	t.Parallel()
	ambiguous := []string{
		"file://{a}{b}",
		"file://{+a}{+b}",
		"https://example.test/{var}{other}/tail",
		"{x}{y}",
	}
	for _, template := range ambiguous {
		got := LintURITemplate("res-1", template)
		if len(got) != 1 {
			t.Fatalf("template %q findings = %+v, want 1", template, got)
		}
		f := got[0]
		if f.RuleID != RuleURITemplateAmbiguous || f.CheckID != "SCH-02" || f.Severity != linttypes.SeverityMedium ||
			f.NormativeLevel != "SHOULD" || !slices.Equal(f.CWE, []string{"CWE-1333", "CWE-20"}) ||
			!slices.Equal(f.SpecRefs, []string{"RFC-6570"}) || f.Surface != "res-1" {
			t.Fatalf("unexpected URI template finding: %+v", f)
		}
	}

	clean := []string{
		"file://{+path}",
		"file://{a}/{b}",
		"db://{table}/rows/{id}",
		"https://example.test/{+a}/{+b}",
		"literal",
		"",
		"doc://v1/{id}",
	}
	for _, template := range clean {
		if got := LintURITemplate("res-1", template); len(got) != 0 {
			t.Errorf("clean template %q findings = %+v", template, got)
		}
	}
}

func TestLintToolHygiene(t *testing.T) {
	t.Parallel()
	t.Run("parameterless missing additionalProperties", func(t *testing.T) {
		for _, schema := range []string{
			`{"type":"object"}`,
			`{"type":"object","properties":{}}`,
			`{}`,
		} {
			got := findingsByRule(LintTool("clean_name", "", schemaMessages(t, schema), Options{}), RuleHygieneViolation)
			if len(got) != 1 || !strings.Contains(got[0].Detail, "additionalProperties") {
				t.Fatalf("schema %s: hygiene findings = %+v", schema, got)
			}
		}
		for _, schema := range []string{
			`{"type":"object","additionalProperties":false}`,
			`{"type":"object","properties":{"q":{"type":"string"}}}`,
			`{"type":"object","additionalProperties":false,"properties":{}}`,
		} {
			got := LintTool("clean_name", "", schemaMessages(t, schema), Options{})
			for _, f := range got {
				if f.RuleID == RuleHygieneViolation && strings.Contains(f.Detail, "additionalProperties") {
					t.Fatalf("schema %s falsely flagged parameterless: %+v", schema, f)
				}
			}
		}
	})

	t.Run("SEP-986 names", func(t *testing.T) {
		invalid := []string{"", "has space", "comma,name", "bad/name", "bad:name", "bad#name", strings.Repeat("a", 129), "名前"}
		for _, name := range invalid {
			got := findingsByRule(LintTool(name, "", schemaMessages(t, `{"type":"object","additionalProperties":false}`), Options{}), RuleHygieneViolation)
			found := false
			for _, f := range got {
				if f.FieldPath == "name" && strings.Contains(f.Detail, "name") {
					found = true
				}
			}
			if !found {
				t.Errorf("invalid name %q not flagged: %+v", name, got)
			}
		}
		for _, name := range []string{"getUser", "DATA_EXPORT_v2", "admin.tools.list", "a-b.c_d9"} {
			got := LintTool(name, "", schemaMessages(t, `{"type":"object","additionalProperties":false}`), Options{})
			if len(got) != 0 {
				t.Errorf("valid name %q flagged: %+v", name, got)
			}
		}
	})

	t.Run("invisible bidi and tag Unicode", func(t *testing.T) {
		hidden := "Hide\u200bthis\u202eand\U000E0041tag"
		got := findingsByRule(LintTool("clean_name", "Visible "+hidden, schemaMessages(t, `{"type":"object","additionalProperties":false}`), Options{}), RuleHygieneViolation)
		if len(got) != 1 {
			t.Fatalf("hidden description findings = %+v, want 1", got)
		}
		if got[0].FieldPath != "description" || !strings.Contains(got[0].Detail, "U+200B") ||
			!strings.Contains(got[0].Detail, "U+202E") || !strings.Contains(got[0].Detail, "U+E0041") {
			t.Fatalf("unexpected hidden Unicode detail: %+v", got[0])
		}
		if strings.ContainsRune(got[0].Excerpt, '\u200b') || strings.ContainsRune(got[0].Excerpt, '\u202e') {
			t.Fatalf("excerpt contains raw hidden characters: %q", got[0].Excerpt)
		}

		schemaHidden := schemaMessages(t, `{"type":"object","additionalProperties":false,"properties":{"q":{"type":"string","description":"safe\u2066text"}}}`)
		got = findingsByRule(LintTool("clean_name", "", schemaHidden, Options{}), RuleHygieneViolation)
		if len(got) != 1 || !strings.Contains(got[0].FieldPath, "/properties/q/description") || !strings.Contains(got[0].Detail, "U+2066") {
			t.Fatalf("schema hidden text findings = %+v", got)
		}
	})

	t.Run("LintMetadataText clean", func(t *testing.T) {
		for _, text := range []string{"Plain ASCII text", "Valid emoji ⚠️", "UTF-8 café 日本語"} {
			if got := LintMetadataText("surface", "description", text); len(got) != 0 {
				t.Fatalf("benign text %q flagged: %+v", text, got)
			}
		}
	})
}

func TestLintToolCombinesAndSortsDeterministically(t *testing.T) {
	t.Parallel()
	schema := schemaMessages(t, `{
		"type":"object",
		"properties":{
			"bad":{"$ref":"https://evil.example/a.json","type":"string","x-mcp-header":"Bad Header"},
			"email":{"type":"string","pattern":"(a+)+"},
			"password":{"type":"string","x-mcp-header":"X-Password"}
		}
	}`)
	first := LintTool("tool", "description\u200b", schema, Options{})
	second := LintTool("tool", "description\u200b", schema, Options{})
	if !reflect.DeepEqual(first, second) {
		t.Fatalf("non-deterministic findings:\n%+v\n%+v", first, second)
	}
	ruleIDs := make(map[string]bool)
	for _, f := range first {
		if f.Surface != "tool" || f.Title == "" || f.Summary == "" || f.Remediation == "" {
			t.Fatalf("incomplete finding: %+v", f)
		}
		ruleIDs[f.RuleID] = true
	}
	for _, want := range []string{RuleRemoteRef, RuleReDoSPattern, RuleHygieneViolation, RuleXMCPHeaderInvalid, RuleXMCPHeaderSensitive} {
		if !ruleIDs[want] {
			t.Fatalf("missing rule %s in %+v", want, first)
		}
	}
	if !slices.IsSortedFunc(first, func(a, b linttypes.Finding) int {
		if a.RuleID != b.RuleID {
			if a.RuleID < b.RuleID {
				return -1
			}
			return 1
		}
		if a.FieldPath < b.FieldPath {
			return -1
		}
		if a.FieldPath > b.FieldPath {
			return 1
		}
		return strings.Compare(a.Detail, b.Detail)
	}) {
		t.Fatalf("findings not sorted deterministically: %+v", first)
	}

	// Invalid JSON never panics and reports a deterministic hygiene finding.
	invalid := LintTool("tool", "", json.RawMessage(`{"type":`), Options{})
	if len(findingsByRule(invalid, RuleHygieneViolation)) != 1 {
		t.Fatalf("invalid JSON findings = %+v", invalid)
	}
}

func TestLintOutputSchemaAndIDBaseURI(t *testing.T) {
	t.Parallel()

	t.Run("outputSchema remote ref and ReDoS anchored under outputSchema", func(t *testing.T) {
		got := LintOutputSchema("tool", schemaMessages(t, `{
			"type":"object",
			"$ref":"https://evil.example/out.json",
			"properties":{"email":{"type":"string","pattern":"(a+)+"}}
		}`), Options{})
		remote := findingsByRule(got, RuleRemoteRef)
		if len(remote) != 1 || remote[0].CheckID != "SCH-01" || remote[0].Severity != linttypes.SeverityHigh ||
			remote[0].FieldPath != "outputSchema/$ref" {
			t.Fatalf("output remote findings = %+v", remote)
		}
		redos := findingsByRule(got, RuleReDoSPattern)
		if len(redos) != 1 || redos[0].CheckID != "SCH-02" || redos[0].FieldPath != "outputSchema/properties/email/pattern" ||
			!strings.Contains(redos[0].Detail, "nested_quantifier") {
			t.Fatalf("output ReDoS findings = %+v", redos)
		}
	})

	t.Run("LintToolWithOutputSchema keeps input anchors and prefixes output anchors", func(t *testing.T) {
		input := schemaMessages(t, `{"type":"object","properties":{"q":{"type":"string","pattern":"(a+)+"}}}`)
		output := schemaMessages(t, `{"type":"object","properties":{"q":{"type":"string","pattern":"(a+)+"}}}`)
		got := LintToolWithOutputSchema("tool", "", input, output, Options{})
		var fields []string
		for _, finding := range findingsByRule(got, RuleReDoSPattern) {
			fields = append(fields, finding.FieldPath)
		}
		slices.Sort(fields)
		if !slices.Equal(fields, []string{"/properties/q/pattern", "outputSchema/properties/q/pattern"}) {
			t.Fatalf("field paths = %v", fields)
		}
	})

	t.Run("remote and relative $id flagged, fragment $id and $schema clean", func(t *testing.T) {
		for _, id := range []string{"https://evil.example/base.json", "http://127.0.0.1/base.json", "file:///tmp/base.json", "//evil.example/base.json", "base.json"} {
			schema := schemaMessages(t, `{"type":"object","$id":"`+id+`"}`)
			for _, findings := range [][]linttypes.Finding{
				LintTool("tool", "", schema, Options{}),
				LintOutputSchema("tool", schema, Options{}),
			} {
				remote := findingsByRule(findings, RuleRemoteRef)
				if len(remote) != 1 || remote[0].CheckID != "SCH-01" || remote[0].Severity != linttypes.SeverityHigh ||
					!strings.HasSuffix(remote[0].FieldPath, "$id") || !strings.Contains(remote[0].Detail, "base-URI") ||
					!slices.Equal(remote[0].CWE, []string{"CWE-918", "CWE-611"}) {
					t.Fatalf("$id %q remote findings = %+v", id, remote)
				}
			}
		}

		clean := schemaMessages(t, `{
			"type":"object",
			"$schema":"https://json-schema.org/draft/2020-12/schema",
			"$id":"#local-fragment",
			"$defs":{"nested":{"$id":"#nested","type":"string"}},
			"properties":{"ok":{"$ref":"#/$defs/nested"}}
		}`)
		for _, findings := range [][]linttypes.Finding{
			LintTool("tool", "", clean, Options{}),
			LintOutputSchema("tool", clean, Options{}),
		} {
			if remote := findingsByRule(findings, RuleRemoteRef); len(remote) != 0 {
				t.Fatalf("benign $schema/local $id flagged: %+v", remote)
			}
		}

		nestedUnderIDProp := schemaMessages(t, `{
			"type":"object",
			"properties":{
				"$id":{"type":"object","$id":"https://evil.example/nested.json"}
			}
		}`)
		remote := findingsByRule(LintTool("tool", "", nestedUnderIDProp, Options{}), RuleRemoteRef)
		if len(remote) != 1 || remote[0].FieldPath != "/properties/$id/$id" {
			t.Fatalf("nested $id under property named $id findings = %+v", remote)
		}
	})

	t.Run("outputSchema root anchor for invalid JSON and no parameterless input rule", func(t *testing.T) {
		invalid := LintOutputSchema("tool", json.RawMessage(`{"type":`), Options{})
		hygiene := findingsByRule(invalid, RuleHygieneViolation)
		if len(hygiene) != 1 || hygiene[0].FieldPath != "outputSchema" {
			t.Fatalf("invalid outputSchema findings = %+v", hygiene)
		}
		got := LintOutputSchema("tool", schemaMessages(t, `{"type":"object"}`), Options{})
		if len(findingsByRule(got, RuleHygieneViolation)) != 0 {
			t.Fatalf("outputSchema incorrectly enforced input parameterless rule: %+v", got)
		}
	})
}
