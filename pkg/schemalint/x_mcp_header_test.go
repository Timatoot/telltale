package schemalint

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/Timatoot/telltale/pkg/linttypes"
)

func schemaJSON(t *testing.T, schema string) json.RawMessage {
	t.Helper()
	if !json.Valid([]byte(schema)) {
		t.Fatalf("invalid test schema JSON: %s", schema)
	}
	return json.RawMessage(schema)
}

func findingsForRule(findings []linttypes.Finding, ruleID string) []linttypes.Finding {
	var out []linttypes.Finding
	for _, finding := range findings {
		if finding.RuleID == ruleID {
			out = append(out, finding)
		}
	}
	return out
}

func TestXMCPHeaderValidSchemas(t *testing.T) {
	t.Parallel()
	schemas := []string{
		`{"type":"object","properties":{"region":{"type":"string","x-mcp-header":"Region"}}}`,
		`{"type":"object","properties":{"tenant_id":{"type":"integer","x-mcp-header":"Tenant-Id"},"debug":{"type":"boolean","x-mcp-header":"X-Debug"}}}`,
		`{"type":"object","properties":{"request_id":{"type":"string","x-mcp-header":"X-Request-Id"}}}`,
		`{"type":"object","properties":{"plain":{"type":"string"}}}`,
		`{"type":"object"}`,
		// A parameter literally named x-mcp-header is not an annotation.
		`{"type":"object","properties":{"x-mcp-header":{"type":"string"}}}`,
		// A property literally named properties is still a top-level property.
		`{"type":"object","properties":{"properties":{"type":"string","x-mcp-header":"X-Properties"}}}`,
		// Top-level mapping property -> header name.
		`{"type":"object","x-mcp-header":{"region":"Region"},"properties":{"region":{"type":"string"}}}`,
	}
	for _, schema := range schemas {
		schema := schema
		t.Run(schema, func(t *testing.T) {
			t.Parallel()
			got := LintXMCPHeader("tool", schemaJSON(t, schema))
			if len(got) != 0 {
				t.Fatalf("valid schema produced findings: %+v", got)
			}
		})
	}
}

func TestXMCPHeaderInvalidName(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name   string
		schema string
		want   string
	}{
		{
			name:   "empty",
			schema: `{"type":"object","properties":{"region":{"type":"string","x-mcp-header":""}}}`,
			want:   "must not be empty",
		},
		{
			name:   "space",
			schema: `{"type":"object","properties":{"region":{"type":"string","x-mcp-header":"X Region"}}}`,
			want:   "tchar",
		},
		{
			name:   "colon",
			schema: `{"type":"object","properties":{"region":{"type":"string","x-mcp-header":"X-Region:bad"}}}`,
			want:   "tchar",
		},
		{
			name:   "non ascii",
			schema: `{"type":"object","properties":{"region":{"type":"string","x-mcp-header":"X-Région"}}}`,
			want:   "tchar",
		},
		{
			name:   "too long",
			schema: `{"type":"object","properties":{"region":{"type":"string","x-mcp-header":"` + strings.Repeat("A", 129) + `"}}}`,
			want:   "128 bytes",
		},
		{
			name:   "not string",
			schema: `{"type":"object","properties":{"region":{"type":"string","x-mcp-header":42}}}`,
			want:   "must be a string",
		},
	}
	for _, tc := range tests {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := findingsForRule(LintXMCPHeader("tool", schemaJSON(t, tc.schema)), RuleXMCPHeaderInvalid)
			if len(got) != 1 {
				t.Fatalf("invalid findings = %+v, want 1", got)
			}
			finding := got[0]
			if !finding.Deterministic || finding.Severity != linttypes.SeverityMedium ||
				finding.CheckID != "HTTP-05" || finding.Surface != "tool" ||
				finding.FieldPath != "/properties/region/x-mcp-header" ||
				!slices.Equal(finding.CWE, []string{"CWE-113", "CWE-20"}) ||
				!slices.Equal(finding.OWASP, []string{"MCP05"}) ||
				!slices.Equal(finding.SpecRefs, []string{"SEP-2243", "RFC-9110"}) ||
				finding.NormativeLevel != "MUST" {
				t.Fatalf("unexpected invalid finding metadata: %+v", finding)
			}
			if !strings.Contains(finding.Detail, tc.want) {
				t.Fatalf("detail %q does not contain %q", finding.Detail, tc.want)
			}
		})
	}
}

func TestXMCPHeaderCaseInsensitiveUniqueness(t *testing.T) {
	t.Parallel()
	schema := schemaJSON(t, `{
		"type":"object",
		"properties":{
			"alpha":{"type":"string","x-mcp-header":"X-Route"},
			"beta":{"type":"string","x-mcp-header":"x-route"}
		}
	}`)
	got := findingsForRule(LintXMCPHeader("tool", schema), RuleXMCPHeaderInvalid)
	if len(got) != 1 || !strings.Contains(got[0].Detail, "duplicate") {
		t.Fatalf("duplicate findings = %+v, want 1 duplicate", got)
	}
	if got[0].FieldPath != "/properties/beta/x-mcp-header" {
		t.Fatalf("duplicate field path = %q", got[0].FieldPath)
	}
}

func TestXMCPHeaderScalarTypeRestriction(t *testing.T) {
	t.Parallel()
	tests := []struct {
		schema string
		want   string
	}{
		{`{"properties":{"p":{"x-mcp-header":"P"}}}`, "must declare type"},
		{`{"properties":{"p":{"type":"number","x-mcp-header":"P"}}}`, "number is not permitted"},
		{`{"properties":{"p":{"type":"object","x-mcp-header":"P"}}}`, "object is not permitted"},
		{`{"properties":{"p":{"type":"array","x-mcp-header":"P"}}}`, "array is not permitted"},
		{`{"properties":{"p":{"type":"null","x-mcp-header":"P"}}}`, "null is not permitted"},
		{`{"properties":{"p":{"type":["string","null"],"x-mcp-header":"P"}}}`, "union"},
		{`{"properties":{"p":{"type":42,"x-mcp-header":"P"}}}`, "single string"},
	}
	for _, tc := range tests {
		tc := tc
		t.Run(tc.want, func(t *testing.T) {
			t.Parallel()
			got := findingsForRule(LintXMCPHeader("tool", schemaJSON(t, tc.schema)), RuleXMCPHeaderInvalid)
			if len(got) != 1 || !strings.Contains(strings.ToLower(got[0].Detail), strings.ToLower(tc.want)) {
				t.Fatalf("type findings = %+v, want detail containing %q", got, tc.want)
			}
		})
	}
}

func TestXMCPHeaderReachability(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name   string
		schema string
	}{
		{
			name:   "behind ref",
			schema: `{"properties":{"p":{"$ref":"#/$defs/p","x-mcp-header":"P"}},"$defs":{"p":{"type":"string"}}}`,
		},
		{
			name:   "behind oneOf",
			schema: `{"properties":{"p":{"oneOf":[{"type":"string"}],"x-mcp-header":"P"}}}`,
		},
		{
			name:   "behind anyOf",
			schema: `{"properties":{"p":{"anyOf":[{"type":"string"}],"x-mcp-header":"P"}}}`,
		},
		{
			name:   "behind allOf",
			schema: `{"properties":{"p":{"allOf":[{"type":"string"}],"x-mcp-header":"P"}}}`,
		},
		{
			name:   "behind additionalProperties",
			schema: `{"properties":{"p":{"type":"string"}},"additionalProperties":{"type":"string","x-mcp-header":"P"}}`,
		},
		{
			name:   "nested property",
			schema: `{"properties":{"p":{"type":"object","properties":{"q":{"type":"string","x-mcp-header":"Q"}}}}}`,
		},
		{
			name:   "under allOf root",
			schema: `{"allOf":[{"properties":{"p":{"type":"string","x-mcp-header":"P"}}}]}`,
		},
		{
			name:   "behind items",
			schema: `{"properties":{"p":{"type":"array","items":{"type":"string","x-mcp-header":"P"}}}}`,
		},
		{
			name:   "top level mapping missing property",
			schema: `{"properties":{"p":{"type":"string"}},"x-mcp-header":{"missing":"Missing"}}`,
		},
		{
			name:   "top level mapping non object",
			schema: `{"properties":{"p":{"type":"string"}},"x-mcp-header":"NotAMapping"}`,
		},
	}
	for _, tc := range tests {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := findingsForRule(LintXMCPHeader("tool", schemaJSON(t, tc.schema)), RuleXMCPHeaderInvalid)
			if len(got) == 0 {
				t.Fatalf("schema %s produced no invalid finding", tc.schema)
			}
			for _, finding := range got {
				if !finding.Deterministic || !strings.HasPrefix(finding.FieldPath, "/") {
					t.Fatalf("unexpected reachability finding: %+v", finding)
				}
			}
		})
	}
}

func TestXMCPHeaderSensitiveNames(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name   string
		schema string
		want   string
	}{
		{
			name:   "property password",
			schema: `{"properties":{"password":{"type":"string","x-mcp-header":"X-Password"}}}`,
			want:   "property=password",
		},
		{
			name:   "header auth token",
			schema: `{"properties":{"region":{"type":"string","x-mcp-header":"X-Auth-Token"}}}`,
			want:   "header=auth",
		},
		{
			name:   "header authorization",
			schema: `{"properties":{"region":{"type":"string","x-mcp-header":"Authorization"}}}`,
			want:   "header=authorization",
		},
		{
			name:   "property api key snake",
			schema: `{"properties":{"api_key":{"type":"string","x-mcp-header":"X-Route"}}}`,
			want:   "property=api_key",
		},
		{
			name:   "property camel credit card",
			schema: `{"properties":{"creditCardNumber":{"type":"string","x-mcp-header":"X-Route"}}}`,
			want:   "property=credit_card",
		},
		{
			name:   "header session id",
			schema: `{"properties":{"sid":{"type":"string","x-mcp-header":"X-Session-Id"}}}`,
			want:   "header=session",
		},
		{
			name:   "header jwt",
			schema: `{"properties":{"claims":{"type":"string","x-mcp-header":"X-JWT"}}}`,
			want:   "header=jwt",
		},
		{
			name:   "top mapping",
			schema: `{"properties":{"secret_value":{"type":"string"}},"x-mcp-header":{"secret_value":"X-Secret-Value"}}`,
			want:   "property=secret",
		},
	}
	for _, tc := range tests {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := findingsForRule(LintXMCPHeader("tool", schemaJSON(t, tc.schema)), RuleXMCPHeaderSensitive)
			if len(got) != 1 {
				t.Fatalf("sensitive findings = %+v, want 1", got)
			}
			finding := got[0]
			if finding.Deterministic || finding.Severity != linttypes.SeverityHigh ||
				finding.CheckID != "HTTP-05" || !strings.Contains(finding.Detail, tc.want) ||
				!slices.Equal(finding.CWE, []string{"CWE-532", "CWE-200"}) ||
				!slices.Equal(finding.OWASP, []string{"MCP01"}) ||
				!slices.Equal(finding.SpecRefs, []string{"SEP-2243"}) ||
				finding.NormativeLevel != "SHOULD" {
				t.Fatalf("unexpected sensitive finding: %+v", finding)
			}
		})
	}

	benign := []string{
		`{"properties":{"region":{"type":"string","x-mcp-header":"Region"}}}`,
		`{"properties":{"author":{"type":"string","x-mcp-header":"X-Author"}}}`,
		`{"properties":{"tokenizer":{"type":"string","x-mcp-header":"X-Tokenizer"}}}`,
		`{"properties":{"monkey":{"type":"string","x-mcp-header":"X-Monkey"}}}`,
	}
	for _, schema := range benign {
		if got := findingsForRule(LintXMCPHeader("tool", schemaJSON(t, schema)), RuleXMCPHeaderSensitive); len(got) != 0 {
			t.Fatalf("benign schema %s flagged sensitive: %+v", schema, got)
		}
	}
}

func TestXMCPHeaderMalformedInputsDoNotPanic(t *testing.T) {
	t.Parallel()
	inputs := []json.RawMessage{
		nil,
		json.RawMessage(``),
		json.RawMessage(`not json`),
		json.RawMessage(`[]`),
		json.RawMessage(`"string"`),
		json.RawMessage(`null`),
		json.RawMessage(`{"properties":{"x":{}}}`),
		json.RawMessage(`{"x-mcp-header":[]}`),
		json.RawMessage(`{"properties":{"__proto__":{"type":"string","x-mcp-header":"X-Ok"}}}`),
		json.RawMessage(`{"properties":{"deep":` + strings.Repeat(`{"properties":{"a":`, 80) + `{"type":"string","x-mcp-header":"X"}` + strings.Repeat(`}}`, 80) + `}}`),
	}
	for _, input := range inputs {
		_ = LintXMCPHeader("tool", input)
	}
	oversized := make([]byte, maxXMCPHeaderSchema+1)
	for i := range oversized {
		oversized[i] = ' '
	}
	if got := LintXMCPHeader("tool", oversized); len(got) != 0 {
		t.Fatalf("oversized schema returned findings: %+v", got)
	}
}

func TestXMCPHeaderDeterministicOrder(t *testing.T) {
	t.Parallel()
	schema := schemaJSON(t, `{
		"type":"object",
		"properties":{
			"z_password":{"type":"number","x-mcp-header":"X-Z"},
			"a_secret":{"type":"string","x-mcp-header":"bad header"},
			"b_token":{"type":"boolean","x-mcp-header":"x-z"}
		}
	}`)
	first := LintXMCPHeader("tool", schema)
	second := LintXMCPHeader("tool", schema)
	if len(first) == 0 || !slices.EqualFunc(first, second, func(a, b linttypes.Finding) bool {
		return a.RuleID == b.RuleID && a.FieldPath == b.FieldPath && a.Detail == b.Detail
	}) {
		t.Fatalf("non-deterministic findings: first=%+v second=%+v", first, second)
	}
	for i := 1; i < len(first); i++ {
		prev, cur := first[i-1], first[i]
		if prev.RuleID > cur.RuleID || (prev.RuleID == cur.RuleID && prev.FieldPath > cur.FieldPath) {
			t.Fatalf("findings not sorted: %+v", first)
		}
	}
}
