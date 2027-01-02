package facts

import (
	"bytes"
	"strconv"
	"strings"
	"testing"

	"github.com/Timatoot/telltale/internal/model"
)

func TestParseToolManifestJSONBoundaryCapacities(t *testing.T) {
	base := `[{"name":"x","description":"d"}]`
	if len(base) > MaxToolManifestBytes {
		t.Fatal("base manifest unexpectedly large")
	}
	exact := append([]byte(base), bytes.Repeat([]byte(" "), MaxToolManifestBytes-len(base))...)
	if len(exact) != MaxToolManifestBytes {
		t.Fatalf("exact manifest length = %d", len(exact))
	}
	if tools, _, ok := ParseToolManifestJSON(exact, "tools.json"); !ok || len(tools) != 1 {
		t.Fatalf("exactly max-size manifest rejected: ok=%v tools=%+v", ok, tools)
	}

	toolsOnly := `{"tools":[{"name":"only","description":"d"}]}`
	if tools, resources, ok := ParseToolManifestJSON([]byte(toolsOnly), "tools.json"); !ok || len(tools) != 1 || len(resources) != 0 {
		t.Fatalf("tools-only object rejected: tools=%+v resources=%+v ok=%v", tools, resources, ok)
	}
	resourcesOnly := `{"resources":[{"name":"r","uri":"doc://x"}]}`
	if tools, resources, ok := ParseToolManifestJSON([]byte(resourcesOnly), "tools.json"); !ok || len(tools) != 0 || len(resources) != 1 {
		t.Fatalf("resources-only object rejected: tools=%+v resources=%+v ok=%v", tools, resources, ok)
	}

	var manyTools []string
	for range maxManifestTools {
		manyTools = append(manyTools, `{"name":"n","description":"d"}`)
	}
	if tools, _, ok := ParseToolManifestJSON([]byte("["+strings.Join(manyTools, ",")+"]"), "tools.json"); !ok || len(tools) != maxManifestTools {
		t.Fatalf("exact tool cap rejected: ok=%v len=%d", ok, len(tools))
	}
	var manyResources []string
	for range maxManifestResources {
		manyResources = append(manyResources, `{"uri":"doc://x"}`)
	}
	if _, resources, ok := ParseToolManifestJSON([]byte(`{"resources":[`+strings.Join(manyResources, ",")+`]}`), "tools.json"); !ok || len(resources) != maxManifestResources {
		t.Fatalf("exact resource cap rejected: ok=%v len=%d", ok, len(resources))
	}

	// Depth exactly at the cap is accepted; one extra level is rejected.
	atDepth := `[{"name":"x","description":"d","extra":` +
		strings.Repeat("[", maxManifestDepth-2) + strings.Repeat("]", maxManifestDepth-2) + `}]`
	if tools, _, ok := ParseToolManifestJSON([]byte(atDepth), "tools.json"); !ok || len(tools) != 1 {
		t.Fatalf("exact depth cap rejected: ok=%v tools=%+v", ok, tools)
	}
	tooDeep := `[{"name":"x","description":"d","extra":` +
		strings.Repeat("[", maxManifestDepth-1) + strings.Repeat("]", maxManifestDepth-1) + `}]`
	if _, _, ok := ParseToolManifestJSON([]byte(tooDeep), "tools.json"); ok {
		t.Fatal("depth above cap accepted")
	}
}

func TestManifestJSONHelpers(t *testing.T) {
	if validManifestJSONDepth([]byte("[")) || validManifestJSONDepth([]byte(`{"a":"unterminated`)) {
		t.Fatal("unbalanced JSON accepted")
	}
	if !validManifestJSONDepth([]byte(`{"a":"["}`)) || !validManifestJSONDepth([]byte(`{"a":"\\\"["}`)) {
		t.Fatal("brackets inside JSON strings misclassified")
	}

	if isJSONObject(nil) || isJSONObject([]byte("   ")) || isJSONObject([]byte(`[{}]`)) {
		t.Fatal("isJSONObject accepted non-object")
	}
	if !isJSONObject([]byte(` {"a":1}`)) {
		t.Fatal("isJSONObject rejected object")
	}
	if isJSONArray(nil) || isJSONArray([]byte(" ")) || isJSONArray([]byte(`{}`)) {
		t.Fatal("isJSONArray accepted non-array")
	}
	if !isJSONArray([]byte(` [1]`)) {
		t.Fatal("isJSONArray rejected array")
	}

	if v, ok := decodeOptionalBool(nil); v != nil || !ok {
		t.Fatalf("decodeOptionalBool(nil) = %v/%v", v, ok)
	}
	if v, ok := decodeOptionalBool([]byte("null")); v != nil || !ok {
		t.Fatalf("decodeOptionalBool(null) = %v/%v", v, ok)
	}
	if typ, uncertain, ok := decodeSchemaType(nil); typ != "" || uncertain || !ok {
		t.Fatalf("decodeSchemaType(nil) = %q/%v/%v", typ, uncertain, ok)
	}
}

func TestParseManifestToolSchemaEdgeCases(t *testing.T) {
	valid := []struct {
		name  string
		raw   string
		check func(*testing.T, model.ToolFact)
	}{
		{
			name: "null inputSchema ignored",
			raw:  `[{"name":"x","description":"d","inputSchema":null}]`,
			check: func(t *testing.T, tool model.ToolFact) {
				if tool.Parameters != nil || tool.RawInputSchema != nil {
					t.Fatalf("null inputSchema parsed: %+v", tool)
				}
			},
		},
		{
			name: "null annotations ignored",
			raw:  `[{"name":"x","description":"d","annotations":null}]`,
			check: func(t *testing.T, tool model.ToolFact) {
				if tool.Annotations.ReadOnlyHint != nil {
					t.Fatalf("null annotations parsed: %+v", tool.Annotations)
				}
			},
		},
		{
			name: "null properties ignored",
			raw:  `[{"name":"x","description":"d","inputSchema":{"type":"object","properties":null}}]`,
			check: func(t *testing.T, tool model.ToolFact) {
				if tool.Parameters != nil {
					t.Fatalf("null properties parsed: %+v", tool.Parameters)
				}
			},
		},
		{
			name: "null property description stays nil",
			raw:  `[{"name":"x","description":"d","inputSchema":{"type":"object","properties":{"a":{"type":"string","description":null}}}}]`,
			check: func(t *testing.T, tool model.ToolFact) {
				if len(tool.Parameters) != 1 || tool.Parameters[0].Description != nil {
					t.Fatalf("null description parsed: %+v", tool.Parameters)
				}
			},
		},
		{
			name: "literal null type accepted as untyped",
			raw:  `[{"name":"x","description":"d","inputSchema":{"type":"object","properties":{"a":{"type":null}}}}]`,
			check: func(t *testing.T, tool model.ToolFact) {
				if len(tool.Parameters) != 1 || tool.Parameters[0].DeclaredType != "" || tool.Parameters[0].TypeUncertain {
					t.Fatalf("null type parsed: %+v", tool.Parameters)
				}
			},
		},
		{
			name: "null boolean annotation hint stays nil",
			raw:  `[{"name":"x","description":"d","annotations":{"readOnlyHint":null}}]`,
			check: func(t *testing.T, tool model.ToolFact) {
				if tool.Annotations.ReadOnlyHint != nil {
					t.Fatalf("null annotation hint parsed: %+v", tool.Annotations)
				}
			},
		},
		{
			name: "valid output schema accepted",
			raw:  `[{"name":"x","description":"d","outputSchema":{"type":"object","properties":{"a":{"type":"string"}}}}]`,
			check: func(t *testing.T, tool model.ToolFact) {
				if len(tool.RawOutputSchema) == 0 || !strings.Contains(string(tool.RawOutputSchema), `"properties"`) {
					t.Fatalf("output schema lost: %s", tool.RawOutputSchema)
				}
			},
		},
		{
			name: "null output schema ignored",
			raw:  `[{"name":"x","description":"d","outputSchema":null}]`,
			check: func(t *testing.T, tool model.ToolFact) {
				if tool.RawOutputSchema != nil {
					t.Fatalf("null output schema kept: %s", tool.RawOutputSchema)
				}
			},
		},
	}
	for _, tc := range valid {
		t.Run(tc.name, func(t *testing.T) {
			tools, _, ok := ParseToolManifestJSON([]byte(tc.raw), "tools.json")
			if !ok || len(tools) != 1 {
				t.Fatalf("parse failed: ok=%v tools=%+v", ok, tools)
			}
			tc.check(t, tools[0])
		})
	}

	invalid := []struct {
		name string
		raw  string
	}{
		{"non-object output schema", `[{"name":"x","description":"d","outputSchema":[]}]`},
		{"malformed output schema", `[{"name":"x","description":"d","outputSchema":{bad`},
		{"resource empty uri", `{"resources":[{"name":"r","uri":""}]}`},
		{"resource missing uri", `{"resources":[{"name":"r"}]}`},
	}
	for _, tc := range invalid {
		t.Run(tc.name, func(t *testing.T) {
			if _, _, ok := ParseToolManifestJSON([]byte(tc.raw), "tools.json"); ok {
				t.Fatalf("invalid manifest accepted: %s", tc.raw)
			}
		})
	}

	// Build exact 512 and 513 property maps with deterministic compact names.
	propEntries := func(n int) string {
		var b strings.Builder
		for i := 0; i < n; i++ {
			if i > 0 {
				b.WriteByte(',')
			}
			b.WriteString(`"p`)
			b.WriteString(strings.Repeat("x", 6))
			b.WriteString(strconv.Itoa(i))
			b.WriteString(`":{"type":"string"}`)
		}
		return b.String()
	}
	raw512 := `[{"name":"x","description":"d","inputSchema":{"type":"object","properties":{` + propEntries(512) + `}}}]`
	tools, _, ok := ParseToolManifestJSON([]byte(raw512), "tools.json")
	if !ok || len(tools) != 1 || len(tools[0].Parameters) != 512 {
		t.Fatalf("512 properties rejected: ok=%v len=%d", ok, len(tools[0].Parameters))
	}
	raw513 := `[{"name":"x","description":"d","inputSchema":{"type":"object","properties":{` + propEntries(513) + `}}}]`
	if _, _, ok := ParseToolManifestJSON([]byte(raw513), "tools.json"); ok {
		t.Fatal("513 properties accepted")
	}
}

func TestParseManifestResourceValidationEdges(t *testing.T) {
	if _, _, ok := ParseToolManifestJSON([]byte(`{"resources":[{"name":"r","uri":""}]}`), "tools.json"); ok {
		t.Fatal("empty resource uri accepted")
	}
	if _, _, ok := ParseToolManifestJSON([]byte(`{"resources":[{}]}`), "tools.json"); ok {
		t.Fatal("missing resource uri accepted")
	}
}
