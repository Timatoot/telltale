package facts

import (
	"slices"
	"strings"
	"testing"

	"github.com/Timatoot/telltale/internal/model"
)

func TestParseToolManifestJSONArrayAndObject(t *testing.T) {
	raw := []byte(`[
  {"name":"read","title":"Read File","description":"Read a file","inputSchema":{"type":"object","properties":{"path":{"type":"string","description":"Path"}}},"annotations":{"readOnlyHint":true,"destructiveHint":false,"openWorldHint":false,"title":"Read"}},
  {"name":"ping","description":"Ping"}
]`)
	tools, resources, ok := ParseToolManifestJSON(raw, "contract/tools.json")
	if !ok || len(tools) != 2 || resources != nil {
		t.Fatalf("parse array: tools=%+v resources=%+v ok=%v", tools, resources, ok)
	}
	read := tools[0]
	if read.Name != "read" || read.DeclaredDescription == nil || *read.DeclaredDescription != "Read a file" ||
		read.DeclaredTitle == nil || *read.DeclaredTitle != "Read File" ||
		read.DescriptionResolved != true || read.SourceLocation != nil ||
		read.DeclarationLocation == nil || read.DeclarationLocation.Path != "contract/tools.json" || read.DeclarationLocation.StartLine != 1 ||
		!strings.Contains(string(read.RawInputSchema), `"path"`) ||
		read.Annotations.ReadOnlyHint == nil || !*read.Annotations.ReadOnlyHint ||
		read.Annotations.DestructiveHint == nil || *read.Annotations.DestructiveHint ||
		read.Annotations.OpenWorldHint == nil || *read.Annotations.OpenWorldHint ||
		read.Annotations.Title == nil || *read.Annotations.Title != "Read" {
		t.Fatalf("read tool = %+v", read)
	}
	if len(read.Parameters) != 1 || read.Parameters[0].Name != "path" || read.Parameters[0].DeclaredType != "string" ||
		read.Parameters[0].Description == nil || *read.Parameters[0].Description != "Path" || !read.Parameters[0].DescriptionResolved {
		t.Fatalf("read params = %+v", read.Parameters)
	}
	if tools[1].Parameters != nil || tools[1].RawInputSchema != nil {
		t.Fatalf("ping = %+v", tools[1])
	}

	objectRaw := []byte(`{"tools":[{"name":"search","inputSchema":{"type":"object"}}],"resources":[{"name":"docs","uri":"doc://{path}/{id}"},{"name":"notes","uriTemplate":"note://{key}"}]}`)
	tools, resources, ok = ParseToolManifestJSON(objectRaw, "tools.json")
	if !ok || len(tools) != 1 || tools[0].Name != "search" || len(resources) != 2 {
		t.Fatalf("parse object: tools=%+v resources=%+v ok=%v", tools, resources, ok)
	}
	if resources[0].Name != "docs" || resources[0].URITemplate != "doc://{path}/{id}" || !slices.Equal(resources[0].Parameters, []string{"id", "path"}) {
		t.Fatalf("resource[0] = %+v", resources[0])
	}
	if resources[1].Name != "notes" || resources[1].URITemplate != "note://{key}" || !slices.Equal(resources[1].Parameters, []string{"key"}) {
		t.Fatalf("resource[1] = %+v", resources[1])
	}
}

func TestParseToolManifestJSONBoundsAndNegativeControls(t *testing.T) {
	big := `[{"name":"x","description":"` + strings.Repeat("a", MaxToolManifestBytes) + `"}]`
	if _, _, ok := ParseToolManifestJSON([]byte(big), "tools.json"); ok {
		t.Fatal("oversized manifest accepted")
	}
	var many []string
	for i := 0; i < maxManifestTools+1; i++ {
		many = append(many, `{"name":"n","description":"d"}`)
	}
	if _, _, ok := ParseToolManifestJSON([]byte("["+strings.Join(many, ",")+"]"), "tools.json"); ok {
		t.Fatal("over-cap tools accepted")
	}
	var manyResources []string
	for i := 0; i < maxManifestResources+1; i++ {
		manyResources = append(manyResources, `{"uri":"doc://x"}`)
	}
	if _, _, ok := ParseToolManifestJSON([]byte(`{"resources":[`+strings.Join(manyResources, ",")+`]}`), "tools.json"); ok {
		t.Fatal("over-cap resources accepted")
	}
	deep := `[{"name":"x","description":"d","extra":` + strings.Repeat("[", 40) + strings.Repeat("]", 40) + `}]`
	cases := []string{
		"",
		"not json",
		`[{"foo":"bar"}]`,
		`[{"name":"","description":"empty"}]`,
		`[{"name":123,"description":"number"}]`,
		`[{"name":"x"}]`,
		`[{"name":"x","inputSchema":[]}]`,
		`[{"name":"x","description":123}]`,
		`[{"name":"x","annotations":{"readOnlyHint":"yes"}}]`,
		`{"tools":{}}`,
		`{"resources":{}}`,
		`{"unrelated":[]}`,
		`[]`,
		`{"tools":[],"resources":[]}`,
		deep,
		`[{"name":"x","description":"d"}, {"name":"y"}]`,
	}
	for _, raw := range cases {
		tools, resources, ok := ParseToolManifestJSON([]byte(raw), "tools.json")
		if ok || len(tools) != 0 || len(resources) != 0 {
			t.Errorf("ParseToolManifestJSON(%q) accepted: tools=%+v resources=%+v", raw, tools, resources)
		}
	}
}

func TestParseToolManifestJSONRawSchemaPreserved(t *testing.T) {
	raw := []byte(`[{"name":"x","inputSchema":{"type":"object","x-mcp-header":{"a":"b"}}}]`)
	tools, _, ok := ParseToolManifestJSON(raw, "tools.json")
	if !ok || len(tools) != 1 {
		t.Fatalf("parse failed: %v", ok)
	}
	var want model.ToolFact
	_ = want
	if !strings.Contains(string(tools[0].RawInputSchema), `"x-mcp-header"`) {
		t.Fatalf("raw schema lost: %s", tools[0].RawInputSchema)
	}
}

func TestParseToolManifestJSONTitleIsolationAndArrayTypes(t *testing.T) {
	raw := []byte(`[{
		"name": "query",
		"title": "Query Tool",
		"description": "Run a query",
		"inputSchema": {
			"type": "object",
			"properties": {
				"nullable_str": {"type": ["string", "null"], "description": "Optional text"},
				"union_val": {"type": ["string", "integer"]},
				"null_only": {"type": ["null"]}
			}
		}
	}]`)
	tools, _, ok := ParseToolManifestJSON(raw, "tools.json")
	if !ok || len(tools) != 1 {
		t.Fatalf("ParseToolManifestJSON failed: ok=%v tools=%+v", ok, tools)
	}
	tool := tools[0]
	if tool.DeclaredTitle == nil || *tool.DeclaredTitle != "Query Tool" {
		t.Fatalf("DeclaredTitle = %v, want Query Tool", tool.DeclaredTitle)
	}
	if tool.Annotations.Title != nil {
		t.Fatalf("Annotations.Title = %q, want nil when annotations.title is omitted", *tool.Annotations.Title)
	}
	byName := make(map[string]model.Parameter, len(tool.Parameters))
	for _, p := range tool.Parameters {
		byName[p.Name] = p
	}
	if p := byName["nullable_str"]; p.DeclaredType != "string" || p.TypeUncertain {
		t.Fatalf("nullable_str = %+v, want string/certain", p)
	}
	if p := byName["union_val"]; p.DeclaredType != "" || !p.TypeUncertain {
		t.Fatalf("union_val = %+v, want empty/uncertain", p)
	}
	if p := byName["null_only"]; p.DeclaredType != "" || p.TypeUncertain {
		t.Fatalf("null_only = %+v, want empty/certain", p)
	}
	for _, bad := range []string{
		`[{"name":"x","description":"d","inputSchema":{"type":"object","properties":{"a":{"type":[]}}}}]`,
		`[{"name":"x","description":"d","inputSchema":{"type":"object","properties":{"a":{"type":[123]}}}}]`,
		`[{"name":"x","description":"d","inputSchema":{"type":"object","properties":{"a":{"type":123}}}}]`,
	} {
		if _, _, ok := ParseToolManifestJSON([]byte(bad), "tools.json"); ok {
			t.Errorf("invalid schema type %q accepted", bad)
		}
	}
}
