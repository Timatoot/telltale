package python

import (
	"slices"
	"strings"
	"testing"

	"github.com/Timatoot/telltale/internal/model"
)

func TestResources(t *testing.T) {
	r := extract(t, map[string]string{"app.py": server + `from .helpers import read as imported
from fastmcp.resources import FunctionResource
@app.resource("file://{+path}")
def read(path): return path
app.add_resource(FunctionResource.from_function(imported, uri="db://{table}/{id}", name="rows"))
app.add_resource(fn=imported, uri="file://{+path}")
app.add_resource(opaque())
app.add_resource(opaque())
other.resource("nope")(read)
`, "helpers.py": "def read(table, id): return id\n"})
	if len(r.ParseErrors)+len(r.Tools) != 0 || len(r.Resources) != 5 || len(r.UnresolvedRegistrations) != 2 {
		t.Fatalf("%+v", r)
	}
	for i, want := range []string{"file://{+path}", "db://{table}/{id}", "file://{+path}#2", "?1", "?2"} {
		if r.Resources[i].ResourceID != "res:py:app.py:"+want {
			t.Errorf("%+v", r.Resources[i])
		}
	}
	for i, params := range [][]string{{"path"}, {"id", "table"}, {"path"}} {
		if !slices.Equal(r.Resources[i].Parameters, params) {
			t.Fatal(r.Resources[i])
		}
	}
	if r.Resources[0].SourceLocation.StartLine != 6 || r.Resources[0].Name != "read" || r.Resources[1].Name != "rows" ||
		r.Resources[1].SourceLocation.Path != "helpers.py" || r.Resources[2].SourceLocation.Path != "helpers.py" {
		t.Fatalf("%+v", r.Resources)
	}
}

func TestLowResources(t *testing.T) {
	r := extract(t, map[string]string{"a.py": lowServerImports + `from mcp.types import Resource as R, ResourceTemplate as RT
@srv.read_resource()
def read(uri):
    if str(uri).startswith("db://"):
        return "row"
    elif uri == "doc://one":
        return "one"
    return unknown(uri)
@srv.list_resources()
def listing():
    return [R(uri="doc://one",name="one"), R(uri="x://two",name="two")]
@srv.list_resource_templates()
def templates():
    return [RT(uriTemplate="db://{table}/{id}",name="rows")]
other = S("other")
@other.list_resources()
def opaque(): return build()
`})
	if len(r.ParseErrors)+len(r.Tools) != 0 || len(r.Resources) != 4 {
		t.Fatalf("%+v", r)
	}
	if r.Resources[0].SourceLocation.StartLine != 10 || r.Resources[1].SourceLocation.StartLine != 14 ||
		r.Resources[2].SourceLocation.StartLine != 8 || !slices.Equal(r.Resources[2].Parameters, []string{"id", "table", "uri"}) ||
		!slices.Equal(r.Resources[0].Parameters, []string{"uri"}) || r.Resources[3].ResourceID != "res:py:a.py:?1" {
		t.Fatalf("resources %+v, locations %v %v %v", r.Resources, r.Resources[0].SourceLocation, r.Resources[1].SourceLocation, r.Resources[2].SourceLocation)
	}
	if len(r.UnresolvedRegistrations) != 2 {
		t.Fatalf("%+v", r)
	}
	for _, gap := range r.UnresolvedRegistrations {
		if gap.Reason != "unresolved_resource" {
			t.Fatal(gap)
		}
	}
}

func TestResourceExpansionBudget(t *testing.T) {
	r := extract(t, map[string]string{"a.py": server + "URI = '" + strings.Repeat("a", 8192) + "'\n" + strings.Repeat("@app.resource(URI)\ndef f(): pass\n", 40)})
	if len(r.Resources) != 0 || !slices.Equal(r.ParseErrors, []model.ParseError{{Path: "a.py", Engine: "tree-sitter", Reason: "resource_limit"}}) {
		t.Fatalf("%+v", r)
	}
}
