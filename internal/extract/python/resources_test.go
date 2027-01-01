package python

import (
	"bytes"
	"encoding/json"
	"maps"
	"slices"
	"strings"
	"testing"

	sitter "github.com/tree-sitter/go-tree-sitter"
	grammar "github.com/tree-sitter/tree-sitter-python/bindings/go"

	"github.com/Timatoot/telltale/internal/model"
	"github.com/Timatoot/telltale/internal/opengrep"
	"github.com/Timatoot/telltale/internal/rules"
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

func TestResourceScalarParameterTaintFiltering(t *testing.T) {
	files := map[string]string{
		"app.py": server + `from helpers import typed
@app.resource("crawl://{crawl_id}")
def crawl(crawl_id: int):
    return open(crawl_id)
@app.resource("typed://{path}")
def typed_path(path: str):
    return open(path)
@app.resource("untyped://{path}")
def untyped_path(path):
    return open(path)
app.add_resource(fn=typed, uri="imported://{crawl_id}")
`,
		"helpers.py": `from typing import Annotated as A, Optional
def typed(crawl_id: A[Optional[int], "crawl identifier"], unrelated: str = ""):
    return open(crawl_id)
`,
	}
	snap, _ := snapshot(t, files)
	var hits []opengrep.SinkMatch
	for path, src := range files {
		for i, line := range strings.Split(src, "\n") {
			if before, arg, found := strings.Cut(line, "open("); found {
				arg = strings.TrimSuffix(arg, ")")
				start := len(before) + len("open(") + 1
				hits = append(hits, opengrep.SinkMatch{RuleID: "fs-read", TaintedParameter: arg, Span: model.Location{
					Path: path, StartLine: i + 1, EndLine: i + 1, StartColumn: start, EndColumn: start + len(arg),
				}})
			}
		}
	}
	r, err := ExtractWithMatches(t.Context(), snap, hits)
	if err != nil || len(r.ParseErrors)+len(r.UnresolvedRegistrations) != 0 || len(r.Matches) != 4 || len(r.Resources) != 4 {
		t.Fatalf("extraction %+v, error %v", r, err)
	}
	wantTypes := []map[string]string{{"crawl_id": "int"}, {"path": "str"}, nil, {"crawl_id": "Optional[int]"}}
	for i, resource := range r.Resources {
		if !maps.Equal(resource.ParameterTypes, wantTypes[i]) {
			t.Fatalf("%s: parameter types %v, want %v", resource.ResourceID, resource.ParameterTypes, wantTypes[i])
		}
		withTypes, err := json.Marshal(resource)
		if err != nil {
			t.Fatal(err)
		}
		resource.ParameterTypes = nil
		withoutTypes, err := json.Marshal(resource)
		if err != nil || !bytes.Equal(withTypes, withoutTypes) {
			t.Fatalf("resource serialization changed with type metadata: %s and %s, error %v", withTypes, withoutTypes, err)
		}
	}
	got := rules.EvaluateSurfaces(nil, r.Resources, r.Matches, true)
	if len(got.Findings) != 2 || len(got.Hypotheses) != 2 {
		t.Fatalf("findings %+v, hypotheses %+v", got.Findings, got.Hypotheses)
	}
	wantSurfaces := []string{"res:py:app.py:typed://{path}", "res:py:app.py:untyped://{path}"}
	var surfaces []string
	for _, f := range got.Findings {
		if f.ID != "FS-PATH-TRAVERSAL" {
			t.Fatalf("unexpected finding %+v", f)
		}
		surfaces = append(surfaces, f.SurfaceID)
	}
	slices.Sort(surfaces)
	if !slices.Equal(surfaces, wantSurfaces) {
		t.Fatalf("findings on %v, want %v", surfaces, wantSurfaces)
	}
	for _, resource := range got.Resources {
		if len(resource.InferredSinks) != 1 {
			t.Fatalf("lost sink evidence on %s: %v", resource.ResourceID, resource.InferredSinks)
		}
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

func TestResourceEdgeCasesAndReadResourceSinkPreservation(t *testing.T) {
	r := extract(t, map[string]string{"app.py": server + `from fastmcp.resources import TextResource
from pydantic import AnyUrl
URI = "file://{+path}"
def load(path): return path
app.add_resource(TextResource("data://static", text="hello"))
app.add_resource(URI, # handler
    load)
app.resource("doc://{id}")(load)
`, "low.py": lowServerImports + `from mcp.types import Resource
from pydantic import AnyUrl
@srv.read_resource()
def read(uri):
    if str(# arg
        uri).startswith(# prefix
        "doc://"):
        return open(uri).read()
    return ""
@srv.list_resources()
def listing():
    return [Resource(uri=AnyUrl(# arg
        "doc://one"), name="one")]
`})
	if len(r.ParseErrors) != 0 || len(r.UnresolvedRegistrations) != 0 || len(r.Resources) != 4 {
		t.Fatalf("unexpected extraction: %+v", r)
	}
	for i, wantID := range []string{
		"res:py:app.py:data://static",
		"res:py:app.py:file://{+path}",
		"res:py:app.py:doc://{id}",
		"res:py:low.py:doc://one",
	} {
		if r.Resources[i].ResourceID != wantID {
			t.Fatalf("resource[%d] = %+v, want %s", i, r.Resources[i], wantID)
		}
	}
	if r.Resources[1].SourceLocation.StartLine != 6 || r.Resources[2].SourceLocation.StartLine != 6 || r.Resources[3].SourceLocation.StartLine != 11 {
		t.Fatalf("unexpected source locations: %+v %+v %+v", r.Resources[1].SourceLocation, r.Resources[2].SourceLocation, r.Resources[3].SourceLocation)
	}
}

func TestReadResourceDoesNotDropURIFSSink(t *testing.T) {
	src := lowServerImports + `@srv.read_resource()
def read(uri):
    return open(uri).read()
`
	f := parseSourceForTest(t, "low.py", src, []model.Location{{Path: "low.py", StartLine: 6, StartColumn: 17, EndLine: 6, EndColumn: 20}})
	var found bool
	for _, sinks := range f.bodySinks {
		for _, m := range sinks {
			if m.RuleID == "fs-read" && m.TaintedParameter == "uri" {
				found = true
			}
		}
	}
	if !found {
		t.Fatalf("expected fs-read taint on uri to be retained in read_resource bodySinks, got %+v", f.bodySinks)
	}
}

func TestPythonAppsExtensionAndImportedServerResources(t *testing.T) {
	t.Run("mcp.server.apps.Apps add_html_resource extracts UI resources", func(t *testing.T) {
		files := map[string]string{
			"tts_player.py": `from mcp.server.apps import Apps

TTS_PLAYER_URI = "ui://example/tts-player.html"

def create_apps() -> Apps:
    apps = Apps()
    apps.add_html_resource(
        TTS_PLAYER_URI,
        "<html><body>player</body></html>",
        name="example-tts-player",
    )
    return apps
`,
			"preview.py": `from mcp.server.apps import Apps

PREVIEW_URI = "ui://example/preview.html"

def add_preview(apps: Apps) -> None:
    apps.add_html_resource(
        PREVIEW_URI,
        "<html><body>preview</body></html>",
        name="example-preview",
    )
`,
		}
		r := extract(t, files)
		if len(r.ParseErrors) != 0 || len(r.UnresolvedRegistrations) != 0 {
			t.Fatalf("unexpected gaps: parse=%+v reg=%+v", r.ParseErrors, r.UnresolvedRegistrations)
		}
		if len(r.Resources) != 2 {
			t.Fatalf("resources = %+v, want 2", r.Resources)
		}
		gotURIs := []string{r.Resources[0].URITemplate, r.Resources[1].URITemplate}
		slices.Sort(gotURIs)
		wantURIs := []string{"ui://example/preview.html", "ui://example/tts-player.html"}
		if !slices.Equal(gotURIs, wantURIs) {
			t.Fatalf("resource URIs = %v, want %v", gotURIs, wantURIs)
		}
	})

	t.Run("trusted imported server @mcp.resource extracts resources", func(t *testing.T) {
		files := map[string]string{
			"resources.py": `from mcp.types import TextContent
from my_mcp._app import mcp

@mcp.resource("app://health")
async def health_resource():
    return TextContent(type="text", text="{}")
`,
		}
		r := extract(t, files)
		if len(r.ParseErrors) != 0 || len(r.UnresolvedRegistrations) != 0 {
			t.Fatalf("unexpected gaps: parse=%+v reg=%+v", r.ParseErrors, r.UnresolvedRegistrations)
		}
		if len(r.Resources) != 1 || r.Resources[0].URITemplate != "app://health" {
			t.Fatalf("resources = %+v, want app://health", r.Resources)
		}
	})

	t.Run("non-MCP Apps class negative control", func(t *testing.T) {
		files := map[string]string{
			"other.py": `from custom_ui import Apps

apps = Apps()
apps.add_html_resource("ui://other/view.html", "<p>x</p>")
`,
		}
		r := extract(t, files)
		if len(r.Resources) != 0 {
			t.Fatalf("non-MCP Apps extracted resources: %+v", r.Resources)
		}
	})
}

func parseSourceForTest(t *testing.T, path, src string, fsReadSpans []model.Location) sourceFile {
	t.Helper()
	p := sitter.NewParser()
	t.Cleanup(p.Close)
	if err := p.SetLanguage(sitter.NewLanguage(grammar.Language())); err != nil {
		t.Fatal(err)
	}
	var raw []opengrep.SinkMatch
	for _, span := range fsReadSpans {
		raw = append(raw, opengrep.SinkMatch{RuleID: "fs-read", Span: span, TaintedParameter: "uri"})
	}
	f := sourceFile{
		moduleSummary: &moduleSummary{path: path, remaining: 64 << 10},
		data:          []byte(src),
		modules:       snapshotModules([]string{path}),
		rawSinks:      raw,
	}
	if reason := f.parse(t.Context(), p); reason != "" {
		t.Fatalf("parse failed: %s", reason)
	}
	return f
}
