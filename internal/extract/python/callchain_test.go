package python

import (
	"slices"
	"strings"
	"testing"

	"github.com/Timatoot/telltale/internal/model"
	"github.com/Timatoot/telltale/internal/opengrep"
)

func TestPythonHelperForwarding(t *testing.T) {
	files := map[string]string{
		"server.py": server + `from hn import delegate as call
@app.tool()
def entry(path):
    alias = path
    return local(alias)
def local(value):
    return call("fixed", query=value)
@app.resource("doc://{path}")
def resource(path):
    return local(path)
@app.tool()
def fixed(path):
    return local("fixed")
def unrelated(path):
    return local(path)
`,
		"hn.py": `import fs as storage
def delegate(other, *, query):
    return storage.forward(query)
`,
		"fs.py": `def forward(q):
    return read(q)
def read(file):
    return open(file)
def unused(file):
    return open(file)
`,
	}
	loc := func(file string, line, col, end int) model.Location {
		return model.Location{Path: file, StartLine: line, EndLine: line, StartColumn: col, EndColumn: end}
	}
	sink := loc("fs.py", 4, 17, 21)
	hits := []opengrep.SinkMatch{
		{RuleID: "fs-read", Span: sink, TaintedParameter: "path", TaintTrace: []model.Location{loc("server.py", 5, 11, 15)}},
		{RuleID: "fs-read", Span: sink, TaintedParameter: "file", TaintTrace: []model.Location{loc("fs.py", 3, 10, 14)}},
		{RuleID: "fs-read", Span: loc("fs.py", 6, 17, 21), TaintedParameter: "file"},
	}
	snap, _ := snapshot(t, files)
	r, err := ExtractWithMatches(t.Context(), snap, hits)
	if err != nil || len(r.Matches) != 2 || len(r.ParseErrors)+len(r.UnresolvedRegistrations)+len(r.CrossFileHelperCalls) != 0 {
		t.Fatalf("%+v, %v", r, err)
	}
	for _, m := range r.Matches {
		name := "entry"
		if m.SurfaceID == "res:py:server.py:doc://{path}" && m.ToolID == "" {
			name = "resource"
		} else if m.SurfaceID != "py:server.py:entry" || m.ToolID != m.SurfaceID {
			t.Fatal(m)
		}
		want := []string{name + "(path)", "server.py:local(value)", "hn.py:delegate(query)", "fs.py:forward(q)", "fs.py:read(file)", "open"}
		if !slices.Equal(m.CallChain, want) || m.Span != sink || m.TaintedParameter != "path" || m.HandlerSpan.Path != "server.py" {
			t.Fatal(m)
		}
	}
}

func TestPythonBoundHelperAndDynamicLimit(t *testing.T) {
	files := map[string]string{"app.py": server + `class Reader:
    def register(self):
        app.add_tool(self.entry)
    def entry(self, path, dispatch):
        dispatch[path](path)
        return self.read(path)
    def read(self, local):
        return open(local)
`}
	snap, _ := snapshot(t, files)
	span := model.Location{Path: "app.py", StartLine: 10, EndLine: 10, StartColumn: 21, EndColumn: 26}
	r, err := ExtractWithMatches(t.Context(), snap, []opengrep.SinkMatch{{RuleID: "fs-read", Span: span, TaintedParameter: "local"}})
	if err != nil || len(r.Tools) != 1 || len(r.Matches) != 1 || len(r.ParseErrors)+len(r.UnresolvedRegistrations) != 0 ||
		!slices.Equal(r.Matches[0].CallChain, []string{"entry(path)", "app.py:read(local)", "open"}) ||
		!slices.Equal(r.CrossFileHelperCalls, []model.HelperCall{{ToolID: "py:app.py:entry", CalleeModule: "app.py"}}) {
		t.Fatalf("%+v, %v", r, err)
	}
}

func TestPythonBranchHelperInputs(t *testing.T) {
	src := lowServerImports + `from mcp.types import Resource
@srv.call_tool()
def dispatch(name, args):
    if name == "read":
        load(args["path"])
        other(name)
@srv.list_tools()
def listing():
    return [T(name="read",inputSchema={"properties":{"path":{},"name":{}}})]
@srv.read_resource()
def reader(address):
    if address == "doc://one":
        return load(address)
    elif address == "doc://two":
        return other("constant")
@srv.list_resources()
def resources():
    return [Resource(uri="doc://one"), Resource(uri="doc://two")]
def load(p):
    return open(p)
def other(p):
    return open(p)
`
	snap, _ := snapshot(t, map[string]string{"app.py": src})
	var hits []opengrep.SinkMatch
	for i, line := range strings.Split(src, "\n") {
		if col := strings.Index(line, "open(p)"); col >= 0 {
			start := col + len("open(") + 1
			hits = append(hits, opengrep.SinkMatch{RuleID: "fs-read", TaintedParameter: "p", Span: model.Location{
				Path: "app.py", StartLine: i + 1, EndLine: i + 1, StartColumn: start, EndColumn: start + 1}})
		}
	}
	r, err := ExtractWithMatches(t.Context(), snap, hits)
	if err != nil || len(r.Matches) != 2 || len(r.ParseErrors)+len(r.UnresolvedRegistrations) != 0 {
		t.Fatalf("%+v, %v", r, err)
	}
	want := map[string]string{"py:app.py:read": "path", "res:py:app.py:doc://one": "uri"}
	for _, m := range r.Matches {
		if want[m.SurfaceID] != m.TaintedParameter || m.Span != hits[0].Span {
			t.Fatal(m)
		}
		delete(want, m.SurfaceID)
	}
	if len(want) != 0 {
		t.Fatal(want)
	}
}

func TestPythonVariadicForwarding(t *testing.T) {
	src := server + `@app.tool()
def entry(path):
    helper(path, "fixed", key=path)
def helper(*items, key):
    open(items[1])
    open(key)
`
	snap, _ := snapshot(t, map[string]string{"s.py": src})
	element := model.Location{Path: "s.py", StartLine: 7, EndLine: 7, StartColumn: 10, EndColumn: 18}
	key := model.Location{Path: "s.py", StartLine: 8, EndLine: 8, StartColumn: 10, EndColumn: 13}
	r, err := ExtractWithMatches(t.Context(), snap, []opengrep.SinkMatch{
		{RuleID: "fs-read", Span: element, TaintedParameter: "items"},
		{RuleID: "fs-read", Span: key, TaintedParameter: "key"},
	})
	if err != nil || len(r.Matches) != 1 || r.Matches[0].Span != key || r.Matches[0].TaintedParameter != "path" || len(r.ParseErrors) != 0 {
		t.Fatalf("%+v, %v", r, err)
	}
}
