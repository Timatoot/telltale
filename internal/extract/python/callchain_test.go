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

func TestPythonBranchLocalAndDictGetForwarding(t *testing.T) {
	src := lowServerImports + `@srv.call_tool()
def dispatch(name, args):
    if name == "one":
        p = args.get("path", "")
        return load(p)
    elif name == "two":
        return load(p)
    elif name == "three":
        return load(args.get("path"))
    elif name == "four":
        target = args["path"]
        return load(target)
@srv.list_tools()
def listing():
    return [
        T(name="one", inputSchema={"properties": {"path": {}}}),
        T(name="two", inputSchema={"properties": {"path": {}}}),
        T(name="three", inputSchema={"properties": {"path": {}}}),
        T(name="four", inputSchema={"properties": {"path": {}}}),
    ]
def load(p):
    return open(p)
`
	snap, _ := snapshot(t, map[string]string{"app.py": src})
	var sink model.Location
	for i, line := range strings.Split(src, "\n") {
		if col := strings.Index(line, "open(p)"); col >= 0 {
			start := col + len("open(") + 1
			sink = model.Location{Path: "app.py", StartLine: i + 1, EndLine: i + 1, StartColumn: start, EndColumn: start + 1}
		}
	}
	r, err := ExtractWithMatches(t.Context(), snap, []opengrep.SinkMatch{{RuleID: "fs-read", Span: sink, TaintedParameter: "p"}})
	if err != nil || len(r.ParseErrors)+len(r.UnresolvedRegistrations) != 0 {
		t.Fatalf("%+v, %v", r, err)
	}
	want := map[string]bool{"py:app.py:one": true, "py:app.py:three": true, "py:app.py:four": true}
	if len(r.Matches) != len(want) {
		t.Fatalf("matches = %+v, want %v", r.Matches, want)
	}
	for _, m := range r.Matches {
		if !want[m.SurfaceID] || m.TaintedParameter != "path" {
			t.Fatalf("unexpected match %+v", m)
		}
		delete(want, m.SurfaceID)
	}
}

func TestPythonIfBlockLocalForwarding(t *testing.T) {
	src := server + `@app.tool()
def entry(path):
    if path:
        alias = path
        return load(alias)
def load(p):
    return open(p)
`
	snap, _ := snapshot(t, map[string]string{"app.py": src})
	var sink model.Location
	for i, line := range strings.Split(src, "\n") {
		if col := strings.Index(line, "open(p)"); col >= 0 {
			start := col + len("open(") + 1
			sink = model.Location{Path: "app.py", StartLine: i + 1, EndLine: i + 1, StartColumn: start, EndColumn: start + 1}
		}
	}
	r, err := ExtractWithMatches(t.Context(), snap, []opengrep.SinkMatch{{RuleID: "fs-read", Span: sink, TaintedParameter: "p"}})
	if err != nil || len(r.Matches) != 1 || r.Matches[0].SurfaceID != "py:app.py:entry" || r.Matches[0].TaintedParameter != "path" {
		t.Fatalf("%+v, %v", r, err)
	}
}

func TestPythonInterfileFallbackAndDedup(t *testing.T) {
	entrySrc := server + `from helper import read_file
@app.tool()
def transformed(path):
    return read_file(f"/base/{path}")
@app.tool()
def direct(path):
    return read_file(path)
def unrelated(path):
    return read_file(f"/base/{path}")
`
	helperSrc := `import os
def read_file(p):
    full = os.path.join("/root", p)
    return open(full)
`
	span := func(file, src, lineSub, token string) model.Location {
		t.Helper()
		for i, line := range strings.Split(src, "\n") {
			if strings.Contains(line, lineSub) {
				col := strings.Index(line, token)
				if col < 0 {
					t.Fatalf("missing %q in %q", token, line)
				}
				return model.Location{Path: file, StartLine: i + 1, EndLine: i + 1, StartColumn: col + 1, EndColumn: col + 1 + len(token)}
			}
		}
		t.Fatalf("missing %q", lineSub)
		return model.Location{}
	}
	sink := span("helper.py", helperSrc, "return open(full)", "full")
	helperParam := span("helper.py", helperSrc, "def read_file(p):", "p")
	helperFull := span("helper.py", helperSrc, `full = os.path.join`, "full")
	transParam := span("server.py", entrySrc, "def transformed(path):", "path")
	transCall := span("server.py", entrySrc, `read_file(f"/base/{path}")`, "read_file")
	directParam := span("server.py", entrySrc, "def direct(path):", "path")
	directCall := span("server.py", entrySrc, "read_file(path)", "read_file")
	unrelParam := span("server.py", entrySrc, "def unrelated(path):", "path")

	snap, _ := snapshot(t, map[string]string{"server.py": entrySrc, "helper.py": helperSrc})
	r, err := ExtractWithMatches(t.Context(), snap, []opengrep.SinkMatch{
		{RuleID: "fs-read", Span: sink, TaintedParameter: "p", TaintTrace: []model.Location{helperParam, helperFull}},
		{RuleID: "fs-read", Span: sink, TaintedParameter: "path", TaintTrace: []model.Location{transParam, transCall, helperFull}},
		{RuleID: "fs-read", Span: sink, TaintedParameter: "path", TaintTrace: []model.Location{directParam, directCall, helperFull}},
		{RuleID: "fs-read", Span: sink, TaintedParameter: "path", TaintTrace: []model.Location{unrelParam, helperFull}},
	})
	if err != nil || len(r.ParseErrors)+len(r.UnresolvedRegistrations) != 0 || len(r.Matches) != 2 {
		t.Fatalf("%+v, %v", r, err)
	}
	bySurface := make(map[string]opengrep.SinkMatch, 2)
	for _, m := range r.Matches {
		bySurface[m.SurfaceID] = m
	}
	trans := bySurface["py:server.py:transformed"]
	if trans.TaintedParameter != "path" || trans.NormalizedCallee != "open" || trans.Span != sink || !trans.InterfileAttributed {
		t.Fatalf("transformed interfile match = %+v", trans)
	}
	direct := bySurface["py:server.py:direct"]
	if direct.TaintedParameter != "path" || direct.NormalizedCallee != "open" || len(direct.CallChain) == 0 || direct.InterfileAttributed {
		t.Fatalf("direct deduped match = %+v", direct)
	}
}

func TestPythonCrossFileClassFetcherPropagation(t *testing.T) {
	files := map[string]string{
		"server.py": server + `from urllib.parse import urlparse
from barrel import ApiClient, shared_api

mod_client = ApiClient()

class Service:
    def __init__(self):
        self.http = ApiClient()
        self.mutated = ApiClient()

    def register(self):
        app.add_tool(self.via_field)
        app.add_tool(self.via_mutated_field)

    def via_field(self, url):
        return self.http.fetch(url)

    def via_mutated_field(self, url):
        return self.mutated.fetch(url)

    def reset(self, other):
        self.mutated = other

@app.tool()
def via_local(url):
    client = ApiClient()
    return client.fetch(url)

@app.tool()
def via_module(url):
    return mod_client.fetch(url)

@app.tool()
def via_singleton(url):
    return shared_api.fetch(url)

@app.tool()
def via_mutated_local(url, other):
    client = ApiClient()
    client = other
    return client.fetch(url)

@app.tool()
def via_guarded(url):
    if urlparse(url).hostname != "fixture.invalid":
        raise ValueError("blocked")
    return mod_client.fetch(url)
`,
		"barrel.py": `from client import ApiClient, shared_api
`,
		"client.py": `from transport import Transport

class ApiClient:
    def __init__(self):
        self.transport = Transport()

    def fetch(self, target):
        return self.transport.send(target)

shared_api = ApiClient()
`,
		"transport.py": `import requests

class Transport:
    def send(self, endpoint):
        return requests.get(endpoint)
`,
	}
	span := func(file, lineSub, token string) model.Location {
		t.Helper()
		for i, line := range strings.Split(files[file], "\n") {
			if strings.Contains(line, lineSub) {
				col := strings.Index(line, token)
				return model.Location{Path: file, StartLine: i + 1, EndLine: i + 1, StartColumn: col + 1, EndColumn: col + 1 + len(token)}
			}
		}
		t.Fatalf("missing %q in %s", lineSub, file)
		return model.Location{}
	}
	sink := span("transport.py", "requests.get(endpoint)", "endpoint")
	hits := []opengrep.SinkMatch{
		{RuleID: "ssrf-url", Span: sink, TaintedParameter: "endpoint"},
		{RuleID: "ssrf-redirect-bypass", Span: sink, TaintedParameter: "endpoint"},
	}
	snap, _ := snapshot(t, files)
	r, err := ExtractWithMatches(t.Context(), snap, hits)
	if err != nil || len(r.ParseErrors)+len(r.UnresolvedRegistrations) != 0 {
		t.Fatalf("%+v, %v", r, err)
	}
	wantTools := map[string]string{
		"py:server.py:via_field":     "via_field(url)",
		"py:server.py:via_local":     "via_local(url)",
		"py:server.py:via_module":    "via_module(url)",
		"py:server.py:via_singleton": "via_singleton(url)",
	}
	seen := make(map[string]map[string]bool)
	for _, m := range r.Matches {
		entryLabel, ok := wantTools[m.SurfaceID]
		if !ok {
			t.Fatalf("unexpected match on %s (mutated or guarded should not propagate): %+v", m.SurfaceID, m)
		}
		wantChain := []string{entryLabel, "client.py:ApiClient.fetch(target)", "transport.py:Transport.send(endpoint)", "requests.get"}
		if !slices.Equal(m.CallChain, wantChain) || m.TaintedParameter != "url" || m.Span != sink {
			t.Fatalf("match %+v, want chain %v", m, wantChain)
		}
		if seen[m.SurfaceID] == nil {
			seen[m.SurfaceID] = make(map[string]bool)
		}
		seen[m.SurfaceID][m.RuleID] = true
	}
	if len(seen) != len(wantTools) {
		t.Fatalf("got surfaces %v, want %v", seen, wantTools)
	}
	for id, rules := range seen {
		if !rules["ssrf-url"] || !rules["ssrf-redirect-bypass"] {
			t.Fatalf("surface %s missing expected SSRF rules: %v", id, rules)
		}
	}
}

func TestPythonCrossFileClassCycleBounded(t *testing.T) {
	files := map[string]string{
		"server.py": server + `from a import ClientA
@app.tool()
def fetch(url):
    return ClientA().go(url)
`,
		"a.py": `from b import ClientB
class ClientA:
    def go(self, u):
        return ClientB().go(u)
`,
		"b.py": `import requests
from a import ClientA
class ClientB:
    def go(self, u):
        ClientA().go(u)
        return requests.get(u)
`,
	}
	sink := model.Location{Path: "b.py", StartLine: 6, EndLine: 6, StartColumn: 29, EndColumn: 30}
	snap, _ := snapshot(t, files)
	r, err := ExtractWithMatches(t.Context(), snap, []opengrep.SinkMatch{{RuleID: "ssrf-url", Span: sink, TaintedParameter: "u"}})
	if err != nil || len(r.ParseErrors)+len(r.UnresolvedRegistrations) != 0 || len(r.Matches) != 1 {
		t.Fatalf("%+v, %v", r, err)
	}
	want := []string{"fetch(url)", "a.py:ClientA.go(u)", "b.py:ClientB.go(u)", "requests.get"}
	if !slices.Equal(r.Matches[0].CallChain, want) {
		t.Fatalf("chain = %v, want %v", r.Matches[0].CallChain, want)
	}
}

func TestPythonCrossFileClassDepthCap(t *testing.T) {
	files := map[string]string{
		"server.py": server + `from c1 import C1
@app.tool()
def deep(url):
    return C1().go(url)
`,
		"c1.py": `from c2 import C2
class C1:
    def go(self, u):
        return C2().go(u)
`,
		"c2.py": `from c3 import C3
class C2:
    def go(self, u):
        return C3().go(u)
`,
		"c3.py": `from c4 import C4
class C3:
    def go(self, u):
        return C4().go(u)
`,
		"c4.py": `from c5 import C5
class C4:
    def go(self, u):
        return C5().go(u)
`,
		"c5.py": `import requests
class C5:
    def go(self, u):
        return requests.get(u)
`,
	}
	sink := model.Location{Path: "c5.py", StartLine: 4, EndLine: 4, StartColumn: 29, EndColumn: 30}
	snap, _ := snapshot(t, files)
	r, err := ExtractWithMatches(t.Context(), snap, []opengrep.SinkMatch{{RuleID: "ssrf-url", Span: sink, TaintedParameter: "u"}})
	if err != nil || len(r.ParseErrors)+len(r.UnresolvedRegistrations) != 0 {
		t.Fatalf("%+v, %v", r, err)
	}
	if len(r.Matches) != 0 {
		t.Fatalf("expected depth-5 class chain to stop at depth 4, got %+v", r.Matches)
	}
	if !slices.Contains(r.CrossFileHelperCalls, model.HelperCall{ToolID: "py:server.py:deep", CalleeModule: "c5.py"}) {
		t.Fatalf("expected depth limit recorded for c5.py, got %+v", r.CrossFileHelperCalls)
	}
}
