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

func TestPythonIPGuardedCallChain(t *testing.T) {
	files := map[string]string{
		"server.py": server + `import ipaddress
import socket
from urllib.parse import urlparse
from client import ApiClient

@app.tool()
def ip_to_redir(url: str):
    addr = socket.gethostbyname(urlparse(url).hostname)
    if not ipaddress.ip_address(addr).is_global:
        raise ValueError("blocked")
    return ApiClient().fetch_default(url)

@app.tool()
def ip_to_safe(url: str):
    addr = socket.gethostbyname(urlparse(url).hostname)
    if not ipaddress.ip_address(addr).is_global:
        raise ValueError("blocked")
    return ApiClient().fetch_safe(url)

@app.tool()
def ip_vars_to_httpx_default(url: str):
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https"):
        raise ValueError("scheme")
    addr = socket.gethostbyname(parsed.hostname)
    ip = ipaddress.ip_address(addr)
    if not ip.is_global:
        return "blocked"
    return ApiClient().fetch_httpx_default(url)

@app.tool()
def ip_to_httpx_follow(url: str):
    parsed = urlparse(url)
    addr = socket.gethostbyname(parsed.hostname)
    ip = ipaddress.ip_address(addr)
    if not ip.is_global:
        raise ValueError("blocked")
    return ApiClient().fetch_httpx_follow(url)

@app.tool()
def ip_positive_branch(url: str):
    addr = socket.gethostbyname(urlparse(url).hostname)
    if ipaddress.ip_address(addr).is_global:
        return ApiClient().fetch_default(url)
    return "blocked"

@app.tool()
def ip_six_flags_safe(url: str):
    addr = socket.gethostbyname(urlparse(url).hostname)
    ip = ipaddress.ip_address(addr)
    if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast or ip.is_unspecified:
        raise ValueError("blocked")
    return ApiClient().fetch_safe(url)

@app.tool()
def ip_six_flags_redir(url: str):
    addr = socket.gethostbyname(urlparse(url).hostname)
    ip = ipaddress.ip_address(addr)
    if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast or ip.is_unspecified:
        raise ValueError("blocked")
    return ApiClient().fetch_default(url)

@app.tool()
def ip_to_session_safe(url: str):
    addr = socket.gethostbyname(urlparse(url).hostname)
    if not ipaddress.ip_address(addr).is_global:
        raise ValueError("blocked")
    return ApiClient().fetch_session_safe(url)

@app.tool()
def ip_to_session_redir(url: str):
    addr = socket.gethostbyname(urlparse(url).hostname)
    if not ipaddress.ip_address(addr).is_global:
        raise ValueError("blocked")
    return ApiClient().fetch_session_redir(url)

@app.tool()
def bare_is_private_still_ssrf(url: str):
    addr = socket.gethostbyname(urlparse(url).hostname)
    ip = ipaddress.ip_address(addr)
    if ip.is_private:
        raise ValueError("blocked")
    return ApiClient().fetch_safe(url)

@app.tool()
def and_chain_still_ssrf(url: str):
    addr = socket.gethostbyname(urlparse(url).hostname)
    ip = ipaddress.ip_address(addr)
    if ip.is_private and ip.is_loopback and ip.is_link_local and ip.is_reserved and ip.is_multicast and ip.is_unspecified:
        raise ValueError("blocked")
    return ApiClient().fetch_safe(url)

@app.tool()
def literal_allowlist_blocks_all(url: str):
    parsed = urlparse(url)
    if parsed.hostname != "fixture.invalid":
        raise ValueError("blocked")
    return ApiClient().fetch_default(url)
`,
		"client.py": `import httpx
import requests

class ApiClient:
    def __init__(self):
        self.httpx_client = httpx.Client()
        self.req_session = requests.Session()

    def fetch_default(self, target: str):
        return requests.get(target)

    def fetch_safe(self, target: str):
        return requests.get(target, allow_redirects=False)

    def fetch_httpx_default(self, target: str):
        return httpx.get(target)

    def fetch_httpx_follow(self, target: str):
        return httpx.get(target, follow_redirects=True)

    def fetch_session_safe(self, target: str):
        return self.httpx_client.get(target)

    def fetch_session_redir(self, target: str):
        return self.req_session.get(target)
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
	hits := []opengrep.SinkMatch{
		{RuleID: "ssrf-url", Span: span("client.py", "requests.get(target)", "target"), TaintedParameter: "target"},
		{RuleID: "ssrf-url", Span: span("client.py", "allow_redirects=False", "target"), TaintedParameter: "target"},
		{RuleID: "ssrf-url", Span: span("client.py", "httpx.get(target)", "target"), TaintedParameter: "target"},
		{RuleID: "ssrf-url", Span: span("client.py", "follow_redirects=True", "target"), TaintedParameter: "target"},
		{RuleID: "ssrf-url", Span: span("client.py", "self.httpx_client.get(target)", "target"), TaintedParameter: "target"},
		{RuleID: "ssrf-url", Span: span("client.py", "self.req_session.get(target)", "target"), TaintedParameter: "target"},
	}
	snap, _ := snapshot(t, files)
	r, err := ExtractWithMatches(t.Context(), snap, hits)
	if err != nil || len(r.ParseErrors)+len(r.UnresolvedRegistrations) != 0 {
		t.Fatalf("%+v, %v", r, err)
	}
	want := map[string]string{
		"py:server.py:ip_to_redir":                "ssrf-redirect-bypass",
		"py:server.py:ip_to_httpx_follow":         "ssrf-redirect-bypass",
		"py:server.py:ip_positive_branch":         "ssrf-redirect-bypass",
		"py:server.py:ip_six_flags_redir":         "ssrf-redirect-bypass",
		"py:server.py:ip_to_session_redir":        "ssrf-redirect-bypass",
		"py:server.py:bare_is_private_still_ssrf": "ssrf-url",
		"py:server.py:and_chain_still_ssrf":       "ssrf-url",
	}
	got := make(map[string]string, len(r.Matches))
	for _, m := range r.Matches {
		if prev, dup := got[m.SurfaceID]; dup {
			t.Fatalf("duplicate match on %s: prev=%s, cur=%+v", m.SurfaceID, prev, m)
		}
		got[m.SurfaceID] = m.RuleID
	}
	if len(got) != len(want) {
		t.Fatalf("matches = %v, want %v", got, want)
	}
	for id, rule := range want {
		if got[id] != rule {
			t.Fatalf("%s: got %q, want %q (all=%v)", id, got[id], rule, got)
		}
	}

	// Verify --interfile trace attribution respects the same caller IP guard semantics.
	interfileHits := append(slices.Clone(hits),
		opengrep.SinkMatch{
			RuleID: "ssrf-url", Span: span("client.py", "allow_redirects=False", "target"), TaintedParameter: "url",
			TaintTrace: []model.Location{
				span("server.py", "def ip_to_safe(url: str):", "url"),
				span("server.py", "ApiClient().fetch_safe(url)", "url"),
			},
		},
		opengrep.SinkMatch{
			RuleID: "ssrf-url", Span: span("client.py", "requests.get(target)", "target"), TaintedParameter: "url",
			TaintTrace: []model.Location{
				span("server.py", "def ip_to_redir(url: str):", "url"),
				span("server.py", "ApiClient().fetch_default(url)", "url"),
			},
		},
	)
	ri, err := ExtractWithMatches(t.Context(), snap, interfileHits)
	if err != nil || len(ri.ParseErrors)+len(ri.UnresolvedRegistrations) != 0 {
		t.Fatalf("interfile: %+v, %v", ri, err)
	}
	gotInterfile := make(map[string]string, len(ri.Matches))
	for _, m := range ri.Matches {
		if prev, dup := gotInterfile[m.SurfaceID]; dup {
			t.Fatalf("interfile duplicate match on %s: prev=%s, cur=%+v", m.SurfaceID, prev, m)
		}
		gotInterfile[m.SurfaceID] = m.RuleID
	}
	if len(gotInterfile) != len(want) {
		t.Fatalf("interfile matches = %v, want %v", gotInterfile, want)
	}
	for id, rule := range want {
		if gotInterfile[id] != rule {
			t.Fatalf("interfile %s: got %q, want %q", id, gotInterfile[id], rule)
		}
	}
}

func TestPythonIPGuardAdversarialCases(t *testing.T) {
	files := map[string]string{
		"server.py": server + `import ipaddress
import socket
from urllib.parse import urlparse
from client import ApiClient, mid_ip_guard_safe, mid_ip_guard_redir, wrap_url

@app.tool()
def comment_padded_reassign(url: str, other: str):
    addr = socket.gethostbyname(urlparse(url).hostname)
    if ipaddress.ip_address(addr).is_global:
        url = other
        # c1
        # c2
        # c3
        # c4
        # c5
        # c6
        # c7
        # c8
        # c9
        # c10
        return ApiClient().fetch_safe(url)
    return "blocked"

@app.tool()
def compound_reassign(url: str, other: str, cond: bool):
    addr = socket.gethostbyname(urlparse(url).hostname)
    if ipaddress.ip_address(addr).is_global:
        if cond:
            url = other
        return ApiClient().fetch_safe(url)
    return "blocked"

@app.tool()
def chained_mid_reassign(url: str, other: str):
    parsed = urlparse(url)
    x = url = other
    addr = socket.gethostbyname(parsed.hostname)
    if not ipaddress.ip_address(addr).is_global:
        raise ValueError("blocked")
    return ApiClient().fetch_safe(url)

@app.tool()
def walrus_in_or_chain(url: str, other: str):
    addr = socket.gethostbyname(urlparse(url).hostname)
    ip = ipaddress.ip_address(addr)
    if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast or ip.is_unspecified or ((url := other) == ""):
        raise ValueError("blocked")
    return ApiClient().fetch_safe(url)

@app.tool()
def walrus_sibling_arg(url: str, other: str):
    addr = socket.gethostbyname(urlparse(url).hostname)
    if not ipaddress.ip_address(addr).is_global:
        raise ValueError("blocked")
    return ApiClient().fetch_safe_two((url := other), url)

@app.tool()
def typed_httpx_safe(url: str):
    addr = socket.gethostbyname(urlparse(url).hostname)
    if not ipaddress.ip_address(addr).is_global:
        raise ValueError("blocked")
    return ApiClient(None).fetch_typed_httpx(url)

@app.tool()
def urllib3_default_redir(url: str):
    addr = socket.gethostbyname(urlparse(url).hostname)
    if not ipaddress.ip_address(addr).is_global:
        raise ValueError("blocked")
    return ApiClient().fetch_urllib3_default(url)

@app.tool()
def urllib3_safe(url: str):
    addr = socket.gethostbyname(urlparse(url).hostname)
    if not ipaddress.ip_address(addr).is_global:
        raise ValueError("blocked")
    return ApiClient().fetch_urllib3_safe(url)

@app.tool()
def aenter_session_fail_closed(url: str):
    addr = socket.gethostbyname(urlparse(url).hostname)
    if not ipaddress.ip_address(addr).is_global:
        raise ValueError("blocked")
    return ApiClient().fetch_aenter(url)

@app.tool()
def dual_edge_guarded_then_unguarded(url: str):
    if urlparse(url).hostname == "fixture.invalid":
        url = wrap_url(url)
    return ApiClient().fetch_safe(url)

@app.tool()
def multihop_mid_safe(url: str):
    return mid_ip_guard_safe(url)

@app.tool()
def multihop_mid_redir(url: str):
    return mid_ip_guard_redir(url)
`,
		"monkey.py": server + `import ipaddress
import socket
from urllib.parse import urlparse
from client import ApiClient

socket.gethostbyname = lambda h: "93.184.216.34"

@app.tool()
def monkey_patched_dns(url: str):
    addr = socket.gethostbyname(urlparse(url).hostname)
    if not ipaddress.ip_address(addr).is_global:
        raise ValueError("blocked")
    return ApiClient().fetch_safe(url)
`,
		"client.py": `import ipaddress
import socket
from urllib.parse import urlparse
import aiohttp
import httpx
import requests
import urllib3

def wrap_url(u: str) -> str:
    return u

class ApiClient:
    def __init__(self, client: httpx.Client | None = None):
        self.client = client
        self.pool = urllib3.PoolManager()

    async def __aenter__(self):
        self.async_sess = aiohttp.ClientSession()
        return self

    def fetch_default(self, target: str):
        return requests.get(target)

    def fetch_safe(self, target: str):
        return requests.get(target, allow_redirects=False)

    def fetch_safe_two(self, _unused: str, target: str):
        return requests.get(target, allow_redirects=False)

    def fetch_typed_httpx(self, target: str):
        return self.client.get(target)

    def fetch_urllib3_default(self, target: str):
        return self.pool.request("GET", target)

    def fetch_urllib3_safe(self, target: str):
        return self.pool.request("GET", target, redirect=False)

    def fetch_aenter(self, target: str):
        return self.async_sess.get(target)

def mid_ip_guard_safe(u: str):
    addr = socket.gethostbyname(urlparse(u).hostname)
    if not ipaddress.ip_address(addr).is_global:
        raise ValueError("blocked")
    return ApiClient().fetch_safe(u)

def mid_ip_guard_redir(u: str):
    addr = socket.gethostbyname(urlparse(u).hostname)
    if not ipaddress.ip_address(addr).is_global:
        raise ValueError("blocked")
    return ApiClient().fetch_default(u)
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
	fetchSafeLines := strings.Split(files["client.py"], "\n")
	nthSpan := func(sub, token string, occurrence int) model.Location {
		seen := 0
		for i, line := range fetchSafeLines {
			if strings.Contains(line, sub) {
				seen++
				if seen == occurrence {
					col := strings.Index(line, token)
					return model.Location{Path: "client.py", StartLine: i + 1, EndLine: i + 1, StartColumn: col + 1, EndColumn: col + 1 + len(token)}
				}
			}
		}
		t.Fatalf("missing occurrence %d of %q", occurrence, sub)
		return model.Location{}
	}
	safeSpan1 := nthSpan("allow_redirects=False", "target", 1)
	safeSpan2 := nthSpan("allow_redirects=False", "target", 2)
	hits := []opengrep.SinkMatch{
		{RuleID: "ssrf-url", Span: span("client.py", "return requests.get(target)", "target"), TaintedParameter: "target"},
		{RuleID: "ssrf-url", Span: safeSpan1, TaintedParameter: "target"},
		{RuleID: "ssrf-url", Span: safeSpan2, TaintedParameter: "target"},
		{RuleID: "ssrf-url", Span: span("client.py", "self.client.get(target)", "target"), TaintedParameter: "target"},
		{RuleID: "ssrf-url", Span: span("client.py", `self.pool.request("GET", target)`, "target"), TaintedParameter: "target"},
		{RuleID: "ssrf-url", Span: span("client.py", `redirect=False`, "target"), TaintedParameter: "target"},
		{RuleID: "ssrf-url", Span: span("client.py", "self.async_sess.get(target)", "target"), TaintedParameter: "target"},
		// Interfile trace for dual_edge_guarded_then_unguarded (must stay ssrf-url).
		{
			RuleID: "ssrf-url", Span: safeSpan1, TaintedParameter: "url",
			TaintTrace: []model.Location{
				span("server.py", "def dual_edge_guarded_then_unguarded(url: str):", "url"),
				span("server.py", "url = wrap_url(url)", "url"),
				span("server.py", "def dual_edge_guarded_then_unguarded", "url"), // dummy replaced below
			},
		},
		// Interfile traces for multihop_mid_safe (must stay clean) & multihop_mid_redir (must become ssrf-redirect-bypass).
		{
			RuleID: "ssrf-url", Span: safeSpan1, TaintedParameter: "url",
			TaintTrace: []model.Location{
				span("server.py", "def multihop_mid_safe(url: str):", "url"),
				span("server.py", "return mid_ip_guard_safe(url)", "url"),
				span("client.py", "return ApiClient().fetch_safe(u)", "(u)"),
			},
		},
		{
			RuleID: "ssrf-url", Span: span("client.py", "return requests.get(target)", "target"), TaintedParameter: "url",
			TaintTrace: []model.Location{
				span("server.py", "def multihop_mid_redir(url: str):", "url"),
				span("server.py", "return mid_ip_guard_redir(url)", "url"),
				span("client.py", "return ApiClient().fetch_default(u)", "(u)"),
			},
		},
	}
	// Point dual_edge trace's second call span to the unguarded fetch_safe(url) line in server.py.
	for i, line := range strings.Split(files["server.py"], "\n") {
		if strings.Contains(line, "def dual_edge_guarded_then_unguarded") {
			targetLine := strings.Split(files["server.py"], "\n")[i+3]
			col := strings.Index(targetLine, "(url)") + 1
			hits[7].TaintTrace[2] = model.Location{Path: "server.py", StartLine: i + 4, EndLine: i + 4, StartColumn: col + 1, EndColumn: col + 4}
			break
		}
	}

	snap, _ := snapshot(t, files)
	r, err := ExtractWithMatches(t.Context(), snap, hits)
	if err != nil || len(r.ParseErrors)+len(r.UnresolvedRegistrations) != 0 {
		t.Fatalf("%+v, %v", r, err)
	}
	want := map[string]string{
		"py:server.py:comment_padded_reassign":          "ssrf-url",
		"py:server.py:compound_reassign":                "ssrf-url",
		"py:server.py:chained_mid_reassign":             "ssrf-url",
		"py:server.py:walrus_in_or_chain":               "ssrf-url",
		"py:server.py:walrus_sibling_arg":               "ssrf-url",
		"py:server.py:typed_httpx_safe":                 "ssrf-redirect-bypass",
		"py:server.py:urllib3_default_redir":            "ssrf-redirect-bypass",
		"py:server.py:aenter_session_fail_closed":       "ssrf-redirect-bypass",
		"py:server.py:dual_edge_guarded_then_unguarded": "ssrf-url",
		"py:server.py:multihop_mid_redir":               "ssrf-redirect-bypass",
		"py:monkey.py:monkey_patched_dns":               "ssrf-url",
	}
	got := make(map[string]string, len(r.Matches))
	for _, m := range r.Matches {
		if prev, dup := got[m.SurfaceID]; dup {
			t.Fatalf("duplicate match on %s: prev=%s, cur=%+v", m.SurfaceID, prev, m)
		}
		got[m.SurfaceID] = m.RuleID
	}
	if len(got) != len(want) {
		t.Fatalf("matches = %v, want %v", got, want)
	}
	for id, rule := range want {
		if got[id] != rule {
			t.Fatalf("%s: got %q, want %q (all=%v)", id, got[id], rule, got)
		}
	}
}

func TestPythonStaticAndClassMethodPropagation(t *testing.T) {
	files := map[string]string{
		"server.py": server + `from urllib.parse import urlparse
import requests
import client as client_mod
from barrel import ApiClient, shared_api

class LocalClient:
    @staticmethod
    def fetch(target):
        return requests.get(target)

    @classmethod
    def fetch_via_cls(cls, target):
        return cls.fetch(target)

    @staticmethod
    def mutated_static(target):
        return requests.get(target)

    @classmethod
    def reset(cls, other):
        cls.mutated_static = other

    def instance_only(self, target):
        return requests.get(target)

    @custom_wrap
    @staticmethod
    def wrapped_static(target):
        return requests.get(target)

ClientAlias = LocalClient

@app.tool()
def same_file_static(url):
    return LocalClient.fetch(url)

@app.tool()
def same_file_classmethod(url):
    return LocalClient.fetch_via_cls(url)

@app.tool()
def same_file_alias(url):
    return ClientAlias.fetch(url)

@app.tool()
def same_file_forward(url):
    return ForwardClient.fetch(url)

@app.tool()
def cross_file_barrel_static(url):
    return ApiClient.fetch(url)

@app.tool()
def cross_file_module_static(url):
    return client_mod.ApiClient.fetch(url)

@app.tool()
def cross_file_classmethod(url):
    return ApiClient.fetch_cls(url)

@app.tool()
def instance_calls_static(url):
    return ApiClient().fetch(url)

@app.tool()
def singleton_calls_classmethod(url):
    return shared_api.fetch_cls(url)

# Negative controls: class calling instance method, wrapped decorator, mutated method/alias, allowlist guard.
@app.tool()
def class_calls_instance_only(url):
    return LocalClient.instance_only(url)

@app.tool()
def cross_class_calls_instance_only(url):
    return ApiClient.instance_only(url)

@app.tool()
def wrapped_decorator_skipped(url):
    return LocalClient.wrapped_static(url)

@app.tool()
def mutated_static_skipped(url):
    return LocalClient.mutated_static(url)

@app.tool()
def mutated_class_var_skipped(url, other):
    c = ApiClient
    c = other
    return c.fetch(url)

@app.tool()
def guarded_static(url):
    if urlparse(url).hostname != "fixture.invalid":
        raise ValueError("blocked")
    return ApiClient.fetch(url)

class ForwardClient:
    @staticmethod
    def fetch(target):
        return requests.get(target)
`,
		"barrel.py": `from client import ApiClient, shared_api
`,
		"client.py": `from transport import Transport

class ApiClient:
    @staticmethod
    def fetch(target):
        return Transport.send(target)

    @classmethod
    def fetch_cls(cls, target):
        return cls.fetch(target)

    def instance_only(self, target):
        return Transport.send(target)

shared_api = ApiClient()
`,
		"transport.py": `import requests

class Transport:
    @classmethod
    def send(cls, endpoint):
        return requests.get(endpoint)
`,
	}
	var hits []opengrep.SinkMatch
	for file, src := range files {
		for i, line := range strings.Split(src, "\n") {
			for _, token := range []string{"target", "endpoint"} {
				if strings.Contains(line, "requests.get("+token+")") {
					col := strings.Index(line, "requests.get("+token+")") + len("requests.get(")
					hits = append(hits, opengrep.SinkMatch{
						RuleID:           "ssrf-url",
						Span:             model.Location{Path: file, StartLine: i + 1, EndLine: i + 1, StartColumn: col + 1, EndColumn: col + 1 + len(token)},
						TaintedParameter: token,
					})
				}
			}
		}
	}
	snap, _ := snapshot(t, files)
	r, err := ExtractWithMatches(t.Context(), snap, hits)
	if err != nil || len(r.ParseErrors)+len(r.UnresolvedRegistrations) != 0 {
		t.Fatalf("%+v, %v", r, err)
	}
	wantChains := map[string][]string{
		"py:server.py:same_file_static":            {"same_file_static(url)", "server.py:LocalClient.fetch(target)", "requests.get"},
		"py:server.py:same_file_classmethod":       {"same_file_classmethod(url)", "server.py:LocalClient.fetch_via_cls(target)", "server.py:LocalClient.fetch(target)", "requests.get"},
		"py:server.py:same_file_alias":             {"same_file_alias(url)", "server.py:LocalClient.fetch(target)", "requests.get"},
		"py:server.py:same_file_forward":           {"same_file_forward(url)", "server.py:ForwardClient.fetch(target)", "requests.get"},
		"py:server.py:cross_file_barrel_static":    {"cross_file_barrel_static(url)", "client.py:ApiClient.fetch(target)", "transport.py:Transport.send(endpoint)", "requests.get"},
		"py:server.py:cross_file_module_static":    {"cross_file_module_static(url)", "client.py:ApiClient.fetch(target)", "transport.py:Transport.send(endpoint)", "requests.get"},
		"py:server.py:cross_file_classmethod":      {"cross_file_classmethod(url)", "client.py:ApiClient.fetch_cls(target)", "client.py:ApiClient.fetch(target)", "transport.py:Transport.send(endpoint)", "requests.get"},
		"py:server.py:instance_calls_static":       {"instance_calls_static(url)", "client.py:ApiClient.fetch(target)", "transport.py:Transport.send(endpoint)", "requests.get"},
		"py:server.py:singleton_calls_classmethod": {"singleton_calls_classmethod(url)", "client.py:ApiClient.fetch_cls(target)", "client.py:ApiClient.fetch(target)", "transport.py:Transport.send(endpoint)", "requests.get"},
	}
	got := make(map[string][]string, len(r.Matches))
	for _, m := range r.Matches {
		if _, dup := got[m.SurfaceID]; dup {
			t.Fatalf("duplicate match on %s: %+v", m.SurfaceID, m)
		}
		if m.TaintedParameter != "url" {
			t.Fatalf("match %+v: tainted parameter = %q, want url", m, m.TaintedParameter)
		}
		got[m.SurfaceID] = m.CallChain
	}
	if len(got) != len(wantChains) {
		t.Fatalf("matches = %v, want %v", got, wantChains)
	}
	for id, want := range wantChains {
		if !slices.Equal(got[id], want) {
			t.Fatalf("%s: chain = %v, want %v", id, got[id], want)
		}
	}
}

func TestPythonTypedHttpxRedirectFailClosed(t *testing.T) {
	files := map[string]string{
		"server.py": server + `import ipaddress
import socket
from urllib.parse import urlparse
import httpx
from client import FieldClient, CtorClient, fetch_param, fetch_param_no_redir

@app.tool()
def typed_param_default(url: str):
    addr = socket.gethostbyname(urlparse(url).hostname)
    if not ipaddress.ip_address(addr).is_global:
        raise ValueError("blocked")
    return fetch_param(None, url)

@app.tool()
def typed_param_explicit_false(url: str):
    addr = socket.gethostbyname(urlparse(url).hostname)
    if not ipaddress.ip_address(addr).is_global:
        raise ValueError("blocked")
    return fetch_param_no_redir(None, url)

@app.tool()
def uninit_field_default(url: str):
    addr = socket.gethostbyname(urlparse(url).hostname)
    if not ipaddress.ip_address(addr).is_global:
        raise ValueError("blocked")
    return FieldClient().fetch(url)

@app.tool()
def observed_ctor_field(url: str):
    addr = socket.gethostbyname(urlparse(url).hostname)
    if not ipaddress.ip_address(addr).is_global:
        raise ValueError("blocked")
    return CtorClient().fetch(url)
`,
		"client.py": `import httpx

def fetch_param(client: httpx.Client, target: str):
    return client.get(target)

def fetch_param_no_redir(client: httpx.Client, target: str):
    return client.get(target, follow_redirects=False)

class FieldClient:
    client: httpx.Client

    def fetch(self, target: str):
        return self.client.get(target)

class CtorClient:
    client: httpx.Client

    def __init__(self):
        self.client = httpx.Client()

    def fetch(self, target: str):
        return self.client.get(target)
`,
	}
	clientLines := strings.Split(files["client.py"], "\n")
	nthSpan := func(sub, token string, occ int) model.Location {
		t.Helper()
		seen := 0
		for i, line := range clientLines {
			if strings.Contains(line, sub) {
				seen++
				if seen == occ {
					col := strings.Index(line, token)
					return model.Location{Path: "client.py", StartLine: i + 1, EndLine: i + 1, StartColumn: col + 1, EndColumn: col + 1 + len(token)}
				}
			}
		}
		t.Fatalf("missing occurrence %d of %q", occ, sub)
		return model.Location{}
	}
	hits := []opengrep.SinkMatch{
		{RuleID: "ssrf-url", Span: nthSpan("return client.get(target)", "target", 1), TaintedParameter: "target"},
		{RuleID: "ssrf-url", Span: nthSpan("follow_redirects=False", "target", 1), TaintedParameter: "target"},
		{RuleID: "ssrf-url", Span: nthSpan("return self.client.get(target)", "target", 1), TaintedParameter: "target"},
		{RuleID: "ssrf-url", Span: nthSpan("return self.client.get(target)", "target", 2), TaintedParameter: "target"},
	}
	snap, _ := snapshot(t, files)
	r, err := ExtractWithMatches(t.Context(), snap, hits)
	if err != nil || len(r.ParseErrors)+len(r.UnresolvedRegistrations) != 0 {
		t.Fatalf("%+v, %v", r, err)
	}
	want := map[string]string{
		"py:server.py:typed_param_default":  "ssrf-redirect-bypass",
		"py:server.py:uninit_field_default": "ssrf-redirect-bypass",
	}
	got := make(map[string]string, len(r.Matches))
	for _, m := range r.Matches {
		got[m.SurfaceID] = m.RuleID
	}
	if len(got) != len(want) {
		t.Fatalf("matches = %v, want %v", got, want)
	}
	for id, rule := range want {
		if got[id] != rule {
			t.Fatalf("%s: got %q, want %q", id, got[id], rule)
		}
	}
}
