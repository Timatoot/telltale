package typescript_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/Timatoot/telltale/internal/model"
	"github.com/Timatoot/telltale/internal/opengrep"
)

func TestTSGuardedHelperURL(t *testing.T) {
	const file, helper = "server.ts", "helper.ts"
	const sinkSrc = `export function request(value: string) {
  return fetch(value);
}
`
	src := setup + `import {request} from "./helper";
const ALLOWED = ["api.example.com"];
const MUTATED = ["api.example.com"];
s.tool("equality", {url:z.string()}, ({url}) => {
  if (new URL(url).hostname !== "api.example.com") return;
  return request(url);
});
s.tool("allowlist", {url:z.string()}, async ({url}) => {
  const parsed = new URL(url);
  if (!ALLOWED.includes(parsed.hostname)) { throw new Error("invalid host"); }
  // Forward only allowed hosts.
  return await request(url);
});
s.tool("unguarded", {url:z.string()}, ({url}) => request(url));
s.tool("logging", {url:z.string()}, ({url}) => {
  if (!ALLOWED.includes(new URL(url).hostname)) console.log("invalid host");
  return request(url);
});
s.tool("mutated", {url:z.string()}, ({url}) => {
  if (!MUTATED.includes(new URL(url).hostname)) return;
  return request(url);
});
MUTATED.push("other.example.com");
s.tool("shadowed", {url:z.string()}, ({url}) => {
  if (new URL(url).hostname !== "api.example.com") return;
  return request(url);
  function URL(value: string) { return {hostname: value}; }
});
s.tool("other-value", {url:z.string(), other:z.string()}, ({url, other}) => {
  if (new URL(other).hostname !== "api.example.com") return;
  return request(url);
});
s.tool("other-path", {url:z.string()}, ({url}) => {
  if (ready) {
    if (new URL(url).hostname !== "api.example.com") return;
    return request(url);
  }
  return request(url);
});
`
	sink := sourceSpan(t, helper, sinkSrc, "fetch(value)", "value")
	local := opengrep.SinkMatch{RuleID: "ssrf-url", Span: sink, TaintedParameter: "value",
		TaintTrace: []model.Location{sourceSpan(t, helper, sinkSrc, "function request", "value: string")}}
	interfile := opengrep.SinkMatch{RuleID: "ssrf-url", Span: sink, TaintedParameter: "{url}", TaintTrace: []model.Location{
		sourceSpan(t, file, src, `"equality"`, "{url}"),
		sourceSpan(t, file, src, "return request(url);", "request"),
	}}
	r := scan(t, map[string]string{file: src, helper: sinkSrc}, local, interfile)
	clean(t, r)
	want := map[string]bool{"unguarded": true, "logging": true, "mutated": true, "shadowed": true, "other-value": true, "other-path": true}
	for _, m := range r.Matches {
		name := strings.TrimPrefix(m.ToolID, "ts:"+file+":")
		if !want[name] || m.TaintedParameter != "url" || m.Span != sink {
			t.Fatalf("unexpected match %+v", m)
		}
		delete(want, name)
	}
	if len(want) != 0 {
		t.Fatalf("missing matches for %v", want)
	}

	for _, mod := range []string{"node:url", "url"} {
		t.Run("imported_"+mod, func(t *testing.T) {
			imported := setup + `import {URL} from "` + mod + `";
import {request} from "./helper";
const ALLOWED = ["api.example.com"];
s.tool("equality", {url:z.string()}, ({url}) => {
  if (new URL(url).hostname !== "api.example.com") return;
  return request(url);
});
s.tool("allowlist", {url:z.string()}, ({url}) => {
  const parsed = new URL(url);
  if (!ALLOWED.includes(parsed.hostname)) return;
  return request(url);
});
s.tool("unguarded", {url:z.string()}, ({url}) => request(url));
`
			r := scan(t, map[string]string{file: imported, helper: sinkSrc}, local)
			clean(t, r)
			if len(r.Matches) != 1 || r.Matches[0].ToolID != "ts:"+file+":unguarded" || r.Matches[0].TaintedParameter != "url" {
				t.Fatalf("unexpected matches for %s: %+v", mod, r.Matches)
			}
		})
	}
}

func TestTSJSHelperForwarding(t *testing.T) {
	for _, lang := range []string{"ts", "js"} {
		t.Run(lang, func(t *testing.T) {
			entry, core, leaf := "server."+lang, "src/core."+lang, "src/exec."+lang
			server := setup + `import {relay} from "@/core";
class Reader {
  entry(args) { return this.read(args.path); }
  read(value) { return relay({path:value}); }
  register() { s.registerTool("entry",{inputSchema:{path:z.string()}},this.entry.bind(this)); }
}
s.resource("docs","doc://{path}",(uri,{path})=>relay({path}));
s.registerTool("fixed",{inputSchema:{path:z.string()}},args=>relay({path:"constant"}));
function unused(args) { return relay({path:args.path}); }
`
			sinkSrc := `export function perform(other, file) {
  return read(file);
}
export function unused(file) {
  return read(file);
}
`
			files := map[string]string{entry: server, "tsconfig.json": `{"compilerOptions":{"baseUrl":"src","paths":{"@/*":["*"]}}}`,
				core: `import {perform} from "./exec";
export function relay({path:p}) {return pass(p);}
function pass(value){return perform("constant",value);}
`, leaf: sinkSrc}
			sink := sourceSpan(t, leaf, sinkSrc, "return read(file);", "file")
			origin := sourceSpan(t, entry, server, "entry(args)", "args")
			local := sourceSpan(t, leaf, sinkSrc, "perform(other, file)", "file")
			r := scan(t, files, opengrep.SinkMatch{RuleID: "fs-read", Span: sink, TaintedParameter: "args", TaintTrace: []model.Location{origin}},
				opengrep.SinkMatch{RuleID: "fs-read", Span: sink, TaintedParameter: "file", TaintTrace: []model.Location{local}},
				opengrep.SinkMatch{RuleID: "fs-read", Span: model.Location{Path: leaf, StartLine: 5, EndLine: 5, StartColumn: 15, EndColumn: 19}, TaintedParameter: "file"})
			clean(t, r)
			if len(r.Matches) != 2 || len(r.Resources) != 1 || len(r.Tools) != 2 {
				t.Fatalf("%+v", r)
			}
			for _, m := range r.Matches {
				var want []string
				switch m.SurfaceID {
				case lang + ":" + entry + ":entry":
					want = []string{"entry(path)", entry + ":read(value)"}
					if m.ToolID != m.SurfaceID {
						t.Fatal(m)
					}
				case "res:" + lang + ":" + entry + ":doc://{path}":
					want = []string{"docs(path)"}
					if m.ToolID != "" {
						t.Fatal(m)
					}
				default:
					t.Fatal(m)
				}
				want = append(want, core+":relay(path)", core+":pass(value)", leaf+":perform(file)", "read")
				if m.TaintedParameter != "path" || m.Span != sink || m.HandlerSpan.Path != entry || !slices.Equal(m.CallChain, want) {
					t.Fatalf("%+v want %v", m, want)
				}
			}
		})
	}
}

func TestJSContractHelperAndDepthLimit(t *testing.T) {
	const file = "app.js"
	src := setup + `function deep(x) {return a(x)}
function a(x){return b(x)}
function b(x){return c(x)}
function c(x){return d(x)}
function d(x){return e(x)}
function e(x){return write(x)}
function log(){write("constant")}
s.tool("limited",{x:z.string()},deep);
s.registerTool("contract",{annotations:{readOnlyHint:true}},()=>log());
`
	deep := sourceSpan(t, file, src, "function e(x)", "write(x)")
	contract := sourceSpan(t, file, src, "function log()", `write("constant")`)
	r := scan(t, map[string]string{file: src}, opengrep.SinkMatch{RuleID: "fs-write", Span: deep}, opengrep.SinkMatch{RuleID: "fs-write", Span: contract})
	clean(t, r)
	if len(r.Matches) != 1 || r.Matches[0].Span != contract || !strings.HasSuffix(r.Matches[0].ToolID, ":contract") ||
		!slices.Equal(r.Matches[0].CallChain, []string{"contract()", "app.js:log()", "write"}) ||
		!slices.Equal(r.CrossFileHelperCalls, []model.HelperCall{{ToolID: "js:app.js:limited", CalleeModule: file}}) {
		t.Fatalf("%+v", r)
	}
}

func TestJSResourceCallbackInputs(t *testing.T) {
	const file = "app.js"
	src := setup + `import {FastMCP} from "fastmcp";
const fast=new FastMCP({});
fast.addResourceTemplate({uriTemplate:"doc://{path}",name:"docs",
  load({path},auth){relay(path);other(auth.path)}
});
const relay = p => read(p);
const other = q => read(q);
`
	operand := func(line, value string) model.Location {
		loc := sourceSpan(t, file, src, line, "read("+value+")")
		loc.StartColumn += len("read(")
		loc.EndColumn--
		return loc
	}
	r := scan(t, map[string]string{file: src}, opengrep.SinkMatch{RuleID: "fs-read", Span: operand("relay =", "p"), TaintedParameter: "p"},
		opengrep.SinkMatch{RuleID: "fs-read", Span: operand("other =", "q"), TaintedParameter: "q"})
	clean(t, r)
	if len(r.Matches) != 1 || r.Matches[0].SurfaceID != "res:js:app.js:doc://{path}" || r.Matches[0].TaintedParameter != "path" ||
		!slices.Equal(r.Matches[0].CallChain, []string{"load(path)", "app.js:relay(p)", "read"}) {
		t.Fatal(r)
	}
}

func TestTSBranchHelperInputs(t *testing.T) {
	const file = "app.ts"
	src := lowSetup + `s.setRequestHandler(types.CallToolRequestSchema, req=>{
  if (req.params.name === "entry") { load(req.params.arguments.path); other(req.params.name); }
});
s.setRequestHandler(types.ListToolsRequestSchema,()=>({tools:[
  {name:"entry",inputSchema:{type:"object",properties:{path:{type:"string"},name:{type:"string"}}}}
]}));
s.setRequestHandler(types.ReadResourceRequestSchema,req=>{
  if (req.params.uri === "one://a") return load(req.params.uri);
  if (req.params.uri === "two://b") return other("constant");
});
s.setRequestHandler(types.ListResourcesRequestSchema,()=>({resources:[
  {uri:"one://a",name:"one"},{uri:"two://b",name:"two"}
]}));
function load(p){return read(p)}
function other(q){return read(q)}
`
	hit := func(fn, param string) opengrep.SinkMatch {
		loc := sourceSpan(t, file, src, fn, "read("+param+")")
		loc.StartColumn = loc.EndColumn - 2
		loc.EndColumn--
		return opengrep.SinkMatch{RuleID: "fs-read", Span: loc, TaintedParameter: param}
	}
	local := hit("function load", "p")
	r := scan(t, map[string]string{file: src}, local, hit("function other", "q"))
	clean(t, r)
	want := map[string]string{"ts:app.ts:entry": "path", "res:ts:app.ts:one://a": "uri"}
	for _, m := range r.Matches {
		if want[m.SurfaceID] != m.TaintedParameter || m.Span != local.Span {
			t.Fatal(m)
		}
		delete(want, m.SurfaceID)
	}
	if len(want) != 0 {
		t.Fatalf("missing %v: %+v", want, r)
	}
}

func TestJSUnregisteredHelpersAndDynamicDispatch(t *testing.T) {
	const file = "app.js"
	src := setup + `function unused(args){return relay(args.path)}
function relay(p){return read(p)}
s.tool("dynamic",{path:z.string()},args=>handlers[key](args.path));
`
	loc := sourceSpan(t, file, src, "function relay", "read(p)")
	loc.StartColumn = loc.EndColumn - 2
	loc.EndColumn--
	r := scan(t, map[string]string{file: src}, opengrep.SinkMatch{RuleID: "fs-read", Span: loc, TaintedParameter: "p"})
	clean(t, r)
	if len(r.Matches) != 0 || !slices.Equal(r.CrossFileHelperCalls, []model.HelperCall{{ToolID: "js:app.js:dynamic", CalleeModule: file}}) {
		t.Fatal(r)
	}
}

func TestTSResourceNonBareOperands(t *testing.T) {
	const file = "res.ts"
	src := setup + `import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import * as types from "@modelcontextprotocol/sdk/types.js";
import * as path from "node:path";
const low = new Server({});
s.resource("docs", "doc://{path}", (uri, { path: p }) => {
  return read(path.join("/root", p));
});
s.resource("rows", "db://{table}", (uri, { table }) => {
  return db.query(` + "`SELECT * FROM ${table}`" + `);
});
s.resource("logs", "log://{name}", (uri, variables) => {
  const full = path.join("/var/log", variables.name);
  return read(full);
});
s.resource("ambig", "amb://{a}/{b}", (uri, { a, b }) => {
  return read(a + b);
});
low.setRequestHandler(types.ReadResourceRequestSchema, req => {
  if (req.params.uri.startsWith("slice://")) {
    const p = req.params.uri.slice(8);
    return read(p);
  }
  if (req.params.uri.startsWith("url://")) {
    const p = new URL(req.params.uri).pathname;
    return read(p);
  }
});
low.setRequestHandler(types.ListResourcesRequestSchema, () => ({ resources: [
  { uri: "slice://a", name: "sliced" },
  { uri: "url://b", name: "parsed" },
] }));
`
	docsParam := sourceSpan(t, file, src, "(uri, { path: p })", "{ path: p }")
	docsSink := sourceSpan(t, file, src, `read(path.join("/root", p))`, `path.join("/root", p)`)
	rowsParam := sourceSpan(t, file, src, "(uri, { table })", "{ table }")
	rowsSink := sourceSpan(t, file, src, "db.query(", "`SELECT * FROM ${table}`")
	logsParam := sourceSpan(t, file, src, "(uri, variables)", "variables")
	logsFull := sourceSpan(t, file, src, "const full = path.join", "full")
	logsSink := sourceSpan(t, file, src, "return read(full);", "full")
	ambigParam := sourceSpan(t, file, src, "(uri, { a, b })", "{ a, b }")
	ambigSink := sourceSpan(t, file, src, "read(a + b)", "a + b")
	reqParam := sourceSpan(t, file, src, "ReadResourceRequestSchema, req", "req")
	sliceVar := sourceSpan(t, file, src, "const p = req.params.uri.slice(8);", "p")
	sliceSink := sourceSpan(t, file, src, "return read(p);", "p")
	urlVar := sourceSpan(t, file, src, "const p = new URL(req.params.uri).pathname;", "p")
	urlLine := strings.Index(src, "new URL(req.params.uri)")
	urlReadIdx := strings.Index(src[urlLine:], "return read(p);") + urlLine
	urlStartLine := 1 + strings.Count(src[:urlReadIdx], "\n")
	urlLineStart := strings.LastIndex(src[:urlReadIdx], "\n") + 1
	urlCol := (urlReadIdx - urlLineStart) + len("return read(") + 1
	urlSink := model.Location{Path: file, StartLine: urlStartLine, EndLine: urlStartLine, StartColumn: urlCol, EndColumn: urlCol + 1}

	r := scan(t, map[string]string{file: src},
		opengrep.SinkMatch{RuleID: "fs-read", Span: docsSink, TaintedParameter: "{path p}", TaintTrace: []model.Location{docsParam}},
		opengrep.SinkMatch{RuleID: "sql-query", Span: rowsSink, TaintedParameter: "{table}", TaintTrace: []model.Location{rowsParam}},
		opengrep.SinkMatch{RuleID: "fs-read", Span: logsSink, TaintedParameter: "variables", TaintTrace: []model.Location{logsParam, logsFull}},
		opengrep.SinkMatch{RuleID: "fs-read", Span: ambigSink, TaintedParameter: "{a b}", TaintTrace: []model.Location{ambigParam}},
		opengrep.SinkMatch{RuleID: "fs-read", Span: sliceSink, TaintedParameter: "req", TaintTrace: []model.Location{reqParam, sliceVar}},
		opengrep.SinkMatch{RuleID: "fs-read", Span: urlSink, TaintedParameter: "req", TaintTrace: []model.Location{reqParam, urlVar}},
	)
	clean(t, r)
	want := map[string]struct{ rule, param string }{
		"res:ts:res.ts:doc://{path}": {"fs-read", "path"},
		"res:ts:res.ts:db://{table}": {"sql-query", "table"},
		"res:ts:res.ts:log://{name}": {"fs-read", "name"},
		"res:ts:res.ts:slice://a":    {"fs-read", "uri"},
		"res:ts:res.ts:url://b":      {"fs-read", "uri"},
	}
	if len(r.Matches) != len(want) {
		t.Fatalf("matches = %+v, want %d", r.Matches, len(want))
	}
	for _, m := range r.Matches {
		w, ok := want[m.SurfaceID]
		if !ok || m.RuleID != w.rule || m.TaintedParameter != w.param || m.ToolID != "" {
			t.Fatalf("unexpected match %+v", m)
		}
		delete(want, m.SurfaceID)
	}
}

func TestTSLowLevelRequestArgsForwarding(t *testing.T) {
	const file = "dispatch.ts"
	src := lowSetup + `import * as path from "node:path";
s.setRequestHandler(types.CallToolRequestSchema, req => {
  if (req.params.name === "destruct") {
    const { filePath } = req.params.arguments;
    return loadWithCtx("ctx", { target: filePath });
  }
  if (req.params.name === "alias") {
    const p = req.params.arguments.filePath;
    return load(p);
  }
  if (req.params.name === "sub") {
    return load(req.params.arguments["filePath"]);
  }
  if (req.params.name === "whole") {
    return loadObj(req.params.arguments);
  }
});
s.setRequestHandler(types.ListToolsRequestSchema, () => ({ tools: [
  { name: "destruct", inputSchema: { type: "object", properties: { filePath: { type: "string" } } } },
  { name: "alias", inputSchema: { type: "object", properties: { filePath: { type: "string" } } } },
  { name: "sub", inputSchema: { type: "object", properties: { filePath: { type: "string" } } } },
  { name: "whole", inputSchema: { type: "object", properties: { filePath: { type: "string" } } } },
] }));
function load(p: string) { return read(p.replace(p, p)); }
function loadObj({ filePath }: { filePath: string }) {
  return read(filePath);
}
function loadWithCtx(ctx: string, { target }: { target: string }) {
  const full = path.join("/root", target);
  return read(full);
}
`
	loadParam := sourceSpan(t, file, src, "function load(p: string)", "p: string")
	loadSink := sourceSpan(t, file, src, "read(p.replace(p, p))", "p.replace(p, p)")
	objParam := sourceSpan(t, file, src, "function loadObj(", "{ filePath }: { filePath: string }")
	objSink := sourceSpan(t, file, src, "return read(filePath);", "filePath")
	ctxParam := sourceSpan(t, file, src, "function loadWithCtx(", "{ target }: { target: string }")
	ctxFull := sourceSpan(t, file, src, `const full = path.join("/root", target);`, "full")
	ctxSink := sourceSpan(t, file, src, "return read(full);", "full")

	r := scan(t, map[string]string{file: src},
		opengrep.SinkMatch{RuleID: "fs-read", Span: loadSink, TaintedParameter: "p", TaintTrace: []model.Location{loadParam}},
		opengrep.SinkMatch{RuleID: "fs-read", Span: objSink, TaintedParameter: "{filePath}", TaintTrace: []model.Location{objParam}},
		opengrep.SinkMatch{RuleID: "fs-read", Span: ctxSink, TaintedParameter: "{target}", TaintTrace: []model.Location{ctxParam, ctxFull}},
	)
	clean(t, r)
	if len(r.CrossFileHelperCalls) != 0 {
		t.Fatalf("unexpected helper limits on parameter method call: %+v", r.CrossFileHelperCalls)
	}
	want := map[string]bool{
		"ts:dispatch.ts:destruct": true,
		"ts:dispatch.ts:alias":    true,
		"ts:dispatch.ts:sub":      true,
		"ts:dispatch.ts:whole":    true,
	}
	if len(r.Matches) != len(want) {
		t.Fatalf("matches = %+v", r.Matches)
	}
	for _, m := range r.Matches {
		if !want[m.SurfaceID] || m.TaintedParameter != "filePath" {
			t.Fatalf("unexpected match %+v", m)
		}
		delete(want, m.SurfaceID)
	}
}

func TestTSInterfileFallbackAndDedup(t *testing.T) {
	entrySrc := setup + `import { readFile } from "./helper";
s.registerTool("transformed", { inputSchema: { path: z.string() } }, ({ path }) => {
  return readFile(` + "`/base/${path}`" + `);
});
s.registerTool("direct", { inputSchema: { path: z.string() } }, ({ path }) => {
  return readFile(path);
});
function unrelated({ path }) {
  return readFile(` + "`/base/${path}`" + `);
}
`
	helperSrc := `import * as fs from "node:fs";
import * as path from "node:path";
export function readFile(p: string) {
  const full = path.join("/root", p);
  return fs.readFileSync(full, "utf8");
}
`
	sink := sourceSpan(t, "helper.ts", helperSrc, `fs.readFileSync(full, "utf8")`, "full")
	helperParam := sourceSpan(t, "helper.ts", helperSrc, "readFile(p: string)", "p: string")
	helperFull := sourceSpan(t, "helper.ts", helperSrc, `const full = path.join("/root", p);`, "full")
	transParam := sourceSpan(t, "entry.ts", entrySrc, `"transformed"`, "{ path }")
	transCall := sourceSpan(t, "entry.ts", entrySrc, "readFile(`/base/${path}`)", "readFile")
	directParam := sourceSpan(t, "entry.ts", entrySrc, `"direct"`, "{ path }")
	directCall := sourceSpan(t, "entry.ts", entrySrc, "readFile(path)", "readFile")
	unrelParam := sourceSpan(t, "entry.ts", entrySrc, "function unrelated", "{ path }")
	unrelCallLine := strings.LastIndex(entrySrc, "readFile(`/base/${path}`)")
	unrelStartLine := 1 + strings.Count(entrySrc[:unrelCallLine], "\n")
	unrelCol := unrelCallLine - strings.LastIndex(entrySrc[:unrelCallLine], "\n")
	unrelCall := model.Location{Path: "entry.ts", StartLine: unrelStartLine, EndLine: unrelStartLine, StartColumn: unrelCol, EndColumn: unrelCol + len("readFile")}

	r := scan(t, map[string]string{"entry.ts": entrySrc, "helper.ts": helperSrc},
		opengrep.SinkMatch{RuleID: "fs-read", Span: sink, TaintedParameter: "p", TaintTrace: []model.Location{helperParam, helperFull}},
		opengrep.SinkMatch{RuleID: "fs-read", Span: sink, TaintedParameter: "{path}", TaintTrace: []model.Location{transParam, transCall, helperFull}},
		opengrep.SinkMatch{RuleID: "fs-read", Span: sink, TaintedParameter: "{path}", TaintTrace: []model.Location{directParam, directCall, helperFull}},
		opengrep.SinkMatch{RuleID: "fs-read", Span: sink, TaintedParameter: "{path}", TaintTrace: []model.Location{unrelParam, unrelCall, helperFull}},
	)
	clean(t, r)
	if len(r.Matches) != 2 {
		t.Fatalf("matches = %+v, want 2", r.Matches)
	}
	bySurface := make(map[string]opengrep.SinkMatch, 2)
	for _, m := range r.Matches {
		bySurface[m.SurfaceID] = m
	}
	trans := bySurface["ts:entry.ts:transformed"]
	if trans.TaintedParameter != "path" || trans.NormalizedCallee != "node:fs.readFileSync" || trans.Span != sink || !trans.InterfileAttributed {
		t.Fatalf("transformed interfile match = %+v", trans)
	}
	direct := bySurface["ts:entry.ts:direct"]
	if direct.TaintedParameter != "path" || direct.NormalizedCallee != "node:fs.readFileSync" || len(direct.CallChain) == 0 || direct.InterfileAttributed {
		t.Fatalf("direct deduped match = %+v", direct)
	}
}
