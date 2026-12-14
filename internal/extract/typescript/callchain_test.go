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

func TestTSCrossFileClassFetcherPropagation(t *testing.T) {
	files := map[string]string{
		"server.ts": setup + `import { ApiClient, sharedApi } from "./barrel";

const modClient = new ApiClient();

class Service {
  private http: ApiClient;
  private mutated: ApiClient;
  private condMutated: ApiClient;
  private arrowMutated: ApiClient;

  constructor(flag?: boolean) {
    this.http = new ApiClient();
    this.mutated = new ApiClient();
    this.condMutated = new ApiClient();
    if (flag) {
      this.condMutated = {} as any;
    }
    this.arrowMutated = new ApiClient();
  }

  viaField({ url }: { url: string }) {
    return this.http.fetch(url);
  }

  viaMutatedField({ url }: { url: string }) {
    return this.mutated.fetch(url);
  }

  viaCondMutatedField({ url }: { url: string }) {
    return this.condMutated.fetch(url);
  }

  viaArrowMutatedField({ url }: { url: string }) {
    return this.arrowMutated.fetch(url);
  }

  reset(other: any) {
    this.mutated = other;
  }

  resetArrow = (other: any) => {
    this.arrowMutated = other;
  };

  register() {
    s.registerTool("viaField", { inputSchema: { url: z.string() } }, this.viaField.bind(this));
    s.registerTool("viaMutatedField", { inputSchema: { url: z.string() } }, this.viaMutatedField.bind(this));
    s.registerTool("viaCondMutatedField", { inputSchema: { url: z.string() } }, this.viaCondMutatedField.bind(this));
    s.registerTool("viaArrowMutatedField", { inputSchema: { url: z.string() } }, this.viaArrowMutatedField.bind(this));
  }
}

s.tool("viaLocal", { url: z.string() }, ({ url }) => {
  const api = new ApiClient();
  return api.fetch(url);
});

s.tool("viaModule", { url: z.string() }, ({ url }) => modClient.fetch(url));

s.tool("viaSingleton", { url: z.string() }, ({ url }) => sharedApi.fetch(url));

s.tool("viaMutatedLocal", { url: z.string(), other: z.string() }, ({ url, other }) => {
  let api: any = new ApiClient();
  api = other;
  return api.fetch(url);
});

s.tool("viaGuarded", { url: z.string() }, ({ url }) => {
  if (new URL(url).hostname !== "fixture.invalid") return;
  return modClient.fetch(url);
});
`,
		"barrel.ts": `export { ApiClient, sharedApi } from "./client";
`,
		"client.ts": `import { Transport } from "./transport";

export class ApiClient {
  private transport = new Transport();

  fetch(target: string) {
    return this.transport.send(target);
  }
}

export const sharedApi = new ApiClient();
`,
		"transport.ts": `export class Transport {
  send(endpoint: string) {
    return fetch(endpoint);
  }
}
`,
	}
	sink := sourceSpan(t, "transport.ts", files["transport.ts"], "return fetch(endpoint);", "endpoint")
	hits := []opengrep.SinkMatch{
		{RuleID: "ssrf-url", Span: sink, TaintedParameter: "endpoint"},
		{RuleID: "ssrf-redirect-bypass", Span: sink, TaintedParameter: "endpoint"},
	}
	r := scan(t, files, hits...)
	clean(t, r)
	wantTools := map[string]string{
		"ts:server.ts:viaField":     "viaField(url)",
		"ts:server.ts:viaLocal":     "viaLocal(url)",
		"ts:server.ts:viaModule":    "viaModule(url)",
		"ts:server.ts:viaSingleton": "viaSingleton(url)",
	}
	seen := make(map[string]map[string]bool)
	for _, m := range r.Matches {
		entryLabel, ok := wantTools[m.SurfaceID]
		if !ok {
			t.Fatalf("unexpected match on %s (mutated or guarded should not propagate): %+v", m.SurfaceID, m)
		}
		wantChain := []string{entryLabel, "client.ts:ApiClient.fetch(target)", "transport.ts:Transport.send(endpoint)", "fetch"}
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

func TestTSCrossFileClassCycleBounded(t *testing.T) {
	files := map[string]string{
		"server.ts": setup + `import { ClientA } from "./a";
s.tool("fetch", { url: z.string() }, ({ url }) => new ClientA().go(url));
`,
		"a.ts": `import { ClientB } from "./b";
export class ClientA {
  go(target: string) {
    return new ClientB().go(target);
  }
}
`,
		"b.ts": `import { ClientA } from "./a";
export class ClientB {
  go(target: string) {
    new ClientA().go(target);
    return fetch(target);
  }
}
`,
	}
	sink := sourceSpan(t, "b.ts", files["b.ts"], "return fetch(target);", "target")
	r := scan(t, files, opengrep.SinkMatch{RuleID: "ssrf-url", Span: sink, TaintedParameter: "target"})
	clean(t, r)
	if len(r.Matches) != 1 || len(r.CrossFileHelperCalls) != 0 {
		t.Fatalf("matches = %+v, limits = %+v, want 1 match and 0 limits", r.Matches, r.CrossFileHelperCalls)
	}
	want := []string{"fetch(url)", "a.ts:ClientA.go(target)", "b.ts:ClientB.go(target)", "fetch"}
	if !slices.Equal(r.Matches[0].CallChain, want) {
		t.Fatalf("chain = %v, want %v", r.Matches[0].CallChain, want)
	}
}

func TestTSCrossFileClassDepthCap(t *testing.T) {
	files := map[string]string{
		"server.ts": setup + `import { C1 } from "./c1";
s.tool("deep", { url: z.string() }, ({ url }) => new C1().go(url));
`,
		"c1.ts": `import { C2 } from "./c2";
export class C1 { go(target: string) { return new C2().go(target); } }
`,
		"c2.ts": `import { C3 } from "./c3";
export class C2 { go(target: string) { return new C3().go(target); } }
`,
		"c3.ts": `import { C4 } from "./c4";
export class C3 { go(target: string) { return new C4().go(target); } }
`,
		"c4.ts": `import { C5 } from "./c5";
export class C4 { go(target: string) { return new C5().go(target); } }
`,
		"c5.ts": `export class C5 {
  go(target: string) {
    return fetch(target);
  }
}
`,
	}
	sink := sourceSpan(t, "c5.ts", files["c5.ts"], "return fetch(target);", "target")
	r := scan(t, files, opengrep.SinkMatch{RuleID: "ssrf-url", Span: sink, TaintedParameter: "target"})
	clean(t, r)
	if len(r.Matches) != 0 {
		t.Fatalf("expected depth-5 class chain to stop at depth 4, got %+v", r.Matches)
	}
	if !slices.Contains(r.CrossFileHelperCalls, model.HelperCall{ToolID: "ts:server.ts:deep", CalleeModule: "c5.ts"}) {
		t.Fatalf("expected depth limit recorded for c5.ts, got %+v", r.CrossFileHelperCalls)
	}
}

func TestTSIPGuardedCallChain(t *testing.T) {
	files := map[string]string{
		"server.ts": setup + `import * as dns from "node:dns/promises";
import { BlockList, isIPv6 } from "node:net";
import ipaddr from "ipaddr.js";
import { HttpClient } from "./client";

const v4Block = new BlockList();
v4Block.addSubnet("127.0.0.0", 8);
v4Block.addSubnet("10.0.0.0", 8);
v4Block.addSubnet("172.16.0.0", 12);
v4Block.addSubnet("192.168.0.0", 16);
v4Block.addSubnet("169.254.0.0", 16);
v4Block.addSubnet("0.0.0.0", 8);

const dualBlock = new BlockList();
dualBlock.addSubnet("127.0.0.0", 8, "ipv4");
dualBlock.addSubnet("10.0.0.0", 8, "ipv4");
dualBlock.addSubnet("172.16.0.0", 12, "ipv4");
dualBlock.addSubnet("192.168.0.0", 16, "ipv4");
dualBlock.addSubnet("169.254.0.0", 16, "ipv4");
dualBlock.addAddress("0.0.0.0", "ipv4");
dualBlock.addAddress("::1", "ipv6");
dualBlock.addAddress("::", "ipv6");
dualBlock.addSubnet("fc00::", 7, "ipv6");
dualBlock.addSubnet("fe80::", 10, "ipv6");

const missingUnspecBlock = new BlockList();
missingUnspecBlock.addSubnet("127.0.0.0", 8);
missingUnspecBlock.addSubnet("10.0.0.0", 8);
missingUnspecBlock.addSubnet("172.16.0.0", 12);
missingUnspecBlock.addSubnet("192.168.0.0", 16);
missingUnspecBlock.addSubnet("169.254.0.0", 16);

const incompleteBlock = new BlockList();
incompleteBlock.addSubnet("127.0.0.0", 8);
incompleteBlock.addSubnet("10.0.0.0", 8);

const ALLOWED = ["fixture.invalid"];
const api = new HttpClient();

s.tool("ipaddrToFetchDefault", { url: z.string() }, async ({ url }) => {
  const parsed = new URL(url);
  const { address } = await dns.lookup(parsed.hostname);
  if (ipaddr.process(address).range() !== "unicast") {
    throw new Error("blocked");
  }
  return api.fetchDefault(url);
});

s.tool("ipaddrToFetchManual", { url: z.string() }, async ({ url }) => {
  const parsed = new URL(url);
  const { address } = await dns.lookup(parsed.hostname);
  if (ipaddr.process(address).range() !== "unicast") {
    throw new Error("blocked");
  }
  return api.fetchManual(url);
});

s.tool("ipaddrVarToAxiosDefault", { url: z.string() }, async ({ url }) => {
  const parsed = new URL(url);
  const { address: addr } = await dns.lookup(parsed.hostname);
  const ip = ipaddr.parse(addr);
  if (ip.range() !== "unicast") {
    return;
  }
  return api.axiosDefault(url);
});

s.tool("ipaddrToAxiosSafe", { url: z.string() }, async ({ url }) => {
  const parsed = new URL(url);
  const { address } = await dns.lookup(parsed.hostname);
  if (ipaddr.parse(address).range() !== "unicast") {
    throw new Error("blocked");
  }
  return api.axiosSafe(url);
});

s.tool("ipaddrToThisAxiosSafe", { url: z.string() }, async ({ url }) => {
  const parsed = new URL(url);
  const { address } = await dns.lookup(parsed.hostname);
  if (ipaddr.parse(address).range() !== "unicast") {
    throw new Error("blocked");
  }
  return api.thisAxiosSafe(url);
});

s.tool("ipaddrToUndiciDefault", { url: z.string() }, async ({ url }) => {
  const parsed = new URL(url);
  const { address } = await dns.lookup(parsed.hostname);
  if (ipaddr.parse(address).range() !== "unicast") {
    throw new Error("blocked");
  }
  return api.undiciDefault(url);
});

s.tool("ipaddrToUndiciFollow", { url: z.string() }, async ({ url }) => {
  const parsed = new URL(url);
  const { address } = await dns.lookup(parsed.hostname);
  if (ipaddr.parse(address).range() !== "unicast") {
    throw new Error("blocked");
  }
  return api.undiciFollow(url);
});

s.tool("ipaddrPositiveBranch", { url: z.string() }, async ({ url }) => {
  const parsed = new URL(url);
  const { address } = await dns.lookup(parsed.hostname);
  if (ipaddr.process(address).range() === "unicast") {
    return api.fetchDefault(url);
  }
});

s.tool("blockV4Family4ToManual", { url: z.string() }, async ({ url }) => {
  const parsed = new URL(url);
  const { address } = await dns.lookup(parsed.hostname, { family: 4 });
  if (v4Block.check(address)) {
    throw new Error("blocked");
  }
  return api.fetchManual(url);
});

s.tool("blockV4Family4ToDefault", { url: z.string() }, async ({ url }) => {
  const parsed = new URL(url);
  const { address } = await dns.lookup(parsed.hostname, { family: 4 });
  if (v4Block.check(address)) {
    throw new Error("blocked");
  }
  return api.fetchDefault(url);
});

s.tool("blockDualToManual", { url: z.string() }, async ({ url }) => {
  const parsed = new URL(url);
  const { address, family } = await dns.lookup(parsed.hostname);
  if (dualBlock.check(address, family === 6 ? "ipv6" : "ipv4")) {
    throw new Error("blocked");
  }
  return api.fetchManual(url);
});

s.tool("blockDualIsIPv6ToManual", { url: z.string() }, async ({ url }) => {
  const parsed = new URL(url);
  const { address } = await dns.lookup(parsed.hostname);
  if (dualBlock.check(address, isIPv6(address) ? "ipv6" : "ipv4")) {
    throw new Error("blocked");
  }
  return api.fetchManual(url);
});

s.tool("blockDualSingleArgStillSSRF", { url: z.string() }, async ({ url }) => {
  const parsed = new URL(url);
  const { address } = await dns.lookup(parsed.hostname);
  if (dualBlock.check(address)) {
    throw new Error("blocked");
  }
  return api.fetchManual(url);
});

s.tool("blockDualHardcodedV4StillSSRF", { url: z.string() }, async ({ url }) => {
  const parsed = new URL(url);
  const { address } = await dns.lookup(parsed.hostname);
  if (dualBlock.check(address, "ipv4")) {
    throw new Error("blocked");
  }
  return api.fetchManual(url);
});

s.tool("blockV4WrongFamilyArgStillSSRF", { url: z.string() }, async ({ url }) => {
  const parsed = new URL(url);
  const { address } = await dns.lookup(parsed.hostname, { family: 4 });
  if (v4Block.check(address, "ipv6")) {
    throw new Error("blocked");
  }
  return api.fetchManual(url);
});

s.tool("blockMissingUnspecStillSSRF", { url: z.string() }, async ({ url }) => {
  const parsed = new URL(url);
  const { address } = await dns.lookup(parsed.hostname, { family: 4 });
  if (missingUnspecBlock.check(address)) {
    throw new Error("blocked");
  }
  return api.fetchManual(url);
});

s.tool("blockV4WithoutFamily4StillSSRF", { url: z.string() }, async ({ url }) => {
  const parsed = new URL(url);
  const { address, family } = await dns.lookup(parsed.hostname);
  if (v4Block.check(address, family === 6 ? "ipv6" : "ipv4")) {
    throw new Error("blocked");
  }
  return api.fetchManual(url);
});

s.tool("blockIncompleteStillSSRF", { url: z.string() }, async ({ url }) => {
  const parsed = new URL(url);
  const { address } = await dns.lookup(parsed.hostname, { family: 4 });
  if (incompleteBlock.check(address)) {
    throw new Error("blocked");
  }
  return api.fetchManual(url);
});

s.tool("literalAllowlistBlocksAll", { url: z.string() }, async ({ url }) => {
  const parsed = new URL(url);
  if (!ALLOWED.includes(parsed.hostname)) {
    throw new Error("blocked");
  }
  return api.fetchDefault(url);
});
`,
		"client.ts": `import axios from "axios";
import * as undici from "undici";

const defaultAx = axios.create({ timeout: 5000 });
const safeAx = axios.create({ maxRedirects: 0 });

export class HttpClient {
  private http = axios.create({ maxRedirects: 0 });

  fetchDefault(target: string) {
    return fetch(target);
  }

  fetchManual(target: string) {
    return fetch(target, { redirect: "manual" });
  }

  axiosDefault(target: string) {
    return defaultAx.get(target);
  }

  axiosSafe(target: string) {
    return safeAx.get(target);
  }

  thisAxiosSafe(target: string) {
    return this.http.get(target);
  }

  undiciDefault(target: string) {
    return undici.request(target);
  }

  undiciFollow(target: string) {
    return undici.request(target, { maxRedirections: 5 });
  }
}
`,
	}
	hits := []opengrep.SinkMatch{
		{RuleID: "ssrf-url", Span: sourceSpan(t, "client.ts", files["client.ts"], "return fetch(target);", "target"), TaintedParameter: "target"},
		{RuleID: "ssrf-url", Span: sourceSpan(t, "client.ts", files["client.ts"], `redirect: "manual"`, "target"), TaintedParameter: "target"},
		{RuleID: "ssrf-url", Span: sourceSpan(t, "client.ts", files["client.ts"], "return defaultAx.get(target);", "target"), TaintedParameter: "target"},
		{RuleID: "ssrf-url", Span: sourceSpan(t, "client.ts", files["client.ts"], "return safeAx.get(target);", "target"), TaintedParameter: "target"},
		{RuleID: "ssrf-url", Span: sourceSpan(t, "client.ts", files["client.ts"], "return this.http.get(target);", "target"), TaintedParameter: "target"},
		{RuleID: "ssrf-url", Span: sourceSpan(t, "client.ts", files["client.ts"], "return undici.request(target);", "target"), TaintedParameter: "target"},
		{RuleID: "ssrf-url", Span: sourceSpan(t, "client.ts", files["client.ts"], "maxRedirections: 5", "target"), TaintedParameter: "target"},
	}
	r := scan(t, files, hits...)
	clean(t, r)
	want := map[string]string{
		"ts:server.ts:ipaddrToFetchDefault":           "ssrf-redirect-bypass",
		"ts:server.ts:ipaddrVarToAxiosDefault":        "ssrf-redirect-bypass",
		"ts:server.ts:ipaddrToUndiciFollow":           "ssrf-redirect-bypass",
		"ts:server.ts:ipaddrPositiveBranch":           "ssrf-redirect-bypass",
		"ts:server.ts:blockV4Family4ToDefault":        "ssrf-redirect-bypass",
		"ts:server.ts:blockDualSingleArgStillSSRF":    "ssrf-url",
		"ts:server.ts:blockDualHardcodedV4StillSSRF":  "ssrf-url",
		"ts:server.ts:blockV4WrongFamilyArgStillSSRF": "ssrf-url",
		"ts:server.ts:blockMissingUnspecStillSSRF":    "ssrf-url",
		"ts:server.ts:blockV4WithoutFamily4StillSSRF": "ssrf-url",
		"ts:server.ts:blockIncompleteStillSSRF":       "ssrf-url",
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
			RuleID: "ssrf-url", Span: sourceSpan(t, "client.ts", files["client.ts"], `redirect: "manual"`, "target"), TaintedParameter: "{ url }",
			TaintTrace: []model.Location{
				sourceSpan(t, "server.ts", files["server.ts"], `s.tool("ipaddrToFetchManual"`, "{ url }"),
				sourceSpan(t, "server.ts", files["server.ts"], `return api.fetchManual(url);`, "url"),
			},
		},
		opengrep.SinkMatch{
			RuleID: "ssrf-url", Span: sourceSpan(t, "client.ts", files["client.ts"], "return fetch(target);", "target"), TaintedParameter: "{ url }",
			TaintTrace: []model.Location{
				sourceSpan(t, "server.ts", files["server.ts"], `s.tool("ipaddrToFetchDefault"`, "{ url }"),
				sourceSpan(t, "server.ts", files["server.ts"], `return api.fetchDefault(url);`, "url"),
			},
		},
	)
	ri := scan(t, files, interfileHits...)
	clean(t, ri)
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

func TestTSIPGuardAdversarialCases(t *testing.T) {
	files := map[string]string{
		"server.ts": setup + `import * as dns from "node:dns/promises";
import { BlockList } from "node:net";
import ipaddr from "ipaddr.js";
import { HttpClient, midIpGuardManual, midIpGuardDefault } from "./client";

const condBlock = new BlockList();
condBlock.addSubnet("127.0.0.0", 8);
condBlock.addSubnet("10.0.0.0", 8);
condBlock.addSubnet("172.16.0.0", 12);
condBlock.addSubnet("192.168.0.0", 16);
condBlock.addSubnet("0.0.0.0", 8);
if (process.env.STRICT) {
  condBlock.addSubnet("169.254.0.0", 16);
}

const afterBlock = new BlockList();
afterBlock.addSubnet("127.0.0.0", 8);
afterBlock.addSubnet("10.0.0.0", 8);
afterBlock.addSubnet("172.16.0.0", 12);
afterBlock.addSubnet("192.168.0.0", 16);
afterBlock.addSubnet("0.0.0.0", 8);

const api = new HttpClient();

s.tool("condBlockStillSSRF", { url: z.string() }, async ({ url }) => {
  const parsed = new URL(url);
  const { address } = await dns.lookup(parsed.hostname, { family: 4 });
  if (condBlock.check(address)) {
    throw new Error("blocked");
  }
  return api.fetchManual(url);
});

s.tool("afterBlockStillSSRF", { url: z.string() }, async ({ url }) => {
  const parsed = new URL(url);
  const { address } = await dns.lookup(parsed.hostname, { family: 4 });
  if (afterBlock.check(address)) {
    throw new Error("blocked");
  }
  return api.fetchManual(url);
});

afterBlock.addSubnet("169.254.0.0", 16);

s.tool("mutatedOptsFamilyStillSSRF", { url: z.string() }, async ({ url }) => {
  const opts = { family: 4 };
  opts.family = 0;
  const parsed = new URL(url);
  const { address } = await dns.lookup(parsed.hostname, opts);
  if (afterBlock.check(address)) {
    throw new Error("blocked");
  }
  return api.fetchManual(url);
});

s.tool("midGuardMutateStillSSRF", { url: z.string(), other: z.string() }, async ({ url, other }) => {
  const parsed = new URL(url);
  const _ = (url = other);
  const { address } = await dns.lookup(parsed.hostname);
  if (ipaddr.process(address).range() !== "unicast") {
    throw new Error("blocked");
  }
  return api.fetchManual(url);
});

s.tool("dnsResPropMutateStillSSRF", { url: z.string() }, async ({ url }) => {
  const parsed = new URL(url);
  const res = await dns.lookup(parsed.hostname);
  const _ = (res.address = "8.8.8.8");
  if (ipaddr.process(res.address).range() !== "unicast") {
    throw new Error("blocked");
  }
  return api.fetchManual(url);
});

s.tool("commentPaddedReassignStillSSRF", { url: z.string(), other: z.string() }, async ({ url, other }) => {
  const parsed = new URL(url);
  const { address } = await dns.lookup(parsed.hostname);
  if (ipaddr.process(address).range() === "unicast") {
    url = other;
    // c1
    // c2
    // c3
    // c4
    // c5
    // c6
    // c7
    // c8
    // c9
    // c10
    return api.fetchManual(url);
  }
});

s.tool("destructureReassignStillSSRF", { url: z.string(), other: z.string() }, async ({ url, other }) => {
  const parsed = new URL(url);
  const { address } = await dns.lookup(parsed.hostname);
  if (ipaddr.process(address).range() === "unicast") {
    ({ url } = { url: other });
    return api.fetchManual(url);
  }
});

s.tool("siblingArgMutateStillSSRF", { url: z.string(), other: z.string() }, async ({ url, other }) => {
  const parsed = new URL(url);
  const { address } = await dns.lookup(parsed.hostname);
  if (ipaddr.process(address).range() !== "unicast") {
    throw new Error("blocked");
  }
  return api.fetchManualTwo((url = other), url);
});

s.tool("mutatedFetchOptsRedir", { url: z.string() }, async ({ url }) => {
  const parsed = new URL(url);
  const { address } = await dns.lookup(parsed.hostname);
  if (ipaddr.process(address).range() !== "unicast") {
    throw new Error("blocked");
  }
  return api.fetchMutatedOpts(url);
});

s.tool("axiosPostBodyNotConfig", { url: z.string() }, async ({ url }) => {
  const parsed = new URL(url);
  const { address } = await dns.lookup(parsed.hostname);
  if (ipaddr.process(address).range() !== "unicast") {
    throw new Error("blocked");
  }
  return api.axiosPostBody(url);
});

s.tool("superagentOverrideRedir", { url: z.string() }, async ({ url }) => {
  const parsed = new URL(url);
  const { address } = await dns.lookup(parsed.hostname);
  if (ipaddr.process(address).range() !== "unicast") {
    throw new Error("blocked");
  }
  return api.superagentOverride(url);
});

s.tool("letAxiosFailClosed", { url: z.string() }, async ({ url }) => {
  const parsed = new URL(url);
  const { address } = await dns.lookup(parsed.hostname);
  if (ipaddr.process(address).range() !== "unicast") {
    throw new Error("blocked");
  }
  return api.letAxios(url);
});

s.tool("namedOfetchManualSafe", { url: z.string() }, async ({ url }) => {
  const parsed = new URL(url);
  const { address } = await dns.lookup(parsed.hostname);
  if (ipaddr.process(address).range() !== "unicast") {
    throw new Error("blocked");
  }
  return api.ofetchManual(url);
});

s.tool("interfileMultiArgSafe", { url: z.string() }, async ({ url }) => {
  const parsed = new URL(url);
  const { address } = await dns.lookup(parsed.hostname);
  if (ipaddr.process(address).range() !== "unicast") {
    throw new Error("blocked");
  }
  return api.fetchManualTwo("token", url);
});

s.tool("interfileObjArgSafe", { url: z.string() }, async ({ url }) => {
  const parsed = new URL(url);
  const { address } = await dns.lookup(parsed.hostname);
  if (ipaddr.process(address).range() !== "unicast") {
    throw new Error("blocked");
  }
  return api.fetchManualObj({ url });
});

s.tool("multihopMidManualSafe", { url: z.string() }, async ({ url }) => {
  return midIpGuardManual(url);
});

s.tool("multihopMidDefaultRedir", { url: z.string() }, async ({ url }) => {
  return midIpGuardDefault(url);
});
`,
		"client.ts": `import * as dns from "node:dns/promises";
import axios from "axios";
import ipaddr from "ipaddr.js";
import { ofetch } from "ofetch";
import superagent from "superagent";

const ofetchSafe = ofetch.create({ redirect: "manual" });

export class HttpClient {
  fetchDefault(target: string) {
    return fetch(target);
  }

  fetchManual(target: string) {
    return fetch(target, { redirect: "manual" });
  }

  fetchManualTwo(_tok: string, target: string) {
    return fetch(target, { redirect: "manual" });
  }

  fetchManualObj(opts: { url: string }) {
    return fetch(opts.url, { redirect: "manual" });
  }

  fetchMutatedOpts(target: string) {
    const reqOpts: any = { redirect: "manual" };
    reqOpts.redirect = "follow";
    return fetch(target, reqOpts);
  }

  axiosPostBody(target: string) {
    return axios.post(target, { maxRedirects: 0 });
  }

  superagentOverride(target: string) {
    return superagent.get(target).redirects(0).redirects(5);
  }

  letAxios(target: string) {
    let client = axios.create();
    return client.get(target);
  }

  ofetchManual(target: string) {
    return ofetchSafe(target);
  }
}

const innerApi = new HttpClient();

export async function midIpGuardManual(u: string) {
  const parsed = new URL(u);
  const { address } = await dns.lookup(parsed.hostname);
  if (ipaddr.process(address).range() !== "unicast") {
    throw new Error("blocked");
  }
  return innerApi.fetchManual(u);
}

export async function midIpGuardDefault(u: string) {
  const parsed = new URL(u);
  const { address } = await dns.lookup(parsed.hostname);
  if (ipaddr.process(address).range() !== "unicast") {
    throw new Error("blocked");
  }
  return innerApi.fetchDefault(u);
}
`,
	}
	manualSpan := sourceSpan(t, "client.ts", files["client.ts"], `return fetch(target, { redirect: "manual" });`, "target")
	// Locate second fetchManualTwo span explicitly.
	var manualTwoSpan model.Location
	for i, line := range strings.Split(files["client.ts"], "\n") {
		if strings.Contains(line, `fetchManualTwo`) {
			nextLine := strings.Split(files["client.ts"], "\n")[i+1]
			col := strings.Index(nextLine, "target")
			manualTwoSpan = model.Location{Path: "client.ts", StartLine: i + 2, EndLine: i + 2, StartColumn: col + 1, EndColumn: col + 7}
			break
		}
	}
	manualObjSpan := sourceSpan(t, "client.ts", files["client.ts"], `return fetch(opts.url, { redirect: "manual" });`, "opts.url")
	defaultSpan := sourceSpan(t, "client.ts", files["client.ts"], `return fetch(target);`, "target")

	hits := []opengrep.SinkMatch{
		{RuleID: "ssrf-url", Span: defaultSpan, TaintedParameter: "target"},
		{RuleID: "ssrf-url", Span: manualSpan, TaintedParameter: "target"},
		{RuleID: "ssrf-url", Span: manualTwoSpan, TaintedParameter: "target"},
		{RuleID: "ssrf-url", Span: manualObjSpan, TaintedParameter: "opts"},
		{RuleID: "ssrf-url", Span: sourceSpan(t, "client.ts", files["client.ts"], `return fetch(target, reqOpts);`, "target"), TaintedParameter: "target"},
		{RuleID: "ssrf-url", Span: sourceSpan(t, "client.ts", files["client.ts"], `return axios.post(target, { maxRedirects: 0 });`, "target"), TaintedParameter: "target"},
		{RuleID: "ssrf-url", Span: sourceSpan(t, "client.ts", files["client.ts"], `return superagent.get(target)`, "target"), TaintedParameter: "target"},
		{RuleID: "ssrf-url", Span: sourceSpan(t, "client.ts", files["client.ts"], `return client.get(target);`, "target"), TaintedParameter: "target"},
		{RuleID: "ssrf-url", Span: sourceSpan(t, "client.ts", files["client.ts"], `return ofetchSafe(target);`, "target"), TaintedParameter: "target"},
		// Interfile traces for multi-arg, object-arg, and multi-hop intermediate guards.
		{
			RuleID: "ssrf-url", Span: manualTwoSpan, TaintedParameter: "{ url }",
			TaintTrace: []model.Location{
				sourceSpan(t, "server.ts", files["server.ts"], `s.tool("interfileMultiArgSafe"`, "{ url }"),
				sourceSpan(t, "server.ts", files["server.ts"], `return api.fetchManualTwo("token", url);`, "url"),
			},
		},
		{
			RuleID: "ssrf-url", Span: manualObjSpan, TaintedParameter: "{ url }",
			TaintTrace: []model.Location{
				sourceSpan(t, "server.ts", files["server.ts"], `s.tool("interfileObjArgSafe"`, "{ url }"),
				sourceSpan(t, "server.ts", files["server.ts"], `return api.fetchManualObj({ url });`, "url"),
			},
		},
		{
			RuleID: "ssrf-url", Span: manualSpan, TaintedParameter: "{ url }",
			TaintTrace: []model.Location{
				sourceSpan(t, "server.ts", files["server.ts"], `s.tool("multihopMidManualSafe"`, "{ url }"),
				sourceSpan(t, "server.ts", files["server.ts"], `return midIpGuardManual(url);`, "url"),
				sourceSpan(t, "client.ts", files["client.ts"], `return innerApi.fetchManual(u);`, "(u)"),
			},
		},
		{
			RuleID: "ssrf-url", Span: defaultSpan, TaintedParameter: "{ url }",
			TaintTrace: []model.Location{
				sourceSpan(t, "server.ts", files["server.ts"], `s.tool("multihopMidDefaultRedir"`, "{ url }"),
				sourceSpan(t, "server.ts", files["server.ts"], `return midIpGuardDefault(url);`, "url"),
				sourceSpan(t, "client.ts", files["client.ts"], `return innerApi.fetchDefault(u);`, "(u)"),
			},
		},
	}

	r := scan(t, files, hits...)
	clean(t, r)
	want := map[string]string{
		"ts:server.ts:condBlockStillSSRF":             "ssrf-url",
		"ts:server.ts:afterBlockStillSSRF":            "ssrf-url",
		"ts:server.ts:mutatedOptsFamilyStillSSRF":     "ssrf-url",
		"ts:server.ts:midGuardMutateStillSSRF":        "ssrf-url",
		"ts:server.ts:dnsResPropMutateStillSSRF":      "ssrf-url",
		"ts:server.ts:commentPaddedReassignStillSSRF": "ssrf-url",
		"ts:server.ts:destructureReassignStillSSRF":   "ssrf-url",
		"ts:server.ts:siblingArgMutateStillSSRF":      "ssrf-url",
		"ts:server.ts:mutatedFetchOptsRedir":          "ssrf-redirect-bypass",
		"ts:server.ts:axiosPostBodyNotConfig":         "ssrf-redirect-bypass",
		"ts:server.ts:superagentOverrideRedir":        "ssrf-redirect-bypass",
		"ts:server.ts:letAxiosFailClosed":             "ssrf-redirect-bypass",
		"ts:server.ts:multihopMidDefaultRedir":        "ssrf-redirect-bypass",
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

func TestTSStaticMethodPropagation(t *testing.T) {
	files := map[string]string{
		"server.ts": setup + `import { ApiClient } from "./barrel";
import * as clientMod from "./client";
import DefaultClient from "./default_client";

class LocalStatic {
  static fetch(target: string) {
    return fetch(target);
  }
  static fetchArrow = (target: string) => {
    return fetch(target);
  };
  static viaThis(target: string) {
    return this.fetch(target);
  }
  static mutatedArrow = (target: string) => {
    return fetch(target);
  };
  static reset(other: any) {
    this.mutatedArrow = other;
  }
  instanceOnly(target: string) {
    return fetch(target);
  }
}

s.tool("sameFileStatic", { url: z.string() }, ({ url }) => LocalStatic.fetch(url));
s.tool("sameFileStaticArrow", { url: z.string() }, ({ url }) => LocalStatic.fetchArrow(url));
s.tool("sameFileStaticThis", { url: z.string() }, ({ url }) => LocalStatic.viaThis(url));
s.tool("sameFileForwardStatic", { url: z.string() }, ({ url }) => ForwardStatic.fetch(url));
s.tool("crossFileBarrelStatic", { url: z.string() }, ({ url }) => ApiClient.fetch(url));
s.tool("crossFileNamespaceStatic", { url: z.string() }, ({ url }) => clientMod.ApiClient.fetch(url));
s.tool("crossFileDefaultStatic", { url: z.string() }, ({ url }) => DefaultClient.fetch(url));
s.tool("sameNameStaticHits", { url: z.string() }, ({ url }) => ApiClient.dualStaticVuln(url));
s.tool("sameNameInstanceClean", { url: z.string() }, ({ url }) => new ApiClient().dualStaticVuln(url));
s.tool("sameNameInstanceHits", { url: z.string() }, ({ url }) => new ApiClient().dualInstanceVuln(url));
s.tool("sameNameStaticClean", { url: z.string() }, ({ url }) => ApiClient.dualInstanceVuln(url));

// Negative controls: wrong receiver kind, mutated binding/field, or allowlist guard.
s.tool("classCallsInstanceOnly", { url: z.string() }, ({ url }) => LocalStatic.instanceOnly(url));
s.tool("instanceCallsStaticOnly", { url: z.string() }, ({ url }) => (new LocalStatic() as any).fetch(url));
s.tool("mutatedStaticArrow", { url: z.string() }, ({ url }) => LocalStatic.mutatedArrow(url));
s.tool("mutatedClassAlias", { url: z.string(), other: z.string() }, ({ url, other }) => {
  let cls: any = ApiClient;
  cls = other;
  return cls.fetch(url);
});
s.tool("guardedStatic", { url: z.string() }, ({ url }) => {
  if (new URL(url).hostname !== "fixture.invalid") return;
  return ApiClient.fetch(url);
});

class ForwardStatic {
  static fetch(target: string) {
    return fetch(target);
  }
}
`,
		"barrel.ts": `export { ApiClient } from "./client";
`,
		"client.ts": `import { Transport } from "./transport";

export class ApiClient {
  static fetch(target: string) {
    return Transport.send(target);
  }

  static dualStaticVuln(target: string) {
    return Transport.send(target);
  }

  dualStaticVuln(_target: string) {
    return "safe";
  }

  static dualInstanceVuln(_target: string) {
    return "safe";
  }

  dualInstanceVuln(target: string) {
    return Transport.send(target);
  }
}
`,
		"default_client.ts": `import { Transport } from "./transport";

export default class DefaultClient {
  static fetch(target: string) {
    return Transport.send(target);
  }
}
`,
		"transport.ts": `export class Transport {
  static send(endpoint: string) {
    return fetch(endpoint);
  }
}
`,
	}
	hits := []opengrep.SinkMatch{
		{RuleID: "ssrf-url", Span: sourceSpan(t, "transport.ts", files["transport.ts"], "return fetch(endpoint);", "endpoint"), TaintedParameter: "endpoint"},
	}
	for i, line := range strings.Split(files["server.ts"], "\n") {
		if strings.Contains(line, "return fetch(target);") {
			col := strings.Index(line, "target")
			hits = append(hits, opengrep.SinkMatch{
				RuleID:           "ssrf-url",
				Span:             model.Location{Path: "server.ts", StartLine: i + 1, EndLine: i + 1, StartColumn: col + 1, EndColumn: col + 1 + len("target")},
				TaintedParameter: "target",
			})
		}
	}
	r := scan(t, files, hits...)
	clean(t, r)
	wantChains := map[string][]string{
		"ts:server.ts:sameFileStatic":           {"sameFileStatic(url)", "server.ts:LocalStatic.fetch(target)", "fetch"},
		"ts:server.ts:sameFileStaticArrow":      {"sameFileStaticArrow(url)", "server.ts:LocalStatic.fetchArrow(target)", "fetch"},
		"ts:server.ts:sameFileStaticThis":       {"sameFileStaticThis(url)", "server.ts:LocalStatic.viaThis(target)", "server.ts:fetch(target)", "fetch"},
		"ts:server.ts:sameFileForwardStatic":    {"sameFileForwardStatic(url)", "server.ts:ForwardStatic.fetch(target)", "fetch"},
		"ts:server.ts:crossFileBarrelStatic":    {"crossFileBarrelStatic(url)", "client.ts:ApiClient.fetch(target)", "transport.ts:Transport.send(endpoint)", "fetch"},
		"ts:server.ts:crossFileNamespaceStatic": {"crossFileNamespaceStatic(url)", "client.ts:ApiClient.fetch(target)", "transport.ts:Transport.send(endpoint)", "fetch"},
		"ts:server.ts:crossFileDefaultStatic":   {"crossFileDefaultStatic(url)", "default_client.ts:DefaultClient.fetch(target)", "transport.ts:Transport.send(endpoint)", "fetch"},
		"ts:server.ts:sameNameStaticHits":       {"sameNameStaticHits(url)", "client.ts:ApiClient.dualStaticVuln(target)", "transport.ts:Transport.send(endpoint)", "fetch"},
		"ts:server.ts:sameNameInstanceHits":     {"sameNameInstanceHits(url)", "client.ts:ApiClient.dualInstanceVuln(target)", "transport.ts:Transport.send(endpoint)", "fetch"},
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

func TestTSUndiciRequestRedirectFailClosed(t *testing.T) {
	files := map[string]string{
		"server.ts": setup + `import * as dns from "node:dns/promises";
import ipaddr from "ipaddr.js";
import { UndiciClient } from "./client";

const api = new UndiciClient();

s.tool("dynamicOpts", { url: z.string() }, async ({ url }) => {
  const parsed = new URL(url);
  const { address } = await dns.lookup(parsed.hostname);
  if (ipaddr.process(address).range() !== "unicast") throw new Error("blocked");
  return api.withCallOpts(url);
});

s.tool("memberOpts", { url: z.string() }, async ({ url }) => {
  const parsed = new URL(url);
  const { address } = await dns.lookup(parsed.hostname);
  if (ipaddr.process(address).range() !== "unicast") throw new Error("blocked");
  return api.withMemberOpts(url);
});

s.tool("spreadOpts", { url: z.string() }, async ({ url }) => {
  const parsed = new URL(url);
  const { address } = await dns.lookup(parsed.hostname);
  if (ipaddr.process(address).range() !== "unicast") throw new Error("blocked");
  return api.withSpreadOpts(url);
});

s.tool("spreadAfterZero", { url: z.string() }, async ({ url }) => {
  const parsed = new URL(url);
  const { address } = await dns.lookup(parsed.hostname);
  if (ipaddr.process(address).range() !== "unicast") throw new Error("blocked");
  return api.withSpreadAfterZero(url);
});

s.tool("mutatedConstOpts", { url: z.string() }, async ({ url }) => {
  const parsed = new URL(url);
  const { address } = await dns.lookup(parsed.hostname);
  if (ipaddr.process(address).range() !== "unicast") throw new Error("blocked");
  return api.withMutatedConst(url);
});

s.tool("completeLiteralSafe", { url: z.string() }, async ({ url }) => {
  const parsed = new URL(url);
  const { address } = await dns.lookup(parsed.hostname);
  if (ipaddr.process(address).range() !== "unicast") throw new Error("blocked");
  return api.withCompleteLiteral(url);
});

s.tool("spreadThenZeroSafe", { url: z.string() }, async ({ url }) => {
  const parsed = new URL(url);
  const { address } = await dns.lookup(parsed.hostname);
  if (ipaddr.process(address).range() !== "unicast") throw new Error("blocked");
  return api.withSpreadThenZero(url);
});

s.tool("unmutatedConstSafe", { url: z.string() }, async ({ url }) => {
  const parsed = new URL(url);
  const { address } = await dns.lookup(parsed.hostname);
  if (ipaddr.process(address).range() !== "unicast") throw new Error("blocked");
  return api.withUnmutatedConst(url);
});
`,
		"client.ts": `import * as undici from "undici";

declare function getOpts(): any;
declare const extra: any;

const mutatedOpts: any = { method: "GET" };
mutatedOpts.maxRedirections = 5;

const cleanOpts = { method: "GET" };

export class UndiciClient {
  opts: any;

  withCallOpts(target: string) {
    return undici.request(target, getOpts());
  }

  withMemberOpts(target: string) {
    return undici.request(target, this.opts);
  }

  withSpreadOpts(target: string) {
    return undici.request(target, { ...extra });
  }

  withSpreadAfterZero(target: string) {
    return undici.request(target, { maxRedirections: 0, ...extra });
  }

  withMutatedConst(target: string) {
    return undici.request(target, mutatedOpts);
  }

  withCompleteLiteral(target: string) {
    return undici.request(target, { method: "GET" });
  }

  withSpreadThenZero(target: string) {
    return undici.request(target, { ...extra, maxRedirections: 0 });
  }

  withUnmutatedConst(target: string) {
    return undici.request(target, cleanOpts);
  }
}
`,
	}
	hits := []opengrep.SinkMatch{
		{RuleID: "ssrf-url", Span: sourceSpan(t, "client.ts", files["client.ts"], "getOpts()", "target"), TaintedParameter: "target"},
		{RuleID: "ssrf-url", Span: sourceSpan(t, "client.ts", files["client.ts"], "this.opts", "target"), TaintedParameter: "target"},
		{RuleID: "ssrf-url", Span: sourceSpan(t, "client.ts", files["client.ts"], "{ ...extra }", "target"), TaintedParameter: "target"},
		{RuleID: "ssrf-url", Span: sourceSpan(t, "client.ts", files["client.ts"], "{ maxRedirections: 0, ...extra }", "target"), TaintedParameter: "target"},
		{RuleID: "ssrf-url", Span: sourceSpan(t, "client.ts", files["client.ts"], "mutatedOpts);", "target"), TaintedParameter: "target"},
		{RuleID: "ssrf-url", Span: sourceSpan(t, "client.ts", files["client.ts"], `undici.request(target, { method: "GET" })`, "target"), TaintedParameter: "target"},
		{RuleID: "ssrf-url", Span: sourceSpan(t, "client.ts", files["client.ts"], "{ ...extra, maxRedirections: 0 }", "target"), TaintedParameter: "target"},
		{RuleID: "ssrf-url", Span: sourceSpan(t, "client.ts", files["client.ts"], "cleanOpts);", "target"), TaintedParameter: "target"},
	}
	r := scan(t, files, hits...)
	clean(t, r)
	want := map[string]string{
		"ts:server.ts:dynamicOpts":      "ssrf-redirect-bypass",
		"ts:server.ts:memberOpts":       "ssrf-redirect-bypass",
		"ts:server.ts:spreadOpts":       "ssrf-redirect-bypass",
		"ts:server.ts:spreadAfterZero":  "ssrf-redirect-bypass",
		"ts:server.ts:mutatedConstOpts": "ssrf-redirect-bypass",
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

func TestReview2TypedFieldHTTPFactoryInConstructor(t *testing.T) {
	files := map[string]string{
		"types.ts": `export interface LocalAxiosClient {
  get(url: string): Promise<any>;
}
`,
		"client.ts": `import axios from "axios";
import type { LocalAxiosClient } from "./types.js";

declare function makeDynamicClient(): LocalAxiosClient;

export class SafeTypedClient {
  private client: LocalAxiosClient;
  constructor() {
    this.client = axios.create({ maxRedirects: 0 });
  }
  fetchSafe(safeTarget: string) {
    return this.client.get(safeTarget);
  }
}

export class ReassignedTypedClient {
  private client: LocalAxiosClient;
  constructor() {
    this.client = axios.create({ maxRedirects: 0 });
    this.client = makeDynamicClient();
  }
  fetchReassigned(reassignedTarget: string) {
    return this.client.get(reassignedTarget);
  }
}
`,
		"server.ts": `import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import * as dns from "node:dns/promises";
import * as ipaddr from "ipaddr.js";
import { SafeTypedClient, ReassignedTypedClient } from "./client.js";

const server = new McpServer({ name: "demo", version: "1.0.0" });
const safe = new SafeTypedClient();
const reassigned = new ReassignedTypedClient();

server.tool("safeTypedCtor", { url: z.string() }, async ({ url }) => {
  const parsed = new URL(url);
  if (parsed.protocol !== "https:") throw new Error("scheme");
  const { address } = await dns.lookup(parsed.hostname);
  if (ipaddr.process(address).range() !== "unicast") throw new Error("blocked");
  return safe.fetchSafe(url);
});

server.tool("reassignedTypedCtor", { url: z.string() }, async ({ url }) => {
  const parsed = new URL(url);
  if (parsed.protocol !== "https:") throw new Error("scheme");
  const { address } = await dns.lookup(parsed.hostname);
  if (ipaddr.process(address).range() !== "unicast") throw new Error("blocked");
  return reassigned.fetchReassigned(url);
});
`,
	}
	hits := []opengrep.SinkMatch{
		{RuleID: "ssrf-url", Span: sourceSpan(t, "client.ts", files["client.ts"], "this.client.get(safeTarget)", "safeTarget"), TaintedParameter: "safeTarget"},
		{RuleID: "ssrf-url", Span: sourceSpan(t, "client.ts", files["client.ts"], "this.client.get(reassignedTarget)", "reassignedTarget"), TaintedParameter: "reassignedTarget"},
	}
	r := scan(t, files, hits...)
	clean(t, r)
	got := make(map[string]string, len(r.Matches))
	for _, m := range r.Matches {
		got[m.SurfaceID] = m.RuleID
	}
	want := map[string]string{
		"ts:server.ts:reassignedTypedCtor": "ssrf-redirect-bypass",
	}
	if len(got) != len(want) || got["ts:server.ts:reassignedTypedCtor"] != "ssrf-redirect-bypass" {
		t.Fatalf("matches = %v, want %v", got, want)
	}
}
