package typescript_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/Timatoot/telltale/internal/model"
	"github.com/Timatoot/telltale/internal/opengrep"
)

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
