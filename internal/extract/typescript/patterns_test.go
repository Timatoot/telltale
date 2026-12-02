package typescript_test

import (
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/Timatoot/telltale/internal/extract"
	"github.com/Timatoot/telltale/internal/ingest"
	"github.com/Timatoot/telltale/internal/model"
	"github.com/Timatoot/telltale/internal/opengrep"
	"github.com/Timatoot/telltale/internal/rules"
)

func scan(t *testing.T, files map[string]string, hits ...opengrep.SinkMatch) extract.Result {
	t.Helper()
	repo := t.TempDir()
	for name, src := range files {
		p := filepath.Join(repo, name)
		if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(src), 0600); err != nil {
			t.Fatal(err)
		}
	}
	snap, err := ingest.CreateSnapshot(t.Context(), repo, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := snap.Close(); err != nil {
			t.Error(err)
		}
	}()
	r, err := extract.ExtractWithMatches(t.Context(), snap, hits)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func sourceSpan(t *testing.T, path, src, line, expr string) model.Location {
	t.Helper()
	for i, s := range strings.Split(src, "\n") {
		if strings.Contains(s, line) {
			col := strings.Index(s, expr) + 1
			if col > 0 {
				return model.Location{Path: path, StartLine: i + 1, EndLine: i + 1, StartColumn: col, EndColumn: col + len(expr)}
			}
		}
	}
	t.Fatalf("missing %q on %q", expr, line)
	return model.Location{}
}

const lowSetup = `import {Server as Low} from "@modelcontextprotocol/sdk/server/index.js";
import * as types from "@modelcontextprotocol/sdk/types.js";
import {readFileSync as read} from "fs";
const s=new Low({});
`

func TestLowLevelBranches(t *testing.T) {
	const file = "app.ts"
	src := lowSetup + `s.setRequestHandler(types.CallToolRequestSchema, async (req) => {
  switch(req.params.name) {
    case "one": return read(req.params.arguments.path);
  }
  if (req.params.name === "two") { return read(req.params.arguments["other"]); }
  else if ("three" === req.params.name) { return 3; }
  if (foreign.params.name === "opaque") { return read(req.params.arguments.path); }
});
s.setRequestHandler(types.ListToolsRequestSchema, () => ({tools:[
  {name:"one",inputSchema:{type:"object",properties:{path:{type:"string"}}}},
  {name:"two",inputSchema:{type:"object",properties:{other:{type:"string"}}}},
  {name:"three",inputSchema:{}},
  {name:"opaque",inputSchema:{}}
]}));
`
	var hits []opengrep.SinkMatch
	for _, c := range []struct{ line, expr string }{{"case ", "req.params.arguments.path"}, {"=== \"two\"", "req.params.arguments[\"other\"]"}, {"foreign", "req.params.arguments.path"}} {
		hits = append(hits, opengrep.SinkMatch{RuleID: "fs-read", TaintedParameter: "req", Span: sourceSpan(t, file, src, c.line, c.expr)})
	}
	r := scan(t, map[string]string{file: src}, hits...)
	if len(r.Tools) != 4 || len(r.Matches) != 2 || len(r.ParseErrors) != 0 || len(r.UnresolvedRegistrations) != 1 {
		t.Fatalf("%+v", r)
	}
	for i, key := range []string{"path", "other"} {
		tl, m := r.Tools[i], r.Matches[i]
		if m.ToolID != tl.ToolID || tl.MetadataLocation().StartLine <= tl.SourceLocation.StartLine || m.HandlerSpan != *tl.SourceLocation || m.TaintedParameter != key || m.NormalizedCallee != "node:fs.readFileSync" {
			t.Fatalf("%+v %+v", tl, m)
		}
	}
	if r.UnresolvedRegistrations[0].Reason != "unresolved_dispatch" || *r.Tools[3].SourceLocation != *r.Tools[3].MetadataLocation() {
		t.Fatalf("%+v", r)
	}
}

func TestLowServersAreIndependent(t *testing.T) {
	r := extractSource(t, "app.js", lowSetup+`
const other = new Low();
other.setRequestHandler(types.CallToolRequestSchema, req => {
 if (req.params.name === "x") return 1;
});
s.setRequestHandler(types.ListToolsRequestSchema, function() { return {tools:[{name:"x",inputSchema:{}}]}; });
s.setRequestHandler(types.CallToolRequestSchema, req => route(req));
`)
	if len(r.Tools) != 1 || len(r.UnresolvedRegistrations) != 1 || r.UnresolvedRegistrations[0].Reason != "unresolved_dispatch" || *r.Tools[0].SourceLocation != *r.Tools[0].MetadataLocation() {
		t.Fatalf("%+v", r)
	}
}

func TestFastMCPAndOpaqueRegistrations(t *testing.T) {
	src := `const {FastMCP: Fast}=require("fastmcp");
const {z}=require("zod");
const s=new Fast({});
s.addTool({name:"one",description:"One",parameters:z.object({path:z.string()}),annotations:{readOnlyHint:true},
 async execute({path:p}) { return p; }
});
s.addTool({name:computed,parameters:{},execute:()=>1});
for(const name of names) s.addTool({name});
while(more) s.addTool(row);
names.forEach(name=>s.addTool({name}));
names.map(row=>s.addTool(row));
s.addTool(...opts);
new Other().addTool({name:"fake"});
`
	r := extractSource(t, "app.js", src)
	if len(r.Tools) != 2 || len(r.ParseErrors)+len(r.UnresolvedDescriptions) != 0 {
		t.Fatalf("%+v", r)
	}
	tl := r.Tools[0]
	equalPtr(t, tl.DeclaredDescription, "One")
	equalPtr(t, tl.Annotations.ReadOnlyHint, true)
	if tl.SourceLocation.StartLine != 5 || len(tl.Parameters) != 1 || tl.Parameters[0].Name != "path" {
		t.Fatalf("%+v", tl)
	}
	var reasons []string
	for _, g := range r.UnresolvedRegistrations {
		reasons = append(reasons, g.Reason)
	}
	if !slices.Equal(reasons, []string{"computed_name", "loop_registration", "loop_registration", "loop_registration", "loop_registration", "spread_arguments"}) {
		t.Fatalf("%v", reasons)
	}
}

func TestInlineSinkAttribution(t *testing.T) {
	const file = "app.ts"
	src := setup + `import {readFileSync as read} from "node:fs";
s.tool("one",{path:z.string()},({path})=>read(path));
s.tool("two",{path:z.string()},({path:p})=>read(p));
s.tool("three",{path:z.string()},args=>read(args.path));
s.tool("four",{path:z.string()},args=>read(args["path"]));
s.tool("wrong",{other:z.string()},args=>read(args.path));
s.tool("nested",{path:z.string()},args=>{ function helper(){return read(args.path)} return 0; });
function unrelated(args){return read(args.path)}
`
	var hits []opengrep.SinkMatch
	for _, c := range []struct{ line, expr, param string }{{"one", "read(path)", "{path path}"}, {"two", "read(p)", "{path p}"}, {"three", "read(args.path)", "args"}, {"four", `read(args["path"])`, "args"}, {"wrong", "read(args.path)", "args"}, {"nested", "read(args.path)", "args"}, {"unrelated", "read(args.path)", "args"}} {
		span := sourceSpan(t, file, src, c.line, c.expr)
		span.StartColumn += 5
		span.EndColumn--
		hits = append(hits, opengrep.SinkMatch{RuleID: "fs-read", Span: span, TaintedParameter: c.param})
	}
	r := scan(t, map[string]string{file: src}, hits...)
	if len(r.Matches) != 5 || !reflect.DeepEqual(r.ParseErrors, []model.ParseError{{Path: file, Engine: "opengrep", Reason: "unresolved_taint_parameter"}}) {
		t.Fatalf("%+v", r)
	}
	findings := rules.Evaluate(r.Tools, r.Matches, false).Findings
	if len(findings) != 4 {
		t.Fatalf("%+v", findings)
	}
	for i, m := range r.Matches[:4] {
		if m.ToolID != r.Tools[i].ToolID || m.TaintedParameter != "path" || m.NormalizedCallee != "node:fs.readFileSync" {
			t.Fatalf("%+v", m)
		}
	}
}

func TestDispatchRequiresRequestBinding(t *testing.T) {
	r := scan(t, map[string]string{
		"app.ts": lowSetup + `import {dispatch} from "./dispatcher";
s.setRequestHandler(types.CallToolRequestSchema, /* handler */ dispatch);
s.setRequestHandler(types.ListToolsRequestSchema, ()=>({tools:[
 {name:"first",inputSchema:{}}, {name:"second",inputSchema:{}}
]}));`,
		"dispatcher.js": `export function dispatch(req){
 if(req.params.name==="first") return 1;
 req=other;
 if(req.params.name==="second") return 2;
}`,
	})
	if len(r.Tools) != 2 || len(r.UnresolvedRegistrations) != 1 || r.UnresolvedRegistrations[0].Reason != "unresolved_dispatch" || r.Tools[0].SourceLocation.Path != "dispatcher.js" || *r.Tools[1].SourceLocation != *r.Tools[1].DeclarationLocation {
		t.Fatalf("%+v", r)
	}
}

func TestTaintSourceAndConstructorSpan(t *testing.T) {
	const path = "app.js"
	src := setup + `import {readFileSync as read} from "fs";
s.tool("read",{path:z.string(),other:z.string()},{readOnlyHint:true},(args,context)=>{
 const file=args.path;
 read(file);
 read(args.path + args.other);
 read(context.path);
 new Function("return 1");
 function* unused() { new Function("return 2"); }
});`
	span := func(line, expr string) model.Location { return sourceSpan(t, path, src, line, expr) }
	r := scan(t, map[string]string{path: src},
		opengrep.SinkMatch{RuleID: "fs-read", Span: span("read(file)", "file"), PathValueSpan: span("const file", "args.path"), TaintedParameter: "args"},
		opengrep.SinkMatch{RuleID: "fs-read", Span: span("read(args", "args.path + args.other"), TaintedParameter: "args"},
		opengrep.SinkMatch{RuleID: "fs-read", Span: span("read(context", "context.path"), TaintedParameter: "context"},
		opengrep.SinkMatch{RuleID: "exec", Span: span("return 1", `new Function("return 1")`)},
		opengrep.SinkMatch{RuleID: "exec", Span: span("return 2", `new Function("return 2")`)},
	)
	if len(r.Matches) != 4 || len(r.ParseErrors) != 1 || r.ParseErrors[0].Reason != "unresolved_taint_parameter" || r.Matches[0].TaintedParameter != "path" || r.Matches[1].TaintedParameter != "" || r.Matches[2].TaintedParameter != "" || r.Matches[3].NormalizedCallee != "Function" {
		t.Fatalf("%+v", r)
	}
}

func TestSwitchFallthrough(t *testing.T) {
	src := lowSetup + `s.setRequestHandler(types.ListToolsRequestSchema,()=>({tools:[
 {name:"one",inputSchema:{}},{name:"alias",inputSchema:{}},{name:"two",inputSchema:{}}
]}));
s.setRequestHandler(types.CallToolRequestSchema,req=>{
 switch(req.params.name){
 case "one": // shares the alias body
 case "alias": { invoke(); break; }
 case "two": finish();
 }
});`
	r := scan(t, map[string]string{"s.ts": src},
		opengrep.SinkMatch{RuleID: "exec", Span: sourceSpan(t, "s.ts", src, "invoke()", "invoke()")},
		opengrep.SinkMatch{RuleID: "exec", Span: sourceSpan(t, "s.ts", src, "finish()", "finish()")},
	)
	clean(t, r)
	if len(r.Tools) != 3 || len(r.Matches) != 3 {
		t.Fatalf("%+v", r)
	}
	for i, callee := range []string{"invoke", "invoke", "finish"} {
		if r.Matches[i].ToolID != r.Tools[i].ToolID || r.Matches[i].NormalizedCallee != callee {
			t.Fatalf("%+v", r.Matches)
		}
	}
}
