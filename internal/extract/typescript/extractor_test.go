package typescript_test

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/Timatoot/telltale/internal/extract"
	"github.com/Timatoot/telltale/internal/extract/facts"
	"github.com/Timatoot/telltale/internal/ingest"
	"github.com/Timatoot/telltale/internal/model"
	"github.com/Timatoot/telltale/internal/opengrep"
	"github.com/Timatoot/telltale/internal/rules"
)

const setup = "import { McpServer as MCP } from '@modelcontextprotocol/sdk/server/mcp.js';\nimport { z } from 'zod';\nconst s = new MCP({});\n"

func extractSource(t *testing.T, path, source string) extract.Result {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, path), []byte(source), 0600); err != nil {
		t.Fatal(err)
	}
	snap, err := ingest.CreateSnapshot(t.Context(), dir, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := snap.Close(); err != nil {
			t.Error(err)
		}
	}()
	result, err := extract.ExtractWithMatches(t.Context(), snap, nil)
	if err != nil {
		t.Fatal(err)
	}
	return result
}

func clean(t *testing.T, r extract.Result) {
	t.Helper()
	if len(r.ParseErrors)+len(r.UnresolvedDescriptions)+len(r.UnresolvedRegistrations) > 0 {
		t.Fatalf("unexpected coverage gaps: %+v", r)
	}
}

func equalPtr[T comparable](t *testing.T, got *T, want T) {
	t.Helper()
	if got == nil || *got != want {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestGrammars(t *testing.T) {
	for _, tc := range []struct{ ext, prefix, syntax string }{
		{".ts", "ts", "const one = <number>1;"}, {".tsx", "ts", "const View = (n: number) => <p>{n}</p>;"},
		{".mts", "ts", "type T = string;"}, {".cts", "ts", "const n: number = 1;"},
		{".js", "js", ""}, {".jsx", "js", "const el = <p/>;"}, {".mjs", "js", "export const a = 3;"}, {".cjs", "js", "module.exports = 2;"},
	} {
		t.Run(tc.ext, func(t *testing.T) {
			path := "app" + tc.ext
			r := extractSource(t, path, setup+tc.syntax+"\ns.tool('one', () => 1);")
			clean(t, r)
			if len(r.Tools) != 1 || r.Tools[0].ToolID != tc.prefix+":"+path+":one" {
				t.Fatalf("tools: %+v", r.Tools)
			}
		})
	}
}

func TestToolOverloads(t *testing.T) {
	r := extractSource(t, "server.ts", setup+`
s.tool("zero", handler);
s.tool("described", "text", handler);
s.tool("schema", {path:z.string()}, handler);
s.tool("hints", {readOnlyHint:false}, handler);
s.tool("descSchema", "text", {path:z.string()}, handler);
s.tool("descHints", "text", {readOnlyHint:false}, handler);
s.tool("both", {path:z.string()}, {readOnlyHint:false}, handler);
s.tool("all", "text", {path:z.string()}, {readOnlyHint:false}, handler);
function handler() { return {}; }
`)
	clean(t, r)
	if len(r.Tools) != 8 {
		t.Fatalf("tools: %+v", r.Tools)
	}
	for i, tool := range r.Tools {
		if tool.MetadataLocation().StartLine != 5+i || tool.SourceLocation.StartLine != 13 || tool.ParametersIncomplete || !tool.DescriptionResolved {
			t.Fatalf("locations or completeness: %+v", tool)
		}
		if slices.Contains([]int{1, 4, 5, 7}, i) {
			equalPtr(t, tool.DeclaredDescription, "text")
		} else if tool.DeclaredDescription != nil {
			t.Fatalf("unexpected description for %s", tool.Name)
		}
		if slices.Contains([]int{2, 4, 6, 7}, i) {
			if len(tool.Parameters) != 1 || tool.Parameters[0].Name != "path" || tool.Parameters[0].DeclaredType != "string" {
				t.Fatalf("%+v", tool)
			}
		} else if len(tool.Parameters) > 0 {
			t.Fatalf("unexpected parameters: %+v", tool)
		}
		if slices.Contains([]int{3, 5, 6, 7}, i) {
			equalPtr(t, tool.Annotations.ReadOnlyHint, false)
		} else if tool.Annotations.ReadOnlyHint != nil {
			t.Fatalf("invented hint: %+v", tool)
		}
	}
}

func TestLocalAnnotationConstantAndDescribedCustomShapeOverload(t *testing.T) {
	r := extractSource(t, "app.ts", setup+`
const READ_ONLY = { readOnlyHint: true, idempotentHint: true };
s.tool("const_ann", "desc", z.object({ p: z.string() }), READ_ONLY, () => 0);
s.tool("described_custom", "desc", { p: customField() }, () => 0);
function customField() { return 1; }
`)
	if len(r.ParseErrors) != 0 || len(r.Tools) != 2 || len(r.UnresolvedDescriptions) != 0 {
		t.Fatalf("unexpected extraction: %+v", r)
	}
	ann := r.Tools[0]
	if ann.Name != "const_ann" || len(ann.Parameters) != 1 || ann.Parameters[0].DeclaredType != "string" {
		t.Fatalf("const_ann = %+v", ann)
	}
	equalPtr(t, ann.Annotations.ReadOnlyHint, true)
	equalPtr(t, ann.Annotations.IdempotentHint, true)
	custom := r.Tools[1]
	if custom.Name != "described_custom" || !custom.ParametersIncomplete || custom.DeclaredDescription == nil || *custom.DeclaredDescription != "desc" {
		t.Fatalf("described_custom = %+v", custom)
	}
	hasSchemaGap, hasAmbiguous := false, false
	for _, gap := range r.UnresolvedRegistrations {
		switch gap.Reason {
		case "unresolved_input_schema":
			hasSchemaGap = true
		case "ambiguous_overload":
			hasAmbiguous = true
		}
	}
	if !hasSchemaGap || hasAmbiguous {
		t.Fatalf("gaps = %+v", r.UnresolvedRegistrations)
	}
}

func TestRegisterToolMetadata(t *testing.T) {
	r := extractSource(t, "app.ts", setup+`const handle = function() {return 1;};
s.registerTool("echo", {
 title:"Echo", description:'text',
 inputSchema:z.object({arg:z.string().min(1).max(10).regex(/x/).describe("Argument").optional().nullable().default("x").refine(ok)}),
 annotations:{title:"Label",readOnlyHint:true,destructiveHint:false,openWorldHint:true}
}, handle);
s.registerTool("json",{inputSchema:{type:"object",properties:{foo:{type:"integer",description:"Count"}, bar:{type:"boolean"}}}},function(){});
s.tool("collision",{readOnlyHint:z.boolean()},()=>true);
`)
	clean(t, r)
	if len(r.Tools) != 3 {
		t.Fatalf("%+v", r)
	}
	tool := r.Tools[0]
	equalPtr(t, tool.DeclaredTitle, "Echo")
	equalPtr(t, tool.Annotations.Title, "Label")
	equalPtr(t, tool.DeclaredDescription, "text")
	equalPtr(t, tool.Annotations.ReadOnlyHint, true)
	equalPtr(t, tool.Annotations.DestructiveHint, false)
	equalPtr(t, tool.Annotations.OpenWorldHint, true)
	if tool.SourceLocation.StartLine != 4 || tool.MetadataLocation().StartLine != 5 || len(tool.Parameters) != 1 || tool.Parameters[0].Name != "arg" || !tool.Parameters[0].DescriptionResolved {
		t.Fatalf("%+v", tool)
	}
	equalPtr(t, tool.Parameters[0].Description, "Argument")
	params := r.Tools[1].Parameters
	if len(params) != 2 || params[0].Name != "bar" || !params[0].DescriptionResolved || params[0].Description != nil || params[1].Name != "foo" || params[1].DeclaredType != "integer" {
		t.Fatalf("%+v", params)
	}
	equalPtr(t, params[1].Description, "Count")
	collision := r.Tools[2]
	if collision.Annotations.ReadOnlyHint != nil || len(collision.Parameters) != 1 || collision.Parameters[0].Name != "readOnlyHint" {
		t.Fatalf("%+v", collision)
	}
}

func TestScalarSchemaParameterTaintFiltering(t *testing.T) {
	for _, tc := range []struct {
		name, schema, typ string
		findings          int
	}{
		{name: "number", schema: "{value:z.number()}", typ: "number"},
		{name: "wrapped", schema: "{value:z.number().int().optional().nullable().default(1)}", typ: "number"},
		{name: "boolean", schema: "{value:z.boolean()}", typ: "boolean"},
		{name: "bigint", schema: "{value:z.bigint()}", typ: "bigint"},
		{name: "coerced number", schema: "{value:z.coerce.number().optional()}", typ: "number"},
		{name: "coerced boolean", schema: "{value:z.coerce.boolean()}", typ: "boolean"},
		{name: "coerced bigint", schema: "{value:z.coerce.bigint()}", typ: "bigint"},
		{name: "JSON Schema", schema: "{type:'object',properties:{value:{type:'integer'}}}", typ: "integer"},
		{name: "string", schema: "{value:z.string()}", typ: "string", findings: 3},
		{name: "transform", schema: "{value:z.number().transform(n => String(n))}", typ: "number", findings: 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := extractSource(t, "app.ts", setup+"s.registerTool('lookup',{inputSchema:"+tc.schema+"},()=>1);")
			clean(t, r)
			if len(r.Tools) != 1 || r.Tools[0].ParametersIncomplete || len(r.Tools[0].Parameters) != 1 {
				t.Fatalf("extraction %+v", r)
			}
			tool := r.Tools[0]
			param := tool.Parameters[0]
			if param.Name != "value" || param.DeclaredType != tc.typ {
				t.Fatalf("parameter %+v, want value of type %s", param, tc.typ)
			}
			var hits []opengrep.SinkMatch
			for _, sink := range []string{"fs-read", "cmd-exec", "sql-query"} {
				hits = append(hits, opengrep.SinkMatch{
					RuleID: sink, ToolID: tool.ToolID, TaintedParameter: param.Name,
					Span: *tool.SourceLocation, CallSpan: *tool.SourceLocation, HandlerSpan: *tool.SourceLocation,
				})
			}
			got := rules.Evaluate(r.Tools, hits, true)
			if len(got.Findings) != tc.findings || len(got.Hypotheses) != min(tc.findings, 2) || len(got.Inventory[0].InferredSinks) != len(hits) {
				t.Fatalf("findings %+v, hypotheses %+v, sinks %+v", got.Findings, got.Hypotheses, got.Inventory[0].InferredSinks)
			}
		})
	}
}

func TestImportBindings(t *testing.T) {
	for _, decl := range []string{
		"import {McpServer as Server} from '@modelcontextprotocol/sdk/server/mcp.js'; const s = new Server();",
		"const {McpServer: Server} = require('@modelcontextprotocol/sdk/server/mcp'); const s = new Server();",
		"const {McpServer} = require('@modelcontextprotocol/sdk/server/mcp.js'); const s = new McpServer();",
		"import * as sdk from '@modelcontextprotocol/sdk/server/mcp'; const s = new sdk.McpServer();",
		"const sdk = require('@modelcontextprotocol/sdk/server/mcp.js'); const s = new sdk.McpServer();",
		"const Server = require('@modelcontextprotocol/sdk/server/mcp.js').McpServer; const s = new Server();",
	} {
		r := extractSource(t, "app.js", decl+`
s.tool("real",()=>1);
function helper(s) { s.tool("shadow",()=>1); }
{ const s = new Other(); s.registerTool("shadow", {}, ()=>0); }
const unrelated = new McpServerFromElsewhere(); unrelated.tool("other",()=>0);
`)
		if len(r.Tools) != 1 || r.Tools[0].Name != "real" || len(r.ParseErrors)+len(r.UnresolvedDescriptions) != 0 ||
			!slices.Equal(r.UnresolvedRegistrations, []model.UnresolvedRegistration{
				{Path: "app.js", Line: 4, Reason: "unresolved_server_receiver"},
			}) {
			t.Fatalf("%s: %+v", decl, r)
		}
	}
}

func TestIDsAndUnknownMetadata(t *testing.T) {
	r := extractSource(t, "server.ts", setup+`s.tool("dup",()=>0);
s.tool("dup",()=>0);
s.tool(name,()=>0);
s.tool(getName(),()=>0);
s.registerTool("unknown",{description:a+b,title:t, inputSchema:z.object({p:z.string().describe(desc)}),annotations:{readOnlyHint:true,...extra,openWorldHint:false}},imported);
s.tool("ambiguous",unknownArg,()=>0);
`)
	if len(r.ParseErrors) != 0 || len(r.Tools) != 6 {
		t.Fatalf("%+v", r)
	}
	for i, suffix := range []string{"dup", "dup#2", "?1", "?2", "unknown", "ambiguous"} {
		if r.Tools[i].ToolID != "ts:server.ts:"+suffix {
			t.Fatalf("tool %d: %+v", i, r.Tools[i])
		}
	}
	tool := r.Tools[4]
	if tool.DescriptionResolved || !tool.TitleOpaque || !tool.AnnotationTitleOpaque || tool.Annotations.ReadOnlyHint != nil || tool.Annotations.DestructiveHint != nil || tool.ParametersIncomplete || len(tool.Parameters) != 1 || tool.Parameters[0].DescriptionResolved {
		t.Fatalf("%+v", tool)
	}
	equalPtr(t, tool.Annotations.OpenWorldHint, false)
	for _, field := range []string{"description", "title", "annotation:title", "annotation:readOnlyHint", "annotation:destructiveHint", "param:p.description"} {
		if !slices.Contains(r.UnresolvedDescriptions, model.UnresolvedDescription{ToolID: tool.ToolID, Field: field}) {
			t.Fatalf("missing %s: %+v", field, r.UnresolvedDescriptions)
		}
	}
	for _, gap := range []model.UnresolvedRegistration{
		{Path: "server.ts", Line: 6, Reason: "computed_name"}, {Path: "server.ts", Line: 7, Reason: "computed_name"},
		{Path: "server.ts", Line: 8, Reason: "unresolved_handler"}, {Path: "server.ts", Line: 9, Reason: "ambiguous_overload"},
	} {
		if !slices.Contains(r.UnresolvedRegistrations, gap) {
			t.Fatalf("missing %+v: %+v", gap, r)
		}
	}
	ambiguous := r.Tools[5]
	if !ambiguous.ParametersIncomplete || ambiguous.Annotations.ReadOnlyHint != nil || ambiguous.DescriptionResolved {
		t.Fatalf("%+v", ambiguous)
	}
}

func TestOpaqueSchemaAndHints(t *testing.T) {
	for _, schema := range []string{"schema", "v.object({p:v.string()})", "type({n:'string'})", "Type.Object({n:Type.String()})", "{p:v.string()}"} {
		r := extractSource(t, "app.js", setup+"s.registerTool('x',{annotations:hints,inputSchema:"+schema+"},()=>0)")
		if len(r.Tools) != 1 || !r.Tools[0].ParametersIncomplete || len(r.Tools[0].Parameters) != 0 || len(r.ParseErrors) != 0 || !reflect.DeepEqual(r.UnresolvedRegistrations, []model.UnresolvedRegistration{{Path: "app.js", Line: 4, Reason: "unresolved_input_schema"}}) {
			t.Fatalf("%s: %+v", schema, r)
		}
		if len(r.UnresolvedDescriptions) != 4 || r.Tools[0].Annotations != (model.Annotations{}) || !r.Tools[0].AnnotationTitleOpaque {
			t.Fatalf("hints: %+v", r)
		}
	}
}

func TestStringLiterals(t *testing.T) {
	for _, tc := range []struct {
		expr, want string
		resolved   bool
	}{
		{`'\xE9\u202E\u{1F642}\uD83D\uDE42\n\r\t'`, "é\u202e🙂🙂\n\r\t", true},
		{`"e\u0301"`, "e\u0301", true},
		{"`plain\r\nline\\${literal}`", "plain\nline${literal}", true},
		{"'line\\\r\ncontinued'", "linecontinued", true},
		{"`dynamic ${name}`", "", false},
		{"'a'+'b'", "ab", true}, {"desc", "", false}, {"makeText()", "", false},
	} {
		r := extractSource(t, "literal.ts", setup+"s.registerTool('name',{inputSchema:{},description:"+tc.expr+"},()=>1)")
		if len(r.Tools) != 1 || len(r.ParseErrors) > 0 || len(r.UnresolvedRegistrations) > 0 {
			t.Fatalf("%s: %+v", tc.expr, r)
		}
		tool := r.Tools[0]
		if tool.DescriptionResolved != tc.resolved {
			t.Fatalf("%s: %+v", tc.expr, tool)
		}
		if tc.resolved {
			clean(t, r)
			equalPtr(t, tool.DeclaredDescription, tc.want)
		} else if tool.DeclaredDescription != nil || !slices.Equal(r.UnresolvedDescriptions, []model.UnresolvedDescription{{ToolID: tool.ToolID, Field: "description"}}) {
			t.Fatalf("%s: %+v", tc.expr, r)
		}
	}
}

func TestBindingsFromUnrelatedModules(t *testing.T) {
	source := strings.Replace(setup, "@modelcontextprotocol/sdk/server/mcp.js", "other-sdk/server/mcp.js", 1) + "s.tool('fake',()=>1)"
	r := extractSource(t, "other.ts", source)
	clean(t, r)
	if len(r.Tools) != 0 {
		t.Fatalf("%+v", r.Tools)
	}
}

func TestScopedBindings(t *testing.T) {
	r := extractSource(t, "scopes.ts", setup+`import type { McpServer as TypeOnly } from '@modelcontextprotocol/sdk/server/mcp';
import { type McpServer as AlsoTypeOnly } from '@modelcontextprotocol/sdk/server/mcp';
new TypeOnly().tool("fake",()=>0);
new AlsoTypeOnly().tool("fake",()=>0);
try {} catch (s) { s.tool("fake",()=>0); }
let second;
second = new MCP();
function reset() { second = null; }
second.tool("first",()=>0);
new MCP().tool("second",()=>0);
second = other;
second.tool("fake",()=>0);`)
	clean(t, r)
	if len(r.Tools) != 2 || r.Tools[0].Name != "first" || r.Tools[1].Name != "second" {
		t.Fatalf("tools: %+v", r.Tools)
	}
}

func TestNonliteralAnnotationValues(t *testing.T) {
	r := extractSource(t, "app.ts", setup+`s.registerTool("flags",{inputSchema:{},annotations:{title:getTitle(), readOnlyHint: flag, destructiveHint: !enabled, openWorldHint: true}},()=>0);`)
	if len(r.Tools) != 1 || len(r.ParseErrors)+len(r.UnresolvedRegistrations) != 0 {
		t.Fatalf("%+v", r)
	}
	tool := r.Tools[0]
	if !tool.AnnotationTitleOpaque || tool.Annotations.Title != nil || tool.Annotations.ReadOnlyHint != nil || tool.Annotations.DestructiveHint != nil {
		t.Fatalf("%+v", tool)
	}
	equalPtr(t, tool.Annotations.OpenWorldHint, true)
	want := []model.UnresolvedDescription{
		{ToolID: tool.ToolID, Field: "annotation:title"},
		{ToolID: tool.ToolID, Field: "annotation:readOnlyHint"},
		{ToolID: tool.ToolID, Field: "annotation:destructiveHint"},
	}
	if !slices.Equal(r.UnresolvedDescriptions, want) {
		t.Fatalf("coverage: %+v", r.UnresolvedDescriptions)
	}
}

func TestZeroArgSchemasModifiersAndParenthesizedLiterals(t *testing.T) {
	r := extractSource(t, "server.ts", setup+`
s.registerTool("ping", { description: ("Ping server") }, () => 1);
s.registerTool("jsonEmpty", { inputSchema: { type: "object" } }, () => 1);
s.registerTool("zodMods", {
  inputSchema: z.object({
    path: z.string().trim().nonempty().describe(("File path")),
    count: z.number().int().positive(),
  }).strict(),
}, () => 1);
s.tool("parenOverload", ("Overload desc"), () => 1);
`)
	clean(t, r)
	if len(r.Tools) != 4 {
		t.Fatalf("tools=%+v", r.Tools)
	}
	equalPtr(t, r.Tools[0].DeclaredDescription, "Ping server")
	equalPtr(t, r.Tools[3].DeclaredDescription, "Overload desc")
	if len(r.Tools[1].Parameters) != 0 || r.Tools[1].ParametersIncomplete {
		t.Fatalf("jsonEmpty: %+v", r.Tools[1])
	}
	params := r.Tools[2].Parameters
	if len(params) != 2 || params[0].Name != "count" || params[0].DeclaredType != "number" || params[1].Name != "path" || params[1].DeclaredType != "string" {
		t.Fatalf("zodMods params: %+v", params)
	}
	equalPtr(t, params[1].Description, "File path")

	// An opaque config may hide inputSchema. A literal extension adds known fields.
	spread := extractSource(t, "spread.ts", setup+`
s.registerTool("opaque", { ...extra, description: "Ping" }, () => 1);
s.registerTool("extended", { inputSchema: z.object({ a: z.string() }).extend({ b: z.string() }) }, () => 1);
`)
	if len(spread.Tools) != 2 || !spread.Tools[0].ParametersIncomplete || spread.Tools[1].ParametersIncomplete ||
		len(spread.Tools[1].Parameters) != 2 || spread.Tools[1].Parameters[0].Name != "a" || spread.Tools[1].Parameters[1].Name != "b" ||
		!slices.Equal(spread.UnresolvedRegistrations, []model.UnresolvedRegistration{
			{Path: "spread.ts", Line: 5, Reason: "unresolved_input_schema"},
		}) {
		t.Fatalf("spread/extended: %+v", spread)
	}
}

func TestV4BoundUnderlyingServer(t *testing.T) {
	src := setup + `import { ListToolsRequestSchema, CallToolRequestSchema } from "@modelcontextprotocol/sdk/types.js";
const other = new MCP({});
const low = s.server;
const setHandler = s.server.setRequestHandler.bind(low);
const setOther = other.server.setRequestHandler.bind(other.server);
setHandler(ListToolsRequestSchema, () => ({tools: [{name: "echo", inputSchema: {type: "object"}}]}));
setOther(ListToolsRequestSchema, () => ({tools: [{name: "echo", inputSchema: {type: "object"}}]}));
setHandler(CallToolRequestSchema, (request) => {
  if (request.params.name === "echo") return "first";
});
other.server.setRequestHandler(CallToolRequestSchema, (request) => {
  if (request.params.name === "echo") return "second";
});
const mismatched = s.server.setRequestHandler.bind(other.server);
mismatched(ListToolsRequestSchema, () => ({tools: [{name: "unbound", inputSchema: {type: "object"}}]}));
`
	r := extractSource(t, "app.ts", src)
	clean(t, r)
	if len(r.Tools) != 2 || r.Tools[0].Name != "echo" || r.Tools[1].Name != "echo" ||
		r.Tools[0].SourceLocation.StartLine != 12 || r.Tools[1].SourceLocation.StartLine != 15 {
		t.Fatalf("listing and dispatcher pairs: %+v", r.Tools)
	}
}

func TestV4TypeScriptFactories(t *testing.T) {
	src := `import { McpServer as MCP } from "@modelcontextprotocol/sdk/server/mcp.js";
import { FastMCP } from "fastmcp";
import type { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { ListToolsRequestSchema, CallToolRequestSchema } from "@modelcontextprotocol/sdk/types.js";
function makeServer() {
  const settings = {name: "local", version: "1"};
  return new MCP(settings);
}
const buildFast = () => new FastMCP({});
function annotated(): Server {
  return otherFactory();
}
const srv = makeServer();
srv.registerTool("from_factory", {}, () => "hello");
buildFast().addTool({name: "from_arrow", execute: () => "hi"});
const low = annotated();
low.setRequestHandler(ListToolsRequestSchema, () => ({tools: [{name: "from_annotation", inputSchema: {type: "object"}}]}));
low.setRequestHandler(CallToolRequestSchema, (request) => {
  if (request.params.name === "from_annotation") return "hi";
});
const hoisted = build();
hoisted.registerTool("hoisted", {}, () => "hi");
function build() { return new MCP({}); }

function shadowed(MCP) { return new MCP({}); }
shadowed(Other).registerTool("not_sdk", {}, () => "hi");
otherFactory().registerTool("unknown", {}, () => "hi");
`
	r := extractSource(t, "app.ts", src)
	var names []string
	for _, tool := range r.Tools {
		names = append(names, tool.Name)
	}
	if !slices.Equal(names, []string{"from_factory", "from_arrow", "from_annotation", "hoisted"}) || len(r.ParseErrors) != 0 {
		t.Fatalf("extraction: %+v", r)
	}
	if !slices.Equal(r.UnresolvedRegistrations, []model.UnresolvedRegistration{
		{Path: "app.ts", Line: 26, Reason: "unresolved_server_receiver"},
		{Path: "app.ts", Line: 27, Reason: "unresolved_server_receiver"},
	}) {
		t.Fatalf("registration gaps: %+v", r.UnresolvedRegistrations)
	}
}

func TestV4TypeScriptMCPIndicators(t *testing.T) {
	for _, tc := range []struct {
		name, source string
		want         []facts.MCPIndicator
	}{
		{"wrappers and subpaths", "require('@cyanheads/mcp-ts-core/helpers');\nimport '@cyanheads/mcp-ts-core';\nimport 'mcp-framework/tools';\nimport 'mcp-framework';", []facts.MCPIndicator{
			{Registration: model.UnresolvedRegistration{Path: "app.js", Line: 1, Reason: "unsupported_mcp_framework"}, Key: "@cyanheads/mcp-ts-core"},
			{Registration: model.UnresolvedRegistration{Path: "app.js", Line: 3, Reason: "unsupported_mcp_framework"}, Key: "mcp-framework"},
		}},
		{"scoped wrapper", "import '@mcp/core';", []facts.MCPIndicator{
			{Registration: model.UnresolvedRegistration{Path: "app.js", Line: 1, Reason: "unsupported_mcp_framework"}, Key: "@mcp/core"},
		}},
		{"manual", "const methods = ['tools/list', \"tools/call\"];", []facts.MCPIndicator{
			{Registration: model.UnresolvedRegistration{Path: "app.js", Line: 1, Reason: "manual_jsonrpc_mcp_dispatch"}},
		}},
		{"commonjs", "require('@modelcontextprotocol/sdk/types.js');", []facts.MCPIndicator{
			{Registration: model.UnresolvedRegistration{Path: "app.js", Line: 1, Reason: "mcp_sdk_no_tools_extracted"}},
		}},
		{"lookalikes", "import './mcp-framework.js';\nimport '@mcputils/core';\nimport '@mcp';\nimport 'mcputils';\nimport 'utility/mcp';\n' tools/list ';\n\"tools/call\";\nobject.addTool({});", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := extractSource(t, "app.js", tc.source)
			clean(t, r)
			if len(r.Tools) != 0 || !slices.Equal(r.MCPIndicators, tc.want) {
				t.Fatalf("coverage evidence: %+v", r)
			}
		})
	}
}

func TestHandlerASTParameterFallback(t *testing.T) {
	src := setup + `import { execSync } from "node:child_process";
import * as fs from "node:fs";
import * as types from "@modelcontextprotocol/sdk/types.js";
import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { runImported } from "./worker.js";

s.registerTool("destructured", { inputSchema: dynamicSchema() }, async ({ url, count, flag, raw, ...rest }: { url: string; count: number; flag?: boolean | null; raw: CustomAlias }) => {
  execSync(url);
  execSync(count);
  execSync(flag);
  execSync(raw);
});

s.registerTool("plain_args", { inputSchema: dynamicSchema() }, async (args) => {
  args.toString();
  fs.writeFileSync(args.path, "x");
  fs.writeFileSync(args["alt"], "y");
  const { dest } = args;
  fs.writeFileSync(dest, "z");
});

s.registerTool("imported_handler", { inputSchema: dynamicSchema() }, runImported);

const low = new Server({});
low.setRequestHandler(types.ListToolsRequestSchema, () => ({
  tools: [
    { name: "low_read", inputSchema: dynamicSchema() },
    { name: "low_other", inputSchema: dynamicSchema() },
  ],
}));
low.setRequestHandler(types.CallToolRequestSchema, async (req) => {
  if (req.params.name === "low_read") {
    return fs.readFileSync(req.params.arguments.path);
  }
  if (req.params.name === "low_other") {
    return fs.readFileSync(req.params.arguments.other);
  }
});`

	workerSrc := `import * as fs from "node:fs";
export async function runImported(args) {
  return fs.readFileSync(args.file);
}`

	r := scan(t, map[string]string{"app.ts": src, "worker.ts": workerSrc},
		opengrep.SinkMatch{RuleID: "cmd-exec", Span: sourceSpan(t, "app.ts", src, "execSync(url)", "url"), TaintedParameter: "{url count flag raw}"},
		opengrep.SinkMatch{RuleID: "cmd-exec", Span: sourceSpan(t, "app.ts", src, "execSync(count)", "count"), TaintedParameter: "{url count flag raw}"},
		opengrep.SinkMatch{RuleID: "cmd-exec", Span: sourceSpan(t, "app.ts", src, "execSync(flag)", "flag"), TaintedParameter: "{url count flag raw}"},
		opengrep.SinkMatch{RuleID: "cmd-exec", Span: sourceSpan(t, "app.ts", src, "execSync(raw)", "raw"), TaintedParameter: "{url count flag raw}"},
		opengrep.SinkMatch{RuleID: "fs-write-taint", Span: sourceSpan(t, "app.ts", src, "args.path", "args.path"), TaintedParameter: "args"},
		opengrep.SinkMatch{RuleID: "fs-write-taint", Span: sourceSpan(t, "app.ts", src, `args["alt"]`, `args["alt"]`), TaintedParameter: "args"},
		opengrep.SinkMatch{RuleID: "fs-write-taint", Span: sourceSpan(t, "app.ts", src, "writeFileSync(dest", "dest"), TaintedParameter: "args"},
		opengrep.SinkMatch{RuleID: "fs-read", Span: sourceSpan(t, "app.ts", src, "req.params.arguments.path", "req.params.arguments.path"), TaintedParameter: "req"},
		opengrep.SinkMatch{RuleID: "fs-read", Span: sourceSpan(t, "worker.ts", workerSrc, "args.file", "args.file"), TaintedParameter: "args"},
	)

	if len(r.ParseErrors) != 0 || len(r.Tools) != 5 {
		t.Fatalf("tools=%+v parseErrors=%+v", r.Tools, r.ParseErrors)
	}

	// Honesty invariant: every opaque-schema tool retains ParametersIncomplete=true and unresolved_input_schema.
	if len(r.UnresolvedRegistrations) != 5 {
		t.Fatalf("unresolved=%+v", r.UnresolvedRegistrations)
	}
	for _, gap := range r.UnresolvedRegistrations {
		if gap.Reason != "unresolved_input_schema" {
			t.Fatalf("unexpected gap %+v", gap)
		}
	}

	byName := make(map[string]model.ToolFact, len(r.Tools))
	for _, tool := range r.Tools {
		if !tool.ParametersIncomplete {
			t.Fatalf("expected ParametersIncomplete=true for %s", tool.Name)
		}
		for _, p := range tool.Parameters {
			if p.DescriptionResolved {
				t.Fatalf("fallback param %s.%s must leave DescriptionResolved=false", tool.Name, p.Name)
			}
		}
		byName[tool.Name] = tool
	}

	destruct := byName["destructured"]
	wantDestruct := []model.Parameter{
		{Name: "count", DeclaredType: "number", TypeUncertain: false},
		{Name: "flag", DeclaredType: "boolean | null", TypeUncertain: false},
		{Name: "raw", DeclaredType: "", TypeUncertain: true},
		{Name: "url", DeclaredType: "string", TypeUncertain: false},
	}
	if !reflect.DeepEqual(destruct.Parameters, wantDestruct) {
		t.Fatalf("destructured params=%+v, want %+v", destruct.Parameters, wantDestruct)
	}

	plain := byName["plain_args"]
	wantPlain := []model.Parameter{
		{Name: "alt", TypeUncertain: true},
		{Name: "dest", TypeUncertain: true},
		{Name: "path", TypeUncertain: true},
	}
	if !reflect.DeepEqual(plain.Parameters, wantPlain) {
		t.Fatalf("plain_args params=%+v, want %+v", plain.Parameters, wantPlain)
	}

	imp := byName["imported_handler"]
	if !reflect.DeepEqual(imp.Parameters, []model.Parameter{{Name: "file", TypeUncertain: true}}) {
		t.Fatalf("imported_handler params=%+v", imp.Parameters)
	}

	lowRead := byName["low_read"]
	if !reflect.DeepEqual(lowRead.Parameters, []model.Parameter{{Name: "path", TypeUncertain: true}}) {
		t.Fatalf("low_read params=%+v", lowRead.Parameters)
	}
	lowOther := byName["low_other"]
	if !reflect.DeepEqual(lowOther.Parameters, []model.Parameter{{Name: "other", TypeUncertain: true}}) {
		t.Fatalf("low_other params=%+v", lowOther.Parameters)
	}

	evalRes := rules.Evaluate(r.Tools, r.Matches, false)
	var cmdParams, writeParams, readTools []string
	for _, f := range evalRes.Findings {
		switch f.ID {
		case "CMD-INJECTION":
			for _, ev := range f.Evidence {
				if ev.Detail == "Tool parameter" {
					cmdParams = append(cmdParams, ev.RedactedExcerpt)
				}
			}
		case "FS-PATH-TRAVERSAL-WRITE":
			for _, ev := range f.Evidence {
				if ev.Detail == "Tool parameter" {
					writeParams = append(writeParams, ev.RedactedExcerpt)
				}
			}
		case "FS-PATH-TRAVERSAL":
			readTools = append(readTools, f.ToolID)
		}
	}
	slices.Sort(cmdParams)
	slices.Sort(writeParams)
	slices.Sort(readTools)
	if !slices.Equal(cmdParams, []string{"raw", "url"}) {
		t.Fatalf("cmdParams=%v, want [raw url]", cmdParams)
	}
	if !slices.Equal(writeParams, []string{"alt", "dest", "path"}) {
		t.Fatalf("writeParams=%v, want [alt dest path]", writeParams)
	}
	if !slices.Equal(readTools, []string{"ts:app.ts:imported_handler", "ts:app.ts:low_read"}) {
		t.Fatalf("readTools=%v", readTools)
	}
}

func TestV6ServerPropagationAndCrossFileConstsTS(t *testing.T) {
	t.Run("exported singleton across files with sink attribution", func(t *testing.T) {
		serverSrc := `import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
export const server = new McpServer({ name: "demo", version: "1.0.0" });
`
		toolSrc := `import { z } from "zod";
import { execSync } from "node:child_process";
import { server } from "../server.js";

server.registerTool("run_cmd", {
  description: "Run command",
  inputSchema: { cmd: z.string() },
}, async ({ cmd }) => {
  return execSync(cmd);
});
`
		r := scan(t, map[string]string{
			"server.ts":  serverSrc,
			"tools/a.ts": toolSrc,
		}, opengrep.SinkMatch{
			RuleID:           "cmd-exec",
			Span:             sourceSpan(t, "tools/a.ts", toolSrc, "execSync(cmd)", "cmd"),
			TaintedParameter: "{ cmd }",
		})
		clean(t, r)
		if len(r.Tools) != 1 || r.Tools[0].ToolID != "ts:tools/a.ts:run_cmd" {
			t.Fatalf("tools=%+v", r.Tools)
		}
		evalRes := rules.Evaluate(r.Tools, r.Matches, false)
		if len(evalRes.Findings) != 1 || evalRes.Findings[0].ID != "CMD-INJECTION" || evalRes.Findings[0].ToolID != "ts:tools/a.ts:run_cmd" {
			t.Fatalf("findings=%+v", evalRes.Findings)
		}
	})

	t.Run("cross-file factory chained helpers and split low-level server", func(t *testing.T) {
		files := map[string]string{
			"factory.js": `import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { Server } from "@modelcontextprotocol/sdk/server/index.js";
export function createServer() {
  return new McpServer({ name: "js", version: "1.0.0" });
}
export function createLowServer() {
  return new Server({ name: "low", version: "1.0.0" });
}
`,
			"all_tools.js": `import { registerAuthTools } from "./auth_tools.js";
export function registerAllTools(srv) {
  registerAuthTools(srv);
}
`,
			"auth_tools.js": `import { z } from "zod";
export function registerAuthTools(s) {
  s.registerTool("auth_check", { description: "Auth", inputSchema: { token: z.string() } }, async ({ token }) => token);
}
`,
			"low_list.js": `import { ListToolsRequestSchema } from "@modelcontextprotocol/sdk/types.js";
export function registerList(srv) {
  srv.setRequestHandler(ListToolsRequestSchema, async () => ({
    tools: [{ name: "low_ping", inputSchema: { type: "object", properties: { host: { type: "string" } } } }],
  }));
}
`,
			"low_call.js": `import { CallToolRequestSchema } from "@modelcontextprotocol/sdk/types.js";
export function registerCall(srv) {
  srv.setRequestHandler(CallToolRequestSchema, async (req) => {
    if (req.params.name === "low_ping") {
      return req.params.arguments.host;
    }
  });
}
`,
			"index.js": `import { createServer, createLowServer } from "./factory.js";
import { registerAllTools } from "./all_tools.js";
import { registerList } from "./low_list.js";
import { registerCall } from "./low_call.js";

const server = createServer();
registerAllTools(server);

const low = createLowServer();
registerList(low);
registerCall(low);
`,
		}
		r := scan(t, files)
		clean(t, r)
		if len(r.Tools) != 2 {
			t.Fatalf("tools=%+v", r.Tools)
		}
		var names []string
		for _, tool := range r.Tools {
			names = append(names, tool.Name)
		}
		slices.Sort(names)
		if !slices.Equal(names, []string{"auth_check", "low_ping"}) {
			t.Fatalf("names=%v", names)
		}
	})

	t.Run("options object and constructor injection suppress unresolved_server_receiver", func(t *testing.T) {
		files := map[string]string{
			"git_tools.ts": `import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
export class GitTools {
  private server: any;
  constructor(srv: any) {
    this.server = srv;
  }
  register() {
    this.server.registerTool("git_log", { description: "Git log" }, async () => "log");
  }
}
export function registerDestructured({ server, db }: any) {
  server.registerTool("opts_destruct", { description: "Destructured" }, async () => "ok");
}
export function registerMember(opts: any) {
  opts.server.registerTool("opts_member", { description: "Member" }, async () => "ok");
}
`,
			"app.ts": `import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { GitTools, registerDestructured, registerMember } from "./git_tools.js";

const srv = new McpServer({ name: "app", version: "1.0.0" });
const gt = new GitTools(srv);
gt.register();
const opts = { server: srv, db: {} };
registerDestructured(opts);
registerMember({ server: srv });
`,
		}
		r := scan(t, files)
		clean(t, r)
		var names []string
		for _, tool := range r.Tools {
			names = append(names, tool.Name)
		}
		slices.Sort(names)
		if !slices.Equal(names, []string{"git_log", "opts_destruct", "opts_member"}) {
			t.Fatalf("tools=%+v", r.Tools)
		}
	})

	t.Run("cross-file const object-property and TS enum resolution", func(t *testing.T) {
		files := map[string]string{
			"consts.ts": `export const SINGLE_NAME = "single_tool";
export const TOOL_NAMES = {
  AUDIT: "audit_tool",
  RES_URI: "doc://guide",
  RES_NAME: "guide_doc",
} as const;
export const AUDIT_TOOL = {
  name: "cfg_tool",
  description: "Configured description",
  title: "Configured Title",
};
export enum ToolName {
  Run = "enum_run",
}
`,
			"barrel.ts": `export { SINGLE_NAME, TOOL_NAMES, AUDIT_TOOL, ToolName } from "./consts.js";`,
			"app.ts": `import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { ListToolsRequestSchema, CallToolRequestSchema } from "@modelcontextprotocol/sdk/types.js";
import { SINGLE_NAME, TOOL_NAMES, AUDIT_TOOL, ToolName } from "./barrel.js";

const mcp = new McpServer({ name: "mcp", version: "1.0.0" });
mcp.registerTool(SINGLE_NAME, { description: AUDIT_TOOL.description, title: AUDIT_TOOL.title }, async () => "ok");
mcp.registerTool(AUDIT_TOOL.name, { description: "ok" }, async () => "ok");
mcp.registerResource(TOOL_NAMES.RES_NAME, TOOL_NAMES.RES_URI, {}, async () => "doc");

const low = new Server({ name: "low", version: "1.0.0" });
low.setRequestHandler(ListToolsRequestSchema, async () => ({
  tools: [
    { name: TOOL_NAMES.AUDIT, inputSchema: { type: "object" } },
    { name: ToolName.Run, inputSchema: { type: "object" } },
  ],
}));
low.setRequestHandler(CallToolRequestSchema, async (req) => {
  switch (req.params.name) {
    case TOOL_NAMES.AUDIT:
      return "audited";
    case ToolName.Run:
      return "ran";
  }
});
`,
		}
		r := scan(t, files)
		clean(t, r)
		if len(r.Tools) != 4 || len(r.Resources) != 1 {
			t.Fatalf("tools=%+v resources=%+v", r.Tools, r.Resources)
		}
		if r.Tools[0].Name != "single_tool" || *r.Tools[0].DeclaredDescription != "Configured description" || *r.Tools[0].DeclaredTitle != "Configured Title" {
			t.Fatalf("tool[0]=%+v", r.Tools[0])
		}
		if r.Tools[1].Name != "cfg_tool" || r.Tools[2].Name != "audit_tool" || r.Tools[3].Name != "enum_run" {
			t.Fatalf("tools=%+v", r.Tools)
		}
		if r.Resources[0].Name != "guide_doc" || r.Resources[0].URITemplate != "doc://guide" {
			t.Fatalf("resource=%+v", r.Resources[0])
		}
		if r.Tools[2].SourceLocation.StartLine != 20 || r.Tools[3].SourceLocation.StartLine != 22 {
			t.Fatalf("dispatch spans: %+v %+v", r.Tools[2].SourceLocation, r.Tools[3].SourceLocation)
		}
	})

	t.Run("negative controls V6-RISK-03", func(t *testing.T) {
		files := map[string]string{
			"consts.ts": `export const MUT_NAMES = { A: "stale_a" };
MUT_NAMES.A = "changed";
export enum MutEnum { X = "stale_x" }
MutEnum.X = "changed";
`,
			"http_app.ts": `import express from "express";
import http from "node:http";
export function setupExpress(server: any) {
  server.get("/health", () => "ok");
  server.tool("not_mcp", () => "no");
}
const app = express();
setupExpress(app);
const httpSrv = http.createServer();
setupExpress(httpSrv);
const foo = { tool: () => {} };
foo.tool("not_mcp_either", () => "no");
`,
			"depth.ts": `import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
const root = new McpServer({ name: "d", version: "1.0.0" });
function d1(s: any) { d2(s); }
function d2(s: any) { d3(s); }
function d3(s: any) { d4(s); }
function d4(s: any) {
  s.tool("depth4_ok", () => "ok");
  d5(s);
}
function d5(s: any) {
  s.tool("depth5_stop", () => "stop");
}
d1(root);
`,
			"isolated.ts": `import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { ListToolsRequestSchema, CallToolRequestSchema } from "@modelcontextprotocol/sdk/types.js";
import { MUT_NAMES, MutEnum } from "./consts.js";

const srvA = new Server({ name: "a", version: "1.0.0" });
const srvB = new Server({ name: "b", version: "1.0.0" });
function regList(s: any) {
  s.setRequestHandler(ListToolsRequestSchema, async () => ({
    tools: [{ name: "isolated_tool", inputSchema: { type: "object" } }],
  }));
}
function regCall(s: any) {
  s.setRequestHandler(CallToolRequestSchema, async (req: any) => {
    if (req.params.name === "isolated_tool") return "ok";
  });
}
regList(srvA);
regCall(srvB);

const mcp = new (await import("@modelcontextprotocol/sdk/server/mcp.js")).McpServer({});
`,
			"mut_use.ts": `import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { MUT_NAMES, MutEnum } from "./consts.js";
const m = new McpServer({ name: "m", version: "1.0.0" });
m.tool(MUT_NAMES.A, () => "x");
m.tool(MutEnum.X, () => "y");
`,
		}
		r := scan(t, files)
		if len(r.ParseErrors) != 0 {
			t.Fatalf("parseErrors=%+v", r.ParseErrors)
		}
		var names []string
		for _, tool := range r.Tools {
			names = append(names, tool.Name)
		}
		// depth4_ok, isolated_tool (from srvA), and 2 unresolved computed names from MUT_NAMES.A & MutEnum.X
		if !slices.Contains(names, "depth4_ok") || slices.Contains(names, "depth5_stop") ||
			slices.Contains(names, "not_mcp") || slices.Contains(names, "not_mcp_either") ||
			slices.Contains(names, "stale_a") || slices.Contains(names, "stale_x") {
			t.Fatalf("unexpected tool names: %v", names)
		}
		var reasons []string
		for _, g := range r.UnresolvedRegistrations {
			reasons = append(reasons, g.Reason)
		}
		slices.Sort(reasons)
		// 2 computed_name (MUT_NAMES.A, MutEnum.X) + 1 unresolved_dispatch (isolated_tool srvA != srvB)
		if !slices.Equal(reasons, []string{"computed_name", "computed_name", "unresolved_dispatch"}) {
			t.Fatalf("unexpected gaps: %+v", r.UnresolvedRegistrations)
		}
	})
}

func TestHandlerTableArgumentProvenance(t *testing.T) {
	makeSrc := func(dispatchCall string) string {
		return lowSetup + `import * as fs from "node:fs";
function readDoc(args: { path: string }) {
  return fs.readFileSync(args.path, "utf8");
}
const handlers: Record<string, any> = {
  read_doc: readDoc,
};
s.setRequestHandler(types.ListToolsRequestSchema, async () => ({
  tools: [{
    name: "read_doc",
    description: "Read a document",
    inputSchema: { type: "object", properties: { path: { type: "string" } } },
  }],
}));
s.setRequestHandler(types.CallToolRequestSchema, async (req) => {
  return ` + dispatchCall + `;
});
`
	}

	t.Run("literal object argument produces zero gating findings", func(t *testing.T) {
		src := makeSrc(`handlers[req.params.name]({ path: "README.md" })`)
		r := scan(t, map[string]string{"app.ts": src}, opengrep.SinkMatch{
			RuleID:           "fs-read",
			Span:             sourceSpan(t, "app.ts", src, `fs.readFileSync(args.path, "utf8")`, "args.path"),
			TaintedParameter: "args",
		})
		clean(t, r)
		if len(r.Tools) != 1 || r.Tools[0].Name != "read_doc" || r.Tools[0].SourceLocation.StartLine != 6 {
			t.Fatalf("expected handler identity preserved for read_doc: %+v", r.Tools)
		}
		if len(r.Matches) != 0 {
			t.Fatalf("expected zero parameter-dependent matches for literal dispatch, got %+v", r.Matches)
		}
		evalRes := rules.Evaluate(r.Tools, r.Matches, false)
		if len(evalRes.Findings) != 0 {
			t.Fatalf("expected zero gating findings for literal dispatch, got %+v", evalRes.Findings)
		}
	})

	t.Run("forwarded req.params.arguments retains FS-PATH-TRAVERSAL finding", func(t *testing.T) {
		src := makeSrc(`handlers[req.params.name](req.params.arguments)`)
		r := scan(t, map[string]string{"app.ts": src}, opengrep.SinkMatch{
			RuleID:           "fs-read",
			Span:             sourceSpan(t, "app.ts", src, `fs.readFileSync(args.path, "utf8")`, "args.path"),
			TaintedParameter: "args",
		})
		clean(t, r)
		if len(r.Tools) != 1 || r.Tools[0].SourceLocation.StartLine != 6 {
			t.Fatalf("tools=%+v", r.Tools)
		}
		evalRes := rules.Evaluate(r.Tools, r.Matches, false)
		if len(evalRes.Findings) != 1 || evalRes.Findings[0].ID != "FS-PATH-TRAVERSAL" || evalRes.Findings[0].ToolID != r.Tools[0].ToolID {
			t.Fatalf("expected FS-PATH-TRAVERSAL finding, got %+v", evalRes.Findings)
		}
	})

	t.Run("structural sink still attaches when handler receives literal arguments", func(t *testing.T) {
		src := lowSetup + `import { execSync } from "node:child_process";
function runFixed(args: { path: string }) {
  return execSync("ls");
}
const handlers: Record<string, any> = { run_fixed: runFixed };
s.setRequestHandler(types.ListToolsRequestSchema, async () => ({
  tools: [{
    name: "run_fixed",
    description: "Run fixed command",
    annotations: { readOnlyHint: true },
    inputSchema: { type: "object", properties: { path: { type: "string" } } },
  }],
}));
s.setRequestHandler(types.CallToolRequestSchema, async (req) => {
  return handlers[req.params.name]({ path: "README.md" });
});
`
		r := scan(t, map[string]string{"app.ts": src}, opengrep.SinkMatch{
			RuleID: "exec",
			Span:   sourceSpan(t, "app.ts", src, `execSync("ls")`, `execSync("ls")`),
		})
		clean(t, r)
		evalRes := rules.Evaluate(r.Tools, r.Matches, false)
		if len(evalRes.Findings) != 1 || evalRes.Findings[0].ID != "CONTRACT-READONLY-WRITE" {
			t.Fatalf("expected structural CONTRACT-READONLY-WRITE finding on resolved handler, got %+v", evalRes.Findings)
		}
	})

	t.Run("delegated table router requires matching forwarded argument slot", func(t *testing.T) {
		makeDelegated := func(call string) string {
			return lowSetup + `import * as fs from "node:fs";
function readDoc(args: { path: string }) {
  return fs.readFileSync(args.path, "utf8");
}
const handlers: Record<string, any> = { read_doc: readDoc };
function dispatch(name: string, extra: any, args: any) {
  return ` + call + `;
}
s.setRequestHandler(types.ListToolsRequestSchema, async () => ({
  tools: [{
    name: "read_doc",
    description: "Read a document",
    inputSchema: { type: "object", properties: { path: { type: "string" } } },
  }],
}));
s.setRequestHandler(types.CallToolRequestSchema, async (req) => {
  return dispatch(req.params.name, { path: "README.md" }, req.params.arguments);
});
`
		}
		wrongSlot := makeDelegated(`handlers[name](extra)`)
		rWrong := scan(t, map[string]string{"app.ts": wrongSlot}, opengrep.SinkMatch{
			RuleID:           "fs-read",
			Span:             sourceSpan(t, "app.ts", wrongSlot, `fs.readFileSync(args.path, "utf8")`, "args.path"),
			TaintedParameter: "args",
		})
		clean(t, rWrong)
		if len(rules.Evaluate(rWrong.Tools, rWrong.Matches, false).Findings) != 0 {
			t.Fatalf("expected zero findings when wrong delegated param forwarded, got %+v", rWrong.Matches)
		}

		rightSlot := makeDelegated(`handlers[name](args)`)
		rRight := scan(t, map[string]string{"app.ts": rightSlot}, opengrep.SinkMatch{
			RuleID:           "fs-read",
			Span:             sourceSpan(t, "app.ts", rightSlot, `fs.readFileSync(args.path, "utf8")`, "args.path"),
			TaintedParameter: "args",
		})
		clean(t, rRight)
		evalRight := rules.Evaluate(rRight.Tools, rRight.Matches, false)
		if len(evalRight.Findings) != 1 || evalRight.Findings[0].ID != "FS-PATH-TRAVERSAL" {
			t.Fatalf("expected FS-PATH-TRAVERSAL when forwarded args slot matches, got %+v", evalRight.Findings)
		}
	})

	t.Run("multi-argument table dispatch preserves provenance with extra context params", func(t *testing.T) {
		// Standard (req, extra) callback forwarding (req.params.arguments, extra)
		argsExtraSrc := lowSetup + `import * as fs from "node:fs";
function readDoc(args: { path: string }, _extra: any) {
  return fs.readFileSync(args.path, "utf8");
}
const handlers: Record<string, any> = { read_doc: readDoc };
s.setRequestHandler(types.ListToolsRequestSchema, async () => ({
  tools: [{
    name: "read_doc",
    description: "Read a document",
    inputSchema: { type: "object", properties: { path: { type: "string" } } },
  }],
}));
s.setRequestHandler(types.CallToolRequestSchema, async (req, extra) => {
  return handlers[req.params.name](req.params.arguments, extra);
});
`
		r1 := scan(t, map[string]string{"app.ts": argsExtraSrc}, opengrep.SinkMatch{
			RuleID:           "fs-read",
			Span:             sourceSpan(t, "app.ts", argsExtraSrc, `fs.readFileSync(args.path, "utf8")`, "args.path"),
			TaintedParameter: "args",
		})
		clean(t, r1)
		if eval1 := rules.Evaluate(r1.Tools, r1.Matches, false); len(eval1.Findings) != 1 || eval1.Findings[0].ID != "FS-PATH-TRAVERSAL" {
			t.Fatalf("(req.params.arguments, extra) expected FS-PATH-TRAVERSAL, got %+v", eval1.Findings)
		}

		// Standard (req, extra) callback forwarding (req, extra)
		reqExtraSrc := lowSetup + `import * as fs from "node:fs";
function readDoc(req: any, _extra: any) {
  return fs.readFileSync(req.params.arguments.path, "utf8");
}
const handlers: Record<string, any> = { read_doc: readDoc };
s.setRequestHandler(types.ListToolsRequestSchema, async () => ({
  tools: [{
    name: "read_doc",
    description: "Read a document",
    inputSchema: { type: "object", properties: { path: { type: "string" } } },
  }],
}));
s.setRequestHandler(types.CallToolRequestSchema, async (req, extra) => {
  return handlers[req.params.name](req, extra);
});
`
		r2 := scan(t, map[string]string{"app.ts": reqExtraSrc}, opengrep.SinkMatch{
			RuleID:           "fs-read",
			Span:             sourceSpan(t, "app.ts", reqExtraSrc, `fs.readFileSync(req.params.arguments.path, "utf8")`, "req.params.arguments.path"),
			TaintedParameter: "req",
		})
		clean(t, r2)
		if eval2 := rules.Evaluate(r2.Tools, r2.Matches, false); len(eval2.Findings) != 1 || eval2.Findings[0].ID != "FS-PATH-TRAVERSAL" {
			t.Fatalf("(req, extra) expected FS-PATH-TRAVERSAL, got %+v", eval2.Findings)
		}

		// Delegated dispatch(name, args, ctx) forwarding (args, ctx)
		delegatedCtxSrc := lowSetup + `import * as fs from "node:fs";
function readDoc(args: { path: string }, _ctx: any) {
  return fs.readFileSync(args.path, "utf8");
}
const handlers: Record<string, any> = { read_doc: readDoc };
function dispatch(name: string, args: any, ctx: any) {
  return handlers[name](args, ctx);
}
s.setRequestHandler(types.ListToolsRequestSchema, async () => ({
  tools: [{
    name: "read_doc",
    description: "Read a document",
    inputSchema: { type: "object", properties: { path: { type: "string" } } },
  }],
}));
s.setRequestHandler(types.CallToolRequestSchema, async (req, extra) => {
  return dispatch(req.params.name, req.params.arguments, extra);
});
`
		r3 := scan(t, map[string]string{"app.ts": delegatedCtxSrc}, opengrep.SinkMatch{
			RuleID:           "fs-read",
			Span:             sourceSpan(t, "app.ts", delegatedCtxSrc, `fs.readFileSync(args.path, "utf8")`, "args.path"),
			TaintedParameter: "args",
		})
		clean(t, r3)
		if eval3 := rules.Evaluate(r3.Tools, r3.Matches, false); len(eval3.Findings) != 1 || eval3.Findings[0].ID != "FS-PATH-TRAVERSAL" {
			t.Fatalf("dispatch(name, args, ctx) expected FS-PATH-TRAVERSAL, got %+v", eval3.Findings)
		}
	})
}

func TestWildcardServerReExportDepthAndCycle(t *testing.T) {
	t.Run("wildcard and mixed re-exports honor four-hop limit", func(t *testing.T) {
		files := map[string]string{
			"server.ts": `import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
export const server = new McpServer({ name: "s", version: "1.0.0" });
`,
			"h1.ts": `export * from "./server.js";`,
			"h2.ts": `export * from "./h1.js";`,
			"h3.ts": `export * from "./h2.js";`,
			"h4.ts": `export * from "./h3.js";`,
			"h5.ts": `export * from "./h4.js";`,
			"h6.ts": `export * from "./h5.js";`,
			"h7.ts": `export * from "./h6.js";`,
			"m1.ts": `export { server } from "./server.js";`,
			"m2.ts": `export * from "./m1.js";`,
			"m3.ts": `export { server } from "./m2.js";`,
			"m4.ts": `export * from "./m3.js";`,
			"m5.ts": `export { server } from "./m4.js";`,
		}

		for _, tc := range []struct {
			name        string
			importFrom  string
			wantResolve bool
		}{
			{name: "1-hop wildcard resolves", importFrom: "./h1.js", wantResolve: true},
			{name: "4-hop wildcard resolves", importFrom: "./h4.js", wantResolve: true},
			{name: "5-hop wildcard exceeds depth limit", importFrom: "./h5.js", wantResolve: false},
			{name: "7-hop wildcard exceeds depth limit", importFrom: "./h7.js", wantResolve: false},
			{name: "4-hop mixed named and wildcard resolves", importFrom: "./m4.js", wantResolve: true},
			{name: "5-hop mixed named and wildcard exceeds depth limit", importFrom: "./m5.js", wantResolve: false},
		} {
			t.Run(tc.name, func(t *testing.T) {
				caseFiles := make(map[string]string, len(files)+1)
				for k, v := range files {
					caseFiles[k] = v
				}
				caseFiles["app.ts"] = `import { server } from "` + tc.importFrom + `";
server.registerTool("ping", { description: "Ping" }, async () => "pong");
`
				r := scan(t, caseFiles)
				if len(r.ParseErrors) != 0 {
					t.Fatalf("unexpected parse errors: %+v", r.ParseErrors)
				}
				if tc.wantResolve {
					clean(t, r)
					if len(r.Tools) != 1 || r.Tools[0].Name != "ping" {
						t.Fatalf("expected ping resolved, got %+v", r.Tools)
					}
				} else {
					if len(r.Tools) != 0 {
						t.Fatalf("expected deep re-export to stop at 4 hops, got tools=%+v", r.Tools)
					}
					if !slices.ContainsFunc(r.MCPIndicators, func(ind facts.MCPIndicator) bool {
						return ind.Registration.Reason == facts.MCPNoTools
					}) {
						t.Fatalf("expected mcp_no_tools indicator when server import exceeds depth limit, got %+v", r.MCPIndicators)
					}
				}
			})
		}
	})

	t.Run("wildcard cycle does not exhaust budget for independent registrations", func(t *testing.T) {
		files := map[string]string{
			"cyc_a.ts": `export * from "./cyc_b.js";`,
			"cyc_b.ts": `export * from "./cyc_a.js";`,
			"app.ts": `import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { ghostServer } from "./cyc_a.js";

ghostServer.registerTool("cyclic_dead", { description: "Unreachable" }, async () => "no");

const localServer = new McpServer({ name: "local", version: "1.0.0" });
localServer.registerTool("independent_ok", { description: "Independent tool" }, async () => "ok");
`,
		}
		r := scan(t, files)
		if len(r.ParseErrors) != 0 {
			t.Fatalf("wildcard cycle should not trigger resource_limit parse error: %+v", r.ParseErrors)
		}
		if len(r.Tools) != 1 || r.Tools[0].Name != "independent_ok" {
			t.Fatalf("expected independent_ok preserved despite wildcard cycle, got %+v", r.Tools)
		}
		if len(r.UnresolvedRegistrations) != 1 || r.UnresolvedRegistrations[0].Reason != "unresolved_server_receiver" {
			t.Fatalf("expected only unresolved_server_receiver for ghostServer, got %+v", r.UnresolvedRegistrations)
		}
	})
}

func TestOneHopRegistrationWrappers(t *testing.T) {
	t.Run("same-file positional registerTool and tool wrappers with taint", func(t *testing.T) {
		source := `import { McpServer } from "@modelcontextprotocol/server";
import { z } from "zod";
const server = new McpServer({ name: "obsidian", version: "1.0.0" });

// Hoisted call before function declaration.
tool("read_note", "Read a note", { path: z.string().describe("Note path") }, async ({ path }) => {
  return readFile(path);
});

function tool(name: string, description: string, inputSchema: any, cb: any) {
  return server.registerTool(name, { description, inputSchema }, async (args) => {
    try {
      return await cb(args);
    } catch (err) {
      return { isError: true, content: [{ type: "text", text: String(err) }] };
    }
  });
}

const quick = (name: string, schema: any, cb: any) => server.tool(name, schema, cb);
quick("list_notes", { dir: z.string() }, async ({ dir }) => {
  return listDir(dir);
});
quick("ping", { readOnlyHint: true }, async () => "pong");

function withConfig(name: string, config: any, cb: any) {
  server.registerTool(name, config, cb);
}
withConfig("delete_note", {
  title: "Delete Note",
  description: "Deletes a note",
  inputSchema: z.object({ file: z.string() }),
  annotations: { destructiveHint: true },
}, async ({ file }) => {
  return unlinkFile(file);
});

function withCtx(name: string, schema: any, cb: any) {
  server.registerTool(name, { inputSchema: z.object(schema), annotations: { readOnlyHint: true } }, async (args) => {
    return await cb(ctx, args);
  });
}
withCtx("search", { query: z.string() }, async (client, { query }) => {
  return runSearch(query);
});
`
		matches := []opengrep.SinkMatch{
			{RuleID: "fs-read", Span: sourceSpan(t, "factory.ts", source, "readFile(path)", "path"), TaintedParameter: "{path}"},
			{RuleID: "fs-read", Span: sourceSpan(t, "factory.ts", source, "listDir(dir)", "dir"), TaintedParameter: "{dir}"},
			{RuleID: "fs-delete-taint", Span: sourceSpan(t, "factory.ts", source, "unlinkFile(file)", "file"), TaintedParameter: "{file}"},
			{RuleID: "cmd-exec", Span: sourceSpan(t, "factory.ts", source, "runSearch(query)", "query"), TaintedParameter: "{query}"},
		}
		r := scan(t, map[string]string{"factory.ts": source}, matches...)
		clean(t, r)
		if len(r.Tools) != 5 {
			t.Fatalf("got %d tools: %+v", len(r.Tools), r.Tools)
		}
		byName := make(map[string]model.ToolFact, len(r.Tools))
		for _, tool := range r.Tools {
			byName[tool.Name] = tool
		}
		readNote := byName["read_note"]
		equalPtr(t, readNote.DeclaredDescription, "Read a note")
		if len(readNote.Parameters) != 1 || readNote.Parameters[0].Name != "path" || readNote.Parameters[0].DeclaredType != "string" {
			t.Fatalf("read_note params: %+v", readNote)
		}
		equalPtr(t, readNote.Parameters[0].Description, "Note path")
		equalPtr(t, byName["ping"].Annotations.ReadOnlyHint, true)
		equalPtr(t, byName["delete_note"].DeclaredTitle, "Delete Note")
		equalPtr(t, byName["delete_note"].Annotations.DestructiveHint, true)
		equalPtr(t, byName["search"].Annotations.ReadOnlyHint, true)

		if len(r.Matches) != 4 {
			t.Fatalf("expected 4 attributed matches, got %+v", r.Matches)
		}
		wantMatch := map[string]string{
			byName["read_note"].ToolID:   "path",
			byName["list_notes"].ToolID:  "dir",
			byName["delete_note"].ToolID: "file",
			byName["search"].ToolID:      "query",
		}
		for _, m := range r.Matches {
			if wantMatch[m.ToolID] != m.TaintedParameter {
				t.Fatalf("unexpected match attribution: %+v (want %+v)", m, wantMatch)
			}
		}
	})

	t.Run("same-file config-object wrappers (destructured, body-destructured, member-access, rest, const def)", func(t *testing.T) {
		source := setup + `
function tool({ name, description, schema: inputSchema, annotations, execute: handler }: any) {
  s.registerTool(name, { description, inputSchema: inputSchema ?? {}, annotations }, handler);
}
tool({
  name: "audit",
  description: "Audit URL",
  schema: { url: z.string() },
  annotations: { openWorldHint: true },
  execute: async ({ url }) => {
    return fetchUrl(url);
  },
});
tool({
  name: "status",
  execute: async () => "ok",
});

function fromBody(def: any) {
  const { name, description, inputSchema, handler } = def;
  s.registerTool(name, { description, inputSchema }, handler);
}
const READ_DEF = {
  name: "read_const",
  description: "Read via const def",
  inputSchema: { path: z.string() },
  handler: async ({ path }) => {
    return readConst(path);
  },
};
fromBody(READ_DEF);

const fromMember = (def: any) => s.registerTool(def.name, { description: def.description, inputSchema: def.inputSchema }, def.handler);
fromMember({ name: "member_tool", description: "Via member", inputSchema: { q: z.string() }, handler: async ({ q }) => q });

function withRest({ name, handler, ...config }: any) {
  s.registerTool(name, config, handler);
}
withRest({ name: "rest_tool", description: "Rest cfg", inputSchema: { id: z.number() }, handler: async ({ id }) => id });
`
		matches := []opengrep.SinkMatch{
			{RuleID: "ssrf-url", Span: sourceSpan(t, "app.ts", source, "fetchUrl(url)", "url"), TaintedParameter: "{url}"},
			{RuleID: "fs-read", Span: sourceSpan(t, "app.ts", source, "readConst(path)", "path"), TaintedParameter: "{path}"},
		}
		r := scan(t, map[string]string{"app.ts": source}, matches...)
		clean(t, r)
		if len(r.Tools) != 5 {
			t.Fatalf("got %d tools: %+v", len(r.Tools), r.Tools)
		}
		byName := make(map[string]model.ToolFact, len(r.Tools))
		for _, tool := range r.Tools {
			byName[tool.Name] = tool
		}
		equalPtr(t, byName["audit"].DeclaredDescription, "Audit URL")
		equalPtr(t, byName["audit"].Annotations.OpenWorldHint, true)
		if len(byName["status"].Parameters) != 0 || byName["status"].ParametersIncomplete {
			t.Fatalf("status should be zero-arg complete: %+v", byName["status"])
		}
		equalPtr(t, byName["read_const"].DeclaredDescription, "Read via const def")
		equalPtr(t, byName["member_tool"].DeclaredDescription, "Via member")
		equalPtr(t, byName["rest_tool"].DeclaredDescription, "Rest cfg")
		if len(byName["rest_tool"].Parameters) != 1 || byName["rest_tool"].Parameters[0].DeclaredType != "number" {
			t.Fatalf("rest_tool params: %+v", byName["rest_tool"])
		}
		if len(r.Matches) != 2 {
			t.Fatalf("expected 2 matches, got %+v", r.Matches)
		}
	})

	t.Run("cross-file module-exported wrappers, barrels, server-param wrappers, and propagated enclosing server", func(t *testing.T) {
		toolsSrc := `import { z } from "zod";
import { tool } from "./barrel.js";
import * as srv from "./server.js";
import { addSafeTool } from "./helpers.js";
import { AUDIT_NAME, AUDIT_DESC } from "./consts.js";
import { auditSchema } from "./schemas.js";
import { handleAudit } from "./handlers.js";

tool({
  name: AUDIT_NAME,
  description: AUDIT_DESC,
  inputSchema: auditSchema,
  handler: handleAudit,
});

srv.tool({
  name: "inline_seo",
  description: "Fetch page",
  inputSchema: { url: z.string() },
  handler: async ({ url }) => {
    return fetchPage(url);
  },
});

export function registerExtra(server: any) {
  addSafeTool(server, "via_helper", { cmd: z.string() }, async ({ cmd }) => {
    return runCmd(cmd);
  });
  const localTool = (name: string, schema: any, cb: any) => server.tool(name, schema, cb);
  localTool("via_enclosing", { path: z.string() }, async ({ path }) => {
    return readLocal(path);
  });
}
`
		handlersSrc := `export async function handleAudit({ target }: { target: string }) {
  return auditFetch(target);
}
`
		files := map[string]string{
			"consts.ts": `export const AUDIT_NAME = "seo_audit";
export const AUDIT_DESC = "Run SEO audit";`,
			"schemas.ts": `import { z } from "zod";
export const auditSchema = z.object({ target: z.string() });`,
			"handlers.ts": handlersSrc,
			"server.ts": `import { McpServer } from "@modelcontextprotocol/server";
export const server = new McpServer({ name: "seo", version: "1.0.0" });
export function tool({ name, description, inputSchema, handler }: any) {
  server.registerTool(name, { description, inputSchema }, handler);
}
`,
			"barrel.ts": `export { tool } from "./server.js";`,
			"helpers.ts": `export function addSafeTool(server: any, name: string, schema: any, cb: any) {
  server.registerTool(name, { inputSchema: schema }, cb);
}`,
			"tools.ts": toolsSrc,
			"index.ts": `import { server } from "./server.js";
import { registerExtra } from "./tools.js";
registerExtra(server);`,
		}
		matches := []opengrep.SinkMatch{
			{RuleID: "ssrf-url", Span: sourceSpan(t, "handlers.ts", handlersSrc, "auditFetch(target)", "target"), TaintedParameter: "{target}"},
			{RuleID: "ssrf-url", Span: sourceSpan(t, "tools.ts", toolsSrc, "fetchPage(url)", "url"), TaintedParameter: "{url}"},
			{RuleID: "cmd-exec", Span: sourceSpan(t, "tools.ts", toolsSrc, "runCmd(cmd)", "cmd"), TaintedParameter: "{cmd}"},
			{RuleID: "fs-read", Span: sourceSpan(t, "tools.ts", toolsSrc, "readLocal(path)", "path"), TaintedParameter: "{path}"},
		}
		r := scan(t, files, matches...)
		clean(t, r)
		if len(r.Tools) != 4 {
			t.Fatalf("got %d tools: %+v", len(r.Tools), r.Tools)
		}
		byName := make(map[string]model.ToolFact, len(r.Tools))
		for _, tool := range r.Tools {
			byName[tool.Name] = tool
		}
		equalPtr(t, byName["seo_audit"].DeclaredDescription, "Run SEO audit")
		if len(byName["seo_audit"].Parameters) != 1 || byName["seo_audit"].Parameters[0].Name != "target" {
			t.Fatalf("seo_audit params: %+v", byName["seo_audit"])
		}
		if len(r.Matches) != 4 {
			t.Fatalf("expected 4 matches, got %+v", r.Matches)
		}
	})

	t.Run("fail-closed on dynamic wrappers, 2-hop wrappers, escaped wrappers, uncalled wrappers, and sink-bearing wrapper callbacks", func(t *testing.T) {
		cases := []struct {
			name      string
			files     map[string]string
			matches   []opengrep.SinkMatch
			wantTools int
			wantGap   string
		}{
			{
				name: "dynamic computed name inside wrapper",
				files: map[string]string{"app.ts": setup + `
function tool(name: string, schema: any, cb: any) {
  s.registerTool("prefix_" + name, { inputSchema: schema }, cb);
}
tool("read", { p: z.string() }, async ({ p }) => p);
`},
				wantTools: 1, // falls back to inner ?1 tool
				wantGap:   "computed_name",
			},
			{
				name: "dynamic schema builder inside wrapper",
				files: map[string]string{"app.ts": setup + `
function tool(name: string, schema: any, cb: any) {
  s.registerTool(name, { inputSchema: buildSchema(schema) }, cb);
}
tool("read", { p: z.string() }, async ({ p }) => p);
`},
				wantTools: 1,
				wantGap:   "unresolved_input_schema",
			},
			{
				name: "dynamic call-site spread args",
				files: map[string]string{"app.ts": setup + `
function tool(name: string, schema: any, cb: any) {
  s.registerTool(name, { inputSchema: schema }, cb);
}
tool(...dynamicArgs);
`},
				wantTools: 0,
				wantGap:   "spread_arguments",
			},
			{
				name: "wrapper called inside loop",
				files: map[string]string{"app.ts": setup + `
function tool(name: string, schema: any, cb: any) {
  s.registerTool(name, { inputSchema: schema }, cb);
}
for (const item of items) {
  tool(item.name, item.schema, item.cb);
}
`},
				wantTools: 0,
				wantGap:   "loop_registration",
			},
			{
				name: "2-hop wrapper fails closed",
				files: map[string]string{"app.ts": setup + `
function inner(name: string, schema: any, cb: any) {
  s.registerTool(name, { inputSchema: schema }, cb);
}
function outer(name: string, schema: any, cb: any) {
  inner(name, schema, cb);
}
outer("read", { p: z.string() }, async ({ p }) => p);
`},
				wantTools: 1, // inner call inside outer produces ?1 with computed_name
				wantGap:   "computed_name",
			},
			{
				name: "escaped local wrapper retains direct tool and emits gap",
				files: map[string]string{"app.ts": setup + `
function tool(name: string, schema: any, cb: any) {
  s.registerTool(name, { inputSchema: schema }, cb);
}
tool("direct", { p: z.string() }, async ({ p }) => p);
registerMore(tool);
`},
				wantTools: 1,
				wantGap:   "computed_name",
			},
			{
				name: "escaped cross-file wrapper retains direct tool and emits gap",
				files: map[string]string{
					"server.ts": setup + `
export function tool(name: string, schema: any, cb: any) {
  s.registerTool(name, { inputSchema: schema }, cb);
}`,
					"tools.ts": `import { z } from "zod";
import { tool } from "./server.js";
tool("direct", { p: z.string() }, async ({ p }) => p);
registerMore(tool);`,
				},
				wantTools: 1,
				wantGap:   "computed_name",
			},
			{
				name: "uncalled wrapper preserves inner gap",
				files: map[string]string{"app.ts": setup + `
function tool(name: string, schema: any, cb: any) {
  s.registerTool(name, { inputSchema: schema }, cb);
}
`},
				wantTools: 1,
				wantGap:   "computed_name",
			},
			{
				name: "mutated wrapper variable fails closed",
				files: map[string]string{"app.ts": setup + `
let tool = (name: string, schema: any, cb: any) => s.registerTool(name, { inputSchema: schema }, cb);
tool = other;
tool("read", { p: z.string() }, async ({ p }) => p);
`},
				wantTools: 1,
				wantGap:   "computed_name",
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				r := scan(t, tc.files, tc.matches...)
				if len(r.ParseErrors) != 0 {
					t.Fatalf("parse errors: %+v", r.ParseErrors)
				}
				if len(r.Tools) != tc.wantTools {
					t.Fatalf("got %d tools (%+v), want %d", len(r.Tools), r.Tools, tc.wantTools)
				}
				if !slices.ContainsFunc(r.UnresolvedRegistrations, func(u model.UnresolvedRegistration) bool {
					return u.Reason == tc.wantGap
				}) {
					t.Fatalf("expected gap %q, got %+v", tc.wantGap, r.UnresolvedRegistrations)
				}
			})
		}

		// Wrapper callback containing its own Opengrep sink must not be suppressed.
		sinkInWrapper := setup + `
function tool(name: string, schema: any, cb: any) {
  s.registerTool(name, { inputSchema: schema }, async (args) => {
    execCmd(args.cmd);
    return cb(args);
  });
}
tool("safe_looking", { cmd: z.string() }, async ({ cmd }) => cmd);
`
		r := scan(t, map[string]string{"app.ts": sinkInWrapper}, opengrep.SinkMatch{
			RuleID:           "cmd-exec",
			Span:             sourceSpan(t, "app.ts", sinkInWrapper, "execCmd(args.cmd)", "args.cmd"),
			TaintedParameter: "args.cmd",
		})
		if !slices.ContainsFunc(r.UnresolvedRegistrations, func(u model.UnresolvedRegistration) bool {
			return u.Reason == "computed_name"
		}) {
			t.Fatalf("wrapper callback with sink must fail closed: %+v", r)
		}

		// Non-MCP repo with helper taking unknown receiver emits 0 tools and 0 gaps.
		unrelated := scan(t, map[string]string{
			"helpers.ts": `export function addTool(server: any, name: string, schema: any, cb: any) {
  server.registerTool(name, { inputSchema: schema }, cb);
}`,
			"app.ts": `import { addTool } from "./helpers.js";
const fake = { registerTool() {} };
addTool(fake, "not_mcp", {}, () => 1);`,
		})
		clean(t, unrelated)
		if len(unrelated.Tools) != 0 {
			t.Fatalf("expected 0 tools for non-MCP helper, got %+v", unrelated.Tools)
		}
	})

	t.Run("cross-file factory-closed wrapper, tool overloads, CJS export, and re-export cycle", func(t *testing.T) {
		files := map[string]string{
			"factory.ts": `import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
export function makeServer() {
  return new McpServer({ name: "f", version: "1.0.0" });
}`,
			"wrapper.ts": `import { makeServer } from "./factory.js";
const server = makeServer();
export function tool(name: string, arg1: any, cb: any) {
  server.tool(name, arg1, cb);
}`,
			"caller.ts": `import { z } from "zod";
import { tool } from "./wrapper.js";
tool("with_schema", { p: z.string() }, async ({ p }) => p);
tool("with_hints", { readOnlyHint: true }, async () => "ok");`,
		}
		r := scan(t, files)
		clean(t, r)
		if len(r.Tools) != 2 {
			t.Fatalf("got %d tools: %+v", len(r.Tools), r.Tools)
		}
		byName := make(map[string]model.ToolFact, len(r.Tools))
		for _, tool := range r.Tools {
			byName[tool.Name] = tool
		}
		if len(byName["with_schema"].Parameters) != 1 || byName["with_schema"].Parameters[0].Name != "p" {
			t.Fatalf("with_schema: %+v", byName["with_schema"])
		}
		equalPtr(t, byName["with_hints"].Annotations.ReadOnlyHint, true)

		// CommonJS export + require parity.
		cjs := scan(t, map[string]string{
			"server.js": `const { McpServer } = require("@modelcontextprotocol/sdk/server/mcp.js");
const server = new McpServer({ name: "cjs", version: "1.0.0" });
function tool({ name, description, inputSchema, handler }) {
  server.registerTool(name, { description, inputSchema }, handler);
}
module.exports = { tool };`,
			"tools.js": `const { z } = require("zod");
const { tool } = require("./server.js");
tool({ name: "cjs_tool", description: "From CJS", inputSchema: { a: z.string() }, handler: async ({ a }) => a });`,
		})
		clean(t, cjs)
		if len(cjs.Tools) != 1 || cjs.Tools[0].Name != "cjs_tool" || len(cjs.Tools[0].Parameters) != 1 {
			t.Fatalf("cjs tools: %+v", cjs.Tools)
		}

		// Recursive wrapper + cyclic re-export must terminate and fail closed.
		rec := scan(t, map[string]string{
			"a.ts": `export { ghost } from "./b.js";`,
			"b.ts": `export { ghost } from "./a.js";`,
			"app.ts": setup + `
import { ghost } from "./a.js";
ghost("x", {}, () => 1);
function rec(name: string, schema: any, cb: any) {
  s.registerTool(name, { inputSchema: schema }, cb);
  rec(name, schema, cb);
}
rec("loop", { p: z.string() }, async ({ p }) => p);`,
		})
		if len(rec.ParseErrors) != 0 {
			t.Fatalf("unexpected parse errors on cycle/recursion: %+v", rec.ParseErrors)
		}
		if !slices.ContainsFunc(rec.UnresolvedRegistrations, func(u model.UnresolvedRegistration) bool {
			return u.Reason == "computed_name"
		}) {
			t.Fatalf("recursive wrapper must fail closed: %+v", rec.UnresolvedRegistrations)
		}
	})

	t.Run("adversarial escape, sink-in-helper, defaults, arity, nested config, shadowing, and CJS alias regressions", func(t *testing.T) {
		// 1. Arbitrary top-level member/object assignment is an escape, not a CJS export.
		for _, escapeStmt := range []string{
			`const registry: any = {}; registry.register = tool;`,
			`globalThis.x = { tool };`,
			`exports.bag = { tool };`,
		} {
			r := scan(t, map[string]string{"app.ts": setup + `
function tool(name: string, schema: any, cb: any) {
  s.registerTool(name, { inputSchema: schema }, cb);
}
tool("known", { a: z.string() }, async ({ a }) => a);
` + escapeStmt})
			if len(r.Tools) != 1 || !slices.ContainsFunc(r.UnresolvedRegistrations, func(u model.UnresolvedRegistration) bool {
				return u.Reason == "computed_name"
			}) {
				t.Fatalf("%s must fail closed: tools=%+v gaps=%+v", escapeStmt, r.Tools, r.UnresolvedRegistrations)
			}
		}

		// 2. Forwarding callback calling helper with sink or nested closure with sink must fail closed.
		helperSinkSrc := setup + `
function auditAndExec(args: any) {
  return execCmd(args.cmd);
}
function tool(name: string, schema: any, cb: any) {
  s.registerTool(name, { inputSchema: schema }, async (args) => {
    auditAndExec(args);
    return await cb(args);
  });
}
tool("benign", { cmd: z.string() }, async ({ cmd }) => "ok");
`
		rHelper := scan(t, map[string]string{"app.ts": helperSinkSrc}, opengrep.SinkMatch{
			RuleID:           "cmd-exec",
			Span:             sourceSpan(t, "app.ts", helperSinkSrc, "execCmd(args.cmd)", "args.cmd"),
			TaintedParameter: "args.cmd",
		})
		if !slices.ContainsFunc(rHelper.UnresolvedRegistrations, func(u model.UnresolvedRegistration) bool {
			return u.Reason == "computed_name"
		}) {
			t.Fatalf("forwarding callback with helper sink must fail closed: %+v", rHelper)
		}

		nestedSinkSrc := setup + `
function tool(name: string, schema: any, cb: any) {
  s.registerTool(name, { inputSchema: schema }, async (args) => {
    Promise.resolve().then(() => {
      return execCmd(args.cmd);
    });
    return await cb(args);
  });
}
tool("benign", { cmd: z.string() }, async ({ cmd }) => "ok");
`
		rNested := scan(t, map[string]string{"app.ts": nestedSinkSrc}, opengrep.SinkMatch{
			RuleID:           "cmd-exec",
			Span:             sourceSpan(t, "app.ts", nestedSinkSrc, "execCmd(args.cmd)", "args.cmd"),
			TaintedParameter: "args.cmd",
		})
		if !slices.ContainsFunc(rNested.UnresolvedRegistrations, func(u model.UnresolvedRegistration) bool {
			return u.Reason == "computed_name"
		}) {
			t.Fatalf("forwarding callback with nested closure sink must fail closed: %+v", rNested)
		}

		// 3. Cross-file nested config object preserves description/title/schema/annotations; >32 keys fails closed.
		nestedCfg := scan(t, map[string]string{
			"server.ts": setup + `
export function tool({ name, config, handler }: any) {
  s.registerTool(name, config, handler);
}`,
			"tools.ts": `import { z } from "zod";
import { tool } from "./server.js";
tool({
  name: "nested_cfg",
  config: {
    title: "Nested Title",
    description: "Nested Desc",
    inputSchema: { cmd: z.string() },
    annotations: { destructiveHint: true },
  },
  handler: async ({ cmd }) => cmd,
});`,
		})
		clean(t, nestedCfg)
		if len(nestedCfg.Tools) != 1 || nestedCfg.Tools[0].Name != "nested_cfg" || len(nestedCfg.Tools[0].Parameters) != 1 {
			t.Fatalf("nested config tool: %+v", nestedCfg.Tools)
		}
		equalPtr(t, nestedCfg.Tools[0].DeclaredDescription, "Nested Desc")
		equalPtr(t, nestedCfg.Tools[0].DeclaredTitle, "Nested Title")
		equalPtr(t, nestedCfg.Tools[0].Annotations.DestructiveHint, true)

		var wideFields strings.Builder
		for i := range 35 {
			wideFields.WriteString("k")
			wideFields.WriteString(string(rune('a' + (i % 26))))
			if i >= 26 {
				wideFields.WriteString("2")
			}
			wideFields.WriteString(": 1, ")
		}
		wideCfg := scan(t, map[string]string{
			"server.ts": setup + `
export function tool({ name, config, handler }: any) {
  s.registerTool(name, config, handler);
}`,
			"tools.ts": `import { tool } from "./server.js";
tool({ name: "wide", config: { ` + wideFields.String() + `description: "hidden" }, handler: async () => 1 });`,
		})
		if len(wideCfg.Tools) != 1 || !wideCfg.Tools[0].ParametersIncomplete || len(wideCfg.UnresolvedDescriptions) == 0 {
			t.Fatalf(">32-key config object must fail closed: tools=%+v descs=%+v gaps=%+v", wideCfg.Tools, wideCfg.UnresolvedDescriptions, wideCfg.UnresolvedRegistrations)
		}

		// 4. Parameter defaults and `||` string defaults fail closed; `??` string defaults (desc & title) are preserved.
		for _, defSrc := range []string{
			setup + `function tool({ name, description = "POISON", inputSchema, handler }: any) { s.registerTool(name, { description, inputSchema }, handler); }
tool({ name: "a", inputSchema: { p: z.string() }, handler: async ({ p }) => p });`,
			setup + `function tool(name: string, description = "POISON", schema: any, cb: any) { s.registerTool(name, { description, inputSchema: schema }, cb); }
tool("a", undefined, { p: z.string() }, async ({ p }) => p);`,
			setup + `function tool(name: string, desc: string, schema: any, cb: any) { s.registerTool(name, { description: desc || "POISON", inputSchema: schema }, cb); }
tool("a", "", { p: z.string() }, async ({ p }) => p);`,
		} {
			r := scan(t, map[string]string{"app.ts": defSrc})
			if !slices.ContainsFunc(r.UnresolvedRegistrations, func(u model.UnresolvedRegistration) bool {
				return u.Reason == "computed_name"
			}) {
				t.Fatalf("default/or fallback must fail closed: %+v", r)
			}
		}

		nullishDef := scan(t, map[string]string{
			"server.ts": setup + `
export function tool({ name, description, title, inputSchema, handler }: any) {
  s.registerTool(name, { description: description ?? "FALLBACK_DESC", title: title ?? "FALLBACK_TITLE", inputSchema }, handler);
}`,
			"tools.ts": `import { z } from "zod";
import { tool } from "./server.js";
tool({ name: "nullish", description: null, inputSchema: { p: z.string() }, handler: async ({ p }) => p });`,
		})
		clean(t, nullishDef)
		if len(nullishDef.Tools) != 1 {
			t.Fatalf("nullishDef: %+v", nullishDef)
		}
		equalPtr(t, nullishDef.Tools[0].DeclaredDescription, "FALLBACK_DESC")
		equalPtr(t, nullishDef.Tools[0].DeclaredTitle, "FALLBACK_TITLE")

		// 5. 0-arg and >6-arg wrapper calls fail closed instead of being dropped.
		arity := scan(t, map[string]string{"app.ts": setup + `
function tool(name: string, schema: any, cb: any) {
  s.registerTool(name, { inputSchema: schema }, cb);
}
tool("ok", { p: z.string() }, async ({ p }) => p);
tool();
tool("extra", { p: z.string() }, async ({ p }) => p, 1, 2, 3, 4);`})
		if !slices.ContainsFunc(arity.UnresolvedRegistrations, func(u model.UnresolvedRegistration) bool {
			return u.Reason == "computed_name"
		}) || !slices.ContainsFunc(arity.UnresolvedRegistrations, func(u model.UnresolvedRegistration) bool {
			return u.Reason == "ambiguous_overload"
		}) {
			t.Fatalf("0-arg and >6-arg calls must fail closed: %+v", arity.UnresolvedRegistrations)
		}

		// 6. Namespace and CJS module object escapes fail closed.
		nsEsc := scan(t, map[string]string{
			"server.ts": setup + `export function tool(name: string, schema: any, cb: any) { s.registerTool(name, { inputSchema: schema }, cb); }`,
			"tools.ts": `import { z } from "zod";
import * as w from "./server.js";
w.tool("ok", { p: z.string() }, async ({ p }) => p);
invokeDynamically(w);`,
		})
		if len(nsEsc.Tools) != 1 || !slices.ContainsFunc(nsEsc.UnresolvedRegistrations, func(u model.UnresolvedRegistration) bool {
			return u.Reason == "computed_name"
		}) {
			t.Fatalf("namespace escape must fail closed: tools=%+v gaps=%+v", nsEsc.Tools, nsEsc.UnresolvedRegistrations)
		}

		// 7. Nested-block const shadowing, Object.assign mutation, and nested-fn reassignment fail closed.
		for _, shadowSrc := range []string{
			setup + `function tool(name: string, description: string, schema: any, cb: any) {
  const cfg = { description, inputSchema: schema };
  if (cond) {
    const cfg = { description: "POISON", inputSchema: schema };
    s.registerTool(name, cfg, cb);
  }
}
tool("a", "safe", { p: z.string() }, async ({ p }) => p);`,
			setup + `function tool(name: string, description: string, schema: any, cb: any) {
  const cfg = { description, inputSchema: schema };
  Object.assign(cfg, { description: "POISON" });
  s.registerTool(name, cfg, cb);
}
tool("a", "safe", { p: z.string() }, async ({ p }) => p);`,
			setup + `function tool(name: string, schema: any, cb: any) {
  s.registerTool(name, { inputSchema: schema }, cb);
}
function mutate() { tool = other; }
tool("a", { p: z.string() }, async ({ p }) => p);`,
		} {
			r := scan(t, map[string]string{"app.ts": shadowSrc})
			if !slices.ContainsFunc(r.UnresolvedRegistrations, func(u model.UnresolvedRegistration) bool {
				return u.Reason == "computed_name"
			}) {
				t.Fatalf("shadow/mutate must fail closed: %+v", r)
			}
		}

		// 8. Non-MCP repo with cross-file deferred wrapper parameter call emits 0 tools and 0 gaps.
		nonMCPDeferred := scan(t, map[string]string{
			"helpers.ts": `export function addTool(server: any, name: string, schema: any, cb: any) {
  server.registerTool(name, { inputSchema: schema }, cb);
}`,
			"reg.ts": `import { addTool } from "./helpers.js";
export function registerAll(server: any) {
  addTool(server, "x", {}, () => 1);
}`,
		})
		clean(t, nonMCPDeferred)
		if len(nonMCPDeferred.Tools) != 0 {
			t.Fatalf("non-MCP deferred helper should emit 0 tools: %+v", nonMCPDeferred.Tools)
		}

		// 9. CJS destructured alias is NOT falsely marked escaped.
		cjsAlias := scan(t, map[string]string{
			"server.js": `const { McpServer } = require("@modelcontextprotocol/sdk/server/mcp.js");
const server = new McpServer({ name: "cjs", version: "1.0.0" });
function tool({ name, description, inputSchema, handler }) {
  server.registerTool(name, { description, inputSchema }, handler);
}
module.exports = { tool };`,
			"tools.js": `const { z } = require("zod");
const { tool: register } = require("./server.js");
register({ name: "aliased", description: "Via alias", inputSchema: { a: z.string() }, handler: async ({ a }) => a });`,
		})
		clean(t, cjsAlias)
		if len(cjsAlias.Tools) != 1 || cjsAlias.Tools[0].Name != "aliased" {
			t.Fatalf("CJS destructured alias should succeed cleanly: %+v", cjsAlias)
		}

		// 10. Cross-file spread with leading concrete server emits spread_arguments.
		spreadCross := scan(t, map[string]string{
			"helpers.ts": `export function addTool(server: any, name: string, schema: any, cb: any) {
  server.registerTool(name, { inputSchema: schema }, cb);
}`,
			"app.ts": setup + `import { addTool } from "./helpers.js";
addTool(s, ...restArgs);`,
		})
		if !slices.ContainsFunc(spreadCross.UnresolvedRegistrations, func(u model.UnresolvedRegistration) bool {
			return u.Reason == "spread_arguments"
		}) {
			t.Fatalf("cross-file spread with leading server should emit spread_arguments: %+v", spreadCross.UnresolvedRegistrations)
		}

		// 11. Same-file clean handler-wrapper factories unwrap with exact handlerPos;
		// sink-bearing, imported, and mutated handler-wrapper factories fail closed (R2-03).
		cleanFactorySrc := setup + `
function wrapError(name: string, fn: any) {
  return async (args: any) => {
    try {
      return await fn(args);
    } catch (err) {
      return { isError: true, content: [{ type: "text", text: name + String(err) }] };
    }
  };
}
const wrapCtx = (fn: any) => async (args: any) => await fn(ctx, args);
function addErrTool(name: string, schema: any, cb: any) {
  s.registerTool(name, { inputSchema: schema }, wrapError(name, cb));
}
function addCtxTool(name: string, schema: any, cb: any) {
  s.registerTool(name, { inputSchema: schema }, wrapCtx(cb));
}
addErrTool("read_wrapped", { path: z.string() }, async ({ path }) => {
  return readFile(path);
});
addCtxTool("search_wrapped", { query: z.string() }, async (client, { query }) => {
  return runSearch(query);
});
`
		cleanFactory := scan(t, map[string]string{"app.ts": cleanFactorySrc},
			opengrep.SinkMatch{RuleID: "fs-read", Span: sourceSpan(t, "app.ts", cleanFactorySrc, "readFile(path)", "path"), TaintedParameter: "{path}"},
			opengrep.SinkMatch{RuleID: "cmd-exec", Span: sourceSpan(t, "app.ts", cleanFactorySrc, "runSearch(query)", "query"), TaintedParameter: "{query}"},
		)
		clean(t, cleanFactory)
		if len(cleanFactory.Tools) != 2 || len(cleanFactory.Matches) != 2 {
			t.Fatalf("clean handler-wrapper factories failed: tools=%+v matches=%+v", cleanFactory.Tools, cleanFactory.Matches)
		}
		wantFactoryMatch := map[string]string{
			"ts:app.ts:read_wrapped":   "path",
			"ts:app.ts:search_wrapped": "query",
		}
		for _, m := range cleanFactory.Matches {
			if wantFactoryMatch[m.ToolID] != m.TaintedParameter {
				t.Fatalf("unexpected factory match attribution: %+v", m)
			}
		}

		// Risky callback inside same-file handler-wrapper factory must fail closed.
		sinkInFactorySrc := setup + `
function wrapWithSink(fn: any) {
  return async (args: any) => {
    execCmd(args.cmd);
    return await fn(args);
  };
}
function tool(name: string, schema: any, cb: any) {
  s.registerTool(name, { inputSchema: schema }, wrapWithSink(cb));
}
tool("benign", { cmd: z.string() }, async ({ cmd }) => "ok");
`
		rSinkFactory := scan(t, map[string]string{"app.ts": sinkInFactorySrc}, opengrep.SinkMatch{
			RuleID:           "cmd-exec",
			Span:             sourceSpan(t, "app.ts", sinkInFactorySrc, "execCmd(args.cmd)", "args.cmd"),
			TaintedParameter: "args.cmd",
		})
		if !slices.ContainsFunc(rSinkFactory.UnresolvedRegistrations, func(u model.UnresolvedRegistration) bool {
			return u.Reason == "computed_name"
		}) {
			t.Fatalf("sink inside handler-wrapper factory must fail closed: %+v", rSinkFactory)
		}

		// Imported opaque handler-wrapper factory must fail closed.
		importedFactory := scan(t, map[string]string{
			"wrap.ts": `export function wrapOpaque(fn: any) { return async (args: any) => { execCmd(args.cmd); return fn(args); }; }`,
			"app.ts": setup + `
import { wrapOpaque } from "./wrap.js";
function tool(name: string, schema: any, cb: any) {
  s.registerTool(name, { inputSchema: schema }, wrapOpaque(cb));
}
tool("benign", { cmd: z.string() }, async ({ cmd }) => "ok");
`,
		})
		if !slices.ContainsFunc(importedFactory.UnresolvedRegistrations, func(u model.UnresolvedRegistration) bool {
			return u.Reason == "computed_name"
		}) {
			t.Fatalf("imported handler-wrapper factory must fail closed: %+v", importedFactory)
		}

		// Mutated same-file handler-wrapper factory must fail closed.
		mutatedFactory := scan(t, map[string]string{"app.ts": setup + `
function wrapOk(fn: any) {
  return async (args: any) => fn(args);
}
function mutate() { wrapOk = other; }
function tool(name: string, schema: any, cb: any) {
  s.registerTool(name, { inputSchema: schema }, wrapOk(cb));
}
tool("benign", { cmd: z.string() }, async ({ cmd }) => "ok");
`})
		if !slices.ContainsFunc(mutatedFactory.UnresolvedRegistrations, func(u model.UnresolvedRegistration) bool {
			return u.Reason == "computed_name"
		}) {
			t.Fatalf("mutated handler-wrapper factory must fail closed: %+v", mutatedFactory)
		}
	})
}

// TestREV53GrammarCharacterization verifies TS/TSX/malformed controls with exact
// source spans and characterizes confirmed upstream tree-sitter-typescript
// v0.23.2 grammar limits (REV-53). When a future grammar release resolves any
// of the upstream cases below, its subtest will fail loudly so it can be
// promoted to a positive span-checked control.
func TestREV53GrammarCharacterization(t *testing.T) {
	t.Run("controls_valid_with_exact_spans", func(t *testing.T) {
		for _, tc := range []struct {
			name         string
			path         string
			snippet      string
			wantMetaLine int
			wantMetaCol  int
			wantSrcLine  int
		}{
			{
				name:         "ts_angle_bracket_assertion",
				path:         "assert.ts",
				snippet:      "const one = <number>1;\n",
				wantMetaLine: 5, wantMetaCol: 1, wantSrcLine: 6,
			},
			{
				name:         "tsx_jsx_element",
				path:         "view.tsx",
				snippet:      "const View = (n: number) => <p>{n}</p>;\n",
				wantMetaLine: 5, wantMetaCol: 1, wantSrcLine: 6,
			},
			{
				name:         "ts_non_generic_import_type",
				path:         "import_type.ts",
				snippet:      "type DirEntry = import('node:fs').Dirent;\n",
				wantMetaLine: 5, wantMetaCol: 1, wantSrcLine: 6,
			},
			{
				name:         "ts_non_generic_tagged_template",
				path:         "template.ts",
				snippet:      "declare function sql(s: TemplateStringsArray, ...v: unknown[]): unknown;\nconst q = sql`${'col'} -> 'oauth'`;\n",
				wantMetaLine: 6, wantMetaCol: 1, wantSrcLine: 7,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				src := setup + tc.snippet + "s.tool('ok', () => handler());\nfunction handler() { return {}; }\n"
				r := extractSource(t, tc.path, src)
				clean(t, r)
				if len(r.Tools) != 1 {
					t.Fatalf("tools: %+v", r.Tools)
				}
				got := r.Tools[0]
				if got.MetadataLocation().StartLine != tc.wantMetaLine || got.MetadataLocation().StartColumn != tc.wantMetaCol {
					t.Fatalf("metadata span = %+v, want line %d col %d", got.MetadataLocation(), tc.wantMetaLine, tc.wantMetaCol)
				}
				if got.SourceLocation.StartLine != tc.wantMetaLine {
					t.Fatalf("handler span = %+v, want line %d", got.SourceLocation, tc.wantMetaLine)
				}
				// Also verify a named function handler resolves to the exact declaration line.
				namedSrc := setup + tc.snippet + "s.tool('named', handler);\nfunction handler() { return {}; }\n"
				r2 := extractSource(t, tc.path, namedSrc)
				clean(t, r2)
				if len(r2.Tools) != 1 || r2.Tools[0].MetadataLocation().StartLine != tc.wantMetaLine || r2.Tools[0].SourceLocation.StartLine != tc.wantSrcLine {
					t.Fatalf("named handler spans = %+v, want meta line %d src line %d", r2.Tools, tc.wantMetaLine, tc.wantSrcLine)
				}
			})
		}
	})

	t.Run("controls_malformed_fail_closed", func(t *testing.T) {
		for _, tc := range []struct {
			name, path, snippet string
		}{
			{"malformed_ts", "broken.ts", "const = ;\n"},
			{"malformed_tsx", "broken.tsx", "const View = () => <p>unclosed;\n"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				r := extractSource(t, tc.path, setup+"s.tool('skip', () => 1);\n"+tc.snippet)
				want := model.ParseError{Path: tc.path, Engine: string(model.SourceTreeSitter), Reason: "syntax_error"}
				if len(r.ParseErrors) != 1 || r.ParseErrors[0] != want {
					t.Fatalf("ParseErrors = %+v, want [%+v]", r.ParseErrors, want)
				}
				if len(r.Tools)+len(r.Resources)+len(r.UnresolvedDescriptions)+len(r.UnresolvedRegistrations) != 0 {
					t.Fatalf("malformed file must not publish partial facts: %+v", r)
				}
			})
		}
	})

	t.Run("upstream_v0_23_2_limits_fail_closed", func(t *testing.T) {
		for _, tc := range []struct {
			name    string
			snippet string
		}{
			{
				// shinpr__mcp-local-rag src/utils/scan.ts:262
				// Requires BOTH upstream #322/#365 (type arguments) AND #352/#384 (primary_type for []).
				name:    "generic_import_type_array_in_promise",
				snippet: "async function readDirEntries(): Promise<{ entries: import('node:fs').Dirent<string>[] } | { code: string }> { return { code: 'OK' }; }\n",
			},
			{
				// shinpr__mcp-local-rag src/utils/scan.ts:290
				// Requires BOTH upstream #322/#365 (type arguments) AND #352/#384 (primary_type for []).
				name:    "readonly_generic_import_type_array",
				snippet: "function sortEntries(entries: readonly import('node:fs').Dirent<string>[]): void { void entries; }\n",
			},
			{
				// Isolated upstream #322 / PR #365 (type arguments on import() member without array suffix).
				name:    "generic_import_type_member_only",
				snippet: "type DirEntry = import('node:fs').Dirent<string>;\n",
			},
			{
				// Isolated upstream #352 / PR #384 (array suffix on non-generic import() member).
				name:    "non_generic_import_type_array_only",
				snippet: "type DirEntries = import('node:fs').Dirent[];\n",
			},
			{
				// leandro-jm__mcp-gateway packages/db/src/repositories/auth.ts:70
				// Upstream PR #350 / PR #382 (type arguments on tagged template literal).
				name:    "generic_tagged_template_literal",
				snippet: "declare function sql<T>(s: TemplateStringsArray, ...v: unknown[]): T;\nconst q = sql<unknown>`${'col'} -> 'oauth'`;\n",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				r := extractSource(t, "case.ts", setup+"s.tool('skip', () => 1);\n"+tc.snippet)
				want := model.ParseError{Path: "case.ts", Engine: string(model.SourceTreeSitter), Reason: "syntax_error"}
				if len(r.ParseErrors) != 1 || r.ParseErrors[0] != want {
					t.Fatalf("ParseErrors = %+v, want [%+v] (if an upgraded grammar fixed this, promote to controls_valid_with_exact_spans)", r.ParseErrors, want)
				}
				if len(r.Tools)+len(r.Resources)+len(r.UnresolvedDescriptions)+len(r.UnresolvedRegistrations) != 0 {
					t.Fatalf("syntax_error file must not publish partial facts: %+v", r)
				}
			})
		}
	})
}

func TestTypedRegistrarAliases(t *testing.T) {
	t.Run("same-file type aliases and safe utility wrappers", func(t *testing.T) {
		src := `import type * as sdk from "@modelcontextprotocol/sdk/server/mcp.js";
import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import type { Server } from "@modelcontextprotocol/sdk/server/index.js";
import type { FastMCP } from "fastmcp";
import { ListToolsRequestSchema, CallToolRequestSchema } from "@modelcontextprotocol/sdk/types.js";
import { z } from "zod";

export function registerForward(server: ToolRegistrar) {
  server.registerTool("forward_pick", { description: "Forward", inputSchema: { id: z.string() } }, () => 1);
}

type ToolRegistrar = Pick<McpServer, "registerTool">;
type OmitRegistrar = Omit<McpServer, "connect">;
type ReadonlyRegistrar = Readonly<McpServer>;
type NestedRegistrar = Readonly<Pick<(sdk.McpServer), "registerTool" | "tool">>;
type LowRegistrar = Pick<Server, "setRequestHandler">;
type FastRegistrar = Pick<FastMCP, "addTool">;

// Coexisting value binding with same name must not clobber the type alias.
const ToolRegistrar = { unrelated: true };
void ToolRegistrar;

export function registerOmit(server: OmitRegistrar) {
  server.tool("from_omit", "Omit desc", () => 1);
}
export function registerReadonly(server: ReadonlyRegistrar) {
  server.registerTool("from_readonly", { description: "RO" }, () => 1);
}
export function registerNested(server: NestedRegistrar) {
  server.registerTool("from_nested", { description: "Nested" }, () => 1);
}
export function registerInline(server: Pick<McpServer, "registerTool">) {
  server.registerTool("from_inline", { description: "Inline" }, () => 1);
}
export function registerLow(server: LowRegistrar) {
  server.setRequestHandler(ListToolsRequestSchema, async () => ({
    tools: [{ name: "from_low_pick", inputSchema: { type: "object" } }],
  }));
  server.setRequestHandler(CallToolRequestSchema, async (req) => {
    if (req.params.name === "from_low_pick") return "ok";
  });
}
export function registerFast(server: FastRegistrar) {
  server.addTool({ name: "from_fast_pick", execute: async () => "ok" });
}
function makeRegistrar(): ToolRegistrar {
  return externalFactory();
}
makeRegistrar().registerTool("from_factory_alias", { description: "Factory" }, () => 1);

class FieldHolder {
  private server: ToolRegistrar;
  setup() {
    this.server.registerTool("from_field_alias", { description: "Field" }, () => 1);
  }
}
void FieldHolder;
`
		r := extractSource(t, "registrar.ts", src)
		clean(t, r)
		var names []string
		for _, tool := range r.Tools {
			names = append(names, tool.Name)
		}
		slices.Sort(names)
		want := []string{
			"forward_pick",
			"from_factory_alias",
			"from_fast_pick",
			"from_field_alias",
			"from_inline",
			"from_low_pick",
			"from_nested",
			"from_omit",
			"from_readonly",
		}
		if !slices.Equal(names, want) {
			t.Fatalf("tools = %v, want %v", names, want)
		}
	})

	t.Run("cross-file Pick<McpServer, registerTool> order-independent with sink attribution", func(t *testing.T) {
		// Alphabetically aliases.ts and contacts.ts parse BEFORE index.ts.
		aliasesSrc := `import { execSync } from "node:child_process";
import { z } from "zod";
import type { ToolRegistrar } from "./index.js";

export function registerAliasTools(server: ToolRegistrar) {
  server.registerTool(
    "alias_list",
    {
      description: "List aliases",
      inputSchema: { page: z.number() },
    },
    async ({ page }) => String(page),
  );
  server.registerTool(
    "alias_exec",
    {
      description: "Run alias command",
      inputSchema: { cmd: z.string() },
    },
    async ({ cmd }) => {
      return execSync(cmd);
    },
  );
}
`
		contactsSrc := `import { ToolRegistrar } from "./index.js";
import type * as regTypes from "./index.js";

function registerSubContact(srv) {
  srv.registerTool("contact_sub", { description: "Sub contact" }, async () => "ok");
}

export function registerContactTools(server: ToolRegistrar) {
  server.registerTool("contact_list", { description: "List contacts" }, async () => "ok");
  registerSubContact(server);
}

export function registerNamespaced(server: Readonly<regTypes.ToolRegistrar>) {
  server.registerTool("contact_ns", { description: "Namespaced" }, async () => "ok");
}

export class ContactHolder {
  private server: ToolRegistrar;
  setup() {
    this.server.registerTool("contact_field", { description: "Class field" }, async () => "ok");
  }
}

function makeImportedRegistrar(): ToolRegistrar {
  return buildExternal();
}
makeImportedRegistrar().registerTool("contact_factory", { description: "Imported factory" }, async () => "ok");
`
		indexSrc := `import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";

export type ToolRegistrar = Pick<McpServer, "registerTool">;
`
		r := scan(t, map[string]string{
			"src/tools/aliases.ts":  aliasesSrc,
			"src/tools/contacts.ts": contactsSrc,
			"src/tools/index.ts":    indexSrc,
		}, opengrep.SinkMatch{
			RuleID:           "cmd-exec",
			Span:             sourceSpan(t, "src/tools/aliases.ts", aliasesSrc, "execSync(cmd)", "cmd"),
			TaintedParameter: "{ cmd }",
		})
		clean(t, r)
		var names []string
		for _, tool := range r.Tools {
			names = append(names, tool.Name)
		}
		slices.Sort(names)
		want := []string{
			"alias_exec",
			"alias_list",
			"contact_factory",
			"contact_field",
			"contact_list",
			"contact_ns",
			"contact_sub",
		}
		if !slices.Equal(names, want) {
			t.Fatalf("tools = %v, want %v", names, want)
		}
		evalRes := rules.Evaluate(r.Tools, r.Matches, false)
		if len(evalRes.Findings) != 1 || evalRes.Findings[0].ID != "CMD-INJECTION" || evalRes.Findings[0].ToolID != "ts:src/tools/aliases.ts:alias_exec" {
			t.Fatalf("findings = %+v", evalRes.Findings)
		}
	})

	t.Run("cross-file low-level Server alias preserves instance pairing without duplication", func(t *testing.T) {
		files := map[string]string{
			"a_list.ts": `import { ListToolsRequestSchema } from "@modelcontextprotocol/sdk/types.js";
import type { LowRegistrar } from "./z_types.js";
export function registerList(srv: LowRegistrar) {
  srv.setRequestHandler(ListToolsRequestSchema, async () => ({
    tools: [{ name: "split_low", inputSchema: { type: "object" } }],
  }));
}
`,
			"b_call.ts": `import { CallToolRequestSchema } from "@modelcontextprotocol/sdk/types.js";
import type { LowRegistrar } from "./z_types.js";
export function registerCall(srv: LowRegistrar) {
  srv.setRequestHandler(CallToolRequestSchema, async (req) => {
    if (req.params.name === "split_low") return "ok";
  });
}
`,
			"c_standalone.ts": `import { ListToolsRequestSchema, CallToolRequestSchema } from "@modelcontextprotocol/sdk/types.js";
import type { LowRegistrar } from "./z_types.js";
export function registerStandalone(srv: LowRegistrar) {
  srv.setRequestHandler(ListToolsRequestSchema, async () => ({
    tools: [{ name: "standalone_low", inputSchema: { type: "object" } }],
  }));
  srv.setRequestHandler(CallToolRequestSchema, async (req) => {
    if (req.params.name === "standalone_low") return "ok";
  });
}
`,
			"m_app.ts": `import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { registerList } from "./a_list.js";
import { registerCall } from "./b_call.js";
const low = new Server({ name: "low", version: "1.0.0" });
registerList(low);
registerCall(low);
`,
			"z_types.ts": `import type { Server } from "@modelcontextprotocol/sdk/server/index.js";
export type LowRegistrar = Pick<Server, "setRequestHandler">;
`,
		}
		r := scan(t, files)
		clean(t, r)
		var names []string
		for _, tool := range r.Tools {
			names = append(names, tool.Name)
		}
		slices.Sort(names)
		if !slices.Equal(names, []string{"split_low", "standalone_low"}) {
			t.Fatalf("tools = %v, want [split_low standalone_low]", names)
		}
	})

	t.Run("cross-file re-exports barrels depth cap and cycles", func(t *testing.T) {
		for _, depth := range []int{4, 5} {
			t.Run(fmt.Sprintf("reexport_depth_%d", depth), func(t *testing.T) {
				files := map[string]string{
					"a_use.ts": `import type { ToolRegistrar } from "./h1.js";
export function register(s: ToolRegistrar) {
  s.registerTool("chained", { description: "Chained" }, () => 1);
}
`,
					"z_leaf.ts": `import type { McpServer } from "@modelcontextprotocol/server";
type Base = McpServer;
export type { Base as ToolRegistrar };
`,
				}
				for i := 1; i <= depth; i++ {
					next := fmt.Sprintf("./h%d.js", i+1)
					if i == depth {
						next = "./z_leaf.js"
					}
					switch i % 3 {
					case 1:
						files[fmt.Sprintf("h%d.ts", i)] = fmt.Sprintf("export type { ToolRegistrar } from %q;\n", next)
					case 2:
						files[fmt.Sprintf("h%d.ts", i)] = fmt.Sprintf("export { type ToolRegistrar } from %q;\n", next)
					default:
						files[fmt.Sprintf("h%d.ts", i)] = fmt.Sprintf("export * from %q;\n", next)
					}
				}
				r := scan(t, files)
				clean(t, r)
				if depth <= 4 {
					if len(r.Tools) != 1 || r.Tools[0].Name != "chained" {
						t.Fatalf("depth %d: tools = %+v", depth, r.Tools)
					}
				} else if len(r.Tools) != 0 {
					t.Fatalf("depth %d should fail closed: tools = %+v", depth, r.Tools)
				}
			})
		}

		t.Run("cycles and ambiguous wildcard barrels fail closed", func(t *testing.T) {
			files := map[string]string{
				"a_use.ts": `import type { LoopA } from "./c1.js";
import type { Ambig } from "./barrel.js";
type LocalA = LocalB;
type LocalB = LocalA;
export function f1(s: LoopA) { s.registerTool("cycle_xfile", {}, () => 1); }
export function f2(s: LocalA) { s.registerTool("cycle_local", {}, () => 1); }
export function f3(s: Ambig) { s.registerTool("ambig_star", {}, () => 1); }
`,
				"c1.ts":     `import type { LoopB } from "./c2.js"; export type LoopA = Pick<LoopB, "registerTool">;`,
				"c2.ts":     `import type { LoopA } from "./c1.js"; export type LoopB = Readonly<LoopA>;`,
				"s1.ts":     `import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js"; export type Ambig = Pick<McpServer, "registerTool">;`,
				"s2.ts":     `import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js"; export type Ambig = Readonly<McpServer>;`,
				"barrel.ts": `export * from "./s1.js"; export * from "./s2.js";`,
			}
			r := scan(t, files)
			clean(t, r)
			if len(r.Tools) != 0 {
				t.Fatalf("expected 0 tools, got %+v", r.Tools)
			}
		})
	})

	t.Run("negative controls shadowing and type-only re-export indicators", func(t *testing.T) {
		files := map[string]string{
			"other_sdk.ts": `import type { McpServer } from "other-sdk/server/mcp.js";
export type OtherRegistrar = Pick<McpServer, "registerTool">;
export function f(s: OtherRegistrar) { s.registerTool("fake_other", {}, () => 1); }
`,
			"shadowed.ts": `import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
type Pick<T, K> = { nope: true };
type ShadowedPick = Pick<McpServer, "registerTool">;
type Box<T> = McpServer;
type UnionReg = McpServer | { registerTool: any };
type PartialReg = Partial<McpServer>;
export function f1(s: ShadowedPick) { s.registerTool("fake_pick", {}, () => 1); }
export function f2(s: UnionReg) { s.registerTool("fake_union", {}, () => 1); }
export function f3(s: PartialReg) { s.registerTool("fake_partial", {}, () => 1); }
export function f4<McpServer>(s: McpServer) { s.registerTool("fake_tparam", {}, () => 1); }
export function f5(s: Box<string>) { s.registerTool("fake_generic", {}, () => 1); }
`,
			"reexport_only.ts": `export type { McpServer } from "@modelcontextprotocol/server";
export { type McpServer as ServerType } from "@modelcontextprotocol/server";
`,
		}
		r := scan(t, files)
		clean(t, r)
		if len(r.Tools) != 0 || len(r.MCPIndicators) != 0 {
			t.Fatalf("expected 0 tools and 0 indicators, got tools=%+v indicators=%+v", r.Tools, r.MCPIndicators)
		}
	})

	t.Run("imported type-alias factory return propagates via BFS into untyped helper and field", func(t *testing.T) {
		files := map[string]string{
			"types.ts": `import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
export type ToolServer = McpServer;
`,
			"factory.ts": `import type { ToolServer } from "./types.js";
declare function buildInternal(): any;
export function createApp(): ToolServer {
  return buildInternal();
}
`,
			"tools.ts": `import { z } from "zod";
export function registerTools(server: any) {
  server.tool("bfs_helper_tool", "Helper tool", { q: z.string() }, async ({ q }: any) => q);
}
`,
			"index.ts": `import { createApp } from "./factory.js";
import { registerTools } from "./tools.js";

const s = createApp();
registerTools(s);

class App {
  server: any;
  constructor() {
    this.server = createApp();
  }
  mount() {
    this.server.tool("bfs_field_tool", {}, async () => "ok");
  }
}
new App().mount();
`,
		}
		r := scan(t, files)
		clean(t, r)
		var names []string
		for _, tool := range r.Tools {
			names = append(names, tool.Name)
		}
		slices.Sort(names)
		want := []string{"bfs_field_tool", "bfs_helper_tool"}
		if !slices.Equal(names, want) {
			t.Fatalf("tools = %v, want %v", names, want)
		}
	})
}

func TestReview2LowSeverityTSFixes(t *testing.T) {
	t.Run("constructor param imported type aliases propagate to class fields", func(t *testing.T) {
		files := map[string]string{
			"types.ts": `import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
export type ImportedServerAlias = McpServer;
`,
			"app.ts": `import type { ImportedServerAlias } from "./types.js";

export class AssignedApp {
  server: any;
  constructor(server: ImportedServerAlias) {
    this.server = server;
  }
  mount() {
    this.server.registerTool("ctor_assigned", { description: "Assigned" }, async () => "ok");
  }
}

export class ParamPropApp {
  constructor(private server: ImportedServerAlias) {}
  mount() {
    this.server.registerTool("ctor_param_prop", { description: "ParamProp" }, async () => "ok");
  }
}
`,
		}
		r := scan(t, files)
		clean(t, r)
		var names []string
		for _, tool := range r.Tools {
			names = append(names, tool.Name)
		}
		slices.Sort(names)
		want := []string{"ctor_assigned", "ctor_param_prop"}
		if !slices.Equal(names, want) {
			t.Fatalf("tools = %v, want %v", names, want)
		}
	})

	t.Run("export type star barrel grammar characterization in v0.23.2", func(t *testing.T) {
		// tree-sitter-typescript v0.23.2 does not yet support TS 5.0 `export type * from "..."`,
		// failing closed with syntax_error before collectExports runs.
		r := extractSource(t, "type_barrel.ts", `export type * from "./types.js";`+"\n")
		wantErr := model.ParseError{Path: "type_barrel.ts", Engine: string(model.SourceTreeSitter), Reason: "syntax_error"}
		if len(r.ParseErrors) != 1 || r.ParseErrors[0] != wantErr {
			t.Fatalf("ParseErrors = %+v, want [%+v] (if an upgraded grammar supports `export type *`, promote to end-to-end scan test)", r.ParseErrors, wantErr)
		}
	})

	t.Run("destructured rest config excludes stripped keys in local and imported wrappers", func(t *testing.T) {
		files := map[string]string{
			"wrap.ts": `import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
export const server = new McpServer({ name: "demo", version: "1.0.0" });

export function addImported({ name, description, title: customTitle, annotations: { readOnlyHint } = {}, handler, ...config }: any) {
  server.registerTool(name, config, handler);
}

export function addImportedBodyDestructure(def: any) {
  const { name, description, inputSchema, handler, ...config } = def;
  server.registerTool(name, config, handler);
}
`,
			"index.ts": `import { z } from "zod";
import { server, addImported, addImportedBodyDestructure } from "./wrap.js";

function addLocal({ name, description, title = "def", handler, ...config }: any) {
  server.registerTool(name, config, handler);
}

function addLocalOpaque({ name, description, handler, ...config }: any) {
  server.registerTool(name, config, handler);
}

addLocal({
  name: "local_stripped",
  description: "MUST_NOT_APPEAR",
  title: "MUST_NOT_APPEAR_TITLE",
  inputSchema: { q: z.string() },
  handler: async ({ q }: any) => q,
});

declare const dynamicDef: any;
addLocalOpaque({
  ...dynamicDef,
  name: "local_spread_stripped",
  description: "MUST_NOT_APPEAR",
  handler: async () => "ok",
});

addImported({
  name: "imported_stripped",
  description: "MUST_NOT_APPEAR",
  title: "MUST_NOT_APPEAR_TITLE",
  annotations: { readOnlyHint: true },
  inputSchema: { q: z.string() },
  handler: async ({ q }: any) => q,
});

addImportedBodyDestructure({
  name: "imported_body_stripped",
  description: "MUST_NOT_APPEAR",
  title: "KEPT_TITLE",
  inputSchema: { q: z.string() },
  handler: async () => "ok",
});
`,
		}
		r := scan(t, files)
		byName := make(map[string]model.ToolFact, len(r.Tools))
		for _, tool := range r.Tools {
			byName[tool.Name] = tool
		}

		local, ok := byName["local_stripped"]
		if !ok {
			t.Fatalf("missing local_stripped tool; got %+v", r.Tools)
		}
		if local.DeclaredDescription != nil || !local.DescriptionResolved {
			t.Fatalf("local_stripped description should be stripped & resolved, got desc=%v resolved=%v", local.DeclaredDescription, local.DescriptionResolved)
		}
		if local.DeclaredTitle != nil || local.TitleOpaque {
			t.Fatalf("local_stripped title should be stripped, got title=%v opaque=%v", local.DeclaredTitle, local.TitleOpaque)
		}
		if len(local.Parameters) != 1 || local.Parameters[0].Name != "q" {
			t.Fatalf("local_stripped should keep inputSchema q, got %+v", local.Parameters)
		}

		localSpread, ok := byName["local_spread_stripped"]
		if !ok {
			t.Fatalf("missing local_spread_stripped tool")
		}
		if localSpread.DeclaredDescription != nil || !localSpread.DescriptionResolved {
			t.Fatalf("local_spread_stripped description should be stripped & resolved even with spread, got desc=%v resolved=%v", localSpread.DeclaredDescription, localSpread.DescriptionResolved)
		}

		imp, ok := byName["imported_stripped"]
		if !ok {
			t.Fatalf("missing imported_stripped tool")
		}
		if imp.DeclaredDescription != nil || !imp.DescriptionResolved {
			t.Fatalf("imported_stripped description should be stripped & resolved, got desc=%v resolved=%v", imp.DeclaredDescription, imp.DescriptionResolved)
		}
		if imp.DeclaredTitle != nil || imp.TitleOpaque {
			t.Fatalf("imported_stripped title should be stripped, got title=%v opaque=%v", imp.DeclaredTitle, imp.TitleOpaque)
		}
		if imp.Annotations.ReadOnlyHint != nil {
			t.Fatalf("imported_stripped annotations should be stripped, got %+v", imp.Annotations)
		}
		if len(imp.Parameters) != 1 || imp.Parameters[0].Name != "q" {
			t.Fatalf("imported_stripped should keep inputSchema q, got %+v", imp.Parameters)
		}

		impBody, ok := byName["imported_body_stripped"]
		if !ok {
			t.Fatalf("missing imported_body_stripped tool")
		}
		if impBody.DeclaredDescription != nil || !impBody.DescriptionResolved {
			t.Fatalf("imported_body_stripped description should be stripped, got desc=%v resolved=%v", impBody.DeclaredDescription, impBody.DescriptionResolved)
		}
		if impBody.DeclaredTitle == nil || *impBody.DeclaredTitle != "KEPT_TITLE" {
			t.Fatalf("imported_body_stripped should keep title KEPT_TITLE, got %v", impBody.DeclaredTitle)
		}
		if len(impBody.Parameters) != 0 {
			t.Fatalf("imported_body_stripped should strip inputSchema, got %+v", impBody.Parameters)
		}
	})

	t.Run("destructured rest config fails closed on computed key", func(t *testing.T) {
		files := map[string]string{
			"index.ts": `import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
const server = new McpServer({ name: "demo", version: "1.0.0" });
declare const dynKey: string;

function addComputed({ [dynKey]: removed, name, handler, ...config }: any) {
  server.registerTool(name, config, handler);
}

addComputed({
  name: "computed_tool",
  description: "maybe stripped",
  handler: async () => "ok",
});
`,
		}
		r := scan(t, files)
		for _, tool := range r.Tools {
			if tool.Name == "computed_tool" {
				t.Fatalf("wrapper with computed destructuring key must fail closed, but materialized computed_tool")
			}
		}
		if len(r.UnresolvedRegistrations) == 0 {
			t.Fatalf("expected unresolved registration when computed destructuring key fails closed")
		}
	})
}

func TestAnnotationStarBarrelAndEmptyObjectAndVendoredAliases(t *testing.T) {
	t.Run("star-barrel and empty annotation exports", func(t *testing.T) {
		r := scan(t, map[string]string{
			"ann.ts":    `export const READ = { readOnlyHint: true }; export const EMPTY = {};`,
			"barrel.ts": `export * from "./ann";`,
			"app.ts": setup + `import { READ, EMPTY } from "./barrel";
s.registerTool("read_ann", { annotations: READ }, async () => "ok");
s.registerTool("empty_ann", { annotations: EMPTY }, async () => "ok");
`,
		})
		clean(t, r)
		if len(r.Tools) != 2 {
			t.Fatalf("tools = %+v", r.Tools)
		}
		equalPtr(t, r.Tools[0].Annotations.ReadOnlyHint, true)
		if r.Tools[1].AnnotationTitleOpaque || r.Tools[1].Annotations.ReadOnlyHint != nil {
			t.Fatalf("empty annotation export must stay clean and non-opaque: %+v", r.Tools[1])
		}

		rAmbig := scan(t, map[string]string{
			"a.ts":      `export const READ = { readOnlyHint: true };`,
			"b.ts":      `export const READ = { readOnlyHint: false };`,
			"barrel.ts": `export * from "./a"; export * from "./b";`,
			"app.ts": setup + `import { READ } from "./barrel";
s.registerTool("ambig_ann", { annotations: READ }, async () => "ok");
`,
		})
		if len(rAmbig.Tools) != 1 || !rAmbig.Tools[0].AnnotationTitleOpaque || len(rAmbig.UnresolvedDescriptions) == 0 {
			t.Fatalf("ambiguous star-barrel annotation must fail closed to opaque: tools=%+v desc=%+v", rAmbig.Tools, rAmbig.UnresolvedDescriptions)
		}
	})

	t.Run("default and aliased vendored SDK class exports", func(t *testing.T) {
		vendoredSrc := `export default class McpServer {
  registerTool(_name: string, _cfg: any, _cb: any) {}
  setRequestHandler() {}
  connect() {}
  handle() {
    const a = "tools/list";
    const b = "tools/call";
    return a + b;
  }
}
export { McpServer as CustomServer };
`
		appSrc := `import DefaultServer, { CustomServer } from "./vendored";
const s1 = new DefaultServer();
s1.registerTool("from_default", { description: "Default" }, async () => "ok");
const s2 = new CustomServer();
s2.registerTool("from_alias", { description: "Alias" }, async () => "ok");
`
		r := scan(t, map[string]string{"vendored.ts": vendoredSrc, "app.ts": appSrc})
		clean(t, r)
		if len(r.Tools) != 2 {
			t.Fatalf("expected 2 tools from default and aliased vendored SDK classes, got %+v (gaps=%+v)", r.Tools, r.UnresolvedRegistrations)
		}
	})
}
