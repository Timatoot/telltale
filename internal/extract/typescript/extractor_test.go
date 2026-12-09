package typescript_test

import (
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
		{"'a'+'b'", "", false}, {"desc", "", false}, {"makeText()", "", false},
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
