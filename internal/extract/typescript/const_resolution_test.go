package typescript_test

import (
	"slices"
	"testing"

	"github.com/Timatoot/telltale/internal/model"
)

func TestConstantMetadataAndZodComposition(t *testing.T) {
	const src = setup + `const title = "Title";
const description = "Description";
const label = "Field";
const shared = { a: z.string().describe(label), override: z.number() };
const extra = { b: z.boolean(), override: z.string() };
const base = z.object({ ...shared, ...extra });
const right = z.object({ override: z.boolean() });
const input = base.extend({ c: z.number() }).merge(right);
{
  const label = "Shadow";
  const z = other;
  s.registerTool("registered", {title, description, inputSchema: input}, () => 1);
  s.tool("overload", description, input, () => 1);
}`
	for _, file := range []string{"app.ts", "app.js"} {
		r := extractSource(t, file, src)
		clean(t, r)
		if len(r.Tools) != 2 {
			t.Fatal(r)
		}
		equalPtr(t, r.Tools[0].DeclaredTitle, "Title")
		for _, tool := range r.Tools {
			equalPtr(t, tool.DeclaredDescription, "Description")
			var params []string
			for _, param := range tool.Parameters {
				params = append(params, param.Name+":"+param.DeclaredType)
			}
			if tool.ParametersIncomplete || !slices.Equal(params, []string{"a:string", "b:boolean", "c:number", "override:boolean"}) {
				t.Fatalf("%s: %+v", file, tool)
			}
			equalPtr(t, tool.Parameters[0].Description, "Field")
		}
	}
}

func TestConstantDepthAndMutableBindings(t *testing.T) {
	r := extractSource(t, "app.ts", setup+`const a="known", b=a, c=b, d=c, e=d;
let mutable = a;
var variable = "opaque";
mutable = "changed";
const self = self;
s.registerTool("known", {description:d}, ()=>0);
s.registerTool("deep", {description:e}, ()=>0);
s.registerTool("mutable", {description:mutable}, ()=>0);
s.registerTool("var", {description:variable}, ()=>0);
s.registerTool("cycle", {description:self}, ()=>0);
function register(a) { s.registerTool("shadow", {description:a}, ()=>0); }
`)
	if len(r.Tools) != 6 || len(r.ParseErrors)+len(r.UnresolvedRegistrations) != 0 || len(r.UnresolvedDescriptions) != 5 {
		t.Fatal(r)
	}
	equalPtr(t, r.Tools[0].DeclaredDescription, "known")
	for i, tool := range r.Tools[1:] {
		if tool.DescriptionResolved || tool.DeclaredDescription != nil || r.UnresolvedDescriptions[i] != (model.UnresolvedDescription{ToolID: tool.ToolID, Field: "description"}) {
			t.Fatal(tool)
		}
	}
	t.Run("Object.assign", func(t *testing.T) {
		r := extractSource(t, "app.ts", setup+`const immutable = {description:"stays"};
const changed = {description:"old"};
const alias = changed;
Object.assign(alias, {description:"new"});
s.registerTool("immutable", immutable, ()=>0);
s.registerTool("assigned", changed, ()=>0);
`)
		if len(r.Tools) != 2 || len(r.ParseErrors) != 0 {
			t.Fatal(r)
		}
		equalPtr(t, r.Tools[0].DeclaredDescription, "stays")
		mutated := r.Tools[1]
		if mutated.DescriptionResolved || mutated.DeclaredDescription != nil ||
			!slices.Contains(r.UnresolvedDescriptions, model.UnresolvedDescription{ToolID: mutated.ToolID, Field: "description"}) ||
			len(r.UnresolvedRegistrations) != 1 || r.UnresolvedRegistrations[0].Reason != "unresolved_input_schema" {
			t.Fatal(r)
		}
	})

}

func TestUnresolvedZodComposition(t *testing.T) {
	const declarations = `import {external} from "./shapes";
const first = { ...second }; const second = { ...first };
const self = { ...self };
const base = z.object({ before:z.string() });
const one = {a:z.string()}, two={...one}, three={...two}, four={...three}, five={...four};
const changed = {old:z.string()}; changed.newKey=z.boolean();
`
	for _, tc := range []struct {
		expr  string
		known []string
	}{
		{"z.object({...four})", []string{"a"}},
		{"z.object({...five})", nil},
		{"z.object({before:z.string(), ...external, after:z.boolean()})", []string{"after"}},
		{"base.extend({...external, after:z.boolean()})", []string{"after"}},
		{"base.merge(external)", nil},
		{"base.merge({field:z.string()})", nil},
		{"z.object(first)", nil}, {"z.object(self)", nil},
		{"z.object(changed)", nil},
		{"foreign.extend({field:z.string()})", nil},
		{"{field:foreign.merge(base)}", nil},
	} {
		t.Run(tc.expr, func(t *testing.T) {
			r := extractSource(t, "app.js", setup+declarations+"s.registerTool('schema', {inputSchema:"+tc.expr+"}, ()=>0)")
			if len(r.Tools) != 1 || len(r.ParseErrors)+len(r.UnresolvedDescriptions) != 0 {
				t.Fatal(r)
			}
			tool := r.Tools[0]
			var names []string
			for _, p := range tool.Parameters {
				names = append(names, p.Name)
			}
			incomplete := tc.expr != "z.object({...four})"
			if !slices.Equal(names, tc.known) || tool.ParametersIncomplete != incomplete {
				t.Fatalf("got parameters %v, incomplete %t", names, tool.ParametersIncomplete)
			}
			if incomplete {
				if len(r.UnresolvedRegistrations) != 1 || r.UnresolvedRegistrations[0].Reason != "unresolved_input_schema" {
					t.Fatal(r.UnresolvedRegistrations)
				}
			} else {
				clean(t, r)
			}
		})
	}
}

func TestConstantToolNamesAndListingItems(t *testing.T) {
	const src = setup + `import { Server } from '@modelcontextprotocol/sdk/server/index.js';
import { FastMCP } from 'fastmcp';
import * as types from '@modelcontextprotocol/sdk/types.js';
const NAME = "const_name";
const CFG = { description: "Config desc", inputSchema: { x: z.string() } };
const TOOL_OBJ = { name: NAME, description: "Listed desc", inputSchema: {} };
const LIST_RESP = { tools: [TOOL_OBJ] };
s.registerTool(NAME, CFG, () => 1);
s.tool(NAME, "Overload desc", () => 2);
const fast = new FastMCP({});
const FAST_DEF = { name: NAME, description: "Fast desc", execute: () => 3 };
fast.addTool(FAST_DEF);
const low = new Server({});
low.setRequestHandler(types.ListToolsRequestSchema, () => LIST_RESP);
low.setRequestHandler(types.CallToolRequestSchema, req => {
  if (req.params.name === "const_name") return 4;
});`
	r := extractSource(t, "app.ts", src)
	if len(r.ParseErrors) != 0 || len(r.Tools) != 4 {
		t.Fatalf("%+v", r)
	}
	for i, tool := range r.Tools {
		if tool.Name != "const_name" {
			t.Fatalf("tool[%d] = %+v", i, tool)
		}
	}
	equalPtr(t, r.Tools[0].DeclaredDescription, "Config desc")
	equalPtr(t, r.Tools[3].DeclaredDescription, "Listed desc")
	if len(r.Tools[0].Parameters) != 1 || r.Tools[0].Parameters[0].Name != "x" {
		t.Fatalf("tool[0] params = %+v", r.Tools[0].Parameters)
	}
}
