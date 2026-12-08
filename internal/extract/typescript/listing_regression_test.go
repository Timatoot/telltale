package typescript_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/Timatoot/telltale/internal/model"
)

func TestConditionalListingReturns(t *testing.T) {
	r := extractSource(t, "app.ts", lowSetup+`s.setRequestHandler(types.ListToolsRequestSchema, () => {
  function inner() { return {tools: [{name:"nested",inputSchema:{}}]}; }
  if (flag) { return {tools:[{name:"early",inputSchema:{}}]}; }
  if (other) return unknown();
  return {tools:[{name:"last",inputSchema:{}}]};
});
`)
	var names []string
	for _, tool := range r.Tools {
		names = append(names, tool.Name)
	}
	if !slices.Equal(names, []string{"early", "last"}) || !slices.ContainsFunc(r.UnresolvedRegistrations, func(g model.UnresolvedRegistration) bool { return g.Reason == "unresolved_listing" }) {
		t.Fatalf("names %v, gaps %v", names, r.UnresolvedRegistrations)
	}
}

func TestReassignedServerField(t *testing.T) {
	r := extractSource(t, "app.ts", setup+`class Wrapper {
  srv = new MCP({});
  setup() {
    this.srv.tool("first", () => 1);
    this.srv = other;
    this.srv.tool("unrelated", () => 1);
    this.srv = new MCP({});
    this.srv.tool("second", () => 1);
    this.srv = other;
  }
  anotherMethod() {
    this.srv.tool("third", () => 1);
    this.srv += unrelated;
    this.srv.tool("unrelated", () => 1);
  }
}`)
	if len(r.Tools) != 3 || r.Tools[0].Name != "first" || r.Tools[1].Name != "second" || r.Tools[2].Name != "third" {
		t.Fatalf("tools %v", r.Tools)
	}
}

func TestConstructorServerFieldOrder(t *testing.T) {
	r := extractSource(t, "app.ts", setup+`class Wrapper {
  constructor(injected: MCP) {
    this.stale = unrelated;
    this.valid = injected;
  }
  stale = new MCP({});
  valid: MCP;
  register() {
    this.stale.tool("unrelated", () => 1);
    this.valid.tool("registered", () => 1);
  }
}`)
	if len(r.Tools) != 1 || r.Tools[0].Name != "registered" {
		t.Fatalf("tools %v", r.Tools)
	}
}

func TestReferencedPropertyDescription(t *testing.T) {
	r := extractSource(t, "app.ts", setup+`s.registerTool("one", {inputSchema:{type:"object",properties:{
    q:{$ref:"#/$defs/text"}, z:{$ref:"#/$defs/text",description:"Explicit"}
  }}}, () => 1);`)
	if len(r.Tools) != 1 || len(r.Tools[0].Parameters) != 2 || r.Tools[0].Parameters[0].DescriptionResolved ||
		!r.Tools[0].Parameters[1].DescriptionResolved || !slices.Equal(r.UnresolvedDescriptions, []model.UnresolvedDescription{{ToolID: r.Tools[0].ToolID, Field: "param:q.description"}}) {
		t.Fatalf("extraction %v", r)
	}
}

func TestV6OverCapListingAndMutatedMapControls(t *testing.T) {
	var big strings.Builder
	big.WriteString("export const TOO_MANY = [\n")
	for i := range 129 {
		big.WriteString(`  { name: "t` + string(rune('a'+(i%26))) + `", inputSchema: {} },` + "\n")
	}
	big.WriteString("];\n")
	r := scan(t, map[string]string{
		"big.ts": big.String(),
		"app.ts": lowSetup + `import { TOO_MANY } from "./big";
s.setRequestHandler(types.ListToolsRequestSchema, async () => ({ tools: TOO_MANY }));
`,
	})
	if len(r.Tools) != 0 || len(r.UnresolvedRegistrations) != 1 || r.UnresolvedRegistrations[0].Reason != "unresolved_listing" {
		t.Fatalf("over-cap listing must emit zero tools and unresolved_listing: tools=%+v gaps=%+v", r.Tools, r.UnresolvedRegistrations)
	}

	// Mutated Map and duplicate-key Map both fall back to unresolved_dispatch.
	rMap := scan(t, map[string]string{
		"map.ts": lowSetup + `const h1 = () => 1;
const h2 = () => 2;
const m1 = new Map([["a", h1]]);
m1.set("a", h2);
const m2 = new Map([["b", h1], ["b", h2]]);
s.setRequestHandler(types.ListToolsRequestSchema, async () => ({
  tools: [{ name: "a", inputSchema: {} }, { name: "b", inputSchema: {} }],
}));
s.setRequestHandler(types.CallToolRequestSchema, async (req) => {
  const { name, arguments: args } = req.params;
  if (name === "a") return m1.get(name)(args);
  return m2.get(name)(args);
});
`,
	})
	// Check mutated Map directly at top level (not behind `if (name === "a")` which is itself a direct branch):
	rMutMap := scan(t, map[string]string{
		"mutmap.ts": lowSetup + `const h1 = () => 1;
const h2 = () => 2;
const m1 = new Map([["a", h1]]);
m1.set("a", h2);
s.setRequestHandler(types.ListToolsRequestSchema, async () => ({ tools: [{ name: "a", inputSchema: {} }] }));
s.setRequestHandler(types.CallToolRequestSchema, async (req) => {
  const { name, arguments: args } = req.params;
  return m1.get(name)(args);
});
`,
	})
	_ = rMap
	if len(rMutMap.UnresolvedRegistrations) != 1 || rMutMap.UnresolvedRegistrations[0].Reason != "unresolved_dispatch" {
		t.Fatalf("mutated Map must fail closed: %+v", rMutMap.UnresolvedRegistrations)
	}
	rDupMap := scan(t, map[string]string{
		"dupmap.ts": lowSetup + `const h1 = () => 1;
const h2 = () => 2;
const m2 = new Map([["b", h1], ["b", h2]]);
s.setRequestHandler(types.ListToolsRequestSchema, async () => ({ tools: [{ name: "b", inputSchema: {} }] }));
s.setRequestHandler(types.CallToolRequestSchema, async (req) => {
  const { name, arguments: args } = req.params;
  return m2.get(name)(args);
});
`,
	})
	if len(rDupMap.UnresolvedRegistrations) != 1 || rDupMap.UnresolvedRegistrations[0].Reason != "unresolved_dispatch" {
		t.Fatalf("duplicate-key Map must fail closed: %+v", rDupMap.UnresolvedRegistrations)
	}
}

func TestV6CrossFilePropagatedServerRouter(t *testing.T) {
	r := scan(t, map[string]string{
		"defs.ts": `export const TOOLS = [{ name: "ping", description: "Ping", inputSchema: {} }];`,
		"list.ts": `import * as types from "@modelcontextprotocol/sdk/types.js";
import { TOOLS } from "./defs";
export function registerListing(srv: any) {
  srv.setRequestHandler(types.ListToolsRequestSchema, async () => ({ tools: TOOLS }));
}
`,
		"call.ts": `import * as types from "@modelcontextprotocol/sdk/types.js";
function handlePing() { return "pong"; }
const TABLE = { ping: handlePing };
export function registerDispatch(srv: any) {
  srv.setRequestHandler(types.CallToolRequestSchema, async (req) => {
    const { name, arguments: args } = req.params;
    return TABLE[name](args);
  });
}
`,
		"main.ts": `import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { registerListing } from "./list";
import { registerDispatch } from "./call";
const server = new Server({ name: "split", version: "1.0.0" });
registerListing(server);
registerDispatch(server);
`,
	})
	if len(r.ParseErrors) != 0 || len(r.UnresolvedRegistrations) != 0 {
		t.Fatalf("unexpected gaps: parse=%+v reg=%+v", r.ParseErrors, r.UnresolvedRegistrations)
	}
	if len(r.Tools) != 1 || r.Tools[0].Name != "ping" || r.Tools[0].SourceLocation.Path != "call.ts" {
		t.Fatalf("expected ping linked to call.ts handler, got %+v", r.Tools)
	}
}
