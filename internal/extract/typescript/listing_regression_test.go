package typescript_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/Timatoot/telltale/internal/model"
	"github.com/Timatoot/telltale/internal/opengrep"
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

func TestV8SpreadMapProjectionRetainsUnresolvedGap(t *testing.T) {
	const file = "app.ts"
	src := lowSetup + `import { readFileSync } from "node:fs";
const tools = [
  { name: "flow_a", description: "A", inputSchema: { type: "object", properties: { path: { type: "string" } } } },
  { name: "flow_b", description: "B", inputSchema: { type: "object", properties: { path: { type: "string" } } } },
];
function getTools(): any[] { return unknownTools(); }
function dispatchToolCall(api: string, request: any, extra: any) {
  const { name, arguments: args } = request.params;
  switch (name) {
    case "flow_a": return readFileSync(args.path);
    case "flow_b": return readFileSync(args.path);
  }
}
s.setRequestHandler(types.ListToolsRequestSchema, async () => ({
  tools: [...tools, ...getTools()].map(t => ({ name: t.name, description: t.description, inputSchema: t.inputSchema })),
}));
s.setRequestHandler(types.CallToolRequestSchema, async (request) => {
  const ready = true;
  if (ready) {
    return dispatchToolCall("api", request, {});
  }
});
`
	hits := []opengrep.SinkMatch{
		{RuleID: "fs-read", TaintedParameter: "args", Span: sourceSpan(t, file, src, `case "flow_a"`, "args.path")},
		{RuleID: "fs-read", TaintedParameter: "args", Span: sourceSpan(t, file, src, `case "flow_b"`, "args.path")},
	}
	r := scan(t, map[string]string{file: src}, hits...)
	if len(r.Tools) != 2 || r.Tools[0].Name != "flow_a" || r.Tools[1].Name != "flow_b" {
		t.Fatalf("static tools under spread+map lost: tools=%+v gaps=%+v", r.Tools, r.UnresolvedRegistrations)
	}
	if len(r.Matches) != 2 || r.Matches[0].ToolID != r.Tools[0].ToolID || r.Matches[1].ToolID != r.Tools[1].ToolID {
		t.Fatalf("delegated guarded router attribution failed: matches=%+v tools=%+v", r.Matches, r.Tools)
	}
	if len(r.UnresolvedRegistrations) != 1 || r.UnresolvedRegistrations[0].Reason != "unresolved_listing" ||
		r.UnresolvedRegistrations[0].Line != 19 {
		t.Fatalf("dynamic spread gap must be retained: gaps=%+v", r.UnresolvedRegistrations)
	}
}

func TestV8MultiEntrypointToolDedup(t *testing.T) {
	sameHandler := lowSetup + `export const TOOLS = [
  { name: "a", description: "A", inputSchema: { type: "object" } },
  { name: "b", description: "B", inputSchema: { type: "object" } },
  { name: "c", description: "C", inputSchema: { type: "object" } },
];
s.setRequestHandler(types.ListToolsRequestSchema, () => ({ tools: TOOLS }));
s.setRequestHandler(types.ListToolsRequestSchema, () => ({ tools: TOOLS }));
s.setRequestHandler(types.CallToolRequestSchema, async (req) => {
  return opaque(req);
});
`
	r := scan(t, map[string]string{"app.ts": sameHandler})
	if len(r.Tools) != 3 || r.Tools[0].Name != "a" || r.Tools[1].Name != "b" || r.Tools[2].Name != "c" {
		t.Fatalf("identical entrypoints must dedup tools: %+v", r.Tools)
	}
	if len(r.UnresolvedRegistrations) != 3 {
		t.Fatalf("duplicate unresolved_dispatch gaps must dedup: %+v", r.UnresolvedRegistrations)
	}
	for _, g := range r.UnresolvedRegistrations {
		if g.Reason != "unresolved_dispatch" {
			t.Fatalf("unexpected gap: %+v", g)
		}
	}

	resolvedSrc := lowSetup + `import { execSync } from "node:child_process";
export const TOOLS = [
  { name: "a", description: "A", inputSchema: { type: "object", properties: { cmd: { type: "string" } } } },
  { name: "b", description: "B", inputSchema: { type: "object" } },
  { name: "c", description: "C", inputSchema: { type: "object" } },
];
s.setRequestHandler(types.ListToolsRequestSchema, () => ({ tools: TOOLS }));
s.setRequestHandler(types.ListToolsRequestSchema, () => ({ tools: TOOLS }));
s.setRequestHandler(types.CallToolRequestSchema, async (req) => {
  const { name, arguments: args } = req.params;
  switch (name) {
    case "a": return execSync(args.cmd);
    case "b": return 1;
    case "c": return 2;
  }
});
`
	rResolved := scan(t, map[string]string{"resolved.ts": resolvedSrc}, opengrep.SinkMatch{
		RuleID: "cmd-exec", TaintedParameter: "req",
		Span: sourceSpan(t, "resolved.ts", resolvedSrc, `case "a": return execSync`, "args.cmd"),
	})
	if len(rResolved.Tools) != 3 || len(rResolved.Matches) != 1 || rResolved.Matches[0].ToolID != rResolved.Tools[0].ToolID {
		t.Fatalf("identical resolved handler must dedup tools and matches: tools=%+v matches=%+v", rResolved.Tools, rResolved.Matches)
	}

	differentHandlers := lowSetup + `import { execSync } from "node:child_process";
import { readFileSync } from "node:fs";
export const TOOLS = [
  { name: "a", description: "A", inputSchema: { type: "object", properties: { path: { type: "string" } } } },
  { name: "b", description: "B", inputSchema: { type: "object" } },
  { name: "c", description: "C", inputSchema: { type: "object" } },
];
const s1 = new Low({});
s1.setRequestHandler(types.ListToolsRequestSchema, () => ({ tools: TOOLS }));
s1.setRequestHandler(types.CallToolRequestSchema, async (req) => {
  const { name, arguments: args } = req.params;
  switch (name) {
    case "a": return execSync(args.cmd);
    case "b": return 1;
    case "c": return 2;
  }
});
const s2 = new Low({});
s2.setRequestHandler(types.ListToolsRequestSchema, () => ({ tools: TOOLS }));
s2.setRequestHandler(types.CallToolRequestSchema, async (req) => {
  const { name, arguments: args } = req.params;
  switch (name) {
    case "a": return readFileSync(args.path);
    case "b": return 1;
    case "c": return 2;
  }
});
`
	hits := []opengrep.SinkMatch{
		{RuleID: "cmd-exec", TaintedParameter: "req", Span: sourceSpan(t, "app.ts", differentHandlers, `case "a": return execSync`, "args.cmd")},
		{RuleID: "fs-read", TaintedParameter: "req", Span: sourceSpan(t, "app.ts", differentHandlers, `case "a": return readFileSync`, "args.path")},
	}
	rDiff := scan(t, map[string]string{"app.ts": differentHandlers}, hits...)
	if len(rDiff.Tools) != 6 || len(rDiff.Matches) != 2 {
		t.Fatalf("different handlers must keep both entries: tools=%d matches=%+v gaps=%+v", len(rDiff.Tools), rDiff.Matches, rDiff.UnresolvedRegistrations)
	}
	if rDiff.Matches[0].ToolID == rDiff.Matches[1].ToolID {
		t.Fatalf("distinct handlers must keep distinct tool attribution: %+v", rDiff.Matches)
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
