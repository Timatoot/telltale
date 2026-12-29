package typescript_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/Timatoot/telltale/internal/extract"
	"github.com/Timatoot/telltale/internal/model"
	"github.com/Timatoot/telltale/internal/opengrep"
)

func toolNames(r extract.Result) []string {
	names := make([]string, 0, len(r.Tools))
	for _, tool := range r.Tools {
		names = append(names, tool.Name)
	}
	slices.Sort(names)
	return names
}

func TestREV8HigherOrderCallToolWrappersAndThunks(t *testing.T) {
	t.Run("captured thunk at arbitrary argument position", func(t *testing.T) {
		const src = lowSetup + `import { readFileSync, writeFileSync } from "node:fs";
function dispatchToolRequest(req: any) {
  const { name, arguments: args } = req.params;
  switch (name) {
    case "read": return readFileSync(args.path);
    case "write": return writeFileSync(args.path, "x");
  }
}
function runWithCallAttribution(label: string, meta: string, thunk: () => any) {
  return thunk();
}
s.setRequestHandler(types.ListToolsRequestSchema, () => ({ tools: [
  { name: "read", inputSchema: { type: "object", properties: { path: { type: "string" } } } },
  { name: "write", inputSchema: { type: "object", properties: { path: { type: "string" } } } },
] }));
s.setRequestHandler(types.CallToolRequestSchema, async (req) => {
  return runWithCallAttribution("read", "meta", () => dispatchToolRequest(req));
});
`
		hits := []opengrep.SinkMatch{
			{RuleID: "fs-read", TaintedParameter: "req", Span: sourceSpan(t, "app.ts", src, "readFileSync(args.path)", "args.path")},
			{RuleID: "fs-write-taint", TaintedParameter: "req", Span: sourceSpan(t, "app.ts", src, `writeFileSync(args.path`, "args.path")},
		}
		r := scan(t, map[string]string{"app.ts": src}, hits...)
		clean(t, r)
		if !slices.Equal(toolNames(r), []string{"read", "write"}) || len(r.Matches) != 2 {
			t.Fatalf("tools=%v matches=%+v", toolNames(r), r.Matches)
		}
		wantParams := []string{"path", "path"}
		for i, m := range r.Matches {
			if m.TaintedParameter != wantParams[i] || m.ToolID != r.Tools[i].ToolID {
				t.Fatalf("match[%d]=%+v tool=%+v", i, m, r.Tools[i])
			}
		}
	})

	t.Run("thunk argument in first position and parameterized thunk with forwarded request", func(t *testing.T) {
		const twoServers = lowSetup + `import { readFileSync } from "node:fs";
function dispatchLater(prefix: string, req: any) {
  switch (req.params.name) {
    case "late": return readFileSync(req.params.arguments.path);
  }
}
function runWithThunkFirst(thunk: (request: any) => any, label: string, req: any, extra: any) { return thunk(req); }
function runWithForwardedRequest(label: string, req: any, thunk: (request: any) => any) { return thunk(req); }
const s2 = new Low({});
s.setRequestHandler(types.ListToolsRequestSchema, () => ({ tools: [
  { name: "late", inputSchema: { type: "object", properties: { path: { type: "string" } } } },
] }));
s2.setRequestHandler(types.ListToolsRequestSchema, () => ({ tools: [
  { name: "late", inputSchema: { type: "object", properties: { path: { type: "string" } } } },
] }));
s.setRequestHandler(types.CallToolRequestSchema, async (req) => {
  return runWithForwardedRequest("label", req, (request) => dispatchLater("prefix", request));
});
s2.setRequestHandler(types.CallToolRequestSchema, async (req, extra) => {
  return runWithThunkFirst((request) => dispatchLater("prefix", request), "label", req, extra);
});
`
		hit := opengrep.SinkMatch{
			RuleID:           "fs-read",
			TaintedParameter: "req",
			Span:             sourceSpan(t, "app.ts", twoServers, "readFileSync(req.params.arguments.path)", "req.params.arguments.path"),
		}
		r := scan(t, map[string]string{"app.ts": twoServers}, hit)
		clean(t, r)
		if len(r.Tools) != 2 || len(r.Matches) != 2 {
			t.Fatalf("tools=%+v matches=%+v", r.Tools, r.Matches)
		}
		for _, m := range r.Matches {
			if m.TaintedParameter != "path" || !strings.Contains(m.ToolID, ":late") {
				t.Fatalf("match=%+v", m)
			}
		}
	})

	t.Run("full request forwarded at arbitrary delegate argument position", func(t *testing.T) {
		const src = lowSetup + `import { readFileSync } from "node:fs";
function routeWithContext(ctx: string, req: any) {
  switch (req.params.name) {
    case "delegate_pos2": return readFileSync(req.params.arguments.path);
  }
}
s.setRequestHandler(types.ListToolsRequestSchema, () => ({ tools: [
  { name: "delegate_pos2", inputSchema: { type: "object", properties: { path: { type: "string" } } } },
] }));
s.setRequestHandler(types.CallToolRequestSchema, async (req) => routeWithContext("ctx", req));
`
		hit := opengrep.SinkMatch{
			RuleID:           "fs-read",
			TaintedParameter: "req",
			Span:             sourceSpan(t, "app.ts", src, "case \"delegate_pos2\"", "req.params.arguments.path"),
		}
		r := scan(t, map[string]string{"app.ts": src}, hit)
		clean(t, r)
		if len(r.Tools) != 1 || len(r.Matches) != 1 || r.Matches[0].TaintedParameter != "path" {
			t.Fatalf("tools=%+v matches=%+v", r.Tools, r.Matches)
		}
	})

	t.Run("full request forwarded at arbitrary table argument position", func(t *testing.T) {
		const src = lowSetup + `import { readFileSync } from "node:fs";
const HANDLERS = { table_pos2: handleTablePos2 };
function handleTablePos2(ctx: string, req: any) { return readFileSync(req.params.arguments.path); }
s.setRequestHandler(types.ListToolsRequestSchema, () => ({ tools: [
  { name: "table_pos2", inputSchema: { type: "object", properties: { path: { type: "string" } } } },
] }));
s.setRequestHandler(types.CallToolRequestSchema, async (req) => HANDLERS[req.params.name]("ctx", req));
`
		hit := opengrep.SinkMatch{
			RuleID:           "fs-read",
			TaintedParameter: "req",
			Span:             sourceSpan(t, "app.ts", src, "function handleTablePos2", "req.params.arguments.path"),
		}
		r := scan(t, map[string]string{"app.ts": src}, hit)
		clean(t, r)
		if len(r.Tools) != 1 || len(r.Matches) != 1 || r.Matches[0].TaintedParameter != "path" {
			t.Fatalf("tools=%+v matches=%+v", r.Tools, r.Matches)
		}
	})

	t.Run("negative controls wrong request position and unrelated thunk", func(t *testing.T) {
		const wrongPos = lowSetup + `import { readFileSync } from "node:fs";
function routeSwapped(label: string, req: any) {
  switch (req.params.name) {
    case "nope": return readFileSync(req.params.arguments.path);
  }
}
s.setRequestHandler(types.ListToolsRequestSchema, () => ({ tools: [
  { name: "nope", inputSchema: { type: "object", properties: { path: { type: "string" } } } },
] }));
s.setRequestHandler(types.CallToolRequestSchema, async (req) => routeSwapped(req, "label"));
`
		rWrong := scan(t, map[string]string{"app.ts": wrongPos})
		if len(rWrong.Matches) != 0 || len(rWrong.UnresolvedRegistrations) != 1 || rWrong.UnresolvedRegistrations[0].Reason != "unresolved_dispatch" {
			t.Fatalf("wrong-position request must not resolve: tools=%+v gaps=%+v matches=%+v", rWrong.Tools, rWrong.UnresolvedRegistrations, rWrong.Matches)
		}

		const unrelated = lowSetup + `function runThunk(thunk: () => any) { return thunk(); }
function other() { return 1; }
s.setRequestHandler(types.ListToolsRequestSchema, () => ({ tools: [
  { name: "nope", inputSchema: {} },
] }));
s.setRequestHandler(types.CallToolRequestSchema, async (req) => runThunk(() => other()));
`
		rOther := scan(t, map[string]string{"app.ts": unrelated})
		if len(rOther.Tools) != 1 || len(rOther.UnresolvedRegistrations) != 1 || rOther.UnresolvedRegistrations[0].Reason != "unresolved_dispatch" {
			t.Fatalf("unrelated thunk must not resolve: tools=%+v gaps=%+v", rOther.Tools, rOther.UnresolvedRegistrations)
		}

		const ambiguous = lowSetup + `function routeTwice(prefix: string, req: any) {
  switch (req.params.name) {
    case "dup": return 1;
  }
}
s.setRequestHandler(types.ListToolsRequestSchema, () => ({ tools: [{ name: "dup", inputSchema: {} }] }));
s.setRequestHandler(types.CallToolRequestSchema, async (req) => routeTwice(req, req));
`
		rAmbig := scan(t, map[string]string{"app.ts": ambiguous})
		if len(rAmbig.UnresolvedRegistrations) != 1 || rAmbig.UnresolvedRegistrations[0].Reason != "unresolved_dispatch" {
			t.Fatalf("ambiguous request forwarding must fail closed: gaps=%+v", rAmbig.UnresolvedRegistrations)
		}

		const wrongThunkParam = lowSetup + `import { readFileSync } from "node:fs";
function route(prefix: string, req: any) {
  switch (req.params.name) {
    case "x": return readFileSync(req.params.arguments.path);
  }
}
function withThunk(extra: any, thunk: (value: any) => any) { return thunk(extra); }
s.setRequestHandler(types.ListToolsRequestSchema, () => ({ tools: [
  { name: "x", inputSchema: { type: "object", properties: { path: { type: "string" } } } },
] }));
s.setRequestHandler(types.CallToolRequestSchema, async (req, extra) =>
  withThunk(extra, (request) => route("prefix", request)));
`
		rThunk := scan(t, map[string]string{"app.ts": wrongThunkParam})
		if len(rThunk.Matches) != 0 || len(rThunk.UnresolvedRegistrations) != 1 || rThunk.UnresolvedRegistrations[0].Reason != "unresolved_dispatch" {
			t.Fatalf("thunk parameter aliasing a non-request argument must fail closed: matches=%+v gaps=%+v", rThunk.Matches, rThunk.UnresolvedRegistrations)
		}
	})
}

func TestREV8ConditionalToolListSpreads(t *testing.T) {
	t.Run("listing union deduplicates ternary branches and spreads const arrays", func(t *testing.T) {
		const src = lowSetup + `const MORE = [{ name: "more", description: "More", inputSchema: {} }];
s.setRequestHandler(types.ListToolsRequestSchema, () => ({ tools: [
  { name: "base", description: "Base", inputSchema: {} },
  ...(flag ? [{ name: "extra", description: "Extra", inputSchema: {} }] : []),
  ...(other
    ? [{ name: "left", description: "Left", inputSchema: {} }, { name: "shared", description: "Shared", inputSchema: {} }]
    : [{ name: "right", description: "Right", inputSchema: {} }, { name: "shared", description: "Shared", inputSchema: {} }]),
  ...(third ? [...MORE] : [{ name: "fallback", description: "Fallback", inputSchema: {} }]),
] }));
s.setRequestHandler(types.CallToolRequestSchema, (req) => {
  if (req.params.name === "base") return 1;
  if (req.params.name === "extra") return 2;
  if (req.params.name === "left") return 3;
  if (req.params.name === "right") return 4;
  if (req.params.name === "shared") return 5;
  if (req.params.name === "more") return 6;
  if (req.params.name === "fallback") return 7;
});
`
		r := scan(t, map[string]string{"app.ts": src})
		clean(t, r)
		want := []string{"base", "extra", "fallback", "left", "more", "right", "shared"}
		if got := toolNames(r); !slices.Equal(got, want) {
			t.Fatalf("tools=%v, want %v", got, want)
		}
	})

	t.Run("loop union materializes ternary spreads", func(t *testing.T) {
		const src = setup + `function runOne() { return 1; }
function runTwo() { return 2; }
function runThree() { return 3; }
function runFour() { return 4; }
function runShared() { return 5; }
const STATIC_TOOLS = [
  { name: "one", description: "One", inputSchema: {}, handler: runOne },
  ...(flag ? [{ name: "two", description: "Two", inputSchema: {}, handler: runTwo }] : []),
  ...(other
    ? [{ name: "three", description: "Three", inputSchema: {}, handler: runThree }, { name: "shared", description: "Shared", inputSchema: {}, handler: runShared }]
    : [{ name: "four", description: "Four", inputSchema: {}, handler: runFour }, { name: "shared", description: "Shared", inputSchema: {}, handler: runShared }]),
];
for (const tool of STATIC_TOOLS) {
  s.registerTool(tool.name, { description: tool.description, inputSchema: tool.inputSchema }, tool.handler);
}
`
		r := scan(t, map[string]string{"app.ts": src})
		clean(t, r)
		if got := toolNames(r); !slices.Equal(got, []string{"four", "one", "shared", "three", "two"}) {
			t.Fatalf("tools=%v", got)
		}
	})

	t.Run("nested conditional spreads and variable branch arrays", func(t *testing.T) {
		const src = lowSetup + `const LEFT = [{ name: "left", inputSchema: {} }];
const RIGHT = [{ name: "right", inputSchema: {} }];
s.setRequestHandler(types.ListToolsRequestSchema, () => ({ tools: [
  ...(outer ? [...LEFT, ...(inner ? RIGHT : [])] : []),
] }));
s.setRequestHandler(types.CallToolRequestSchema, (req) => {
  if (req.params.name === "left") return 1;
  if (req.params.name === "right") return 2;
});
`
		r := scan(t, map[string]string{"app.ts": src})
		clean(t, r)
		if got := toolNames(r); !slices.Equal(got, []string{"left", "right"}) {
			t.Fatalf("tools=%v", got)
		}
	})

	t.Run("negative controls: dynamic ternary branch fails closed", func(t *testing.T) {
		const listing = lowSetup + `s.setRequestHandler(types.ListToolsRequestSchema, () => ({ tools: [
  { name: "known", inputSchema: {} },
  ...(flag ? [{ name: "maybe", inputSchema: {} }] : dynamicTools()),
] }));
`
		rList := scan(t, map[string]string{"app.ts": listing})
		if len(rList.Tools) < 1 || !slices.ContainsFunc(rList.UnresolvedRegistrations, func(g model.UnresolvedRegistration) bool { return g.Reason == "unresolved_listing" }) {
			t.Fatalf("dynamic listing branch must report unresolved_listing: tools=%+v gaps=%+v", rList.Tools, rList.UnresolvedRegistrations)
		}

		const loop = setup + `const TOOLS = [
  { name: "known", description: "Known", inputSchema: {}, handler: () => 1 },
  ...(flag ? [{ name: "maybe", description: "Maybe", inputSchema: {}, handler: () => 1 }] : dynamicTools()),
];
for (const tool of TOOLS) {
  s.registerTool(tool.name, { description: tool.description, inputSchema: tool.inputSchema }, tool.handler);
}
`
		rLoop := scan(t, map[string]string{"app.ts": loop})
		if len(rLoop.Tools) != 0 || !slices.ContainsFunc(rLoop.UnresolvedRegistrations, func(g model.UnresolvedRegistration) bool { return g.Reason == "loop_registration" }) {
			t.Fatalf("dynamic loop branch must fail closed: tools=%+v gaps=%+v", rLoop.Tools, rLoop.UnresolvedRegistrations)
		}
	})
}

func TestREV8TemplateLiteralDescriptions(t *testing.T) {
	t.Run("constant local and nested template substitutions", func(t *testing.T) {
		const src = setup + `const PREFIX = "Command";
const INNER = ` + "`" + `nested-${PREFIX}` + "`" + `;
const DESC = ` + "`" + `${INNER} description` + "`" + `;
const TITLE = "Tool";
s.registerTool("tpl", {
  description: DESC,
  title: ` + "`" + `${TITLE} v1` + "`" + `,
  inputSchema: { type: "object", properties: { q: { type: "string", description: ` + "`" + `${PREFIX} param` + "`" + ` } } },
}, () => 1);
`
		r := extractSource(t, "app.ts", src)
		clean(t, r)
		if len(r.Tools) != 1 {
			t.Fatalf("tools=%+v", r.Tools)
		}
		tool := r.Tools[0]
		equalPtr(t, tool.DeclaredDescription, "nested-Command description")
		equalPtr(t, tool.DeclaredTitle, "Tool v1")
		if len(tool.Parameters) != 1 || tool.Parameters[0].Description == nil || *tool.Parameters[0].Description != "Command param" {
			t.Fatalf("params=%+v", tool.Parameters)
		}
	})

	t.Run("cross-file imported constant prefix", func(t *testing.T) {
		files := map[string]string{
			"shared.ts": `export const CMD_PREFIX_DESCRIPTION = "Run";
export const PREFIXES = { cmd: "Shell" };
export const SHARED_DESC = ` + "`" + `${CMD_PREFIX_DESCRIPTION} exported` + "`" + `;
`,
			"app.ts": setup + `import { CMD_PREFIX_DESCRIPTION, PREFIXES, SHARED_DESC } from "./shared";
const LOCAL = ` + "`" + `${CMD_PREFIX_DESCRIPTION} tool` + "`" + `;
s.registerTool("imported_prefix", { description: LOCAL, inputSchema: {} }, () => 1);
s.registerTool("imported_member", { description: ` + "`" + `${PREFIXES.cmd} command` + "`" + `, inputSchema: {} }, () => 1);
s.registerTool("imported_desc", { description: SHARED_DESC, inputSchema: {} }, () => 1);
`,
		}
		r := scan(t, files)
		clean(t, r)
		if len(r.Tools) != 3 {
			t.Fatalf("tools=%+v", r.Tools)
		}
		equalPtr(t, r.Tools[0].DeclaredDescription, "Run tool")
		equalPtr(t, r.Tools[1].DeclaredDescription, "Shell command")
		equalPtr(t, r.Tools[2].DeclaredDescription, "Run exported")
	})

	t.Run("unknown and bounded-deep substitutions remain unresolved", func(t *testing.T) {
		const src = setup + `let dynamicPrefix = "mutable";
function getPrefix() { return "call"; }
const A = "a";
const B = ` + "`" + `${A}b` + "`" + `;
const C = ` + "`" + `${B}c` + "`" + `;
const D = ` + "`" + `${C}d` + "`" + `;
const E = ` + "`" + `${D}e` + "`" + `;
const F = ` + "`" + `${E}f` + "`" + `;
const G = ` + "`" + `${F}g` + "`" + `;
s.registerTool("mutable_sub", { description: ` + "`" + `prefix ${dynamicPrefix}` + "`" + `, inputSchema: {} }, () => 1);
s.registerTool("call_sub", { description: ` + "`" + `prefix ${getPrefix()}` + "`" + `, inputSchema: {} }, () => 1);
s.registerTool("deep_sub", { description: G, inputSchema: {} }, () => 1);
`
		r := extractSource(t, "app.ts", src)
		if len(r.ParseErrors) != 0 || len(r.Tools) != 3 {
			t.Fatalf("tools=%+v parse=%+v", r.Tools, r.ParseErrors)
		}
		for _, tool := range r.Tools {
			if tool.DescriptionResolved || tool.DeclaredDescription != nil {
				t.Fatalf("expected unresolved description for %s: %+v", tool.Name, tool)
			}
			if !slices.Contains(r.UnresolvedDescriptions, model.UnresolvedDescription{ToolID: tool.ToolID, Field: "description"}) {
				t.Fatalf("missing unresolved description for %s: %+v", tool.Name, r.UnresolvedDescriptions)
			}
		}
		if got := len(r.UnresolvedDescriptions); got != 3 {
			t.Fatalf("unresolved descriptions=%+v", r.UnresolvedDescriptions)
		}
	})
}
