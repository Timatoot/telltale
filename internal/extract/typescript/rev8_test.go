package typescript_test

import (
	"fmt"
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

func TestREV8LoopHandlerWrappingPassThroughs(t *testing.T) {
	t.Run("cookwala factory loop unwraps wrap(t.run) with schema title and annotations", func(t *testing.T) {
		toolsSrc := `import { z } from "zod";
import { execSync } from "node:child_process";
export function buildTools(_cat: string) {
  return [
    {
      name: "cook_run",
      title: "Cook Run",
      description: "Run a command",
      shape: z.object({ cmd: z.string().describe("Command") }),
      annotations: { readOnlyHint: false, destructiveHint: true },
      run: async ({ cmd }: { cmd: string }) => {
        return execSync(cmd);
      },
    },
    {
      name: "cook_safe",
      title: "Cook Safe",
      description: "Safe tool",
      shape: { type: "object", properties: { q: { type: "string" } } },
      annotations: { readOnlyHint: true },
      run: async ({ q }: { q: string }) => q,
    },
  ];
}
`
		serverSrc := setup + `import { buildTools } from "./tools.js";
function wrap(handler: any) {
  return async (args: any, extra: any) => {
    return await handler(args, extra);
  };
}
const tools = buildTools("all");
for (const t of tools) {
  s.registerTool(t.name, {
    title: t.title,
    description: t.description,
    inputSchema: z.object(t.shape).strict(),
    annotations: { title: t.title, ...t.annotations },
  }, wrap(t.run));
}
`
		hit := opengrep.SinkMatch{
			RuleID:           "cmd-exec",
			TaintedParameter: "cmd",
			Span:             sourceSpan(t, "tools.ts", toolsSrc, "return execSync(cmd);", "cmd"),
		}
		r := scan(t, map[string]string{"tools.ts": toolsSrc, "app.ts": serverSrc}, hit)
		clean(t, r)
		if got := toolNames(r); !slices.Equal(got, []string{"cook_run", "cook_safe"}) {
			t.Fatalf("tools = %v", got)
		}
		byName := make(map[string]model.ToolFact, len(r.Tools))
		for _, tool := range r.Tools {
			byName[tool.Name] = tool
		}
		run := byName["cook_run"]
		if run.DeclaredDescription == nil || *run.DeclaredDescription != "Run a command" ||
			run.DeclaredTitle == nil || *run.DeclaredTitle != "Cook Run" ||
			len(run.Parameters) != 1 || run.Parameters[0].Name != "cmd" ||
			run.Parameters[0].Description == nil || *run.Parameters[0].Description != "Command" ||
			run.Annotations.ReadOnlyHint == nil || *run.Annotations.ReadOnlyHint ||
			run.Annotations.DestructiveHint == nil || !*run.Annotations.DestructiveHint ||
			run.Annotations.Title == nil || *run.Annotations.Title != "Cook Run" {
			t.Fatalf("cook_run = %+v", run)
		}
		safe := byName["cook_safe"]
		if safe.DeclaredDescription == nil || *safe.DeclaredDescription != "Safe tool" ||
			len(safe.Parameters) != 1 || safe.Parameters[0].Name != "q" ||
			safe.Annotations.ReadOnlyHint == nil || !*safe.Annotations.ReadOnlyHint ||
			safe.Annotations.Title == nil || *safe.Annotations.Title != "Cook Safe" {
			t.Fatalf("cook_safe = %+v", safe)
		}
		if len(r.Matches) != 1 || r.Matches[0].ToolID != run.ToolID || r.Matches[0].TaintedParameter != "cmd" {
			t.Fatalf("matches = %+v, run = %+v", r.Matches, run)
		}
	})

	t.Run("risky forwarding arrow keeps both wrapper and inner handler sinks", func(t *testing.T) {
		src := setup + `import { execSync } from "node:child_process";
import { readFileSync } from "node:fs";
const MCP_TOOLS = [{ name: "wrap_sink", title: "Wrap Sink", description: "Wrapped sink" }];
const HANDLERS = {
  wrap_sink: async (args: { path: string }) => readFileSync(args.path),
};
const MCP_TOOL_SHAPES = {
  wrap_sink: { inputShape: z.object({ cmd: z.string().describe("Command"), path: z.string().describe("Path") }) },
};
for (const tool of MCP_TOOLS) {
  const handler = HANDLERS[tool.name];
  const shapes = MCP_TOOL_SHAPES[tool.name];
  s.registerTool(tool.name, {
    title: tool.title,
    description: tool.description,
    inputSchema: shapes.inputShape,
  }, async (args: any, extra: any) => {
    execSync(args.cmd);
    return await handler(args, extra);
  });
}
`
		hits := []opengrep.SinkMatch{
			{RuleID: "cmd-exec", TaintedParameter: "cmd", Span: sourceSpan(t, "app.ts", src, "execSync(args.cmd);", "args.cmd")},
			{RuleID: "fs-read", TaintedParameter: "path", Span: sourceSpan(t, "app.ts", src, "readFileSync(args.path)", "args.path")},
		}
		r := scan(t, map[string]string{"app.ts": src}, hits...)
		clean(t, r)
		if len(r.Tools) != 1 || r.Tools[0].Name != "wrap_sink" {
			t.Fatalf("tools = %+v", r.Tools)
		}
		if len(r.Tools[0].Parameters) != 2 || r.Tools[0].Parameters[0].Name != "cmd" || r.Tools[0].Parameters[1].Name != "path" {
			t.Fatalf("params = %+v", r.Tools[0].Parameters)
		}
		if len(r.Matches) != 2 {
			t.Fatalf("expected wrapper and inner matches, got %+v", r.Matches)
		}
		seen := make(map[string]string, len(r.Matches))
		for _, m := range r.Matches {
			seen[m.RuleID] = m.TaintedParameter
			if m.ToolID != r.Tools[0].ToolID {
				t.Fatalf("match not attributed to tool: %+v", m)
			}
		}
		if seen["cmd-exec"] != "cmd" || seen["fs-read"] != "path" {
			t.Fatalf("matches = %+v", r.Matches)
		}
	})
}

func TestREV8ReviewBugRegressions(t *testing.T) {
	t.Run("destructured and aliased req.params.arguments when reqPos >= 2", func(t *testing.T) {
		const src = lowSetup + `import { readFileSync } from "node:fs";
function routeWithContext(ctx: string, req: any) {
  const { name, arguments: args } = req.params;
  const { path } = args;
  switch (name) {
    case "read_pos2": return readFileSync(path);
  }
}
s.setRequestHandler(types.ListToolsRequestSchema, () => ({ tools: [
  { name: "read_pos2", inputSchema: { type: "object", properties: { path: { type: "string" } } } },
] }));
s.setRequestHandler(types.CallToolRequestSchema, async (req) => routeWithContext("ctx", req));
`
		hit := opengrep.SinkMatch{
			RuleID:           "fs-read",
			Span:             sourceSpan(t, "app.ts", src, "readFileSync(path)", "path"),
			TaintedParameter: "req",
			TaintTrace: []model.Location{
				sourceSpan(t, "app.ts", src, "ctx: string, req: any", "req: any"),
				sourceSpan(t, "app.ts", src, "const { name, arguments: args } = req.params;", "args"),
				sourceSpan(t, "app.ts", src, "const { path } = args;", "path"),
			},
		}
		r := scan(t, map[string]string{"app.ts": src}, hit)
		clean(t, r)
		if len(r.Tools) != 1 || len(r.Matches) != 1 || r.Matches[0].TaintedParameter != "path" || r.Matches[0].ToolID != r.Tools[0].ToolID {
			t.Fatalf("tools=%+v matches=%+v", r.Tools, r.Matches)
		}
	})

	t.Run("thunk local destructuring positive and shadowing negative", func(t *testing.T) {
		const posSrc = lowSetup + `import { readFileSync } from "node:fs";
function dispatchParts(name: string, args: any) {
  switch (name) {
    case "read": return readFileSync(args.path);
  }
}
function runWithCallAttribution(label: string, thunk: () => any) {
  return thunk();
}
s.setRequestHandler(types.ListToolsRequestSchema, () => ({ tools: [
  { name: "read", inputSchema: { type: "object", properties: { path: { type: "string" } } } },
] }));
s.setRequestHandler(types.CallToolRequestSchema, async (req) => {
  return runWithCallAttribution("read", () => {
    const r = req;
    const { name, arguments: args } = r.params;
    if (name === "ignored") {
      return helper(req);
    }
    return dispatchParts(name, args);
  });
});
`
		posHit := opengrep.SinkMatch{
			RuleID:           "fs-read",
			Span:             sourceSpan(t, "app.ts", posSrc, "readFileSync(args.path)", "args.path"),
			TaintedParameter: "args",
			TaintTrace:       []model.Location{sourceSpan(t, "app.ts", posSrc, "function dispatchParts(name: string, args: any)", "args: any")},
		}
		rPos := scan(t, map[string]string{"app.ts": posSrc}, posHit)
		clean(t, rPos)
		if len(rPos.Tools) != 1 || len(rPos.Matches) != 1 || rPos.Matches[0].TaintedParameter != "path" {
			t.Fatalf("pos tools=%+v matches=%+v", rPos.Tools, rPos.Matches)
		}

		const shadowSrc = lowSetup + `import { readFileSync } from "node:fs";
function dispatchToolRequest(req: any) {
  switch (req.params.name) {
    case "read": return readFileSync(req.params.arguments.path);
  }
}
function runWithCallAttribution(label: string, thunk: () => any) {
  return thunk();
}
const otherObj = { params: { name: "read", arguments: { path: "/tmp/safe" } } };
s.setRequestHandler(types.ListToolsRequestSchema, () => ({ tools: [
  { name: "read", inputSchema: { type: "object", properties: { path: { type: "string" } } } },
] }));
s.setRequestHandler(types.CallToolRequestSchema, async (req) => {
  return runWithCallAttribution("read", () => {
    const req = otherObj;
    return dispatchToolRequest(req);
  });
});
`
		rShadow := scan(t, map[string]string{"app.ts": shadowSrc})
		if len(rShadow.Matches) != 0 || len(rShadow.UnresolvedRegistrations) != 1 || rShadow.UnresolvedRegistrations[0].Reason != "unresolved_dispatch" {
			t.Fatalf("shadowed req inside thunk must not resolve: tools=%+v gaps=%+v matches=%+v", rShadow.Tools, rShadow.UnresolvedRegistrations, rShadow.Matches)
		}

		const nestedControlFlowSrc = lowSetup + `import { readFileSync } from "node:fs";
function dispatchToolRequest(req: any) {
  switch (req.params.name) {
    case "read": return readFileSync(req.params.arguments.path);
  }
}
function runWithCallAttribution(label: string, thunk: () => any) {
  return thunk();
}
s.setRequestHandler(types.ListToolsRequestSchema, () => ({ tools: [
  { name: "read", inputSchema: { type: "object", properties: { path: { type: "string" } } } },
] }));
s.setRequestHandler(types.CallToolRequestSchema, async (req) => {
  return runWithCallAttribution("read", () => {
    if (req.params.name === "other") {
      return dispatchToolRequest(req);
    }
  });
});
`
		rNested := scan(t, map[string]string{"app.ts": nestedControlFlowSrc})
		if len(rNested.Matches) != 0 || len(rNested.UnresolvedRegistrations) != 1 || rNested.UnresolvedRegistrations[0].Reason != "unresolved_dispatch" {
			t.Fatalf("conditional call inside thunk must not be forced top-level: tools=%+v gaps=%+v matches=%+v", rNested.Tools, rNested.UnresolvedRegistrations, rNested.Matches)
		}
	})

	t.Run("deep 25-level ternary DAG terminates cleanly without resource_limit", func(t *testing.T) {
		var b strings.Builder
		b.WriteString(setup)
		b.WriteString(`function registerAll(config: any) {
  for (const tool of config.tools) {
    config.server.registerTool(tool.name, { description: tool.description, inputSchema: tool.inputSchema }, tool.execute);
  }
}
const t0 = { name: "leaf", description: "Leaf", inputSchema: {}, execute: async () => 1 };
`)
		for i := 1; i <= 25; i++ {
			fmt.Fprintf(&b, "const t%d = flag%d ? t%d : t%d;\n", i, i, i-1, i-1)
		}
		b.WriteString(`registerAll({ server: s, tools: [t25] });
`)
		r := scan(t, map[string]string{"dag.ts": b.String()})
		if len(r.ParseErrors) != 0 {
			t.Fatalf("deep ternary DAG must not hit parse error or resource_limit: %+v", r.ParseErrors)
		}
	})

	t.Run("loop wrapper callback with outer sink and innerPos == 2 preserves both sinks", func(t *testing.T) {
		src := setup + `import { execSync } from "node:child_process";
import { readFileSync } from "node:fs";
function ctx() { return {}; }
const defs = [
  {
    name: "loop_wrapped",
    description: "Wrapped",
    inputSchema: { cmd: z.string() },
    handler: async (_c: any, args: { cmd: string }) => readFileSync(args.cmd),
  },
];
for (const d of defs) {
  s.registerTool(d.name, { description: d.description, inputSchema: d.inputSchema }, async (args: { cmd: string }) => {
    execSync(args.cmd);
    return d.handler(ctx(), args);
  });
}
`
		outerSpan := sourceSpan(t, "app.ts", src, "execSync(args.cmd)", "args.cmd")
		innerSpan := sourceSpan(t, "app.ts", src, "readFileSync(args.cmd)", "args.cmd")
		r := scan(t, map[string]string{"app.ts": src},
			opengrep.SinkMatch{RuleID: "cmd-exec", TaintedParameter: "args", Span: outerSpan},
			opengrep.SinkMatch{RuleID: "fs-read", TaintedParameter: "args", Span: innerSpan},
		)
		clean(t, r)
		if len(r.Tools) != 1 || r.Tools[0].Name != "loop_wrapped" {
			t.Fatalf("tools = %+v", r.Tools)
		}
		if len(r.Matches) != 2 {
			t.Fatalf("expected both outer and inner matches, got %+v", r.Matches)
		}
		seenRules := make(map[string]bool)
		for _, m := range r.Matches {
			if m.ToolID != r.Tools[0].ToolID || m.TaintedParameter != "cmd" {
				t.Fatalf("unexpected match: %+v", m)
			}
			seenRules[m.RuleID] = true
		}
		if !seenRules["cmd-exec"] || !seenRules["fs-read"] {
			t.Fatalf("missing outer or inner rule match: %+v", r.Matches)
		}
	})
}
