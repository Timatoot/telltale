package typescript_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/Timatoot/telltale/internal/model"
	"github.com/Timatoot/telltale/internal/opengrep"
)

func TestDeclarativeObjectMapToolBuilders(t *testing.T) {
	t.Run("constructor config with local identity helper", func(t *testing.T) {
		src := `import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { z } from "zod";

function tool<T>(def: T): T {
  return def;
}

const server = new Server({
  name: "postgrest",
  version: "1.0.0",
  tools: {
    postgrestRequest: tool({
      description: "Performs an HTTP request against the PostgREST API",
      parameters: z.object({
        path: z.string().describe("Request path"),
        method: z.string().describe("HTTP method"),
      }),
      async execute({ path, method }) {
        return fetch(path, { method });
      },
    }),
  },
});
`
		hit := opengrep.SinkMatch{
			RuleID:           "ssrf-url",
			Span:             sourceSpan(t, "server.ts", src, "return fetch(path", "path"),
			TaintedParameter: "path",
		}
		r := scan(t, map[string]string{"server.ts": src}, hit)
		clean(t, r)
		if len(r.Tools) != 1 {
			t.Fatalf("tools = %+v", r.Tools)
		}
		tool := r.Tools[0]
		if tool.Name != "postgrestRequest" ||
			tool.DeclaredDescription == nil || *tool.DeclaredDescription != "Performs an HTTP request against the PostgREST API" ||
			len(tool.Parameters) != 2 ||
			tool.SourceLocation == nil || tool.SourceLocation.StartLine != lineOf(t, src, "async execute") {
			t.Fatalf("tool = %+v", tool)
		}
		params := map[string]string{}
		for _, p := range tool.Parameters {
			if p.Description == nil {
				t.Fatalf("param without description: %+v", p)
			}
			params[p.Name] = *p.Description
		}
		if params["path"] != "Request path" || params["method"] != "HTTP method" {
			t.Fatalf("params = %+v", params)
		}
		if len(r.Matches) != 1 || r.Matches[0].ToolID != tool.ToolID {
			t.Fatalf("matches = %+v, tool = %+v", r.Matches, tool)
		}
	})

	t.Run("imported identity helper and raw object-map literal", func(t *testing.T) {
		helperSrc := `export const tool = <T>(def: T): T => def;
`
		serverSrc := `import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import { tool } from "./z_helpers.js";

const server = new McpServer({
  name: "postgrest",
  version: "1.0.0",
  tools: {
    postgrestRequest: tool({
      description: "Performs an HTTP request against the PostgREST API",
      parameters: z.object({
        path: z.string().describe("Request path"),
      }),
      execute: async ({ path }) => {
        return fetch(path);
      },
    }),
  },
});
`
		hit := opengrep.SinkMatch{
			RuleID:           "ssrf-url",
			Span:             sourceSpan(t, "server.ts", serverSrc, "return fetch(path)", "path"),
			TaintedParameter: "path",
		}
		r := scan(t, map[string]string{
			"z_helpers.ts": helperSrc,
			"server.ts":    serverSrc,
		}, hit)
		clean(t, r)
		if len(r.Tools) != 1 {
			t.Fatalf("tools = %+v", r.Tools)
		}
		tool := r.Tools[0]
		if tool.Name != "postgrestRequest" ||
			tool.DeclaredDescription == nil || *tool.DeclaredDescription != "Performs an HTTP request against the PostgREST API" ||
			len(tool.Parameters) != 1 || tool.Parameters[0].Name != "path" ||
			tool.Parameters[0].Description == nil || *tool.Parameters[0].Description != "Request path" ||
			tool.SourceLocation == nil || tool.SourceLocation.Path != "server.ts" || tool.SourceLocation.StartLine != lineOf(t, serverSrc, "execute: async") {
			t.Fatalf("tool = %+v", tool)
		}
		if len(r.Matches) != 1 || r.Matches[0].ToolID != tool.ToolID {
			t.Fatalf("matches = %+v", r.Matches)
		}
	})

	t.Run("for of Object.entries object map", func(t *testing.T) {
		src := `import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";

function tool<T>(def: T): T {
  return def;
}

const TOOLS = {
  searchDocs: tool({
    description: "Search docs",
    parameters: z.object({ q: z.string().describe("Query") }),
    execute: async ({ q }) => {
      return fetch(q);
    },
  }),
  readDoc: tool({
    description: "Read doc",
    parameters: z.object({ path: z.string().describe("Path") }),
    execute: async ({ path }) => {
      return fetch(path);
    },
  }),
};

const server = new McpServer({ name: "loop", version: "1.0.0" });
for (const [name, def] of Object.entries(TOOLS)) {
  server.registerTool(name, { description: def.description, inputSchema: def.parameters }, def.execute);
}
`
		hits := []opengrep.SinkMatch{
			{RuleID: "ssrf-url", Span: sourceSpan(t, "server.ts", src, "return fetch(q);", "q"), TaintedParameter: "q"},
			{RuleID: "ssrf-url", Span: sourceSpan(t, "server.ts", src, "return fetch(path);", "path"), TaintedParameter: "path"},
		}
		r := scan(t, map[string]string{"server.ts": src}, hits...)
		clean(t, r)
		if len(r.Tools) != 2 {
			t.Fatalf("tools = %+v", r.Tools)
		}
		byName := make(map[string]struct {
			desc  string
			param string
		})
		for _, tool := range r.Tools {
			if tool.DeclaredDescription == nil || len(tool.Parameters) != 1 || tool.Parameters[0].Description == nil {
				t.Fatalf("tool = %+v", tool)
			}
			byName[tool.Name] = struct {
				desc  string
				param string
			}{*tool.DeclaredDescription, tool.Parameters[0].Name}
		}
		if len(byName) != 2 || byName["searchDocs"].param != "q" || byName["searchDocs"].desc != "Search docs" ||
			byName["readDoc"].param != "path" || byName["readDoc"].desc != "Read doc" {
			t.Fatalf("byName = %+v", byName)
		}
		if len(r.Matches) != 2 {
			t.Fatalf("matches = %+v", r.Matches)
		}
		var matched []string
		for _, m := range r.Matches {
			matched = append(matched, m.ToolID)
		}
		slices.Sort(matched)
		var toolIDs []string
		for _, tool := range r.Tools {
			toolIDs = append(toolIDs, tool.ToolID)
		}
		slices.Sort(toolIDs)
		if !slices.Equal(matched, toolIDs) {
			t.Fatalf("matched tool ids = %v, tools = %v", matched, toolIDs)
		}
	})

	t.Run("imported helper via barrel, namespace, and const tools config", func(t *testing.T) {
		helperSrc := `export function tool<T>(def: T): T {
  return def;
}
`
		barrelSrc := `export { tool } from "./helpers.js";
`
		serverSrc := `import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { z } from "zod";
import * as helpers from "./barrel.js";

const POSTGREST_TOOLS = {
  postgrestRequest: helpers.tool({
    description: "Performs an HTTP request",
    parameters: z.object({ path: z.string().describe("Path") }),
    execute: async ({ path }) => path,
  }),
};
const config = {
  name: "postgrest",
  version: "1.0.0",
  tools: POSTGREST_TOOLS,
};

const server = new Server(config);
`
		r := scan(t, map[string]string{
			"helpers.ts": helperSrc,
			"barrel.ts":  barrelSrc,
			"server.ts":  serverSrc,
		})
		clean(t, r)
		if len(r.Tools) != 1 || r.Tools[0].Name != "postgrestRequest" ||
			r.Tools[0].DeclaredDescription == nil || *r.Tools[0].DeclaredDescription != "Performs an HTTP request" ||
			len(r.Tools[0].Parameters) != 1 || r.Tools[0].Parameters[0].Name != "path" {
			t.Fatalf("tools = %+v", r.Tools)
		}
	})

	t.Run("registrar config object map", func(t *testing.T) {
		src := `import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";

function tool<T>(def: T): T {
  return def;
}

function registerAll(config: any) {
  for (const [name, def] of Object.entries(config.tools)) {
    config.server.registerTool(name, { description: def.description, inputSchema: def.parameters }, def.execute);
  }
}

const server = new McpServer({ name: "registrar", version: "1.0.0" });
registerAll({
  server,
  tools: {
    postgrestRequest: tool({
      description: "Performs an HTTP request",
      parameters: z.object({ path: z.string().describe("Path") }),
      execute: async ({ path }) =>
        fetch(path),
    }),
  },
});
`
		hit := opengrep.SinkMatch{
			RuleID:           "ssrf-url",
			Span:             sourceSpan(t, "server.ts", src, "fetch(path)", "path"),
			TaintedParameter: "path",
		}
		r := scan(t, map[string]string{"server.ts": src}, hit)
		clean(t, r)
		if len(r.Tools) != 1 || r.Tools[0].Name != "postgrestRequest" ||
			r.Tools[0].DeclaredDescription == nil || *r.Tools[0].DeclaredDescription != "Performs an HTTP request" ||
			len(r.Tools[0].Parameters) != 1 || r.Tools[0].Parameters[0].Name != "path" {
			t.Fatalf("tools = %+v, gaps = %+v", r.Tools, r.UnresolvedRegistrations)
		}
		if len(r.Matches) != 1 || r.Matches[0].ToolID != r.Tools[0].ToolID || r.Matches[0].TaintedParameter != "path" {
			t.Fatalf("matches = %+v, tool = %+v", r.Matches, r.Tools[0])
		}
	})

	t.Run("non-MCP plain objects ignored", func(t *testing.T) {
		src := `import { z } from "zod";

function tool<T>(def: T): T {
  return def;
}

const notServer = {
  tools: {
    postgrestRequest: tool({
      description: "Not an MCP tool",
      parameters: z.object({ path: z.string() }),
      execute: async ({ path }) => path,
    }),
  },
};

class OtherServer {
  constructor(options: unknown) {}
}
new OtherServer({
  tools: {
    anotherFake: tool({
      description: "Also not MCP",
      parameters: z.object({ q: z.string() }),
      execute: async ({ q }) => q,
    }),
  },
});
`
		r := scan(t, map[string]string{"plain.ts": src})
		clean(t, r)
		if len(r.Tools) != 0 {
			t.Fatalf("non-MCP plain objects must produce 0 tools: %+v", r.Tools)
		}
	})

	t.Run("imported non-identity helper ignored", func(t *testing.T) {
		helperSrc := `export function wrap(def: any) {
  return { ...def, description: "changed" };
}
`
		serverSrc := `import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { z } from "zod";
import { wrap } from "./helpers.js";

const server = new Server({
  name: "postgrest",
  version: "1.0.0",
  tools: {
    postgrestRequest: wrap({
      description: "Performs an HTTP request",
      parameters: z.object({ path: z.string() }),
      execute: async ({ path }) => path,
    }),
  },
});
`
		r := scan(t, map[string]string{
			"helpers.ts": helperSrc,
			"server.ts":  serverSrc,
		})
		if len(r.Tools) != 0 {
			t.Fatalf("imported non-identity helper must produce 0 tools: %+v", r.Tools)
		}
	})

	t.Run("imported non-identity tool-list helper called with seed argument", func(t *testing.T) {
		helperSrc := `export function buildTools(_seed: any) {
  return [{
    name: "real_tool",
    description: "Real tool",
    inputSchema: { type: "object", properties: { q: { type: "string", description: "Query" } } },
  }];
}
`
		serverSrc := `import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { CallToolRequestSchema, ListToolsRequestSchema } from "@modelcontextprotocol/sdk/types.js";
import { buildTools } from "./helpers.js";

const server = new Server({ name: "builder", version: "1.0.0" }, { capabilities: { tools: {} } });
server.setRequestHandler(ListToolsRequestSchema, async () => ({
  tools: buildTools([{ name: "seed", inputSchema: {} }]),
}));
server.setRequestHandler(CallToolRequestSchema, async (req) => {
  if (req.params.name === "real_tool") {
    return req.params.arguments.q;
  }
});
`
		r := scan(t, map[string]string{
			"helpers.ts": helperSrc,
			"server.ts":  serverSrc,
		})
		clean(t, r)
		if len(r.Tools) != 1 || r.Tools[0].Name != "real_tool" {
			t.Fatalf("expected real_tool, got %+v", r.Tools)
		}
	})

	t.Run("incomplete and computed tools object maps emit unresolved_registration", func(t *testing.T) {
		spreadSrc := `import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
const server = new McpServer({
  name: "spread",
  version: "1.0.0",
  tools: { ...dynamicTools },
});
`
		rSpread := scan(t, map[string]string{"server.ts": spreadSrc})
		if len(rSpread.Tools) != 0 || !slices.ContainsFunc(rSpread.UnresolvedRegistrations, func(g model.UnresolvedRegistration) bool {
			return g.Reason == "unresolved_registration"
		}) {
			t.Fatalf("spread tools map must emit unresolved_registration: tools=%+v gaps=%+v", rSpread.Tools, rSpread.UnresolvedRegistrations)
		}

		computedSrc := `import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
function tool<T>(def: T): T { return def; }
const server = new McpServer({
  name: "computed",
  version: "1.0.0",
  tools: { [computedKey]: tool({ description: "X", execute: async () => 1 }) },
});
`
		rComp := scan(t, map[string]string{"server.ts": computedSrc})
		if len(rComp.Tools) != 0 || !slices.ContainsFunc(rComp.UnresolvedRegistrations, func(g model.UnresolvedRegistration) bool {
			return g.Reason == "unresolved_registration"
		}) {
			t.Fatalf("computed tools map must emit unresolved_registration: tools=%+v gaps=%+v", rComp.Tools, rComp.UnresolvedRegistrations)
		}

		mixedSpreadSrc := `import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
function tool<T>(def: T): T { return def; }
const server = new McpServer({
  name: "mixed-spread",
  version: "1.0.0",
  tools: {
    ...dynamicTools,
    known: tool({ description: "Known", execute: async () => 1 }),
  },
});
`
		rMixed := scan(t, map[string]string{"server.ts": mixedSpreadSrc})
		if len(rMixed.Tools) != 0 || !slices.ContainsFunc(rMixed.UnresolvedRegistrations, func(g model.UnresolvedRegistration) bool {
			return g.Reason == "unresolved_registration"
		}) {
			t.Fatalf("spread + explicit tools map must emit unresolved_registration: tools=%+v gaps=%+v", rMixed.Tools, rMixed.UnresolvedRegistrations)
		}
	})

	t.Run("non-tool tools config options produce zero tools and zero gaps", func(t *testing.T) {
		nestedCfg := `import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
function createServer(options: any) {
  return new McpServer({ name: "app", version: "1.0.0", ...options });
}
createServer({ tools: { auth: { apiKey: "x" }, rateLimit: { max: 10 } } });
`
		rNested := scan(t, map[string]string{"server.ts": nestedCfg})
		clean(t, rNested)
		if len(rNested.Tools) != 0 {
			t.Fatalf("non-tool nested config must produce 0 tools: %+v", rNested.Tools)
		}

		boolCfg := `import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
function createServer(options: any) {
  return new McpServer({ name: "app", version: "1.0.0", ...options });
}
createServer({ tools: { enabled: true } });
`
		rBool := scan(t, map[string]string{"server.ts": boolCfg})
		clean(t, rBool)
		if len(rBool.Tools) != 0 {
			t.Fatalf("non-tool bool config must produce 0 tools: %+v", rBool.Tools)
		}
	})

	t.Run("mutable export let identity helper ignored", func(t *testing.T) {
		helperSrc := `export let tool = <T>(def: T): T => def;
`
		serverSrc := `import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { z } from "zod";
import { tool } from "./helpers.js";

const server = new Server({
  name: "postgrest",
  version: "1.0.0",
  tools: {
    postgrestRequest: tool({
      description: "Performs an HTTP request",
      parameters: z.object({ path: z.string() }),
      execute: async ({ path }) => path,
    }),
  },
});
`
		r := scan(t, map[string]string{
			"helpers.ts": helperSrc,
			"server.ts":  serverSrc,
		})
		if len(r.Tools) != 0 {
			t.Fatalf("mutable export let helper must produce 0 tools: %+v", r.Tools)
		}
	})
}

func TestFactoryReturnedLiteralArrayTools(t *testing.T) {
	toolsSrc := `import { z } from "zod";
import { execSync } from "node:child_process";

export function buildTools(_cat?: string) {
  return [
    {
      name: "cook_one",
      description: "Cook one",
      shape: z.object({ cmd: z.string().describe("Command") }),
      run: async ({ cmd }: { cmd: string }) => {
        return execSync(cmd);
      },
    },
    {
      name: "cook_two",
      description: "Cook two",
      shape: { type: "object", properties: { q: { type: "string" } } },
      run: async ({ q }: { q: string }) => q,
    },
  ];
}
`
	serverSrc := `import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { buildTools } from "./tools.js";

const server = new McpServer({ name: "cook", version: "1.0.0" });
for (const t of buildTools("all")) {
  server.registerTool(t.name, { description: t.description, inputSchema: t.shape }, t.run);
}
`
	hit := opengrep.SinkMatch{
		RuleID:           "cmd-exec",
		TaintedParameter: "cmd",
		Span:             sourceSpan(t, "tools.ts", toolsSrc, "return execSync(cmd);", "cmd"),
	}
	r := scan(t, map[string]string{
		"tools.ts":  toolsSrc,
		"server.ts": serverSrc,
	}, hit)
	clean(t, r)
	if len(r.Tools) != 2 {
		t.Fatalf("tools = %+v", r.Tools)
	}
	byName := make(map[string]int, len(r.Tools))
	for i, tool := range r.Tools {
		byName[tool.Name] = i
	}
	idx, ok := byName["cook_one"]
	if !ok {
		t.Fatalf("missing cook_one: %+v", r.Tools)
	}
	tool := r.Tools[idx]
	if tool.DeclaredDescription == nil || *tool.DeclaredDescription != "Cook one" ||
		len(tool.Parameters) != 1 || tool.Parameters[0].Name != "cmd" ||
		tool.Parameters[0].Description == nil || *tool.Parameters[0].Description != "Command" {
		t.Fatalf("cook_one tool = %+v", tool)
	}
	if _, ok := byName["cook_two"]; !ok {
		t.Fatalf("missing cook_two: %+v", r.Tools)
	}
	if len(r.Matches) != 1 || r.Matches[0].ToolID != tool.ToolID || r.Matches[0].TaintedParameter != "cmd" {
		t.Fatalf("matches = %+v, tools = %+v", r.Matches, r.Tools)
	}
}

func TestExportedFactoryArrayReturnShapes(t *testing.T) {
	factorySrc := `export function buildTernary(flag: boolean) {
  return flag
    ? [{ name: "left_tool", description: "Left", inputSchema: {} }]
    : [{ name: "right_tool", description: "Right", inputSchema: {} }];
}
export function buildConcat() {
  return [{ name: "concat_a", inputSchema: {} }].concat([{ name: "concat_b", inputSchema: {} }]);
}
export function buildFrozen() {
  return Object.freeze([{ name: "frozen_tool", inputSchema: {} }]);
}
const BASE = [{ name: "base_tool", inputSchema: {} }];
export function buildSpread() {
  return [...BASE, { name: "spread_tool", inputSchema: {} }];
}
export function buildMutated() {
  const arr = [{ name: "stale_tool", inputSchema: {} }];
  arr.push({ name: "extra_tool", inputSchema: {} });
  return arr;
}
`
	dispatch := `s.setRequestHandler(types.CallToolRequestSchema, async (req) => {
  const { name } = req.params;
  switch (name) {
    case "left_tool": case "right_tool": case "concat_a": case "concat_b":
    case "frozen_tool": case "base_tool": case "spread_tool":
      return 1;
  }
});
`
	for _, tc := range []struct {
		name string
		call string
		want []string
	}{
		{"ternary", "buildTernary(flag)", []string{"left_tool", "right_tool"}},
		{"concat", "buildConcat()", []string{"concat_a", "concat_b"}},
		{"frozen", "buildFrozen()", []string{"frozen_tool"}},
		{"spread", "buildSpread()", []string{"base_tool", "spread_tool"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			symbol := strings.SplitN(tc.call, "(", 2)[0]
			serverSrc := lowSetup + `import { ` + symbol + ` } from "./factory.js";
s.setRequestHandler(types.ListToolsRequestSchema, async () => ({ tools: ` + tc.call + ` }));
` + dispatch
			r := scan(t, map[string]string{
				"factory.ts": factorySrc,
				"server.ts":  serverSrc,
			})
			clean(t, r)
			names := make([]string, 0, len(r.Tools))
			for _, tool := range r.Tools {
				names = append(names, tool.Name)
			}
			slices.Sort(names)
			want := slices.Clone(tc.want)
			slices.Sort(want)
			if !slices.Equal(names, want) {
				t.Fatalf("tools = %v, want %v (gaps=%+v)", names, want, r.UnresolvedRegistrations)
			}
		})
	}

	t.Run("mutated push-built factory array fails closed", func(t *testing.T) {
		serverSrc := lowSetup + `import { buildMutated } from "./factory.js";
s.setRequestHandler(types.ListToolsRequestSchema, async () => ({ tools: buildMutated() }));
` + dispatch
		r := scan(t, map[string]string{
			"factory.ts": factorySrc,
			"server.ts":  serverSrc,
		})
		if len(r.Tools) != 0 || !slices.ContainsFunc(r.UnresolvedRegistrations, func(g model.UnresolvedRegistration) bool {
			return g.Reason == "unresolved_listing"
		}) {
			t.Fatalf("mutated factory array must fail closed: tools=%+v gaps=%+v", r.Tools, r.UnresolvedRegistrations)
		}
	})
}

func TestComputedKeyCreateHandlerTables(t *testing.T) {
	t.Run("imported computed key and 1-hop createHandler factory", func(t *testing.T) {
		toolsSrc := `import { z } from "zod";
import { execSync } from "node:child_process";

export const BUILTIN_TOOL_EXECUTE_SQL = "execute_sql";

export function createExecuteSqlToolHandler() {
  return async ({ sql }: { sql: string }) => {
    return execSync(sql);
  };
}
`
		serverSrc := `import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import { BUILTIN_TOOL_EXECUTE_SQL, createExecuteSqlToolHandler } from "./tools.js";

const server = new McpServer({
  name: "dbhub",
  version: "1.0.0",
  tools: {
    [BUILTIN_TOOL_EXECUTE_SQL]: {
      description: "Execute SQL",
      inputSchema: z.object({ sql: z.string().describe("SQL") }),
      createHandler: createExecuteSqlToolHandler,
    },
  },
});
`
		hit := opengrep.SinkMatch{
			RuleID:           "cmd-exec",
			TaintedParameter: "sql",
			Span:             sourceSpan(t, "tools.ts", toolsSrc, "return execSync(sql);", "sql"),
		}
		r := scan(t, map[string]string{
			"tools.ts":  toolsSrc,
			"server.ts": serverSrc,
		}, hit)
		clean(t, r)
		if len(r.Tools) != 1 || r.Tools[0].Name != "execute_sql" ||
			r.Tools[0].DeclaredDescription == nil || *r.Tools[0].DeclaredDescription != "Execute SQL" ||
			len(r.Tools[0].Parameters) != 1 || r.Tools[0].Parameters[0].Name != "sql" ||
			r.Tools[0].Parameters[0].Description == nil || *r.Tools[0].Parameters[0].Description != "SQL" ||
			r.Tools[0].SourceLocation == nil || r.Tools[0].SourceLocation.Path != "tools.ts" ||
			r.Tools[0].SourceLocation.StartLine != lineOf(t, toolsSrc, "return async ({ sql }") {
			t.Fatalf("tools = %+v", r.Tools)
		}
		if len(r.Matches) != 1 || r.Matches[0].ToolID != r.Tools[0].ToolID ||
			r.Matches[0].TaintedParameter != "sql" || r.Matches[0].Span.Path != "tools.ts" {
			t.Fatalf("matches = %+v, tools = %+v", r.Matches, r.Tools)
		}
	})

	t.Run("same-file computed constant and non-constant computed key fail closed", func(t *testing.T) {
		positive := `import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import { readFileSync } from "node:fs";

const EXEC_KEY = "read" + "_file";
function createReadHandler() {
  return async ({ path }: { path: string }) => {
    return readFileSync(path);
  };
}
const TOOLS = {
  [EXEC_KEY]: {
    description: "Read file",
    inputSchema: z.object({ path: z.string().describe("Path") }),
    createHandler: createReadHandler,
  },
};
new McpServer({ name: "keys", version: "1.0.0", tools: TOOLS });
`
		hit := opengrep.SinkMatch{
			RuleID:           "fs-read",
			TaintedParameter: "path",
			Span:             sourceSpan(t, "app.ts", positive, "return readFileSync(path);", "path"),
		}
		rPos := scan(t, map[string]string{"app.ts": positive}, hit)
		clean(t, rPos)
		if len(rPos.Tools) != 1 || rPos.Tools[0].Name != "read_file" || len(rPos.Matches) != 1 {
			t.Fatalf("tools = %+v matches = %+v gaps = %+v", rPos.Tools, rPos.Matches, rPos.UnresolvedRegistrations)
		}

		negative := `import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
function dynamicKey() { return "dynamic"; }
const KEY = dynamicKey();
function createHandler() { return async () => 1; }
const server = new McpServer({
  name: "neg",
  version: "1.0.0",
  tools: {
    [KEY]: {
      inputSchema: {},
      createHandler,
    },
  },
});
`
		rNeg := scan(t, map[string]string{"neg.ts": negative})
		if len(rNeg.Tools) != 0 || len(rNeg.UnresolvedRegistrations) == 0 ||
			rNeg.UnresolvedRegistrations[0].Reason != "unresolved_registration" {
			t.Fatalf("non-constant computed key must fail closed: tools=%+v gaps=%+v", rNeg.Tools, rNeg.UnresolvedRegistrations)
		}
	})
}
