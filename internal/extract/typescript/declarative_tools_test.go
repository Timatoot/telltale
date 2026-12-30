package typescript_test

import (
	"slices"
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
