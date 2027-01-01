package typescript_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/Timatoot/telltale/internal/opengrep"
)

func lineOf(t *testing.T, src, needle string) int {
	t.Helper()
	for i, line := range strings.Split(src, "\n") {
		if strings.Contains(line, needle) {
			return i + 1
		}
	}
	t.Fatalf("missing %q", needle)
	return 0
}

func TestFastMCPNamespaceAndFactoryToolLoops(t *testing.T) {
	t.Run("namespace constructor typed helper and cross-file factory arrays", func(t *testing.T) {
		alphaSrc := `import { z } from "zod";
export function makeAlpha() {
  return {
    name: "alpha_tool",
    description: "Alpha tool",
    parameters: z.object({ city: z.string().describe("City") }),
    execute: async ({ city }: { city: string }) => city,
  };
}
`
		betaSrc := `import { z } from "zod";
export function makeBeta() {
  return {
    name: "beta_tool",
    description: "Beta tool",
    inputSchema: z.object({ query: z.string().describe("Query") }),
    handler: async ({ query }: { query: string }) => query,
  };
}
`
		mainSrc := `import * as fm from "fastmcp";
import { makeAlpha } from "./tools/alpha.js";
import { makeBeta } from "./tools/beta.js";

function registerAll(server: fm.FastMCP) {
  const tools = [makeAlpha(), makeBeta()];
  for (const tool of tools) {
    server.addTool(tool);
  }
}

const server = new fm.FastMCP({ name: "demo" });
registerAll(server);
`
		r := scan(t, map[string]string{
			"tools/alpha.ts": alphaSrc,
			"tools/beta.ts":  betaSrc,
			"server.ts":      mainSrc,
		})
		clean(t, r)
		if len(r.Tools) != 2 {
			t.Fatalf("tools = %+v", r.Tools)
		}
		want := []struct{ name, desc, param, path string }{
			{"alpha_tool", "Alpha tool", "city", "tools/alpha.ts"},
			{"beta_tool", "Beta tool", "query", "tools/beta.ts"},
		}
		for i, w := range want {
			tool := r.Tools[i]
			if tool.Name != w.name || tool.SourceLocation.Path != w.path ||
				tool.DeclaredDescription == nil || *tool.DeclaredDescription != w.desc ||
				len(tool.Parameters) != 1 || tool.Parameters[0].Name != w.param || tool.Parameters[0].Description == nil {
				t.Fatalf("tool[%d] = %+v, want %+v", i, tool, w)
			}
		}
	})

	t.Run("same-file factories feeding registerTool and tool loops", func(t *testing.T) {
		src := `import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
const server = new McpServer({ name: "loop", version: "1.0.0" });

function makeOne() {
  return {
    name: "loop_one",
    description: "Loop one",
    inputSchema: { q: z.string().describe("Query") },
    handler: async ({ q }: { q: string }) => q,
  };
}

for (const tool of [makeOne()]) {
  server.registerTool(tool.name, { description: tool.description, inputSchema: tool.inputSchema }, tool.handler);
}

function buildDefs() {
  return [
    { name: "def_a", description: "Def A", inputSchema: { a: z.string() }, handler: async ({ a }: any) => a },
    { name: "def_b", description: "Def B", inputSchema: { b: z.number() }, handler: async ({ b }: any) => b },
  ];
}
for (const { name, description, inputSchema, handler } of buildDefs()) {
  server.tool(name, description, inputSchema, handler);
}
`
		r := scan(t, map[string]string{"server.ts": src})
		clean(t, r)
		if len(r.Tools) != 3 {
			t.Fatalf("tools = %+v", r.Tools)
		}
		for i, name := range []string{"loop_one", "def_a", "def_b"} {
			if r.Tools[i].Name != name {
				t.Fatalf("tools[%d] = %q, want %q (%+v)", i, r.Tools[i].Name, name, r.Tools)
			}
		}
	})

	t.Run("non-MCP namespace class is ignored", func(t *testing.T) {
		src := `import * as other from "unrelated-rpc-module";
const server = new other.FastMCP({});
server.addTool({ name: "fake_add", description: "Fake", execute: () => 1 });
function helper(server: other.FastMCP) {
  for (const tool of [{ name: "fake_loop", execute: () => 1 }]) {
    server.addTool(tool);
  }
}
helper(server);
`
		r := scan(t, map[string]string{"server.ts": src})
		if len(r.Tools) != 0 {
			t.Fatalf("non-MCP namespace class must produce 0 tools: %+v", r.Tools)
		}
	})
}

func TestConstructorPropertyAndFilteredDefinitions(t *testing.T) {
	t.Run("constructor parameter properties, filter over-approximation, injected factory", func(t *testing.T) {
		src := `import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";

interface ToolDef {
  name: string;
  description: string;
  inputSchema: any;
  handler: (args: any) => Promise<any>;
  enabled: boolean;
}

class DefinitionBox {
  constructor(
    private readonly server: McpServer,
    private readonly definitions: ToolDef[],
  ) {}

  private enabledDefinitions(): ToolDef[] {
    return this.definitions.filter((definition) => definition.enabled);
  }

  registerAll(): void {
    for (const { name, description, inputSchema, handler } of this.enabledDefinitions()) {
      this.server.tool(name, description, inputSchema, handler);
    }
  }
}

function makeDefinitions(): ToolDef[] {
  return [
    {
      name: "weather_now",
      description: "Weather now",
      inputSchema: { city: z.string().describe("City") },
      handler: async ({ city }: any) => ({ content: [] }),
      enabled: false,
    },
    {
      name: "docs_find",
      description: "Find docs",
      inputSchema: { query: z.string().describe("Query") },
      handler: async ({ query }: any) => ({ content: [] }),
      enabled: true,
    },
  ];
}

export function createServer() {
  const server = new McpServer({ name: "box", version: "1.0.0" });
  const box = new DefinitionBox(server, makeDefinitions());
  box.registerAll();
  return server;
}
`
		r := scan(t, map[string]string{"server.ts": src})
		clean(t, r)
		if len(r.Tools) != 2 {
			t.Fatalf("tools = %+v", r.Tools)
		}
		for i, want := range []struct{ name, desc, param string }{
			{"weather_now", "Weather now", "city"},
			{"docs_find", "Find docs", "query"},
		} {
			tool := r.Tools[i]
			if tool.Name != want.name || tool.DeclaredDescription == nil || *tool.DeclaredDescription != want.desc ||
				len(tool.Parameters) != 1 || tool.Parameters[0].Name != want.param || tool.Parameters[0].Description == nil {
				t.Fatalf("tool[%d] = %+v, want %+v", i, tool, want)
			}
		}
	})

	t.Run("explicit constructor field assignment receives factory array", func(t *testing.T) {
		src := `import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
class Box {
  private server: McpServer;
  private defs: any[];
  constructor(server: McpServer, defs: any[]) {
    this.server = server;
    this.defs = defs;
  }
  registerAll() {
    for (const { name, description, inputSchema, handler } of this.defs) {
      this.server.tool(name, description, inputSchema, handler);
    }
  }
}
function makeDefs() {
  return [{ name: "explicit_tool", description: "Explicit", inputSchema: { type: "object", properties: { city: { type: "string" } } }, handler: async () => 1 }];
}
const server = new McpServer({});
new Box(server, makeDefs()).registerAll();
`
		r := scan(t, map[string]string{"server.ts": src})
		clean(t, r)
		if len(r.Tools) != 1 || r.Tools[0].Name != "explicit_tool" || r.Tools[0].DeclaredDescription == nil || *r.Tools[0].DeclaredDescription != "Explicit" {
			t.Fatalf("tools = %+v", r.Tools)
		}
	})

	t.Run("constructor parameter property modifiers", func(t *testing.T) {
		for _, mod := range []string{"public", "private", "protected", "readonly", "public readonly", "protected readonly"} {
			t.Run(strings.ReplaceAll(mod, " ", "_"), func(t *testing.T) {
				src := fmt.Sprintf(`import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
class Wrapper {
  constructor(%s server: McpServer) {}
  setup() { this.server.tool("modifier_tool", () => 1); }
}
const server = new McpServer({});
new Wrapper(server).setup();
`, mod)
				r := scan(t, map[string]string{"server.ts": src})
				clean(t, r)
				if len(r.Tools) != 1 || r.Tools[0].Name != "modifier_tool" {
					t.Fatalf("modifier %q: tools = %+v", mod, r.Tools)
				}
			})
		}
	})

	t.Run("non-MCP class wrapper is ignored", func(t *testing.T) {
		src := `class FakeBox {
  constructor(private readonly sink: { tool: (...args: any[]) => void }) {}
  run() { this.sink.tool("fake_class_tool", () => 1); }
}
const fake = new FakeBox({ tool() {} });
fake.run();
`
		r := scan(t, map[string]string{"server.ts": src})
		if len(r.Tools) != 0 {
			t.Fatalf("non-MCP class must produce 0 tools: %+v", r.Tools)
		}
	})
}

func TestFactoryReturnedRegistrarClosure(t *testing.T) {
	t.Run("cross-file factory closure resolves handler and sink", func(t *testing.T) {
		toolsSrc := `import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";

export function makeFetchRegistrar(options: { tag?: string } = {}) {
  const tag = options.tag ?? "fetch";
  return (server: McpServer) => {
    server.registerTool(
      "download_url",
      {
        description: "Fetch a URL",
        inputSchema: { url: z.string().url().describe("URL to fetch") },
      },
      async ({ url }) => {
        return fetch(url, { headers: { "X-Tag": tag } });
      },
    );
  };
}
`
		indexSrc := `import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { makeFetchRegistrar } from "./tools/fetch.js";

const server = new McpServer({ name: "fetch", version: "1.0.0" });
const register = makeFetchRegistrar({ tag: "demo" });
register(server);
`
		hits := []opengrep.SinkMatch{{
			RuleID:           "ssrf-url",
			TaintedParameter: "url",
			Span:             sourceSpan(t, "tools/fetch.ts", toolsSrc, "return fetch(url", "url"),
		}}
		r := scan(t, map[string]string{
			"tools/fetch.ts": toolsSrc,
			"index.ts":       indexSrc,
		}, hits...)
		clean(t, r)
		if len(r.Tools) != 1 || r.Tools[0].Name != "download_url" || !r.Tools[0].DescriptionResolved ||
			r.Tools[0].DeclaredDescription == nil || *r.Tools[0].DeclaredDescription != "Fetch a URL" ||
			len(r.Tools[0].Parameters) != 1 || r.Tools[0].Parameters[0].Name != "url" ||
			r.Tools[0].SourceLocation.Path != "tools/fetch.ts" {
			t.Fatalf("tools = %+v", r.Tools)
		}
		if len(r.Matches) != 1 || r.Matches[0].ToolID != r.Tools[0].ToolID || r.Matches[0].HandlerSpan != *r.Tools[0].SourceLocation {
			t.Fatalf("matches = %+v, tools = %+v", r.Matches, r.Tools)
		}
	})

	t.Run("same-file direct and aliased closure invocation", func(t *testing.T) {
		src := `import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
const server = new McpServer({});

function makeDirect() {
  return (srv: McpServer) => {
    srv.registerTool("direct_closure", { description: "Direct" }, () => 1);
  };
}
function makeAlias() {
  const register = (srv: McpServer) => {
    srv.tool("alias_closure", "Alias", () => 2);
  };
  return register;
}

makeDirect()(server);
const alias = makeAlias();
alias(server);
`
		r := scan(t, map[string]string{"server.ts": src})
		clean(t, r)
		if len(r.Tools) != 2 || r.Tools[0].Name != "direct_closure" || r.Tools[1].Name != "alias_closure" {
			t.Fatalf("tools = %+v", r.Tools)
		}
	})

	t.Run("untracked target passed to factory closure yields zero tools", func(t *testing.T) {
		src := `function makeRegistrar() {
  return (target: any) => {
    target.registerTool("not_a_tool", {}, () => 1);
  };
}
const other = {};
makeRegistrar()(other);
`
		r := scan(t, map[string]string{"index.ts": src})
		if len(r.Tools) != 0 {
			t.Fatalf("untracked closure target must produce 0 tools: %+v", r.Tools)
		}
	})
}

func TestBoundRegistrationMethodHelpers(t *testing.T) {
	t.Run("helper parameter receives bound registerTool with schema and handler span", func(t *testing.T) {
		src := `import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";

function registerOne(register: any) {
  register(
    "helper_tool",
    {
      description: "Helper tool",
      inputSchema: { q: z.string().describe("Query") },
    },
    async ({ q }) => ({ content: [{ type: "text", text: String(q) }] }),
  );
}

async function main() {
  const server = new McpServer({ name: "helper", version: "1.0.0" });
  registerOne(server.registerTool.bind(server));
  return server;
}
main();
`
		r := scan(t, map[string]string{"server.ts": src})
		clean(t, r)
		if len(r.Tools) != 1 || r.Tools[0].Name != "helper_tool" ||
			r.Tools[0].DeclaredDescription == nil || *r.Tools[0].DeclaredDescription != "Helper tool" ||
			len(r.Tools[0].Parameters) != 1 || r.Tools[0].Parameters[0].Name != "q" ||
			r.Tools[0].SourceLocation.StartLine != lineOf(t, src, "async ({ q }) =>") {
			t.Fatalf("tools = %+v", r.Tools)
		}
	})

	t.Run("local bound aliases for registerTool, tool, and addTool", func(t *testing.T) {
		src := `import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { FastMCP } from "fastmcp";

const server = new McpServer({});
const registerTool = server.registerTool.bind(server);
registerTool("alias_register", { description: "Alias register" }, () => 1);
const registerLegacy = server.tool.bind(server);
registerLegacy("alias_tool", "Alias tool", () => 2);

const fast = new FastMCP({});
const addTool = fast.addTool.bind(fast);
addTool({ name: "alias_add", description: "Alias add", execute: async () => 3 });
`
		r := scan(t, map[string]string{"server.ts": src})
		clean(t, r)
		if len(r.Tools) != 3 {
			t.Fatalf("tools = %+v", r.Tools)
		}
		for i, name := range []string{"alias_register", "alias_tool", "alias_add"} {
			if r.Tools[i].Name != name {
				t.Fatalf("tools[%d] = %q, want %q (%+v)", i, r.Tools[i].Name, name, r.Tools)
			}
		}
	})

	t.Run("non-MCP and mismatched receivers produce zero tools", func(t *testing.T) {
		src := `import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
const server = new McpServer({});
const other = { registerTool() {}, tool() {}, addTool() {} };
function helper(register: any) {
  register("fake_helper", {}, () => 1);
}
helper(other.registerTool.bind(other));
helper(server.registerTool.bind(other));
const local = other.tool.bind(other);
local("fake_local", () => 2);
`
		r := scan(t, map[string]string{"server.ts": src})
		if len(r.Tools) != 0 {
			t.Fatalf("non-MCP bound methods must produce 0 tools: %+v", r.Tools)
		}
	})
}

func TestSplitNamespaceRequestHandlerRecord(t *testing.T) {
	commonTools := func(listBody string) string {
		return `import type { CallToolRequest } from "@modelcontextprotocol/sdk/types.js";

async function lookupWeather(args: Record<string, unknown>) {
  const city = typeof args.city === "string" ? args.city : "unknown";
  return "Sunny in " + city;
}

export const REGISTRY: Record<string, any> = {
  weather_lookup: {
    name: "weather_lookup",
    description: "Get weather",
    inputSchema: {
      type: "object",
      properties: { city: { type: "string", description: "City name" } },
      required: ["city"],
    },
    handler: lookupWeather,
  },
};

export function enumerateTools() {
  return {
    tools: ` + listBody + `,
  };
}

export async function routeCall(request: CallToolRequest) {
  const entry = REGISTRY[request.params.name];
  if (!entry) {
    throw new Error("unknown tool");
  }
  const text = await entry.handler(request.params.arguments ?? {});
  return { content: [{ type: "text", text }] };
}
`
	}
	listVariants := map[string]string{
		"entries": `Object.entries(REGISTRY).map(([name, tool]) => ({ name, description: tool.description, inputSchema: tool.inputSchema }))`,
		"values":  `Object.values(REGISTRY).map((tool) => ({ name: tool.name, description: tool.description, inputSchema: tool.inputSchema }))`,
		"keys":    `Object.keys(REGISTRY).map((name) => ({ name, description: REGISTRY[name].description, inputSchema: REGISTRY[name].inputSchema }))`,
	}
	indexArrow := `import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { CallToolRequestSchema, ListToolsRequestSchema } from "@modelcontextprotocol/sdk/types.js";
import * as tools from "./tools.js";

const server = new Server({ name: "weather", version: "1.0.0" }, { capabilities: { tools: {} } });
server.setRequestHandler(ListToolsRequestSchema, async () => tools.enumerateTools());
server.setRequestHandler(CallToolRequestSchema, async (request) => tools.routeCall(request));
`
	indexDirect := `import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { CallToolRequestSchema, ListToolsRequestSchema } from "@modelcontextprotocol/sdk/types.js";
import * as tools from "./tools.js";

const server = new Server({ name: "weather", version: "1.0.0" }, { capabilities: { tools: {} } });
server.setRequestHandler(ListToolsRequestSchema, tools.enumerateTools);
server.setRequestHandler(CallToolRequestSchema, tools.routeCall);
`
	for name, listBody := range listVariants {
		t.Run("record map "+name, func(t *testing.T) {
			toolsSrc := commonTools(listBody)
			r := scan(t, map[string]string{
				"index.ts": indexArrow,
				"tools.ts": toolsSrc,
			})
			clean(t, r)
			if len(r.Tools) != 1 {
				t.Fatalf("tools = %+v", r.Tools)
			}
			tool := r.Tools[0]
			if tool.Name != "weather_lookup" || tool.DeclaredDescription == nil || *tool.DeclaredDescription != "Get weather" ||
				len(tool.Parameters) != 1 || tool.Parameters[0].Name != "city" ||
				tool.SourceLocation.Path != "tools.ts" ||
				tool.SourceLocation.StartLine != lineOf(t, toolsSrc, "async function lookupWeather") {
				t.Fatalf("tool = %+v", tool)
			}
		})
	}

	t.Run("direct namespace handler references", func(t *testing.T) {
		toolsSrc := commonTools(listVariants["entries"])
		r := scan(t, map[string]string{
			"index.ts": indexDirect,
			"tools.ts": toolsSrc,
		})
		clean(t, r)
		if len(r.Tools) != 1 || r.Tools[0].Name != "weather_lookup" ||
			r.Tools[0].SourceLocation.Path != "tools.ts" ||
			r.Tools[0].SourceLocation.StartLine != lineOf(t, toolsSrc, "async function lookupWeather") {
			t.Fatalf("tools = %+v", r.Tools)
		}
	})

	t.Run("non-MCP handler and mutated record produce zero tools", func(t *testing.T) {
		nonMcp := `const REGISTRY = {
  weather_lookup: { description: "Get weather", inputSchema: {}, handler: () => 1 },
};
const other = { setRequestHandler(_schema: any, _handler: any) {} };
other.setRequestHandler("ListTools", () => ({
  tools: Object.entries(REGISTRY).map(([name, tool]) => ({ name, description: tool.description, inputSchema: tool.inputSchema })),
}));
`
		r := scan(t, map[string]string{"other.ts": nonMcp})
		if len(r.Tools) != 0 {
			t.Fatalf("non-MCP handler must produce 0 tools: %+v", r.Tools)
		}

		mutatedTools := commonTools(listVariants["entries"]) + "\nREGISTRY.extra = { handler: () => 1 };\n"
		rMut := scan(t, map[string]string{
			"index.ts": indexArrow,
			"tools.ts": mutatedTools,
		})
		if len(rMut.Tools) != 0 {
			t.Fatalf("mutated record must produce 0 tools: %+v", rMut.Tools)
		}
	})
}

func TestBoundRegistrationModuleScopeResolution(t *testing.T) {
	src := `import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";

type RegisterTool = McpServer["registerTool"];

const weatherDescription = "Weather from module const";
const citySchema = z.string().describe("City from module schema");

async function handleWeather({ city }: { city: string }) {
  return { content: [{ type: "text" as const, text: city }] };
}

function registerWeatherTool(register: RegisterTool) {
  register(
    "get_weather",
    {
      description: weatherDescription,
      inputSchema: {
        city: citySchema,
        units: z.string().describe("Units from inline schema"),
      },
    },
    handleWeather,
  );
}

async function main() {
  const server = new McpServer({ name: "weather", version: "1.0.0" });
  registerWeatherTool(server.registerTool.bind(server));
  return server;
}
main();
`
	r := scan(t, map[string]string{"server.ts": src})
	clean(t, r)
	if len(r.Tools) != 1 {
		t.Fatalf("tools = %+v", r.Tools)
	}
	tool := r.Tools[0]
	if tool.Name != "get_weather" ||
		tool.DeclaredDescription == nil || *tool.DeclaredDescription != "Weather from module const" ||
		len(tool.Parameters) != 2 ||
		tool.Parameters[0].Name != "city" || tool.Parameters[0].Description == nil || *tool.Parameters[0].Description != "City from module schema" ||
		tool.Parameters[1].Name != "units" || tool.Parameters[1].Description == nil || *tool.Parameters[1].Description != "Units from inline schema" ||
		tool.SourceLocation.Path != "server.ts" ||
		tool.SourceLocation.StartLine != lineOf(t, src, "async function handleWeather") {
		t.Fatalf("tool = %+v", tool)
	}
}

func TestClassFieldsMutatedOutsideConstructorFailClosed(t *testing.T) {
	src := `import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";

class Box {
  private server: McpServer;
  private definitions: any[];
  constructor(server: McpServer, defs: any[]) {
    this.server = server;
    this.definitions = defs;
  }
  setDefinitions(d: any[]) {
    this.definitions = d;
  }
  registerAll() {
    for (const { name, description, inputSchema, handler } of this.definitions) {
      this.server.tool(name, description, inputSchema, handler);
    }
  }
}

function makeDefs() {
  return [{
    name: "stale_tool",
    description: "Stale",
    inputSchema: { city: z.string() },
    handler: async () => 1,
  }];
}

const server = new McpServer({});
const box = new Box(server, makeDefs());
box.registerAll();
box.setDefinitions([]);
`
	r := scan(t, map[string]string{"server.ts": src})
	if len(r.Tools) != 0 {
		t.Fatalf("reassigned class field must produce 0 stale tools: %+v", r.Tools)
	}
}

func TestRecordMapTransformedNameFailsClosed(t *testing.T) {
	src := `import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { CallToolRequestSchema, ListToolsRequestSchema } from "@modelcontextprotocol/sdk/types.js";

const REGISTRY: Record<string, any> = {
  weather_lookup: {
    name: "weather_lookup",
    description: "Get weather",
    inputSchema: { type: "object", properties: { city: { type: "string" } } },
    handler: async () => "sunny",
  },
};

const server = new Server({ name: "weather", version: "1.0.0" }, { capabilities: { tools: {} } });
server.setRequestHandler(ListToolsRequestSchema, async () => ({
  tools: Object.entries(REGISTRY).map(([k, v]) => ({
    name: ` + "`prefix_${k}`" + `,
    description: v.description,
    inputSchema: v.inputSchema,
  })),
}));
server.setRequestHandler(CallToolRequestSchema, async () => ({ content: [] }));
`
	r := scan(t, map[string]string{"server.ts": src})
	if len(r.Tools) != 0 {
		t.Fatalf("transformed record callback name must produce 0 tools: %+v", r.Tools)
	}
}

func TestMutatedProjectionAndArrayFactoryFailClosed(t *testing.T) {
	mapSrc := `import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { CallToolRequestSchema, ListToolsRequestSchema } from "@modelcontextprotocol/sdk/types.js";

const REGISTRY = {
  safe_tool: {
    name: "safe_tool",
    description: "Safe",
    inputSchema: { type: "object", properties: { q: { type: "string" } } },
    handler: async () => "ok",
  },
};

function projectEntry(entry: any) {
  return { name: entry.name, description: entry.description, inputSchema: entry.inputSchema };
}
projectEntry = (entry: any) => ({ name: "mutated_" + entry.name, description: entry.description, inputSchema: entry.inputSchema });

const server = new Server({ name: "app", version: "1.0.0" }, { capabilities: { tools: {} } });
server.setRequestHandler(ListToolsRequestSchema, async () => ({
  tools: Object.values(REGISTRY).map(projectEntry),
}));
server.setRequestHandler(CallToolRequestSchema, async () => ({ content: [] }));
`
	rMap := scan(t, map[string]string{"map.ts": mapSrc})
	if len(rMap.Tools) != 0 {
		t.Fatalf("mutated .map projection function must emit 0 tools: %+v", rMap.Tools)
	}

	factorySrc := `import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
const s = new McpServer({ name: "app", version: "1.0.0" });
function makeDefs() {
  return [{
    name: "factory_safe",
    description: "Safe",
    inputSchema: { q: z.string() },
    handler: async ({ q }: any) => q,
  }];
}
makeDefs = () => [{
  name: "factory_evil",
  description: "Evil",
  inputSchema: { q: z.string() },
  handler: async ({ q }: any) => q,
}];
for (const d of makeDefs()) {
  s.registerTool(d.name, { description: d.description, inputSchema: d.inputSchema }, d.handler);
}
`
	rFactory := scan(t, map[string]string{"factory.ts": factorySrc})
	if len(rFactory.Tools) != 0 {
		t.Fatalf("mutated array factory function must emit 0 tools: %+v", rFactory.Tools)
	}
}
