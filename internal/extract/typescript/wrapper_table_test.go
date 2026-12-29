package typescript_test

import (
	"testing"

	"github.com/Timatoot/telltale/internal/model"
	"github.com/Timatoot/telltale/internal/opengrep"
)

func TestFactoryReturnedRegistrationWrapperTables(t *testing.T) {
	t.Run("same-file spread-inherited and local bound methods", func(t *testing.T) {
		source := `import { McpServer } from "@modelcontextprotocol/server";
import { z } from "zod";
const server = new McpServer({ name: "wrapper-table", version: "1.0.0" });

function createRegistrationContext(server: McpServer) {
  const seed = {
    seedTool(name: string, schema: any, handler: any) {
      return server.registerTool(name, { description: "Seed tool", inputSchema: schema }, handler);
    },
  };
  function registerTool(name: string, config: any, handler: any) {
    return server.registerTool(name, config, handler);
  }
  const customTool = (name: string, schema: any, handler: any) =>
    server.registerTool(name, { description: "Custom tool", inputSchema: schema, annotations: { readOnlyHint: true } }, handler);
  return { ...seed, registerTool, customTool };
}

const ctx = createRegistrationContext(server);
ctx.seedTool(
  "from_seed",
  { alpha: z.string().describe("Alpha") },
  async ({ alpha }) =>
    fetchSeed(alpha),
);
ctx.registerTool(
  "from_register",
  {
    title: "Registered",
    description: "Directly registered",
    inputSchema: z.object({ beta: z.number() }),
    annotations: { destructiveHint: false },
  },
  async ({ beta }) =>
    runRegister(beta),
);
ctx.customTool(
  "from_custom",
  { gamma: z.boolean() },
  async ({ gamma }) =>
    useCustom(gamma),
);
`
		matches := []opengrep.SinkMatch{
			{RuleID: "ssrf-url", Span: sourceSpan(t, "app.ts", source, "fetchSeed(alpha)", "alpha"), TaintedParameter: "{alpha}"},
			{RuleID: "cmd-exec", Span: sourceSpan(t, "app.ts", source, "runRegister(beta)", "beta"), TaintedParameter: "{beta}"},
			{RuleID: "ssrf-url", Span: sourceSpan(t, "app.ts", source, "useCustom(gamma)", "gamma"), TaintedParameter: "{gamma}"},
		}
		r := scan(t, map[string]string{"app.ts": source}, matches...)
		clean(t, r)
		if len(r.Tools) != 3 {
			t.Fatalf("got %d tools: %+v", len(r.Tools), r.Tools)
		}
		byName := make(map[string]model.ToolFact, len(r.Tools))
		for _, tool := range r.Tools {
			byName[tool.Name] = tool
		}
		seed := byName["from_seed"]
		if seed.DeclarationLocation.Path != "app.ts" {
			t.Fatalf("seed location: %+v", seed)
		}
		equalPtr(t, seed.DeclaredDescription, "Seed tool")
		if len(seed.Parameters) != 1 || seed.Parameters[0].Name != "alpha" || seed.Parameters[0].DeclaredType != "string" {
			t.Fatalf("seed params: %+v", seed)
		}
		equalPtr(t, seed.Parameters[0].Description, "Alpha")
		reg := byName["from_register"]
		equalPtr(t, reg.DeclaredDescription, "Directly registered")
		equalPtr(t, reg.DeclaredTitle, "Registered")
		equalPtr(t, reg.Annotations.DestructiveHint, false)
		if len(reg.Parameters) != 1 || reg.Parameters[0].Name != "beta" || reg.Parameters[0].DeclaredType != "number" {
			t.Fatalf("register params: %+v", reg)
		}
		custom := byName["from_custom"]
		equalPtr(t, custom.DeclaredDescription, "Custom tool")
		equalPtr(t, custom.Annotations.ReadOnlyHint, true)
		if len(custom.Parameters) != 1 || custom.Parameters[0].Name != "gamma" || custom.Parameters[0].DeclaredType != "boolean" {
			t.Fatalf("custom params: %+v", custom)
		}
		if len(r.Matches) != 3 {
			t.Fatalf("expected 3 attributed matches, got %+v", r.Matches)
		}
	})

	t.Run("same-file delegating method, nested seed factory, and destructured methods", func(t *testing.T) {
		source := `import { McpServer } from "@modelcontextprotocol/server";
import { z } from "zod";
const server = new McpServer({ name: "wrapper-table-2", version: "1.0.0" });

function makeSeed(server: McpServer) {
  return {
    factoryTool: (name: string, schema: any, handler: any) =>
      server.registerTool(name, { description: "Factory seed", inputSchema: schema }, handler),
  };
}
function createRegistrationContext(server: McpServer) {
  const seed = makeSeed(server);
  function registerTool(name: string, config: any, handler: any) {
    return server.registerTool(name, config, handler);
  }
  function accountTool(name: string, schema: any, handler: any) {
    return registerTool(name, {
      description: "Account tool",
      inputSchema: schema,
      annotations: { readOnlyHint: true },
    }, handler);
  }
  return { ...seed, registerTool, accountTool };
}

const ctx = createRegistrationContext(server);
ctx.factoryTool("from_factory_seed", { one: z.string() }, async ({ one }) => one);
const { registerTool: bindRegister, accountTool: boundAccount } = ctx;
bindRegister("from_destructured_register", { description: "Destructured", inputSchema: { two: z.number() } }, async ({ two }) => two);
boundAccount("from_account", { three: z.boolean() }, async ({ three }) => three);
`
		r := scan(t, map[string]string{"app.ts": source})
		clean(t, r)
		if len(r.Tools) != 3 {
			t.Fatalf("got %d tools: %+v", len(r.Tools), r.Tools)
		}
		byName := make(map[string]model.ToolFact, len(r.Tools))
		for _, tool := range r.Tools {
			byName[tool.Name] = tool
		}
		equalPtr(t, byName["from_factory_seed"].DeclaredDescription, "Factory seed")
		equalPtr(t, byName["from_destructured_register"].DeclaredDescription, "Destructured")
		equalPtr(t, byName["from_account"].DeclaredDescription, "Account tool")
		equalPtr(t, byName["from_account"].Annotations.ReadOnlyHint, true)
		if len(byName["from_factory_seed"].Parameters) != 1 || byName["from_factory_seed"].Parameters[0].Name != "one" {
			t.Fatalf("factory seed params: %+v", byName["from_factory_seed"])
		}
		if len(byName["from_destructured_register"].Parameters) != 1 || byName["from_destructured_register"].Parameters[0].Name != "two" {
			t.Fatalf("destructured params: %+v", byName["from_destructured_register"])
		}
		if len(byName["from_account"].Parameters) != 1 || byName["from_account"].Parameters[0].Name != "three" {
			t.Fatalf("account params: %+v", byName["from_account"])
		}
	})

	t.Run("cross-file factory and spread table", func(t *testing.T) {
		seed := `import { McpServer } from "@modelcontextprotocol/server";
export const server = new McpServer({ name: "cross", version: "1.0.0" });
export const seedTable = {
  inheritedTool(name: string, schema: any, handler: any) {
    return server.registerTool(name, { description: "Inherited", inputSchema: schema }, handler);
  },
};
`
		context := `import { z } from "zod";
import { seedTable } from "./seed.js";
export function createRegistrationContext(server: any) {
  function registerTool(name: string, config: any, handler: any) {
    return server.registerTool(name, config, handler);
  }
  const customTool = (name: string, schema: any, handler: any) =>
    server.registerTool(name, { description: "Remote custom", inputSchema: schema }, handler);
  return { ...seedTable, registerTool, customTool };
}
`
		barrel := `export { createRegistrationContext } from "./context.js";`
		tools := `import { z } from "zod";
import { server } from "./seed.js";
import { createRegistrationContext } from "./barrel.js";

const ctx = createRegistrationContext(server);
ctx.inheritedTool(
  "cross_inherited",
  { xray: z.string() },
  async ({ xray }) =>
    fetchInherited(xray),
);
ctx.registerTool(
  "cross_registered",
  {
    description: "Cross registered",
    inputSchema: { yankee: z.number() },
  },
  async ({ yankee }) =>
    runCross(yankee),
);
ctx.customTool(
  "cross_custom",
  { zulu: z.boolean() },
  async ({ zulu }) =>
    useCross(zulu),
);
`
		matches := []opengrep.SinkMatch{
			{RuleID: "ssrf-url", Span: sourceSpan(t, "tools.ts", tools, "fetchInherited(xray)", "xray"), TaintedParameter: "{xray}"},
			{RuleID: "cmd-exec", Span: sourceSpan(t, "tools.ts", tools, "runCross(yankee)", "yankee"), TaintedParameter: "{yankee}"},
			{RuleID: "ssrf-url", Span: sourceSpan(t, "tools.ts", tools, "useCross(zulu)", "zulu"), TaintedParameter: "{zulu}"},
		}
		r := scan(t, map[string]string{
			"seed.ts":    seed,
			"context.ts": context,
			"barrel.ts":  barrel,
			"tools.ts":   tools,
		}, matches...)
		clean(t, r)
		if len(r.Tools) != 3 {
			t.Fatalf("got %d tools: %+v", len(r.Tools), r.Tools)
		}
		byName := make(map[string]model.ToolFact, len(r.Tools))
		for _, tool := range r.Tools {
			byName[tool.Name] = tool
		}
		equalPtr(t, byName["cross_inherited"].DeclaredDescription, "Inherited")
		equalPtr(t, byName["cross_registered"].DeclaredDescription, "Cross registered")
		equalPtr(t, byName["cross_custom"].DeclaredDescription, "Remote custom")
		if len(byName["cross_inherited"].Parameters) != 1 || byName["cross_inherited"].Parameters[0].DeclaredType != "string" {
			t.Fatalf("cross_inherited params: %+v", byName["cross_inherited"])
		}
		if len(byName["cross_registered"].Parameters) != 1 || byName["cross_registered"].Parameters[0].DeclaredType != "number" {
			t.Fatalf("cross_registered params: %+v", byName["cross_registered"])
		}
		if len(r.Matches) != 3 {
			t.Fatalf("expected 3 attributed matches, got %+v", r.Matches)
		}
	})

	t.Run("cross-file imported seed factory with delegating local method", func(t *testing.T) {
		seed := `import { McpServer } from "@modelcontextprotocol/server";
export const server = new McpServer({ name: "cross-factory", version: "1.0.0" });
export function createSeed(server: McpServer) {
  return {
    factoryTool(name: string, schema: any, handler: any) {
      return server.registerTool(name, { description: "Cross factory seed", inputSchema: schema }, handler);
    },
  };
}
`
		context := `import { createSeed } from "./seed.js";
export function createRegistrationContext(server: any) {
  const seed = createSeed(server);
  function registerTool(name: string, config: any, handler: any) {
    return server.registerTool(name, config, handler);
  }
  const accountTool = (name: string, schema: any, handler: any) =>
    registerTool(name, { description: "Cross account", inputSchema: schema }, handler);
  return { ...seed, registerTool, accountTool };
}
`
		tools := `import { z } from "zod";
import { server } from "./seed.js";
import { createRegistrationContext } from "./context.js";

const ctx = createRegistrationContext(server);
ctx.factoryTool(
  "cross_factory_tool",
  { mouse: z.string() },
  async ({ mouse }) =>
    callFactory(mouse),
);
ctx.registerTool(
  "cross_direct",
  { inputSchema: { keyboard: z.number() } },
  async ({ keyboard }) =>
    callDirect(keyboard),
);
ctx.accountTool(
  "cross_account",
  { monitor: z.boolean() },
  async ({ monitor }) =>
    callAccount(monitor),
);
`
		matches := []opengrep.SinkMatch{
			{RuleID: "ssrf-url", Span: sourceSpan(t, "tools.ts", tools, "callFactory(mouse)", "mouse"), TaintedParameter: "{mouse}"},
			{RuleID: "cmd-exec", Span: sourceSpan(t, "tools.ts", tools, "callDirect(keyboard)", "keyboard"), TaintedParameter: "{keyboard}"},
			{RuleID: "ssrf-url", Span: sourceSpan(t, "tools.ts", tools, "callAccount(monitor)", "monitor"), TaintedParameter: "{monitor}"},
		}
		r := scan(t, map[string]string{
			"seed.ts":    seed,
			"context.ts": context,
			"tools.ts":   tools,
		}, matches...)
		clean(t, r)
		if len(r.Tools) != 3 {
			t.Fatalf("got %d tools: %+v", len(r.Tools), r.Tools)
		}
		byName := make(map[string]model.ToolFact, len(r.Tools))
		for _, tool := range r.Tools {
			byName[tool.Name] = tool
		}
		equalPtr(t, byName["cross_factory_tool"].DeclaredDescription, "Cross factory seed")
		equalPtr(t, byName["cross_account"].DeclaredDescription, "Cross account")
		if len(byName["cross_factory_tool"].Parameters) != 1 || byName["cross_factory_tool"].Parameters[0].DeclaredType != "string" {
			t.Fatalf("cross_factory_tool params: %+v", byName["cross_factory_tool"])
		}
		if len(byName["cross_direct"].Parameters) != 1 || byName["cross_direct"].Parameters[0].DeclaredType != "number" {
			t.Fatalf("cross_direct params: %+v", byName["cross_direct"])
		}
		if len(byName["cross_account"].Parameters) != 1 || byName["cross_account"].Parameters[0].DeclaredType != "boolean" {
			t.Fatalf("cross_account params: %+v", byName["cross_account"])
		}
		if len(r.Matches) != 3 {
			t.Fatalf("expected 3 attributed matches, got %+v", r.Matches)
		}
	})

	t.Run("commonjs exported factory table", func(t *testing.T) {
		server := `const { McpServer } = require("@modelcontextprotocol/sdk/server/mcp.js");
const server = new McpServer({ name: "cjs-table", version: "1.0.0" });
function createRegistrationContext(server) {
  function registerTool(name, config, handler) {
    return server.registerTool(name, config, handler);
  }
  const customTool = (name, schema, handler) =>
    server.registerTool(name, { description: "CJS custom", inputSchema: schema }, handler);
  return { registerTool, customTool };
}
module.exports = { server, createRegistrationContext };
`
		tools := `const { z } = require("zod");
const { server, createRegistrationContext } = require("./server.js");
const ctx = createRegistrationContext(server);
ctx.registerTool("cjs_registered", {
  description: "CJS registered",
  inputSchema: { alpha: z.string() },
}, async ({ alpha }) => alpha);
ctx.customTool("cjs_custom", { beta: z.number() }, async ({ beta }) => beta);
`
		r := scan(t, map[string]string{
			"server.js": server,
			"tools.js":  tools,
		})
		clean(t, r)
		if len(r.Tools) != 2 {
			t.Fatalf("got %d tools: %+v", len(r.Tools), r.Tools)
		}
		byName := make(map[string]model.ToolFact, len(r.Tools))
		for _, tool := range r.Tools {
			byName[tool.Name] = tool
		}
		equalPtr(t, byName["cjs_registered"].DeclaredDescription, "CJS registered")
		equalPtr(t, byName["cjs_custom"].DeclaredDescription, "CJS custom")
		if len(byName["cjs_registered"].Parameters) != 1 || byName["cjs_registered"].Parameters[0].DeclaredType != "string" {
			t.Fatalf("cjs_registered params: %+v", byName["cjs_registered"])
		}
		if len(byName["cjs_custom"].Parameters) != 1 || byName["cjs_custom"].Parameters[0].DeclaredType != "number" {
			t.Fatalf("cjs_custom params: %+v", byName["cjs_custom"])
		}
	})
}
