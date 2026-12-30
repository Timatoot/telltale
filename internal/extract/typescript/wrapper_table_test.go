package typescript_test

import (
	"slices"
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

	t.Run("non-passthrough 1-hop delegating wrapper preserves static description, handlerPos, and taint", func(t *testing.T) {
		source := `import { McpServer } from "@modelcontextprotocol/server";
import { z } from "zod";
const server = new McpServer({ name: "delegate-nonpass", version: "1.0.0" });

function createRegistrationContext(server: McpServer) {
  function registerTool(name: string, schema: any, handler: any) {
    return server.registerTool(
      name,
      {
        description: "Shared account description",
        inputSchema: schema,
        annotations: { readOnlyHint: true },
      },
      async (args, extra) => handler(extra, args),
    );
  }
  function accountTool(name: string, schema: any, handler: any) {
    return registerTool(name, schema, handler);
  }
  function swappedTool(handler: any, name: string, schema: any) {
    return registerTool(name, schema, handler);
  }
  return { registerTool, accountTool, swappedTool };
}

const ctx = createRegistrationContext(server);
ctx.accountTool(
  "acct_lookup",
  { accountId: z.string().describe("Account ID") },
  async (_extra, { accountId }) =>
    fetchAccount(accountId),
);
ctx.swappedTool(
  async (_extra, { token }) =>
    fetchToken(token),
  "token_lookup",
  { token: z.string() },
);
`
		matches := []opengrep.SinkMatch{
			{
				RuleID:           "ssrf-url",
				Span:             sourceSpan(t, "app.ts", source, "fetchAccount(accountId)", "accountId"),
				TaintedParameter: "{ accountId }",
				TaintTrace:       []model.Location{sourceSpan(t, "app.ts", source, "async (_extra, { accountId })", "accountId")},
			},
			{
				RuleID:           "ssrf-url",
				Span:             sourceSpan(t, "app.ts", source, "fetchToken(token)", "token"),
				TaintedParameter: "{ token }",
				TaintTrace:       []model.Location{sourceSpan(t, "app.ts", source, "async (_extra, { token })", "token")},
			},
		}
		r := scan(t, map[string]string{"app.ts": source}, matches...)
		clean(t, r)
		if len(r.Tools) != 2 {
			t.Fatalf("got %d tools: %+v", len(r.Tools), r.Tools)
		}
		byName := make(map[string]model.ToolFact, len(r.Tools))
		for _, tool := range r.Tools {
			byName[tool.Name] = tool
		}
		acct := byName["acct_lookup"]
		equalPtr(t, acct.DeclaredDescription, "Shared account description")
		equalPtr(t, acct.Annotations.ReadOnlyHint, true)
		if len(acct.Parameters) != 1 || acct.Parameters[0].Name != "accountId" || acct.Parameters[0].DeclaredType != "string" {
			t.Fatalf("acct params: %+v", acct)
		}
		swapped := byName["token_lookup"]
		equalPtr(t, swapped.DeclaredDescription, "Shared account description")
		if len(swapped.Parameters) != 1 || swapped.Parameters[0].Name != "token" || swapped.Parameters[0].DeclaredType != "string" {
			t.Fatalf("swapped params: %+v", swapped)
		}
		if len(r.Matches) != 2 {
			t.Fatalf("expected 2 attributed matches, got %+v", r.Matches)
		}
		matchedTools := map[string]string{}
		for _, m := range r.Matches {
			matchedTools[m.ToolID] = m.TaintedParameter
		}
		if matchedTools[acct.ToolID] != "accountId" || matchedTools[swapped.ToolID] != "token" {
			t.Fatalf("unexpected match attribution: %+v", r.Matches)
		}
	})

	t.Run("negative non-MCP plain object tables", func(t *testing.T) {
		source := `const fakeServer = {
  registerTool(name: string, config: any, handler: any) {
    return { name, config, handler };
  },
};
function makePlainTable(srv: typeof fakeServer) {
  function registerTool(name: string, config: any, handler: any) {
    return srv.registerTool(name, config, handler);
  }
  return { registerTool };
}
const plain = makePlainTable(fakeServer);
plain.registerTool("not_mcp", { description: "Plain" }, async () => 1);
const literalPlain = {
  registerTool(name: string, config: any, handler: any) {
    return fakeServer.registerTool(name, config, handler);
  },
};
literalPlain.registerTool("also_not_mcp", { description: "Plain 2" }, async () => 2);
`
		r := scan(t, map[string]string{"plain.ts": source})
		clean(t, r)
		if len(r.Tools) != 0 {
			t.Fatalf("non-MCP plain tables must produce 0 tools: %+v", r.Tools)
		}
	})

	t.Run("negative uncalled delegating and escaped wrapper tables preserve inner gap", func(t *testing.T) {
		uncalledSrc := `import { McpServer } from "@modelcontextprotocol/server";
const server = new McpServer({ name: "uncalled", version: "1.0.0" });

function createRegistrationContext(server: McpServer) {
  function registerTool(name: string, schema: any, handler: any) {
    return server.registerTool(name, { description: "Shared", inputSchema: schema }, handler);
  }
  function accountTool(name: string, schema: any, handler: any) {
    return registerTool(name, schema, handler);
  }
  return { accountTool };
}

const ctx = createRegistrationContext(server);
void ctx;
`
		rUncalled := scan(t, map[string]string{"app.ts": uncalledSrc})
		if len(rUncalled.ParseErrors) != 0 ||
			!slices.ContainsFunc(rUncalled.UnresolvedRegistrations, func(g model.UnresolvedRegistration) bool {
				return g.Reason == "computed_name"
			}) {
			t.Fatalf("uncalled delegating wrapper table must preserve computed_name gap: tools=%+v gaps=%+v", rUncalled.Tools, rUncalled.UnresolvedRegistrations)
		}

		escapedSrc := `import { McpServer } from "@modelcontextprotocol/server";
const server = new McpServer({ name: "escaped", version: "1.0.0" });

function createRegistrationContext(server: McpServer) {
  function registerTool(name: string, config: any, handler: any) {
    return server.registerTool(name, config, handler);
  }
  registerExternal(registerTool);
  return { registerTool };
}

const ctx = createRegistrationContext(server);
ctx.registerTool("called_tool", { inputSchema: {} }, async () => 1);
`
		rEscaped := scan(t, map[string]string{"app.ts": escapedSrc})
		if len(rEscaped.ParseErrors) != 0 ||
			!slices.ContainsFunc(rEscaped.UnresolvedRegistrations, func(g model.UnresolvedRegistration) bool {
				return g.Reason == "computed_name"
			}) {
			t.Fatalf("escaped wrapper method must retain computed_name gap: tools=%+v gaps=%+v", rEscaped.Tools, rEscaped.UnresolvedRegistrations)
		}
	})

	t.Run("negative mutated wrapper tables and premature suppression", func(t *testing.T) {
		mutatedFactory := `import { McpServer } from "@modelcontextprotocol/server";
import { z } from "zod";
const server = new McpServer({ name: "mut-factory", version: "1.0.0" });

function createRegistrationContext(server: McpServer) {
  function registerTool(name: string, config: any, handler: any) {
    return server.registerTool(name, config, handler);
  }
  return { registerTool };
}

const ctx = createRegistrationContext(server);
ctx.registerTool = dynamicFn;
ctx.registerTool("mutated_factory_tool", { inputSchema: { x: z.string() } }, async ({ x }) => x);
`
		rMutFactory := scan(t, map[string]string{"app.ts": mutatedFactory})
		for _, tool := range rMutFactory.Tools {
			if tool.Name == "mutated_factory_tool" {
				t.Fatalf("mutated factory table must not extract tool: %+v", rMutFactory.Tools)
			}
		}
		if !slices.ContainsFunc(rMutFactory.UnresolvedRegistrations, func(g model.UnresolvedRegistration) bool {
			return g.Reason == "unresolved_server_receiver"
		}) {
			t.Fatalf("mutated factory table must report unresolved_server_receiver: %+v", rMutFactory.UnresolvedRegistrations)
		}

		mutatedObject := `import { McpServer } from "@modelcontextprotocol/server";
const server = new McpServer({ name: "mut-obj", version: "1.0.0" });
function registerTool(name: string, config: any, handler: any) {
  return server.registerTool(name, config, handler);
}
const tbl = { registerTool };
tbl.registerTool = dynamicFn;
tbl.registerTool("mutated_obj_tool", { inputSchema: {} }, async () => 1);
`
		rMutObj := scan(t, map[string]string{"app.ts": mutatedObject})
		for _, tool := range rMutObj.Tools {
			if tool.Name == "mutated_obj_tool" {
				t.Fatalf("mutated object table must not extract tool: %+v", rMutObj.Tools)
			}
		}
		if !slices.ContainsFunc(rMutObj.UnresolvedRegistrations, func(g model.UnresolvedRegistration) bool {
			return g.Reason == "unresolved_server_receiver"
		}) {
			t.Fatalf("mutated object table must report unresolved_server_receiver: %+v", rMutObj.UnresolvedRegistrations)
		}

		unrecognizedProp := `import { McpServer } from "@modelcontextprotocol/server";
const server = new McpServer({ name: "partial-table", version: "1.0.0" });
function createRegistrationContext(server: McpServer) {
  function customTool(name: string, schema: any, handler: any) {
    return server.registerTool(name, { description: "Custom", inputSchema: schema }, handler);
  }
  return { customTool };
}
const ctx = createRegistrationContext(server);
ctx.customTool("valid_custom", {}, async () => 1);
ctx.registerTool("unrecognized_method", {}, async () => 1);
`
		rUnrec := scan(t, map[string]string{"app.ts": unrecognizedProp})
		if len(rUnrec.Tools) != 1 || rUnrec.Tools[0].Name != "valid_custom" {
			t.Fatalf("expected only valid_custom, got %+v", rUnrec.Tools)
		}
		if !slices.ContainsFunc(rUnrec.UnresolvedRegistrations, func(g model.UnresolvedRegistration) bool {
			return g.Reason == "unresolved_server_receiver"
		}) {
			t.Fatalf("unrecognized ctx.registerTool must not be prematurely suppressed: %+v", rUnrec.UnresolvedRegistrations)
		}
	})

	t.Run("negative spread override shadowing", func(t *testing.T) {
		source := `import { McpServer } from "@modelcontextprotocol/server";
import { z } from "zod";
const server = new McpServer({ name: "shadow", version: "1.0.0" });

const nonWrapper = (_name: string, _config: any, _handler: any) => {};

function createRegistrationContext(server: McpServer) {
  const seed = {
    seedTool(name: string, schema: any, handler: any) {
      return server.registerTool(name, { description: "Seed", inputSchema: schema }, handler);
    },
    registerTool(name: string, config: any, handler: any) {
      return server.registerTool(name, config, handler);
    },
  };
  return { ...seed, registerTool: nonWrapper };
}

const ctx = createRegistrationContext(server);
ctx.seedTool("kept_seed", { a: z.string() }, async ({ a }) => a);
ctx.registerTool("shadowed_register", { inputSchema: { b: z.string() } }, async ({ b }) => b);
`
		r := scan(t, map[string]string{"app.ts": source})
		hasKeptSeed := false
		for _, tool := range r.Tools {
			if tool.Name == "shadowed_register" {
				t.Fatalf("shadowed registerTool must not leak seed.registerTool: tools=%+v", r.Tools)
			}
			if tool.Name == "kept_seed" {
				hasKeptSeed = true
			}
		}
		if !hasKeptSeed {
			t.Fatalf("expected kept_seed to be extracted, got tools=%+v", r.Tools)
		}
		shadowCallLine := lineOf(t, source, `ctx.registerTool("shadowed_register"`)
		if !slices.ContainsFunc(r.UnresolvedRegistrations, func(g model.UnresolvedRegistration) bool {
			return g.Reason == "unresolved_server_receiver" && g.Line == shadowCallLine
		}) {
			t.Fatalf("shadowed registerTool call on line %d must report unresolved_server_receiver: %+v", shadowCallLine, r.UnresolvedRegistrations)
		}

		// Cross-file spread override shadowing via imported non-wrapper and nested spread.
		seedFile := `import { McpServer } from "@modelcontextprotocol/server";
export const server = new McpServer({ name: "cross-shadow", version: "1.0.0" });
export const seed = {
  seedTool(name: string, schema: any, handler: any) {
    return server.registerTool(name, { description: "Seed", inputSchema: schema }, handler);
  },
  registerTool(name: string, config: any, handler: any) {
    return server.registerTool(name, config, handler);
  },
};
seed.registerTool("seed_direct", { inputSchema: {} }, async () => 1);
`
		helpersFile := `export const nonWrapper = (_name: string, _config: any, _handler: any) => {};
export const override = { registerTool: nonWrapper };
`
		appFile := `import { z } from "zod";
import { seed } from "./seed.js";
import { nonWrapper, override } from "./helpers.js";

const mergedDirect = { ...seed, registerTool: nonWrapper };
mergedDirect.seedTool("kept_from_seed", { a: z.string() }, async ({ a }) => a);
mergedDirect.registerTool("shadowed_direct", { inputSchema: { b: z.string() } }, async ({ b }) => b);

const mergedSpread = { ...seed, ...override };
mergedSpread.registerTool("shadowed_spread", { inputSchema: { c: z.string() } }, async ({ c }) => c);
`
		rCross := scan(t, map[string]string{
			"seed.ts":    seedFile,
			"helpers.ts": helpersFile,
			"app.ts":     appFile,
		})
		for _, tool := range rCross.Tools {
			if tool.Name == "shadowed_direct" || tool.Name == "shadowed_spread" {
				t.Fatalf("cross-file shadowed registerTool must not extract %q: %+v", tool.Name, rCross.Tools)
			}
		}
		if !slices.ContainsFunc(rCross.Tools, func(tool model.ToolFact) bool { return tool.Name == "kept_from_seed" }) {
			t.Fatalf("expected kept_from_seed, got %+v", rCross.Tools)
		}
		for _, linePattern := range []string{`mergedDirect.registerTool("shadowed_direct"`, `mergedSpread.registerTool("shadowed_spread"`} {
			wantLine := lineOf(t, appFile, linePattern)
			if !slices.ContainsFunc(rCross.UnresolvedRegistrations, func(g model.UnresolvedRegistration) bool {
				return g.Path == "app.ts" && g.Line == wantLine && g.Reason == "unresolved_server_receiver"
			}) {
				t.Fatalf("expected unresolved_server_receiver at line %d (%s), got %+v", wantLine, linePattern, rCross.UnresolvedRegistrations)
			}
		}
	})
}
