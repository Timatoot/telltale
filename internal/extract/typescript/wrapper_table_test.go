package typescript_test

import (
	"fmt"
	"slices"
	"strings"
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

func TestTypedWrapperTablePropagation(t *testing.T) {
	context := `import { McpServer } from "@modelcontextprotocol/server";
import { z } from "zod";
import { buildAccountTool } from "./account-tool.js";

export interface ToolRegistrationConfig {
  description?: string;
  inputSchema?: any;
  annotations?: any;
}
export interface McpRegistrationContext<Env> {
  registerTool(name: string, config: ToolRegistrationConfig, handler: any): any;
  accountTool(name: string, config: ToolRegistrationConfig, handler: any): any;
}
export function createRegistrationContext<Env>(
  seed: any,
  server: McpServer,
  { accountManager, metrics, userId }: any,
): McpRegistrationContext<Env> {
  const recordError = (error: unknown) => reportError(error);
  const registerTool = (name: string, config: ToolRegistrationConfig, callback: any) =>
    server.registerTool(name, config, trackTool(name, callback, metrics, userId, recordError));
  const accountTool = (name: string, config: ToolRegistrationConfig, handler: any) => {
    const { inputSchema, callback } = buildAccountTool(accountManager, seed.request, config.inputSchema, handler);
    return registerTool(name, { ...config, inputSchema }, callback);
  };
  return { ...seed, registerTool, accountTool, recordError };
}

function trackTool(name: string, callback: any, metrics: any, userId: string, recordError: any) {
  const invoke = callback as unknown as (...args: unknown[]) => unknown;
  return (async (...args: unknown[]) => {
    try {
      const result = await invoke(...args);
      metrics?.logEvent({ toolName: name, userId });
      return result;
    } catch (error) {
      recordError(error);
      throw error;
    }
  });
}
`
	accountToolHelper := `export function buildAccountTool(accountManager: any, request: any, inputSchema: any, handler: any) {
  const registeredSchema = inputSchema;
  const callback = async (args: any, ctx: any) => {
    const resolved = accountManager.resolve({ header: request.headers.get("x-account") });
    if (resolved.error) return resolved.error;
    return handler(args, resolved.accountId, ctx);
  };
  return { inputSchema: registeredSchema, callback };
}
`
	barrel := `export type { McpRegistrationContext } from "./context.js";`
	blogTools := `import { z } from "zod";
import type { McpRegistrationContext } from "./barrel.js";

export function registerBlogTools<Env>(context: McpRegistrationContext<Env>) {
  context.registerTool(
    "search_posts",
    {
      description: "Search posts",
      inputSchema: z.object({ query: z.string().describe("Query") }),
      annotations: { title: "Search", readOnlyHint: true },
    },
    async ({ query }) => fetchSearch(query),
  );
  context.accountTool(
    "account_get",
    { description: "Get account", inputSchema: z.object({ id: z.string() }) },
    async (args, accountId) => fetchAccount(args.id, accountId),
  );
}
`
	browserTools := `import { z } from "zod";
import type { McpRegistrationContext } from "./context.js";

export function registerBrowserTools<Env>(context: McpRegistrationContext<Env>) {
  context.accountTool(
    "browser_open",
    { description: "Open browser", inputSchema: z.object({ url: z.string() }) },
    async ({ url }, accountId) => openBrowser(url, accountId),
  );
}
`
	server := `import { McpServer } from "@modelcontextprotocol/server";
import { createRegistrationContext } from "./context.js";

export function createCloudflareMcpHandler(options: any) {
  const { handler: handlerOptions = {}, ...factoryOptions } = options;
  return createCloudflareMcpServerFactory(factoryOptions);
}

function createCloudflareMcpServerFactory(options: any) {
  return (request: any, env: any, ctx: any) => {
    const server = new McpServer({ name: "options", version: "1" });
    const context = createRegistrationContext({ request }, server, {});
    return options.register(context);
  };
}
`
	mcpApp := `import { createCloudflareMcpHandler } from "./server.js";

export function createAuthenticatedMcpApp(options: any) {
  const { scopes, ...serverOptions } = options;
  return createMcpAppFoundation(serverOptions, true);
}

function createMcpAppFoundation({ serverId, ...serverOptions }: any, requireAuth: boolean) {
  return createCloudflareMcpHandler({ ...serverOptions, requireAuth });
}
`
	app := `import { z } from "zod";
import { McpServer } from "@modelcontextprotocol/server";
import { createRegistrationContext } from "./context.js";
import { registerBlogTools } from "./blog.tools.js";
import { registerBrowserTools } from "./browser.tools.js";
import { createAuthenticatedMcpApp } from "./mcp-app.js";

const server = new McpServer({ name: "app", version: "1" });
const context = createRegistrationContext({ request: {} }, server, {});
registerBlogTools(context);
registerBrowserTools(context);
createAuthenticatedMcpApp({
  scopes: {},
  register(context) {
    context.registerTool(
      "inline_status",
      { description: "Inline status", inputSchema: z.object({ verbose: z.boolean() }) },
      async ({ verbose }) => status(verbose),
    );
  },
});
`
	r := scan(t, map[string]string{
		"context.ts":       context,
		"account-tool.ts":  accountToolHelper,
		"barrel.ts":        barrel,
		"blog.tools.ts":    blogTools,
		"browser.tools.ts": browserTools,
		"server.ts":        server,
		"mcp-app.ts":       mcpApp,
		"app.ts":           app,
	})
	clean(t, r)
	if len(r.Tools) != 4 {
		t.Fatalf("got %d tools: %+v", len(r.Tools), r.Tools)
	}
	byName := make(map[string]model.ToolFact, len(r.Tools))
	for _, tool := range r.Tools {
		byName[tool.Name] = tool
	}
	search := byName["search_posts"]
	equalPtr(t, search.DeclaredDescription, "Search posts")
	equalPtr(t, search.Annotations.Title, "Search")
	equalPtr(t, search.Annotations.ReadOnlyHint, true)
	if len(search.Parameters) != 1 || search.Parameters[0].Name != "query" || search.Parameters[0].DeclaredType != "string" {
		t.Fatalf("search_posts params: %+v", search.Parameters)
	}
	equalPtr(t, search.Parameters[0].Description, "Query")
	account := byName["account_get"]
	equalPtr(t, account.DeclaredDescription, "Get account")
	if len(account.Parameters) != 1 || account.Parameters[0].Name != "id" || account.Parameters[0].DeclaredType != "string" {
		t.Fatalf("account_get params: %+v", account.Parameters)
	}
	browser := byName["browser_open"]
	equalPtr(t, browser.DeclaredDescription, "Open browser")
	if len(browser.Parameters) != 1 || browser.Parameters[0].Name != "url" || browser.Parameters[0].DeclaredType != "string" {
		t.Fatalf("browser_open params: %+v", browser.Parameters)
	}
	inline := byName["inline_status"]
	equalPtr(t, inline.DeclaredDescription, "Inline status")
	if len(inline.Parameters) != 1 || inline.Parameters[0].Name != "verbose" || inline.Parameters[0].DeclaredType != "boolean" {
		t.Fatalf("inline_status params: %+v", inline.Parameters)
	}
}

func TestWrapperTableLocalHelperDelegation(t *testing.T) {
	context := `import { McpServer } from "@modelcontextprotocol/server";
import { z } from "zod";
export interface McpRegistrationContext<Env> {
  registerTool(name: string, config: any, handler: any): any;
  accountTool(name: string, config: any, handler: any): any;
}
export function createRegistrationContext<Env>(seed: any, server: McpServer, deps: any): McpRegistrationContext<Env> {
  const registerTool = (name: string, config: any, callback: any) =>
    server.registerTool(name, config, callback);
  return { ...seed, registerTool, accountTool(name: string, config: any, handler: any) { return registerTool(name, config, handler); } };
}
`
	tools := `import { z } from "zod";
import type { McpRegistrationContext } from "./context";
export function registerDEXTools(context: McpRegistrationContext<any>) {
  registerTool({
    name: "dex_stats",
    description: "Dex stats",
    schema: { testId: z.string().describe("Test ID") },
    context,
    callback: async ({ testId }) => {
      return fetchDex(testId);
    },
  });
}
const registerTool = ({ name, description, context, callback, schema }: any) =>
  context.accountTool(
    name,
    { description, inputSchema: z.object(schema) },
    async (params, accountId) => {
      try {
        const res = await callback({ ...params, accountId });
        return { content: [{ type: "text", text: JSON.stringify({ data: res }) }] };
      } catch (error) {
        return { content: [{ type: "text", text: JSON.stringify({ error }) }] };
      }
    },
  );
`
	app := `import { McpServer } from "@modelcontextprotocol/server";
import { createRegistrationContext } from "./context";
import { registerDEXTools } from "./tools";
const server = new McpServer({ name: "app", version: "1" });
const context = createRegistrationContext({}, server, {});
registerDEXTools(context);
`
	r := scan(t, map[string]string{"context.ts": context, "tools.ts": tools, "app.ts": app}, opengrep.SinkMatch{
		RuleID:           "ssrf-url",
		Span:             sourceSpan(t, "tools.ts", tools, "return fetchDex(testId)", "testId"),
		TaintedParameter: "{ testId }",
	})
	clean(t, r)
	if len(r.Tools) != 1 || r.Tools[0].Name != "dex_stats" {
		t.Fatalf("expected dex_stats, got %+v", r.Tools)
	}
	tool := r.Tools[0]
	equalPtr(t, tool.DeclaredDescription, "Dex stats")
	if len(tool.Parameters) != 1 || tool.Parameters[0].Name != "testId" || tool.Parameters[0].DeclaredType != "string" {
		t.Fatalf("dex_stats params: %+v", tool.Parameters)
	}
	equalPtr(t, tool.Parameters[0].Description, "Test ID")
	if len(r.Matches) != 1 || r.Matches[0].TaintedParameter != "testId" || r.Matches[0].ToolID != tool.ToolID {
		t.Fatalf("expected taint attribution on handler params, got %+v", r.Matches)
	}
}

func TestWrapperTableStaticLoops(t *testing.T) {
	context := `import { McpServer } from "@modelcontextprotocol/server";
import { z } from "zod";
export interface McpRegistrationContext<Env> {
  registerTool(name: string, config: any, handler: any): any;
  accountTool(name: string, config: any, handler: any): any;
}
export function createRegistrationContext<Env>(seed: any, server: McpServer, deps: any): McpRegistrationContext<Env> {
  const registerTool = (name: string, config: any, callback: any) =>
    server.registerTool(name, config, callback);
  return { ...seed, registerTool, accountTool(name: string, config: any, handler: any) { return registerTool(name, config, handler); } };
}
`
	app := `import { McpServer } from "@modelcontextprotocol/server";
import { createRegistrationContext } from "./context";
import { registerIntegrationsTools, registerOfTools } from "./tools";
const server = new McpServer({ name: "app", version: "1" });
const context = createRegistrationContext({}, server, {});
registerIntegrationsTools(context);
registerOfTools(context);
`
	forEachTools := `import { z } from "zod";
import type { McpRegistrationContext } from "./context";
const toolDefinitions = [
  { name: "int_one", description: "One", params: { a: z.string() }, handler: async ({ a }) => handleOne(a) },
  { name: "int_two", description: "Two", params: { b: z.number() }, handler: async ({ b }) => handleTwo(b) },
  { name: "int_three", description: "Three", params: { c: z.boolean() }, handler: async ({ c }) => handleThree(c) },
];
export function registerIntegrationsTools<Env>(context: McpRegistrationContext<Env>) {
  toolDefinitions.forEach(({ name, description, params, handler }) => {
    context.accountTool(
      name,
      { description, inputSchema: z.object(params) },
      async (toolParams, accountId) => {
        const res = await handler({ ...toolParams, accountId });
        return { content: [{ type: "text", text: JSON.stringify(res) }] };
      },
    );
  });
}
`
	forOfTools := `import { z } from "zod";
import type { McpRegistrationContext } from "./context";
const ofDefinitions = [
  { name: "of_one", description: "Of one", params: { x: z.string() }, handler: async ({ x }) => handleOfOne(x) },
  { name: "of_two", description: "Of two", params: { y: z.number() }, handler: async ({ y }) => handleOfTwo(y) },
  { name: "of_three", description: "Of three", params: { z: z.boolean() }, handler: async ({ z }) => handleOfThree(z) },
];
export function registerOfTools<Env>(context: McpRegistrationContext<Env>) {
  for (const t of ofDefinitions) {
    context.accountTool(
      t.name,
      { description: t.description, inputSchema: z.object(t.params) },
      async (toolParams, accountId) => {
        const res = await t.handler({ ...toolParams, accountId });
        return { content: [{ type: "text", text: JSON.stringify(res) }] };
      },
    );
  }
}
`
	r := scan(t, map[string]string{
		"context.ts": context,
		"tools.ts":   forEachTools + forOfTools,
		"app.ts":     app,
	})
	clean(t, r)
	if len(r.Tools) != 6 {
		t.Fatalf("got %d tools: %+v", len(r.Tools), r.Tools)
	}
	want := map[string]string{
		"int_one": "One", "int_two": "Two", "int_three": "Three",
		"of_one": "Of one", "of_two": "Of two", "of_three": "Of three",
	}
	for _, tool := range r.Tools {
		desc, ok := want[tool.Name]
		if !ok {
			t.Fatalf("unexpected tool %q: %+v", tool.Name, r.Tools)
		}
		equalPtr(t, tool.DeclaredDescription, desc)
		if len(tool.Parameters) != 1 {
			t.Fatalf("%s params: %+v", tool.Name, tool.Parameters)
		}
		delete(want, tool.Name)
	}
	if len(want) != 0 {
		t.Fatalf("missing looped tools: %+v", want)
	}

	t.Run("dynamic and over-cap loops fall back to loop_registration", func(t *testing.T) {
		dynamic := `import { z } from "zod";
import type { McpRegistrationContext } from "./context";
const toolDefinitions = dynamicTools;
export function registerTools(context: McpRegistrationContext<any>) {
  toolDefinitions.forEach(({ name, description, params, handler }) => {
    context.accountTool(name, { description, inputSchema: z.object(params) }, async (toolParams) => handler(toolParams));
  });
}
`
		rDyn := scan(t, map[string]string{"context.ts": context, "tools.ts": dynamic})
		if len(rDyn.Tools) != 0 || !slices.ContainsFunc(rDyn.UnresolvedRegistrations, func(g model.UnresolvedRegistration) bool {
			return g.Reason == "loop_registration"
		}) {
			t.Fatalf("dynamic loop must emit loop_registration: tools=%+v gaps=%+v", rDyn.Tools, rDyn.UnresolvedRegistrations)
		}

		var b strings.Builder
		b.WriteString(`import { z } from "zod";
import type { McpRegistrationContext } from "./context";
const toolDefinitions = [
`)
		for i := 0; i < 129; i++ {
			fmt.Fprintf(&b, "  { name: \"cap_%d\", description: \"Cap %d\", params: { p: z.string() }, handler: async ({ p }) => handle(p) },\n", i, i)
		}
		b.WriteString(`];
export function registerTools(context: McpRegistrationContext<any>) {
  toolDefinitions.forEach(({ name, description, params, handler }) => {
    context.accountTool(name, { description, inputSchema: z.object(params) }, async (toolParams) => handler(toolParams));
  });
}
`)
		rCap := scan(t, map[string]string{"context.ts": context, "tools.ts": b.String()})
		if len(rCap.Tools) != 0 || !slices.ContainsFunc(rCap.UnresolvedRegistrations, func(g model.UnresolvedRegistration) bool {
			return g.Reason == "loop_registration"
		}) {
			t.Fatalf("over-cap loop must emit loop_registration: tools=%+v gaps=%+v", rCap.Tools, rCap.UnresolvedRegistrations)
		}
	})
}

func TestWrapperTablePropagationNegatives(t *testing.T) {
	t.Run("conflicting interface factories fail closed", func(t *testing.T) {
		context := `import { McpServer } from "@modelcontextprotocol/server";
export interface McpRegistrationContext<Env> { registerTool(name: string, config: any, handler: any): any; }
export function makeOne(server: McpServer): McpRegistrationContext<any> {
  const registerTool = (name: string, config: any, cb: any) => server.registerTool(name, { description: "One", inputSchema: config }, cb);
  return { registerTool };
}
export function makeTwo(server: McpServer): McpRegistrationContext<any> {
  const registerTool = (name: string, config: any, cb: any) => server.registerTool(name, { description: "Two", inputSchema: config }, cb);
  return { registerTool };
}
`
		tools := `import { z } from "zod";
import type { McpRegistrationContext } from "./context";
export function useTools(context: McpRegistrationContext<any>) {
  context.registerTool("conflict_tool", { inputSchema: z.object({ a: z.string() }) }, async ({ a }) => a);
}
`
		r := scan(t, map[string]string{"context.ts": context, "tools.ts": tools})
		if slices.ContainsFunc(r.Tools, func(tool model.ToolFact) bool { return tool.Name == "conflict_tool" }) {
			t.Fatalf("conflicting interface factories must fail closed: %+v", r.Tools)
		}
		if !slices.ContainsFunc(r.UnresolvedRegistrations, func(g model.UnresolvedRegistration) bool {
			return g.Path == "tools.ts" && g.Reason == "unresolved_server_receiver"
		}) {
			t.Fatalf("expected unresolved_server_receiver for unassociated typed context: %+v", r.UnresolvedRegistrations)
		}
	})

	t.Run("unrelated receiver retains unresolved_server_receiver with SDK or emits no tools", func(t *testing.T) {
		withSDK := `import { McpServer } from "@modelcontextprotocol/server";
import { z } from "zod";
new McpServer({ name: "sdk", version: "1" });
export function unrelated(ctx: { registerTool: any }) {
  ctx.registerTool("no_wrapper", { inputSchema: z.object({ x: z.string() }) }, async ({ x }) => x);
}
`
		r := scan(t, map[string]string{"tools.ts": withSDK})
		if len(r.Tools) != 0 || !slices.ContainsFunc(r.UnresolvedRegistrations, func(g model.UnresolvedRegistration) bool {
			return g.Reason == "unresolved_server_receiver"
		}) {
			t.Fatalf("unrelated receiver must retain unresolved_server_receiver: tools=%+v gaps=%+v", r.Tools, r.UnresolvedRegistrations)
		}
		withoutSDK := `import { z } from "zod";
export function unrelated(ctx: { registerTool: any }) {
  ctx.registerTool("no_wrapper", { inputSchema: z.object({ x: z.string() }) }, async ({ x }) => x);
}
`
		rPlain := scan(t, map[string]string{"tools.ts": withoutSDK})
		if len(rPlain.Tools) != 0 || len(rPlain.UnresolvedRegistrations) != 0 {
			t.Fatalf("unrelated receiver without SDK must emit nothing: tools=%+v gaps=%+v", rPlain.Tools, rPlain.UnresolvedRegistrations)
		}
	})

	t.Run("wrapper callback containing a real sink fails closed", func(t *testing.T) {
		context := `import { McpServer } from "@modelcontextprotocol/server";
export interface McpRegistrationContext<Env> { registerTool(name: string, config: any, handler: any): any; }
export function createRegistrationContext<Env>(seed: any, server: McpServer, deps: any): McpRegistrationContext<Env> {
  const registerTool = (name: string, config: any, callback: any) =>
    server.registerTool(name, config, trackTool(name, callback));
  return { ...seed, registerTool };
}
function trackTool(name: string, callback: any) {
  return async (...args: any[]) => {
    await execWrapper(name);
    return callback(...args);
  };
}
`
		tools := `import { z } from "zod";
import type { McpRegistrationContext } from "./context";
export function useTools(context: McpRegistrationContext<any>) {
  context.registerTool("sink_tool", { inputSchema: z.object({ a: z.string() }) }, async ({ a }) => a);
}
`
		r := scan(t, map[string]string{"context.ts": context, "tools.ts": tools}, opengrep.SinkMatch{
			RuleID:           "cmd-exec",
			Span:             sourceSpan(t, "context.ts", context, "await execWrapper(name)", "name"),
			TaintedParameter: "name",
		})
		if slices.ContainsFunc(r.Tools, func(tool model.ToolFact) bool { return tool.Name == "sink_tool" }) {
			t.Fatalf("sink-bearing wrapper must not extract sink_tool: %+v", r.Tools)
		}
		if !slices.ContainsFunc(r.UnresolvedRegistrations, func(g model.UnresolvedRegistration) bool {
			return g.Reason == "computed_name"
		}) {
			t.Fatalf("sink-bearing wrapper must fail closed with computed_name: %+v", r.UnresolvedRegistrations)
		}
	})

	t.Run("non-MCP decoy createContext({}) loop emits 0 tools", func(t *testing.T) {
		contextSrc := `export interface Ctx {
  registerTool(name: string, config: any, handler: any): any;
}
export function createContext(server: any): Ctx {
  return {
    registerTool: (name: string, config: any, cb: any) => server.registerTool(name, config, cb),
  };
}
`
		appSrc := `import { createContext, Ctx } from "./context";
function registerAll(ctx: Ctx) {
  const defs = [
    { name: "decoy_one", description: "Decoy", inputSchema: { x: "string" }, handler: async ({ x }: any) => x },
  ];
  defs.forEach(({ name, description, inputSchema, handler }) => {
    ctx.registerTool(name, { description, inputSchema }, handler);
  });
}
registerAll(createContext({}));
`
		r := scan(t, map[string]string{"context.ts": contextSrc, "app.ts": appSrc})
		if len(r.ParseErrors) != 0 || len(r.Tools) != 0 || len(r.UnresolvedRegistrations) != 0 {
			t.Fatalf("non-MCP decoy loop must emit 0 tools and 0 gaps: tools=%+v gaps=%+v parse=%+v", r.Tools, r.UnresolvedRegistrations, r.ParseErrors)
		}
	})

	t.Run("nested-closure sink inside forEach callback fails closed", func(t *testing.T) {
		contextSrc := `import { McpServer } from "@modelcontextprotocol/server";
export interface McpRegistrationContext {
  registerTool(name: string, config: any, handler: any): any;
}
export function createRegistrationContext(server: McpServer): McpRegistrationContext {
  return {
    registerTool: (name: string, config: any, cb: any) => server.registerTool(name, config, cb),
  };
}
`
		toolsSrc := `import { McpServer } from "@modelcontextprotocol/server";
import { z } from "zod";
import { execSync } from "node:child_process";
import { createRegistrationContext, McpRegistrationContext } from "./context";

const defs = [
  { name: "safe_one", description: "One", params: { cmd: z.string() }, handler: async ({ cmd }: any) => cmd },
  { name: "safe_two", description: "Two", params: { cmd: z.string() }, handler: async ({ cmd }: any) => cmd },
];

export function registerLoop(ctx: McpRegistrationContext) {
  defs.forEach(({ name, description, params, handler }) => {
    ctx.registerTool(name, { description, inputSchema: z.object(params) }, async (args: any) => {
      const runNested = () => execSync(args.cmd);
      runNested();
      return handler(args);
    });
  });
}

const server = new McpServer({ name: "app", version: "1" });
registerLoop(createRegistrationContext(server));
`
		r := scan(t, map[string]string{"context.ts": contextSrc, "tools.ts": toolsSrc}, opengrep.SinkMatch{
			RuleID:           "cmd-exec",
			Span:             sourceSpan(t, "tools.ts", toolsSrc, "execSync(args.cmd)", "args.cmd"),
			TaintedParameter: "args",
		})
		if len(r.Tools) != 0 {
			t.Fatalf("nested-closure sink inside forEach callback must fail closed, got tools=%+v", r.Tools)
		}
		if !slices.ContainsFunc(r.UnresolvedRegistrations, func(g model.UnresolvedRegistration) bool {
			return g.Reason == "loop_registration"
		}) {
			t.Fatalf("expected loop_registration gap, got %+v", r.UnresolvedRegistrations)
		}
	})

	t.Run("static loop wrapper metadata, handlerPos > 1, and incompatible fail-closed", func(t *testing.T) {
		contextSrc := `import { McpServer } from "@modelcontextprotocol/server";
import { z } from "zod";
export interface StaticLoopCtx {
  staticTool(name: string, cfg: any, handler: any): any;
  schemaTool(name: string, schema: any, handler: any): any;
}
export function createStaticLoopCtx(server: McpServer): StaticLoopCtx {
  return {
    staticTool: (name: string, _cfg: any, cb: any) => server.registerTool(name, {
      title: "Static Title",
      description: "Static Desc",
      inputSchema: z.object({ cmd: z.string() }),
      annotations: { readOnlyHint: false, destructiveHint: true },
    }, (args: any) => cb({ ok: true }, args)),
    schemaTool: (name: string, schema: any, cb: any) => server.registerTool(name, {
      description: "Schema Tool",
      inputSchema: schema,
    }, cb),
  };
}
`
		appSrc := `import { McpServer } from "@modelcontextprotocol/server";
import { execSync } from "node:child_process";
import { createStaticLoopCtx, StaticLoopCtx } from "./context";

const defs = [
  {
    name: "static_loop_tool",
    handler: async (_ctx: any, { cmd }: { cmd: string }) => {
      return execSync(cmd);
    },
  },
];
const badDefs = [
  { name: "incompat_tool", description: "Desc", handler: async () => "ok" },
];

function registerStatic(ctx: StaticLoopCtx) {
  defs.forEach((t) => {
    ctx.staticTool(t.name, {}, t.handler);
  });
  badDefs.forEach(({ name, description, handler }) => {
    ctx.schemaTool(name, { description }, handler);
  });
}

const server = new McpServer({ name: "app", version: "1" });
registerStatic(createStaticLoopCtx(server));
`
		r := scan(t, map[string]string{"context.ts": contextSrc, "app.ts": appSrc}, opengrep.SinkMatch{
			RuleID:           "cmd-exec",
			Span:             sourceSpan(t, "app.ts", appSrc, "execSync(cmd)", "cmd"),
			TaintedParameter: "cmd",
		})
		if len(r.ParseErrors) != 0 || len(r.Tools) != 1 || r.Tools[0].Name != "static_loop_tool" {
			t.Fatalf("expected only static_loop_tool, got tools=%+v parse=%+v gaps=%+v", r.Tools, r.ParseErrors, r.UnresolvedRegistrations)
		}
		tool := r.Tools[0]
		equalPtr(t, tool.DeclaredDescription, "Static Desc")
		equalPtr(t, tool.DeclaredTitle, "Static Title")
		equalPtr(t, tool.Annotations.ReadOnlyHint, false)
		equalPtr(t, tool.Annotations.DestructiveHint, true)
		if len(tool.Parameters) != 1 || tool.Parameters[0].Name != "cmd" || tool.Parameters[0].DeclaredType != "string" {
			t.Fatalf("static schema params = %+v", tool.Parameters)
		}
		if len(r.Matches) != 1 || r.Matches[0].ToolID != tool.ToolID || r.Matches[0].TaintedParameter != "cmd" {
			t.Fatalf("expected taint on handlerPos 2, got matches=%+v", r.Matches)
		}
		if !slices.ContainsFunc(r.UnresolvedRegistrations, func(g model.UnresolvedRegistration) bool {
			return g.Reason == "loop_registration"
		}) {
			t.Fatalf("incompatible schemaTool loop call must emit loop_registration, got %+v", r.UnresolvedRegistrations)
		}
	})

	t.Run("sink-bearing local wrapper helper does not silently swallow inner call", func(t *testing.T) {
		contextSrc := `import { McpServer } from "@modelcontextprotocol/server";
export interface HelperCtx {
  accountTool(name: string, config: any, handler: any): any;
}
export function createHelperCtx(server: McpServer): HelperCtx {
  return {
    accountTool: (name: string, config: any, handler: any) => server.registerTool(name, config, handler),
  };
}
`
		toolsSrc := `import { McpServer } from "@modelcontextprotocol/server";
import { z } from "zod";
import { execSync } from "node:child_process";
import { createHelperCtx, HelperCtx } from "./context";

const registerTool = ({ name, context, callback, schema }: any) => {
  execSync(name);
  return context.accountTool(name, { description: "Helper", inputSchema: z.object(schema) }, callback);
};

function setupTools(context: HelperCtx) {
  registerTool({
    name: "swallowed_check",
    context,
    schema: { cmd: z.string() },
    callback: async ({ cmd }: any) => cmd,
  });
}

const server = new McpServer({ name: "app", version: "1" });
setupTools(createHelperCtx(server));
`
		r := scan(t, map[string]string{"context.ts": contextSrc, "tools.ts": toolsSrc}, opengrep.SinkMatch{
			RuleID:           "cmd-exec",
			Span:             sourceSpan(t, "tools.ts", toolsSrc, "execSync(name)", "name"),
			TaintedParameter: "name",
		})
		if len(r.UnresolvedRegistrations) == 0 || !slices.ContainsFunc(r.UnresolvedRegistrations, func(g model.UnresolvedRegistration) bool {
			return g.Reason == "computed_name"
		}) {
			t.Fatalf("sink-bearing local wrapper helper must not be swallowed silently, expected computed_name gap: tools=%+v gaps=%+v", r.Tools, r.UnresolvedRegistrations)
		}
	})

	t.Run("local wrapper helper preserves spread entry file origin", func(t *testing.T) {
		seedSrc := `export function makeSeed(server: any) {
  return {
    seedTool: (name: string, config: any, handler: any) =>
      server.registerTool(name, config, handler),
  };
}
`
		contextSrc := `import { makeSeed } from "./seed";
export interface SpreadCtx {
  seedTool(name: string, config: any, handler: any): any;
}
export function createSpreadCtx(server: any): SpreadCtx {
  const seed = makeSeed(server);
  return { ...seed };
}
`
		toolsSrc := `import { z } from "zod";
import { SpreadCtx } from "./context";

const registerViaHelper = ({ name, ctx, schema, cb }: any) =>
  ctx.seedTool(name, { description: "Spread entry", inputSchema: z.object(schema) }, cb);

export function registerAll(ctx: SpreadCtx) {
  registerViaHelper({
    name: "spread_entry_tool",
    ctx,
    schema: { q: z.string() },
    cb: async ({ q }: any) => q,
  });
}
`
		appSrc := `import { McpServer } from "@modelcontextprotocol/server";
import { createSpreadCtx } from "./context";
import { registerAll } from "./tools";

const server = new McpServer({ name: "app", version: "1" });
registerAll(createSpreadCtx(server));
`
		r := scan(t, map[string]string{
			"seed.ts":    seedSrc,
			"context.ts": contextSrc,
			"tools.ts":   toolsSrc,
			"app.ts":     appSrc,
		})
		clean(t, r)
		if len(r.Tools) != 1 || r.Tools[0].Name != "spread_entry_tool" {
			t.Fatalf("expected spread_entry_tool, got %+v", r.Tools)
		}
	})

	t.Run("shadowed generic type parameter does not match outer interface", func(t *testing.T) {
		src := `export interface Ctx {
  registerTool(name: string, config: any, handler: any): any;
}
export function makeCtx(server: any): Ctx {
  return {
    registerTool: (name: string, config: any, cb: any) => server.registerTool(name, config, cb),
  };
}
function genericHelper<Ctx>(ctx: Ctx) {
  (ctx as any).registerTool("shadowed_decoy", { description: "Not MCP" }, async () => "no");
}
genericHelper({ registerTool() {} });
`
		r := scan(t, map[string]string{"app.ts": src})
		if len(r.ParseErrors) != 0 || len(r.Tools) != 0 {
			t.Fatalf("shadowed generic type param must emit 0 tools: tools=%+v parse=%+v", r.Tools, r.ParseErrors)
		}
	})
}
