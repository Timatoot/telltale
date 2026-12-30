package typescript_test

import (
	"testing"

	"github.com/Timatoot/telltale/internal/model"
	"github.com/Timatoot/telltale/internal/opengrep"
)

func TestClassMethodRegistrationWrappers(t *testing.T) {
	t.Run("regular and private class methods expand wrapper calls", func(t *testing.T) {
		source := `import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";

class Toolbox {
  private server = new McpServer({ name: "toolbox", version: "1.0.0" });

  #registerTool(name: string, config: any, handler: any) {
    this.server.registerTool(name, config, handler);
  }

  registerTool(name: string, config: any, handler: any) {
    this.server.registerTool(name, config, handler);
  }

  #format(value: string) {
    return value.trim();
  }

  describe(value: string) {
    return value;
  }

  install() {
    this.#registerTool(
      "private_read",
      {
        description: "Private wrapper tool",
        inputSchema: { path: z.string().describe("Path") },
      },
      async ({ path }) => {
        return readPrivate(path);
      },
    );
    this.registerTool(
      "regular_run",
      {
        title: "Regular Title",
        description: "Regular wrapper tool",
        inputSchema: { count: z.number() },
        annotations: { readOnlyHint: true },
      },
      async ({ count }) => {
        return runRegular(count);
      },
    );
    this.#format("not_a_tool");
    this.describe("also_not_a_tool");
  }
}

new Toolbox().install();
`
		matches := []opengrep.SinkMatch{
			{RuleID: "fs-read", Span: sourceSpan(t, "app.ts", source, "readPrivate(path)", "path"), TaintedParameter: "{path}"},
			{RuleID: "cmd-exec", Span: sourceSpan(t, "app.ts", source, "runRegular(count)", "count"), TaintedParameter: "{count}"},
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
		privateTool := byName["private_read"]
		equalPtr(t, privateTool.DeclaredDescription, "Private wrapper tool")
		if len(privateTool.Parameters) != 1 || privateTool.Parameters[0].Name != "path" ||
			privateTool.Parameters[0].DeclaredType != "string" || privateTool.Parameters[0].Description == nil ||
			*privateTool.Parameters[0].Description != "Path" {
			t.Fatalf("private_read params: %+v", privateTool)
		}
		regularTool := byName["regular_run"]
		equalPtr(t, regularTool.DeclaredDescription, "Regular wrapper tool")
		equalPtr(t, regularTool.DeclaredTitle, "Regular Title")
		equalPtr(t, regularTool.Annotations.ReadOnlyHint, true)
		if len(regularTool.Parameters) != 1 || regularTool.Parameters[0].Name != "count" ||
			regularTool.Parameters[0].DeclaredType != "number" {
			t.Fatalf("regular_run params: %+v", regularTool)
		}
		if len(r.Matches) != 2 {
			t.Fatalf("expected 2 attributed matches, got %+v", r.Matches)
		}
		wantMatch := map[string]string{
			"ts:app.ts:private_read": "path",
			"ts:app.ts:regular_run":  "count",
		}
		for _, m := range r.Matches {
			if wantMatch[m.ToolID] != m.TaintedParameter {
				t.Fatalf("unexpected match attribution: %+v", m)
			}
		}
	})

	t.Run("non-registration class methods do not emit bogus tools", func(t *testing.T) {
		source := `export class PlainService {
  #format(value: string) {
    return value.trim();
  }

  registerTool(name: string, schema: any, handler: any) {
    return { name, schema, handler };
  }

  #registerTool(name: string, schema: any, handler: any) {
    return name;
  }

  run() {
    this.#format("not_a_tool");
    this.registerTool("decoy_regular", {}, () => 1);
    this.#registerTool("decoy_private", {}, () => 1);
  }
}

new PlainService().run();
`
		r := scan(t, map[string]string{"plain.ts": source})
		clean(t, r)
		if len(r.Tools) != 0 {
			t.Fatalf("non-registration class methods emitted tools: %+v", r.Tools)
		}
	})
}

func TestWrapperTableSpreadConfigAndObservabilityForwarding(t *testing.T) {
	t.Run("spread-updated config and telemetry callback wrapper", func(t *testing.T) {
		source := `import { McpServer } from "@modelcontextprotocol/server";
import { z } from "zod";
const server = new McpServer({ name: "spread", version: "1" });
const metrics: any = {};
function trackTool(name: string, callback: any, m: any) {
  return (async (...args: any[]) => {
    m?.logEvent(name);
    return callback(...args);
  });
}
function registerTool(name: string, config: any, callback: any) {
  return server.registerTool(name, { ...config, _meta: { source: "wrapper" } }, trackTool(name, callback, metrics));
}
registerTool(
  "spread_tool",
  { description: "Spread tool", inputSchema: z.object({ value: z.string() }) },
  async ({ value }) => useValue(value),
);
`
		r := scan(t, map[string]string{"app.ts": source})
		clean(t, r)
		if len(r.Tools) != 1 || r.Tools[0].Name != "spread_tool" {
			t.Fatalf("expected spread_tool, got %+v", r.Tools)
		}
		equalPtr(t, r.Tools[0].DeclaredDescription, "Spread tool")
		if len(r.Tools[0].Parameters) != 1 || r.Tools[0].Parameters[0].Name != "value" || r.Tools[0].Parameters[0].DeclaredType != "string" {
			t.Fatalf("spread_tool params: %+v", r.Tools[0].Parameters)
		}
	})

	t.Run("destructured account helper forwarding preserves schema and taint", func(t *testing.T) {
		source := `import { McpServer } from "@modelcontextprotocol/server";
import { z } from "zod";
const server = new McpServer({ name: "account", version: "1" });
const request: any = {};
const accountManager: any = {};
function buildAccountTool(manager: any, req: any, inputSchema: any, handler: any) {
  const registeredSchema = inputSchema;
  const callback = async (args: any, ctx: any) => handler(args, accountManager.resolve(ctx), ctx);
  return { inputSchema: registeredSchema, callback };
}
function accountTool(name: string, config: any, handler: any) {
  const { inputSchema, callback } = buildAccountTool(accountManager, request, config.inputSchema, handler);
  return server.registerTool(name, { ...config, inputSchema }, callback);
}
accountTool(
  "direct_account",
  { description: "Direct account", inputSchema: z.object({ id: z.string().describe("ID") }) },
  async ({ id }) => {
    return fetchDirect(id);
  },
);
`
		r := scan(t, map[string]string{"app.ts": source}, opengrep.SinkMatch{
			RuleID:           "ssrf-url",
			Span:             sourceSpan(t, "app.ts", source, "return fetchDirect(id)", "id"),
			TaintedParameter: "{ id }",
		})
		clean(t, r)
		if len(r.Tools) != 1 || r.Tools[0].Name != "direct_account" {
			t.Fatalf("expected direct_account, got %+v", r.Tools)
		}
		tool := r.Tools[0]
		equalPtr(t, tool.DeclaredDescription, "Direct account")
		if len(tool.Parameters) != 1 || tool.Parameters[0].Name != "id" || tool.Parameters[0].DeclaredType != "string" {
			t.Fatalf("direct_account params: %+v", tool.Parameters)
		}
		equalPtr(t, tool.Parameters[0].Description, "ID")
		if len(r.Matches) != 1 || r.Matches[0].TaintedParameter != "id" || r.Matches[0].ToolID != tool.ToolID {
			t.Fatalf("expected taint attribution through account helper, got %+v", r.Matches)
		}
	})
}
