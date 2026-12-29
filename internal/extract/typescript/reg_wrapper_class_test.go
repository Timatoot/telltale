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
