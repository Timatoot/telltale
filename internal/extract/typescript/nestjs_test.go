package typescript_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/Timatoot/telltale/internal/extract/facts"
	"github.com/Timatoot/telltale/internal/model"
	"github.com/Timatoot/telltale/internal/opengrep"
	"github.com/Timatoot/telltale/internal/rules"
)

func nestTool(t *testing.T, tools []model.ToolFact, name string) model.ToolFact {
	t.Helper()
	for _, tool := range tools {
		if tool.Name == name {
			return tool
		}
	}
	t.Fatalf("missing tool %q in %+v", name, tools)
	return model.ToolFact{}
}

func TestNestJSMCPDecoratorExtraction(t *testing.T) {
	t.Run("exported class decorator and tool metadata", func(t *testing.T) {
		const src = `import { McpController, Tool, Payload } from "@rekog/mcp-nest";
import { z } from "zod";
@McpController()
export class SyncTool {
  @Tool({
    name: "sync",
    description: "Sync notes",
    parameters: z.object({
      cmd: z.string().describe("Command"),
      force: z.boolean().optional(),
    }),
    outputSchema: z.object({ ok: z.boolean() }),
    annotations: { readOnlyHint: false, destructiveHint: true, openWorldHint: false },
  })
  async sync(@Payload() args: { cmd: string; force?: boolean }) {
    return args.cmd;
  }
}`
		r := scan(t, map[string]string{"sync.controller.ts": src})
		clean(t, r)
		if len(r.Tools) != 1 || len(r.Resources) != 0 {
			t.Fatalf("unexpected surfaces: %+v", r)
		}
		tool := r.Tools[0]
		if tool.ToolID != "ts:sync.controller.ts:sync" || tool.DeclaredDescription == nil || *tool.DeclaredDescription != "Sync notes" ||
			tool.DeclarationLocation.StartLine != lineOf(t, src, "@Tool({") ||
			tool.SourceLocation.StartLine != lineOf(t, src, "async sync") {
			t.Fatalf("tool = %+v", tool)
		}
		if len(tool.Parameters) != 2 || tool.Parameters[0].Name != "cmd" || tool.Parameters[0].DeclaredType != "string" ||
			tool.Parameters[0].Description == nil || *tool.Parameters[0].Description != "Command" ||
			tool.Parameters[1].Name != "force" || tool.Parameters[1].DeclaredType != "boolean" {
			t.Fatalf("parameters = %+v", tool.Parameters)
		}
		equalPtr(t, tool.Annotations.ReadOnlyHint, false)
		equalPtr(t, tool.Annotations.DestructiveHint, true)
		equalPtr(t, tool.Annotations.OpenWorldHint, false)
	})

	t.Run("non-exported class decorator", func(t *testing.T) {
		const src = `import { McpController, Tool } from "@rekog/mcp-nest";
@McpController()
class InternalTool {
  @Tool({ name: "internal", description: "Internal" })
  run() {}
}`
		r := scan(t, map[string]string{"internal.ts": src})
		clean(t, r)
		if len(r.Tools) != 1 || r.Tools[0].Name != "internal" ||
			r.Tools[0].SourceLocation.StartLine != lineOf(t, src, "run()") {
			t.Fatalf("tools = %+v", r.Tools)
		}
	})

	t.Run("multiple methods and comments between decorator and method", func(t *testing.T) {
		const src = `import { McpController, Tool } from "@rekog/mcp-nest";
@McpController()
export class MultiTool {
  @Tool({ name: "first", description: "First" })
  /** JSDoc between decorator and method. */
  async one() {}

  @Tool({ name: "second", description: "Second" })
  // Line comment between decorator and method.
  async two() {}

  @Other()
  @Tool({ name: "third", description: "Third" })
  async three() {}
}`
		r := scan(t, map[string]string{"multi.ts": src})
		clean(t, r)
		if len(r.Tools) != 3 {
			t.Fatalf("tools = %+v", r.Tools)
		}
		for _, tc := range []struct {
			name, method string
		}{
			{"first", "async one()"},
			{"second", "async two()"},
			{"third", "async three()"},
		} {
			tool := nestTool(t, r.Tools, tc.name)
			if tool.DeclaredDescription == nil || *tool.DeclaredDescription != strings.ToUpper(tc.name[:1])+tc.name[1:] ||
				tool.SourceLocation.StartLine != lineOf(t, src, tc.method) {
				t.Fatalf("%s tool = %+v", tc.name, tool)
			}
		}
	})

	t.Run("fallback method name and const expressions", func(t *testing.T) {
		const src = `import { McpController, Tool } from "@rekog/mcp-nest";
import { z } from "zod";
const TOOL_NAME = "const_named";
const TOOL_DESCRIPTION = "From const";
@McpController()
export class Constants {
  @Tool({ name: TOOL_NAME, description: TOOL_DESCRIPTION, parameters: z.object({ q: z.string() }) })
  async anything() {}

  @Tool({ description: "Fallback description" })
  async fallback_name() {}
}`
		r := scan(t, map[string]string{"const.ts": src})
		clean(t, r)
		if len(r.Tools) != 2 {
			t.Fatalf("tools = %+v", r.Tools)
		}
		named := nestTool(t, r.Tools, "const_named")
		if named.DeclaredDescription == nil || *named.DeclaredDescription != "From const" || len(named.Parameters) != 1 ||
			named.Parameters[0].Name != "q" {
			t.Fatalf("const_named = %+v", named)
		}
		fallback := nestTool(t, r.Tools, "fallback_name")
		if fallback.DeclaredDescription == nil || *fallback.DeclaredDescription != "Fallback description" {
			t.Fatalf("fallback = %+v", fallback)
		}
	})

	t.Run("aliased decorator imports", func(t *testing.T) {
		const src = `import { McpController as Controller, Tool as McpTool, Payload as Body } from "@rekog/mcp-nest";
import { z } from "zod";
@Controller()
export class Aliased {
  @McpTool({ name: "aliased", description: "Aliased", parameters: z.object({ query: z.string() }) })
  async search(@Body() args: { query: string }) {
    return execSync(args.query);
  }
}`
		hit := opengrep.SinkMatch{
			RuleID:           "cmd-exec",
			Span:             sourceSpan(t, "aliased.ts", src, "execSync(args.query)", "args.query"),
			TaintedParameter: "args",
		}
		r := scan(t, map[string]string{"aliased.ts": src}, hit)
		clean(t, r)
		if len(r.Tools) != 1 || r.Tools[0].Name != "aliased" || len(r.Tools[0].Parameters) != 1 ||
			len(r.Matches) != 1 || r.Matches[0].ToolID != r.Tools[0].ToolID || r.Matches[0].TaintedParameter != "query" {
			t.Fatalf("tools=%+v matches=%+v", r.Tools, r.Matches)
		}
	})

	t.Run("namespace import", func(t *testing.T) {
		const src = `import * as mcp from "@rekog/mcp-nest";
@mcp.McpController()
export class Namespaced {
  @mcp.Tool({ name: "namespaced", description: "Namespaced" })
  async run(@mcp.Payload() args: unknown) {}
}`
		r := scan(t, map[string]string{"namespace.ts": src})
		clean(t, r)
		if len(r.Tools) != 1 || r.Tools[0].Name != "namespaced" {
			t.Fatalf("tools = %+v", r.Tools)
		}
	})

	t.Run("cross-file zod parameters", func(t *testing.T) {
		const schemaSrc = `import { z } from "zod";
export const SyncParams = z.object({
  path: z.string().describe("Path to sync"),
  force: z.boolean().optional(),
});`
		const controllerSrc = `import { McpController, Tool, Payload } from "@rekog/mcp-nest";
import { SyncParams } from "./schema";
@McpController()
export class CrossFile {
  @Tool({ name: "cross", description: "Cross-file schema", parameters: SyncParams })
  async sync(@Payload() args: { path: string; force?: boolean }) {}
}`
		r := scan(t, map[string]string{"schema.ts": schemaSrc, "controller.ts": controllerSrc})
		clean(t, r)
		if len(r.Tools) != 1 || r.Tools[0].Name != "cross" || len(r.Tools[0].Parameters) != 2 {
			t.Fatalf("tools = %+v", r.Tools)
		}
		params := r.Tools[0].Parameters
		if params[0].Name != "force" || params[0].DeclaredType != "boolean" ||
			params[1].Name != "path" || params[1].DeclaredType != "string" ||
			params[1].Description == nil || *params[1].Description != "Path to sync" {
			t.Fatalf("parameters = %+v", params)
		}
	})

	t.Run("resource decorator", func(t *testing.T) {
		const src = `import { McpController, Resource, Payload } from "@rekog/mcp-nest";
@McpController()
export class ResourceTool {
  @Resource({ name: "note", uri: "note://{id}", description: "Read note", mimeType: "text/plain" })
  async read(@Payload() args: { id: string }) {
    return args.id;
  }
}`
		r := scan(t, map[string]string{"resource.ts": src})
		clean(t, r)
		if len(r.Tools) != 0 || len(r.Resources) != 1 {
			t.Fatalf("surfaces = %+v", r)
		}
		res := r.Resources[0]
		if res.Name != "note" || res.URITemplate != "note://{id}" || !slices.Equal(res.Parameters, []string{"id"}) ||
			res.SourceLocation == nil || res.SourceLocation.StartLine != lineOf(t, src, "async read") {
			t.Fatalf("resource = %+v", res)
		}
	})
}

func TestNestJSPayloadPositionAndTaint(t *testing.T) {
	for _, tc := range []struct {
		name      string
		signature string
	}{
		{"payload first parameter", `@Payload() args: { cmd: string }`},
		{"payload second parameter", `@Other() ctx: unknown, @Payload() args: { cmd: string }`},
		{"implicit single parameter", `args: { cmd: string }`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			src := `import { McpController, Tool, Payload } from "@rekog/mcp-nest";
import { z } from "zod";
import { execSync } from "node:child_process";
@McpController()
export class PayloadTool {
  @Tool({ name: "run", description: "Run", parameters: z.object({ cmd: z.string() }) })
  async run(` + tc.signature + `) {
    return execSync(args.cmd);
  }
}`
			hit := opengrep.SinkMatch{
				RuleID:           "cmd-exec",
				Span:             sourceSpan(t, "payload.ts", src, "execSync(args.cmd)", "args.cmd"),
				TaintedParameter: "args",
			}
			r := scan(t, map[string]string{"payload.ts": src}, hit)
			clean(t, r)
			if len(r.Tools) != 1 || len(r.Matches) != 1 {
				t.Fatalf("tools=%+v matches=%+v", r.Tools, r.Matches)
			}
			m := r.Matches[0]
			if m.ToolID != r.Tools[0].ToolID || m.TaintedParameter != "cmd" || m.HandlerSpan != *r.Tools[0].SourceLocation {
				t.Fatalf("tool=%+v match=%+v", r.Tools[0], m)
			}
			if got := findingsByRuleID(rules.Evaluate(r.Tools, r.Matches, false).Findings, "CMD-INJECTION"); len(got) != 1 {
				t.Fatalf("CMD-INJECTION findings = %+v", got)
			}
		})
	}
}

func TestNestJSInjectedClientTaint(t *testing.T) {
	t.Run("direct invoke call sink", func(t *testing.T) {
		const src = `import { McpController, Tool, Payload } from "@rekog/mcp-nest";
import { z } from "zod";
class Client {
  invoke(cmd: string) { return cmd; }
}
@McpController()
export class DirectTool {
  constructor(private readonly client: Client) {}
  @Tool({ name: "direct", description: "Direct", parameters: z.object({ cmd: z.string() }) })
  async run(@Payload() args: { cmd: string }) {
    return this.client.invoke(args.cmd);
  }
}`
		hit := opengrep.SinkMatch{
			RuleID:           "cmd-exec",
			Span:             sourceSpan(t, "direct.ts", src, "this.client.invoke(args.cmd)", "args.cmd"),
			TaintedParameter: "args",
		}
		r := scan(t, map[string]string{"direct.ts": src}, hit)
		clean(t, r)
		if len(r.Tools) != 1 || len(r.Matches) != 1 || r.Matches[0].TaintedParameter != "cmd" {
			t.Fatalf("tools=%+v matches=%+v", r.Tools, r.Matches)
		}
		findings := rules.Evaluate(r.Tools, r.Matches, false).Findings
		if len(findingsByRuleID(findings, "CMD-INJECTION")) != 1 {
			t.Fatalf("findings = %+v", findings)
		}
	})

	t.Run("constructor-injected client call chain", func(t *testing.T) {
		const src = `import { McpController, Tool, Payload } from "@rekog/mcp-nest";
import { z } from "zod";
import { execSync } from "node:child_process";
class AnkiClient {
  constructor(private readonly baseUrl: string) {}
  invoke(cmd: string) {
    return execSync(cmd);
  }
  request(url: string) {
    return fetch(url);
  }
}
@McpController()
export class SyncTool {
  constructor(private readonly ankiClient: AnkiClient) {}
  @Tool({ name: "run_cmd", description: "Run a command", parameters: z.object({ cmd: z.string() }) })
  async runCmd(@Payload() args: { cmd: string }) {
    return this.ankiClient.invoke(args.cmd);
  }
  @Tool({ name: "fetch_url", description: "Fetch a URL", parameters: z.object({ url: z.string() }) })
  async fetchUrl(@Payload() args: { url: string }) {
    return this.ankiClient.request(args.url);
  }
}`
		hits := []opengrep.SinkMatch{
			{
				RuleID:           "cmd-exec",
				Span:             sourceSpan(t, "anki.ts", src, "execSync(cmd)", "cmd"),
				TaintedParameter: "cmd",
			},
			{
				RuleID:           "ssrf-url",
				Span:             sourceSpan(t, "anki.ts", src, "fetch(url)", "url"),
				TaintedParameter: "url",
			},
		}
		r := scan(t, map[string]string{"anki.ts": src}, hits...)
		clean(t, r)
		if len(r.Tools) != 2 || len(r.Matches) != 2 {
			t.Fatalf("tools=%+v matches=%+v", r.Tools, r.Matches)
		}
		cmdTool := nestTool(t, r.Tools, "run_cmd")
		urlTool := nestTool(t, r.Tools, "fetch_url")
		matched := map[string]opengrep.SinkMatch{}
		for _, m := range r.Matches {
			matched[m.ToolID] = m
		}
		cmdMatch, ok := matched[cmdTool.ToolID]
		if !ok || cmdMatch.TaintedParameter != "cmd" ||
			!slices.ContainsFunc(cmdMatch.CallChain, func(s string) bool { return strings.Contains(s, "AnkiClient.invoke") }) {
			t.Fatalf("cmd match = %+v", cmdMatch)
		}
		urlMatch, ok := matched[urlTool.ToolID]
		if !ok || urlMatch.TaintedParameter != "url" ||
			!slices.ContainsFunc(urlMatch.CallChain, func(s string) bool { return strings.Contains(s, "AnkiClient.request") }) {
			t.Fatalf("url match = %+v", urlMatch)
		}
		findings := rules.Evaluate(r.Tools, r.Matches, false).Findings
		if len(findingsByRuleID(findings, "CMD-INJECTION")) != 1 ||
			len(findingsByRuleID(findings, "SSRF-UNRESTRICTED-URL")) != 1 {
			t.Fatalf("findings = %+v", findings)
		}
	})
}

func TestNestJSNegativeControls(t *testing.T) {
	t.Run("plain nestjs http controller emits no tools", func(t *testing.T) {
		const src = `import { Controller, Get } from "@nestjs/common";
@Controller("items")
export class HttpCtrl {
  @Get()
  list() { return []; }
}`
		r := scan(t, map[string]string{"http.controller.ts": src})
		if len(r.ParseErrors)+len(r.Tools)+len(r.Resources) != 0 || len(r.MCPIndicators) != 0 {
			t.Fatalf("unexpected extraction: %+v", r)
		}
	})

	t.Run("non rekog Tool decorator emits no tools", func(t *testing.T) {
		const src = `import { Tool } from "custom-decorators";
export class FakeTool {
  @Tool({ name: "fake", description: "Fake" })
  run() {}
}`
		r := scan(t, map[string]string{"fake.ts": src})
		if len(r.Tools)+len(r.Resources) != 0 {
			t.Fatalf("unexpected surfaces: %+v", r)
		}
	})

	t.Run("rekog import without matching decorator symbol emits no tools", func(t *testing.T) {
		const src = `import { McpController } from "@rekog/mcp-nest";
function Tool() { return () => undefined; }
@McpController()
export class LocalDecorator {
  @Tool()
  run() {}
}`
		r := scan(t, map[string]string{"local.ts": src})
		if len(r.Tools)+len(r.Resources) != 0 {
			t.Fatalf("unexpected surfaces: %+v", r)
		}
	})

	t.Run("zero tool rekog file extracts prompt without false gaps", func(t *testing.T) {
		const src = `import { McpController, Prompt, Payload } from "@rekog/mcp-nest";
@McpController()
export class PromptOnly {
  @Prompt({ name: "summary", description: "Summary prompt" })
  summary(@Payload() args: unknown) {}
}`
		r := scan(t, map[string]string{"prompt.ts": src})
		if len(r.Tools) != 0 || len(r.Resources) != 0 || len(r.ParseErrors) != 0 {
			t.Fatalf("unexpected extraction: %+v", r)
		}
		if len(r.Prompts) != 1 || r.Prompts[0].Name != "summary" ||
			r.Prompts[0].DeclaredDescription == nil || *r.Prompts[0].DeclaredDescription != "Summary prompt" ||
			r.Prompts[0].SourceLocation == nil || r.Prompts[0].SourceLocation.StartLine != lineOf(t, src, "summary(@Payload()") {
			t.Fatalf("prompts = %+v", r.Prompts)
		}
		noTools, unsupported := false, false
		for _, ind := range r.MCPIndicators {
			switch ind.Registration.Reason {
			case facts.MCPNoTools:
				noTools = true
			case facts.MCPUnsupportedFramework:
				if ind.Key == "@rekog/mcp-nest" {
					unsupported = true
				}
			}
		}
		if noTools || unsupported {
			t.Fatalf("indicators = %+v", r.MCPIndicators)
		}
	})

	t.Run("decorator resets across non-method class members", func(t *testing.T) {
		const src = `import { McpController, Tool } from "@rekog/mcp-nest";
@McpController()
export class ResetTool {
  @Tool({ name: "orphan", description: "Orphan" })
  field = 1;
  run() {}
}`
		r := scan(t, map[string]string{"reset.ts": src})
		if len(r.Tools)+len(r.Resources) != 0 {
			t.Fatalf("unexpected surfaces: %+v", r)
		}
	})

	t.Run("resource payload position and abstract controller class", func(t *testing.T) {
		const src = `import { McpController, Tool, Resource, Payload } from "@rekog/mcp-nest";
import { z } from "zod";
import { readFileSync } from "node:fs";
import { execSync } from "node:child_process";

@McpController()
export abstract class BaseController {
  @Tool({ name: "abs_tool", description: "Abstract tool", parameters: z.object({ cmd: z.string() }) })
  async run(@Payload() args: { cmd: string }) {
    return execSync(args.cmd);
  }

  @Resource({ name: "abs_res", uri: "file://{path}" })
  async read(_ctx: unknown, @Payload() args: { path: string }) {
    return readFileSync(args.path);
  }
}`
		r := scan(t, map[string]string{"base.controller.ts": src},
			opengrep.SinkMatch{
				RuleID:           "cmd-exec",
				TaintedParameter: "args",
				Span:             sourceSpan(t, "base.controller.ts", src, "execSync(args.cmd)", "args.cmd"),
			},
			opengrep.SinkMatch{
				RuleID:           "fs-read",
				TaintedParameter: "args",
				Span:             sourceSpan(t, "base.controller.ts", src, "readFileSync(args.path)", "args.path"),
			},
		)
		clean(t, r)
		if len(r.Tools) != 1 || r.Tools[0].Name != "abs_tool" || len(r.Resources) != 1 || r.Resources[0].Name != "abs_res" {
			t.Fatalf("tools=%+v resources=%+v", r.Tools, r.Resources)
		}
		if len(r.Matches) != 2 {
			t.Fatalf("expected matches on both abstract tool and resource, got %+v", r.Matches)
		}
		var hasToolMatch, hasResMatch bool
		for _, m := range r.Matches {
			switch m.SurfaceID {
			case r.Tools[0].ToolID:
				if m.TaintedParameter == "cmd" {
					hasToolMatch = true
				}
			case r.Resources[0].ResourceID:
				if m.TaintedParameter == "path" {
					hasResMatch = true
				}
			}
		}
		if !hasToolMatch || !hasResMatch {
			t.Fatalf("unexpected matches: %+v", r.Matches)
		}
	})
}
