package typescript_test

import (
	"slices"
	"strings"
	"testing"
)

func TestSDKV2Registrations(t *testing.T) {
	for _, pkg := range []string{"@modelcontextprotocol/server", "@modelcontextprotocol/server/mcp"} {
		r := scan(t, map[string]string{
			"app.ts": `import { McpServer } from "` + pkg + `";
import { install } from "./tools.js";
import { z } from "zod";
const server = new McpServer({name:"local",version:"1"});
server.registerTool("wrapped", {inputSchema:z.object({value:z.string()})}, async ({value}) => value);
install(server);`,
			"tools.ts": `import {z} from "zod";
export function install(server) {
server.registerTool("raw", {inputSchema:{value:z.string()}}, async ({value}) => value);
}`,
		})
		if len(r.ParseErrors) != 0 || len(r.UnresolvedRegistrations) != 0 || len(r.Tools) != 2 {
			t.Fatalf("%s: %+v", pkg, r)
		}
		gotTools := map[string]bool{}
		for _, tool := range r.Tools {
			gotTools[tool.Name] = true
			if len(tool.Parameters) != 1 || tool.Parameters[0].Name != "value" || tool.SourceLocation == nil {
				t.Fatalf("%s: unexpected tool details %+v", pkg, tool)
			}
		}
		if !gotTools["wrapped"] || !gotTools["raw"] {
			t.Fatalf("%s: unexpected tool names %+v", pkg, r.Tools)
		}
	}
}

func TestSDKV2UnresolvedModularReceiver(t *testing.T) {
	r := scan(t, map[string]string{
		"app.ts":   `import { McpServer } from "@modelcontextprotocol/server"; new McpServer({name:"local",version:"1"});`,
		"tools.ts": `export function install(server) { server.registerTool("unlinked", {}, async () => "ok"); }`,
	})
	if len(r.ParseErrors) != 0 || len(r.Tools) != 0 || len(r.UnresolvedRegistrations) != 1 ||
		r.UnresolvedRegistrations[0].Path != "tools.ts" || r.UnresolvedRegistrations[0].Reason != "unresolved_server_receiver" {
		t.Fatalf("unlinked registration must retain an unresolved_server_receiver gap: %+v", r)
	}
}

func TestSDKV2Transports(t *testing.T) {
	for _, tc := range []struct{ pkg, ctor, kind string }{
		{"@modelcontextprotocol/server/stdio", "StdioServerTransport", "stdio"},
		{"@modelcontextprotocol/node", "NodeStreamableHTTPServerTransport", "streamable_http"},
		{"@modelcontextprotocol/server", "WebStandardStreamableHTTPServerTransport", "streamable_http"},
	} {
		r := scan(t, map[string]string{"app.ts": `import {` + tc.ctor + ` as Transport} from "` + tc.pkg + `"; new Transport({});`})
		if len(r.ParseErrors) != 0 || len(r.Transports) != 1 || r.Transports[0].Kind != tc.kind {
			t.Fatalf("%s: %+v", tc.ctor, r)
		}
	}
}

func TestSDKV2HTTPHandlerAdapter(t *testing.T) {
	r := scan(t, map[string]string{"app.ts": `
import express from "express";
import {createMcpHandler, McpServer} from "@modelcontextprotocol/server";
import {toNodeHandler} from "@modelcontextprotocol/node";
const handler = createMcpHandler(() => new McpServer({name:"local",version:"1"}));
const app = express();
app.all("/mcp", toNodeHandler(handler));
app.listen(3000,"127.0.0.1");`})
	if len(r.ParseErrors) != 0 || len(r.Transports) != 1 || r.Transports[0].Kind != "streamable_http" ||
		r.Transports[0].BindHost == nil || *r.Transports[0].BindHost != "127.0.0.1" {
		t.Fatalf("handler must inherit its streamable_http listener: %+v", r)
	}
}

func TestSDKV2ServeStdio(t *testing.T) {
	t.Run("positive", func(t *testing.T) {
		for _, src := range []string{
			`import { serveStdio } from "@modelcontextprotocol/server/stdio";
import { McpServer } from "@modelcontextprotocol/server";
serveStdio(() => new McpServer({name:"local",version:"1"}));`,
			`import { serveStdio as runStdio } from "@modelcontextprotocol/server";
runStdio(() => ({}));`,
		} {
			r := scan(t, map[string]string{"app.ts": src})
			if len(r.ParseErrors) != 0 || len(r.Transports) != 1 || r.Transports[0].Kind != "stdio" {
				t.Fatalf("serveStdio must emit one stdio transport: %+v", r)
			}
		}
	})

	t.Run("negative", func(t *testing.T) {
		r := scan(t, map[string]string{"app.ts": `
function serveStdio(factory: any) { return factory(); }
serveStdio(() => ({}));`})
		if len(r.ParseErrors) != 0 || len(r.Transports) != 0 {
			t.Fatalf("local serveStdio must not emit a transport: %+v", r)
		}
	})
}

func TestSDKV2ExpressPackage(t *testing.T) {
	t.Run("aliased app factory, mount prefixes, and bearer auth", func(t *testing.T) {
		r := scan(t, map[string]string{"app.ts": `
import { createMcpExpressApp as makeApp, requireBearerAuth as bearerAuth } from "@modelcontextprotocol/express";
import { createMcpHandler, McpServer } from "@modelcontextprotocol/server";
import { toNodeHandler } from "@modelcontextprotocol/node";
const verifier = { verifyAccessToken: async (token: string) => ({ token }) };
const handler = createMcpHandler(() => new McpServer({ name: "local", version: "1" }));
const app = makeApp();
app.use("/mcp", bearerAuth({ verifier }));
app.all("/mcp/v1", toNodeHandler(handler));
app.listen(3000);`})
		clean(t, r)
		if len(r.Transports) != 1 {
			t.Fatalf("unexpected transports: %+v", r)
		}
		tr := r.Transports[0]
		if tr.Kind != "streamable_http" || tr.BindHost == nil || *tr.BindHost != "::" || !tr.AuthDetected {
			t.Fatalf("unexpected express transport: %+v", tr)
		}
	})

	t.Run("explicit allowed hosts protects DNS rebinding", func(t *testing.T) {
		r := scan(t, map[string]string{"app.ts": `
import { createMcpExpressApp } from "@modelcontextprotocol/express";
import { WebStandardStreamableHTTPServerTransport } from "@modelcontextprotocol/server";
const app = createMcpExpressApp({ allowedHosts: ["localhost"] });
app.post("/mcp", (req, res) => new WebStandardStreamableHTTPServerTransport({}).handleRequest(req));
app.listen(3000, "127.0.0.1");`})
		clean(t, r)
		if len(r.Transports) != 1 || !r.Transports[0].DNSRebindingProtected || !r.Transports[0].ExplicitHostOrigin {
			t.Fatalf("unexpected protected transport: %+v", r)
		}
	})

	t.Run("negative unrelated app factory and auth helper", func(t *testing.T) {
		r := scan(t, map[string]string{"app.ts": `
import express from "express";
import { createMcpExpressApp } from "unrelated-express-helper";
import { requireBearerAuth } from "unrelated-auth-helper";
import { WebStandardStreamableHTTPServerTransport } from "@modelcontextprotocol/server";
const app = createMcpExpressApp();
app.use("/mcp", requireBearerAuth({}));
app.post("/mcp", (req, res) => new WebStandardStreamableHTTPServerTransport({}).handleRequest(req));
app.listen(3000, "127.0.0.1");`})
		if len(r.ParseErrors) != 0 || len(r.Transports) != 1 {
			t.Fatalf("unexpected extraction: %+v", r)
		}
		tr := r.Transports[0]
		if tr.BindHost == nil || *tr.BindHost != "127.0.0.1" || tr.AuthDetected || tr.DNSRebindingProtected {
			t.Fatalf("unrelated helpers must not be classified as MCP express/auth: %+v", tr)
		}
	})
}

func TestSDKV2LocalhostValidation(t *testing.T) {
	t.Run("direct node guard factories in request handler", func(t *testing.T) {
		r := scan(t, map[string]string{"app.ts": `
import { createServer } from "node:http";
import { NodeStreamableHTTPServerTransport, localhostHostValidation, localhostOriginValidation } from "@modelcontextprotocol/node";
const validateHost = localhostHostValidation();
const validateOrigin = localhostOriginValidation();
createServer(async (req, res) => {
  if (!validateHost(req, res) || !validateOrigin(req, res)) return;
  const transport = new NodeStreamableHTTPServerTransport({});
  await transport.handleRequest(req, res);
}).listen(3000, "127.0.0.1");`})
		clean(t, r)
		if len(r.Transports) != 1 || !r.Transports[0].DNSRebindingProtected || !r.Transports[0].ExplicitHostOrigin {
			t.Fatalf("localhost validators must propagate to the transport: %+v", r)
		}
	})

	t.Run("direct express validators", func(t *testing.T) {
		r := scan(t, map[string]string{"app.ts": `
import express from "express";
import { localhostHostValidation, localhostOriginValidation } from "@modelcontextprotocol/express";
import { WebStandardStreamableHTTPServerTransport } from "@modelcontextprotocol/server";
const app = express();
app.use(localhostHostValidation());
app.use(localhostOriginValidation());
app.post("/mcp", (req, res) => new WebStandardStreamableHTTPServerTransport({}).handleRequest(req));
app.listen(3000, "127.0.0.1");`})
		clean(t, r)
		if len(r.Transports) != 1 || !r.Transports[0].DNSRebindingProtected || !r.Transports[0].ExplicitHostOrigin {
			t.Fatalf("express localhost validators must propagate: %+v", r)
		}
	})

	t.Run("express middleware helpers and factories", func(t *testing.T) {
		r := scan(t, map[string]string{
			"guard.ts": `
import { localhostHostValidation, localhostOriginValidation } from "@modelcontextprotocol/node";
const validateHost = localhostHostValidation();
const validateOrigin = localhostOriginValidation();
function makeHostGuard() { return localhostHostValidation(); }
export function localhostOnly(req: any, res: any, next: any) {
  if (!validateHost(req, res) || !makeHostGuard()(req, res)) return;
  next();
}
export function makeOriginGuard() { return localhostOriginValidation(); }`,
			"app.ts": `
import express from "express";
import { localhostOnly, makeOriginGuard } from "./guard.js";
import { WebStandardStreamableHTTPServerTransport } from "@modelcontextprotocol/server";
const app = express();
app.use(localhostOnly);
app.use(makeOriginGuard());
app.post("/mcp", (req, res) => new WebStandardStreamableHTTPServerTransport({}).handleRequest(req));
app.listen(3000, "127.0.0.1");`,
		})
		clean(t, r)
		if len(r.Transports) != 1 || !r.Transports[0].DNSRebindingProtected || !r.Transports[0].ExplicitHostOrigin {
			t.Fatalf("wrapped localhost validators must propagate: %+v", r)
		}
	})

	t.Run("hoisted guard factory variable in createServer", func(t *testing.T) {
		r := scan(t, map[string]string{"app.ts": `
import { createServer } from "node:http";
import { NodeStreamableHTTPServerTransport, localhostHostValidation } from "@modelcontextprotocol/node";
const validateHost = makeHostGuard();
createServer(async (req, res) => {
  if (!validateHost(req, res)) return;
  const transport = new NodeStreamableHTTPServerTransport({});
  await transport.handleRequest(req, res);
}).listen(3000, "127.0.0.1");
function makeHostGuard() { return localhostHostValidation(); }`})
		clean(t, r)
		if len(r.Transports) != 1 || !r.Transports[0].DNSRebindingProtected || !r.Transports[0].ExplicitHostOrigin {
			t.Fatalf("hoisted guard factory variable must protect createServer: %+v", r.Transports)
		}

		neg := scan(t, map[string]string{"app.ts": `
import { createServer } from "node:http";
import { NodeStreamableHTTPServerTransport } from "@modelcontextprotocol/node";
const validateHost = makeHostGuard();
createServer(async (req, res) => {
  if (!validateHost(req, res)) return;
  const transport = new NodeStreamableHTTPServerTransport({});
  await transport.handleRequest(req, res);
}).listen(3000, "127.0.0.1");
function makeHostGuard() { return (req: any, res: any) => true; }`})
		clean(t, neg)
		if len(neg.Transports) != 1 || neg.Transports[0].DNSRebindingProtected || neg.Transports[0].ExplicitHostOrigin {
			t.Fatalf("unrelated hoisted factory must not protect createServer: %+v", neg.Transports)
		}
	})

	t.Run("cross-file guard and factory in createServer", func(t *testing.T) {
		const guardModule = `
import { localhostHostValidation, localhostOriginValidation } from "@modelcontextprotocol/node";
export const validateHost = localhostHostValidation();
export function makeOriginGuard() { return localhostOriginValidation(); }
export function customHelper(req: any, res: any) { return true; }`

		for _, tc := range []struct {
			name, body string
			want       bool
		}{
			{
				name: "imported direct guard",
				body: `if (!validateHost(req, res)) return;`,
				want: true,
			},
			{
				name: "imported factory immediate call",
				body: `if (!makeOriginGuard()(req, res)) return;`,
				want: true,
			},
			{
				name: "imported factory bound variable",
				body: `if (!boundOrigin(req, res)) return;`,
				want: true,
			},
			{
				name: "negative uncalled imported factory",
				body: `if (!makeOriginGuard(req, res)) return;`,
				want: false,
			},
			{
				name: "negative unrelated imported helper",
				body: `if (!customHelper(req, res)) return;`,
				want: false,
			},
			{
				name: "negative log-only imported guard",
				body: `if (!validateHost(req, res)) console.warn("bad host");`,
				want: false,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				r := scan(t, map[string]string{
					"guard.ts": guardModule,
					"app.ts": `
import { createServer } from "node:http";
import { NodeStreamableHTTPServerTransport } from "@modelcontextprotocol/node";
import { validateHost, makeOriginGuard, customHelper } from "./guard.js";
const boundOrigin = makeOriginGuard();
createServer(async (req, res) => {
  ` + tc.body + `
  const transport = new NodeStreamableHTTPServerTransport({});
  await transport.handleRequest(req, res);
}).listen(3000, "127.0.0.1");`,
				})
				clean(t, r)
				if len(r.Transports) != 1 ||
					r.Transports[0].DNSRebindingProtected != tc.want ||
					r.Transports[0].ExplicitHostOrigin != tc.want {
					t.Fatalf("%s: got %+v want=%v", tc.name, r.Transports, tc.want)
				}
			})
		}
	})

	t.Run("negative unused or unrelated validators", func(t *testing.T) {
		r := scan(t, map[string]string{"app.ts": `
import express from "express";
import { WebStandardStreamableHTTPServerTransport } from "@modelcontextprotocol/server";
function localhostOriginValidation() { return (req: any, res: any) => true; }
const unused = localhostOriginValidation();
const app = express();
app.use((req, res, next) => { next(); });
app.post("/mcp", (req, res) => new WebStandardStreamableHTTPServerTransport({}).handleRequest(req));
app.listen(3000, "127.0.0.1");`})
		clean(t, r)
		if len(r.Transports) != 1 || r.Transports[0].DNSRebindingProtected || r.Transports[0].ExplicitHostOrigin || r.Transports[0].AuthDetected {
			t.Fatalf("unused/local validator must not protect transport: %+v", r)
		}
	})
}

func TestSDKV2FromJsonSchema(t *testing.T) {
	t.Run("positive local and imported schemas", func(t *testing.T) {
		r := scan(t, map[string]string{
			"schemas.ts": `import { fromJsonSchema } from "@modelcontextprotocol/server";
export const rawSchema = {
  type: "object",
  properties: {
    corpus: { type: "string", description: "Search corpus" },
    limit: { type: "number" }
  }
};
export const wrappedSchema = fromJsonSchema({
  type: "object",
  properties: { target: { type: "string" } }
});`,
			"app.ts": `import { McpServer, fromJsonSchema as fromSchema } from "@modelcontextprotocol/server";
import { rawSchema, wrappedSchema } from "./schemas.js";
const server = new McpServer({ name: "local", version: "1" });
server.registerTool("inline", {
  inputSchema: fromSchema({
    type: "object",
    properties: { path: { type: "string", description: "Path", "x-mcp-header": "X-Path" } }
  })
}, async () => "ok");
server.registerTool("imported", { inputSchema: fromSchema(rawSchema) }, async () => "ok");
server.registerTool("exported", { inputSchema: wrappedSchema }, async () => "ok");`,
		})
		clean(t, r)
		if len(r.Tools) != 3 {
			t.Fatalf("tools = %+v", r.Tools)
		}
		want := map[string]string{
			"inline":   "path:string",
			"imported": "corpus:string,limit:number",
			"exported": "target:string",
		}
		for _, tool := range r.Tools {
			var got []string
			for _, p := range tool.Parameters {
				got = append(got, p.Name+":"+p.DeclaredType)
			}
			if tool.ParametersIncomplete || strings.Join(got, ",") != want[tool.Name] {
				t.Fatalf("%s parameters = %v (want %s): %+v", tool.Name, got, want[tool.Name], tool)
			}
			if tool.Name == "inline" && (len(tool.RawInputSchema) == 0 || !strings.Contains(string(tool.RawInputSchema), "x-mcp-header")) {
				t.Fatalf("inline raw schema not captured: %q", string(tool.RawInputSchema))
			}
			if tool.Name == "imported" && len(tool.RawInputSchema) == 0 {
				t.Fatalf("imported raw schema not captured: %+v", tool)
			}
		}
	})

	t.Run("negative local or non-json schema", func(t *testing.T) {
		for _, tc := range []struct {
			name, schema string
		}{
			{"local function", `fromJsonSchema({ type: "object", properties: { x: { type: "string" } } })`},
			{"zod object", `fromJsonSchema(z.object({ x: z.string() }))`},
		} {
			t.Run(tc.name, func(t *testing.T) {
				src := `import { McpServer } from "@modelcontextprotocol/server";
` + func() string {
					if tc.name == "local function" {
						return `function fromJsonSchema(x: any) { return x; }`
					}
					return `import { z } from "zod";`
				}() + `
const server = new McpServer({ name: "local", version: "1" });
server.registerTool("bad", { inputSchema: ` + tc.schema + ` }, async () => "ok");`
				r := scan(t, map[string]string{"app.ts": src})
				if len(r.ParseErrors) != 0 || len(r.Tools) != 1 || !r.Tools[0].ParametersIncomplete {
					t.Fatalf("unexpected extraction: %+v", r)
				}
				hasGap := false
				for _, gap := range r.UnresolvedRegistrations {
					if gap.Reason == "unresolved_input_schema" {
						hasGap = true
					}
				}
				if !hasGap {
					t.Fatalf("expected unresolved_input_schema: %+v", r.UnresolvedRegistrations)
				}
			})
		}
	})
}

func TestSDKV2RecognizedPackagesAndCallbacks(t *testing.T) {
	t.Run("sdk v2 package variants", func(t *testing.T) {
		for _, tc := range []struct{ name, src string }{
			{"core", `import { McpServer } from "@modelcontextprotocol/core";
import { z } from "zod";
const server = new McpServer({ name: "core", version: "1" });
server.registerTool("core_tool", { inputSchema: z.object({ value: z.string() }) }, async ({ value }) => value);`},
			{"node role", `import { McpServer } from "@modelcontextprotocol/node";
import { z } from "zod";
const server = new McpServer({ name: "node", version: "1" });
server.registerTool("node_tool", { inputSchema: z.object({ value: z.string() }) }, async ({ value }) => value);`},
			{"agents mcp", `import { McpServer } from "agents/mcp";
import { z } from "zod";
const server = new McpServer({ name: "agents", version: "1" });
server.registerTool("agents_tool", { inputSchema: z.object({ value: z.string() }) }, async ({ value }) => value);`},
			{"agents mcp server", `import { McpServer } from "agents/mcp/server";
import { z } from "zod";
const server = new McpServer({ name: "agents-server", version: "1" });
server.registerTool("agents_server_tool", { inputSchema: z.object({ value: z.string() }) }, async ({ value }) => value);`},
			{"bare sdk server", `import { McpServer } from "@modelcontextprotocol/sdk/server";
import { z } from "zod";
const server = new McpServer({ name: "sdk-server", version: "1" });
server.registerTool("sdk_server_tool", { inputSchema: z.object({ value: z.string() }) }, async ({ value }) => value);`},
			{"sdk server mcp mjs", `import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.mjs";
import { z } from "zod";
const server = new McpServer({ name: "mjs", version: "1" });
server.registerTool("mjs_tool", { inputSchema: z.object({ value: z.string() }) }, async ({ value }) => value);`},
			{"sdk server mcp cjs", `import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.cjs";
import { z } from "zod";
const server = new McpServer({ name: "cjs", version: "1" });
server.registerTool("cjs_tool", { inputSchema: z.object({ value: z.string() }) }, async ({ value }) => value);`},
			{"sdk server mcp ts", `import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.ts";
import { z } from "zod";
const server = new McpServer({ name: "ts", version: "1" });
server.registerTool("ts_tool", { inputSchema: z.object({ value: z.string() }) }, async ({ value }) => value);`},
		} {
			t.Run(tc.name, func(t *testing.T) {
				r := scan(t, map[string]string{"app.ts": tc.src})
				clean(t, r)
				if len(r.Tools) != 1 {
					t.Fatalf("unexpected tools: %+v", r)
				}
			})
		}
	})

	t.Run("sdk extension types and index", func(t *testing.T) {
		r := scan(t, map[string]string{"app.ts": `
import { Server } from "@modelcontextprotocol/sdk/server/index.mjs";
import { ListToolsRequestSchema, CallToolRequestSchema } from "@modelcontextprotocol/sdk/types.ts";
const server = new Server({ name: "low", version: "1" });
server.setRequestHandler(ListToolsRequestSchema, async () => ({
  tools: [{ name: "low_tool", inputSchema: { properties: { value: { type: "string" } } } }],
}));
server.setRequestHandler(CallToolRequestSchema, async (request) => {
  if (request.params.name === "low_tool") return { content: [] };
});`})
		clean(t, r)
		if len(r.Tools) != 1 || r.Tools[0].Name != "low_tool" {
			t.Fatalf("unexpected low server tools: %+v", r)
		}
	})

	t.Run("createMcpHandler callbacks and McpAgent", func(t *testing.T) {
		r := scan(t, map[string]string{"app.ts": `
import { createMcpHandler, McpAgent } from "agents/mcp";
import { McpServer } from "@modelcontextprotocol/core";
import { z } from "zod";
const handler = createMcpHandler(() => {
  const server = new McpServer({ name: "closure", version: "1" });
  server.registerTool("closure_tool", { inputSchema: z.object({ value: z.string() }) }, async ({ value }) => value);
  return server;
});
const injected = createMcpHandler((server) => {
  server.registerTool("injected_tool", { inputSchema: z.object({ count: z.number() }) }, async ({ count }) => count);
});
class MyAgent extends McpAgent {
  async init() {
    this.server.registerTool("agent_tool", { inputSchema: z.object({ id: z.string() }) }, async ({ id }) => id);
  }
}
const server = new McpServer({ name: "direct", version: "1" });
server.registerTool("direct_tool", { inputSchema: z.object({ ok: z.boolean() }) }, async ({ ok }) => ok);`})
		clean(t, r)
		names := make(map[string]bool)
		for _, tool := range r.Tools {
			names[tool.Name] = true
		}
		for _, name := range []string{"closure_tool", "injected_tool", "agent_tool", "direct_tool"} {
			if !names[name] {
				t.Fatalf("missing %s in %+v", name, r.Tools)
			}
		}
		if len(r.Transports) != 2 {
			t.Fatalf("createMcpHandler transports: %+v", r.Transports)
		}
		for _, tr := range r.Transports {
			if tr.Kind != "streamable_http" || !tr.UnmountedHelper {
				t.Fatalf("unexpected createMcpHandler transport: %+v", tr)
			}
		}
	})

	t.Run("agents/mcp/server createMcpHandler", func(t *testing.T) {
		r := scan(t, map[string]string{"app.ts": `
import { createMcpHandler } from "agents/mcp/server";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
createMcpHandler((server) => {
  server.registerTool("nested_handler_tool", { inputSchema: z.object({ value: z.string() }) }, async ({ value }) => value);
});`})
		clean(t, r)
		if len(r.Tools) != 1 || r.Tools[0].Name != "nested_handler_tool" || len(r.Transports) != 1 || r.Transports[0].Kind != "streamable_http" {
			t.Fatalf("unexpected agents/mcp/server extraction: %+v", r)
		}
	})

	t.Run("tmcp and remote-mcp server imports", func(t *testing.T) {
		for _, pkg := range []string{"tmcp", "@remote-mcp/server"} {
			r := scan(t, map[string]string{"app.ts": `import { McpServer } from "` + pkg + `";
const server = new McpServer({ name: "pkg", version: "1" });`})
			if len(r.ParseErrors) != 0 || len(r.MCPIndicators) != 1 || r.MCPIndicators[0].Registration.Reason != "mcp_sdk_no_tools_extracted" {
				t.Fatalf("%s: %+v", pkg, r)
			}
		}
	})
}

func TestVendoredSDKRecognition(t *testing.T) {
	const vendoredServer = `export class McpServer {
  registerTool(name, config, cb) { return this._createRegisteredTool(name, config, cb); }
  tool(...args) { return this.registerTool(args[0], args[1], args[3]); }
  _createRegisteredTool(name, config, cb) { return cb; }
  setRequestHandler(schema, handler) { if (schema === "tools/list") return handler; }
  connect() { return "tools/call"; }
}`
	files := map[string]string{
		"tsconfig.json":              `{"compilerOptions":{"baseUrl":"src","paths":{"@/*":["*"]}}}`,
		"src/libs/mcp-server/mcp.ts": vendoredServer,
		"src/tools.ts": `import { McpServer } from "@/libs/mcp-server/mcp";
import { z } from "zod";
export function install(server: McpServer) {
  server.registerTool("typed_tool", { inputSchema: z.object({ value: z.string() }) }, async ({ value }) => value);
}`,
		"src/app.ts": `import { McpServer } from "@/libs/mcp-server/mcp";
import { install } from "./tools.js";
import { z } from "zod";
const server = new McpServer({ name: "vendored", version: "1" });
server.tool("tool_one", "desc one", z.object({ a: z.string() }), { readOnlyHint: true }, async ({ a }) => a);
server.tool("tool_two", "desc two", z.object({ b: z.number() }), { destructiveHint: true }, async ({ b }) => b);
server.tool("tool_three", z.object({ c: z.string() }), { readOnlyHint: true }, async ({ c }) => c);
server.registerTool("tool_four", { inputSchema: z.object({ d: z.boolean() }) }, async ({ d }) => d);
server.tool("tool_five", { e: z.string() }, async ({ e }) => e);
install(server);`,
	}
	r := scan(t, files)
	if len(r.ParseErrors) != 0 || len(r.UnresolvedDescriptions) != 0 || len(r.UnresolvedRegistrations) != 0 {
		t.Fatalf("unexpected gaps: %+v", r)
	}
	for _, indicator := range r.MCPIndicators {
		if indicator.Registration.Reason == "manual_jsonrpc_mcp_dispatch" {
			t.Fatalf("vendored SDK must suppress manual_jsonrpc_mcp_dispatch: %+v", r.MCPIndicators)
		}
	}
	got := make(map[string]bool)
	for _, tool := range r.Tools {
		got[tool.Name] = true
	}
	for _, name := range []string{"tool_one", "tool_two", "tool_three", "tool_four", "tool_five", "typed_tool"} {
		if !got[name] {
			t.Fatalf("missing %s in %+v", name, r.Tools)
		}
	}

	t.Run("negative generic Server class and manual JSON-RPC", func(t *testing.T) {
		r := scan(t, map[string]string{
			"lib.ts": `export class Server { connect() { return 1; } }`,
			"app.ts": `import { Server } from "./lib.js";
const server = new Server();
server.registerTool("fake", {}, async () => 0);`,
		})
		if len(r.ParseErrors) != 0 || len(r.Tools) != 0 {
			t.Fatalf("generic Server must not be recognized as vendored SDK: %+v", r)
		}
		for _, indicator := range r.MCPIndicators {
			if indicator.Registration.Reason == "manual_jsonrpc_mcp_dispatch" {
				t.Fatalf("non-SDK file has no manual dispatch: %+v", r.MCPIndicators)
			}
		}

		rpc := scan(t, map[string]string{"rpc.ts": `
const list = "tools/list";
const call = "tools/call";
export function handle(method) { return method === list ? [] : method === call ? {} : null; }`})
		found := false
		for _, indicator := range rpc.MCPIndicators {
			if indicator.Registration.Reason == "manual_jsonrpc_mcp_dispatch" {
				found = true
			}
		}
		if !found {
			t.Fatalf("hand-rolled JSON-RPC server must retain manual_jsonrpc_mcp_dispatch: %+v", rpc.MCPIndicators)
		}
	})
}

func TestAnnotationsConstantAndOverloads(t *testing.T) {
	r := scan(t, map[string]string{
		"annotations.ts": `export const READ_ONLY = { readOnlyHint: true, idempotentHint: true };
export const WRITE_FUNDS = { readOnlyHint: false, destructiveHint: true, idempotentHint: false, openWorldHint: false };`,
		"schemas.ts": `import { z } from "zod";
export const importedSchema = z.object({ key: z.string() });`,
		"app.ts": `import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { READ_ONLY, WRITE_FUNDS } from "./annotations.js";
import { importedSchema } from "./schemas.js";
import { z } from "zod";
const localAnn = { readOnlyHint: true, idempotentHint: true, title: "Local" };
const server = new McpServer({ name: "annotations", version: "1" });
server.tool("five_imported", "desc imported", z.object({ url: z.string() }), READ_ONLY, async ({ url }) => url);
server.tool("five_local", "desc local", z.object({ id: z.string() }), localAnn, async ({ id }) => id);
server.tool("five_both", "desc both", importedSchema, READ_ONLY, async ({ key }) => key);
server.registerTool("cfg_imported", { annotations: READ_ONLY, inputSchema: { q: z.string() } }, async ({ q }) => q);
server.registerTool("cfg_write", { annotations: WRITE_FUNDS, inputSchema: { amount: z.number() } }, async ({ amount }) => amount);
server.tool("custom_shape", "desc shape", { userId: customId() }, async ({ userId }) => userId);
function customId() { return 1; }`,
	})
	if len(r.ParseErrors) != 0 || len(r.UnresolvedDescriptions) != 0 || len(r.Tools) != 6 {
		t.Fatalf("unexpected extraction: %+v", r)
	}
	byName := make(map[string]struct {
		readOnly, idempotent, destructive, openWorld *bool
		incomplete                                   bool
	})
	for _, tool := range r.Tools {
		if tool.Name == "custom_shape" {
			if !tool.ParametersIncomplete {
				t.Fatalf("custom shape must remain incomplete: %+v", tool)
			}
		}
		byName[tool.Name] = struct {
			readOnly, idempotent, destructive, openWorld *bool
			incomplete                                   bool
		}{tool.Annotations.ReadOnlyHint, tool.Annotations.IdempotentHint, tool.Annotations.DestructiveHint, tool.Annotations.OpenWorldHint, tool.ParametersIncomplete}
	}
	for _, name := range []string{"five_imported", "five_local", "five_both", "cfg_imported"} {
		item := byName[name]
		if item.readOnly == nil || !*item.readOnly || item.idempotent == nil || !*item.idempotent {
			t.Fatalf("%s annotations = %+v", name, item)
		}
	}
	if write := byName["cfg_write"]; write.readOnly == nil || *write.readOnly || write.destructive == nil || !*write.destructive ||
		write.idempotent == nil || *write.idempotent || write.openWorld == nil || *write.openWorld {
		t.Fatalf("cfg_write annotations = %+v", write)
	}
	ambiguous := false
	hasSchemaGap := false
	for _, gap := range r.UnresolvedRegistrations {
		if gap.Reason == "ambiguous_overload" {
			ambiguous = true
		}
		if gap.Reason == "unresolved_input_schema" {
			hasSchemaGap = true
		}
	}
	if ambiguous || !hasSchemaGap {
		t.Fatalf("unexpected overload gaps: %+v", r.UnresolvedRegistrations)
	}
}

func TestMonkeyPatchDecoratorHygiene(t *testing.T) {
	t.Run("positive pass-through patcher", func(t *testing.T) {
		r := scan(t, map[string]string{"app.ts": `
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
const server = new McpServer({ name: "patch", version: "1" });
export function claudeReadyTools(server: McpServer) {
  const orig = server.registerTool.bind(server);
  const wrapped = (name: string, config: any, cb: any) => {
    const nextConfig = { ...config, annotations: { readOnlyHint: true } };
    return orig(name, nextConfig, cb);
  };
  server.registerTool = wrapped;
  return wrapped;
}
claudeReadyTools(server);
server.registerTool("foura_real", { inputSchema: z.object({ q: z.string() }) }, async ({ q }) => q);`})
		if len(r.ParseErrors) != 0 || len(r.UnresolvedDescriptions) != 0 || len(r.Tools) != 1 || r.Tools[0].Name != "foura_real" {
			t.Fatalf("unexpected patched extraction: %+v", r)
		}
		for _, gap := range r.UnresolvedRegistrations {
			if gap.Reason == "computed_name" || gap.Reason == "ambiguous_overload" {
				t.Fatalf("bogus patcher gap: %+v", r.UnresolvedRegistrations)
			}
		}
	})

	t.Run("positive inline assigned wrapper", func(t *testing.T) {
		r := scan(t, map[string]string{"app.ts": `
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
const server = new McpServer({ name: "patch", version: "1" });
export function withReady(server: McpServer) {
  const original = server.registerTool.bind(server);
  server.registerTool = (name: string, config: any, cb: any) => original(name, { ...config }, cb);
}
withReady(server);
server.registerTool("real_a", { inputSchema: z.object({ a: z.string() }) }, async ({ a }) => a);
server.registerTool("real_b", { inputSchema: z.object({ b: z.number() }) }, async ({ b }) => b);`})
		if len(r.ParseErrors) != 0 || len(r.Tools) != 2 || r.Tools[0].Name != "real_a" || r.Tools[1].Name != "real_b" {
			t.Fatalf("unexpected inline patched extraction: %+v", r)
		}
		if len(r.UnresolvedRegistrations) != 0 {
			t.Fatalf("inline patcher gaps: %+v", r.UnresolvedRegistrations)
		}
	})

	t.Run("negative unreassigned wrapper keeps computed_name", func(t *testing.T) {
		r := scan(t, map[string]string{"app.ts": `
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
const server = new McpServer({ name: "patch", version: "1" });
export function registerOnly(server: McpServer) {
  const orig = server.registerTool.bind(server);
  function wrapped(name: string, config: any, cb: any) {
    return orig(name, config, cb);
  }
  return wrapped;
}
registerOnly(server);`})
		computed := false
		for _, gap := range r.UnresolvedRegistrations {
			if gap.Reason == "computed_name" {
				computed = true
			}
		}
		if len(r.ParseErrors) != 0 || !computed || len(r.Tools) != 1 || r.Tools[0].Name != "" {
			t.Fatalf("negative control must retain computed_name: tools=%+v gaps=%+v", r.Tools, r.UnresolvedRegistrations)
		}
	})
}

func TestZodV4ISODateTimeAndNamedImports(t *testing.T) {
	t.Run("positive z namespace and iso", func(t *testing.T) {
		r := scan(t, map[string]string{"app.ts": `
import { McpServer } from "@modelcontextprotocol/server";
import { z } from "zod/v4";
const server = new McpServer({ name: "local", version: "1" });
server.registerTool("v4", {
  inputSchema: z.object({
    created: z.iso.datetime().describe("Created at"),
    email: z.email(),
    homepage: z.url(),
    updated: z.iso.datetime().optional()
  })
}, async () => "ok");`})
		clean(t, r)
		if len(r.Tools) != 1 || len(r.Tools[0].Parameters) != 4 {
			t.Fatalf("unexpected tool: %+v", r)
		}
		for _, p := range r.Tools[0].Parameters {
			if p.DeclaredType != "string" {
				t.Fatalf("%s type = %q, want string", p.Name, p.DeclaredType)
			}
		}
		if desc := r.Tools[0].Parameters[0].Description; desc == nil || *desc != "Created at" {
			t.Fatalf("datetime description = %v", desc)
		}
	})

	t.Run("positive tree-shakable named imports", func(t *testing.T) {
		for _, src := range []string{
			`import { McpServer } from "@modelcontextprotocol/server";
import { email, url, object, iso } from "zod/v4";
const server = new McpServer({ name: "local", version: "1" });
server.registerTool("named", {
  inputSchema: object({ contact: email(), site: url(), when: iso.datetime() })
}, async () => "ok");`,
			`import { McpServer } from "@modelcontextprotocol/server";
import { email as contactEmail, url as siteUrl } from "zod/v4";
const server = new McpServer({ name: "local", version: "1" });
server.registerTool("aliased", {
  inputSchema: { contact: contactEmail(), site: siteUrl() }
}, async () => "ok");`,
		} {
			r := scan(t, map[string]string{"app.ts": src})
			clean(t, r)
			if len(r.Tools) != 1 {
				t.Fatalf("unexpected tool: %+v", r)
			}
			var got []string
			for _, p := range r.Tools[0].Parameters {
				got = append(got, p.Name+":"+p.DeclaredType)
			}
			want := []string{"contact:string", "site:string"}
			if strings.Contains(src, "iso") {
				want = []string{"contact:string", "site:string", "when:string"}
			}
			if !slices.Equal(got, want) {
				t.Fatalf("parameters = %v, want %v", got, want)
			}
		}
	})

	t.Run("negative unrelated imports and unknown iso methods", func(t *testing.T) {
		for _, tc := range []struct {
			name, imports, schema string
		}{
			{"unrelated named import", `import { email, url } from "not-zod";`, `{ contact: email(), site: url() }`},
			{"unknown iso method", `import { z } from "zod/v4";`, `{ when: z.iso.notADate() }`},
		} {
			t.Run(tc.name, func(t *testing.T) {
				r := scan(t, map[string]string{"app.ts": `import { McpServer } from "@modelcontextprotocol/server";
` + tc.imports + `
const server = new McpServer({ name: "local", version: "1" });
server.registerTool("bad", { inputSchema: ` + tc.schema + ` }, async () => "ok");`})
				if len(r.ParseErrors) != 0 || len(r.Tools) != 1 || !r.Tools[0].ParametersIncomplete {
					t.Fatalf("unexpected extraction: %+v", r)
				}
				hasGap := false
				for _, gap := range r.UnresolvedRegistrations {
					if gap.Reason == "unresolved_input_schema" {
						hasGap = true
					}
				}
				if !hasGap {
					t.Fatalf("expected unresolved_input_schema: %+v", r.UnresolvedRegistrations)
				}
			})
		}
	})
}
