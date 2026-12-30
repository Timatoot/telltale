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
