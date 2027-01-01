package typescript_test

import (
	"testing"

	"github.com/Timatoot/telltale/internal/model"
	"github.com/Timatoot/telltale/internal/rules"
)

func TestSharedServerAndTransportDetection(t *testing.T) {
	const imports = `import express from "express";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import { SSEServerTransport } from "@modelcontextprotocol/sdk/server/sse.js";
`
	cases := []struct {
		name              string
		src               string
		wantTransports    int
		wantHTTP          int
		wantSharedServer  bool
		wantSharedServerT bool
	}{
		{
			name: "module_scoped_transport_handle_request",
			src: `const app = express();
const transport = new StreamableHTTPServerTransport({});
app.post("/mcp", async (req, res) => { await transport.handleRequest(req, res, req.body); });
app.listen(3000, "127.0.0.1");
`,
			wantTransports:    1,
			wantHTTP:          1,
			wantSharedServerT: true,
		},
		{
			name: "module_scoped_transport_sse_handle_request",
			src: `const app = express();
const transport = new SSEServerTransport("/messages");
app.post("/mcp", async (req, res) => { await transport.handleRequest(req, res, req.body); });
app.listen(3000, "127.0.0.1");
`,
			wantTransports:    1,
			wantHTTP:          1,
			wantSharedServerT: true,
		},
		{
			name: "module_scoped_server_connect_in_handler",
			src: `const server = new McpServer({ name: "demo", version: "1" });
const app = express();
app.post("/mcp", async (req, res) => {
  const transport = new StreamableHTTPServerTransport({});
  await server.connect(transport);
  await transport.handleRequest(req, res, req.body);
});
app.listen(3000, "127.0.0.1");
`,
			wantTransports:   1,
			wantHTTP:         1,
			wantSharedServer: true,
		},
		{
			name: "module_scoped_server_and_transport",
			src: `const server = new McpServer({ name: "demo", version: "1" });
const transport = new StreamableHTTPServerTransport({});
const app = express();
app.post("/mcp", async (req, res) => {
  await server.connect(transport);
  await transport.handleRequest(req, res, req.body);
});
app.listen(3000, "127.0.0.1");
`,
			wantTransports:    1,
			wantHTTP:          1,
			wantSharedServer:  true,
			wantSharedServerT: true,
		},
		{
			name: "handler_local_new_is_exempt",
			src: `const app = express();
app.post("/mcp", async (req, res) => {
  const server = new McpServer({ name: "demo", version: "1" });
  const transport = new StreamableHTTPServerTransport({});
  await server.connect(transport);
  await transport.handleRequest(req, res, req.body);
});
app.listen(3000, "127.0.0.1");
`,
			wantTransports: 1,
			wantHTTP:       1,
		},
		{
			name: "handler_factory_calls_are_exempt",
			src: `function createServer() { return new McpServer({ name: "demo", version: "1" }); }
function createTransport() { return new StreamableHTTPServerTransport({}); }
const app = express();
app.post("/mcp", async (req, res) => {
  const server = createServer();
  const transport = createTransport();
  await server.connect(transport);
  await transport.handleRequest(req, res, req.body);
});
app.listen(3000, "127.0.0.1");
`,
			wantTransports: 1,
			wantHTTP:       1,
		},
		{
			name: "session_map_get_and_record_lookup_are_exempt",
			src: `const app = express();
const transports = new Map();
const sessions = {};
app.post("/mcp", async (req, res) => {
  const transport = transports.get(req.headers["mcp-session-id"]);
  await transport.handleRequest(req, res, req.body);
});
app.post("/sse", async (req, res) => {
  await sessions[req.headers["mcp-session-id"]].handleRequest(req, res);
});
app.listen(3000, "127.0.0.1");
`,
			wantTransports: 0,
			wantHTTP:       0,
		},
		{
			name: "stdio_transport_is_exempt",
			src: `const server = new McpServer({ name: "demo", version: "1" });
async function main() {
  const transport = new StdioServerTransport();
  await server.connect(transport);
}
main();
`,
			wantTransports: 1,
			wantHTTP:       0,
		},
		{
			name: "forward_declared_module_transport",
			src: `const app = express();
app.post("/mcp", async (req, res) => { await transport.handleRequest(req, res); });
const transport = new StreamableHTTPServerTransport({});
app.listen(3000, "127.0.0.1");
`,
			wantTransports:    1,
			wantHTTP:          1,
			wantSharedServerT: true,
		},
		{
			name: "forward_assigned_let_transport",
			src: `const app = express();
let transport;
app.post("/mcp", async (req, res) => { await transport.handleRequest(req, res); });
transport = new StreamableHTTPServerTransport({});
app.listen(3000, "127.0.0.1");
`,
			wantTransports:    1,
			wantHTTP:          1,
			wantSharedServerT: true,
		},
		{
			name: "http_create_server_callback_counts_as_route_handler",
			src: `import http from "node:http";
const transport = new StreamableHTTPServerTransport({});
const server = http.createServer(async (req, res) => { await transport.handleRequest(req, res); });
server.listen(3000, "127.0.0.1");
`,
			wantTransports:    1,
			wantHTTP:          1,
			wantSharedServerT: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := scan(t, map[string]string{"app.ts": imports + tc.src})
			clean(t, r)
			if len(r.Transports) != tc.wantTransports {
				t.Fatalf("transports = %+v, want %d", r.Transports, tc.wantTransports)
			}
			var httpTransports []model.TransportFact
			for _, tr := range r.Transports {
				if tr.Kind == "sse" || tr.Kind == "streamable_http" {
					httpTransports = append(httpTransports, tr)
				}
			}
			if len(httpTransports) != tc.wantHTTP {
				t.Fatalf("http transports = %+v, want %d", httpTransports, tc.wantHTTP)
			}
			if tc.wantHTTP > 0 {
				tr := httpTransports[0]
				if tr.SharedServerInstance != tc.wantSharedServer || tr.SharedTransportInstance != tc.wantSharedServerT {
					t.Fatalf("shared flags = (%v, %v), want (%v, %v): %+v",
						tr.SharedServerInstance, tr.SharedTransportInstance, tc.wantSharedServer, tc.wantSharedServerT, tr)
				}
			} else {
				for _, tr := range r.Transports {
					if tr.SharedServerInstance || tr.SharedTransportInstance {
						t.Fatalf("unexpected shared flags on %+v", tr)
					}
				}
			}
			hits := rules.EvaluateTransports(r.Transports, false)
			wantShared := tc.wantSharedServer || tc.wantSharedServerT
			var shared []model.Finding
			for _, f := range hits {
				if f.ID == "TRANSPORT-SHARED-SERVER-INSTANCE" {
					shared = append(shared, f)
				}
			}
			if wantShared != (len(shared) == 1) {
				t.Fatalf("shared findings = %+v, want present=%v", shared, wantShared)
			}
			if wantShared {
				wantTrigger := "shared_server_instance"
				switch {
				case tc.wantSharedServer && tc.wantSharedServerT:
					wantTrigger = "shared_server_and_transport"
				case tc.wantSharedServerT:
					wantTrigger = "shared_transport_instance"
				}
				if len(shared[0].Evidence) != 1 || shared[0].Evidence[0].Detail != wantTrigger ||
					shared[0].Severity != model.High || shared[0].Family != model.FamilyTransportSecurity {
					t.Fatalf("unexpected shared finding: %+v", shared[0])
				}
			}
		})
	}
}

func TestSharedServerCrossFileImportedSingleton(t *testing.T) {
	t.Run("imported server singleton", func(t *testing.T) {
		r := scan(t, map[string]string{
			"server.ts": `import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
export const server = new McpServer({ name: "demo", version: "1" });
`,
			"app.ts": `import express from "express";
import { server } from "./server.js";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
const app = express();
app.post("/mcp", async (req, res) => {
  const transport = new StreamableHTTPServerTransport({});
  await server.connect(transport);
  await transport.handleRequest(req, res, req.body);
});
app.listen(3000, "127.0.0.1");
`,
		})
		clean(t, r)
		var http []model.TransportFact
		for _, tr := range r.Transports {
			if tr.Kind == "streamable_http" {
				http = append(http, tr)
			}
		}
		if len(http) != 1 || !http[0].SharedServerInstance || http[0].SharedTransportInstance {
			t.Fatalf("unexpected transports: %+v", r.Transports)
		}
	})
	t.Run("imported transport singleton", func(t *testing.T) {
		r := scan(t, map[string]string{
			"transport.ts": `import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
export const transport = new StreamableHTTPServerTransport({});
`,
			"app.ts": `import express from "express";
import { transport } from "./transport.js";
const app = express();
app.post("/mcp", async (req, res) => {
  await transport.handleRequest(req, res, req.body);
});
app.listen(3000, "127.0.0.1");
`,
		})
		clean(t, r)
		var http []model.TransportFact
		for _, tr := range r.Transports {
			if tr.Kind == "streamable_http" {
				http = append(http, tr)
			}
		}
		if len(http) != 1 || !http[0].SharedTransportInstance {
			t.Fatalf("unexpected transports: %+v", r.Transports)
		}
		if http[0].TransportID != "transport:ts:transport.ts:streamable_http#1" {
			t.Fatalf("transport id = %q", http[0].TransportID)
		}
	})
}

func TestSharedServerRouteRegistrationVariants(t *testing.T) {
	for _, tc := range []struct {
		name string
		src  string
	}{
		{
			name: "fastify",
			src: `import Fastify from "fastify";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
const app = Fastify();
const transport = new StreamableHTTPServerTransport({});
app.post("/mcp", async (req, res) => { await transport.handleRequest(req.raw, res.raw); });
app.listen({ port: 3000, host: "127.0.0.1" });
`,
		},
		{
			name: "hono",
			src: `import { Hono } from "hono";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
const app = new Hono();
const transport = new StreamableHTTPServerTransport({});
app.post("/mcp", async (c) => { await transport.handleRequest(c.req.raw, c.res); });
export default app;
`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := scan(t, map[string]string{"app.ts": tc.src})
			clean(t, r)
			var http []model.TransportFact
			for _, tr := range r.Transports {
				if tr.Kind == "streamable_http" {
					http = append(http, tr)
				}
			}
			if len(http) != 1 || !http[0].SharedTransportInstance {
				t.Fatalf("unexpected transports: %+v", r.Transports)
			}
		})
	}
}
