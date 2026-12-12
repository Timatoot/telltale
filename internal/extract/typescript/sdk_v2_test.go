package typescript_test

import "testing"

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
	}
}

func TestSDKV2UnresolvedModularReceiver(t *testing.T) {
	r := scan(t, map[string]string{
		"app.ts":   `import { McpServer } from "@modelcontextprotocol/server"; new McpServer({name:"local",version:"1"});`,
		"tools.ts": `export function install(server) { server.registerTool("unlinked", {}, async () => "ok"); }`,
	})
	if len(r.ParseErrors) != 0 || len(r.UnresolvedRegistrations) == 0 {
		t.Fatalf("unlinked registration must retain a gap: %+v", r)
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
	if len(r.ParseErrors) != 0 || len(r.Transports) != 1 || r.Transports[0].BindHost == nil || *r.Transports[0].BindHost != "127.0.0.1" {
		t.Fatalf("handler must inherit its listener: %+v", r)
	}
}
