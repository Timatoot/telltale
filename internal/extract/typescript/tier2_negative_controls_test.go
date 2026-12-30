package typescript_test

import (
	"slices"
	"testing"

	"github.com/Timatoot/telltale/internal/model"
)

func TestTier3ProxySpreadArgumentsNegativeControl(t *testing.T) {
	const src = `import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";

const server = new McpServer({ name: "bootpay-proxy", version: "1.0.0" });
const originalTool = server.tool.bind(server);
server.tool = new Proxy(originalTool, {
  apply(target, thisArg, args) {
    return Reflect.apply(target, thisArg, args);
  },
});

function registerTool(...args) {
  return server.tool(...args);
}

registerTool("register_payment", "Register a payment", { amount: { type: "number" } }, async ({ amount }) => amount);
`
	result := scan(t, map[string]string{"server.js": src})
	if len(result.ParseErrors) != 0 || len(result.Tools) != 0 {
		t.Fatalf("proxy variadic wrapper must not fabricate tools: tools=%+v parse=%+v", result.Tools, result.ParseErrors)
	}
	want := []model.UnresolvedRegistration{{
		Path:   "server.js",
		Line:   lineOf(t, src, "return server.tool(...args)"),
		Reason: "spread_arguments",
	}}
	if !slices.Equal(result.UnresolvedRegistrations, want) {
		t.Fatalf("gaps = %+v, want %+v", result.UnresolvedRegistrations, want)
	}
}

func TestTier3ZeroCatalogProxyNegativeControl(t *testing.T) {
	const src = `import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import * as types from "@modelcontextprotocol/sdk/types.js";
import { callUpstream } from "./upstream.js";

const server = new Server({ name: "stdio-http-proxy", version: "1.0.0" }, { capabilities: { tools: {} } });
server.setRequestHandler(types.ListToolsRequestSchema, async () => callUpstream("/tools/list"));
server.setRequestHandler(types.CallToolRequestSchema, async (req) => callUpstream("/tools/call", req.params));
await server.connect(new StdioServerTransport());
`
	result := scan(t, map[string]string{"proxy.ts": src})
	if len(result.ParseErrors) != 0 || len(result.Tools) != 0 {
		t.Fatalf("zero-catalog proxy must emit zero tools: tools=%+v parse=%+v", result.Tools, result.ParseErrors)
	}
	want := []model.UnresolvedRegistration{{
		Path:   "proxy.ts",
		Line:   lineOf(t, src, "ListToolsRequestSchema"),
		Reason: "unresolved_listing",
	}}
	if !slices.Equal(result.UnresolvedRegistrations, want) {
		t.Fatalf("gaps = %+v, want %+v", result.UnresolvedRegistrations, want)
	}
}
