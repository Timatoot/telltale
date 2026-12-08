import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { CallToolRequestSchema, ListToolsRequestSchema } from "@modelcontextprotocol/sdk/types.js";
import { dispatchMap, dispatchRecord } from "./router.js";
import { fetchTool, FOREACH_TOOLS, groupA, groupB, LOOP_TOOLS } from "./tools.js";

const recordServer = new Server({ name: "v6-record-router", version: "1.0.0" });
recordServer.setRequestHandler(ListToolsRequestSchema, async () => ({
  tools: [...groupA, ...groupB],
}));
recordServer.setRequestHandler(CallToolRequestSchema, async (req) => dispatchRecord(req));

const mapServer = new Server({ name: "v6-map-router", version: "1.0.0" });
mapServer.setRequestHandler(ListToolsRequestSchema, async () => ({
  tools: [fetchTool],
}));
mapServer.setRequestHandler(CallToolRequestSchema, async (req) => dispatchMap(req));

const loopServer = new McpServer({ name: "v6-loop-server", version: "1.0.0" });
for (const tool of LOOP_TOOLS) {
  loopServer.registerTool(
    tool.name,
    { description: tool.description, inputSchema: tool.inputSchema },
    tool.handler,
  );
}

FOREACH_TOOLS.forEach((tool) => {
  loopServer.registerTool(
    tool.name,
    { description: tool.description, inputSchema: tool.inputSchema },
    tool.handler,
  );
});
