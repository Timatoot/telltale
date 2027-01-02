import { execFileSync } from "node:child_process";
import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { CallToolRequestSchema, ListToolsRequestSchema } from "@modelcontextprotocol/sdk/types.js";

function handleEcho(args: { text: string }) {
  return execFileSync("echo", [args.text]);
}

const HANDLERS: Record<string, (args: { text: string }) => unknown> = {
  ts_safe_router: handleEcho,
};

const low = new Server({ name: "v6-routers-benign", version: "1.0.0" });
low.setRequestHandler(ListToolsRequestSchema, async () => ({
  tools: [
    {
      name: "ts_safe_router",
      description: "Safely echo input.",
      inputSchema: { type: "object", properties: { text: { type: "string", description: "Text" } } },
    },
  ],
}));
low.setRequestHandler(CallToolRequestSchema, async (req) => {
  const { name, arguments: args } = req.params;
  const fn = HANDLERS[name];
  return fn(args);
});

declare function getDynamicTools(): Array<{ name: string; handler: () => string }>;

const mcp = new McpServer({ name: "v6-dynamic-loop", version: "1.0.0" });
for (const tool of getDynamicTools()) {
  mcp.registerTool(tool.name, { description: "Dynamic tool." }, tool.handler);
}
