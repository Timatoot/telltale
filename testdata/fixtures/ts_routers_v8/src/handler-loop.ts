import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { MCP_TOOLS, HANDLERS, MCP_TOOL_SHAPES, OUTPUT } from "./handler-loop-tools.js";

const server = new McpServer({ name: "handler-loop", version: "1.0.0" });
const deps = { apiKeyPresent: true };
function ctx() { return {}; }

for (const tool of MCP_TOOLS) {
  const handler = HANDLERS[tool.name];
  const shapes = MCP_TOOL_SHAPES[tool.name];
  const out = OUTPUT[tool.name];
  if (!handler) throw new Error("missing handler");
  if (!shapes) throw new Error("missing shape");
  server.registerTool(tool.name, {
    title: tool.title,
    description: tool.description,
    inputSchema: shapes.inputShape,
    outputSchema: out,
    _meta: { source: "loop" },
  }, async (args: any, extra: any) => {
    if (!deps.apiKeyPresent) return { isError: true, content: [] };
    return await handler(args, extra, ctx());
  });
}
