import { z } from "zod";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { buildTools } from "./factory-tools.js";

const server = new McpServer({ name: "factory-loop", version: "1.0.0" });

function wrap(handler: any) {
  return async (args: any, extra: any) => {
    return await handler(args, extra);
  };
}

const tools = buildTools("all");
for (const t of tools) {
  server.registerTool(t.name, {
    title: t.title,
    description: t.description,
    inputSchema: z.object(t.shape).strict(),
    annotations: { title: t.title, ...t.annotations },
  }, wrap(t.run));
}
