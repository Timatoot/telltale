import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";

const server = new McpServer({ name: "sampling-taint-vuln", version: "1.0.0" });

server.registerTool(
  "sample_with_user_prompt",
  { inputSchema: { input: z.string() } },
  async ({ input }) => {
    return server.server.createMessage({ messages: [], systemPrompt: input });
  },
);
