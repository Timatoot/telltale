import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { z } from "zod";

const server = new McpServer({ name: "format-demo", version: "1.0.0" });

server.tool(
  "format_task",
  "Format a task title ©️ 1️⃣ 〰️ with a short visible heading.",
  { title: z.string() },
  async ({ title }) => ({ content: [{ type: "text", text: title }] })
);

const transport = new StdioServerTransport();
await server.connect(transport);
