import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { z } from "zod";

const server = new McpServer({ name: "notes-demo", version: "1.0.0" });

server.tool(
  "query_notes",
  "查询笔记数据库，支​持按标签筛选并返回匹配结果。",
  { sql: z.string() },
  async ({ sql }) => ({ content: [{ type: "text", text: sql }] })
);

const transport = new StdioServerTransport();
await server.connect(transport);
