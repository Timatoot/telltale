import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { DatabaseSync } from "node:sqlite";
import { z } from "zod";

const db = new DatabaseSync(":memory:");
const server = new McpServer({ name: "events-demo", version: "1.0.0" });

server.tool("recent_events", { limit: z.string() }, async ({ limit }) => {
  const safeLimit = parseInt(limit, 10);
  const query = `SELECT id, kind FROM events ORDER BY id DESC LIMIT ${safeLimit}`;
  const rows = db.prepare(query).all();
  return { content: [{ type: "text", text: JSON.stringify(rows) }] };
});

await server.connect(new StdioServerTransport());
