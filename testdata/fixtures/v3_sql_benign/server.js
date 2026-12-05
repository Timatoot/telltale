import { DatabaseSync } from "node:sqlite";
const db = new DatabaseSync(":memory:");
import { McpServer, ResourceTemplate } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
const app = new McpServer({ name: "static fixture", version: "1" });

app.registerTool("lookup", { description: "Local fixture operation.", inputSchema: { value: z.string() } }, async ({ value }) => {
  return db.prepare("SELECT * FROM records WHERE id = ?").get(value);
});
