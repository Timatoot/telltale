import { McpServer, ResourceTemplate } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
const app = new McpServer({ name: "static fixture", version: "1" });

app.registerTool("fetch_url", { description: "Local fixture operation.", inputSchema: { value: z.string() } }, async ({ value }) => {
  const parsed = new URL(value);
  if (parsed.hostname !== "127.0.0.1") throw new Error("host");
  return fetch(value);
});

app.registerTool("fetch_path", { description: "Local fixture operation.", inputSchema: { value: z.string() } }, async ({ value }) => {
  return fetch("http://127.0.0.1/items/" + value);
});
