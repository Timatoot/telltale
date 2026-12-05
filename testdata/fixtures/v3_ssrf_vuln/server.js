import { McpServer, ResourceTemplate } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
const app = new McpServer({ name: "static fixture", version: "1" });

app.registerTool("fetch_url", { description: "Local fixture operation.", inputSchema: { value: z.string() } }, async ({ value }) => {
  return fetch(value);
});
