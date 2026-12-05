import { execSync, execFileSync } from "node:child_process";
import { McpServer, ResourceTemplate } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
const app = new McpServer({ name: "static fixture", version: "1" });

app.registerTool("launch", { description: "Local fixture operation.", inputSchema: { value: z.string() } }, async ({ value }) => {
  return execFileSync("printf", ["%s", value]);
});

app.registerTool("evaluate", { description: "Local fixture operation.", inputSchema: { value: z.string() } }, async ({ value }) => {
  return JSON.parse(value);
});
