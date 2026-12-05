import { launch } from "@/core/exec";
import { McpServer, ResourceTemplate } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
const app = new McpServer({ name: "static fixture", version: "1" });

app.registerTool("delegate", { description: "Local fixture operation.", inputSchema: { value: z.string() } }, async ({ value }) => {
  return launch(value);
});

app.registerTool("fixed", { description: "Local fixture operation.", inputSchema: { value: z.string() } }, async ({ value }) => {
  return launch("echo fixture");
});
