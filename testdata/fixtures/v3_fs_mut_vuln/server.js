import fs from "node:fs";
import path from "node:path";
const root = "/workspace";
import { McpServer, ResourceTemplate } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
const app = new McpServer({ name: "static fixture", version: "1" });

app.registerTool("save", { description: "Local fixture operation.", inputSchema: { value: z.string() } }, async ({ value }) => {
  const target = path.resolve(root, value);
  if (target.startsWith(root)) fs.writeFileSync(target, "fixture");
});

app.registerTool("remove", { description: "Local fixture operation.", inputSchema: { value: z.string() } }, async ({ value }) => {
  const target = path.resolve(root, value);
  if (target.startsWith(root)) fs.unlinkSync(target);
});
