import fs from "node:fs";
import path from "node:path";
const root = "/workspace";
import { McpServer, ResourceTemplate } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
const app = new McpServer({ name: "static fixture", version: "1" });

app.registerTool("save", { description: "Local fixture operation.", inputSchema: { value: z.string() } }, async ({ value }) => {
  const target = path.resolve(root, value);
  const rel = path.relative(root, target);
  if (rel.startsWith("..") || path.isAbsolute(rel)) throw new Error("outside workspace");
  fs.writeFileSync(target, "fixture");
});

app.registerTool("remove", { description: "Local fixture operation.", inputSchema: { value: z.string() } }, async ({ value }) => {
  const target = path.resolve(root, value);
  if (target === root || target.startsWith(root + path.sep)) fs.unlinkSync(target);
});
