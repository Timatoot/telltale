import fs from "node:fs";
import path from "node:path";
const root = "/workspace";
import { McpServer, ResourceTemplate } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
const app = new McpServer({ name: "static fixture", version: "1" });

app.registerTool("save", { description: "Local fixture operation.", inputSchema: { value: z.string() } }, async ({ value }) => {
  const realRoot = fs.realpathSync(root);
  const target = fs.realpathSync(path.resolve(root, value));
  const rel = path.relative(realRoot, target);
  if (rel.startsWith("..") || path.isAbsolute(rel)) throw new Error("outside workspace");
  fs.writeFileSync(target, "fixture");
});

app.registerTool("remove", { description: "Local fixture operation.", inputSchema: { value: z.string() } }, async ({ value }) => {
  const realRoot = fs.realpathSync(root);
  const target = fs.realpathSync(path.resolve(root, value));
  if (target === realRoot || target.startsWith(realRoot + path.sep)) fs.unlinkSync(target);
});
