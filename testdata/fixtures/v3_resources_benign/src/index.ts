import fs from "node:fs";
import path from "node:path";
const root = "/workspace";
import { McpServer, ResourceTemplate } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
const app = new McpServer({ name: "static fixture", version: "1" });

app.registerResource("files", new ResourceTemplate("file://{+name}", {}), {}, async (uri, { name }) => {
  const realRoot = fs.realpathSync(root);
  const target = fs.realpathSync(path.resolve(root, name));
  const rel = path.relative(realRoot, target);
  if (rel.startsWith("..") || path.isAbsolute(rel)) throw new Error("outside workspace");
  return { contents: [{ uri: uri.href, text: fs.readFileSync(target, "utf8") }] };
});
