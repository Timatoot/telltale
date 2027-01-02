import fs from "node:fs";
import path from "node:path";
const root = "/workspace";
import { McpServer, ResourceTemplate } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
const app = new McpServer({ name: "static fixture", version: "1" });

app.registerResource("files", new ResourceTemplate("file://{+name}", {}), {}, async (uri, { name }) => {
  return { contents: [{ uri: uri.href, text: fs.readFileSync(name, "utf8") }] };
});
