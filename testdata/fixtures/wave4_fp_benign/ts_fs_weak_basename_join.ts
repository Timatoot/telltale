import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { z } from "zod";
import * as fs from "node:fs";
import * as path from "node:path";

const ROOT = "/srv/frames";
const server = new McpServer({ name: "frames-demo", version: "1.0.0" });

server.tool("frame_meta", { name: z.string() }, async ({ name }) => {
  const safeName = path.basename(name.replace(/[^a-zA-Z0-9._-]/g, "_")).replace(/^[.]+/, "");
  const full = path.join(ROOT, safeName);
  const st = fs.statSync(full);
  return { content: [{ type: "text", text: String(st.size) }] };
});

await server.connect(new StdioServerTransport());
