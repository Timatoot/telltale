import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { z } from "zod";
import * as fs from "node:fs/promises";
import * as path from "node:path";

const server = new McpServer({ name: "export-demo", version: "1.0.0" });
const EXPORT_DIR = "/tmp/exports";

server.tool(
  "export_record",
  { filename: z.string(), content: z.string() },
  async ({ filename, content }) => {
    const safe = filename.split(/[\\/]/).pop() ?? "file";
    const dest = path.join(EXPORT_DIR, `record_${safe}.txt`);
    await fs.writeFile(dest, content, "utf8");
    return { content: [{ type: "text", text: "ok" }] };
  },
);

await server.connect(new StdioServerTransport());
