import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { z } from "zod";
import * as fs from "node:fs";
import * as path from "node:path";

const ROOT = fs.realpathSync("/srv/workspace");
const server = new McpServer({ name: "stat-demo", version: "1.0.0" });

function isInside(root: string, child: string): boolean {
  const rel = path.relative(root, child);
  return rel === "" || (!rel.startsWith(".." + path.sep) && !path.isAbsolute(rel));
}

function resolveStatTarget(userPath: string): string {
  const joined = path.join(ROOT, userPath);
  const parentReal = fs.realpathSync(path.dirname(joined));
  if (!isInside(ROOT, parentReal)) throw new Error("outside");
  const target = path.join(parentReal, path.basename(joined));
  if (fs.existsSync(target) && fs.lstatSync(target).isSymbolicLink()) throw new Error("symlink");
  return target;
}

server.tool("stat_file", { target: z.string() }, async ({ target }) => {
  const safe = resolveStatTarget(target);
  const st = fs.statSync(safe);
  return { content: [{ type: "text", text: String(st.size) }] };
});

await server.connect(new StdioServerTransport());
