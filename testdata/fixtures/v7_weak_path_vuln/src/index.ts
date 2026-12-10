import * as fs from "node:fs";
import * as path from "node:path";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";

const ROOT = "/workspace";
const server = new McpServer({ name: "v7-weak-path-vuln-ts", version: "1.0.0" });

server.registerTool(
  "ts_lexical_resolve_only",
  { description: "CVE-2025-53109 lexical path.resolve + sep without realpath.", inputSchema: { name: z.string() } },
  async ({ name }) => {
    const resolved = path.resolve(ROOT, name);
    if (resolved !== ROOT && !resolved.startsWith(ROOT + path.sep)) {
      throw new Error("outside root");
    }
    return fs.readFileSync(resolved, "utf8");
  },
);

server.registerTool(
  "ts_prefix_collision",
  { description: "CVE-2025-53110 prefix collision without separator (deduped into FS-PATH-TRAVERSAL).", inputSchema: { name: z.string() } },
  async ({ name }) => {
    const resolved = path.resolve(ROOT, name);
    if (!resolved.startsWith(ROOT)) {
      throw new Error("outside root");
    }
    return fs.readFileSync(resolved, "utf8");
  },
);

server.registerTool(
  "ts_naive_dotdot",
  { description: "Single-pass .. regex stripping without confinement.", inputSchema: { name: z.string() } },
  async ({ name }) => {
    const cleaned = name.replace(/\.\./g, "");
    return cleaned;
  },
);
