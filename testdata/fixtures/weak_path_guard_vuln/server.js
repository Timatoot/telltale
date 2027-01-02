const fs = require("node:fs");
const path = require("node:path");
const { McpServer } = require("@modelcontextprotocol/sdk/server/mcp.js");
const { z } = require("zod");

const ROOT = "/workspace";
const server = new McpServer({ name: "v7-weak-path-vuln-js", version: "1.0.0" });

server.registerTool(
  "js_lexical_relative",
  { description: "CVE-2025-53109 lexical path.relative without realpath.", inputSchema: { name: z.string() } },
  async ({ name }) => {
    const resolved = path.resolve(ROOT, name);
    const rel = path.relative(ROOT, resolved);
    if (rel.startsWith("..") || path.isAbsolute(rel)) {
      throw new Error("outside root");
    }
    return fs.readFileSync(resolved, "utf8");
  },
);

server.registerTool(
  "js_uncanonicalized_join",
  { description: "Uncanonicalized path.join guarded only by includes(..).", inputSchema: { name: z.string() } },
  async ({ name }) => {
    const joined = path.join(ROOT, name);
    if (joined.includes("..")) {
      throw new Error("outside root");
    }
    return joined;
  },
);
