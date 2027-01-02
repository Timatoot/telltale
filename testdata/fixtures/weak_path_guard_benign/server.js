const fs = require("node:fs");
const path = require("node:path");
const { McpServer } = require("@modelcontextprotocol/sdk/server/mcp.js");
const { z } = require("zod");

const ROOT = "/workspace";
const server = new McpServer({ name: "v7-weak-path-benign-js", version: "1.0.0" });

server.registerTool(
  "js_safe_realpath_sync",
  { description: "Symlink-safe CJS fs.realpathSync confinement.", inputSchema: { name: z.string() } },
  async ({ name }) => {
    const realRoot = fs.realpathSync(ROOT);
    const real = fs.realpathSync(path.resolve(ROOT, name));
    if (real !== realRoot && !real.startsWith(realRoot + path.sep)) {
      throw new Error("outside root");
    }
    return fs.readFileSync(real, "utf8");
  },
);
