import * as fs from "node:fs";
import * as path from "node:path";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";

const ROOT = "/workspace";
const server = new McpServer({ name: "v7-weak-path-benign-ts", version: "1.0.0" });

server.registerTool(
  "ts_safe_realpath_sync",
  { description: "Symlink-safe fs.realpathSync + path.sep confinement.", inputSchema: { name: z.string() } },
  async ({ name }) => {
    const realRoot = fs.realpathSync(ROOT);
    const real = fs.realpathSync(path.resolve(ROOT, name));
    if (real !== realRoot && !real.startsWith(realRoot + path.sep)) {
      throw new Error("outside root");
    }
    return fs.readFileSync(real, "utf8");
  },
);

server.registerTool(
  "ts_safe_realpath_promises",
  { description: "Symlink-safe fs.promises.realpath + path.relative confinement.", inputSchema: { name: z.string() } },
  async ({ name }) => {
    const realRoot = await fs.promises.realpath(ROOT);
    const real = await fs.promises.realpath(path.resolve(ROOT, name));
    const rel = path.relative(realRoot, real);
    if (rel.startsWith("..") || path.isAbsolute(rel)) {
      throw new Error("outside root");
    }
    return fs.promises.readFile(real, "utf8");
  },
);
