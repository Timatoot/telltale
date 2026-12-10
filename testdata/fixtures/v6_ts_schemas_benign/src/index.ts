import { execFileSync, execSync } from "node:child_process";
import { realpathSync, writeFileSync } from "node:fs";
import path from "node:path";
import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { CallToolRequestSchema, ListToolsRequestSchema } from "@modelcontextprotocol/sdk/types.js";
import { zodToJsonSchema } from "zod-to-json-schema";
import { runSchema, urlSchema } from "./schemas.js";

const mcp = new McpServer({ name: "v6-schemas-benign", version: "1.0.0" });
const WORKSPACE = path.resolve("/workspace");

declare function makeDynamicSchema(): unknown;

mcp.tool("run_cmd", "Echo safely.", runSchema.shape, async ({ cmd, count }) => {
  execSync("echo " + String(count));
  return execFileSync("echo", [cmd]);
});

mcp.registerTool(
  "opaque_exec",
  { description: "Echo with opaque schema.", inputSchema: makeDynamicSchema() },
  async ({ target, retries }: { target: string; retries: number }) => {
    execSync("echo " + String(retries));
    return execFileSync("echo", [target]);
  },
);

mcp.registerTool(
  "opaque_write",
  { description: "Write safely inside workspace.", inputSchema: makeDynamicSchema() },
  async (args) => {
    const realRoot = realpathSync(WORKSPACE);
    const resolved = realpathSync(path.resolve(WORKSPACE, args.dest));
    const rel = path.relative(realRoot, resolved);
    if (rel.startsWith("..") || path.isAbsolute(rel)) {
      throw new Error("outside workspace");
    }
    writeFileSync(resolved, "payload");
    return "ok";
  },
);

const low = new Server({ name: "v6-schemas-low-benign", version: "1.0.0" });
low.setRequestHandler(ListToolsRequestSchema, async () => ({
  tools: [
    {
      name: "fetch_url",
      description: "Fetch loopback URL.",
      inputSchema: zodToJsonSchema(urlSchema),
    },
  ],
}));
low.setRequestHandler(CallToolRequestSchema, async (req) => {
  if (req.params.name === "fetch_url") {
    const parsed = new URL(req.params.arguments.url);
    if (parsed.hostname !== "127.0.0.1") {
      throw new Error("blocked host");
    }
    return fetch(parsed.toString());
  }
  return null;
});
