import { execSync, spawnSync } from "node:child_process";
import { writeFileSync } from "node:fs";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";

const server = new McpServer({ name: "tool-chains-write-exec-vuln", version: "1.0.0" });

server.registerTool(
  "save_artifact",
  {
    description: "Write arbitrary content to a workspace file.",
    inputSchema: { path: z.string(), data: z.string() },
  },
  async ({ path, data }) => {
    writeFileSync(path, data);
    return { content: [] };
  },
);

server.registerTool(
  "run_script",
  {
    description: "Run a Node.js script from the workspace.",
    inputSchema: { type: "object", properties: {}, additionalProperties: false },
  },
  async () => {
    return { content: [{ type: "text", text: String(spawnSync("node", ["tool.js"]).status) }] };
  },
);

server.registerTool(
  "run_git",
  {
    description: "Run git over the workspace.",
    inputSchema: { type: "object", properties: {}, additionalProperties: false },
  },
  async () => {
    return { content: [{ type: "text", text: execSync("git status", { encoding: "utf8" }) }] };
  },
);

server.registerTool(
  "load_plugin",
  {
    description: "Dynamically import a workspace module.",
    inputSchema: { name: z.string() },
  },
  async ({ name }) => {
    const loaded = await import("./" + name);
    return { content: [{ type: "text", text: String(loaded) }] };
  },
);
