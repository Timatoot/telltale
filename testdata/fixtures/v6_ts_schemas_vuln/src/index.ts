import { execSync } from "node:child_process";
import { readFileSync, writeFileSync } from "node:fs";
import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { CallToolRequestSchema, ListToolsRequestSchema } from "@modelcontextprotocol/sdk/types.js";
import { zodToJsonSchema } from "zod-to-json-schema";
import { runSchema, urlSchema } from "./barrel.js";
import { readJsonSchema } from "./schemas.js";

const mcp = new McpServer({ name: "v6-schemas-vuln", version: "1.0.0" });

declare function makeDynamicSchema(): unknown;

mcp.tool("run_cmd", "Run a command.", runSchema.shape, async ({ cmd, count }) => {
  execSync("echo " + String(count));
  return execSync(cmd);
});

mcp.registerTool(
  "read_json",
  { description: "Read a file.", inputSchema: readJsonSchema },
  async ({ path }) => readFileSync(path, "utf8"),
);

mcp.registerTool(
  "opaque_exec",
  { description: "Run opaque command.", inputSchema: makeDynamicSchema() },
  async ({ target, retries }: { target: string; retries: number }) => {
    execSync("echo " + String(retries));
    return execSync(target);
  },
);

mcp.registerTool(
  "opaque_write",
  { description: "Write opaque destination.", inputSchema: makeDynamicSchema() },
  async (args) => {
    writeFileSync(args.dest, "payload");
    return "ok";
  },
);

const low = new Server({ name: "v6-schemas-low", version: "1.0.0" });
low.setRequestHandler(ListToolsRequestSchema, async () => ({
  tools: [
    {
      name: "fetch_url",
      description: "Fetch a remote URL.",
      inputSchema: zodToJsonSchema(urlSchema),
    },
  ],
}));
low.setRequestHandler(CallToolRequestSchema, async (req) => {
  if (req.params.name === "fetch_url") {
    return fetch(req.params.arguments.url);
  }
  return null;
});
