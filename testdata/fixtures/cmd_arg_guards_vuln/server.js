const { execFileSync } = require("node:child_process");
const { McpServer } = require("@modelcontextprotocol/sdk/server/mcp.js");
const { z } = require("zod");

const server = new McpServer({ name: "v7-cmd-arg-vuln-js", version: "1.0.0" });

server.registerTool(
  "js_git_upload",
  { description: "Dangerous git --upload-pack flag value.", inputSchema: { pack: z.string() } },
  async ({ pack }) => execFileSync("git", [`--upload-pack=${pack}`], { encoding: "utf8" }),
);

server.registerTool(
  "js_find_search",
  { description: "Find ignores -- for action flags.", inputSchema: { expr: z.string() } },
  async ({ expr }) => execFileSync("find", ["--", expr], { encoding: "utf8" }),
);
