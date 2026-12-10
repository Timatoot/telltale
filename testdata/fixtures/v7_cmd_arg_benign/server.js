const { execFileSync } = require("node:child_process");
const { McpServer } = require("@modelcontextprotocol/sdk/server/mcp.js");
const { z } = require("zod");

const server = new McpServer({ name: "v7-cmd-arg-benign-js", version: "1.0.0" });

server.registerTool(
  "js_git_allowlist",
  { description: "Safe literal allowlist for git ref.", inputSchema: { ref: z.string() } },
  async ({ ref }) => {
    const allowed = ["main", "stable"];
    if (!allowed.includes(ref)) {
      throw new Error("disallowed ref");
    }
    return execFileSync("git", ["diff", ref], { encoding: "utf8" });
  },
);

server.registerTool(
  "js_safe_binary",
  { description: "Safe non-high-risk binary.", inputSchema: { msg: z.string() } },
  async ({ msg }) => execFileSync("echo", [msg], { encoding: "utf8" }),
);
