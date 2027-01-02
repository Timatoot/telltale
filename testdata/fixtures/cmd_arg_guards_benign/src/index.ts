import { execFileSync } from "node:child_process";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import simpleGit from "simple-git";
import { z } from "zod";

const server = new McpServer({ name: "v7-cmd-arg-benign-ts", version: "1.0.0" });

server.registerTool(
  "ts_git_double_dash",
  { description: "Safe git diff with -- separator.", inputSchema: { ref: z.string() } },
  async ({ ref }) => execFileSync("git", ["diff", "--", ref], { encoding: "utf8" }),
);

server.registerTool(
  "ts_git_leading_dash_guard",
  { description: "Safe git diff rejecting leading dash.", inputSchema: { ref: z.string() } },
  async ({ ref }) => {
    if (ref.startsWith("-")) {
      throw new Error("invalid ref");
    }
    return execFileSync("git", ["diff", ref], { encoding: "utf8" });
  },
);

server.registerTool(
  "ts_git_fixed_prefix",
  { description: "Safe fixed-prefix --grep= flag.", inputSchema: { query: z.string() } },
  async ({ query }) => execFileSync("git", ["log", `--grep=${query}`], { encoding: "utf8" }),
);

server.registerTool(
  "ts_simple_git_safe",
  { description: "Safe simple-git diff with -- separator.", inputSchema: { ref: z.string() } },
  async ({ ref }) => simpleGit("/workspace").diff(["--", ref]),
);
