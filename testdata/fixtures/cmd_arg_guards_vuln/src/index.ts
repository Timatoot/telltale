import { execFileSync } from "node:child_process";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { chromium } from "playwright";
import simpleGit from "simple-git";
import { z } from "zod";

const server = new McpServer({ name: "v7-cmd-arg-vuln-ts", version: "1.0.0" });

server.registerTool(
  "ts_git_show",
  { description: "Leading-tainted git show ref.", inputSchema: { ref: z.string() } },
  async ({ ref }) => execFileSync("git", ["show", `${ref}:README.md`], { encoding: "utf8" }),
);

server.registerTool(
  "ts_simple_git_raw",
  { description: "simple-git raw wrapper with untrusted arg.", inputSchema: { ref: z.string() } },
  async ({ ref }) => simpleGit("/workspace").raw(["log", ref]),
);

server.registerTool(
  "ts_curl_fetch",
  { description: "curl argv injection with untrusted option/URL.", inputSchema: { target: z.string() } },
  async ({ target }) => execFileSync("curl", ["-s", target], { encoding: "utf8" }),
);

server.registerTool(
  "ts_playwright_launch",
  { description: "Playwright launch args injection.", inputSchema: { flag: z.string() } },
  async ({ flag }) => {
    const browser = await chromium.launch({ args: [flag] });
    await browser.close();
    return "launched";
  },
);
