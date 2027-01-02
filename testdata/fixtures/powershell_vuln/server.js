const { spawnSync } = require("node:child_process");
const { McpServer } = require("@modelcontextprotocol/sdk/server/mcp.js");
const { z } = require("zod");

const server = new McpServer({ name: "rev22-powershell-vuln-js", version: "1.0.0" });

server.registerTool(
  "js_powershell_argv",
  { description: "Run an untrusted PowerShell argv command.", inputSchema: { command: z.string() } },
  async ({ command }) => spawnSync("powershell", ["-Command", command], { encoding: "utf8" }),
);

server.registerTool(
  "js_pwsh_weak_escape",
  { description: "Escape only ASCII single quotes in a PowerShell script.", inputSchema: { script: z.string() } },
  async ({ script }) => {
    const escaped = script.replace(/'/g, "''");
    return spawnSync("pwsh", ["-NoProfile", "-Command", `Write-Output '${escaped}'`], { encoding: "utf8" });
  },
);
