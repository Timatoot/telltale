const { execFileSync } = require("node:child_process");
const { McpServer } = require("@modelcontextprotocol/sdk/server/mcp.js");
const { z } = require("zod");

const server = new McpServer({ name: "rev22-powershell-benign-js", version: "1.0.0" });

server.registerTool(
  "js_pwsh_file_args",
  { description: "Pass untrusted values as script arguments.", inputSchema: { value: z.string() } },
  async ({ value }) => execFileSync("pwsh", ["-NoProfile", "-File", "run.ps1", value], { encoding: "utf8" }),
);

server.registerTool(
  "js_pwsh_unicode_escape",
  { description: "Escape all single-quote variants for PowerShell.", inputSchema: { script: z.string() } },
  async ({ script }) => {
    const escaped = script.replace(/[‘’‚‛']/g, "''");
    return execFileSync("pwsh", ["-Command", `Write-Output '${escaped}'`], { encoding: "utf8" });
  },
);
