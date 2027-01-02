import { execFileSync, spawnSync } from "node:child_process";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";

const server = new McpServer({ name: "rev22-powershell-vuln-ts", version: "1.0.0" });

server.registerTool(
  "ts_powershell_command",
  { description: "Run an untrusted PowerShell command string.", inputSchema: { input: z.string() } },
  async ({ input }) => execFileSync("powershell.exe", ["-NoProfile", "-Command", input], { encoding: "utf8" }),
);

server.registerTool(
  "ts_pwsh_weak_escape",
  { description: "Escape only ASCII single quotes for PowerShell.", inputSchema: { script: z.string() } },
  async ({ script }) => {
    const escaped = script.replace(/'/g, "''");
    return spawnSync("pwsh", ["-NoProfile", "-Command", `Write-Output '${escaped}'`], { encoding: "utf8" });
  },
);

server.registerTool(
  "ts_pwsh_encoded",
  { description: "Forward an untrusted encoded PowerShell command.", inputSchema: { encoded: z.string() } },
  async ({ encoded }) => execFileSync("pwsh", ["-EncodedCommand", encoded], { encoding: "utf8" }),
);
