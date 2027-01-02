import { spawnSync } from "node:child_process";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";

const server = new McpServer({ name: "rev22-powershell-benign-ts", version: "1.0.0" });

server.registerTool(
  "ts_pwsh_file_args",
  { description: "Pass untrusted values as script arguments.", inputSchema: { value: z.string() } },
  async ({ value }) => spawnSync("pwsh", ["-NoProfile", "-File", "/workspace/run.ps1", value], { encoding: "utf8" }),
);

server.registerTool(
  "ts_pwsh_unicode_escape",
  { description: "Escape ASCII and smart single quotes for PowerShell.", inputSchema: { command: z.string() } },
  async ({ command }) => {
    const escaped = command.replace(/['\u2018-\u201b]/g, "''");
    return spawnSync("pwsh", ["-NoProfile", "-Command", `Write-Output '${escaped}'`], { encoding: "utf8" });
  },
);

server.registerTool(
  "ts_pwsh_env_binding",
  { description: "Bind untrusted values through the environment.", inputSchema: { value: z.string() } },
  async ({ value }) => spawnSync("pwsh", ["-Command", "Write-Output $env:USER_VALUE"], {
    encoding: "utf8",
    env: { USER_VALUE: value },
  }),
);
