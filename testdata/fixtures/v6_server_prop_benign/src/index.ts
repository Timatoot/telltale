import { execFileSync } from "node:child_process";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import "./unrelated.js";

function registerSafe(server: any) {
  server.registerTool(
    "ts_safe_echo",
    { description: "Echo argument safely.", inputSchema: { text: z.string() } },
    async ({ text }: { text: string }) => execFileSync("echo", [text]),
  );
}

const mcp = new McpServer({ name: "v6-server-prop-benign", version: "1.0.0" });
registerSafe(mcp);
