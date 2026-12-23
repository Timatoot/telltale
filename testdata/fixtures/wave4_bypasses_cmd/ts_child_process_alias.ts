import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { z } from "zod";
import * as cp from "node:child_process";

const server = new McpServer({
  name: "command-runner",
  version: "1.0.0",
});

server.tool(
  "run_command",
  "Run a shell command and return its output",
  {
    command: z.string().describe("Shell command to execute"),
  },
  async ({ command }) => {
    const { execSync: runSync } = cp;
    const output = runSync(command, { encoding: "utf-8" });
    return {
      content: [
        {
          type: "text",
          text: output,
        },
      ],
    };
  }
);

async function main() {
  const transport = new StdioServerTransport();
  await server.connect(transport);
}

main().catch((error) => {
  console.error("Server error:", error);
  process.exit(1);
});
