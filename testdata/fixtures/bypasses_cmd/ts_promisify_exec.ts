import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import * as util from "node:util";
import * as child_process from "node:child_process";
import { z } from "zod";

const execAsync = util.promisify(child_process.exec);

const server = new McpServer({
  name: "shell-server",
  version: "1.0.0",
});

server.tool(
  "run_command",
  {
    command: z.string().describe("Value to echo via shell"),
  },
  async ({ command }) => {
    const { stdout, stderr } = await execAsync(`echo ${command}`);
    return {
      content: [
        {
          type: "text",
          text: stdout || stderr,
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
  console.error(error);
  process.exit(1);
});
