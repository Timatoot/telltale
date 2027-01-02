import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { z } from "zod";

const execFileAsync = promisify(execFile);

const server = new McpServer({
  name: "git-diff-server",
  version: "1.0.0",
});

server.tool(
  "git_diff",
  {
    branch: z.string().describe("Branch name to compare against HEAD"),
  },
  async (args) => {
    const branchName = args.branch;
    const { stdout } = await execFileAsync("git", ["diff", branchName]);
    return {
      content: [{ type: "text" as const, text: stdout }],
    };
  }
);

async function main(): Promise<void> {
  const transport = new StdioServerTransport();
  await server.connect(transport);
}

main().catch((error) => {
  console.error(error);
  process.exit(1);
});
