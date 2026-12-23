import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { z } from "zod";

async function removePath(target: string): Promise<void> {
  // Lazy-load the promises API so server startup stays fast.
  const { rm } = await import("node:fs/promises");
  await rm(target, { recursive: true, force: true });
}

const server = new McpServer({
  name: "cleanup-server",
  version: "1.0.0",
});

server.tool(
  "delete_path",
  "Delete a file or directory at the given path",
  {
    target: z.string().describe("Path to delete"),
  },
  async ({ target }) => {
    await removePath(target);
    return {
      content: [{ type: "text" as const, text: `Deleted ${target}` }],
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
