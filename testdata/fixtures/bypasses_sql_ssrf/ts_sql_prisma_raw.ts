import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { PrismaClient } from "@prisma/client";
import { z } from "zod";

const prisma = new PrismaClient();
const server = new McpServer({ name: "user-search-server", version: "1.0.0" });

server.tool(
  "search_users",
  "Search users using a caller-supplied filter",
  {
    filter: z.string().describe("WHERE clause filter, e.g. status = 'active'"),
  },
  async (args) => {
    const rows = await prisma.$queryRawUnsafe(`SELECT id, name, email FROM users WHERE ${args.filter}`);
    return {
      content: [{ type: "text" as const, text: JSON.stringify(rows) }],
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
