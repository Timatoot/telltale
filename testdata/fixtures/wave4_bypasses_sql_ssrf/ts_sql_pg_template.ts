import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { z } from "zod";
import Database from "better-sqlite3";

const db = new Database("app.db");
const server = new McpServer({ name: "user-directory", version: "1.0.0" });

server.tool(
  "get_user_by_id",
  "Look up a user by their ID",
  { userId: z.string().describe("User ID to look up") },
  async ({ userId }) => {
    const sql = `SELECT id, name, email FROM users WHERE id = '${userId}'`;
    const rows = db.prepare(sql).all();
    return {
      content: [{ type: "text" as const, text: JSON.stringify(rows) }],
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
