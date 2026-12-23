import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { execFileSync } from "node:child_process";
import { z } from "zod";

const server = new McpServer({ name: "git-demo", version: "1.0.0" });

server.tool("git_status", { directory: z.string() }, async ({ directory }) => {
  const stdout = execFileSync("git", ["-C", directory, "status", "--porcelain"], { encoding: "utf8" });
  return { content: [{ type: "text", text: stdout }] };
});

async function main(): Promise<void> {
  await server.connect(new StdioServerTransport());
}

void main();
