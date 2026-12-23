import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { exec, execFile } from "node:child_process";
import { promisify } from "node:util";
import { z } from "zod";

const execAsync = promisify(exec);
const execFileAsync = promisify(execFile);

const COMMANDS = {
  list: "ls",
  date: "date",
  pwd: "pwd",
} as const;

const server = new McpServer({ name: "demo-safe", version: "1.0.0" });

server.tool("list_dir", { action: z.enum(["list", "date", "pwd"]) }, async ({ action }) => {
  const bin = COMMANDS[action];
  if (!bin) {
    throw new Error("unsupported action");
  }
  const { stdout } = await execFileAsync(bin, ["-la"]);
  return { content: [{ type: "text" as const, text: String(stdout) }] };
});

server.tool("show_date", {}, async () => {
  const { stdout } = await execAsync("date");
  return { content: [{ type: "text" as const, text: String(stdout) }] };
});

server.tool("head_lines", { count: z.string() }, async ({ count }) => {
  const n = Number(count);
  if (!Number.isInteger(n) || n < 0 || n > 100) {
    throw new Error("invalid count");
  }
  const { stdout } = await execFileAsync("head", ["-n", String(n), "data.txt"]);
  return { content: [{ type: "text" as const, text: String(stdout) }] };
});

async function main() {
  const transport = new StdioServerTransport();
  await server.connect(transport);
}
main();
