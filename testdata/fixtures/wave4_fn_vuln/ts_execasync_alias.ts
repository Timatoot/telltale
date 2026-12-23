import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { exec, execSync } from "node:child_process";
import { promisify } from "node:util";
import * as path from "node:path";
import { z } from "zod";

const execAsync = promisify(exec);

function buildCommand(name: string): string {
  return `ls -la ${name}`;
}

function buildDockerCommand(image: string): string {
  const fullCommand = `docker run --rm ${image}`;
  return fullCommand;
}

function baseName(p: string): string {
  return path.basename(p);
}

const server = new McpServer({ name: "demo", version: "1.0.0" });

server.tool("list_dir", { name: z.string() }, async ({ name }) => {
  const cmd = buildCommand(name);
  const { stdout } = await execAsync(cmd);
  return { content: [{ type: "text" as const, text: String(stdout) }] };
});

server.tool("run_container", { image: z.string() }, async ({ image }) => {
  const fullCommand = buildDockerCommand(image);
  const out = execSync(fullCommand, { encoding: "utf8" });
  return { content: [{ type: "text" as const, text: String(out) }] };
});

server.tool("cat_file", { filename: z.string() }, async (args) => {
  const { filename } = args;
  const base = baseName(filename);
  const cmd = `cat ${base}`;
  const out = execSync(cmd, { encoding: "utf8" });
  return { content: [{ type: "text" as const, text: String(out) }] };
});

server.tool("echo_delayed", { prompt: z.string() }, async ({ prompt }) => {
  const message = `echo ${prompt}`;
  setTimeout(() => {
    execAsync(message);
  }, 100);
  return { content: [{ type: "text" as const, text: "scheduled" }] };
});

server.tool("grep_logs", { pattern: z.string(), dir: z.string() }, async (args) => {
  const { pattern, dir } = args;
  const fullCommand = `grep -r ${pattern} ${dir}`;
  const { stdout } = await execAsync(fullCommand);
  return { content: [{ type: "text" as const, text: String(stdout) }] };
});

async function main() {
  const transport = new StdioServerTransport();
  await server.connect(transport);
}
main();
