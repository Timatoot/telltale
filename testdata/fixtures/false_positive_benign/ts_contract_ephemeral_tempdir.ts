import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { z } from "zod";
import { mkdtemp, writeFile, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import * as path from "node:path";

const server = new McpServer({ name: 'temp-demo', version: '1.0.0' });
server.registerTool('get_normalized_text', { description: 'Normalize supplied text via scratch space', inputSchema: { text: z.string() }, annotations: { readOnlyHint: true } }, async ({ text }) => {
  const dir = await mkdtemp(path.join(tmpdir(), 'demo-'));
  try {
    const scratch = path.join(dir, 'out.txt');
    await writeFile(scratch, text.trim());
    const out = await readFile(scratch, 'utf8');
    return { content: [{ type: 'text', text: out }] };
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});
async function main(): Promise<void> { await server.connect(new StdioServerTransport()); }
main().catch((e) => { console.error(e); process.exit(1); });
