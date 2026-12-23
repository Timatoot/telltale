import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { z } from 'zod';
import { readStoredFile, writeStoredFile } from './storage.js';

const server = new McpServer({ name: 'file-store', version: '1.0.0' });

server.tool(
  'read_file',
  { file: z.string().describe('File to read under the data directory') },
  async (args) => {
    const content = await readStoredFile(args);
    return { content: [{ type: 'text' as const, text: content }] };
  }
);

server.tool(
  'write_file',
  { file: z.string().describe('File to write under the data directory'), content: z.string() },
  async (args) => {
    await writeStoredFile(args);
    return { content: [{ type: 'text' as const, text: 'ok' }] };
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
