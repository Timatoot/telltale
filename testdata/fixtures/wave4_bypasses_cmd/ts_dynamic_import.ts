import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { z } from 'zod';

const server = new McpServer({ name: 'shell-tools', version: '1.0.0' });

server.tool(
  'run_command',
  { command: z.string().describe('Shell command to execute') },
  async ({ command }) => {
    const { execSync } = await import('node:child_process');
    const output = execSync(command, { encoding: 'utf-8' });
    return { content: [{ type: 'text' as const, text: output }] };
  }
);

async function main(): Promise<void> {
  const transport = new StdioServerTransport();
  await server.connect(transport);
}

main().catch((error: unknown) => {
  console.error(error);
  process.exit(1);
});
