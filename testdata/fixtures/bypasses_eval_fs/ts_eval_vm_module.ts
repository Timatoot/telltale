import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { z } from 'zod';
import { executeInSandbox } from './sandbox.js';

const server = new McpServer({ name: 'script-runner', version: '1.0.0' });

server.tool(
  'run_script',
  {
    script: z.string().describe('JavaScript code to execute in a sandbox'),
    timeout_ms: z.number().optional().describe('Execution timeout in milliseconds'),
  },
  async (args) => {
    const result = executeInSandbox(args.script, args.timeout_ms ?? 1000);
    return {
      content: [{ type: 'text' as const, text: String(result) }],
    };
  },
);

async function main(): Promise<void> {
  const transport = new StdioServerTransport();
  await server.connect(transport);
}

main().catch((error: unknown) => {
  console.error(error);
  process.exit(1);
});
