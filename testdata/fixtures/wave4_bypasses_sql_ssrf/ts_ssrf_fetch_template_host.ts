import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { z } from 'zod';

// Shared fetch implementation used for internal service calls.
const internalFetch = globalThis.fetch;

const server = new McpServer({ name: 'tenant-items', version: '1.0.0' });

server.tool(
  'get_tenant_items',
  { tenant: z.string().describe('Tenant subdomain to look up') },
  async (args) => {
    const url = new URL('https://internal.example.com/v1/items');
    url.hostname = `${args.tenant}.internal`;
    const response = await internalFetch(url);
    const body = await response.text();
    return { content: [{ type: 'text', text: body }] };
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
