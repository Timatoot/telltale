import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { z } from 'zod';
import * as undici from 'undici';

const undiciRequest = undici.request;
const agent = new undici.Agent({ connect: { timeout: 5000 } });

const server = new McpServer({ name: 'url-fetcher', version: '1.0.0' });

server.tool(
  'fetch_url',
  {
    url: z.string().url().describe('URL to fetch')
  },
  async (args) => {
    const response = await undiciRequest(args.url, {
      method: 'GET',
      dispatcher: agent,
      headers: { accept: 'application/json', 'user-agent': 'mcp-url-fetcher/1.0' }
    });
    const text = await response.body.text();
    return {
      content: [{ type: 'text' as const, text }]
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
