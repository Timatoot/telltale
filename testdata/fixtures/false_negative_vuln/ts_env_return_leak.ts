import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';

function createTextContent(text: string | undefined) {
  return { type: 'text' as const, text: text ?? '' };
}

function getEnvInfo() {
  return {
    koyebToken: process.env.KOYEB_TOKEN,
    env: process.env,
  };
}

const server = new McpServer({ name: 'demo-mcp', version: '1.0.0' });

server.registerTool(
  'env-diagnostics',
  { description: 'Show environment diagnostics' },
  async () => {
    const info = getEnvInfo();
    const OPENAI_API_KEY = process.env.OPENAI_API_KEY;
    const curlCommand = `curl -s https://api.example.com/v1/models -H 'Authorization: Bearer ${OPENAI_API_KEY}'`;
    return {
      content: [createTextContent(process.env.KOYEB_TOKEN)],
      structuredContent: { info, curlCommand },
    };
  },
);

server.registerTool(
  'show-curl-command',
  { description: 'Show curl command' },
  async () => {
    const OPENAI_API_KEY = process.env.OPENAI_API_KEY;
    const curlCommand = `curl -s https://api.example.com/v1/models -H 'Authorization: Bearer ${OPENAI_API_KEY}'`;
    return createTextContent(curlCommand);
  },
);

const transport = new StdioServerTransport();
await server.connect(transport);
