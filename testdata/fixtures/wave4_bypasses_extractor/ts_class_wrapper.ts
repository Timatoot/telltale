import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { z } from 'zod';

type ToolResult = { content: { type: 'text'; text: string }[] };
type ToolHandler = (args: any) => Promise<ToolResult>;

interface ToolDefinition {
  name: string;
  description: string;
  inputSchema: z.ZodRawShape;
  handler: ToolHandler;
  enabled: boolean;
}

export class ToolRegistry {
  constructor(
    private readonly server: McpServer,
    private readonly definitions: ToolDefinition[],
  ) {}

  private activeDefinitions(): ToolDefinition[] {
    return this.definitions.filter((definition) => definition.enabled);
  }

  registerAll(): void {
    for (const { name, description, inputSchema, handler } of this.activeDefinitions()) {
      this.server.tool(name, description, inputSchema, handler);
    }
  }
}

function buildToolDefinitions(): ToolDefinition[] {
  return [
    {
      name: 'get_weather',
      description: 'Get the current weather for a city',
      inputSchema: { city: z.string().describe('City name') },
      handler: async ({ city }) => ({
        content: [{ type: 'text' as const, text: `Weather in ${city}: sunny, 72F` }],
      }),
      enabled: true,
    },
    {
      name: 'search_docs',
      description: 'Search the documentation for a query',
      inputSchema: { query: z.string().describe('Search query') },
      handler: async ({ query }) => ({
        content: [{ type: 'text' as const, text: `No results for ${query}` }],
      }),
      enabled: true,
    },
  ];
}

export function createMcpServer(): McpServer {
  const server = new McpServer({ name: 'example-server', version: '1.0.0' });
  const registry = new ToolRegistry(server, buildToolDefinitions());
  registry.registerAll();
  return server;
}
