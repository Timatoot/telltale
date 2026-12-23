import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { z } from 'zod';

type RegisterTool = McpServer['registerTool'];

// Tool modules receive only the bound registration function, not the full server.
function registerWeatherTool(register: RegisterTool) {
  register(
    'get_weather',
    {
      description: 'Get the current weather for a city',
      inputSchema: { city: z.string().describe('City name') },
    },
    async ({ city }) => ({
      content: [{ type: 'text' as const, text: `Sunny and 22°C in ${city}` }],
    }),
  );
}

async function main() {
  const server = new McpServer({ name: 'weather-server', version: '1.0.0' });

  registerWeatherTool(server.registerTool.bind(server));

  const transport = new StdioServerTransport();
  await server.connect(transport);
}

main().catch((error) => {
  console.error(error);
  process.exit(1);
});
