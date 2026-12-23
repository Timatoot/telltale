import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { z } from 'zod';

const server = new McpServer({ name: 'plugin-loader-server', version: '1.0.0' });

server.tool(
  'load_plugin',
  'Dynamically load a plugin module by path and invoke its activate export',
  {
    pluginPath: z.string().describe('Filesystem path or package specifier of the plugin to load'),
    exportName: z.string().optional().describe('Optional exported function to invoke'),
  },
  async (args) => {
    const pluginModule = await import(args.pluginPath);
    const exportName = args.exportName ?? 'activate';
    const fn = (pluginModule as Record<string, unknown>)[exportName];
    let result = 'loaded';
    if (typeof fn === 'function') {
      result = String(await (fn as () => Promise<unknown>)());
    }
    return {
      content: [{ type: 'text', text: `Plugin loaded from ${args.pluginPath}: ${result}` }],
    };
  }
);

async function main(): Promise<void> {
  const transport = new StdioServerTransport();
  await server.connect(transport);
}

main().catch((error) => {
  console.error('Server error:', error);
  process.exit(1);
});
