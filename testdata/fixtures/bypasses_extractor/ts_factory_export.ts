import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { createFetchToolRegistrar } from "./tools/fetch.js";

const server = new McpServer({
  name: "fetch-server",
  version: "1.0.0",
});

const registerFetchTool = createFetchToolRegistrar({ timeoutMs: 15_000 });
registerFetchTool(server);

const transport = new StdioServerTransport();
await server.connect(transport);
