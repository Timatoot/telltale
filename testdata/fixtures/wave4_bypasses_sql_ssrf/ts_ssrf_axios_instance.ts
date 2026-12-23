import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { z } from "zod";
import axios from "axios";

function createApiClient() {
  return axios.create({
    baseURL: "https://api.internal.example.com",
    timeout: 10000,
  });
}

const api = createApiClient();

async function fetchFromApi(endpoint: string): Promise<unknown> {
  const response = await api({ url: endpoint, method: "get" });
  return response.data;
}

const server = new McpServer({ name: "internal-api-proxy", version: "1.0.0" });

server.tool(
  "fetch_endpoint",
  "Fetch a path or URL from the internal API",
  { endpoint: z.string().describe("Path or full URL to fetch") },
  async (args) => {
    const data = await fetchFromApi(args.endpoint);
    return {
      content: [{ type: "text" as const, text: JSON.stringify(data) }],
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
