import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";

export type ToolRegistrar = (server: McpServer) => void;

export interface FetchToolOptions {
  userAgent?: string;
  timeoutMs?: number;
}

export function createFetchToolRegistrar(options: FetchToolOptions = {}): ToolRegistrar {
  const userAgent = options.userAgent ?? "fetch-server/1.0.0";
  return (server) => {
    server.registerTool(
      "fetch_url",
      {
        description: "Fetch the contents of a URL and return them as text",
        inputSchema: {
          url: z.string().url().describe("The URL to fetch"),
        },
      },
      async ({ url }) => {
        const response = await fetch(url, {
          headers: { "User-Agent": userAgent },
          signal: AbortSignal.timeout(options.timeoutMs ?? 10_000),
        });
        const text = await response.text();
        return { content: [{ type: "text" as const, text }] };
      },
    );
  };
}
