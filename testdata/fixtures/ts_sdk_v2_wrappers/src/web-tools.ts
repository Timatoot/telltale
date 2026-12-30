import { McpServer } from "@modelcontextprotocol/core";
import { z } from "zod";
import { dialectNeutral } from "./schema-helpers.js";

export function registerWebFetchTool(server: McpServer, toolName?: string) {
  server.registerTool(
    toolName || "web_fetch_sdk",
    {
      description: "Fetch a URL",
      inputSchema: dialectNeutral(z.object({ url: z.string().describe("URL to inspect") })),
    },
    async ({ url }) => ({ content: [{ type: "text", text: url }] }),
  );
}
