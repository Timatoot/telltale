import { createMcpHandler, McpServer } from "@modelcontextprotocol/server";

export const handler = createMcpHandler(() => new McpServer({ name: "library", version: "1" }));
