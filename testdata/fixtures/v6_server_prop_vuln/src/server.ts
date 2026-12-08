import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";

export const sharedServer = new McpServer({ name: "v6-shared", version: "1.0.0" });

export function createAppServer() {
  return new McpServer({ name: "v6-factory", version: "1.0.0" });
}
