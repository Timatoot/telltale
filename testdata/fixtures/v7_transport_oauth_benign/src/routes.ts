import express from "express";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";

const server = new McpServer({ name: "v7-transport-benign-ts", version: "1.0.0" });
server.registerTool("ts_ping", { description: "Health check tool." }, async () => "pong");

export const mcpRouter = express.Router();
mcpRouter.post("/", (req, res) => {
  const transport = new StreamableHTTPServerTransport({ enableDnsRebindingProtection: true });
  return transport.handleRequest(req, res);
});
