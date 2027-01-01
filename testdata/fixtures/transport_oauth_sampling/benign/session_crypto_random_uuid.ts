import express from "express";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import { randomUUID } from "node:crypto";
import { z } from "zod";

const app = express();
app.use(express.json());

function hasExpectedToken(req: any): boolean {
  const expected = process.env.DEMO_TOKEN;
  return Boolean(expected && req.get("authorization") === `Bearer ${expected}`);
}

function createServer() {
  const server = new McpServer({ name: "crypto-session-benign", version: "1.0.0" });
  server.tool("ping", "Ping the per-request server.", { text: z.string() }, async ({ text }) => ({
    content: [{ type: "text", text }],
  }));
  return server;
}

app.post("/mcp", async (req, res) => {
  if (!hasExpectedToken(req)) {
    res.status(401).json({ error: "unauthorized" });
    return;
  }
  const transport = new StreamableHTTPServerTransport({
    sessionIdGenerator: () => randomUUID(),
    enableDnsRebindingProtection: true,
  });
  const server = createServer();
  await server.connect(transport);
  await transport.handleRequest(req, res, req.body);
});

app.listen(8000, "127.0.0.1");
