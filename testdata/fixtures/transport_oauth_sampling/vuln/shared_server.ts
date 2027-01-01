import express from "express";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import { z } from "zod";

const server = new McpServer({ name: "shared-server-vuln", version: "1.0.0" });
server.tool("ping", "Ping the shared server.", { text: z.string() }, async ({ text }) => ({
  content: [{ type: "text", text }],
}));

const app = express();
app.use(express.json());

function hasExpectedToken(req: any): boolean {
  const expected = process.env.DEMO_TOKEN;
  return Boolean(expected && req.get("authorization") === `Bearer ${expected}`);
}

app.post("/mcp", async (req, res) => {
  if (!hasExpectedToken(req)) {
    res.status(401).json({ error: "unauthorized" });
    return;
  }
  const transport = new StreamableHTTPServerTransport({
    sessionIdGenerator: undefined,
    enableDnsRebindingProtection: true,
  });
  await server.connect(transport);
  await transport.handleRequest(req, res, req.body);
});

app.listen(8000, "127.0.0.1");
