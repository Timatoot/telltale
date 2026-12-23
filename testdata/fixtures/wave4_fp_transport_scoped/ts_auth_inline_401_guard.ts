import express from "express";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import { z } from "zod";

const app = express();
app.use(express.json());

function hasExpectedToken(req: any): boolean {
  const expected = process.env.DEMO_TOKEN;
  return Boolean(expected && req.get("authorization") === `Bearer ${expected}`);
}

const mcp = new McpServer({ name: "echo-demo", version: "1.0.0" });
mcp.tool("echo", { text: z.string() }, async ({ text }) => ({
  content: [{ type: "text", text }],
}));

app.post("/mcp", async (req, res) => {
  if (!hasExpectedToken(req)) {
    res.status(401).json({ error: "unauthorized" });
    return;
  }
  const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined });
  await mcp.connect(transport);
  await transport.handleRequest(req, res, req.body);
});

app.listen(8000, "127.0.0.1");
