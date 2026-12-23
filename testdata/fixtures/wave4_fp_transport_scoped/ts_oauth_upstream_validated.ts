import express from "express";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import { z } from "zod";

const registered = new Map<string, string[]>([
  ["client-1", ["http://127.0.0.1:8765/callback"]],
]);

function isRegisteredRedirectUri(clientId: string, redirectUri: string): boolean {
  const allowed = registered.get(clientId) ?? [];
  return allowed.includes(redirectUri);
}

const app = express();
app.use(express.json());
const mcp = new McpServer({ name: "demo-mcp", version: "1.0.0" });
mcp.tool("echo", { text: z.string() }, async ({ text }) => ({ content: [{ type: "text", text }] }));
app.post("/mcp", async (req, res) => {
  const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined });
  await mcp.connect(transport);
  await transport.handleRequest(req, res, req.body);
});
app.get("/oauth/authorize", (req, res) => {
  const clientId = req.query.client_id as string;
  const redirectUri = req.query.redirect_uri as string;
  if (!isRegisteredRedirectUri(clientId, redirectUri)) {
    return res.status(400).json({ error: "invalid_redirect_uri" });
  }
  return res.redirect(redirectUri);
});
app.listen(8000, "127.0.0.1");
