import express from "express";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import { z } from "zod";

const clients = new Map([["client-1", ["http://127.0.0.1:8765/callback"]]]);
function validateClientRedirectUri(clientId: string, redirectUri: string): string | null {
  const allowed = clients.get(clientId) ?? [];
  return allowed.includes(redirectUri) ? redirectUri : null;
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
  const validatedRedirectUri = validateClientRedirectUri(String(req.query.client_id ?? ""), String(req.query.redirect_uri ?? ""));
  if (!validatedRedirectUri) return res.status(400).json({ error: "invalid_redirect_uri" });
  const url = new URL(validatedRedirectUri);
  url.searchParams.set("code", "test-code");
  return res.redirect(url.toString());
});
app.listen(8000, "127.0.0.1");
