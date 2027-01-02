import express from "express";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import { z } from "zod";
import { gate } from "./gate.js";

const app = express();
app.use(express.json());
app.use("/mcp", gate);

function makeServer() {
  const server = new McpServer({ name: "demo", version: "1.0.0" });
  server.tool("add", { a: z.number(), b: z.number() }, async ({ a, b }) => ({ content: [{ type: "text", text: String(a + b) }] }));
  return server;
}

app.post("/mcp", async (req, res) => {
  const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined });
  const server = makeServer();
  await server.connect(transport);
  await transport.handleRequest(req, res, req.body);
});

app.listen(8080, "0.0.0.0");
