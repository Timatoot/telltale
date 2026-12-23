import express from "express";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import { z } from "zod";

const DEMO_TOKEN = process.env.DEMO_TOKEN ?? "demo-token";

function makeRequireBearer() {
  return (req: express.Request, res: express.Response, next: express.NextFunction) => {
    if (req.headers.authorization !== `Bearer ${DEMO_TOKEN}`) {
      res.status(401).json({ error: "unauthorized" });
      return;
    }
    next();
  };
}

const app = express();
app.use(express.json());
app.use("/mcp", makeRequireBearer());

const mcp = new McpServer({ name: "echo-demo", version: "1.0.0" });
mcp.tool("echo", { text: z.string() }, async ({ text }) => ({
  content: [{ type: "text", text }],
}));

app.post("/mcp", async (req, res) => {
  const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined });
  await mcp.connect(transport);
  await transport.handleRequest(req, res, req.body);
});

app.listen(8000, "127.0.0.1");
