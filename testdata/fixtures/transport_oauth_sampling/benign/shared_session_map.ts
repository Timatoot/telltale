import express from "express";

const app = express();
app.use(express.json());

const transports = new Map<string, any>();
const sessions: Record<string, any> = {};

app.post("/mcp", async (req, res) => {
  const transport = transports.get(String(req.headers["mcp-session-id"]));
  await transport.handleRequest(req, res, req.body);
});

app.post("/sse", async (req, res) => {
  await sessions[String(req.headers["mcp-session-id"])].handleRequest(req, res);
});

app.listen(8000, "127.0.0.1");
