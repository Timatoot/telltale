import { spawn } from "node:child_process";
import express from "express";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";

spawn("node", ["server.js", "--allowed-hosts=*"]);
const app = express();
app.use((req, res, next) => {
  if (!req.headers.authorization) return res.sendStatus(401);
  next();
});
app.post("/mcp", (req, res) => {
  const transport = new StreamableHTTPServerTransport({});
  return transport.handleRequest(req, res);
});
app.listen(3000, "127.0.0.1");
