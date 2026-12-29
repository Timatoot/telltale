import express from "express";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";

function isLocalhostOrigin(origin: string): boolean {
  try {
    const url = new URL(origin);
    return url.hostname === "localhost" || url.hostname === "127.0.0.1";
  } catch {
    return false;
  }
}

const app = express();
app.use((req, res, next) => {
  const origin = req.headers.origin;
  if (origin && !isLocalhostOrigin(origin)) {
    res.writeHead(403, { "Content-Type": "application/json" });
    res.end();
    return;
  }
  next();
});
app.post("/mcp", (req, res) => new StreamableHTTPServerTransport({}).handleRequest(req, res));
app.listen(3000, "127.0.0.1");
