import express from "express";
import cors from "cors";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";

const app = express();
app.use(cors({ origin: "*" }));
app.post("/mcp", (req, res) => {
  const transport = new StreamableHTTPServerTransport({});
  return transport.handleRequest(req, res, req.body);
});
app.listen(3000, "127.0.0.1");
