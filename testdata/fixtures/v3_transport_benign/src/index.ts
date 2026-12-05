import express from "express";
import cors from "cors";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";

const app = express();
app.use(cors({ origin: "http://localhost" }));
app.use((req, res, next) => {
  if (!req.headers.authorization || req.headers.authorization !== process.env.FIXTURE_AUTHORIZATION) {
    return res.sendStatus(401);
  }
  next();
});
app.post("/mcp", (req, res) => {
  const transport = new StreamableHTTPServerTransport({ enableDnsRebindingProtection: true });
  return transport.handleRequest(req, res, req.body);
});
app.listen(3000, "0.0.0.0");
