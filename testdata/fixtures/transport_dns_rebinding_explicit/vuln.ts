import express from "express";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";

const app = express();
app.use((req, res, next) => {
  if (!req.headers.authorization) return res.sendStatus(401);
  next();
});
app.post("/disabled", (req, res) => {
  const transport = new StreamableHTTPServerTransport({ enableDnsRebindingProtection: false });
  return transport.handleRequest(req, res);
});
app.post("/wildcard-hosts", (req, res) => {
  const transport = new StreamableHTTPServerTransport({ allowedHosts: ["*"] });
  return transport.handleRequest(req, res);
});
app.post("/wildcard-origins", (req, res) => {
  const transport = new StreamableHTTPServerTransport({ allowedOrigins: ["*"] });
  return transport.handleRequest(req, res);
});
app.listen(3000, "127.0.0.1");
