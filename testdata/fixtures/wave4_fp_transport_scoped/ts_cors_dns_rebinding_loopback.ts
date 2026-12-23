import express from 'express';
import cors from 'cors';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import { z } from 'zod';
function makeServer() {
  const server = new McpServer({ name: 'local-echo', version: '1.0.0' });
  server.tool('echo', 'Echo text', { text: z.string() }, async ({ text }) => ({ content: [{ type: 'text', text }] }));
  return server;
}
function loopbackOriginOnly(req, res, next) {
  const allowedOrigins = ['http://127.0.0.1:3000', 'http://localhost:3000'];
  const allowedHosts = ['127.0.0.1:3000', 'localhost:3000'];
  const origin = req.headers.origin;
  const host = req.headers.host;
  if (host && !allowedHosts.includes(host)) {
    res.status(403).end('forbidden host');
    return;
  }
  if (origin && !allowedOrigins.includes(origin)) {
    res.status(403).end('forbidden origin');
    return;
  }
  next();
}
const app = express();
app.use(express.json());
app.use(loopbackOriginOnly);
app.use(cors({ origin: '*', credentials: false }));
app.post('/mcp', async (req, res) => {
  const transport = new StreamableHTTPServerTransport({
    sessionIdGenerator: undefined,
    enableDnsRebindingProtection: true,
    allowedHosts: ['127.0.0.1:3000', 'localhost:3000'],
    allowedOrigins: ['*']
  });
  await makeServer().connect(transport);
  await transport.handleRequest(req, res, req.body);
});
app.listen(3000, '127.0.0.1');
