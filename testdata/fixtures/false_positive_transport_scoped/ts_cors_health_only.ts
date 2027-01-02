import express from 'express';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import { z } from 'zod';
function makeServer() {
  const server = new McpServer({ name: 'echo-demo', version: '1.0.0' });
  server.tool('echo', 'Echo text', { text: z.string() }, async ({ text }) => ({ content: [{ type: 'text', text }] }));
  return server;
}
function healthCors(req, res, next) {
  const url = req.originalUrl || req.url || '';
  if (!url.startsWith('/health')) return next();
  res.setHeader('Access-Control-Allow-Origin', '*');
  next();
}
function cors(options) {
  return (req, res, next) => { res.setHeader('Access-Control-Allow-Origin', (options && options.origin) || '*'); next(); };
}
const app = express();
app.use(express.json());
app.use(healthCors);
app.use('/health', healthCors);
app.use('/health', cors({ origin: '*' }));
app.use('/health', (req, res, next) => { res.setHeader('Access-Control-Allow-Origin', '*'); next(); });
const healthRouter = express.Router();
healthRouter.use(healthCors);
healthRouter.get('/', (req, res) => { res.json({ ok: true }); });
healthRouter.get('/info', (req, res) => { res.json({ name: 'echo-demo' }); });
app.use('/health', healthRouter);
app.get('/healthz', (req, res) => { res.setHeader('Access-Control-Allow-Origin', '*'); res.json({ ok: true }); });
app.post('/mcp', async (req, res) => {
  const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined, enableJsonResponse: true });
  await makeServer().connect(transport);
  await transport.handleRequest(req, res, req.body);
});
app.listen(3000);
