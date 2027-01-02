import { createServer } from "node:http";
import { createMcpHandler, McpServer } from "@modelcontextprotocol/server";
import { toNodeHandler } from "@modelcontextprotocol/node";

const handler = createMcpHandler(() => new McpServer({ name: "local", version: "1" }));
const nodeHandler = toNodeHandler({
  fetch: async (req: Request) => handler.fetch(req),
});

createServer(nodeHandler).listen(3000, "0.0.0.0");
