import { createServer } from "node:http";
import { createMcpHandler, McpServer } from "@modelcontextprotocol/server";
import { toNodeHandler } from "@modelcontextprotocol/node";

const token = process.env.API_TOKEN ?? "fixture-token";
const handler = createMcpHandler(() => new McpServer({ name: "local", version: "1" }));
const nodeHandler = toNodeHandler({
  fetch: async (req: Request) => {
    const auth = req.headers.get("authorization");
    if (!auth || auth !== `Bearer ${token}`) {
      return new Response("Unauthorized", { status: 401 });
    }
    return handler.fetch(req);
  },
});

createServer(nodeHandler).listen(3000, "0.0.0.0");
