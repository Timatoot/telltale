import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { z } from "zod";
import * as fs from "node:fs/promises";
import * as path from "node:path";

const server = new McpServer({ name: "session-demo", version: "1.0.0" });
const sessions = new Map<string, { outputDir: string }>([
  ["demo-session", { outputDir: "/tmp/session-demo" }],
]);

server.tool(
  "close_session",
  { sessionId: z.string() },
  async ({ sessionId }) => {
    const session = sessions.get(sessionId);
    if (!session) {
      throw new Error("unknown session");
    }
    const dest = path.join(session.outputDir, "close-session.txt");
    await fs.writeFile(dest, "closed\n", "utf8");
    return { content: [{ type: "text", text: "closed" }] };
  },
);

await server.connect(new StdioServerTransport());
