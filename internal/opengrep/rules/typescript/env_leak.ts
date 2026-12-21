import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";

const server = new McpServer({ name: "env-test", version: "1.0.0" });

function getEnvInfo() {
  return { koyebToken: process.env.KOYEB_TOKEN, env: process.env };
}

function getSafeEnvInfo() {
  return { nodeEnv: process.env.NODE_ENV };
}

server.registerTool("env-diagnostics", { description: "Show environment diagnostics" }, async () => {
  const info = getEnvInfo();
  // ruleid: env-exposure
  return { content: [], structuredContent: { info } };
});

server.registerTool("env-safe", { description: "Show safe environment projection" }, async () => {
  const info = getSafeEnvInfo();
  // ok: env-exposure
  return { content: [{ type: "text", text: JSON.stringify(info) }] };
});
