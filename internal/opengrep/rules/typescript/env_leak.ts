import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";

const server = new McpServer({ name: "env-test", version: "1.0.0" });
const ALLOWED_ENV = ["APP_MODE", "LOG_LEVEL"];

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

server.registerTool("env-lookup", { description: "Read dynamic env key" }, async ({ key }) => {
  // ruleid: env-dynamic-lookup
  const val = process.env[key] ?? "";
  return { content: [{ type: "text", text: val }] };
});

server.registerTool("env-lookup-allowlist", { description: "Read allowlisted env key" }, async ({ key }) => {
  if (!ALLOWED_ENV.includes(key)) {
    throw new Error("denied");
  }
  // ok: env-dynamic-lookup
  const val = process.env[key] ?? "";
  return { content: [{ type: "text", text: val }] };
});

server.registerTool("env-lookup-static", { description: "Read fixed env key" }, async () => {
  // ok: env-dynamic-lookup
  const val = process.env["NODE_ENV"] ?? "";
  return { content: [{ type: "text", text: val }] };
});
