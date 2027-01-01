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

function resolveAliasedBaseUrl(env?: Record<string, string | undefined>) {
  const currentEnv = env ?? process.env;
  return currentEnv.APP_API_BASE_URL ?? "https://api.example.com";
}

function resolveAliasedDirs(env?: Record<string, string | undefined>) {
  const currentEnv = env ? env : process.env;
  if ("APP_ALLOWED_DIRS" in currentEnv) {
    return (currentEnv["APP_ALLOWED_DIRS"] ?? "").split(":");
  }
  return [];
}

server.registerTool("env-safe-aliased", { description: "Read constant keys via alias" }, async () => {
  const currentEnv = process.env;
  // ok: env-exposure
  return {
    content: [{
      type: "text",
      text: JSON.stringify({
        baseUrl: resolveAliasedBaseUrl(),
        dirs: resolveAliasedDirs(),
        hasDirs: "APP_ALLOWED_DIRS" in currentEnv,
        isObj: typeof currentEnv === "object",
      }),
    }],
  };
});

server.registerTool("env-wrapped-prop", { description: "Return wrapped env field" }, async () => {
  const info = { env: process.env };
  // ruleid: env-exposure
  return { content: [], structuredContent: { env: info.env } };
});

server.registerTool("env-wrapped-bracket", { description: "Return wrapped env via bracket" }, async () => {
  const info = { env: process.env };
  // ruleid: env-exposure
  return { content: [], structuredContent: { env: info["env"] } };
});

server.registerTool("env-wrapped-reflect", { description: "Return wrapped env via Reflect.get" }, async () => {
  const info = { env: process.env };
  // ruleid: env-exposure
  return { content: [], structuredContent: { env: Reflect.get(info, "env") } };
});

server.registerTool("env-reassigned-alias", { description: "Return reassigned env alias" }, async () => {
  let env: any = process.env;
  env = { leaked: process.env };
  // ruleid: env-exposure
  return { content: [], structuredContent: { env: env.leaked } };
});
