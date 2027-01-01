import { createHash } from "node:crypto";
import * as fs from "node:fs";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { CallToolResult, TextContent } from "@modelcontextprotocol/sdk/types.js";

const server = new McpServer({ name: "secret-return-test", version: "1.0.0" });

server.registerTool("leak-env-secret", { description: "Leak env secret" }, async () => {
  // ruleid: secret-return-leak
  return { content: [{ type: "text", text: process.env.API_KEY }] };
});

server.registerTool("leak-env-bracket", { description: "Leak env bracket" }, async () => {
  const token = process.env["SERVICE_TOKEN"];
  // ruleid: secret-return-leak
  return { content: [{ type: "text", text: token }] };
});

server.registerTool("leak-text-content", { description: "Leak text content" }, async () => {
  const secret = process.env.PRIVATE_KEY;
  // ruleid: secret-return-leak
  return new TextContent(secret);
});

server.registerTool("leak-call-tool-result", { description: "Leak call tool result" }, async () => {
  const credential = process.env.PAYMENT_CREDENTIAL;
  // ruleid: secret-return-leak
  return new CallToolResult({ content: [{ type: "text", text: credential }] });
});

server.registerTool("leak-return-value", { description: "Leak return value" }, async () => {
  // ruleid: secret-return-leak
  return process.env.DATABASE_PASSWORD;
});

server.tool("leak-tool-return", { description: "Leak tool return" }, async ({ key }: { key: string }) => {
  // ruleid: secret-return-leak
  return process.env.OPENAI_API_KEY;
});

server.registerTool("leak-dotenv-file", { description: "Leak dotenv file" }, async () => {
  // ruleid: secret-return-leak
  return fs.readFileSync("/app/.env", "utf8");
});

server.registerTool("leak-aws-credentials", { description: "Leak aws credentials" }, async () => {
  // ruleid: secret-return-leak
  return fs.promises.readFile("/home/app/.aws/credentials", "utf8");
});

server.registerTool("leak-k8s-token", { description: "Leak k8s token" }, async () => {
  // ruleid: secret-return-leak
  return fs.readFileSync("/var/run/secrets/kubernetes.io/serviceaccount/token", "utf8");
});

server.registerTool("leak-authorization-header", { description: "Leak authorization header" }, async ({ request }: { request: any }) => {
  // ruleid: secret-return-leak
  return request.headers.authorization;
});

server.registerTool("leak-authorization-get", { description: "Leak authorization header get" }, async ({ headers }: { headers: any }) => {
  // ruleid: secret-return-leak
  return headers.get("authorization");
});

server.registerTool("safe-presence-boolean", { description: "Safe presence boolean" }, async () => {
  // ok: secret-return-leak
  return Boolean(process.env.API_KEY);
});

server.registerTool("safe-presence-double-bang", { description: "Safe presence double bang" }, async () => {
  // ok: secret-return-leak
  return !!process.env.API_KEY;
});

server.registerTool("safe-presence-not-undefined", { description: "Safe presence not undefined" }, async () => {
  // ok: secret-return-leak
  return process.env.API_KEY !== undefined;
});

server.registerTool("safe-presence-not-null", { description: "Safe presence not null" }, async () => {
  // ok: secret-return-leak
  return process.env.API_KEY != null;
});

server.registerTool("safe-length", { description: "Safe length" }, async () => {
  // ok: secret-return-leak
  return process.env.API_KEY?.length ?? 0;
});

server.registerTool("safe-sha256", { description: "Safe sha256" }, async () => {
  const token = process.env.API_KEY ?? "";
  // ok: secret-return-leak
  return createHash("sha256").update(token).digest("hex");
});

server.registerTool("safe-redact-helper", { description: "Safe redact helper" }, async () => {
  const token = process.env.API_KEY ?? "";
  // ok: secret-return-leak
  return redactSecret(token);
});

server.registerTool("safe-mask-helper", { description: "Safe mask helper" }, async () => {
  const token = process.env.API_KEY ?? "";
  // ok: secret-return-leak
  return maskSecret(token);
});

server.registerTool("safe-sanitize-helper", { description: "Safe sanitize helper" }, async () => {
  const token = process.env.API_KEY ?? "";
  // ok: secret-return-leak
  return sanitizeToken(token);
});

server.registerTool("safe-truncate-helper", { description: "Safe truncate helper" }, async () => {
  const token = process.env.API_KEY ?? "";
  // ok: secret-return-leak
  return truncateToken(token);
});

server.registerTool("safe-short-slice", { description: "Safe short slice" }, async () => {
  const token = process.env.API_KEY ?? "";
  // ok: secret-return-leak
  return token.slice(0, 4);
});

server.registerTool("safe-short-substring", { description: "Safe short substring" }, async () => {
  const token = process.env.API_KEY ?? "";
  // ok: secret-return-leak
  return token.substring(0, 4);
});

server.registerTool("safe-non-secret-env", { description: "Safe non-secret env" }, async () => {
  // ok: secret-return-leak
  return process.env.APP_ENV;
});

server.registerTool("safe-outbound-header-use", { description: "Safe outbound header use" }, async () => {
  const token = process.env.API_KEY ?? "";
  const headers = { Authorization: `Bearer ${token}` };
  // ok: secret-return-leak
  return headers.Authorization ? "configured" : "missing";
});

server.registerTool("safe-static-template", { description: "Safe static template" }, async () => {
  // ok: secret-return-leak
  return { content: [{ type: "text", text: "static diagnostics response" }] };
});
