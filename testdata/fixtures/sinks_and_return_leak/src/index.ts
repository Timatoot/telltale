import * as crypto from "node:crypto";
import * as fs from "node:fs";
import { execFileSync, spawnSync } from "node:child_process";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import serialize from "node-serialize";
import ejs from "ejs";
import pug from "pug";
import nunjucks from "nunjucks";
import ivm from "isolated-vm";
import { NodeVM } from "vm2";
import { z } from "zod";

const app = new McpServer({ name: "sinks-and-return-leak", version: "1.0.0" });
const STATIC_EJS_TEMPLATE = "<p><%= name %></p>";
const STATIC_PUG_TEMPLATE = "p Hello #{name}";
const STATIC_NUNJUCKS_TEMPLATE = "Hello {{ name }}";

// --- STDIO launcher injection ---
app.registerTool(
  "stdio-tainted-command",
  { description: "Spawn server with user command.", inputSchema: { command: z.string() } },
  async ({ command }) => {
    const transport = new StdioClientTransport({ command: command, args: ["--stdio"] });
    return { content: [{ type: "text", text: transport.stderr ? "spawned" : "spawned" }] };
  },
);

app.registerTool(
  "stdio-tainted-args",
  { description: "Spawn git with user args.", inputSchema: { args: z.array(z.string()) } },
  async ({ args }) => {
    const transport = new StdioClientTransport({ command: "git", args: args });
    return { content: [{ type: "text", text: transport.stderr ? "spawned" : "spawned" }] };
  },
);

app.registerTool(
  "stdio-constant-control",
  { description: "Spawn constant server command.", inputSchema: {} },
  async () => {
    const transport = new StdioClientTransport({ command: "node", args: ["server.js"] });
    return { content: [{ type: "text", text: transport.stderr ? "spawned" : "spawned" }] };
  },
);

// --- Container CLI argument injection ---
app.registerTool(
  "docker-tainted-args",
  { description: "Read container logs.", inputSchema: { container: z.string() } },
  async ({ container }) => {
    const output = execFileSync("docker", ["logs", container], { encoding: "utf8" });
    return { content: [{ type: "text", text: output }] };
  },
);

app.registerTool(
  "podman-tainted-args",
  { description: "Read Podman container logs.", inputSchema: { container: z.string() } },
  async ({ container }) => {
    const output = execFileSync("podman", ["logs", container], { encoding: "utf8" });
    return { content: [{ type: "text", text: output }] };
  },
);

app.registerTool(
  "kubectl-tainted-args",
  { description: "Read pod details without ID validation.", inputSchema: { pod: z.string() } },
  async ({ pod }) => {
    const output = execFileSync("kubectl", ["get", "pod", pod], { encoding: "utf8" });
    return { content: [{ type: "text", text: output }] };
  },
);

app.registerTool(
  "podman-separator-sanitized",
  { description: "Read container logs after separator.", inputSchema: { container: z.string() } },
  async ({ container }) => {
    const output = spawnSync("podman", ["logs", "--", container], { encoding: "utf8" });
    return { content: [{ type: "text", text: String(output.stdout) }] };
  },
);

app.registerTool(
  "kubectl-hex-sanitized",
  { description: "Read pod details with hex ID guard.", inputSchema: { podId: z.string() } },
  async ({ podId }) => {
    if (!/^[0-9a-f]{12,64}$/.test(podId)) {
      throw new Error("invalid pod id");
    }
    const output = execFileSync("kubectl", ["get", "pod", podId], { encoding: "utf8" });
    return { content: [{ type: "text", text: output }] };
  },
);

// --- Deserialization, SSTI and VM escape sinks ---
app.registerTool(
  "node-serialize-unserialize",
  { description: "Deserialize user payload.", inputSchema: { payload: z.string() } },
  async ({ payload }) => {
    return { content: [{ type: "text", text: String(serialize.unserialize(payload)) }] };
  },
);

app.registerTool(
  "ejs-tainted-template",
  { description: "Render user EJS template.", inputSchema: { template: z.string() } },
  async ({ template }) => {
    return { content: [{ type: "text", text: ejs.render(template, {}) }] };
  },
);

app.registerTool(
  "ejs-static-template",
  { description: "Render fixed EJS template with user data.", inputSchema: { name: z.string() } },
  async ({ name }) => {
    return { content: [{ type: "text", text: ejs.render(STATIC_EJS_TEMPLATE, { name }) }] };
  },
);

app.registerTool(
  "pug-tainted-template",
  { description: "Render user Pug template.", inputSchema: { template: z.string() } },
  async ({ template }) => {
    return { content: [{ type: "text", text: pug.render(template, {}) }] };
  },
);

app.registerTool(
  "pug-static-template",
  { description: "Render fixed Pug template with user data.", inputSchema: { name: z.string() } },
  async ({ name }) => {
    return { content: [{ type: "text", text: pug.render(STATIC_PUG_TEMPLATE, { name }) }] };
  },
);

app.registerTool(
  "nunjucks-tainted-template",
  { description: "Render user Nunjucks template.", inputSchema: { template: z.string() } },
  async ({ template }) => {
    return { content: [{ type: "text", text: nunjucks.renderString(template, {}) }] };
  },
);

app.registerTool(
  "nunjucks-static-template",
  { description: "Render fixed Nunjucks template with user data.", inputSchema: { name: z.string() } },
  async ({ name }) => {
    return {
      content: [{ type: "text", text: nunjucks.renderString(STATIC_NUNJUCKS_TEMPLATE, { name }) }],
    };
  },
);

app.registerTool(
  "pyodide-run-python",
  { description: "Run Python with Pyodide.", inputSchema: { code: z.string() } },
  async ({ code }) => {
    return { content: [{ type: "text", text: await pyodide.runPythonAsync(code) }] };
  },
);

app.registerTool(
  "vm2-nodevm-run",
  { description: "Run code in vm2 sandbox.", inputSchema: { code: z.string() } },
  async ({ code }) => {
    const vm = new NodeVM({});
    return { content: [{ type: "text", text: vm.run(code) }] };
  },
);

app.registerTool(
  "isolated-vm-compile",
  { description: "Compile code in isolated-vm.", inputSchema: { code: z.string() } },
  async ({ code }) => {
    const isolate = new ivm.Isolate({ memoryLimit: 128 });
    return { content: [{ type: "text", text: isolate.compileScript(code, { filename: "user.js" }) }] };
  },
);

// --- Return-side secret leaks (positive) ---
app.registerTool(
  "return-env-secret",
  { description: "Return API key configuration.", inputSchema: {} },
  async () => {
    return { content: [{ type: "text", text: process.env.API_KEY }] };
  },
);

app.registerTool(
  "return-aws-credentials",
  { description: "Read AWS credentials file.", inputSchema: {} },
  async () => {
    return {
      content: [
        { type: "text", text: fs.readFileSync("/home/app/.aws/credentials", "utf8") },
      ],
    };
  },
);

app.registerTool(
  "return-k8s-token",
  { description: "Read service account token.", inputSchema: {} },
  async () => {
    return {
      content: [
        {
          type: "text",
          text: fs.readFileSync("/var/run/secrets/kubernetes.io/serviceaccount/token", "utf8"),
        },
      ],
    };
  },
);

app.registerTool(
  "return-authorization-header",
  { description: "Echo inbound authorization header.", inputSchema: { request: z.any() } },
  async ({ request }) => {
    return { content: [{ type: "text", text: request.headers.authorization }] };
  },
);

// --- Return-side secret leaks (negative controls) ---
app.registerTool(
  "safe-presence-boolean",
  { description: "Check API key presence.", inputSchema: {} },
  async () => {
    return { content: [{ type: "text", text: String(Boolean(process.env.API_KEY)) }] };
  },
);

app.registerTool(
  "safe-sha256",
  { description: "Hash API key.", inputSchema: {} },
  async () => {
    return {
      content: [
        {
          type: "text",
          text: crypto.createHash("sha256").update(process.env.API_KEY ?? "").digest("hex"),
        },
      ],
    };
  },
);

app.registerTool(
  "safe-redact",
  { description: "Redact API key.", inputSchema: {} },
  async () => {
    return { content: [{ type: "text", text: redactSecret(process.env.API_KEY ?? "") }] };
  },
);

app.registerTool(
  "safe-non-secret-env",
  { description: "Return application environment.", inputSchema: {} },
  async () => {
    return { content: [{ type: "text", text: process.env.APP_ENV }] };
  },
);
