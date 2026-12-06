// Minimal test double for the MCP APIs used by these offline fixtures.
import { writeFileSync } from "node:fs";
import { once } from "node:events";

async function* frames() {
    const frame = Buffer.alloc(65536);
    let used = 0;
    for await (const chunk of process.stdin) {
        for (let start = 0; start < chunk.length;) {
            const newline = chunk.indexOf(10, start);
            const end = newline === -1 ? chunk.length : newline;
            if (used + end - start > frame.length) throw Error("oversized fixture request");
            used += chunk.copy(frame, used, start, end);
            if (newline === -1) break;
            yield JSON.parse(frame.toString("utf8", 0, used));
            used = 0;
            start = newline + 1;
        }
    }
    if (used) throw Error("incomplete fixture request");
}

export class ResourceTemplate {
    constructor(uriTemplate) {
        const variable = /\{(\+?)([a-zA-Z_][a-zA-Z_0-9]*)\}/.exec(uriTemplate);
        if (!variable) throw Error("missing resource template variable");
        this.uriTemplate = uriTemplate;
        this.prefix = uriTemplate.slice(0, variable.index);
        this.suffix = uriTemplate.slice(variable.index + variable[0].length);
        if ((this.prefix + this.suffix).includes("{")) {
            throw Error("fixture supports one resource template variable");
        }
        [, this.operator, this.variable] = variable;
    }

    match(uri) {
        if (!uri.startsWith(this.prefix) || !uri.endsWith(this.suffix)) return;
        const value = uri.slice(this.prefix.length, uri.length - this.suffix.length);
        if (value && (this.operator === "+" || !value.includes("/"))) {
            return { [this.variable]: decodeURIComponent(value) };
        }
    }
}

export class McpServer {
    tools = new Map();
    resources = new Map();
    templates = new Map();

    registerTool(name, metadata, handler) {
        const tool = { name, inputSchema: { type: "object", properties: {} }, ...metadata };
        this.tools.set(name, { tool, handler });
    }

    registerResource(name, uri, metadata, handler) {
        if (uri instanceof ResourceTemplate) {
            const uriTemplate = uri.uriTemplate;
            this.templates.set(uriTemplate, { resource: { ...metadata, name, uriTemplate }, uri, handler });
        } else {
            this.resources.set(uri, { resource: { ...metadata, name, uri }, handler });
        }
    }

    async readResource(uri) {
        const exact = this.resources.get(uri);
        if (exact) return exact.handler(new URL(uri));
        for (const entry of this.templates.values()) {
            const variables = entry.uri.match(uri);
            if (variables) return entry.handler(new URL(uri), variables);
        }
        throw Error("fixture resource not found");
    }

    async serve() {
        const completed = new Set();
        for await (const { id, method, params } of frames()) {
            if (id === undefined) continue;
            let result, error;
            const hasResources = this.resources.size > 0 || this.templates.size > 0;
            if (method === "initialize") {
                result = { protocolVersion: "2025-11-25", capabilities: { tools: {} },
                    serverInfo: { name: "node-fixture", version: "1" } };
                if (hasResources) result.capabilities.resources = {};
            } else if (method === "tools/list") {
                result = { tools: Array.from(this.tools.values(), entry => entry.tool) };
            } else if (method === "tools/call") {
                const entry = this.tools.get(params.name);
                if (!entry) throw Error("unknown fixture tool");
                try {
                    const value = entry.handler(params.arguments);
                    result = { content: [{ type: "text", text: String(value) }] };
                    completed.add(params.name);
                } catch {
                    result = { isError: true, content: [] };
                }
            } else if (method === "resources/list" && hasResources) {
                result = { resources: Array.from(this.resources.values(), entry => entry.resource) };
            } else if (method === "resources/templates/list" && hasResources) {
                result = { resourceTemplates: Array.from(this.templates.values(), entry => entry.resource) };
            } else if (method === "resources/read" && hasResources) {
                if (typeof params?.uri !== "string") {
                    error = { code: -32602, message: "Expected a resource URI" };
                } else {
                    try {
                        result = await this.readResource(params.uri);
                    } catch {
                        error = { code: -32002, message: "Resource unavailable" };
                    }
                }
            } else {
                error = { code: -32601, message: "Method not found" };
            }
            const reply = { jsonrpc: "2.0", id, ...(error ? { error } : { result }) };
            if (!process.stdout.write(JSON.stringify(reply) + "\n")) {
                await once(process.stdout, "drain");
            }
        }
        // Publish receipts only after the verifier's observation window.
        if (completed.size) writeFileSync("/workspace/.completed", JSON.stringify([...completed].sort()));
    }
}
