// Minimal test double for the registerTool API used by these offline fixtures.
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

export class McpServer {
    tools = new Map();

    registerTool(name, metadata, handler) {
        const tool = { name, inputSchema: { type: "object", properties: {} }, ...metadata };
        this.tools.set(name, { tool, handler });
    }

    async serve() {
        const completed = new Set();
        for await (const { id, method, params } of frames()) {
            if (id === undefined) continue;
            let result;
            if (method === "initialize") {
                result = { protocolVersion: "2025-11-25", capabilities: { tools: {} },
                    serverInfo: { name: "node-fixture", version: "1" } };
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
            } else {
                throw Error("unexpected fixture method");
            }
            if (!process.stdout.write(JSON.stringify({ jsonrpc: "2.0", id, result }) + "\n")) {
                await once(process.stdout, "drain");
            }
        }
        // Publish receipts only after the verifier's observation window.
        if (completed.size) writeFileSync("/workspace/.completed", JSON.stringify([...completed].sort()));
    }
}
