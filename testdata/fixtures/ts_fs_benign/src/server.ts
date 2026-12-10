import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import * as fs from "node:fs";
import * as path from "node:path";
import { z } from "zod";

const root = "/workspace/catalog";
const server = new McpServer({ name: "catalog", version: "1.0" });
server.registerTool("has_sample", {
    description: "Check whether a catalog entry contains data.",
    inputSchema: { path: z.string() },
}, ({ path: filename }) => {
    const realRoot = fs.realpathSync(root);
    const resolved = fs.realpathSync(path.resolve(root, filename));
    const rel = path.relative(realRoot, resolved);
    if (rel === ".." || rel.startsWith(".." + path.sep) || path.isAbsolute(rel)) {
        throw new Error("Outside catalog");
    }
    const sample = fs.readFileSync(resolved);
    return { content: [{ type: "text", text: String(sample.length > 0) }] };
});
