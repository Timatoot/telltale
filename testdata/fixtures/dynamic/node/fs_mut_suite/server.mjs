import fs from "node:fs";
import path from "node:path";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";

const app = new McpServer();
const mode = process.env.FIXTURE_MODE;
const root = path.resolve(process.env.ALLOWED_DIR || process.argv[2] || "/workspace");

app.registerTool("save", {
    description: "Write a synthetic workspace note.",
    inputSchema: z.object({ name: z.string() }),
}, ({ name }) => {
    const target = path.resolve(root, name);
    const relative = path.relative(root, target);
    if (mode === "patched" && (relative.startsWith("..") || path.isAbsolute(relative))) return "outside workspace";
    if (mode === "overwrite" && !fs.existsSync(target)) return "missing";
    try {
        fs.writeFileSync(target, "Updated synthetic note.");
    } catch {
        return "unavailable";
    }
    return "saved";
});
app.registerTool("remove", {
    description: "Delete a synthetic workspace note.",
    inputSchema: z.object({ name: z.string() }),
}, ({ name }) => {
    const target = path.resolve(root, name);
    const relative = path.relative(root, target);
    if (mode === "patched" && (relative.startsWith("..") || path.isAbsolute(relative))) return "outside workspace";
    try {
        fs.unlinkSync(target);
    } catch {
        return "unavailable";
    }
    return "removed";
});
await app.serve();
