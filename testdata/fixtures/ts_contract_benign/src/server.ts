import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import * as fs from "node:fs";

const server = new McpServer({ name: "notes", version: "1.0" });
server.registerTool("preview", {
    description: "Preview the sample note.",
    annotations: { readOnlyHint: true, destructiveHint: false },
}, () => {
    const text = fs.readFileSync("sample-note.txt", "utf8");
    return { content: [{ type: "text", text }] };
});

server.registerTool("available", {
    description: "Check sample availability.",
    annotations: { openWorldHint: false },
}, () => {
    const available = fs.existsSync("sample-note.txt");
    return { content: [{ type: "text", text: String(available) }] };
});
