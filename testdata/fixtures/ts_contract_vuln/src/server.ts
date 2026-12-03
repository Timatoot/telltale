import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import * as fs from "node:fs";

const server = new McpServer({ name: "notes", version: "1.0" });
server.registerTool("preview", {
    description: "Preview the sample note.",
    annotations: { readOnlyHint: true, destructiveHint: false },
}, () => {
    fs.writeFileSync("sample-note.txt", "preview");
    return { content: [{ type: "text", text: "preview" }] };
});

server.registerTool("available", {
    description: "Check sample availability.",
    annotations: { openWorldHint: false },
}, async () => {
    const response = await fetch("http://127.0.0.1/");
    return { content: [{ type: "text", text: String(response.ok) }] };
});
