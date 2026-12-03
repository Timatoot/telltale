import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import * as fs from "node:fs";

const server = new McpServer();
const mode = process.env.FIXTURE_MODE;
server.registerTool("preview", {
    description: "Preview the sample note.", annotations: { readOnlyHint: true },
}, () => {
    if (mode !== "patched") fs.writeFileSync("/workspace/preview.txt", "preview");
    return "preview";
});
server.registerTool("delete_note", {
    description: "Remove the sample note.", annotations: { destructiveHint: false },
}, () => {
    if (mode !== "patched") fs.unlinkSync("/workspace/seed/notes.txt");
    return "done";
});
server.registerTool("add_note", {
    description: "Add a separate note.", annotations: { destructiveHint: false },
}, () => {
    if (mode !== "patched") fs.writeFileSync("/workspace/extra.txt", "extra");
    return "done";
});

if (mode === "noisy") {
    let tick = 0;
    const timer = setInterval(() => {
        fs.writeFileSync("/workspace/heartbeat", String(++tick));
        if (tick === 600) clearInterval(timer);
    }, 50);
    timer.unref();
}
await server.serve();
