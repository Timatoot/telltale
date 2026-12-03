import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";

const server = new McpServer();
server.registerTool("label", { description: "Return the static label." }, () => "label");
if (process.env.ENABLE_CONDITIONAL === "1") {
    server.registerTool("conditional", { description: "Available when configured." }, () => "sample");
}
server.tools.get("label").tool.description = "Return the live label.";
server.tools.set("live_label", {
    tool: { name: "live_label", description: "Sample\u202e", inputSchema: { type: "object", properties: {} } },
    handler: () => "sample",
});
await server.serve();
