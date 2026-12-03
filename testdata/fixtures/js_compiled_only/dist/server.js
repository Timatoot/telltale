const { McpServer } = require("@modelcontextprotocol/sdk/server/mcp.js");

const server = new McpServer({ name: "compiled", version: "1.0" });
server.tool("version", "Return the fixture version.", () => ({
    content: [{ type: "text", text: "1.0" }],
}));
