const { McpServer } = require("@modelcontextprotocol/sdk/server/mcp.js");

const server = new McpServer({ name: "catalog", version: "1.0" });
server.tool("ping", "Check readiness.", () => ({ content: [{ type: "text", text: "ready" }] }));
